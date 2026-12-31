package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// scopedCollector binds a global (non per-host) collector such as a cloud account, Git organization,
// IdP tenant, K3s cluster, or Cloudflare account to the synthetic target ID its facts are attributed to.
// Global collectors run exactly once per audit instead of once per configured host target.
type scopedCollector struct {
	collector core.Collector
	target    core.TargetConfig
	kind      string // core.SourceKind*
	name      string // identifier shown when the source fails; defaults to target.ID
}

// v3Sources holds the v0.2 / v0.3 fact sources resolved from configuration for one audit run.
type v3Sources struct {
	global []scopedCollector
}

// registerV3Rules registers every v0.2 / v0.3 deterministic rule and remediation template. Rules are
// always registered: with only v0.1 host/repo facts they emit zero findings, which keeps the v0.1 golden
// results identical while letting configured cloud, K3s, egress, Cloudflare, and IdP facts score fully.
func registerV3Rules(reg *core.Registry, cfg *core.Config, httpClient *http.Client) error {
	if err := egress.RegisterRules(reg, egressRuleOptions(cfg, httpClient)); err != nil {
		return err
	}
	if err := cloud.RegisterAll(reg); err != nil {
		return err
	}
	if err := k8s.RegisterAll(reg); err != nil {
		return err
	}
	if err := ztv2.RegisterAll(reg); err != nil {
		return err
	}
	if err := ad.RegisterAll(reg); err != nil {
		return err
	}
	if err := forensics.RegisterWindowsRules(reg); err != nil {
		return err
	}
	if _, exists := reg.RemediationTemplate(cloudflare.TemplateVirtualPatchID); !exists {
		if err := cloudflare.RegisterAll(reg, nil); err != nil {
			return err
		}
	}
	return nil
}

// registerV3HostCollectors registers per-host v0.2 / v0.3 collectors that are explicitly enabled in
// configuration (egress policy + connections, ZT-05 static auth inspection).
func registerV3HostCollectors(reg *core.Registry, cfg *core.Config, now func() time.Time) error {
	if cfg.Egress.Enabled {
		pc := egress.NewPolicyCollector(nil)
		pc.Now = now
		cc := egress.NewConnectionsCollector(nil, egressWindow(cfg, 0))
		cc.Now = now
		for _, c := range []core.Collector{pc, cc} {
			if _, exists := reg.Collector(c.ID()); exists {
				continue
			}
			if err := reg.RegisterCollector(c); err != nil {
				return err
			}
		}
	}
	if cfg.ZeroTrust.StaticAuth.Enabled {
		sc := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{Paths: cfg.ZeroTrust.StaticAuth.Paths})
		if _, exists := reg.Collector(sc.ID()); !exists {
			if err := reg.RegisterCollector(sc); err != nil {
				return err
			}
		}
	}
	return nil
}

// buildV3Sources resolves configured global collectors. Every remote collector is strictly read-only
// (read-only API calls with Vault-resolved tokens); none is constructed unless explicitly configured.
func buildV3Sources(cfg *core.Config, vault *security.Vault, httpClient *http.Client, now func() time.Time) (*v3Sources, error) {
	src := &v3Sources{}
	if cfg == nil {
		return src, nil
	}

	for _, p := range cfg.OfflineFacts.Paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		src.global = append(src.global, scopedCollector{
			collector: &offlineFactsCollector{path: strings.TrimSpace(p), now: now},
			target:    core.TargetConfig{ID: "offline"},
			kind:      core.SourceKindOffline,
			name:      strings.TrimSpace(p),
		})
	}

	if cfg.Cloudflare.Enabled {
		col, err := cloudflare.NewExposureCollector(cloudflare.ExposureConfig{
			BaseURL:               cfg.Cloudflare.APIBaseURL,
			ReadOnlyTokenVaultRef: cfg.Cloudflare.ReadOnlyTokenVaultRef,
			ZoneIDs:               cfg.Cloudflare.ZoneIDs,
			HTTPClient:            httpClient,
		}, vault)
		if err != nil {
			return nil, err
		}
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: "cloudflare"}, kind: core.SourceKindCloudflare})
		if cfg.Cloudflare.SecurityEvents.Enabled {
			zones := cfg.Cloudflare.ZoneIDs
			if len(zones) == 0 {
				zones = []string{""}
			}
			for _, zone := range zones {
				zone = strings.TrimSpace(zone)
				id := "cloudflare-security-events"
				var zoneIDs []string
				if zone != "" {
					zoneIDs = []string{zone}
					id += ":" + zone
				}
				events, err := cloudflare.NewSecurityEventsCollector(cloudflare.ExposureConfig{
					BaseURL: cfg.Cloudflare.APIBaseURL, ReadOnlyTokenVaultRef: cfg.Cloudflare.ReadOnlyTokenVaultRef,
					ZoneIDs: zoneIDs, HTTPClient: httpClient,
				}, vault, now)
				if err != nil {
					return nil, err
				}
				src.global = append(src.global, scopedCollector{collector: events, target: core.TargetConfig{ID: id}, kind: core.SourceKindCloudflare})
			}
		}
	}

	for _, a := range cfg.Cloud.Accounts {
		id := strings.TrimSpace(a.ID)
		provider := strings.ToLower(strings.TrimSpace(a.Provider))
		if id == "" {
			id = provider + ":" + strings.TrimSpace(a.AccountID)
		}
		var col core.Collector
		switch provider {
		case "aws":
			col = cloud.NewAWSCollector(cloud.AWSCollectorConfig{
				AccountID:            a.AccountID,
				Region:               a.Region,
				EC2BaseURL:           a.BaseURL,
				IAMBaseURL:           a.IAMBaseURL,
				Vault:                vault,
				AccessKeyIDVaultRef:  a.AccessKeyIDVaultRef,
				SecretKeyVaultRef:    a.SecretKeyVaultRef,
				SessionTokenVaultRef: a.SessionTokenVaultRef,
				BearerTokenVaultRef:  a.TokenVaultRef,
				HTTPClient:           httpClient,
				Now:                  now,
			})
		case "hetzner":
			col = cloud.NewHetznerCollector(cloud.HetznerCollectorConfig{
				ProjectID: a.AccountID, BaseURL: a.BaseURL, Vault: vault, TokenVaultRef: a.TokenVaultRef, HTTPClient: httpClient,
			})
		case "digitalocean":
			col = cloud.NewDigitalOceanCollector(cloud.DigitalOceanCollectorConfig{
				AccountID: a.AccountID, BaseURL: a.BaseURL, Vault: vault, TokenVaultRef: a.TokenVaultRef, HTTPClient: httpClient,
			})
		case "vultr":
			col = cloud.NewVultrCollector(cloud.VultrCollectorConfig{
				AccountID: a.AccountID, BaseURL: a.BaseURL, Vault: vault, TokenVaultRef: a.TokenVaultRef, HTTPClient: httpClient,
			})
		case "gcp":
			col = cloud.NewGCPCollector(cloud.GCPCollectorConfig{
				ProjectID: a.AccountID, ComputeBaseURL: a.BaseURL, IAMBaseURL: a.IAMBaseURL, Vault: vault,
				TokenVaultRef: a.TokenVaultRef, HTTPClient: httpClient, Now: now,
			})
		default:
			return nil, fmt.Errorf("app: unsupported cloud provider %q", a.Provider)
		}
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: id}, kind: core.SourceKindCloud})
	}

	for _, o := range cfg.Cloud.Orgs {
		provider := strings.ToLower(strings.TrimSpace(o.Provider))
		var col core.Collector
		switch provider {
		case "github":
			col = cloud.NewGitHubOrgCollector(cloud.GitHubOrgCollectorConfig{
				Org: o.Name, APIBaseURL: o.APIBaseURL, Vault: vault, TokenVaultRef: o.TokenVaultRef,
				HTTPClient: httpClient, PullMemberSSHKeys: o.PullMemberSSHKeys,
			})
		case "gitlab":
			col = cloud.NewGitLabGroupCollector(cloud.GitLabGroupCollectorConfig{
				Group: o.Name, APIBaseURL: o.APIBaseURL, Vault: vault, TokenVaultRef: o.TokenVaultRef,
				HTTPClient: httpClient, PullMemberSSHKeys: o.PullMemberSSHKeys,
			})
		default:
			return nil, fmt.Errorf("app: unsupported org provider %q", o.Provider)
		}
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: provider + ":" + strings.TrimSpace(o.Name)}, kind: core.SourceKindOrg})
	}

	for i, idp := range cfg.Cloud.IdPs {
		provider := strings.ToLower(strings.TrimSpace(idp.Provider))
		var col core.Collector
		tenant := ""
		switch provider {
		case "google_workspace":
			tenant = firstNonEmpty(idp.Domain, idp.Customer)
			col = cloud.NewGoogleWorkspaceCollector(cloud.GoogleWorkspaceCollectorConfig{
				Customer: idp.Customer, Domain: idp.Domain, BaseURL: idp.BaseURL, Vault: vault,
				TokenVaultRef: idp.TokenVaultRef, HTTPClient: httpClient,
			})
		case "entra_id":
			tenant = idp.TenantID
			col = cloud.NewEntraIDCollector(cloud.EntraIDCollectorConfig{
				TenantID: idp.TenantID, BaseURL: idp.BaseURL, Vault: vault, TokenVaultRef: idp.TokenVaultRef, HTTPClient: httpClient,
			})
		case "okta":
			tenant = idp.OrgName
			col = cloud.NewOktaCollector(cloud.OktaCollectorConfig{
				OrgName: idp.OrgName, BaseURL: idp.BaseURL, AuthScheme: idp.AuthScheme, Vault: vault,
				TokenVaultRef: idp.TokenVaultRef, HTTPClient: httpClient,
			})
		default:
			return nil, fmt.Errorf("app: unsupported idp provider %q", idp.Provider)
		}
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: provider + ":" + tenant}, kind: core.SourceKindIdP})
		if idp.SignInLogs.Enabled {
			logs, err := signInLogSource(idp, tenant, vault, httpClient, now)
			if err != nil {
				return nil, fmt.Errorf("app: cloud.idps[%d].sign_in_logs: %w", i, err)
			}
			src.global = append(src.global, logs)
		}
		if idp.AppInventory.Enabled {
			src.global = append(src.global, appInventorySource(idp, tenant, vault, httpClient, now))
		}
	}

	for _, kc := range cfg.K8s.Clusters {
		id := firstNonEmpty(kc.ID, "k3s")
		col := k8s.NewCollector(k8s.CollectorConfig{
			ClusterID:               id,
			ServerURL:               kc.ServerURL,
			Vault:                   vault,
			TokenVaultRef:           kc.TokenVaultRef,
			ServiceAccountTokenPath: kc.ServiceAccountTokenPath,
			CACertPath:              kc.CACertPath,
			KubeconfigPath:          kc.KubeconfigPath,
			HTTPClient:              httpClient,
			Now:                     now,
		})
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: id}, kind: core.SourceKindK8s})
	}

	if ew := cfg.ZeroTrust.EastWest; ew.Enabled {
		targets := make([]ztv2.EastWestTarget, 0, len(ew.Targets))
		for _, t := range ew.Targets {
			targets = append(targets, ztv2.EastWestTarget{Host: t.Host, Port: t.Port, Service: t.Service, Kind: t.Kind})
		}
		timeout := time.Duration(ew.TimeoutSeconds) * time.Second
		col := ztv2.NewEastWestProbeCollector(ztv2.EastWestProbeConfig{
			Enabled:    true,
			SourceNode: ew.SourceNode,
			Targets:    targets,
			Timeout:    timeout,
		})
		src.global = append(src.global, scopedCollector{collector: col, target: core.TargetConfig{ID: firstNonEmpty(ew.SourceNode, "eastwest")}, kind: core.SourceKindEastWest})
	}
	return src, nil
}

// hasAuditSources reports whether cfg configures any fact source an audit collects: a target, a
// global source that buildV3Sources resolves, or an AD domain.
func hasAuditSources(cfg *core.Config) bool {
	if cfg == nil {
		return false
	}
	if len(cfg.Targets) > 0 || cfg.AD.Enabled() {
		return true
	}
	for _, p := range cfg.OfflineFacts.Paths {
		if strings.TrimSpace(p) != "" {
			return true
		}
	}
	return cfg.Cloudflare.Enabled || len(cfg.Cloud.Accounts) > 0 || len(cfg.Cloud.Orgs) > 0 ||
		len(cfg.Cloud.IdPs) > 0 || len(cfg.K8s.Clusters) > 0 || cfg.ZeroTrust.EastWest.Enabled
}

// collectRound runs each global collector exactly once. A failing source is recorded in round and
// skipped.
func (s *v3Sources) collectRound(ctx context.Context, round *auditRound) ([]core.Fact, error) {
	if s == nil {
		return nil, nil
	}
	// As with the targets, one that does not answer holds up only its own place.
	type reading struct {
		facts []core.Fact
		err   error
	}
	readings := make([]reading, len(s.global))
	busy := make(chan struct{}, targetsAtOnce)
	var wg sync.WaitGroup
	for i, sc := range s.global {
		busy <- struct{}{}
		wg.Go(func() {
			defer func() { <-busy }()
			readings[i].facts, readings[i].err = sc.collector.Collect(ctx, sc.target)
		})
	}
	wg.Wait()
	var out []core.Fact
	for i, sc := range s.global {
		facts, err := readings[i].facts, readings[i].err
		if err != nil {
			src := sourceRef{kind: sc.kind, id: firstNonEmpty(sc.name, sc.target.ID), collector: sc.collector.ID(), key: sc.target.ID}
			if err := round.fail(ctx, src, err); err != nil {
				return nil, err
			}
			// These sources return what they read before the error.
			if sc.collector.ID() == cloudflare.SecurityEventsCollectorID || sc.kind == cloud.SourceKindIdPSignIns {
				out = append(out, facts...)
			}
			continue
		}
		round.ok(sc.target.ID)
		out = append(out, facts...)
	}
	return out, nil
}

// egressRuleOptions maps the optional egress config section onto Module 3 rule options.
// The newly-registered-domain RDAP detector stays disabled unless explicitly enabled.
func egressRuleOptions(cfg *core.Config, httpClient *http.Client) egress.RuleOptions {
	opts := egress.DefaultRuleOptions()
	if cfg == nil {
		return opts
	}
	e := cfg.Egress
	if d, err := time.ParseDuration(strings.TrimSpace(e.LongConnectionThreshold)); err == nil && d > 0 {
		opts.LongConnectionThreshold = d
	}
	if len(e.SuspiciousPorts) > 0 {
		opts.SuspiciousPorts = e.SuspiciousPorts
	}
	if len(e.InfraContainers) > 0 {
		opts.InfraContainers = append(opts.InfraContainers, e.InfraContainers...)
	}
	opts.ApprovedPersistentDomains = append(opts.ApprovedPersistentDomains, e.ApprovedPersistentDomains...)
	if len(e.ApprovedPersistentProcesses) > 0 {
		opts.ApprovedPersistentProcesses = append(opts.ApprovedPersistentProcesses, e.ApprovedPersistentProcesses...)
	}
	opts.ApprovedBuckets = append(opts.ApprovedBuckets, e.ApprovedBuckets...)
	opts.ApprovedEndpoints = append(opts.ApprovedEndpoints, e.ApprovedEndpoints...)
	opts.MaliciousIPs = append(opts.MaliciousIPs, e.MaliciousIPs...)
	if len(e.MaliciousDomains) > 0 {
		opts.MaliciousDomains = append(opts.MaliciousDomains, e.MaliciousDomains...)
	}
	if e.NewlyRegisteredDomain.Enabled {
		opts.NewlyRegisteredDomain.Enabled = true
		opts.NewlyRegisteredDomain.HTTPClient = httpClient
		if e.NewlyRegisteredDomain.MaxAgeDays > 0 {
			opts.NewlyRegisteredDomain.MaxAgeDays = e.NewlyRegisteredDomain.MaxAgeDays
		}
		if u := strings.TrimSpace(e.NewlyRegisteredDomain.RDAPBaseURL); u != "" {
			opts.NewlyRegisteredDomain.RDAPBaseURL = u
		}
	}
	for _, svc := range e.OOBServices.Extra {
		opts.OOBServices = append(opts.OOBServices, egress.OOBService{Name: svc.Name, Kind: svc.Kind, Domains: svc.Domains})
	}
	opts.OOBExempt = append(opts.OOBExempt, e.OOBServices.Exempt...)
	return opts
}

// egressWindow resolves the analysis window (flag override > config > 24h), clamped to 24h..7d.
func egressWindow(cfg *core.Config, override time.Duration) time.Duration {
	if override > 0 {
		return egress.NormalizeWindow(override)
	}
	if cfg != nil {
		if d, err := time.ParseDuration(strings.TrimSpace(cfg.Egress.Window)); err == nil && d > 0 {
			return egress.NormalizeWindow(d)
		}
	}
	return egress.DefaultAnalysisWindow
}

// offlineFactsCollector imports pre-collected fact snapshots from a JSON file or a directory of
// JSON files. It is used for air-gapped collection hand-off and for the `kyuu demo --team` fixtures.
// Every imported fact passes through core.NewFact so evidence is sanitized and content-hashed again.
type offlineFactsCollector struct {
	path string
	now  func() time.Time
}

func (c *offlineFactsCollector) ID() string { return "offline.facts" }

type offlineFactSnapshot struct {
	SchemaVersion string `json:"schema_version"`
	Collector     string `json:"collector"`
	TargetID      string `json:"target_id"`
	Facts         []struct {
		Collector string         `json:"collector,omitempty"`
		TargetID  string         `json:"target_id,omitempty"`
		Kind      string         `json:"kind"`
		Key       string         `json:"key"`
		Data      map[string]any `json:"data"`
	} `json:"facts"`
}

func (c *offlineFactsCollector) Collect(ctx context.Context, _ core.TargetConfig) ([]core.Fact, error) {
	info, err := os.Stat(c.path)
	if err != nil {
		return nil, fmt.Errorf("app: offline facts path %q: %w", c.path, err)
	}
	var files []string
	if info.IsDir() {
		entries, err := os.ReadDir(c.path)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				files = append(files, filepath.Join(c.path, e.Name()))
			}
		}
		sort.Strings(files)
		if len(files) == 0 {
			return nil, errors.New("no .json files")
		}
	} else {
		files = []string{c.path}
	}
	now := time.Now().UTC()
	if c.now != nil {
		now = c.now().UTC()
	}
	var out []core.Fact
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		facts, err := loadOfflineFactFile(f, now)
		if err != nil {
			return nil, err
		}
		out = append(out, facts...)
	}
	return out, nil
}

func loadOfflineFactFile(path string, now time.Time) ([]core.Fact, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap offlineFactSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("app: parse offline facts %s: %w", filepath.Base(path), err)
	}
	if len(snap.Facts) == 0 {
		return nil, errors.New("app: offline facts file " + filepath.Base(path) + " contains no facts")
	}
	out := make([]core.Fact, 0, len(snap.Facts))
	for i, f := range snap.Facts {
		collector := firstNonEmpty(f.Collector, snap.Collector, "offline.facts")
		target := firstNonEmpty(f.TargetID, snap.TargetID, "offline")
		if strings.TrimSpace(f.Kind) == "" || strings.TrimSpace(f.Key) == "" {
			return nil, fmt.Errorf("app: offline facts %s entry %d requires kind and key", filepath.Base(path), i)
		}
		fact := core.NewFact(collector, target, f.Kind, f.Key, normalizeJSONNumbers(f.Data))
		fact.CollectedAt = now
		out = append(out, fact)
	}
	return out, nil
}

// normalizeJSONNumbers converts integral float64 values decoded from JSON into int so rule helpers
// that type-switch on int observe the same values a live collector would emit.
func normalizeJSONNumbers(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeJSONValue(v)
	}
	return out
}

func normalizeJSONValue(v any) any {
	switch tv := v.(type) {
	case float64:
		if tv == float64(int64(tv)) {
			return int(tv)
		}
		return tv
	case map[string]any:
		return normalizeJSONNumbers(tv)
	case []any:
		allStrings := len(tv) > 0
		allInts := len(tv) > 0
		for _, e := range tv {
			if _, ok := e.(string); !ok {
				allStrings = false
			}
			if fv, ok := e.(float64); !ok || fv != float64(int64(fv)) {
				allInts = false
			}
		}
		if allStrings {
			ss := make([]string, len(tv))
			for i, e := range tv {
				ss[i] = e.(string)
			}
			return ss
		}
		if allInts {
			is := make([]int, len(tv))
			for i, e := range tv {
				is[i] = int(e.(float64))
			}
			return is
		}
		out := make([]any, len(tv))
		for i, e := range tv {
			out[i] = normalizeJSONValue(e)
		}
		return out
	default:
		return v
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
