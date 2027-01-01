package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Canonical Module 3 anomalous egress Rule IDs.
const (
	RuleBarePublicIPID          = "egress.bare_public_ip_connection"
	RuleSuspiciousLongConnID    = "egress.suspicious_long_connection"
	RuleUnauthorizedEndpointID  = "egress.unauthorized_external_endpoint"
	RuleNewlyRegisteredDomainID = "egress.newly_registered_domain"
)

// NewlyRegisteredDomainTradeoffs documents the factual external query tradeoff.
const NewlyRegisteredDomainTradeoffs = "RDAP domain age · disabled by default · queries external registry · sends domain"

// NewlyRegisteredDomainOptions configures the optional newly-registered-domain (< 30d) detector.
// Enabled MUST default to false and zero external queries may occur unless explicitly enabled.
type NewlyRegisteredDomainOptions struct {
	Enabled      bool
	MaxAgeDays   int
	RDAPBaseURL  string
	HTTPClient   *http.Client
	WHOISFetcher func(ctx context.Context, domain string) (string, error)
	SkipDomains  []string
}

// RuleOptions configures deterministic thresholds, allowlists, offline indicators, and optional RDAP checks.
type RuleOptions struct {
	LongConnectionThreshold     time.Duration
	SuspiciousPorts             []int
	InfraContainers             []string
	ApprovedPersistentDomains   []string
	ApprovedPersistentProcesses []string
	ApprovedBuckets             []string
	ApprovedEndpoints           []string
	MaliciousIPs                []string
	MaliciousDomains            []string
	NewlyRegisteredDomain       NewlyRegisteredDomainOptions
	// OOBServices adds entries to the embedded oob_capture_service list.
	OOBServices []OOBService
	// OOBExempt removes domains from the oob_capture_service list ("example.com" or "*.example.com").
	OOBExempt []string
}

// DefaultRuleOptions returns safe deterministic defaults with NewlyRegisteredDomain strictly disabled.
func DefaultRuleOptions() RuleOptions {
	return RuleOptions{
		LongConnectionThreshold: 30 * time.Minute,
		SuspiciousPorts: []int{
			3333, 4444, 5555, 6666, 6667, 6697, 7777, 8333, 9001, 9050, 14433, 14444, 45560,
		},
		InfraContainers: []string{
			"coredns", "unbound", "dnsmasq", "pihole", "adguard", "cloudflared", "tailscale", "docker-socket-proxy",
		},
		ApprovedPersistentProcesses: []string{
			"cloudflared", "tailscaled", "wireguard", "chronyd", "ntpd",
		},
		MaliciousDomains: []string{
			"pool.minexmr.com",
			"xmrpool.eu",
			"pool.supportxmr.com",
			"xmr-eu1.nanopool.org",
			"xmr-us-east1.nanopool.org",
			"c2-drop.invalid",
		},
		NewlyRegisteredDomain: NewlyRegisteredDomainOptions{
			Enabled:     false, // Strictly disabled by default.
			MaxAgeDays:  30,
			RDAPBaseURL: "https://rdap.org",
		},
	}
}

func normalizeRuleOptions(opts RuleOptions) RuleOptions {
	def := DefaultRuleOptions()
	if opts.LongConnectionThreshold <= 0 {
		opts.LongConnectionThreshold = def.LongConnectionThreshold
	}
	if len(opts.SuspiciousPorts) == 0 {
		opts.SuspiciousPorts = def.SuspiciousPorts
	}
	if len(opts.InfraContainers) == 0 {
		opts.InfraContainers = def.InfraContainers
	}
	if len(opts.ApprovedPersistentProcesses) == 0 {
		opts.ApprovedPersistentProcesses = def.ApprovedPersistentProcesses
	}
	if len(opts.MaliciousDomains) == 0 {
		opts.MaliciousDomains = def.MaliciousDomains
	}
	if opts.NewlyRegisteredDomain.MaxAgeDays <= 0 {
		opts.NewlyRegisteredDomain.MaxAgeDays = def.NewlyRegisteredDomain.MaxAgeDays
	}
	if strings.TrimSpace(opts.NewlyRegisteredDomain.RDAPBaseURL) == "" {
		opts.NewlyRegisteredDomain.RDAPBaseURL = def.NewlyRegisteredDomain.RDAPBaseURL
	}
	return opts
}

// RegisterAll registers all Module 3 collectors and rules into reg.
func RegisterAll(reg *core.Registry, opts RuleOptions) error {
	if err := ensureNonNilRegistry(reg); err != nil {
		return err
	}
	for _, c := range []core.Collector{
		NewPolicyCollector(nil),
		NewConnectionsCollector(nil, DefaultAnalysisWindow),
	} {
		if err := reg.RegisterCollector(c); err != nil {
			return err
		}
	}
	return RegisterRules(reg, opts)
}

// RegisterRules registers all Module 3 detection rules into reg.
func RegisterRules(reg *core.Registry, opts RuleOptions) error {
	if err := ensureNonNilRegistry(reg); err != nil {
		return err
	}
	norm := normalizeRuleOptions(opts)
	oobRule, err := NewOOBServiceEndpointRule(norm)
	if err != nil {
		return err
	}
	modelRule, err := NewModelAPIConnectionRule(norm)
	if err != nil {
		return err
	}
	known := slices.Concat(norm.NewlyRegisteredDomain.SkipDomains, norm.ApprovedPersistentDomains)
	for _, endpoint := range norm.ApprovedEndpoints {
		if host, _, ok := splitHostPortSpec(endpoint); ok {
			endpoint = host
		}
		known = append(known, endpoint)
	}
	norm.NewlyRegisteredDomain.SkipDomains = known
	rules := []core.Rule{
		NewAllowAllOutboundRule(),
		NewBarePublicIPRule(norm),
		NewSuspiciousLongConnectionRule(norm),
		NewUnauthorizedExternalEndpointRule(norm),
		oobRule,
		NewNewlyRegisteredDomainRule(norm.NewlyRegisteredDomain),
		NewTunnelToolRule(norm),
		modelRule,
	}
	for _, rule := range rules {
		if err := reg.RegisterRule(rule); err != nil {
			return err
		}
	}
	return nil
}

// openConnections returns the outbound connections without those that a fix of KYUU made the host refuse. The programs
// go on trying, and the logs go on naming what was before.
func openConnections(eval core.EvalContext) []core.Fact {
	blocks := map[string][]core.OutboundBlock{}
	for _, f := range eval.FactsOfKind(collectors.FactHostFirewall) {
		for _, table := range strSlice(f.Data["kyuu_tables"]) {
			if b, ok := core.ParseOutboundBlock(table); ok {
				blocks[f.TargetID] = append(blocks[f.TargetID], b)
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(eval.FactsOfKind(FactEgressConnection)), func(f core.Fact) bool {
		return slices.ContainsFunc(blocks[f.TargetID], func(b core.OutboundBlock) bool {
			return b.Covers(strVal(f.Data["ip"]), intVal(f.Data["port"]), strVal(f.Data["proto"]))
		})
	})
}

// RecordsFromFacts reconstructs aggregated DestinationRecords from `egress.connection` facts.
func RecordsFromFacts(facts []core.Fact) []DestinationRecord {
	var out []DestinationRecord
	for _, f := range facts {
		if f.Kind != FactEgressConnection {
			continue
		}
		d := f.Data
		ip := normalizeIP(strVal(d["ip"]))
		dom := normalizeDomain(strVal(d["domain"]))
		port := intVal(d["port"])
		proto := strings.ToLower(strings.TrimSpace(strVal(d["proto"])))
		if proto == "" {
			proto = "tcp"
		}
		cnt := intVal(d["connection_count"])
		if cnt <= 0 {
			cnt = 1
		}
		maxSec := int64(intVal(d["max_duration_seconds"]))
		hadDNS, _ := boolVal(d["had_prior_dns"])
		isPub, hasPub := boolVal(d["is_public_ip"])
		if !hasPub {
			isPub = IsPublicRoutableIP(ip)
		}
		firstSeen, _ := time.Parse(time.RFC3339, strVal(d["first_seen"]))
		lastSeen, _ := time.Parse(time.RFC3339, strVal(d["last_seen"]))

		out = append(out, DestinationRecord{
			TargetID:           f.TargetID,
			IP:                 ip,
			Domain:             dom,
			Port:               port,
			Proto:              proto,
			Container:          strings.TrimSpace(strVal(d["container"])),
			Process:            strings.TrimSpace(strVal(d["process"])),
			ConnectionCount:    cnt,
			MaxDuration:        time.Duration(maxSec) * time.Second,
			MaxDurationSeconds: maxSec,
			HadPriorDNS:        hadDNS,
			IsPublicIP:         isPub,
			ObservedEndpoints:  strSlice(d["observed_endpoints"]),
			FirstSeen:          firstSeen,
			LastSeen:           lastSeen,
			Sources:            strSlice(d["sources"]),
		})
	}
	return out
}

// BarePublicIPRule (`egress.bare_public_ip_connection`) flags business containers initiating
// direct connections to bare public IPs without prior DNS resolution.
type BarePublicIPRule struct {
	opts RuleOptions
}

// NewBarePublicIPRule creates the `egress.bare_public_ip_connection` Rule plugin.
func NewBarePublicIPRule(opts RuleOptions) *BarePublicIPRule {
	return &BarePublicIPRule{opts: normalizeRuleOptions(opts)}
}

func (r *BarePublicIPRule) ID() string     { return RuleBarePublicIPID }
func (r *BarePublicIPRule) Module() string { return ModuleName }

func (r *BarePublicIPRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	relays := relayTest(eval)
	var findings []core.Finding
	for _, f := range openConnections(eval) {
		if nonBiz, ok := boolVal(f.Data["is_business_container"]); ok && !nonBiz {
			continue
		}
		recs := RecordsFromFacts([]core.Fact{f})
		if len(recs) == 0 {
			continue
		}
		rec := recs[0]

		if rec.Container != "" && isInfraContainer(rec.Container, r.opts.InfraContainers) || relays(rec) {
			continue
		}
		if rec.IP == "" || !rec.IsPublicIP {
			continue
		}
		if rec.HadPriorDNS || rec.Domain != "" {
			continue
		}
		// Skip NTP UDP/123 and standard public DNS UDP/TCP 53 queries.
		if rec.Port == 53 || (rec.Proto == "udp" && rec.Port == 123) {
			continue
		}
		if isApprovedIPOrEndpoint(rec.IP, "", rec.Port, r.opts.ApprovedEndpoints) {
			continue
		}
		// Proxy logs keep the first path segment of each request. A script or binary fetched from a bare IP
		// on a non-standard port is the dropper pattern; it is reported for host processes too.
		paths := bareIPDownloadPaths(rec)
		nonStandardPort := rec.Port != 80 && rec.Port != 443
		download := nonStandardPort && len(paths) > 0
		if _, known := boolVal(f.Data["had_prior_dns"]); (rec.Container == "" || !known) && !download {
			continue
		}

		who := rec.Container
		assetType, assetID := "container", fmt.Sprintf("%s:container:%s", rec.TargetID, rec.Container)
		subject := "Container " + rec.Container
		if who == "" {
			assetType = "host"
			if proc := core.SanitizeUntrustedText(rec.Process, 64); proc != "" {
				who, subject, assetID = proc, "Process "+proc, fmt.Sprintf("%s:process:%s", rec.TargetID, proc)
			} else {
				who, subject, assetID = rec.TargetID, "Host "+rec.TargetID, rec.TargetID
			}
		}

		title := fmt.Sprintf("Direct bare-IP egress from %s to %s:%d", who, rec.IP, rec.Port)
		if len(title) > 72 {
			title = fmt.Sprintf("Direct bare-IP egress to %s:%d", rec.IP, rec.Port)
		}
		severity := core.RiskHigh
		if download {
			title = fmt.Sprintf("Bare-IP script download by %s from %s:%d", who, rec.IP, rec.Port)
			if len(title) > 72 {
				title = fmt.Sprintf("Bare-IP script download from %s:%d", rec.IP, rec.Port)
			}
			severity = core.RiskCritical
		}
		if len(title) > 72 {
			title = title[:72]
		}

		ev := map[string]any{
			"host":                 rec.TargetID,
			"container":            rec.Container,
			"destination_ip":       rec.IP,
			"port":                 rec.Port,
			"proto":                rec.Proto,
			"connection_count":     rec.ConnectionCount,
			"max_duration_seconds": rec.MaxDurationSeconds,
			"had_prior_dns":        false,
			"non_standard_port":    nonStandardPort,
		}
		if rec.Process != "" {
			ev["process"] = rec.Process
		}
		if len(paths) > 0 {
			ev["request_paths"] = paths
		}
		if download {
			ev["script_download"] = true
		}
		if slices.Contains(r.opts.SuspiciousPorts, rec.Port) {
			ev["reason"] = "non_standard_c2_or_mining_port"
		}

		attackPath := []string{
			fmt.Sprintf("%s connected directly to public IP %s:%d without DNS resolution", subject, rec.IP, rec.Port),
			fmt.Sprintf("Observed %d connection(s) with max duration %ds", rec.ConnectionCount, rec.MaxDurationSeconds),
		}
		explanation := fmt.Sprintf("%s opened %d connection(s) to bare public IP %s:%d/%s without prior DNS resolution (max duration %ds).",
			subject, rec.ConnectionCount, rec.IP, rec.Port, rec.Proto, rec.MaxDurationSeconds)
		if download {
			attackPath = append(attackPath, fmt.Sprintf("Requested %s on non-standard port %d", strings.Join(paths, ", "), rec.Port))
			explanation += fmt.Sprintf(" Requested paths: %s.", strings.Join(paths, ", "))
		}

		finding := core.Finding{
			RuleID:   RuleBarePublicIPID,
			Module:   ModuleName,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:  assetType,
				ID:    assetID,
				Name:  who,
				Host:  rec.TargetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"egress_connections"},
				Detail:  fmt.Sprintf("%s -> %s:%d/%s", who, rec.IP, rec.Port, rec.Proto),
			},
			AttackPath:  attackPath,
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
			Explanation: explanation,
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		finding.SetEvidence(ev)
		finding.EnsureFingerprint(fmt.Sprintf("%s:%s:%d:%s", who, rec.IP, rec.Port, rec.Proto))
		findings = append(findings, finding)
	}

	return core.RankFindings(findings), nil
}

// SuspiciousLongConnectionRule (`egress.suspicious_long_connection`) detects unexpected persistent
// outbound sessions and connections to non-standard C2 or mining ports.
type SuspiciousLongConnectionRule struct {
	opts       RuleOptions
	portLookup map[int]bool
}

// NewSuspiciousLongConnectionRule creates the `egress.suspicious_long_connection` Rule plugin.
func NewSuspiciousLongConnectionRule(opts RuleOptions) *SuspiciousLongConnectionRule {
	norm := normalizeRuleOptions(opts)
	pm := make(map[int]bool, len(norm.SuspiciousPorts))
	for _, p := range norm.SuspiciousPorts {
		pm[p] = true
	}
	return &SuspiciousLongConnectionRule{opts: norm, portLookup: pm}
}

func (r *SuspiciousLongConnectionRule) ID() string     { return RuleSuspiciousLongConnID }
func (r *SuspiciousLongConnectionRule) Module() string { return ModuleName }

func (r *SuspiciousLongConnectionRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	recs := RecordsFromFacts(openConnections(eval))
	if len(recs) == 0 {
		return nil, nil
	}

	threshSec := int64(r.opts.LongConnectionThreshold / time.Second)
	relays := relayTest(eval)
	var findings []core.Finding

	for _, rec := range recs {
		if rec.IP != "" && !rec.IsPublicIP {
			continue
		}
		if relays(rec) || UsesPort(rec.Process, rec.Port) {
			continue
		}
		if isMatchedCI(rec.Process, r.opts.ApprovedPersistentProcesses) {
			continue
		}
		if rec.Domain != "" && matchesDomainList(rec.Domain, r.opts.ApprovedPersistentDomains) {
			continue
		}
		if isApprovedIPOrEndpoint(rec.IP, rec.Domain, rec.Port, r.opts.ApprovedEndpoints) {
			continue
		}

		suspiciousPort := r.portLookup[rec.Port]
		longSession := threshSec > 0 && rec.MaxDurationSeconds >= threshSec
		if !suspiciousPort && !longSession {
			continue
		}

		reason, severity := "long_lived_session", core.RiskHigh
		if suspiciousPort && longSession {
			reason = "long_lived_suspicious_port"
		} else if suspiciousPort {
			reason = "non_standard_c2_or_mining_port"
		} else if rec.Domain != "" {
			severity = core.RiskMedium // many programs keep a connection to a service that they know by name
		}

		destLabel := rec.Domain
		if destLabel == "" {
			destLabel = rec.IP
		}
		workload := rec.Container
		assetType := "container"
		if workload == "" {
			workload = rec.Process
			assetType = "process"
		}
		if workload == "" {
			workload = rec.TargetID
			assetType = "host"
		}

		var title string
		if suspiciousPort {
			title = fmt.Sprintf("Outbound session to suspicious port %s:%d", destLabel, rec.Port)
		} else {
			title = fmt.Sprintf("Persistent outbound session to %s:%d (%ds)", destLabel, rec.Port, rec.MaxDurationSeconds)
		}
		if len(title) > 72 {
			title = title[:72]
		}

		ev := map[string]any{
			"host":                 rec.TargetID,
			"workload":             workload,
			"destination_ip":       rec.IP,
			"domain":               rec.Domain,
			"port":                 rec.Port,
			"proto":                rec.Proto,
			"connection_count":     rec.ConnectionCount,
			"max_duration_seconds": rec.MaxDurationSeconds,
			"reason":               reason,
		}

		f := core.Finding{
			RuleID:   RuleSuspiciousLongConnID,
			Module:   ModuleName,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:  assetType,
				ID:    fmt.Sprintf("%s:%s:%s", rec.TargetID, assetType, workload),
				Name:  workload,
				Host:  rec.TargetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"egress_connections"},
				Detail:  fmt.Sprintf("%s -> %s:%d/%s", workload, destLabel, rec.Port, rec.Proto),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
			Explanation: fmt.Sprintf("Workload %s maintained %d outbound session(s) to %s:%d/%s (max duration %ds, reason: %s).",
				workload, rec.ConnectionCount, destLabel, rec.Port, rec.Proto, rec.MaxDurationSeconds, reason),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s:%d:%s", workload, rec.IP, rec.Domain, rec.Port, reason))
		findings = append(findings, f)
	}

	return core.RankFindings(findings), nil
}

// UnauthorizedExternalEndpointRule (`egress.unauthorized_external_endpoint`) detects outbound traffic
// to known malicious indicators or unapproved external object storage buckets.
type UnauthorizedExternalEndpointRule struct {
	opts          RuleOptions
	maliciousIPs  map[string]bool
	maliciousNets []netip.Prefix
}

// NewUnauthorizedExternalEndpointRule creates the `egress.unauthorized_external_endpoint` Rule plugin.
func NewUnauthorizedExternalEndpointRule(opts RuleOptions) *UnauthorizedExternalEndpointRule {
	norm := normalizeRuleOptions(opts)
	ips := make(map[string]bool)
	var nets []netip.Prefix
	for _, raw := range norm.MaliciousIPs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			if pfx, err := netip.ParsePrefix(trimmed); err == nil {
				nets = append(nets, pfx)
			}
		} else if nip := normalizeIP(trimmed); nip != "" {
			ips[nip] = true
		}
	}
	return &UnauthorizedExternalEndpointRule{
		opts:          norm,
		maliciousIPs:  ips,
		maliciousNets: nets,
	}
}

func (r *UnauthorizedExternalEndpointRule) ID() string     { return RuleUnauthorizedEndpointID }
func (r *UnauthorizedExternalEndpointRule) Module() string { return ModuleName }

func (r *UnauthorizedExternalEndpointRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	recs := RecordsFromFacts(openConnections(eval))
	if len(recs) == 0 {
		return nil, nil
	}

	var findings []core.Finding
	for _, rec := range recs {
		if isApprovedIPOrEndpoint(rec.IP, rec.Domain, rec.Port, r.opts.ApprovedEndpoints) {
			continue
		}
		indicatorKind := ""
		matchedIndicator := ""
		bucketName := ""
		sev := core.RiskHigh

		if r.isMaliciousIP(rec.IP) {
			indicatorKind = "malicious_ip"
			matchedIndicator = rec.IP
			sev = core.RiskCritical
		} else if rec.Domain != "" && matchesDomainList(rec.Domain, r.opts.MaliciousDomains) {
			indicatorKind = "malicious_domain"
			matchedIndicator = rec.Domain
			sev = core.RiskCritical
		} else if bucket, provider, ok := detectObjectStorageBucket(rec.Domain, rec.ObservedEndpoints); ok {
			if !r.isApprovedBucket(bucket, rec.Domain) && !distributionBucketRe.MatchString(provider+"/"+bucket) {
				indicatorKind = "unapproved_object_storage"
				matchedIndicator = firstNonEmptyString(rec.Domain, bucket)
				bucketName = bucket
				if len(r.opts.ApprovedBuckets) == 0 {
					sev = core.RiskLow // nobody has said yet which ones are theirs
				}
			}
		}

		if indicatorKind == "" {
			continue
		}

		workload := firstNonEmptyString(rec.Container, rec.Process, rec.TargetID)
		assetType := "host"
		if rec.Container != "" {
			assetType = "container"
		} else if rec.Process != "" {
			assetType = "process"
		}

		var title string
		if indicatorKind == "unapproved_object_storage" {
			title = fmt.Sprintf("Outbound transfer to unapproved bucket %s", bucketName)
		} else {
			title = fmt.Sprintf("Outbound connection to malicious indicator %s", matchedIndicator)
		}
		if len(title) > 72 {
			title = title[:72]
		}

		ev := map[string]any{
			"host":             rec.TargetID,
			"workload":         workload,
			"destination_ip":   rec.IP,
			"domain":           rec.Domain,
			"port":             rec.Port,
			"proto":            rec.Proto,
			"connection_count": rec.ConnectionCount,
			"indicator_kind":   indicatorKind,
			"indicator":        matchedIndicator,
		}
		if bucketName != "" {
			ev["bucket"] = bucketName
		}

		f := core.Finding{
			RuleID:   RuleUnauthorizedEndpointID,
			Module:   ModuleName,
			Title:    title,
			Severity: sev,
			Impact:   core.ImpactDataExposure,
			Asset: core.Asset{
				Type:  assetType,
				ID:    fmt.Sprintf("%s:%s:%s", rec.TargetID, assetType, workload),
				Name:  workload,
				Host:  rec.TargetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"egress_connections"},
				Detail:  fmt.Sprintf("%s -> %s:%d", workload, matchedIndicator, rec.Port),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
			Explanation: fmt.Sprintf("Workload %s initiated %d outbound connection(s) to %s (%s).",
				workload, rec.ConnectionCount, matchedIndicator, indicatorKind),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		seed := fmt.Sprintf("%s:%s:%s", workload, indicatorKind, matchedIndicator)
		if indicatorKind == "malicious_domain" && rec.IP != "" {
			seed += ":" + rec.IP // the fix refuses addresses, and a name can have many
		}
		f.EnsureFingerprint(seed)
		findings = append(findings, f)
	}

	return core.RankFindings(findings), nil
}

func (r *UnauthorizedExternalEndpointRule) isMaliciousIP(ipStr string) bool {
	if ipStr == "" {
		return false
	}
	if r.maliciousIPs[ipStr] {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	for _, pfx := range r.maliciousNets {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (r *UnauthorizedExternalEndpointRule) isApprovedBucket(bucket, domain string) bool {
	bLower := strings.ToLower(strings.TrimSpace(bucket))
	dLower := strings.ToLower(strings.TrimSpace(domain))
	for _, approved := range r.opts.ApprovedBuckets {
		a := strings.ToLower(strings.TrimSpace(approved))
		if a == "" {
			continue
		}
		if a == bLower || a == dLower || strings.HasPrefix(dLower, a+".") {
			return true
		}
	}
	for _, ep := range r.opts.ApprovedEndpoints {
		a := strings.ToLower(strings.TrimSpace(ep))
		if a != "" && (a == dLower || a == bLower) {
			return true
		}
	}
	return false
}

// distributionBucketRe matches the buckets from which servers get their updates, container images and releases. Anybody
// can take a free name that looks like one of them, so that only whole names count, with nothing but the region open.
var distributionBucketRe = regexp.MustCompile(`^(?:` +
	`cloudflare_r2/docker-images-prod\.6aa30f8b08e16409b46e0173d6de2f56|` +
	`aws_s3/(?:(?:prod-registry-k8s-io|amazonlinux-2-repos|aws-ssm|patch-baseline-snapshot)-` + awsRegion + `|` +
	`prod-` + awsRegion + `-starport-layer-bucket|al2023-repos-` + awsRegion + `-de612dc2|` +
	`github-cloud|github-production-(?:release-asset-2e65be|repository-file-5c1aeb|repository-image-32fea6))|` +
	`gcs/artifacts\.k8s-artifacts-prod\.appspot\.com|` +
	`azure_blob/productionresultssa1?[0-9])$`)

const awsRegion = `(?:us|eu|ap|sa|ca|me|af|il|mx)-(?:gov-)?(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-[1-9]`

// detectObjectStorageBucket identifies external S3, R2, GCS, Azure Blob, DO Spaces, and B2 buckets.
func detectObjectStorageBucket(domain string, observedEndpoints []string) (bucket, provider string, ok bool) {
	candidates := make([]string, 0, 1+len(observedEndpoints))
	if domain != "" {
		candidates = append(candidates, domain)
	}
	candidates = append(candidates, observedEndpoints...)

	for _, cand := range candidates {
		c := strings.ToLower(strings.TrimSpace(cand))
		if c == "" {
			continue
		}
		hostPart := c
		pathBucket := ""
		if slash := strings.IndexByte(c, '/'); slash > 0 {
			hostPart = c[:slash]
			pathBucket = strings.Trim(c[slash+1:], "/")
			if nextSlash := strings.IndexByte(pathBucket, '/'); nextSlash > 0 {
				pathBucket = pathBucket[:nextSlash]
			}
		}

		// AWS S3 virtual-hosted: <bucket>.s3.amazonaws.com or <bucket>.s3.<region>.amazonaws.com or <bucket>.s3-<region>.amazonaws.com
		if idx := strings.Index(hostPart, ".s3."); idx > 0 && strings.HasSuffix(hostPart, ".amazonaws.com") {
			return hostPart[:idx], "aws_s3", true
		}
		if idx := strings.Index(hostPart, ".s3-"); idx > 0 && strings.HasSuffix(hostPart, ".amazonaws.com") {
			return hostPart[:idx], "aws_s3", true
		}
		// AWS S3 path-style: s3.amazonaws.com/<bucket> or s3.<region>.amazonaws.com/<bucket>
		if (hostPart == "s3.amazonaws.com" || (strings.HasPrefix(hostPart, "s3.") && strings.HasSuffix(hostPart, ".amazonaws.com"))) && pathBucket != "" {
			return pathBucket, "aws_s3", true
		}
		// Cloudflare R2: <id>.r2.cloudflarestorage.com[/<bucket>]
		if strings.HasSuffix(hostPart, ".r2.cloudflarestorage.com") {
			if pathBucket != "" {
				return pathBucket, "cloudflare_r2", true
			}
			return strings.TrimSuffix(hostPart, ".r2.cloudflarestorage.com"), "cloudflare_r2", true
		}
		// Google Cloud Storage: <bucket>.storage.googleapis.com or storage.googleapis.com/<bucket>
		if strings.HasSuffix(hostPart, ".storage.googleapis.com") {
			return strings.TrimSuffix(hostPart, ".storage.googleapis.com"), "gcs", true
		}
		if hostPart == "storage.googleapis.com" && pathBucket != "" {
			return pathBucket, "gcs", true
		}
		// Azure Blob Storage: <account>.blob.core.windows.net
		if strings.HasSuffix(hostPart, ".blob.core.windows.net") {
			return strings.TrimSuffix(hostPart, ".blob.core.windows.net"), "azure_blob", true
		}
		// DigitalOcean Spaces: <bucket>.<region>.digitaloceanspaces.com
		if strings.HasSuffix(hostPart, ".digitaloceanspaces.com") {
			parts := strings.Split(hostPart, ".")
			if len(parts) >= 4 {
				return parts[0], "do_spaces", true
			}
		}
		// Backblaze B2 S3-compatible: <bucket>.s3.<region>.backblazeb2.com
		if idx := strings.Index(hostPart, ".s3."); idx > 0 && strings.HasSuffix(hostPart, ".backblazeb2.com") {
			return hostPart[:idx], "backblaze_b2", true
		}
	}
	return "", "", false
}

// NewlyRegisteredDomainRule (`egress.newly_registered_domain`) queries RDAP/WHOIS for observed domains
// registered less than MaxAgeDays (default 30d) ago.
// This detector is STRICTLY DISABLED BY DEFAULT.
type NewlyRegisteredDomainRule struct {
	opts NewlyRegisteredDomainOptions
}

// NewNewlyRegisteredDomainRule creates the opt-in `egress.newly_registered_domain` Rule plugin.
func NewNewlyRegisteredDomainRule(opts NewlyRegisteredDomainOptions) *NewlyRegisteredDomainRule {
	if opts.MaxAgeDays <= 0 {
		opts.MaxAgeDays = 30
	}
	if strings.TrimSpace(opts.RDAPBaseURL) == "" {
		opts.RDAPBaseURL = "https://rdap.org"
	}
	return &NewlyRegisteredDomainRule{opts: opts}
}

func (r *NewlyRegisteredDomainRule) ID() string     { return RuleNewlyRegisteredDomainID }
func (r *NewlyRegisteredDomainRule) Module() string { return ModuleName }

// Enabled reports whether the operator explicitly enabled external RDAP/WHOIS domain-age queries.
func (r *NewlyRegisteredDomainRule) Enabled() bool {
	return r != nil && r.opts.Enabled
}

func (r *NewlyRegisteredDomainRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	// Strictly disabled by default: perform zero network or WHOIS calls unless explicitly enabled.
	if r == nil || !r.opts.Enabled {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type domainTarget struct {
		targetID string
		domain   string
		regDom   string
	}
	workloads := make(map[string][]string)
	var candidates []domainTarget

	collectDomain := func(targetID, rawDom string, users ...string) {
		dom := normalizeDomain(rawDom)
		if dom == "" || isInternalOrLocalDomain(dom) {
			return
		}
		regDom := registrableDomain(dom)
		if regDom == "" || matchesDomainList(dom, r.opts.SkipDomains) || isWellKnownEstablishedDomain(regDom) {
			return
		}
		key := targetID + ":" + regDom
		names, seen := workloads[key]
		if !seen {
			candidates = append(candidates, domainTarget{targetID: targetID, domain: dom, regDom: regDom})
		}
		for _, u := range users {
			if u != "" {
				names = appendUnique(names, u)
			}
		}
		workloads[key] = names
	}

	for _, cf := range eval.FactsOfKind(FactEgressConnection) {
		collectDomain(cf.TargetID, strVal(cf.Data["domain"]), firstNonEmptyString(strVal(cf.Data["container"]), strVal(cf.Data["process"])))
	}
	for _, df := range eval.FactsOfKind(FactEgressDNS) {
		collectDomain(df.TargetID, strVal(df.Data["domain"]), strSlice(df.Data["containers"])...)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].targetID != candidates[j].targetID {
			return candidates[i].targetID < candidates[j].targetID
		}
		return candidates[i].regDom < candidates[j].regDom
	})

	ageCache := make(map[string]*time.Time)
	var findings []core.Finding

	for _, cand := range candidates {
		regTime, cached := ageCache[cand.regDom]
		if !cached {
			ts, err := r.lookupRegistrationDate(ctx, cand.regDom)
			if err == nil && !ts.IsZero() {
				tCopy := ts.UTC()
				regTime = &tCopy
			}
			ageCache[cand.regDom] = regTime
		}
		if regTime == nil {
			continue
		}

		age := eval.Now.Sub(*regTime)
		if age < 0 {
			age = 0
		}
		ageDays := int(age / (24 * time.Hour))
		if age >= time.Duration(r.opts.MaxAgeDays)*24*time.Hour {
			continue
		}

		title := fmt.Sprintf("Outbound traffic to newly registered domain %s (%dd)", cand.domain, ageDays)
		if len(title) > 72 {
			title = fmt.Sprintf("Newly registered domain %s (%dd)", cand.regDom, ageDays)
		}
		if len(title) > 72 {
			title = title[:72]
		}

		ev := map[string]any{
			"host":               cand.targetID,
			"domain":             cand.domain,
			"registrable_domain": cand.regDom,
			"registered_at":      regTime.Format(time.RFC3339),
			"domain_age_days":    ageDays,
			"threshold_days":     r.opts.MaxAgeDays,
		}
		if names := workloads[cand.targetID+":"+cand.regDom]; len(names) > 0 {
			sort.Strings(names)
			ev["workloads"] = names
		}

		f := core.Finding{
			RuleID:   RuleNewlyRegisteredDomainID,
			Module:   ModuleName,
			Title:    title,
			Severity: core.RiskHigh,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:  "host",
				ID:    fmt.Sprintf("%s:dns:%s", cand.targetID, cand.regDom),
				Name:  cand.targetID,
				Host:  cand.targetID,
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:   core.ReachInternalOnly,
				Sources: []string{"egress_dns", "rdap"},
				Detail:  fmt.Sprintf("%s registered %dd ago", cand.regDom, ageDays),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
			Explanation: fmt.Sprintf("Host %s resolved or connected to %s, registered %d day(s) ago (%s).",
				cand.targetID, cand.domain, ageDays, regTime.Format("2006-01-02")),
			Status:      core.StatusNew,
			FirstSeenAt: eval.Now,
			LastSeenAt:  eval.Now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(cand.regDom)
		findings = append(findings, f)
	}

	return core.RankFindings(findings), nil
}

type rdapDomainResponse struct {
	Events []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
}

func (r *NewlyRegisteredDomainRule) lookupRegistrationDate(ctx context.Context, regDomain string) (time.Time, error) {
	client := r.opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(r.opts.RDAPBaseURL), "/")
	if base != "" {
		endpoint := base + "/domain/" + url.PathEscape(regDomain)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err == nil {
			req.Header.Set("Accept", "application/rdap+json, application/json")
			resp, err := client.Do(req)
			if err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var parsed rdapDomainResponse
					if err := json.Unmarshal(body, &parsed); err == nil {
						for _, ev := range parsed.Events {
							act := strings.ToLower(strings.TrimSpace(ev.EventAction))
							if act == "registration" {
								if ts, ok := parseLogTimestamp(ev.EventDate, time.Time{}); ok && !ts.IsZero() {
									return ts, nil
								}
							}
						}
					}
				}
			}
		}
	}

	if r.opts.WHOISFetcher != nil {
		rawWHOIS, err := r.opts.WHOISFetcher(ctx, regDomain)
		if err == nil {
			if ts, ok := ParseWHOISRegistrationDate(rawWHOIS); ok {
				return ts, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("egress: registration date unavailable for %s", regDomain)
}

// ParseWHOISRegistrationDate extracts a domain creation timestamp from raw WHOIS text.
func ParseWHOISRegistrationDate(raw string) (time.Time, bool) {
	prefixes := []string{
		"creation date:",
		"created:",
		"created on:",
		"registered on:",
		"registration time:",
		"domain create date:",
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		for _, pfx := range prefixes {
			if strings.HasPrefix(lower, pfx) {
				val := strings.TrimSpace(trimmed[len(pfx):])
				if ts, ok := parseLogTimestamp(val, time.Time{}); ok && !ts.IsZero() {
					return ts, true
				}
				for _, layout := range []string{"2006-01-02 15:04:05", "02-Jan-2006"} {
					if t, err := time.Parse(layout, val); err == nil {
						return t.UTC(), true
					}
				}
			}
		}
	}
	return time.Time{}, false
}

func isInfraContainer(name string, infraList []string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, inf := range infraList {
		cand := strings.ToLower(strings.TrimSpace(inf))
		if cand != "" && (lower == cand || strings.HasPrefix(lower, cand+"-") || strings.HasPrefix(lower, cand+"_")) {
			return true
		}
	}
	return false
}

const maxBareIPRequestPaths = 10

// bareIPDownloadPaths returns the script and binary file names that proxy logs recorded as the first
// path segment of requests to the record's IP. Other segments are not returned: they can hold tokens.
func bareIPDownloadPaths(rec DestinationRecord) []string {
	var out []string
	for _, ep := range rec.ObservedEndpoints {
		host, seg, ok := strings.Cut(ep, "/")
		if !ok || seg == "" || normalizeIP(host) != rec.IP || !isDownloadPath(seg) {
			continue
		}
		out = appendUnique(out, core.SanitizeUntrustedText(seg, 64))
		if len(out) >= maxBareIPRequestPaths {
			break
		}
	}
	sort.Strings(out)
	return out
}

// downloadExtensions are file types fetched by droppers: scripts, executables and per-architecture bot builds.
var downloadExtensions = map[string]bool{
	"sh": true, "bash": true, "py": true, "pl": true, "ps1": true,
	"elf": true, "bin": true, "exe": true, "so": true, "jar": true,
	"x86": true, "x86_64": true, "i686": true, "arm": true, "arm5": true, "arm6": true, "arm7": true,
	"aarch64": true, "mips": true, "mipsel": true,
}

func isDownloadPath(seg string) bool {
	seg = strings.ToLower(seg)
	dot := strings.LastIndexByte(seg, '.')
	return dot > 0 && downloadExtensions[seg[dot+1:]]
}

func isMatchedCI(val string, list []string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "" {
		return false
	}
	for _, item := range list {
		if v == strings.ToLower(strings.TrimSpace(item)) {
			return true
		}
	}
	return false
}

func matchesDomainList(domain string, patterns []string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	for _, pat := range patterns {
		p := strings.TrimPrefix(normalizeDomain(pat), "*.")
		if p == "" {
			continue
		}
		if d == p || strings.HasSuffix(d, "."+p) {
			return true
		}
	}
	return false
}

func isApprovedIPOrEndpoint(ip, domain string, port int, approved []string) bool {
	for _, raw := range approved {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if h, p, ok := splitHostPortSpec(item); ok {
			if p == port && (h == ip || (domain != "" && matchesDomainList(domain, []string{h}))) {
				return true
			}
			continue
		}
		if item == ip || (domain != "" && matchesDomainList(domain, []string{item})) {
			return true
		}
	}
	return false
}

func isInternalOrLocalDomain(dom string) bool {
	for _, suf := range []string{".local", ".internal", ".lan", ".corp", ".home.arpa", ".docker", ".svc.cluster.local"} {
		if strings.HasSuffix(dom, suf) {
			return true
		}
	}
	return !strings.Contains(dom, ".")
}

func registrableDomain(dom string) string {
	parts := strings.Split(normalizeDomain(dom), ".")
	if len(parts) < 2 {
		return ""
	}
	// Handle common 2-level public suffixes like co.uk, com.au, org.uk.
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "gov.uk": true,
		"com.au": true, "net.au": true, "co.jp": true, "com.br": true,
	}
	tail2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevel[tail2] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + tail2
	}
	return tail2
}

func isWellKnownEstablishedDomain(regDom string) bool {
	established := map[string]bool{
		"debian.org": true, "ubuntu.com": true, "alpinelinux.org": true, "rockylinux.org": true, "fedoraproject.org": true,
		"docker.io": true, "docker.com": true, "github.com": true, "githubusercontent.com": true,
		"cloudflare.com": true, "cloudflarestorage.com": true, "amazonaws.com": true, "googleapis.com": true,
		"windows.net": true, "digitaloceanspaces.com": true, "backblazeb2.com": true,
		"stripe.com": true, "twilio.com": true, "linear.app": true,
		"slack.com": true, "discord.com": true, "golang.org": true, "npmjs.org": true, "pypi.org": true,
	}
	return established[regDom]
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
