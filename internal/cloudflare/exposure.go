package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// Canonical Cloudflare collector and Fact.Kind identifiers.
const (
	CollectorID                = "cloudflare.exposure"
	FactCloudflareDNSRecord    = "cloudflare.dns_record"
	FactCloudflareZoneSecurity = "cloudflare.zone_security"
	DefaultAPIBaseURL          = "https://api.cloudflare.com/client/v4"
)

var (
	// ErrVaultRequired indicates a nil Vault when resolving Cloudflare API credentials.
	ErrVaultRequired = errors.New("cloudflare: encrypted vault is required to resolve API token")
	// ErrTokenRefRequired indicates a missing Vault key reference.
	ErrTokenRefRequired = errors.New("cloudflare: token vault reference is required")
	// ErrInlineSecretRejected guards against raw plaintext tokens passed instead of Vault key names.
	ErrInlineSecretRejected = errors.New("cloudflare: raw API token prohibited in config; provide a vault key reference")
)

var safeVaultRefRe = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)

// validateVaultRef ensures ref is a Vault key identifier rather than an inline bearer token or secret.
func validateVaultRef(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", ErrTokenRefRequired
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "bearer ") || strings.Contains(trimmed, "-----BEGIN ") {
		return "", ErrInlineSecretRejected
	}
	// Cloudflare API tokens are typically 40-char mixed-case/alphanumeric strings without structural delimiters,
	// or explicit secret patterns caught by core.ValidateEvidence.
	if err := core.ValidateEvidence(map[string]any{"ref_check": trimmed}); err != nil {
		return "", ErrInlineSecretRejected
	}
	if !safeVaultRefRe.MatchString(trimmed) {
		return "", ErrInlineSecretRejected
	}
	return trimmed, nil
}

// ExposureConfig configures the read-only Cloudflare DNS, SSL/TLS, and WAF collector.
type ExposureConfig struct {
	BaseURL               string
	ReadOnlyTokenVaultRef string
	ZoneIDs               []string // optional explicit zone IDs; if empty, active zones are listed via GET /zones
	HTTPClient            *http.Client
}

// ExposureCollector inspects Cloudflare DNS records, orange-cloud proxy status, SSL/TLS mode,
// and WAF posture using a read-only Vault-resolved API token.
type ExposureCollector struct {
	cfg   ExposureConfig
	vault *security.Vault
	now   func() time.Time
}

// NewExposureCollector creates a read-only Cloudflare exposure collector.
func NewExposureCollector(cfg ExposureConfig, vault *security.Vault) (*ExposureCollector, error) {
	if vault == nil {
		return nil, ErrVaultRequired
	}
	ref, err := validateVaultRef(cfg.ReadOnlyTokenVaultRef)
	if err != nil {
		return nil, err
	}
	cfg.ReadOnlyTokenVaultRef = ref
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = DefaultAPIBaseURL
	}
	return &ExposureCollector{
		cfg:   cfg,
		vault: vault,
	}, nil
}

func (c *ExposureCollector) ID() string { return CollectorID }

// Collect executes strictly read-only GET queries against the Cloudflare v4 API and emits
// `cloudflare.dns_record` and `cloudflare.zone_security` facts.
func (c *ExposureCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil || c.vault == nil {
		return nil, ErrVaultRequired
	}
	token, err := c.vault.Get(c.cfg.ReadOnlyTokenVaultRef)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: resolve read-only token ref %q: %w", c.cfg.ReadOnlyTokenVaultRef, err)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("cloudflare: empty read-only token in vault")
	}

	collectedAt := time.Now().UTC()
	if c.now != nil {
		collectedAt = c.now().UTC()
	}

	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "cloudflare"
	}

	zones, err := c.fetchZones(ctx, token)
	if err != nil {
		return nil, err
	}

	var facts []core.Fact
	for _, z := range zones {
		records, err := c.fetchDNSRecords(ctx, token, z.ID)
		if err != nil {
			return nil, err
		}
		logins, loginsRead := c.fetchAccessApps(ctx, token, z)
		for _, rec := range records {
			recType := strings.ToUpper(strings.TrimSpace(rec.Type))
			targetVal := strings.TrimSpace(rec.Content)
			// Redact TXT record payloads so verification secrets or tokens never enter facts.
			if recType == "TXT" {
				targetVal = "[TXT_OMITTED]"
			}
			originExposed := (recType == "A" || recType == "AAAA") && !rec.Proxied
			data := map[string]any{
				"zone_id":           z.ID,
				"zone_name":         z.Name,
				"record_id":         rec.ID,
				"name":              strings.ToLower(strings.TrimSpace(rec.Name)),
				"record_type":       recType,
				"target":            targetVal,
				"proxied":           rec.Proxied,
				"proxiable":         rec.Proxiable,
				"ttl":               rec.TTL,
				"origin_ip_exposed": originExposed,
			}
			if loginsRead {
				data["access_protected"] = rec.Proxied && asksForLogin(logins, rec.Name)
			}
			key := fmt.Sprintf("%s:%s:%s:%s", z.ID, recType, strings.ToLower(strings.TrimSpace(rec.Name)), rec.ID)
			f := core.NewFact(c.ID(), targetID, FactCloudflareDNSRecord, key, data)
			f.CollectedAt = collectedAt
			facts = append(facts, f)
		}

		secFact, err := c.fetchZoneSecurityFact(ctx, token, targetID, z, collectedAt)
		if err != nil {
			return nil, err
		}
		facts = append(facts, secFact)
	}

	return facts, nil
}

type cfEnvelope[T any] struct {
	Success    bool          `json:"success"`
	Result     T             `json:"result"`
	Errors     []cfAPIError  `json:"errors"`
	ResultInfo *cfResultInfo `json:"result_info,omitempty"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	TotalPages int `json:"total_pages"`
	Cursors    struct {
		After string `json:"after"`
	} `json:"cursors"`
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
	Plan struct {
		Name     string `json:"name"`
		LegacyID string `json:"legacy_id"`
	} `json:"plan"`
}

// cfAccessApp is an application of Cloudflare Access, which asks for a login in front of its names.
type cfAccessApp struct {
	Type              string   `json:"type"`
	Domain            string   `json:"domain"`
	SelfHostedDomains []string `json:"self_hosted_domains"`
	Destinations      []struct {
		URI string `json:"uri"`
	} `json:"destinations"`
	Policies []struct {
		Decision string                       `json:"decision"`
		Include  []map[string]json.RawMessage `json:"include"`
	} `json:"policies"`
}

type cfDNSRecord struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Content   string `json:"content"`
	Proxied   bool   `json:"proxied"`
	Proxiable bool   `json:"proxiable"`
	TTL       int    `json:"ttl"`
}

type cfSettingValue struct {
	ID    string `json:"id"`
	Value any    `json:"value"`
}

type cfRuleset struct {
	ID    string `json:"id"`
	Phase string `json:"phase"`
	Rules []struct {
		ID         string `json:"id"`
		Action     string `json:"action"`
		Expression string `json:"expression"`
		Enabled    *bool  `json:"enabled"`
	} `json:"rules"`
}

func (c *ExposureCollector) httpClient() *http.Client {
	if c.cfg.HTTPClient != nil {
		return c.cfg.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *ExposureCollector) getJSON(ctx context.Context, token, relPath string, out any) (int, error) {
	base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	endpoint := base + relPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: GET %s failed: %w", relPath, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	_ = resp.Body.Close()
	if readErr != nil {
		return resp.StatusCode, fmt.Errorf("cloudflare: read response %s: %w", relPath, readErr)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return resp.StatusCode, fmt.Errorf("cloudflare: authentication failed on %s (HTTP %d)", relPath, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("cloudflare: unexpected HTTP %d on %s", resp.StatusCode, relPath)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return resp.StatusCode, fmt.Errorf("cloudflare: decode JSON from %s: %w", relPath, err)
		}
	}
	return resp.StatusCode, nil
}

func (c *ExposureCollector) fetchZones(ctx context.Context, token string) ([]cfZone, error) {
	if len(c.cfg.ZoneIDs) > 0 {
		zones := make([]cfZone, 0, len(c.cfg.ZoneIDs))
		for _, zid := range c.cfg.ZoneIDs {
			cleanID := strings.TrimSpace(zid)
			if cleanID == "" {
				continue
			}
			var env cfEnvelope[cfZone]
			status, err := c.getJSON(ctx, token, "/zones/"+url.PathEscape(cleanID), &env)
			if err != nil {
				return nil, err
			}
			if status == http.StatusNotFound || !env.Success {
				return nil, fmt.Errorf("cloudflare: zone %q unavailable", cleanID)
			}
			zones = append(zones, env.Result)
		}
		return zones, nil
	}

	var zones []cfZone
	page := 1
	for {
		var env cfEnvelope[[]cfZone]
		rel := fmt.Sprintf("/zones?status=active&per_page=50&page=%d", page)
		_, err := c.getJSON(ctx, token, rel, &env)
		if err != nil {
			return nil, err
		}
		if !env.Success {
			return nil, errors.New("cloudflare: list zones returned success=false")
		}
		zones = append(zones, env.Result...)
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
		page++
	}
	return zones, nil
}

func (c *ExposureCollector) fetchDNSRecords(ctx context.Context, token, zoneID string) ([]cfDNSRecord, error) {
	var records []cfDNSRecord
	page := 1
	for {
		var env cfEnvelope[[]cfDNSRecord]
		rel := fmt.Sprintf("/zones/%s/dns_records?per_page=100&page=%d", url.PathEscape(zoneID), page)
		_, err := c.getJSON(ctx, token, rel, &env)
		if err != nil {
			return nil, err
		}
		if !env.Success {
			return nil, fmt.Errorf("cloudflare: list dns_records for zone %s returned success=false", zoneID)
		}
		records = append(records, env.Result...)
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
		page++
	}
	return records, nil
}

// fetchAccessApps returns the applications of Cloudflare Access. ok is false when the token may not read them.
func (c *ExposureCollector) fetchAccessApps(ctx context.Context, token string, z cfZone) (apps []cfAccessApp, ok bool) {
	for _, owner := range []string{"/accounts/" + url.PathEscape(z.Account.ID), "/zones/" + url.PathEscape(z.ID)} {
		for page := 1; ; page++ {
			var env cfEnvelope[[]cfAccessApp]
			status, err := c.getJSON(ctx, token, fmt.Sprintf("%s/access/apps?per_page=100&page=%d", owner, page), &env)
			if err != nil || status != http.StatusOK || !env.Success {
				break
			}
			apps = append(apps, env.Result...)
			if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
				return apps, true
			}
		}
	}
	return nil, false
}

// asksForLogin says whether one of the applications stands in front of every page of a name.
func asksForLogin(apps []cfAccessApp, name string) bool {
	labels := func(host string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(host)), ".", "/")
	}
	for _, a := range apps {
		if !slices.Contains([]string{"self_hosted", "ssh", "vnc", "rdp"}, a.Type) || a.letsEveryoneIn() {
			continue
		}
		covers := append([]string{a.Domain}, a.SelfHostedDomains...)
		for _, d := range a.Destinations {
			covers = append(covers, d.URI)
		}
		for _, c := range covers {
			host, page, _ := strings.Cut(c, "/")
			// A * stands for letters of one label.
			if ok, _ := path.Match(labels(host), labels(name)); ok && (page == "" || page == "*") {
				return true
			}
		}
	}
	return false
}

func (a cfAccessApp) letsEveryoneIn() bool {
	for _, p := range a.Policies {
		for _, who := range p.Include {
			if _, everyone := who["everyone"]; everyone && p.Decision == "bypass" {
				return true
			}
		}
	}
	return false
}

func (c *ExposureCollector) fetchZoneSecurityFact(ctx context.Context, token, targetID string, z cfZone, collectedAt time.Time) (core.Fact, error) {
	sslMode := "unknown"
	var sslEnv cfEnvelope[cfSettingValue]
	if status, err := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/settings/ssl", url.PathEscape(z.ID)), &sslEnv); err != nil {
		return core.Fact{}, err
	} else if status == http.StatusOK && sslEnv.Success {
		if s, ok := sslEnv.Result.Value.(string); ok && s != "" {
			sslMode = strings.ToLower(strings.TrimSpace(s))
		}
	}

	alwaysHTTPS, httpsRead := false, false
	var httpsEnv cfEnvelope[cfSettingValue]
	if status, err := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/settings/always_use_https", url.PathEscape(z.ID)), &httpsEnv); err == nil && status == http.StatusOK && httpsEnv.Success {
		if s, ok := httpsEnv.Result.Value.(string); ok {
			alwaysHTTPS, httpsRead = strings.EqualFold(strings.TrimSpace(s), "on"), true
		}
	}

	secLevel := "unknown"
	var secEnv cfEnvelope[cfSettingValue]
	if status, err := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/settings/security_level", url.PathEscape(z.ID)), &secEnv); err == nil && status == http.StatusOK && secEnv.Success {
		if s, ok := secEnv.Result.Value.(string); ok && s != "" {
			secLevel = strings.ToLower(strings.TrimSpace(s))
		}
	}

	managedEnabled := false
	managedActiveRules := 0
	var managedEnv cfEnvelope[cfRuleset]
	status, managedErr := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/rulesets/phases/http_request_firewall_managed/entrypoint", url.PathEscape(z.ID)), &managedEnv)
	if managedErr == nil && status == http.StatusOK && managedEnv.Success {
		for _, r := range managedEnv.Result.Rules {
			if r.Enabled == nil || *r.Enabled {
				managedActiveRules++
			}
		}
		managedEnabled = managedActiveRules > 0 || managedEnv.Result.ID != ""
	}

	customActiveRules := 0
	var customEnv cfEnvelope[cfRuleset]
	status, customErr := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/rulesets/phases/http_request_firewall_custom/entrypoint", url.PathEscape(z.ID)), &customEnv)
	if customErr == nil && status == http.StatusOK && customEnv.Success {
		for _, r := range customEnv.Result.Rules {
			if r.Enabled == nil || *r.Enabled {
				customActiveRules++
			}
		}
	}

	legacyWAF := false
	var wafSettingEnv cfEnvelope[cfSettingValue]
	if status, err := c.getJSON(ctx, token, fmt.Sprintf("/zones/%s/settings/waf", url.PathEscape(z.ID)), &wafSettingEnv); err == nil && status == http.StatusOK && wafSettingEnv.Success {
		if s, ok := wafSettingEnv.Result.Value.(string); ok {
			legacyWAF = strings.EqualFold(strings.TrimSpace(s), "on")
		}
	}

	wafEnabled := managedEnabled || customActiveRules > 0 || legacyWAF
	data := map[string]any{
		"zone_id":               z.ID,
		"zone_name":             z.Name,
		"ssl_mode":              sslMode,
		"security_level":        secLevel,
		"custom_waf_rule_count": customActiveRules,
	}
	// What the token may not read is left out, as it is not known to be off.
	if httpsRead {
		data["always_use_https"] = alwaysHTTPS
	}
	if managedErr == nil {
		data["managed_ruleset_enabled"] = managedEnabled
	}
	if wafEnabled || (managedErr == nil && customErr == nil) {
		data["waf_enabled"] = wafEnabled
	}
	if plan := core.SanitizeUntrustedText(firstCFString(z.Plan.Name, z.Plan.LegacyID), 48); plan != "" {
		data["zone_plan"] = plan
	}
	f := core.NewFact(c.ID(), targetID, FactCloudflareZoneSecurity, z.ID, data)
	f.CollectedAt = collectedAt
	return f, nil
}

// OriginExposure distinguishes Cloudflare-proxied edge reachability from direct origin IP exposure.
type OriginExposure struct {
	CloudflareProxied       bool     `json:"cloudflare_proxied"`
	OriginIPDirectlyExposed bool     `json:"origin_ip_directly_exposed"`
	OriginIPLeakedInDNS     bool     `json:"origin_ip_leaked_in_dns"`
	WAFBypassable           bool     `json:"waf_bypassable"`
	WAFEnabled              bool     `json:"waf_enabled"`
	SSLMode                 string   `json:"ssl_mode,omitempty"`
	ProxiedRecords          []string `json:"proxied_records,omitempty"`
	UnproxiedRecords        []string `json:"unproxied_records,omitempty"`
}

// IsCloudflareProxyPort reports whether port is proxied by Cloudflare's standard HTTP/HTTPS edge network.
func IsCloudflareProxyPort(port int) bool {
	switch port {
	case 80, 443, 2052, 2053, 2082, 2083, 2086, 2087, 2095, 2096, 8080, 8443, 8880:
		return true
	default:
		return false
	}
}

// EnrichReachability augments a host/socket Reachability classification with Cloudflare DNS and WAF facts,
// distinguishing Cloudflare-proxied services from direct origin IP exposure.
func EnrichReachability(publicIP string, port int, base core.Reachability, facts []core.Fact) core.Reachability {
	reach, _ := EnrichReachabilityForHost(publicIP, "", port, base, facts)
	return reach
}

// EnrichReachabilityForHost classifies both Reachability and structured OriginExposure for `(publicIP, hostname, port)`.
func EnrichReachabilityForHost(publicIP, hostname string, port int, base core.Reachability, facts []core.Fact) (core.Reachability, OriginExposure) {
	cleanIP := strings.TrimSpace(publicIP)
	cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))

	zoneSec := make(map[string]core.Fact)
	for _, f := range facts {
		if f.Kind == FactCloudflareZoneSecurity {
			zid := strings.TrimSpace(cfStrVal(f.Data["zone_id"]))
			if zid != "" {
				zoneSec[zid] = f
			}
		}
	}

	var proxiedRecs []string
	var unproxiedRecs []string
	var allUnproxiedForIP []string
	matchedZones := make(map[string]bool)

	for _, f := range facts {
		if f.Kind != FactCloudflareDNSRecord {
			continue
		}
		recType := strings.ToUpper(strings.TrimSpace(cfStrVal(f.Data["record_type"])))
		recName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cfStrVal(f.Data["name"])), "."))
		target := strings.TrimSpace(cfStrVal(f.Data["target"]))
		proxied, _ := cfBoolVal(f.Data["proxied"])
		zid := strings.TrimSpace(cfStrVal(f.Data["zone_id"]))

		ipMatches := cleanIP != "" && (recType == "A" || recType == "AAAA") && target == cleanIP
		hostMatches := cleanHost != "" && recName == cleanHost

		if ipMatches && !proxied {
			allUnproxiedForIP = appendCFUnique(allUnproxiedForIP, recName)
		}

		if !ipMatches && !hostMatches {
			continue
		}
		if zid != "" {
			matchedZones[zid] = true
		}
		if proxied {
			proxiedRecs = appendCFUnique(proxiedRecs, recName)
		} else {
			unproxiedRecs = appendCFUnique(unproxiedRecs, recName)
		}
	}

	sort.Strings(proxiedRecs)
	sort.Strings(unproxiedRecs)
	sort.Strings(allUnproxiedForIP)

	wafEnabled := false
	sslMode := ""
	for zid := range matchedZones {
		if sf, ok := zoneSec[zid]; ok {
			if w, _ := cfBoolVal(sf.Data["waf_enabled"]); w {
				wafEnabled = true
			}
			if m := strings.TrimSpace(cfStrVal(sf.Data["ssl_mode"])); m != "" && sslMode == "" {
				sslMode = m
			}
		}
	}

	exp := OriginExposure{
		OriginIPLeakedInDNS: len(allUnproxiedForIP) > 0 || len(unproxiedRecs) > 0,
		WAFEnabled:          wafEnabled,
		SSLMode:             sslMode,
		ProxiedRecords:      proxiedRecs,
		UnproxiedRecords:    allUnproxiedForIP,
	}
	if len(exp.UnproxiedRecords) == 0 {
		exp.UnproxiedRecords = unproxiedRecs
	}

	enriched := core.Reachability{
		Level:    base.Level,
		Verified: base.Verified,
		Sources:  append([]string(nil), base.Sources...),
		Detail:   base.Detail,
	}

	if len(proxiedRecs) == 0 && len(unproxiedRecs) == 0 && len(allUnproxiedForIP) == 0 {
		exp.OriginIPDirectlyExposed = base.IsPublic()
		return enriched, exp
	}

	isHTTPPort := IsCloudflareProxyPort(port)

	// Case 1: Service port is proxied by Cloudflare orange-cloud DNS record(s).
	if len(proxiedRecs) > 0 && isHTTPPort {
		exp.CloudflareProxied = true
		enriched.Sources = appendCFUnique(enriched.Sources, "cloudflare_proxied")

		if base.IsPublic() {
			// Origin port is ALSO directly reachable on publicIP without Cloudflare IP filtering.
			exp.OriginIPDirectlyExposed = true
			exp.WAFBypassable = true
			enriched.Sources = appendCFUnique(enriched.Sources, "origin_ip_exposed")
			if exp.OriginIPLeakedInDNS {
				enriched.Sources = appendCFUnique(enriched.Sources, "cloudflare_dns_leak")
			}
			enriched.Detail = "Cloudflare-proxied DNS; origin IP directly reachable (WAF bypassable)"
			return enriched, exp
		}

		// Direct origin IP is blocked/local (e.g. Cloudflare Tunnel or Cloudflare CIDR firewall allowlist),
		// so public traffic reaches the service exclusively through Cloudflare's edge proxy.
		exp.OriginIPDirectlyExposed = false
		exp.WAFBypassable = false
		if base.Level != core.ReachInstalledNotRunning {
			enriched.Level = core.ReachPublicInferred
		}
		if exp.OriginIPLeakedInDNS {
			enriched.Sources = appendCFUnique(enriched.Sources, "cloudflare_dns_leak")
			enriched.Detail = "reachable via Cloudflare proxy; origin IP disclosed in unproxied DNS"
		} else {
			enriched.Detail = "reachable via Cloudflare proxy (origin IP shielded)"
		}
		return enriched, exp
	}

	// Case 2: Non-HTTP port (e.g. 22, 5432, 6379) or grey-cloud DNS-only record.
	exp.CloudflareProxied = false
	if len(unproxiedRecs) > 0 {
		enriched.Sources = appendCFUnique(enriched.Sources, "cloudflare_dns_only")
	} else if exp.OriginIPLeakedInDNS {
		enriched.Sources = appendCFUnique(enriched.Sources, "cloudflare_dns_leak")
	}

	if base.IsPublic() {
		exp.OriginIPDirectlyExposed = true
		enriched.Sources = appendCFUnique(enriched.Sources, "origin_ip_exposed")
		if len(proxiedRecs) > 0 && !isHTTPPort {
			enriched.Detail = fmt.Sprintf("port %d directly exposed on origin IP (not covered by Cloudflare HTTP proxy)", port)
		} else if len(unproxiedRecs) > 0 {
			enriched.Detail = "unproxied DNS record points directly to origin IP"
		}
	}

	return enriched, exp
}

func appendCFUnique(slice []string, item string) []string {
	if item == "" {
		return slice
	}
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func cfStrVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func cfBoolVal(v any) (bool, bool) {
	if b, ok := v.(bool); ok {
		return b, true
	}
	return false, false
}
