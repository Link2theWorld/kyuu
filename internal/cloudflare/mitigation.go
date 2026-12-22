package cloudflare

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// TemplateVirtualPatchID is the deterministic remediation template identifier for Module 1 P1 temporary mitigations.
const TemplateVirtualPatchID = "NDAY-03/temporary-virtual-patch"

// MitigationProfile selects deterministic virtual-patch rule patterns for unpatched N-day services.
type MitigationProfile string

const (
	ProfilePathTraversal      MitigationProfile = "path_traversal"
	ProfileDotfileAndDebug    MitigationProfile = "dotfile_and_debug"
	ProfilePayloadInjection   MitigationProfile = "payload_injection"
	ProfileEndpointAllowlist  MitigationProfile = "endpoint_cidr_allowlist"
	ProfileCombinedNdayShield MitigationProfile = "combined_nday_shield"
	ProfileAntiARTEXShield    MitigationProfile = "anti_artex_shield"
)

// MitigationOptions configures temporary virtual-patch draft generation for a Finding.
type MitigationOptions struct {
	Profile             MitigationProfile
	Hostname            string
	BlockedPathPrefixes []string
	BlockedMethods      []string
	AllowedSourceCIDRs  []string
	CloudflareAction    string // defaults to "managed_challenge"
	Ledger              *security.Ledger
	Actor               string
}

// MitigationSpec provides explicit deterministic inputs for virtual-patch template generation.
type MitigationSpec struct {
	FindingID           string
	CVE                 string
	Service             string
	Hostname            string
	Profile             MitigationProfile
	BlockedPathPrefixes []string
	BlockedMethods      []string
	AllowedSourceCIDRs  []string
	CloudflareAction    string
}

// MitigationDraft holds human-reviewable Caddy, Nginx, and Cloudflare WAF expression drafts.
// Drafts are strictly advisory and are never automatically applied to reverse proxies or Cloudflare.
type MitigationDraft struct {
	FindingID               string            `json:"finding_id"`
	TemplateID              string            `json:"template_id"`
	CVE                     string            `json:"cve,omitempty"`
	Service                 string            `json:"service"`
	Hostname                string            `json:"hostname,omitempty"`
	Profile                 MitigationProfile `json:"profile"`
	HumanReviewRequired     bool              `json:"human_review_required"`
	AutoApplied             bool              `json:"auto_applied"`
	RecommendedWAFAction    string            `json:"recommended_waf_action"`
	CaddySnippet            string            `json:"caddy_snippet"`
	NginxSnippet            string            `json:"nginx_snippet"`
	CloudflareWAFExpression string            `json:"cloudflare_waf_expression"`
	Notes                   string            `json:"notes"`
}

var (
	safeHostRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	safeCVEIDRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)
	safePathRe   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,120}$`)
	safeMethodRe = regexp.MustCompile(`^[A-Z]{3,12}$`)
	safeIdentRe  = regexp.MustCompile(`[^a-z0-9_]`)
)

// GenerateMitigationDraft derives a deterministic temporary mitigation draft from a Module 1 N-day Finding.
func GenerateMitigationDraft(finding core.Finding, opts MitigationOptions) (MitigationDraft, error) {
	cve := ""
	svc := strings.TrimSpace(finding.Asset.Name)
	if finding.Vuln != nil {
		if finding.Vuln.CVE != "" {
			cve = finding.Vuln.CVE
		} else if finding.Vuln.ID != "" {
			cve = finding.Vuln.ID
		}
		if svc == "" {
			svc = finding.Vuln.Package
		}
	}
	if cve == "" {
		cve = cfStrVal(finding.Evidence["cve"])
	}
	if svc == "" {
		svc = cfStrVal(finding.Evidence["package"])
	}
	if svc == "" {
		svc = "service"
	}

	host := strings.TrimSpace(opts.Hostname)
	if host == "" {
		cand := strings.TrimSpace(cfStrVal(finding.Evidence["hostname"]))
		if strings.Contains(cand, ".") {
			host = cand
		}
	}

	profile := opts.Profile
	if profile == "" {
		profile = inferProfileFromFinding(finding, opts.AllowedSourceCIDRs, opts.BlockedPathPrefixes)
	}

	spec := MitigationSpec{
		FindingID:           finding.ShortID(),
		CVE:                 cve,
		Service:             svc,
		Hostname:            host,
		Profile:             profile,
		BlockedPathPrefixes: opts.BlockedPathPrefixes,
		BlockedMethods:      opts.BlockedMethods,
		AllowedSourceCIDRs:  opts.AllowedSourceCIDRs,
		CloudflareAction:    opts.CloudflareAction,
	}

	draft, err := GenerateMitigationFromSpec(spec)
	if err != nil {
		return MitigationDraft{}, err
	}

	if opts.Ledger != nil {
		actor := strings.TrimSpace(opts.Actor)
		if actor == "" {
			actor = "operator"
		}
		target := finding.Asset.Host
		if target == "" {
			target = firstCFString(draft.Hostname, draft.Service)
		}
		details := map[string]string{
			"finding_id": draft.FindingID,
			"cve":        draft.CVE,
			"service":    draft.Service,
			"profile":    string(draft.Profile),
			"waf_action": draft.RecommendedWAFAction,
			"targets":    "caddy,nginx,cloudflare_waf",
		}
		if _, err := opts.Ledger.Append("cloudflare.mitigation.draft", actor, target, details); err != nil {
			return MitigationDraft{}, fmt.Errorf("cloudflare: append mitigation draft to ledger: %w", err)
		}
	}

	return draft, nil
}

func inferProfileFromFinding(f core.Finding, cidrs, paths []string) MitigationProfile {
	if len(cidrs) > 0 {
		return ProfileEndpointAllowlist
	}
	lowerTitle := strings.ToLower(f.Title + " " + f.Explanation)
	switch {
	case strings.Contains(lowerTitle, "traversal") || strings.Contains(lowerTitle, "directory"):
		return ProfilePathTraversal
	case strings.Contains(lowerTitle, "jndi") || strings.Contains(lowerTitle, "header") || strings.Contains(lowerTitle, "injection"):
		return ProfilePayloadInjection
	case strings.Contains(lowerTitle, "actuator") || strings.Contains(lowerTitle, "debug") || strings.Contains(lowerTitle, ".git"):
		return ProfileDotfileAndDebug
	case len(paths) > 0:
		return ProfileCombinedNdayShield
	default:
		return ProfileCombinedNdayShield
	}
}

// GenerateMitigationFromSpec renders deterministic Caddy, Nginx, and Cloudflare WAF virtual-patch snippets.
func GenerateMitigationFromSpec(spec MitigationSpec) (MitigationDraft, error) {
	service := sanitizeCleanLabel(spec.Service, "service")
	findingID := sanitizeCleanLabel(spec.FindingID, "nday")

	cve := strings.TrimSpace(spec.CVE)
	if cve != "" && !safeCVEIDRe.MatchString(cve) {
		return MitigationDraft{}, fmt.Errorf("cloudflare: invalid CVE identifier %q", cve)
	}

	hostname := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(spec.Hostname), "."))
	if hostname != "" && !safeHostRe.MatchString(hostname) {
		return MitigationDraft{}, fmt.Errorf("cloudflare: invalid mitigation hostname %q", spec.Hostname)
	}

	paths, err := validateBlockedPaths(spec.BlockedPathPrefixes, spec.Profile)
	if err != nil {
		return MitigationDraft{}, err
	}
	methods, err := validateHTTPMethods(spec.BlockedMethods)
	if err != nil {
		return MitigationDraft{}, err
	}
	cidrs, err := validateSourceCIDRs(spec.AllowedSourceCIDRs)
	if err != nil {
		return MitigationDraft{}, err
	}
	if spec.Profile == ProfileEndpointAllowlist && len(cidrs) == 0 {
		return MitigationDraft{}, errors.New("cloudflare: endpoint_cidr_allowlist profile requires at least one valid CIDR")
	}

	wafAction := strings.ToLower(strings.TrimSpace(spec.CloudflareAction))
	if wafAction == "" {
		wafAction = string(WAFActionManagedChallenge)
	}
	if wafAction != string(WAFActionManagedChallenge) && wafAction != string(WAFActionBlock) {
		return MitigationDraft{}, fmt.Errorf("cloudflare: unsupported recommended WAF action %q", spec.CloudflareAction)
	}

	profile := spec.Profile
	if profile == "" {
		profile = ProfileCombinedNdayShield
	}

	matcherTag := "kyuu_mitigate_" + safeIdentRe.ReplaceAllString(strings.ToLower(firstCFString(cve, findingID)), "_")
	headerLabel := service
	if cve != "" {
		headerLabel = service + " (" + cve + ")"
	}

	caddyOut := renderCaddyMitigation(matcherTag, headerLabel, profile, paths, methods, cidrs)
	nginxOut := renderNginxMitigation(headerLabel, profile, paths, methods, cidrs)
	cfExpr := renderCloudflareWAFExpression(hostname, profile, paths, methods, cidrs)

	note := fmt.Sprintf("Temporary virtual-patch draft for %s. Review before applying and upgrade package for permanent fix.", headerLabel)

	return MitigationDraft{
		FindingID:               findingID,
		TemplateID:              TemplateVirtualPatchID,
		CVE:                     cve,
		Service:                 service,
		Hostname:                hostname,
		Profile:                 profile,
		HumanReviewRequired:     true,
		AutoApplied:             false,
		RecommendedWAFAction:    wafAction,
		CaddySnippet:            caddyOut,
		NginxSnippet:            nginxOut,
		CloudflareWAFExpression: cfExpr,
		Notes:                   note,
	}, nil
}

func validateBlockedPaths(raw []string, profile MitigationProfile) ([]string, error) {
	var out []string
	for _, p := range raw {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if !safePathRe.MatchString(trimmed) {
			return nil, fmt.Errorf("cloudflare: invalid blocked path prefix %q", p)
		}
		out = appendCFUnique(out, trimmed)
	}
	if len(out) == 0 && profile == ProfileAntiARTEXShield {
		out = DefaultAntiARTEXReconPaths()
	} else if len(out) == 0 && (profile == ProfileDotfileAndDebug || profile == ProfileCombinedNdayShield) {
		out = []string{"/.env", "/.git", "/actuator", "/debug"}
	}
	sort.Strings(out)
	return out, nil
}

func validateHTTPMethods(raw []string) ([]string, error) {
	var out []string
	for _, m := range raw {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if upper == "" {
			continue
		}
		if !safeMethodRe.MatchString(upper) {
			return nil, fmt.Errorf("cloudflare: invalid HTTP method %q", m)
		}
		out = appendCFUnique(out, upper)
	}
	sort.Strings(out)
	return out, nil
}

func validateSourceCIDRs(raw []string) ([]string, error) {
	var out []string
	for _, c := range raw {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			pfx, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("cloudflare: invalid source CIDR %q: %w", c, err)
			}
			out = appendCFUnique(out, pfx.String())
		} else {
			addr, err := netip.ParseAddr(trimmed)
			if err != nil {
				return nil, fmt.Errorf("cloudflare: invalid source IP %q: %w", c, err)
			}
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			out = appendCFUnique(out, netip.PrefixFrom(addr, bits).String())
		}
	}
	sort.Strings(out)
	return out, nil
}

func renderCaddyMitigation(matcherTag, headerLabel string, profile MitigationProfile, paths, methods, cidrs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# KYUU temporary virtual-patch draft for %s (human review required)\n", headerLabel)

	if profile == ProfileEndpointAllowlist && len(cidrs) > 0 {
		targetPaths := "/admin* /api/admin*"
		if len(paths) > 0 {
			var wild []string
			for _, p := range paths {
				wild = append(wild, strings.TrimRight(p, "/")+"*")
			}
			targetPaths = strings.Join(wild, " ")
		}
		fmt.Fprintf(&b, "@%s {\n", matcherTag)
		fmt.Fprintf(&b, "    path %s\n", targetPaths)
		fmt.Fprintf(&b, "    not remote_ip %s\n", strings.Join(cidrs, " "))
		b.WriteString("}\n")
		fmt.Fprintf(&b, "respond @%s 403\n", matcherTag)
		return b.String()
	}

	idx := 0
	emitBlock := func(lines ...string) {
		idx++
		tag := fmt.Sprintf("%s_%d", matcherTag, idx)
		fmt.Fprintf(&b, "@%s {\n", tag)
		for _, l := range lines {
			fmt.Fprintf(&b, "    %s\n", l)
		}
		b.WriteString("}\n")
		fmt.Fprintf(&b, "respond @%s 403\n", tag)
	}

	if profile == ProfilePathTraversal || profile == ProfileCombinedNdayShield {
		emitBlock(`path_regexp traversal (?i)(\.\./|%2e%2e|%252e)`)
	}
	if len(paths) > 0 && (profile == ProfileDotfileAndDebug || profile == ProfileCombinedNdayShield || len(paths) > 0) {
		var wild []string
		for _, p := range paths {
			wild = append(wild, strings.TrimRight(p, "/")+"*")
		}
		emitBlock("path " + strings.Join(wild, " "))
	}
	if profile == ProfilePayloadInjection || profile == ProfileCombinedNdayShield {
		emitBlock(`header_regexp exploit_hdr (?i)(\$\{jndi:|\(\)\s*\{)`)
	}
	if profile == ProfileAntiARTEXShield {
		emitBlock("expression `header({'X-Forwarded-Host': ['*']}) || header({'X-Original-URL': ['*']}) || header({'X-Rewrite-URL': ['*']})`")
	}
	if len(methods) > 0 {
		emitBlock("method " + strings.Join(methods, " "))
	}
	return b.String()
}

func renderNginxMitigation(headerLabel string, profile MitigationProfile, paths, methods, cidrs []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# KYUU temporary virtual-patch draft for %s (human review required)\n", headerLabel)

	if profile == ProfileEndpointAllowlist && len(cidrs) > 0 {
		loc := "/admin/"
		if len(paths) > 0 {
			loc = paths[0]
		}
		fmt.Fprintf(&b, "location ^~ %s {\n", loc)
		for _, c := range cidrs {
			fmt.Fprintf(&b, "    allow %s;\n", c)
		}
		b.WriteString("    deny all;\n")
		b.WriteString("}\n")
		return b.String()
	}

	if profile == ProfilePathTraversal || profile == ProfileCombinedNdayShield {
		b.WriteString("if ($request_uri ~* \"(\\.\\./|%2e%2e|%252e)\") {\n")
		b.WriteString("    return 403;\n")
		b.WriteString("}\n")
	}
	if profile == ProfilePayloadInjection || profile == ProfileCombinedNdayShield {
		b.WriteString("if ($http_user_agent ~* \"(\\$\\{jndi:|\\(\\)\\s*\\{)\") {\n")
		b.WriteString("    return 403;\n")
		b.WriteString("}\n")
	}
	if profile == ProfileAntiARTEXShield {
		for _, hdr := range []string{"$http_x_original_url", "$http_x_rewrite_url", "$http_x_forwarded_host"} {
			fmt.Fprintf(&b, "if (%s != \"\") {\n    return 403;\n}\n", hdr)
		}
	}
	if len(methods) > 0 {
		fmt.Fprintf(&b, "if ($request_method ~ ^(%s)$) {\n", strings.Join(methods, "|"))
		b.WriteString("    return 405;\n")
		b.WriteString("}\n")
	}
	for _, p := range paths {
		fmt.Fprintf(&b, "location ^~ %s {\n", p)
		b.WriteString("    return 403;\n")
		b.WriteString("}\n")
	}
	return b.String()
}

func renderCloudflareWAFExpression(hostname string, profile MitigationProfile, paths, methods, cidrs []string) string {
	var clauses []string

	if profile == ProfileEndpointAllowlist && len(cidrs) > 0 {
		var pathChecks []string
		targetPaths := paths
		if len(targetPaths) == 0 {
			targetPaths = []string{"/admin"}
		}
		for _, p := range targetPaths {
			pathChecks = append(pathChecks, fmt.Sprintf(`starts_with(http.request.uri.path, "%s")`, p))
		}
		clauses = append(clauses, fmt.Sprintf("((%s) and not ip.src in {%s})",
			strings.Join(pathChecks, " or "), strings.Join(cidrs, " ")))
	} else {
		if profile == ProfilePathTraversal || profile == ProfileCombinedNdayShield {
			// The path and query without transformation:
			// https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/raw.http.request.uri/
			clauses = append(clauses, `http.request.uri.path contains ".."`, `lower(raw.http.request.uri) contains "%2e%2e"`)
		}
		if profile == ProfilePayloadInjection || profile == ProfileCombinedNdayShield {
			clauses = append(clauses, `lower(http.user_agent) contains "${jndi:"`, `lower(raw.http.request.uri) contains "${jndi:"`)
		}
		if profile == ProfileAntiARTEXShield {
			clauses = append(clauses,
				`any(lower(http.request.headers.names[*])[*] == "x-forwarded-host")`,
				`any(lower(http.request.headers.names[*])[*] == "x-original-url")`,
				`any(lower(http.request.headers.names[*])[*] == "x-rewrite-url")`,
			)
		}
		for _, p := range paths {
			clauses = append(clauses, fmt.Sprintf(`starts_with(http.request.uri.path, "%s")`, p))
		}
		if len(methods) > 0 {
			quoted := make([]string, 0, len(methods))
			for _, m := range methods {
				quoted = append(quoted, `"`+m+`"`)
			}
			clauses = append(clauses, fmt.Sprintf(`http.request.method in {%s}`, strings.Join(quoted, " ")))
		}
	}

	if len(clauses) == 0 {
		clauses = []string{`http.request.uri.path contains ".."`}
	}

	coreExpr := "(" + strings.Join(clauses, " or ") + ")"
	if hostname != "" {
		return fmt.Sprintf(`(http.host eq "%s" and %s)`, hostname, coreExpr)
	}
	return coreExpr
}

// VirtualPatchTemplate adapts GenerateMitigationDraft into a `core.RemediationTemplate` plugin.
type VirtualPatchTemplate struct{}

// NewVirtualPatchTemplate returns the deterministic `NDAY-03/temporary-virtual-patch` template plugin.
func NewVirtualPatchTemplate() VirtualPatchTemplate {
	return VirtualPatchTemplate{}
}

func (VirtualPatchTemplate) ID() string { return TemplateVirtualPatchID }

func (VirtualPatchTemplate) Render(finding core.Finding, params map[string]string) (core.RemediationPlan, error) {
	opts := MitigationOptions{
		Hostname:         params["hostname"],
		CloudflareAction: params["waf_action"],
	}
	if rawPaths := strings.TrimSpace(params["blocked_paths"]); rawPaths != "" {
		opts.BlockedPathPrefixes = strings.Split(rawPaths, ",")
	}
	draft, err := GenerateMitigationDraft(finding, opts)
	if err != nil {
		return core.RemediationPlan{}, err
	}
	return core.RemediationPlan{
		TemplateID: TemplateVirtualPatchID,
		Params: map[string]string{
			"service":        draft.Service,
			"cve":            draft.CVE,
			"waf_expression": draft.CloudflareWAFExpression,
			"waf_action":     draft.RecommendedWAFAction,
		},
		Commands: []string{
			"# Cloudflare WAF custom rule expression (" + draft.RecommendedWAFAction + "): " + draft.CloudflareWAFExpression,
		},
		Notes: draft.Notes,
	}, nil
}

func sanitizeCleanLabel(raw, fallback string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func firstCFString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
