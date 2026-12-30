package cloudflare

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Additional WAF actions, phases, backends, and approver identifiers for autonomous defense.
const (
	WAFActionJSChallenge WAFAction = "js_challenge"
	WAFActionLog         WAFAction = "log"
	// WAFActionDecoy answers a client from the decoy site of LocalWAFConfig.Decoy. Only nginx and Caddy beside KYUU can.
	WAFActionDecoy     WAFAction = "decoy"
	WAFActionRateLimit WAFAction = "rate_limit"

	WAFPhaseCustom    = "http_request_firewall_custom"
	WAFPhaseRateLimit = "http_ratelimit"

	WAFBackendCloudflare = "cloudflare"
	WAFBackendLocalNginx = "local_nginx"
	WAFBackendLocalCaddy = "local_caddy"
	WAFBackendAuto       = "auto"

	// AutoDefenseApproverID is the policy-governed approver identity used when auto-awakened KYUU applies WAF rules.
	AutoDefenseApproverID = "kyuu:auto-defense"

	// DefaultAutoWAFTTL is the default automatic expiry duration for autonomously authored WAF rules (24h).
	DefaultAutoWAFTTL = 24 * time.Hour

	maxCloudflareExprBytes = 4096
	maxWAFListEntries      = 32
	maxWAFPatternBytes     = 128
)

var (
	// ErrInvalidWAFRuleSpec reports a malformed, overly broad, or unsafe WAF rule specification.
	ErrInvalidWAFRuleSpec = errors.New("cloudflare: invalid WAF rule specification")
	// ErrWAFAntiLockoutBlocked reports a WAF rule rejected by anti-lockout guards.
	ErrWAFAntiLockoutBlocked = errors.New("cloudflare: WAF rule blocked by anti-lockout safety guard")

	safeHeaderNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	safeRuleIDRe     = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	safePatternRe    = regexp.MustCompile(`^[A-Za-z0-9 .,_:/?=&%+~@#()\[\]{}!*^$-]{1,128}$`)

	defaultProtectedWAFPaths = []string{
		"/_kyuu/",
		"/relay/",
		"/canary/", // decoys of v0.7.1 and before
		"/api/v1/traps/callback",
		"/healthz",
	}

	wafMandatoryProtectedCIDRs = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// IPv4-embedded/mapped IPv6 prefixes that could act as umbrella bypasses over IPv4 space
	// (valid >= /96 IPv4-mapped addresses are unmapped to IPv4 before checking this list).
	wafIPv4EmbeddedV6CIDRs = []netip.Prefix{
		netip.MustParsePrefix("::ffff:0:0/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("::/96"),
	}

	wafPrivateAndCGNATCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}

	validCloudflareRatePeriods = map[int]bool{
		10:   true,
		60:   true,
		120:  true,
		300:  true,
		600:  true,
		3600: true,
	}

	// Essential HTTP/client/proxy headers that must never be blocked purely by presence
	// via HeaderExists (anti-lockout guard against matching all normal web traffic).
	forbiddenHeaderExists = map[string]bool{
		"host":                      true,
		"user-agent":                true,
		"accept":                    true,
		"accept-encoding":           true,
		"accept-language":           true,
		"content-type":              true,
		"content-length":            true,
		"authorization":             true,
		"cookie":                    true,
		"connection":                true,
		"cache-control":             true,
		"pragma":                    true,
		"origin":                    true,
		"referer":                   true,
		"upgrade-insecure-requests": true,
		"sec-fetch-site":            true,
		"sec-fetch-mode":            true,
		"sec-fetch-dest":            true,
		"sec-ch-ua":                 true,
		"sec-ch-ua-mobile":          true,
		"sec-ch-ua-platform":        true,
		"transfer-encoding":         true,
		"x-forwarded-for":           true,
		"x-forwarded-proto":         true,
		"x-real-ip":                 true,
		"true-client-ip":            true,
		"cf-connecting-ip":          true,
		"cf-ray":                    true,
		"cf-ipcountry":              true,
		"cf-visitor":                true,
	}

	// What ordinary browsers send to open a page, in lower case.
	browserAgents = []string{
		"mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/149.0.0.0 safari/537.36 edg/149.0.0.0",
		"mozilla/5.0 (linux; android 10; k) applewebkit/537.36 (khtml, like gecko) chrome/149.0.0.0 mobile safari/537.36",
		"mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/26.0 safari/605.1.15",
		"mozilla/5.0 (iphone; cpu iphone os 18_6 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/26.0 mobile/15e148 safari/604.1",
		"mozilla/5.0 (x11; linux x86_64; rv:146.0) gecko/20100101 firefox/146.0",
	}
	browserHeaders = map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		"accept-encoding":           "gzip, deflate, br, zstd",
		"accept-language":           "en-us,en;q=0.9",
		"connection":                "keep-alive",
		"priority":                  "u=0, i",
		"sec-fetch-dest":            "document",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-site":            "none",
		"sec-fetch-user":            "?1",
		"upgrade-insecure-requests": "1",
	}
)

// NormalizeWAFBackend maps backend aliases ("nginx" -> "local_nginx", "caddy" -> "local_caddy") to canonical names.
func NormalizeWAFBackend(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", WAFBackendAuto:
		return WAFBackendAuto, nil
	case WAFBackendCloudflare, "cf":
		return WAFBackendCloudflare, nil
	case WAFBackendLocalNginx, "nginx":
		return WAFBackendLocalNginx, nil
	case WAFBackendLocalCaddy, "caddy":
		return WAFBackendLocalCaddy, nil
	default:
		return "", fmt.Errorf("%w: unsupported WAF backend %q (want cloudflare, local_nginx, local_caddy, or auto)", ErrInvalidWAFRuleSpec, raw)
	}
}

// WAFRulePredicate defines strictly typed, injection-safe match criteria compiled deterministically
// into Cloudflare Wirefilter expressions or local Nginx/Caddy reverse-proxy WAF snippets.
type WAFRulePredicate struct {
	SourceIPs         []string          `json:"source_ips,omitempty"`
	SourceCIDRs       []string          `json:"source_cidrs,omitempty"`
	Hostnames         []string          `json:"hostnames,omitempty"`
	PathPrefixes      []string          `json:"path_prefixes,omitempty"`
	PathContains      []string          `json:"path_contains,omitempty"`
	Methods           []string          `json:"methods,omitempty"`
	UserAgentContains []string          `json:"user_agent_contains,omitempty"`
	HeaderMatches     map[string]string `json:"header_matches,omitempty"`
	HeaderExists      []string          `json:"header_exists,omitempty"`
	ExcludeCIDRs      []string          `json:"exclude_cidrs,omitempty"`
	ExcludePaths      []string          `json:"exclude_paths,omitempty"`

	// Behavior matches on request behavior instead of a source address (cloudflare.waf.behavior_rules).
	Behavior *WAFBehaviorPredicate `json:"behavior,omitempty"`
	// Crowd matches one page that many networks attack together. The rule has one method and no other condition.
	Crowd *WAFCrowdPredicate `json:"crowd,omitempty"`
}

// WAFRateLimitSpec configures per-source rate limiting (Cloudflare http_ratelimit or local proxy throttling).
type WAFRateLimitSpec struct {
	RequestsPerPeriod        int      `json:"requests_per_period"`
	PeriodSeconds            int      `json:"period_seconds"`
	MitigationTimeoutSeconds int      `json:"mitigation_timeout_seconds,omitempty"`
	Characteristics          []string `json:"characteristics,omitempty"`
}

// WAFRuleSpec specifies creating or modifying (when RuleID is set) a time-bounded WAF rule.
type WAFRuleSpec struct {
	Backend   string            `json:"backend,omitempty"`
	ZoneID    string            `json:"zone_id,omitempty"`
	TargetID  string            `json:"target_id,omitempty"`
	RuleID    string            `json:"rule_id,omitempty"`
	Name      string            `json:"name,omitempty"`
	Action    WAFAction         `json:"action,omitempty"`
	Predicate WAFRulePredicate  `json:"predicate"`
	RateLimit *WAFRateLimitSpec `json:"rate_limit,omitempty"`
	TTL       time.Duration     `json:"ttl,omitempty"`
	DryRun    bool              `json:"dry_run,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	AnomalyID string            `json:"anomaly_id,omitempty"`
	Actor     string            `json:"actor,omitempty"`
	// Decoy is where the decoy site of WAFActionDecoy listens. LocalWAFDriver sets it.
	Decoy string `json:"-"`
}

// WAFRuleGuard carries immutable anti-lockout constraints applied during WAF rule validation and compilation.
type WAFRuleGuard struct {
	ProtectedCIDRs      []netip.Prefix
	HostIPs             []netip.Addr
	ProtectedPaths      []string
	MaxTTL              time.Duration
	AllowPrivateSources bool
}

// WAFLiveRule represents an active WAF rule inspected from Cloudflare or a local Nginx/Caddy drop-in directory.
type WAFLiveRule struct {
	RuleID      string            `json:"rule_id"`
	RulesetID   string            `json:"ruleset_id,omitempty"`
	ZoneID      string            `json:"zone_id,omitempty"`
	TargetID    string            `json:"target_id,omitempty"`
	Phase       string            `json:"phase,omitempty"`
	Backend     string            `json:"backend"`
	Action      WAFAction         `json:"action"`
	Expression  string            `json:"expression"`
	Description string            `json:"description,omitempty"`
	Enabled     bool              `json:"enabled"`
	KYUUManaged bool              `json:"kyuu_managed"`
	RequestID   string            `json:"request_id,omitempty"`
	ExpiresAt   *time.Time        `json:"expires_at,omitempty"`
	RateLimit   *WAFRateLimitSpec `json:"rate_limit,omitempty"`
}

// WAFRulePreview holds the validated, compiled representation of a WAFRuleSpec without mutating any backend.
type WAFRulePreview struct {
	Valid        bool      `json:"valid"`
	Backend      string    `json:"backend"`
	Phase        string    `json:"phase"`
	Action       WAFAction `json:"action"`
	Expression   string    `json:"expression"`
	NginxSnippet string    `json:"nginx_snippet,omitempty"`
	CaddySnippet string    `json:"caddy_snippet,omitempty"`
	TTL          string    `json:"ttl"`
	GuardNotes   []string  `json:"guard_notes,omitempty"`
	Warnings     []string  `json:"warnings,omitempty"`
}

// ValidateWAFRuleSpec validates and normalizes spec against anti-lockout guards and syntax constraints.
func ValidateWAFRuleSpec(spec WAFRuleSpec, guard WAFRuleGuard) (WAFRuleSpec, []string, error) {
	backend, err := NormalizeWAFBackend(spec.Backend)
	if err != nil {
		return WAFRuleSpec{}, nil, err
	}
	spec.Backend = backend

	if rid := strings.TrimSpace(spec.RuleID); rid != "" {
		if !safeRuleIDRe.MatchString(rid) {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid rule_id %q", ErrInvalidWAFRuleSpec, spec.RuleID)
		}
		spec.RuleID = rid
	}

	action := WAFAction(strings.ToLower(strings.TrimSpace(string(spec.Action))))
	if action == "" {
		if spec.RateLimit != nil {
			action = WAFActionManagedChallenge
		} else {
			action = DefaultWAFAction
		}
	}
	switch action {
	case WAFActionManagedChallenge, WAFActionJSChallenge, WAFActionBlock, WAFActionLog, WAFActionRateLimit, WAFActionDecoy:
	default:
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: unsupported WAF action %q", ErrInvalidWAFRuleSpec, spec.Action)
	}
	spec.Action = action
	if action == WAFActionDecoy && (backend == WAFBackendCloudflare || spec.RateLimit != nil) {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: only nginx or Caddy beside KYUU can send a client to the decoy site", ErrInvalidWAFRuleSpec)
	}

	// Validate rate-limit parameters when action is rate_limit or RateLimit is provided.
	if spec.Action == WAFActionRateLimit && spec.RateLimit == nil && spec.Predicate.Crowd == nil {
		spec.RateLimit = &WAFRateLimitSpec{
			RequestsPerPeriod:        60,
			PeriodSeconds:            60,
			MitigationTimeoutSeconds: 600,
			Characteristics:          []string{"ip.src"},
		}
	}
	if spec.RateLimit != nil {
		rl := *spec.RateLimit
		if rl.RequestsPerPeriod < 1 || rl.RequestsPerPeriod > 100000 {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: rate_limit.requests_per_period must be 1..100000", ErrInvalidWAFRuleSpec)
		}
		if rl.PeriodSeconds <= 0 {
			rl.PeriodSeconds = 60
		}
		if !validCloudflareRatePeriods[rl.PeriodSeconds] {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: rate_limit.period_seconds %d must be one of 10, 60, 120, 300, 600, 3600", ErrInvalidWAFRuleSpec, rl.PeriodSeconds)
		}
		if rl.MitigationTimeoutSeconds <= 0 {
			rl.MitigationTimeoutSeconds = 600
		}
		if rl.MitigationTimeoutSeconds < 10 || rl.MitigationTimeoutSeconds > 86400 {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: rate_limit.mitigation_timeout_seconds must be 10..86400", ErrInvalidWAFRuleSpec)
		}
		if len(rl.Characteristics) == 0 {
			rl.Characteristics = []string{"ip.src"}
		} else {
			for i, ch := range rl.Characteristics {
				c := strings.TrimSpace(ch)
				switch c {
				case "ip.src", "cf.colo.id", "http.request.headers[\"x-forwarded-for\"]":
					rl.Characteristics[i] = c
				default:
					return WAFRuleSpec{}, nil, fmt.Errorf("%w: unsupported rate_limit characteristic %q", ErrInvalidWAFRuleSpec, ch)
				}
			}
		}
		spec.RateLimit = &rl
	}

	// TTL validation (mandatory ceiling <= 168h).
	maxTTL := guard.MaxTTL
	if maxTTL <= 0 || maxTTL > DefaultWAFTTL {
		maxTTL = DefaultWAFTTL
	}
	if spec.TTL <= 0 {
		spec.TTL = DefaultAutoWAFTTL
		if spec.Predicate.Crowd != nil {
			spec.TTL = DefaultCrowdTTL
		}
		if spec.TTL > maxTTL {
			spec.TTL = maxTTL
		}
	}
	if spec.TTL > maxTTL {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: ttl %s exceeds maximum ceiling %s", ErrInvalidWAFRuleSpec, spec.TTL, maxTTL)
	}

	allowPrivate := guard.AllowPrivateSources
	if spec.Backend == WAFBackendCloudflare {
		allowPrivate = false
	}

	var guardNotes []string
	pred := WAFRulePredicate{}

	// Normalize & anti-lockout validate SourceIPs + SourceCIDRs.
	rawSources := append(append([]string(nil), spec.Predicate.SourceIPs...), spec.Predicate.SourceCIDRs...)
	if len(rawSources) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: at most %d source IP/CIDR entries permitted", ErrInvalidWAFRuleSpec, maxWAFListEntries)
	}
	var srcPrefixes []netip.Prefix
	for _, raw := range rawSources {
		p, err := core.ParseAddrOrPrefix(raw)
		if err != nil {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid source %q: %v", ErrInvalidWAFRuleSpec, raw, err)
		}
		if err := checkWAFSourcePrefixAllowed(p, guard, allowPrivate); err != nil {
			return WAFRuleSpec{}, nil, err
		}
		srcPrefixes = append(srcPrefixes, p)
		pred.SourceCIDRs = appendCFUnique(pred.SourceCIDRs, formatPrefixCompact(p))
	}
	sort.Strings(pred.SourceCIDRs)

	// Hostnames.
	if len(spec.Predicate.Hostnames) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many hostnames", ErrInvalidWAFRuleSpec)
	}
	for _, rawHost := range spec.Predicate.Hostnames {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
		if h == "" {
			continue
		}
		if !safeHostRe.MatchString(h) {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid hostname %q", ErrInvalidWAFRuleSpec, rawHost)
		}
		pred.Hostnames = appendCFUnique(pred.Hostnames, h)
	}
	sort.Strings(pred.Hostnames)

	// Protected paths (never allow blocking KYUU callback/health routes).
	protectedPaths := append([]string(nil), defaultProtectedWAFPaths...)
	for _, pp := range guard.ProtectedPaths {
		if cleaned := strings.TrimSpace(pp); cleaned != "" && strings.HasPrefix(cleaned, "/") {
			protectedPaths = appendCFUnique(protectedPaths, cleaned)
		}
	}

	// PathPrefixes.
	if len(spec.Predicate.PathPrefixes) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many path_prefixes", ErrInvalidWAFRuleSpec)
	}
	for _, rawPath := range spec.Predicate.PathPrefixes {
		p := strings.TrimSpace(rawPath)
		if p == "" {
			continue
		}
		if !safePathRe.MatchString(p) || strings.Contains(p, "//") {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid path prefix %q", ErrInvalidWAFRuleSpec, rawPath)
		}
		if isRootOnlyPath(p) {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: root path prefix %q is a catch-all; omit path_prefixes to scope by IP, UA, header, or rate_limit", ErrWAFAntiLockoutBlocked, p)
		}
		for _, prot := range protectedPaths {
			if pathsConflict(p, prot) {
				return WAFRuleSpec{}, nil, fmt.Errorf("%w: path prefix %q overlaps protected path %q", ErrWAFAntiLockoutBlocked, p, prot)
			}
		}
		pred.PathPrefixes = appendCFUnique(pred.PathPrefixes, p)
	}
	sort.Strings(pred.PathPrefixes)

	// PathContains.
	if len(spec.Predicate.PathContains) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many path_contains entries", ErrInvalidWAFRuleSpec)
	}
	for _, rawSub := range spec.Predicate.PathContains {
		sub, err := validateWAFSubstring(rawSub, "path_contains")
		if err != nil {
			return WAFRuleSpec{}, nil, err
		}
		if sub != "" {
			if strings.Trim(sub, "/") == "" || len(sub) < 2 {
				return WAFRuleSpec{}, nil, fmt.Errorf("%w: path_contains %q is overly broad catch-all", ErrWAFAntiLockoutBlocked, sub)
			}
			lowerSub := strings.ToLower(sub)
			for _, prot := range protectedPaths {
				if strings.Contains(strings.ToLower(prot), lowerSub) {
					return WAFRuleSpec{}, nil, fmt.Errorf("%w: path_contains %q overlaps protected path %q", ErrWAFAntiLockoutBlocked, sub, prot)
				}
			}
			pred.PathContains = appendCFUnique(pred.PathContains, sub)
		}
	}
	sort.Strings(pred.PathContains)

	// Methods.
	methods, err := validateHTTPMethods(spec.Predicate.Methods)
	if err != nil {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: %v", ErrInvalidWAFRuleSpec, err)
	}
	pred.Methods = methods

	// UserAgentContains.
	if len(spec.Predicate.UserAgentContains) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many user_agent_contains entries", ErrInvalidWAFRuleSpec)
	}
	for _, rawUA := range spec.Predicate.UserAgentContains {
		ua, err := validateWAFSubstring(rawUA, "user_agent_contains")
		if err != nil {
			return WAFRuleSpec{}, nil, err
		}
		if ua != "" {
			pred.UserAgentContains = appendCFUnique(pred.UserAgentContains, ua)
		}
	}
	sort.Strings(pred.UserAgentContains)

	// HeaderMatches.
	if len(spec.Predicate.HeaderMatches) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many header_matches entries", ErrInvalidWAFRuleSpec)
	}
	if len(spec.Predicate.HeaderMatches) > 0 {
		pred.HeaderMatches = make(map[string]string, len(spec.Predicate.HeaderMatches))
		for k, v := range spec.Predicate.HeaderMatches {
			hk := strings.ToLower(strings.TrimSpace(k))
			if !safeHeaderNameRe.MatchString(hk) {
				return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid header name %q", ErrInvalidWAFRuleSpec, k)
			}
			hv, err := validateWAFSubstring(v, "header_matches["+hk+"]")
			if err != nil {
				return WAFRuleSpec{}, nil, err
			}
			if hv == "" {
				return WAFRuleSpec{}, nil, fmt.Errorf("%w: empty match value for header %q", ErrInvalidWAFRuleSpec, k)
			}
			pred.HeaderMatches[hk] = hv
		}
	}

	// HeaderExists (OR across listed suspicious/proxy-bypass header names; blocks essential headers).
	if len(spec.Predicate.HeaderExists) > maxWAFListEntries {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: too many header_exists entries", ErrInvalidWAFRuleSpec)
	}
	for _, rawHdr := range spec.Predicate.HeaderExists {
		hk := strings.ToLower(strings.TrimSpace(rawHdr))
		if hk == "" {
			continue
		}
		if !safeHeaderNameRe.MatchString(hk) {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid header_exists name %q", ErrInvalidWAFRuleSpec, rawHdr)
		}
		if forbiddenHeaderExists[hk] {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: header_exists cannot match essential header %q", ErrWAFAntiLockoutBlocked, hk)
		}
		pred.HeaderExists = appendCFUnique(pred.HeaderExists, hk)
	}
	sort.Strings(pred.HeaderExists)

	if spec.Predicate.Behavior != nil {
		if pred.Behavior, err = validateBehaviorPredicate(spec, protectedPaths); err != nil {
			return WAFRuleSpec{}, nil, err
		}
	}

	if spec.Predicate.Crowd != nil {
		if pred.Crowd, err = validateCrowdPredicate(spec, protectedPaths); err != nil {
			return WAFRuleSpec{}, nil, err
		}
	}

	// Anti-catch-all guard: prevent rules that challenge/block all traffic indiscriminately.
	hasConstraint := len(pred.SourceCIDRs) > 0 ||
		pred.Behavior != nil ||
		pred.Crowd != nil ||
		len(pred.PathPrefixes) > 0 ||
		len(pred.PathContains) > 0 ||
		len(pred.UserAgentContains) > 0 ||
		len(pred.HeaderMatches) > 0 ||
		len(pred.HeaderExists) > 0 ||
		spec.RateLimit != nil
	if !hasConstraint {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: rule predicate is overly broad; specify source IP/CIDR, non-root path, user-agent, header, header_exists, or rate_limit", ErrWAFAntiLockoutBlocked)
	}

	// ExcludeCIDRs: merge caller exclusions + operator ProtectedCIDRs + HostIPs so non-IP rules never lock out operators.
	for _, rawEx := range spec.Predicate.ExcludeCIDRs {
		p, err := core.ParseAddrOrPrefix(rawEx)
		if err != nil {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid exclude_cidr %q: %v", ErrInvalidWAFRuleSpec, rawEx, err)
		}
		pred.ExcludeCIDRs = appendCFUnique(pred.ExcludeCIDRs, formatPrefixCompact(p))
	}
	if len(srcPrefixes) == 0 {
		addedGuardCIDRs := 0
		for _, p := range guard.ProtectedCIDRs {
			if !p.IsValid() {
				continue
			}
			norm := normalizeWAFPrefix(p)
			if isMandatoryOrPrivatePrefix(norm) && spec.Backend == WAFBackendCloudflare {
				continue
			}
			before := len(pred.ExcludeCIDRs)
			pred.ExcludeCIDRs = appendCFUnique(pred.ExcludeCIDRs, formatPrefixCompact(norm))
			if len(pred.ExcludeCIDRs) > before {
				addedGuardCIDRs++
			}
		}
		for _, ip := range guard.HostIPs {
			if !ip.IsValid() {
				continue
			}
			ip = ip.Unmap()
			p := netip.PrefixFrom(ip, ip.BitLen())
			if isMandatoryOrPrivatePrefix(p) && spec.Backend == WAFBackendCloudflare {
				continue
			}
			before := len(pred.ExcludeCIDRs)
			pred.ExcludeCIDRs = appendCFUnique(pred.ExcludeCIDRs, formatPrefixCompact(p))
			if len(pred.ExcludeCIDRs) > before {
				addedGuardCIDRs++
			}
		}
		if addedGuardCIDRs > 0 {
			guardNotes = append(guardNotes, fmt.Sprintf("auto-exempted %d operator/host CIDR(s) from WAF rule", addedGuardCIDRs))
		}
	}
	sort.Strings(pred.ExcludeCIDRs)

	// ExcludePaths: always exempt KYUU callback/health paths on non-IP-only or broad rules.
	for _, rawExPath := range spec.Predicate.ExcludePaths {
		ep := strings.TrimSpace(rawExPath)
		if ep == "" {
			continue
		}
		if !safePathRe.MatchString(ep) || strings.Contains(ep, "//") {
			return WAFRuleSpec{}, nil, fmt.Errorf("%w: invalid exclude_path %q", ErrInvalidWAFRuleSpec, rawExPath)
		}
		pred.ExcludePaths = appendCFUnique(pred.ExcludePaths, ep)
	}
	if len(srcPrefixes) == 0 && pred.Crowd == nil {
		for _, pp := range protectedPaths {
			pred.ExcludePaths = appendCFUnique(pred.ExcludePaths, pp)
		}
		guardNotes = append(guardNotes, fmt.Sprintf("auto-exempted %d KYUU control/health path(s)", len(protectedPaths)))
	}
	sort.Strings(pred.ExcludePaths)

	spec.Predicate = pred
	if spec.Action == WAFActionDecoy && !pred.oneClientEach() {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: the action decoy takes the addresses of single clients and nothing else", ErrInvalidWAFRuleSpec)
	}
	local := spec.Backend == WAFBackendLocalNginx || spec.Backend == WAFBackendLocalCaddy
	if local && spec.turnsEveryoneAway() {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: %s can neither challenge nor count visitors, so this rule would turn away everyone who opens these pages; name source addresses or a user agent, or use the action block",
			ErrInvalidWAFRuleSpec, strings.TrimPrefix(spec.Backend, "local_"))
	}
	if spec.Action != WAFActionLog && (local || spec.RateLimit == nil) && pred.matchesBrowsers() {
		return WAFRuleSpec{}, nil, fmt.Errorf("%w: ordinary browsers match this rule; add a source or a path, or name what only the attacker sends", ErrWAFAntiLockoutBlocked)
	}
	switch spec.Backend {
	case WAFBackendLocalNginx:
		err = checkNginxRule(spec)
	case WAFBackendLocalCaddy:
		err = checkCaddyRule(spec)
	case WAFBackendCloudflare:
		err = checkRawPaths(pred)
	}
	if err != nil {
		return WAFRuleSpec{}, nil, err
	}
	spec.Name = core.SanitizeUntrustedText(strings.TrimSpace(spec.Name), 64)
	spec.Reason = core.SanitizeUntrustedText(strings.TrimSpace(spec.Reason), 120)
	spec.AnomalyID = sanitizeCleanLabel(spec.AnomalyID, "")
	spec.Actor = core.SanitizeUntrustedText(strings.TrimSpace(spec.Actor), 80)
	return spec, guardNotes, nil
}

// turnsEveryoneAway reports whether a local proxy, which can only refuse a request, would refuse ordinary visitors with a
// rule that is meant to check or count them.
func (s WAFRuleSpec) turnsEveryoneAway() bool {
	if s.RateLimit == nil && (s.Action == WAFActionBlock || s.Action == WAFActionLog) || s.Predicate.Crowd != nil {
		return false
	}
	p := s.Predicate
	return len(p.SourceCIDRs) == 0 && len(p.UserAgentContains) == 0 && len(p.HeaderMatches) == 0
}

// oneClientEach reports whether p is about all that some single clients ask a site for.
func (p WAFRulePredicate) oneClientEach() bool {
	return len(p.SourceCIDRs) > 0 && len(p.PathPrefixes)+len(p.PathContains)+len(p.Methods)+len(p.UserAgentContains)+len(p.HeaderMatches)+len(p.HeaderExists) == 0 &&
		p.Behavior == nil && p.Crowd == nil && !slices.ContainsFunc(p.SourceCIDRs, func(c string) bool {
		at, err := core.ParseAddrOrPrefix(c)
		return err != nil || !core.OneClient(at)
	})
}

// bans reports whether the rule turns a client away from every page. It then says for how long, so that programs which
// read Retry-After stop asking.
func (s WAFRuleSpec) bans() bool {
	p := s.Predicate
	return s.Action != WAFActionLog && s.Action != WAFActionRateLimit && s.Action != WAFActionDecoy && s.RateLimit == nil &&
		p.Crowd == nil && len(p.PathPrefixes)+len(p.PathContains)+len(p.Methods) == 0
}

func (s WAFRuleSpec) retryAfter() int { return int(max(s.TTL, 10*time.Minute) / time.Second) }

// matchesBrowsers reports whether ordinary browsers match p on every page.
func (p WAFRulePredicate) matchesBrowsers() bool {
	if len(p.SourceCIDRs) > 0 || len(p.PathPrefixes) > 0 || len(p.PathContains) > 0 || p.Behavior != nil || p.Crowd != nil ||
		len(p.Methods) > 0 && !slices.Contains(p.Methods, "GET") && !slices.Contains(p.Methods, "POST") {
		return false
	}
	return slices.ContainsFunc(browserAgents, func(agent string) bool {
		sends := func(header, text string) bool {
			value := browserHeaders[header]
			if header == "user-agent" {
				value = agent
			}
			return value != "" && strings.Contains(value, strings.ToLower(text))
		}
		for header, text := range p.HeaderMatches {
			if !sends(header, text) {
				return false
			}
		}
		return (len(p.UserAgentContains) == 0 || slices.ContainsFunc(p.UserAgentContains, func(ua string) bool { return sends("user-agent", ua) })) &&
			(len(p.HeaderExists) == 0 || slices.ContainsFunc(p.HeaderExists, func(header string) bool { return sends(header, "") }))
	})
}

// checkNginxRule reports what nginx refuses, or never matches.
func checkNginxRule(spec WAFRuleSpec) error {
	if err := checkRawPaths(spec.Predicate); err != nil {
		return err
	}
	return validateNginxRule(spec)
}

// checkRawPaths reports a path_contains that is not in any request. Cloudflare and nginx compare the path as it was sent.
func checkRawPaths(pred WAFRulePredicate) error {
	for _, s := range pred.PathContains {
		if strings.Contains(s, " ") {
			return fmt.Errorf("%w: path_contains %q never matches: a space is sent as %%20 or +", ErrInvalidWAFRuleSpec, s)
		}
	}
	return nil
}

// checkCaddyRule reports a path that Caddy never matches. It compares the path without the query, after it decoded escapes
// and resolved double slashes and dots.
func checkCaddyRule(spec WAFRuleSpec) error {
	for _, s := range slices.Concat(spec.Predicate.PathPrefixes, spec.Predicate.PathContains) {
		if strings.ContainsAny(s, "%?") || strings.Contains(s, "//") || strings.Contains(s, "..") || strings.Contains(s, "/./") || strings.HasPrefix(s, "./") {
			return fmt.Errorf("%w: path %q never matches on Caddy, which compares the decoded path without the query", ErrInvalidWAFRuleSpec, s)
		}
	}
	return nil
}

// EffectiveCloudflarePhase returns the Cloudflare Rulesets API phase for spec.
func (s WAFRuleSpec) EffectiveCloudflarePhase() string {
	if s.RateLimit != nil || s.Action == WAFActionRateLimit {
		return WAFPhaseRateLimit
	}
	return WAFPhaseCustom
}

// EffectiveCloudflareAction returns the Cloudflare Rulesets action wire value.
// In http_ratelimit phase, "rate_limit" maps to "managed_challenge" (safe default) unless "block"/"js_challenge"/"log" was chosen.
func (s WAFRuleSpec) EffectiveCloudflareAction() WAFAction {
	if s.Action == "" || s.Action == WAFActionRateLimit {
		return WAFActionManagedChallenge
	}
	return s.Action
}

// EffectiveCloudflareRateLimit returns the rate limit as the Rulesets API accepts it on every plan. The API requires
// cf.colo.id as a characteristic. With a challenge action, plans below Enterprise accept only a mitigation timeout
// of 0: each request above the rate is challenged.
// https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/
func (s WAFRuleSpec) EffectiveCloudflareRateLimit() *WAFRateLimitSpec {
	if s.RateLimit == nil {
		return nil
	}
	rl := *s.RateLimit
	rl.Characteristics = append([]string(nil), rl.Characteristics...)
	if len(rl.Characteristics) == 0 {
		rl.Characteristics = []string{"ip.src"}
	}
	if !slices.Contains(rl.Characteristics, "cf.colo.id") {
		rl.Characteristics = append(rl.Characteristics, "cf.colo.id")
	}
	switch s.EffectiveCloudflareAction() {
	case WAFActionManagedChallenge, WAFActionJSChallenge:
		rl.MitigationTimeoutSeconds = 0
	}
	return &rl
}

// PreviewWAFRule validates and compiles spec into Cloudflare Wirefilter, Nginx, and Caddy snippets without mutating any backend.
func PreviewWAFRule(spec WAFRuleSpec, guard WAFRuleGuard) (WAFRulePreview, error) {
	norm, notes, err := ValidateWAFRuleSpec(spec, guard)
	if err != nil {
		return WAFRulePreview{}, err
	}
	expr, err := CompileCloudflareExpression(norm)
	if err != nil {
		return WAFRulePreview{}, err
	}
	previewID := norm.RuleID
	if previewID == "" {
		previewID = "preview"
	}
	var warnings []string
	var nginxOut, caddyOut string
	if nerr := checkNginxRule(norm); nerr != nil {
		warnings = append(warnings, "nginx snippet omitted: "+nerr.Error())
	} else {
		nginxOut = CompileNginxWAFRule(previewID, norm, time.Now().UTC().Add(norm.TTL))
	}
	if cerr := checkCaddyRule(norm); cerr != nil {
		warnings = append(warnings, "caddy snippet omitted: "+cerr.Error())
	} else {
		caddyOut = CompileCaddyWAFRule(previewID, norm, time.Now().UTC().Add(norm.TTL))
	}
	if norm.Predicate.Behavior != nil {
		nginxOut, caddyOut = "", ""
		warnings = append(warnings, "nginx and caddy snippets omitted: behavior conditions compile for cloudflare only")
	}
	return WAFRulePreview{
		Valid:        true,
		Backend:      norm.Backend,
		Phase:        norm.EffectiveCloudflarePhase(),
		Action:       norm.EffectiveCloudflareAction(),
		Expression:   expr,
		NginxSnippet: nginxOut,
		CaddySnippet: caddyOut,
		TTL:          norm.TTL.String(),
		GuardNotes:   notes,
		Warnings:     warnings,
	}, nil
}

// CompileCloudflareExpression deterministically renders a validated WAFRuleSpec into a Cloudflare Wirefilter expression.
func CompileCloudflareExpression(spec WAFRuleSpec) (string, error) {
	p := spec.Predicate
	var andClauses []string

	// Hostname scope.
	if len(p.Hostnames) == 1 {
		andClauses = append(andClauses, fmt.Sprintf(`http.host eq %q`, p.Hostnames[0]))
	} else if len(p.Hostnames) > 1 {
		quoted := make([]string, len(p.Hostnames))
		for i, h := range p.Hostnames {
			quoted[i] = fmt.Sprintf("%q", h)
		}
		andClauses = append(andClauses, fmt.Sprintf(`http.host in {%s}`, strings.Join(quoted, " ")))
	}

	if p.Behavior != nil {
		andClauses = append(andClauses, compileBehaviorClauses(p.Behavior)...)
	}
	if p.Crowd != nil {
		andClauses = append(andClauses, compileCrowdClauses(p.Crowd))
	}

	// Source IP/CIDR match.
	if len(p.SourceCIDRs) == 1 && !strings.Contains(p.SourceCIDRs[0], "/") {
		andClauses = append(andClauses, fmt.Sprintf(`ip.src eq %s`, p.SourceCIDRs[0]))
	} else if len(p.SourceCIDRs) > 0 {
		andClauses = append(andClauses, fmt.Sprintf(`ip.src in {%s}`, strings.Join(p.SourceCIDRs, " ")))
	}

	// Path predicates (OR within path filters).
	var pathClauses []string
	for _, pfx := range p.PathPrefixes {
		pathClauses = append(pathClauses, fmt.Sprintf(`starts_with(http.request.uri.path, %s)`, cfQuote(pfx)))
	}
	for _, sub := range p.PathContains {
		// The path and query without transformation, so encoded sequences are still visible:
		// https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/raw.http.request.uri/
		pathClauses = append(pathClauses, fmt.Sprintf(`lower(raw.http.request.uri) contains %s`, cfQuote(strings.ToLower(sub))))
	}
	if len(pathClauses) == 1 {
		andClauses = append(andClauses, pathClauses[0])
	} else if len(pathClauses) > 1 {
		andClauses = append(andClauses, "("+strings.Join(pathClauses, " or ")+")")
	}

	// HTTP methods.
	if len(p.Methods) == 1 {
		andClauses = append(andClauses, fmt.Sprintf(`http.request.method eq %q`, p.Methods[0]))
	} else if len(p.Methods) > 1 {
		quoted := make([]string, len(p.Methods))
		for i, m := range p.Methods {
			quoted[i] = fmt.Sprintf("%q", m)
		}
		andClauses = append(andClauses, fmt.Sprintf(`http.request.method in {%s}`, strings.Join(quoted, " ")))
	}

	// User-Agent substrings (OR across patterns).
	if len(p.UserAgentContains) > 0 {
		uaClauses := make([]string, len(p.UserAgentContains))
		for i, ua := range p.UserAgentContains {
			uaClauses[i] = fmt.Sprintf(`lower(http.user_agent) contains %s`, cfQuote(strings.ToLower(ua)))
		}
		if len(uaClauses) == 1 {
			andClauses = append(andClauses, uaClauses[0])
		} else {
			andClauses = append(andClauses, "("+strings.Join(uaClauses, " or ")+")")
		}
	}

	// Header substring matches (deterministic sorted order, AND across distinct headers).
	if len(p.HeaderMatches) > 0 {
		keys := make([]string, 0, len(p.HeaderMatches))
		for k := range p.HeaderMatches {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			// lower() over an array yields an array, and contains needs [*] to run on each element:
			// https://developers.cloudflare.com/ruleset-engine/rules-language/values/
			andClauses = append(andClauses, fmt.Sprintf(`any(lower(http.request.headers[%s][*])[*] contains %s)`, cfQuote(k), cfQuote(strings.ToLower(p.HeaderMatches[k]))))
		}
	}

	// Header presence matches (OR across listed suspicious/proxy-bypass headers; lower() normalizes HTTP/1.1 casing).
	if len(p.HeaderExists) > 0 {
		exHdrs := make([]string, len(p.HeaderExists))
		for i, h := range p.HeaderExists {
			exHdrs[i] = fmt.Sprintf(`any(lower(http.request.headers.names[*])[*] == %s)`, cfQuote(h))
		}
		if len(exHdrs) == 1 {
			andClauses = append(andClauses, exHdrs[0])
		} else {
			andClauses = append(andClauses, "("+strings.Join(exHdrs, " or ")+")")
		}
	}

	// For rate-limit rules without additional path/UA/IP constraints, scope explicitly to non-excluded traffic.
	if len(andClauses) == 0 && spec.RateLimit != nil {
		andClauses = append(andClauses, `http.request.uri.path ne ""`)
	}

	// Anti-lockout exclusions.
	if len(p.ExcludeCIDRs) > 0 {
		andClauses = append(andClauses, fmt.Sprintf(`not ip.src in {%s}`, strings.Join(p.ExcludeCIDRs, " ")))
	}
	if len(p.ExcludePaths) > 0 {
		exClauses := make([]string, len(p.ExcludePaths))
		for i, ep := range p.ExcludePaths {
			exClauses[i] = fmt.Sprintf(`starts_with(http.request.uri.path, %s)`, cfQuote(ep))
		}
		if len(exClauses) == 1 {
			andClauses = append(andClauses, "not "+exClauses[0])
		} else {
			andClauses = append(andClauses, "not ("+strings.Join(exClauses, " or ")+")")
		}
	}

	if len(andClauses) == 0 {
		return "", fmt.Errorf("%w: empty compiled expression", ErrInvalidWAFRuleSpec)
	}
	expr := "(" + strings.Join(andClauses, " and ") + ")"
	if err := validateWirefilterSyntax(expr); err != nil {
		return "", err
	}
	return expr, nil
}

// localWAFIdent is the rule ID as part of a name in the configuration of a local proxy.
func localWAFIdent(ruleID string) string {
	id := safeIdentRe.ReplaceAllString(strings.ToLower(sanitizeCleanLabel(ruleID, "rule")), "_")
	if len(id) > 32 {
		sum := sha256.Sum256([]byte(ruleID))
		id = id[:16] + "_" + hex.EncodeToString(sum[:6])
	}
	return id
}

// localWAFName is the name that a rule has in the configuration of a local proxy.
func localWAFName(ruleID string) string { return "kyuu_waf_" + localWAFIdent(ruleID) }

// CompileNginxWAFRule renders a deterministic, injection-safe Nginx server-context drop-in WAF rule snippet. That of a crowd
// rule belongs in the http block.
func CompileNginxWAFRule(ruleID string, spec WAFRuleSpec, expiresAt time.Time) string {
	if spec.Predicate.Crowd != nil {
		return compileNginxCrowdRule(ruleID, spec, expiresAt)
	}
	safeID := localWAFIdent(ruleID)
	varName := "$" + localWAFName(ruleID)
	statusCode := spec.localStatus()
	p := spec.Predicate

	var b strings.Builder
	writeLocalWAFHeader(&b, ruleID, spec, expiresAt)

	// Track whether all positive clauses matched via a single server-level variable (valid inside server {}).
	fmt.Fprintf(&b, "set %s 1;\n", varName)

	// Hostname scope.
	if len(p.Hostnames) > 0 {
		alts := make([]string, len(p.Hostnames))
		for i, h := range p.Hostnames {
			alts[i] = regexp.QuoteMeta(h)
		}
		fmt.Fprintf(&b, "if ($host !~* \"^(%s)$\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
	}

	// Source IP/CIDR match (exact IPs or exact PCRE CIDR regexes).
	if len(p.SourceCIDRs) > 0 {
		alts := make([]string, 0, len(p.SourceCIDRs))
		for _, c := range p.SourceCIDRs {
			if rx, err := cidrToNginxRegex(c); err == nil {
				alts = append(alts, rx)
			}
		}
		if len(alts) > 0 {
			fmt.Fprintf(&b, "if ($remote_addr !~ \"^(%s)$\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
		}
	}

	// Path match (OR across prefixes + substrings).
	if len(p.PathPrefixes) > 0 || len(p.PathContains) > 0 {
		var alts []string
		for _, pfx := range p.PathPrefixes {
			alts = append(alts, "^"+regexp.QuoteMeta(pfx))
		}
		for _, sub := range p.PathContains {
			alts = append(alts, regexp.QuoteMeta(sub))
		}
		fmt.Fprintf(&b, "if ($request_uri !~* \"(%s)\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
	}

	// Method match.
	if len(p.Methods) > 0 {
		fmt.Fprintf(&b, "if ($request_method !~ \"^(%s)$\") {\n    set %s 0;\n}\n", strings.Join(p.Methods, "|"), varName)
	}

	// User-Agent match.
	if len(p.UserAgentContains) > 0 {
		alts := make([]string, len(p.UserAgentContains))
		for i, ua := range p.UserAgentContains {
			alts[i] = regexp.QuoteMeta(ua)
		}
		fmt.Fprintf(&b, "if ($http_user_agent !~* \"(%s)\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
	}

	// Header matches (sorted for determinism).
	if len(p.HeaderMatches) > 0 {
		keys := make([]string, 0, len(p.HeaderMatches))
		for k := range p.HeaderMatches {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			nginxHdr := "$http_" + strings.ReplaceAll(k, "-", "_")
			fmt.Fprintf(&b, "if (%s !~* \"%s\") {\n    set %s 0;\n}\n", nginxHdr, regexp.QuoteMeta(p.HeaderMatches[k]), varName)
		}
	}

	// Header presence matches (OR across listed headers using a server-context boolean variable).
	if len(p.HeaderExists) > 0 {
		hdrVar := "$kyuu_hdr_" + safeID
		fmt.Fprintf(&b, "set %s 0;\n", hdrVar)
		for _, k := range p.HeaderExists {
			nginxHdr := "$http_" + strings.ReplaceAll(k, "-", "_")
			fmt.Fprintf(&b, "if (%s != \"\") {\n    set %s 1;\n}\n", nginxHdr, hdrVar)
		}
		fmt.Fprintf(&b, "if (%s = 0) {\n    set %s 0;\n}\n", hdrVar, varName)
	}

	// Anti-lockout exclusions.
	if len(p.ExcludeCIDRs) > 0 {
		alts := make([]string, 0, len(p.ExcludeCIDRs))
		for _, c := range p.ExcludeCIDRs {
			if rx, err := cidrToNginxRegex(c); err == nil {
				alts = append(alts, rx)
			}
		}
		if len(alts) > 0 {
			fmt.Fprintf(&b, "if ($remote_addr ~ \"^(%s)$\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
		}
	}
	if len(p.ExcludePaths) > 0 {
		alts := make([]string, len(p.ExcludePaths))
		for i, ep := range p.ExcludePaths {
			alts[i] = "^" + regexp.QuoteMeta(ep)
		}
		fmt.Fprintf(&b, "if ($request_uri ~* \"(%s)\") {\n    set %s 0;\n}\n", strings.Join(alts, "|"), varName)
	}

	// The rule ends at its time also when KYUU does not run then.
	fmt.Fprintf(&b, "if ($msec ~ \"%s\") {\n    set %s 0;\n}\n", nginxSince(expiresAt), varName)

	// checkNginxRule refuses a rule that only logs. A header can only be added in a location: beside the locations, it would
	// take away those of the http block.
	page := "/" + localWAFName(ruleID)
	switch {
	case spec.Action == WAFActionLog:
	case spec.Action == WAFActionDecoy:
		fmt.Fprintf(&b, "if (%s = 1) {\n    rewrite ^ %s last;\n}\n", varName, page)
		fmt.Fprintf(&b, "location = %s {\n    internal;\n    proxy_pass http://%s$request_uri;\n    proxy_set_header Host $host;\n    proxy_set_header X-Real-IP $remote_addr;\n}\n", page, firstCFString(spec.Decoy, core.DefaultDecoyAddress))
	case spec.bans():
		fmt.Fprintf(&b, "if (%s = 1) {\n    rewrite ^ %s last;\n}\n", varName, page)
		fmt.Fprintf(&b, "location = %s {\n    internal;\n    add_header Retry-After %d always;\n    return %d;\n}\n", page, spec.retryAfter(), statusCode)
	default:
		fmt.Fprintf(&b, "if (%s = 1) {\n    return %d;\n}\n", varName, statusCode)
	}
	return b.String()
}

// nginxSince returns a regular expression for the values that $msec has from at on, such as 1798154030.125. nginx compares
// text only.
func nginxSince(at time.Time) string {
	digits := strconv.FormatInt(at.Unix(), 10)
	alts := []string{digits}
	for i := range digits {
		if digits[i] == '9' {
			continue
		}
		alt := digits[:i] + digitClass(int(digits[i]-'0')+1, 9)
		if left := len(digits) - i - 1; left > 0 {
			alt += fmt.Sprintf(`\d{%d}`, left)
		}
		alts = append(alts, alt)
	}
	return "^(" + strings.Join(alts, "|") + `)\.`
}

// CompileCaddyWAFRule renders a deterministic, injection-safe Caddyfile drop-in snippet.
func CompileCaddyWAFRule(ruleID string, spec WAFRuleSpec, expiresAt time.Time) string {
	return compileCaddyWAFRule(ruleID, spec, expiresAt, "remote_ip")
}

// compileCaddyWAFRule takes the matcher for the address of a client: client_ip where Caddy has it from a proxy, for which
// remote_ip would be the proxy.
func compileCaddyWAFRule(ruleID string, spec WAFRuleSpec, expiresAt time.Time, address string) string {
	safeID := localWAFIdent(ruleID)
	matcher := "@" + localWAFName(ruleID)
	statusCode := spec.localStatus()
	p := spec.Predicate

	var b strings.Builder
	writeLocalWAFHeader(&b, ruleID, spec, expiresAt)

	fmt.Fprintf(&b, "%s {\n", matcher)
	if len(p.Hostnames) > 0 {
		fmt.Fprintf(&b, "    host %s\n", strings.Join(p.Hostnames, " "))
	}
	if len(p.SourceCIDRs) > 0 {
		fmt.Fprintf(&b, "    %s %s\n", address, strings.Join(p.SourceCIDRs, " "))
	}
	if p.Crowd != nil {
		fmt.Fprintf(&b, "    path %s %s/\n", p.Crowd.Path, p.Crowd.Path)
	} else if len(p.PathPrefixes) > 0 && len(p.PathContains) == 0 {
		wild := make([]string, len(p.PathPrefixes))
		for i, pfx := range p.PathPrefixes {
			wild[i] = caddyPathGlob(pfx)
		}
		fmt.Fprintf(&b, "    path %s\n", strings.Join(wild, " "))
	} else if len(p.PathPrefixes) > 0 || len(p.PathContains) > 0 {
		var alts []string
		for _, pfx := range p.PathPrefixes {
			alts = append(alts, "^"+regexp.QuoteMeta(pfx))
		}
		for _, sub := range p.PathContains {
			alts = append(alts, regexp.QuoteMeta(sub))
		}
		fmt.Fprintf(&b, "    path_regexp kyuu_path_%s %s\n", safeID, caddyQuote("(?i)("+strings.Join(alts, "|")+")"))
	}
	if len(p.Methods) > 0 {
		fmt.Fprintf(&b, "    method %s\n", strings.Join(p.Methods, " "))
	}
	if len(p.UserAgentContains) > 0 {
		alts := make([]string, len(p.UserAgentContains))
		for i, ua := range p.UserAgentContains {
			alts[i] = regexp.QuoteMeta(ua)
		}
		fmt.Fprintf(&b, "    header_regexp kyuu_ua_%s User-Agent %s\n", safeID, caddyQuote("(?i)("+strings.Join(alts, "|")+")"))
	}
	if len(p.HeaderMatches) > 0 {
		keys := make([]string, 0, len(p.HeaderMatches))
		for k := range p.HeaderMatches {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			fmt.Fprintf(&b, "    header_regexp kyuu_hdr_%s_%d %s %s\n", safeID, i, k, caddyQuote("(?i)"+regexp.QuoteMeta(p.HeaderMatches[k])))
		}
	}
	// The rule ends at its time also when KYUU does not run then. A matcher takes one expression.
	expression := fmt.Sprintf("{time.now} < timestamp('%s')", expiresAt.UTC().Format(time.RFC3339))
	if len(p.HeaderExists) == 1 {
		fmt.Fprintf(&b, "    header %s *\n", canonicalWAFHeaderName(p.HeaderExists[0]))
	} else if len(p.HeaderExists) > 1 {
		exprs := make([]string, len(p.HeaderExists))
		for i, k := range p.HeaderExists {
			exprs[i] = fmt.Sprintf("header({'%s': ['*']})", canonicalWAFHeaderName(k))
		}
		expression += " && (" + strings.Join(exprs, " || ") + ")"
	}
	if p.Crowd != nil {
		expression += " && " + caddyShare(p.Crowd.OneIn)
	}
	fmt.Fprintf(&b, "    expression `%s`\n", expression)
	if len(p.ExcludeCIDRs) > 0 {
		fmt.Fprintf(&b, "    not %s %s\n", address, strings.Join(p.ExcludeCIDRs, " "))
	}
	if len(p.ExcludePaths) > 0 {
		wild := make([]string, len(p.ExcludePaths))
		for i, ep := range p.ExcludePaths {
			wild[i] = caddyPathGlob(ep)
		}
		fmt.Fprintf(&b, "    not path %s\n", strings.Join(wild, " "))
	}
	b.WriteString("}\n")
	switch spec.Action {
	case WAFActionLog:
		fmt.Fprintf(&b, "header %s X-KYUU-WAF-Observe %s\n", matcher, sanitizeCleanLabel(ruleID, "rule"))
	case WAFActionDecoy:
		// Of the directives that can proxy, invoke is the only one that Caddy sorts before handle and route.
		fmt.Fprintf(&b, "invoke %s %s\n", matcher, CaddyDecoyRoute)
	default:
		if spec.bans() {
			fmt.Fprintf(&b, "header %s Retry-After %d\n", matcher, spec.retryAfter())
		}
		// In a site, Caddy sorts respond behind handle and route, where it is never reached. redir comes before them, and
		// answers with any status that a placeholder holds.
		name := localWAFName(ruleID)
		fmt.Fprintf(&b, "vars %s %s %d\nredir %s / {vars.%s}\n", matcher, name, statusCode, matcher, name)
	}
	return b.String()
}

// CaddyDecoyRoute is the named route of the Caddyfile that leads to the decoy site.
const CaddyDecoyRoute = "kyuu_decoy"

func (s WAFRuleSpec) localStatus() int {
	if s.RateLimit != nil || s.Action == WAFActionRateLimit || s.bans() {
		return 429
	}
	return 403
}

func checkWAFSourcePrefixAllowed(p netip.Prefix, guard WAFRuleGuard, allowPrivate bool) error {
	p = normalizeWAFPrefix(p)
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
		return fmt.Errorf("%w: CIDR %s is too broad (minimum /8 IPv4 or /32 IPv6)", ErrWAFAntiLockoutBlocked, p)
	}
	for _, m := range wafMandatoryProtectedCIDRs {
		if p.Overlaps(m) {
			return fmt.Errorf("%w: source %s overlaps mandatory protected range %s", ErrWAFAntiLockoutBlocked, p, m)
		}
	}
	if p.Addr().Is6() {
		for _, emb := range wafIPv4EmbeddedV6CIDRs {
			if p.Overlaps(emb) {
				return fmt.Errorf("%w: IPv6 source %s overlaps IPv4-embedded/mapped prefix %s", ErrWAFAntiLockoutBlocked, p, emb)
			}
		}
	}
	if !allowPrivate {
		for _, priv := range wafPrivateAndCGNATCIDRs {
			if p.Overlaps(priv) {
				return fmt.Errorf("%w: source %s overlaps non-public range %s", ErrWAFAntiLockoutBlocked, p, priv)
			}
		}
	}
	for _, prot := range guard.ProtectedCIDRs {
		if prot.IsValid() && p.Overlaps(normalizeWAFPrefix(prot)) {
			return fmt.Errorf("%w: source %s overlaps operator protected CIDR %s", ErrWAFAntiLockoutBlocked, p, prot)
		}
	}
	for _, hostIP := range guard.HostIPs {
		if hostIP.IsValid() && p.Contains(hostIP.Unmap()) {
			return fmt.Errorf("%w: source %s contains monitored host IP %s", ErrWAFAntiLockoutBlocked, p, hostIP)
		}
	}
	return nil
}

func normalizeWAFPrefix(p netip.Prefix) netip.Prefix {
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

func isMandatoryOrPrivatePrefix(p netip.Prefix) bool {
	for _, m := range wafMandatoryProtectedCIDRs {
		if p.Overlaps(m) {
			return true
		}
	}
	for _, priv := range wafPrivateAndCGNATCIDRs {
		if p.Overlaps(priv) {
			return true
		}
	}
	return false
}

func formatPrefixCompact(p netip.Prefix) string {
	p = normalizeWAFPrefix(p)
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

func isRootOnlyPath(p string) bool {
	return strings.Trim(strings.TrimSpace(p), "/") == ""
}

func pathsConflict(candidate, protected string) bool {
	if isRootOnlyPath(candidate) || isRootOnlyPath(protected) {
		return true
	}
	c := strings.TrimRight(strings.ToLower(candidate), "/")
	p := strings.TrimRight(strings.ToLower(protected), "/")
	return c == p || strings.HasPrefix(p, c+"/") || strings.HasPrefix(c, p+"/")
}

func caddyPathGlob(pfx string) string {
	if isRootOnlyPath(pfx) {
		return "/*"
	}
	return pfx + "*"
}

// caddyQuote quotes a token of a Caddyfile. Only a quote is escaped there; a backslash stands for itself.
func caddyQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func validateWAFSubstring(raw, field string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxWAFPatternBytes {
		return "", fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidWAFRuleSpec, field, maxWAFPatternBytes)
	}
	if strings.ContainsAny(trimmed, "\r\n\t\x00\"\\`'") {
		return "", fmt.Errorf("%w: %s contains prohibited control or quote character", ErrInvalidWAFRuleSpec, field)
	}
	if !safePatternRe.MatchString(trimmed) {
		return "", fmt.Errorf("%w: %s contains unsupported characters", ErrInvalidWAFRuleSpec, field)
	}
	return trimmed, nil
}

func cfQuote(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func validateWirefilterSyntax(expr string) error {
	if len(expr) == 0 || len(expr) > maxCloudflareExprBytes {
		return fmt.Errorf("%w: compiled expression length %d out of bounds (1..%d)", ErrInvalidWAFRuleSpec, len(expr), maxCloudflareExprBytes)
	}
	if strings.ContainsAny(expr, "\r\n\x00") {
		return fmt.Errorf("%w: compiled expression contains control characters", ErrInvalidWAFRuleSpec)
	}
	depth := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return fmt.Errorf("%w: unbalanced parentheses in expression", ErrInvalidWAFRuleSpec)
			}
		}
	}
	if inQuote || depth != 0 {
		return fmt.Errorf("%w: unbalanced quotes or parentheses in expression", ErrInvalidWAFRuleSpec)
	}
	return nil
}

// validateNginxRule returns what nginx cannot do. A rule stands beside the locations of a website, where nginx can refuse a
// request or add a header to all answers, and a header added there takes away those of the http block.
func validateNginxRule(spec WAFRuleSpec) error {
	if spec.Action == WAFActionLog {
		return fmt.Errorf("%w: nginx cannot mark a request and let it through; use the action block, or a rule for Caddy or Cloudflare", ErrInvalidWAFRuleSpec)
	}
	for _, c := range spec.Predicate.SourceCIDRs {
		if _, err := cidrToNginxRegex(c); err != nil {
			return fmt.Errorf("%w: source_cidr %q: %v", ErrInvalidWAFRuleSpec, c, err)
		}
	}
	for _, c := range spec.Predicate.ExcludeCIDRs {
		if _, err := cidrToNginxRegex(c); err != nil {
			return fmt.Errorf("%w: exclude_cidr %q: %v", ErrInvalidWAFRuleSpec, c, err)
		}
	}
	return nil
}

func cidrToNginxRegex(cidr string) (string, error) {
	p, err := core.ParseAddrOrPrefix(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid IP/CIDR %q: %v", cidr, err)
	}
	p = normalizeWAFPrefix(p)
	if p.Bits() == p.Addr().BitLen() {
		return regexp.QuoteMeta(p.Addr().String()), nil
	}
	if p.Addr().Is4() {
		return ipv4PrefixToNginxRegex(p), nil
	}
	return ipv6PrefixToNginxRegex(p)
}

func ipv4PrefixToNginxRegex(p netip.Prefix) string {
	b := p.Addr().As4()
	bits := p.Bits()
	parts := make([]string, 4)
	for i := 0; i < 4; i++ {
		rem := bits - i*8
		switch {
		case rem >= 8:
			parts[i] = fmt.Sprintf("%d", b[i])
		case rem <= 0:
			parts[i] = "[0-9]+"
		default:
			lo := int(b[i])
			hi := lo + (1 << (8 - rem)) - 1
			parts[i] = decimalByteRangeRegex(lo, hi)
		}
	}
	return strings.Join(parts, `\.`)
}

// decimalByteRangeRegex builds an exact PCRE regex matching canonical decimal integers in [lo, hi] (0 <= lo <= hi <= 255).
func decimalByteRangeRegex(lo, hi int) string {
	if lo <= 0 && hi >= 255 {
		return "[0-9]+"
	}
	if lo == hi {
		return fmt.Sprintf("%d", lo)
	}
	var alts []string
	// 1-digit [0..9]
	if lo <= 9 {
		b := hi
		if b > 9 {
			b = 9
		}
		alts = append(alts, digitClass(lo, b))
	}
	// 2-digit [10..99]
	if hi >= 10 && lo <= 99 {
		a := lo
		if a < 10 {
			a = 10
		}
		b := hi
		if b > 99 {
			b = 99
		}
		alts = append(alts, twoDigitRangeAlts(a, b)...)
	}
	// 3-digit [100..255]
	if hi >= 100 {
		a := lo
		if a < 100 {
			a = 100
		}
		if a <= 199 {
			b := hi
			if b > 199 {
				b = 199
			}
			alts = append(alts, prefixRangeAlts("1", twoDigitRangeAlts(a-100, b-100))...)
		}
		if hi >= 200 {
			a2 := a
			if a2 < 200 {
				a2 = 200
			}
			alts = append(alts, prefixRangeAlts("2", twoDigitRangeAlts(a2-200, hi-200))...)
		}
	}
	if len(alts) == 1 {
		return alts[0]
	}
	return "(?:" + strings.Join(alts, "|") + ")"
}

func digitClass(lo, hi int) string {
	if lo == hi {
		return fmt.Sprintf("%d", lo)
	}
	if hi == lo+1 {
		return fmt.Sprintf("[%d%d]", lo, hi)
	}
	return fmt.Sprintf("[%d-%d]", lo, hi)
}

func twoDigitRangeAlts(lo, hi int) []string {
	var alts []string
	tLo, uLo := lo/10, lo%10
	tHi, uHi := hi/10, hi%10
	if tLo == tHi {
		return []string{fmt.Sprintf("%d%s", tLo, digitClass(uLo, uHi))}
	}
	fullStart := tLo
	if uLo > 0 {
		alts = append(alts, fmt.Sprintf("%d%s", tLo, digitClass(uLo, 9)))
		fullStart = tLo + 1
	}
	fullEnd := tHi
	if uHi < 9 {
		fullEnd = tHi - 1
	}
	if fullStart <= fullEnd {
		alts = append(alts, digitClass(fullStart, fullEnd)+"[0-9]")
	}
	if uHi < 9 {
		alts = append(alts, fmt.Sprintf("%d%s", tHi, digitClass(0, uHi)))
	}
	return alts
}

func prefixRangeAlts(prefix string, sub []string) []string {
	if len(sub) == 1 {
		return []string{prefix + sub[0]}
	}
	return []string{prefix + "(?:" + strings.Join(sub, "|") + ")"}
}

// ipv6PrefixToNginxRegex compiles unambiguous RFC 5952 IPv6 CIDR prefixes where no covered prefix
// group can be zero (so :: compression cannot absorb prefix groups); rejects ambiguous zero-group
// prefixes explicitly instead of silently downgrading to a single IP.
func ipv6PrefixToNginxRegex(p netip.Prefix) (string, error) {
	bits := p.Bits()
	if bits == 0 {
		return "", errors.New("wildcard IPv6 /0 is unsupported on local_nginx")
	}
	raw := p.Addr().As16()
	var groups [8]uint16
	for i := 0; i < 8; i++ {
		groups[i] = uint16(raw[i*2])<<8 | uint16(raw[i*2+1])
	}
	fullGroups := bits / 16
	rem := bits % 16
	for i := 0; i < fullGroups; i++ {
		if groups[i] == 0 {
			return "", fmt.Errorf("IPv6 CIDR %s contains zero group inside prefix and cannot be matched unambiguously on local_nginx; use /128, Cloudflare, or Caddy", p)
		}
	}
	if rem > 0 && groups[fullGroups] == 0 {
		return "", fmt.Errorf("IPv6 CIDR %s partial group includes zero and cannot be matched unambiguously on local_nginx; use /128, Cloudflare, or Caddy", p)
	}

	parts := make([]string, 0, fullGroups+1)
	for i := 0; i < fullGroups; i++ {
		parts = append(parts, fmt.Sprintf("%x", groups[i]))
	}
	if rem > 0 {
		lo := int(groups[fullGroups])
		hi := lo + (1 << (16 - rem)) - 1
		parts = append(parts, alignedHexGroupRegex(lo, hi))
	}
	if fullGroups == 7 && rem > 0 {
		return strings.Join(parts, ":"), nil
	}
	return strings.Join(parts, ":") + ":[0-9a-f:]+", nil
}

// alignedHexGroupRegex renders an exact RFC 5952 lowercase hex regex for an aligned power-of-2
// range [lo, hi] where 0 < lo <= hi <= 0xffff. Because lo > 0 is aligned, lo and hi have the
// exact same hex digit length and each nibble is an independent contiguous range.
func alignedHexGroupRegex(lo, hi int) string {
	loHex := fmt.Sprintf("%x", lo)
	hiHex := fmt.Sprintf("%x", hi)
	var b strings.Builder
	for i := 0; i < len(loHex); i++ {
		a, c := loHex[i], hiHex[i]
		if a == c {
			b.WriteByte(a)
		} else if a == '0' && c == 'f' {
			b.WriteString("[0-9a-f]")
		} else {
			b.WriteString(hexNibbleClass(a, c))
		}
	}
	return b.String()
}

func hexNibbleClass(lo, hi byte) string {
	const digits = "0123456789abcdef"
	iLo := strings.IndexByte(digits, lo)
	iHi := strings.IndexByte(digits, hi)
	if iLo < 0 || iHi < 0 || iLo >= iHi {
		return string(lo)
	}
	return "[" + digits[iLo:iHi+1] + "]"
}

// ParseKYUUWAFDescription extracts request_id and expiry timestamp from a KYUU-managed Cloudflare rule description.
func ParseKYUUWAFDescription(desc string) (managed bool, requestID string, expiresAt *time.Time) {
	if !strings.HasPrefix(desc, "KYUU ") {
		return false, "", nil
	}
	for _, field := range strings.Fields(desc) {
		if strings.HasPrefix(field, "req=") {
			requestID = strings.TrimPrefix(field, "req=")
		} else if strings.HasPrefix(field, "expires=") {
			if t, err := time.Parse(time.RFC3339, strings.TrimPrefix(field, "expires=")); err == nil {
				u := t.UTC()
				expiresAt = &u
			}
		}
	}
	return requestID != "", requestID, expiresAt
}

// canonicalWAFHeaderName formats a validated lowercase HTTP header name into standard title/acronym form
// (e.g. "x-original-url" -> "X-Original-URL", "x-forwarded-host" -> "X-Forwarded-Host").
func canonicalWAFHeaderName(lower string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(lower)), "-")
	for i, part := range parts {
		switch part {
		case "url", "uri", "ip", "id", "http", "https", "api":
			parts[i] = strings.ToUpper(part)
		case "":
		default:
			parts[i] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "-")
}

// DefaultAntiARTEXReconPaths returns high-signal credential-bridge and API schema paths targeted
// by autonomous AI pentest agents during low-and-slow reconnaissance.
func DefaultAntiARTEXReconPaths() []string {
	return []string{
		"/.env",
		"/.git/HEAD",
		"/id_rsa",
		"/backup.zip",
		"/openapi.json",
		"/api/v1/openapi.json",
		"/docs",
		"/redoc",
	}
}

// DefaultAntiARTEXProxyBypassHeaders returns reverse-proxy rewrite/override headers probed by
// autonomous agents attempting path-restriction or virtual-host bypasses.
func DefaultAntiARTEXProxyBypassHeaders() []string {
	return []string{
		"X-Original-URL",
		"X-Rewrite-URL",
		"X-Forwarded-Host",
	}
}

// DefaultAntiOCRAuthPaths returns authentication and CAPTCHA paths targeted by pure-Python OCR
// bursts and cross-Content-Type schema fuzzing.
func DefaultAntiOCRAuthPaths() []string {
	return []string{
		"/captcha",
		"/login",
		"/register",
		"/api/v1/auth/",
	}
}

// AntiARTEXWAFOptions configures deterministic Anti-ARTEX reconnaissance and proxy-bypass WAF rule presets.
type AntiARTEXWAFOptions struct {
	Backend      string
	ZoneID       string
	TargetID     string
	Action       WAFAction // defaults to WAFActionManagedChallenge
	SourceIPs    []string
	SourceCIDRs  []string
	Hostnames    []string
	PathPrefixes []string // defaults to DefaultAntiARTEXReconPaths() for recon trap
	HeaderExists []string // defaults to DefaultAntiARTEXProxyBypassHeaders() for proxy-bypass rule
	TTL          time.Duration
	DryRun       bool
	Reason       string
	AnomalyID    string
	Actor        string
}

// AntiOCRWAFOptions configures deterministic anti-OCR CAPTCHA and auth endpoint challenge/rate-limit WAF rules.
type AntiOCRWAFOptions struct {
	Backend      string
	ZoneID       string
	TargetID     string
	Action       WAFAction // defaults to WAFActionManagedChallenge (or WAFActionRateLimit when UseRateLimit/RateLimit set)
	SourceIPs    []string
	SourceCIDRs  []string
	Hostnames    []string
	PathPrefixes []string // defaults to DefaultAntiOCRAuthPaths()
	Methods      []string
	RateLimit    *WAFRateLimitSpec
	UseRateLimit bool
	TTL          time.Duration
	DryRun       bool
	Reason       string
	AnomalyID    string
	Actor        string
}

// BuildAntiARTEXReconTrapWAFRule constructs a validated-ready WAFRuleSpec that challenges or blocks
// credential-bridge and OpenAPI reconnaissance paths (or proxy-bypass headers when HeaderExists is
// supplied without PathPrefixes). Operator CIDRs and KYUU control/callback paths are automatically
// exempted during ValidateWAFRuleSpec.
func BuildAntiARTEXReconTrapWAFRule(opts AntiARTEXWAFOptions) WAFRuleSpec {
	action := opts.Action
	if action == "" {
		action = WAFActionManagedChallenge
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultAutoWAFTTL
	}
	pred := WAFRulePredicate{
		SourceIPs:   append([]string(nil), opts.SourceIPs...),
		SourceCIDRs: append([]string(nil), opts.SourceCIDRs...),
		Hostnames:   append([]string(nil), opts.Hostnames...),
	}
	if len(opts.HeaderExists) > 0 && len(opts.PathPrefixes) == 0 {
		pred.HeaderExists = append([]string(nil), opts.HeaderExists...)
	} else {
		if len(opts.PathPrefixes) > 0 {
			pred.PathPrefixes = append([]string(nil), opts.PathPrefixes...)
		} else {
			pred.PathPrefixes = DefaultAntiARTEXReconPaths()
		}
		if len(opts.HeaderExists) > 0 {
			pred.HeaderExists = append([]string(nil), opts.HeaderExists...)
		}
	}
	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		reason = "Anti-ARTEX reconnaissance and credential-bridge path protection"
	}
	return WAFRuleSpec{
		Backend:   opts.Backend,
		ZoneID:    opts.ZoneID,
		TargetID:  opts.TargetID,
		Name:      "anti-artex-recon-trap",
		Action:    action,
		Predicate: pred,
		TTL:       ttl,
		DryRun:    opts.DryRun,
		Reason:    reason,
		AnomalyID: opts.AnomalyID,
		Actor:     opts.Actor,
	}
}

// BuildAntiARTEXProxyBypassWAFRule constructs a WAFRuleSpec matching presence of reverse-proxy
// bypass headers (X-Original-URL, X-Rewrite-URL, X-Forwarded-Host) across any path, with automatic
// operator and KYUU control-path exemptions applied during validation.
func BuildAntiARTEXProxyBypassWAFRule(opts AntiARTEXWAFOptions) WAFRuleSpec {
	headers := opts.HeaderExists
	if len(headers) == 0 {
		headers = DefaultAntiARTEXProxyBypassHeaders()
	}
	action := opts.Action
	if action == "" {
		action = WAFActionManagedChallenge
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultAutoWAFTTL
	}
	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		reason = "Anti-ARTEX proxy-bypass header protection"
	}
	return WAFRuleSpec{
		Backend:  opts.Backend,
		ZoneID:   opts.ZoneID,
		TargetID: opts.TargetID,
		Name:     "anti-artex-proxy-bypass",
		Action:   action,
		Predicate: WAFRulePredicate{
			SourceIPs:    append([]string(nil), opts.SourceIPs...),
			SourceCIDRs:  append([]string(nil), opts.SourceCIDRs...),
			Hostnames:    append([]string(nil), opts.Hostnames...),
			HeaderExists: append([]string(nil), headers...),
		},
		TTL:       ttl,
		DryRun:    opts.DryRun,
		Reason:    reason,
		AnomalyID: opts.AnomalyID,
		Actor:     opts.Actor,
	}
}

// BuildAntiOCRCaptchaChallengeWAFRule constructs a WAFRuleSpec that challenges or rate-limits
// authentication and CAPTCHA endpoints when captcha_ocr_burst or cross_content_type_schema_fuzz
// anomalies are observed.
func BuildAntiOCRCaptchaChallengeWAFRule(opts AntiOCRWAFOptions) WAFRuleSpec {
	paths := opts.PathPrefixes
	if len(paths) == 0 {
		paths = DefaultAntiOCRAuthPaths()
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultAutoWAFTTL
	}
	rl := opts.RateLimit
	if rl == nil && (opts.UseRateLimit || opts.Action == WAFActionRateLimit) {
		rl = &WAFRateLimitSpec{
			RequestsPerPeriod:        15,
			PeriodSeconds:            60,
			MitigationTimeoutSeconds: 600,
			Characteristics:          []string{"ip.src"},
		}
	}
	action := opts.Action
	if action == "" {
		if rl != nil {
			action = WAFActionRateLimit
		} else {
			action = WAFActionManagedChallenge
		}
	}
	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		reason = "Anti-OCR auth and CAPTCHA challenge protection"
	}
	return WAFRuleSpec{
		Backend:  opts.Backend,
		ZoneID:   opts.ZoneID,
		TargetID: opts.TargetID,
		Name:     "anti-ocr-captcha-challenge",
		Action:   action,
		Predicate: WAFRulePredicate{
			SourceIPs:    append([]string(nil), opts.SourceIPs...),
			SourceCIDRs:  append([]string(nil), opts.SourceCIDRs...),
			Hostnames:    append([]string(nil), opts.Hostnames...),
			PathPrefixes: append([]string(nil), paths...),
			Methods:      append([]string(nil), opts.Methods...),
		},
		RateLimit: rl,
		TTL:       ttl,
		DryRun:    opts.DryRun,
		Reason:    reason,
		AnomalyID: opts.AnomalyID,
		Actor:     opts.Actor,
	}
}
