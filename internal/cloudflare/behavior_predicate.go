package cloudflare

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// Limits on the conditions of one behavior rule. They keep a rule readable in an approval message and,
// with maxCloudflareExprBytes, below Cloudflare's expression size limit.
const (
	maxBehaviorPaths     = 8
	maxBehaviorPathBytes = 96
	maxBehaviorFamilies  = 4
	maxBehaviorMarkers   = 4
	maxBehaviorHeaders   = 4
	maxBehaviorUATokens  = 4
	maxBehaviorJA4       = 4
	maxBehaviorASNs      = 3
	maxBehaviorHosts     = 4
)

// WAFBehaviorPredicate matches a request by what it does instead of where it comes from. At least two
// independent condition groups must be set: path (Paths, PathFamilies, RawPathMarkers), client (HeaderNames,
// UserAgentTokens), JA4, ASNs. Values inside a group are alternatives. Groups are combined with AND.
type WAFBehaviorPredicate struct {
	Paths           []string `json:"paths,omitempty"`            // exact paths, lower case
	PathFamilies    []string `json:"path_families,omitempty"`    // path prefixes, lower case
	RawPathMarkers  []string `json:"raw_path_markers,omitempty"` // fixed path-normalization sequences
	HeaderNames     []string `json:"header_names,omitempty"`     // fixed offensive-tool and proxy-bypass header names
	UserAgentTokens []string `json:"user_agent_tokens,omitempty"`
	JA4             []string `json:"ja4,omitempty"`
	ASNs            []uint32 `json:"asns,omitempty"`
}

func (b *WAFBehaviorPredicate) hasPath() bool {
	return len(b.Paths)+len(b.PathFamilies)+len(b.RawPathMarkers) > 0
}

func (b *WAFBehaviorPredicate) hasClient() bool {
	return len(b.HeaderNames)+len(b.UserAgentTokens) > 0
}

type behaviorPathClass int

const (
	behaviorPathRejected behaviorPathClass = iota // not a plain path, or longer than maxBehaviorPathBytes
	behaviorPathRoot                              // "/"
	behaviorPathCommon                            // pages, assets and API endpoints that ordinary clients request
	behaviorPathSession                           // sign-in, registration, recovery and callback pages
	behaviorPathSpecific
)

var (
	behaviorPathRe    = regexp.MustCompile(`^/[a-z0-9._~/-]{0,95}$`)
	behaviorFamilyRe  = regexp.MustCompile(`^(/(?:[a-z0-9._~-]{1,40}/){0,3}[a-z0-9._~-]{3,40}[-_])[a-z0-9]{4,64}$`)
	behaviorUATokenRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,39}/?$`)

	// JA4 is a_b_c: transport, TLS version, SNI flag, cipher and extension counts, ALPN, then two 12-digit hashes.
	// https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
	ja4Re = regexp.MustCompile(`^[tqd](?:1[0-3]|s[23]|d[123]|00)[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

	behaviorCommonPaths = map[string]bool{
		"/index.html": true, "/index.htm": true, "/index.php": true, "/home": true, "/about": true, "/contact": true,
		"/search": true, "/docs": true, "/status": true, "/health": true, "/healthz": true, "/readyz": true,
		"/livez": true, "/ping": true, "/metrics": true, "/api": true, "/api/v1": true, "/api/v2": true, "/v1": true,
		"/graphql": true, "/v1/models": true, "/v1/chat/completions": true, "/v1/completions": true,
		"/v1/embeddings": true, "/v1/messages": true, "/v1/responses": true, "/api/tags": true, "/api/chat": true,
		"/api/generate": true, "/manifest.json": true, "/robots.txt": true, "/sitemap.xml": true, "/ads.txt": true,
		"/security.txt": true, "/site.webmanifest": true,
	}
	behaviorStaticExtensions = map[string]bool{
		".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
		".svg": true, ".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true,
		".eot": true, ".mp4": true, ".webm": true, ".pdf": true,
	}
	behaviorSessionWords = map[string]bool{
		"login": true, "signin": true, "sign": true, "logon": true, "logout": true, "auth": true, "authorize": true,
		"oauth": true, "oauth2": true, "oidc": true, "saml": true, "sso": true, "callback": true, "session": true,
		"sessions": true, "token": true, "tokens": true, "register": true, "signup": true, "password": true,
		"reset": true, "forgot": true, "recover": true, "recovery": true, "verify": true, "otp": true, "mfa": true,
		"2fa": true, "account": true, "accounts": true,
	}

	// behaviorFamilyWords mark a prefix that a tool invented to learn what the site returns for a missing page.
	behaviorFamilyWords = []string{"nonexist", "non-exist", "notexist", "not-exist", "doesnotexist", "does-not-exist", "notfound", "not-found"}

	// behaviorRawPathMarkers are byte sequences that change how a path is normalized. Browsers resolve or never
	// emit them. "%2f" and "//" are left out because ordinary API clients and misjoined links send them.
	behaviorRawPathMarkers = []string{"..;", "%2e%2e", "%252e", "%252f", "%c0%ae", "%00"}

	// behaviorHeaderNames is the complete list of header names a behavior rule can test. Names from evidence are
	// never copied into an expression. X-Session-Token and X-Forwarded-Host are left out: ordinary software sends them.
	behaviorHeaderNames = map[string]bool{
		"x-artx-key":      true,
		"x-cairn-worker":  true,
		"x-implant-token": true,
		"x-original-url":  true,
		"x-rewrite-url":   true,
	}

	// behaviorGenericUATokens are HTTP library products. They identify a script, not an attacker, so they are used
	// only together with a specific path. Libraries that ship inside mobile apps and web front ends
	// (okhttp, java, axios, undici, node-fetch) are left out.
	behaviorGenericUATokens = map[string]bool{
		"python-requests/": true, "python-httpx/": true, "python-urllib/": true, "aiohttp/": true,
		"curl/": true, "wget/": true, "go-http-client/": true, "libwww-perl/": true,
	}
)

// ValidJA4 reports whether s is a well-formed JA4 fingerprint.
func ValidJA4(s string) bool { return ja4Re.MatchString(s) }

// ValidASN reports whether n is an AS number that can appear as a client network. Reserved values (RFC 7607,
// RFC 6793, RFC 7300) and private-use ranges (RFC 6996) are rejected.
func ValidASN(n uint32) bool {
	switch {
	case n == 0 || n == 23456 || n == 65535 || n == 4294967295:
		return false
	case n >= 64512 && n <= 65534, n >= 4200000000:
		return false
	}
	return true
}

func classifyBehaviorPath(p string) behaviorPathClass {
	if len(p) > maxBehaviorPathBytes || !behaviorPathRe.MatchString(p) || strings.Contains(p, "//") {
		return behaviorPathRejected
	}
	if isRootOnlyPath(p) {
		return behaviorPathRoot
	}
	trimmed := strings.TrimRight(p, "/")
	segments := strings.Split(strings.TrimPrefix(trimmed, "/"), "/")
	for _, seg := range segments {
		if seg == "." || seg == ".." {
			return behaviorPathRejected
		}
	}
	if behaviorCommonPaths[trimmed] || behaviorStaticExtensions[path.Ext(trimmed)] || strings.HasPrefix(trimmed, "/.well-known") {
		return behaviorPathCommon
	}
	for _, seg := range segments {
		for _, word := range strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if behaviorSessionWords[word] {
				return behaviorPathSession
			}
		}
	}
	return behaviorPathSpecific
}

// behaviorPathFamily returns the invented prefix of a missing-page probe, e.g. "/nonexistent-" for "/nonexistent-a1b2c3".
func behaviorPathFamily(p string) string {
	m := behaviorFamilyRe.FindStringSubmatch(p)
	if m == nil {
		return ""
	}
	// Without a digit the suffix can be a word on a real page, e.g. "/not-found-page".
	if !isBehaviorFamily(m[1]) || !strings.ContainsAny(p[len(m[1]):], "0123456789") {
		return ""
	}
	return m[1]
}

func isBehaviorFamily(prefix string) bool {
	last := prefix[strings.LastIndexByte(prefix, '/')+1:]
	for _, w := range behaviorFamilyWords {
		if strings.Contains(last, w) {
			return true
		}
	}
	return false
}

// behaviorUATokenStrength reports whether a token names offensive tooling (strong), an HTTP library (generic), or
// neither. Browser, crawler and unknown products are neither and are never matched.
func behaviorUATokenStrength(token string) (strong, generic bool) {
	if !behaviorUATokenRe.MatchString(token) {
		return false, false
	}
	if behaviorGenericUATokens[token] {
		return false, true
	}
	a := tarpit.ClassifyUserAgent(token)
	if a.Crawler != "" {
		return false, false
	}
	// A product name without a version is matched as a substring, so only distinctive scanner names qualify.
	return a.Scanner || (a.Artex && strings.HasSuffix(token, "/")), false
}

// validateBehaviorPredicate returns a normalized copy of b, or an error when the rule could match ordinary traffic.
func validateBehaviorPredicate(spec WAFRuleSpec, protectedPaths []string) (*WAFBehaviorPredicate, error) {
	b := spec.Predicate.Behavior
	if spec.Backend != WAFBackendCloudflare {
		return nil, fmt.Errorf("%w: behavior conditions require the cloudflare backend", ErrInvalidWAFRuleSpec)
	}
	p := spec.Predicate
	if len(p.SourceIPs)+len(p.SourceCIDRs)+len(p.PathPrefixes)+len(p.PathContains)+len(p.Methods)+len(p.UserAgentContains)+len(p.HeaderMatches)+len(p.HeaderExists) > 0 || spec.RateLimit != nil {
		return nil, fmt.Errorf("%w: behavior conditions cannot be combined with other match conditions", ErrInvalidWAFRuleSpec)
	}
	switch spec.Action {
	case WAFActionManagedChallenge, WAFActionJSChallenge:
	case WAFActionBlock:
		// Every client with the same TLS stack shares a JA4 value, and every customer of a network shares its ASN.
		if len(b.JA4)+len(b.ASNs) > 0 {
			return nil, fmt.Errorf("%w: behavior rules with a JA4 or ASN condition are at most a challenge", ErrWAFAntiLockoutBlocked)
		}
	default:
		return nil, fmt.Errorf("%w: behavior rules support managed_challenge, js_challenge and block", ErrInvalidWAFRuleSpec)
	}

	out := &WAFBehaviorPredicate{}
	allSpecific := true
	for _, raw := range b.Paths {
		v := strings.ToLower(strings.TrimSpace(raw))
		switch classifyBehaviorPath(v) {
		case behaviorPathRejected:
			return nil, fmt.Errorf("%w: invalid behavior path %q", ErrInvalidWAFRuleSpec, core.SanitizeUntrustedText(raw, 64))
		case behaviorPathRoot:
			return nil, fmt.Errorf("%w: behavior path %q is the site root", ErrWAFAntiLockoutBlocked, v)
		case behaviorPathCommon, behaviorPathSession:
			allSpecific = false
		}
		for _, prot := range protectedPaths {
			if pathsConflict(v, prot) {
				return nil, fmt.Errorf("%w: behavior path %q overlaps protected path %q", ErrWAFAntiLockoutBlocked, v, prot)
			}
		}
		out.Paths = appendCFUnique(out.Paths, v)
	}
	for _, raw := range b.PathFamilies {
		v := strings.ToLower(strings.TrimSpace(raw))
		if classifyBehaviorPath(v) == behaviorPathRejected || !isBehaviorFamily(v) {
			return nil, fmt.Errorf("%w: invalid behavior path family %q", ErrInvalidWAFRuleSpec, core.SanitizeUntrustedText(raw, 64))
		}
		out.PathFamilies = appendCFUnique(out.PathFamilies, v)
	}
	for _, raw := range b.RawPathMarkers {
		if !containsCF(behaviorRawPathMarkers, raw) {
			return nil, fmt.Errorf("%w: unknown raw path marker %q", ErrInvalidWAFRuleSpec, core.SanitizeUntrustedText(raw, 24))
		}
		out.RawPathMarkers = appendCFUnique(out.RawPathMarkers, raw)
	}
	for _, raw := range b.HeaderNames {
		v := strings.ToLower(strings.TrimSpace(raw))
		if !behaviorHeaderNames[v] {
			return nil, fmt.Errorf("%w: header %q is not available to behavior rules", ErrInvalidWAFRuleSpec, core.SanitizeUntrustedText(raw, 64))
		}
		out.HeaderNames = appendCFUnique(out.HeaderNames, v)
	}
	genericClient := false
	for _, raw := range b.UserAgentTokens {
		v := strings.ToLower(strings.TrimSpace(raw))
		strong, generic := behaviorUATokenStrength(v)
		if !strong && !generic {
			return nil, fmt.Errorf("%w: user agent product %q is not available to behavior rules", ErrWAFAntiLockoutBlocked, core.SanitizeUntrustedText(raw, 64))
		}
		genericClient = genericClient || generic
		out.UserAgentTokens = appendCFUnique(out.UserAgentTokens, v)
	}
	for _, raw := range b.JA4 {
		v := strings.TrimSpace(raw)
		if !ValidJA4(v) {
			return nil, fmt.Errorf("%w: invalid JA4 fingerprint %q", ErrInvalidWAFRuleSpec, core.SanitizeUntrustedText(raw, 40))
		}
		out.JA4 = appendCFUnique(out.JA4, v)
	}
	seenASN := map[uint32]bool{}
	for _, n := range b.ASNs {
		if !ValidASN(n) {
			return nil, fmt.Errorf("%w: invalid AS number %d", ErrInvalidWAFRuleSpec, n)
		}
		if !seenASN[n] {
			seenASN[n] = true
			out.ASNs = append(out.ASNs, n)
		}
	}
	for name, count := range map[string][2]int{
		"paths": {len(out.Paths), maxBehaviorPaths}, "path_families": {len(out.PathFamilies), maxBehaviorFamilies},
		"raw_path_markers": {len(out.RawPathMarkers), maxBehaviorMarkers}, "header_names": {len(out.HeaderNames), maxBehaviorHeaders},
		"user_agent_tokens": {len(out.UserAgentTokens), maxBehaviorUATokens}, "ja4": {len(out.JA4), maxBehaviorJA4},
		"asns": {len(out.ASNs), maxBehaviorASNs},
	} {
		if count[0] > count[1] {
			return nil, fmt.Errorf("%w: behavior %s has %d entries, at most %d", ErrInvalidWAFRuleSpec, name, count[0], count[1])
		}
	}

	groups := 0
	for _, set := range []bool{out.hasPath(), out.hasClient(), len(out.JA4) > 0, len(out.ASNs) > 0} {
		if set {
			groups++
		}
	}
	if groups < 2 || (!out.hasPath() && !out.hasClient()) {
		return nil, fmt.Errorf("%w: a behavior rule needs a path or client condition and one further independent condition", ErrWAFAntiLockoutBlocked)
	}
	// Values in the client group are alternatives, so one HTTP library makes the whole group generic. Without an
	// offensive-tool client the path is what separates the rule from ordinary visitors.
	if (genericClient || !out.hasClient()) && (!out.hasPath() || !allSpecific) {
		return nil, fmt.Errorf("%w: a behavior rule on a common or sign-in path needs an offensive-tool client condition", ErrWAFAntiLockoutBlocked)
	}
	sort.Strings(out.Paths)
	sort.Strings(out.PathFamilies)
	sort.Strings(out.RawPathMarkers)
	sort.Strings(out.HeaderNames)
	sort.Strings(out.UserAgentTokens)
	sort.Strings(out.JA4)
	sort.Slice(out.ASNs, func(i, j int) bool { return out.ASNs[i] < out.ASNs[j] })
	return out, nil
}

// compileBehaviorClauses renders a validated behavior predicate as wirefilter clauses joined with AND by the caller.
//
// Fields, operators and plan requirements, read in December 2026:
//   - cf.bot_management.ja4 (String) "Requires a Cloudflare Enterprise plan with Bot Management enabled."
//     https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.bot_management.ja4/
//   - ip.src.asnum (Number), no plan requirement stated
//     https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/ip.src.asnum/
//   - cf.client.bot (Boolean) "Indicates whether the request originated from a known good bot or crawler.", no plan
//     requirement stated. Search engine crawlers and uptime monitors are verified bot categories.
//     https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.client.bot/
//     https://developers.cloudflare.com/bots/concepts/bot/verified-bots/
//   - raw.http.request.uri.path (String) "The raw URI path of the request without any transformation."
//     https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/raw.http.request.uri.path/
//   - "in" accepts String and Number lists separated by spaces; string comparison is case-sensitive, so lower() is applied
//     https://developers.cloudflare.com/ruleset-engine/rules-language/operators/
//     https://developers.cloudflare.com/ruleset-engine/rules-language/functions/
func compileBehaviorClauses(b *WAFBehaviorPredicate) []string {
	var clauses []string
	var paths []string
	if len(b.Paths) > 0 {
		paths = append(paths, fmt.Sprintf(`lower(http.request.uri.path) in {%s}`, cfQuoteList(b.Paths)))
	}
	for _, v := range b.PathFamilies {
		paths = append(paths, fmt.Sprintf(`starts_with(lower(http.request.uri.path), %s)`, cfQuote(v)))
	}
	for _, v := range b.RawPathMarkers {
		paths = append(paths, fmt.Sprintf(`lower(raw.http.request.uri.path) contains %s`, cfQuote(v)))
	}
	clauses = appendCFAlternatives(clauses, paths)

	var client []string
	for _, v := range b.HeaderNames {
		client = append(client, fmt.Sprintf(`any(lower(http.request.headers.names[*])[*] == %s)`, cfQuote(v)))
	}
	for _, v := range b.UserAgentTokens {
		client = append(client, fmt.Sprintf(`lower(http.user_agent) contains %s`, cfQuote(v)))
	}
	clauses = appendCFAlternatives(clauses, client)

	if len(b.JA4) > 0 {
		clauses = append(clauses, fmt.Sprintf(`cf.bot_management.ja4 in {%s}`, cfQuoteList(b.JA4)))
	}
	if len(b.ASNs) > 0 {
		nums := make([]string, len(b.ASNs))
		for i, n := range b.ASNs {
			nums[i] = fmt.Sprintf("%d", n)
		}
		clauses = append(clauses, fmt.Sprintf(`ip.src.asnum in {%s}`, strings.Join(nums, " ")))
	}
	return append(clauses, `not cf.client.bot`)
}

func appendCFAlternatives(clauses, alternatives []string) []string {
	switch len(alternatives) {
	case 0:
		return clauses
	case 1:
		return append(clauses, alternatives[0])
	default:
		return append(clauses, "("+strings.Join(alternatives, " or ")+")")
	}
}

func cfQuoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = cfQuote(v)
	}
	return strings.Join(quoted, " ")
}

func containsCF(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// BehaviorRequest is one request from an access log.
type BehaviorRequest struct {
	SourceIP  string
	Host      string
	Path      string // as logged, without the query string
	UserAgent string
}

// BehaviorAssessable reports whether an access log holds every field that spec tests. Access logs carry the path
// and User-Agent, but not all header names, the JA4 fingerprint or the ASN.
func BehaviorAssessable(spec WAFRuleSpec) bool {
	b := spec.Predicate.Behavior
	return b != nil && len(b.HeaderNames)+len(b.JA4)+len(b.ASNs) == 0
}

// MatchesBehaviorRequest evaluates spec against a logged request. A request without a logged host is treated as
// a match on the host condition, and verified bots are not recognized, so the result can only over-count.
func MatchesBehaviorRequest(spec WAFRuleSpec, req BehaviorRequest) bool {
	b := spec.Predicate.Behavior
	if !BehaviorAssessable(spec) {
		return false
	}
	addr, err := netip.ParseAddr(req.SourceIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range spec.Predicate.ExcludeCIDRs {
		if p, err := core.ParseAddrOrPrefix(raw); err == nil && p.Contains(addr) {
			return false
		}
	}
	if host := behaviorHost(req.Host); host != "" && len(spec.Predicate.Hostnames) > 0 && !containsCF(spec.Predicate.Hostnames, host) {
		return false
	}
	for _, ex := range spec.Predicate.ExcludePaths {
		if strings.HasPrefix(req.Path, ex) {
			return false
		}
	}
	lowerPath := strings.ToLower(req.Path)
	pathOK := !b.hasPath() || containsCF(b.Paths, lowerPath)
	for _, v := range b.PathFamilies {
		pathOK = pathOK || strings.HasPrefix(lowerPath, v)
	}
	for _, v := range b.RawPathMarkers {
		pathOK = pathOK || strings.Contains(lowerPath, v)
	}
	if !pathOK {
		return false
	}
	ua := strings.ToLower(req.UserAgent)
	for _, v := range b.UserAgentTokens {
		if strings.Contains(ua, v) {
			return true
		}
	}
	return !b.hasClient()
}

// behaviorHost returns a DNS name in lower case, or "" for an address, a malformed value, or a single label.
func behaviorHost(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	if len(h) > 253 || !strings.Contains(h, ".") || strings.Contains(h, "..") || !safeHostRe.MatchString(h) {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return h
}
