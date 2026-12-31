package tarpit

import (
	"cmp"
	"encoding/json"
	"hash/maphash"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/egress"
)

const (
	// maxRawTargetBytes bounds how much of a request target (path plus query) is inspected. The path is resolved as a whole.
	maxRawTargetBytes = 16 * 1024
	// maxMarkerHeaders and maxMarkerHeaderBytes bound the header values inspected per request.
	maxMarkerHeaders          = 64
	maxMarkerHeaderBytes      = 2048
	maxMarkerHeaderTotalBytes = 32 * 1024
	// maxMarkerBodyBytes bounds the body text inspected per request.
	maxMarkerBodyBytes = 8 * 1024
	// maxQueryPairs bounds the query parameters inspected per request.
	maxQueryPairs = 64
	// maxOOBCandidates bounds the hostname lookups per inspected text.
	maxOOBCandidates = 64
	// maxPathSegments bounds the path segments classified per request.
	maxPathSegments = 32
)

// Marker strength. A weak marker also occurs in ordinary traffic and only adds score.
const (
	markerNone   uint8 = 0
	markerWeak   uint8 = 1
	markerStrong uint8 = 2
)

// RequestInspection holds the raw parts of one request. Values are read in memory only.
type RequestInspection struct {
	// RawTarget is the request target as received (path and query), before decoding or normalization.
	RawTarget string
	Host      string
	Header    http.Header
	Body      string
}

// RequestMarkers holds what InspectRequest derived from one request. It carries names and flags,
// never a header, parameter or token value.
type RequestMarkers struct {
	// RawPath is the path as received, lowercased and bounded. It keeps "//", "/./" and encoded slashes.
	RawPath string
	// CanonicalPath is the path after percent-decoding and path normalization.
	CanonicalPath string
	filePath      string // see FilePath, empty if it is the CanonicalPath
	// OffensiveHeader is the entry of the built-in header list that matched, for example "X-ARTX-KEY".
	OffensiveHeader string
	// OOBService and OOBKind name the matched entry of the oob_capture_service list.
	OOBService string
	OOBKind    string

	pathTrick          uint8
	forgedOAuth        uint8
	sessionTokenHeader bool
	// resetTokenKey is a hash with a per-process random seed. It tells tokens apart within this process
	// and cannot be compared or reversed outside it.
	resetTokenKey uint64
	// targetKey is a hash of the same kind over the path and query as received.
	targetKey uint64
	// refererKey is a hash of the same kind over the canonical path of the page on this site that sent the request.
	refererKey uint64
}

var markerHashSeed = maphash.MakeSeed()

func markerHash(s string) uint64 {
	h := maphash.String(markerHashSeed, s)
	if h == 0 {
		return 1 // 0 means "not set"
	}
	return h
}

// InspectRequest derives RequestMarkers from the raw request parts.
func InspectRequest(in RequestInspection) RequestMarkers {
	target := in.RawTarget
	if len(target) > maxRawTargetBytes {
		target = target[:maxRawTargetBytes]
	}
	body := in.Body
	if len(body) > maxMarkerBodyBytes {
		body = body[:maxMarkerBodyBytes]
	}
	rawPath, _ := splitRawTarget(in.RawTarget)
	_, rawQuery := splitRawTarget(target)

	m := RequestMarkers{targetKey: markerHash(target)}
	m.setPath(rawPath)
	m.OffensiveHeader, m.sessionTokenHeader = matchOffensiveHeaders(in.Header)
	m.forgedOAuth = classifyOAuthCallback(m.CanonicalPath, rawQuery)
	m.resetTokenKey = resetTokenKey(m.CanonicalPath, rawQuery, body)
	m.OOBService, m.OOBKind = matchOOBCallback(target, body, in.Host, in.Header)
	m.refererKey = refererKey(in.Header.Get("Referer"), in.Host)
	return m
}

// refererKey returns the key of the page in a Referer header. Without a Host in the log the address of the site is not
// known, and "/" also belongs to every other site.
func refererKey(referer, host string) uint64 {
	if len(referer) > maxRawTargetBytes {
		return 0
	}
	u, err := url.Parse(strings.TrimSpace(referer))
	if err != nil || u.Host == "" {
		return 0
	}
	var page RequestMarkers
	page.setPath(u.EscapedPath())
	if h := normalizeDetectorHost(host); (h == "" && page.CanonicalPath == "/") || (h != "" && h != normalizeDetectorHost(u.Host)) {
		return 0
	}
	return markerHash(page.CanonicalPath)
}

// RequestTarget returns the request target as received. Go keeps it in RequestURI for server requests.
func RequestTarget(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.RequestURI != "" {
		return r.RequestURI
	}
	if r.URL == nil {
		return ""
	}
	if r.URL.RawQuery == "" {
		return r.URL.EscapedPath()
	}
	return r.URL.EscapedPath() + "?" + r.URL.RawQuery
}

func splitRawTarget(target string) (path, query string) {
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	path, query, _ = strings.Cut(OriginForm(target), "?")
	return path, query
}

// OriginForm cuts the site off a request target with a whole address, as in "GET http://host/path". Web servers take any
// scheme there.
func OriginForm(target string) string {
	scheme, rest, ok := strings.Cut(target, "://")
	if !ok || scheme == "" || strings.TrimFunc(strings.ToLower(scheme), func(r rune) bool {
		return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'
	}) != "" {
		return target
	}
	i := strings.IndexAny(rest, "/?")
	switch {
	case i < 0:
		return "/"
	case rest[i] == '?':
		return "/" + rest[i:]
	}
	return rest[i:]
}

// strongPathTricks are spellings that ordinary clients do not produce for a path they also request in
// plain form: browsers and HTTP libraries resolve dot segments, and do not encode dots. Package
// registries and code hosts use "%2f" inside identifiers, but never next to the plain spelling, and the
// signal needs a refused plain spelling first.
var strongPathTricks = []string{
	"..;", "/;/", "/./", "/../", "\\", "%2f", "%2e", "%5c", "%252f", "%252e", "%255c",
}

// setPath fills in what the path as received tells.
func (m *RequestMarkers) setPath(path string) {
	lower, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(path)), "?")
	trick := markerNone
	for _, t := range strongPathTricks {
		if strings.Contains(lower, t) {
			trick = markerStrong
			break
		}
	}
	if trick == markerNone && (strings.HasSuffix(lower, "/.") || strings.HasSuffix(lower, "/..") || strings.HasSuffix(lower, "/;")) {
		trick = markerStrong
	}
	if trick == markerNone {
		// "//" also comes from a client that joins a base URL and a path without trimming.
		if strings.Contains(strings.ReplaceAll(lower, "://", ":"), "//") {
			trick = markerWeak
		}
	}

	decoded := lower
	for i := 0; i < 2; i++ {
		next, changed := decodePercent(decoded)
		if !changed {
			break
		}
		decoded = strings.ToLower(next)
	}
	m.RawPath, m.pathTrick = truncateUTF8(cmp.Or(lower, "/"), maxDetectorRouteBytes), trick
	m.CanonicalPath, m.filePath = resolvePath(decoded), ""
	if strings.Contains(decoded, "\\") {
		m.CanonicalPath, m.filePath = resolvePath(strings.ReplaceAll(decoded, "\\", "/")), m.CanonicalPath
	}
}

// FilePath returns the path under which a server on Linux looks for a file. There a backslash is part of a name.
func (m *RequestMarkers) FilePath() string { return cmp.Or(m.filePath, m.CanonicalPath) }

// resolvePath resolves the dot segments of a path and cuts the parameters off the others.
func resolvePath(path string) string {
	kept := make([]string, 0, 8)
	for seg := range strings.SplitSeq(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		switch seg {
		case "", ".":
		case "..":
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
		default:
			kept = append(kept, seg)
		}
	}
	kept = kept[:min(len(kept), maxDetectorRouteBytes)]
	return truncateUTF8("/"+strings.Join(kept, "/"), maxDetectorRouteBytes)
}

// decodePercent decodes valid %XX sequences and leaves everything else in place.
func decodePercent(s string) (string, bool) {
	if strings.IndexByte(s, '%') < 0 {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, okHi := fromHex(s[i+1])
			lo, okLo := fromHex(s[i+2])
			if okHi && okLo {
				b.WriteByte(hi<<4 | lo)
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), changed
}

func fromHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isAlnumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// pathSegments returns the non-empty segments of a lowercased path, at most maxPathSegments.
func pathSegments(route string) []string {
	out := make([]string, 0, 8)
	for _, seg := range strings.Split(route, "/") {
		if seg == "" {
			continue
		}
		out = append(out, seg)
		if len(out) == maxPathSegments {
			break
		}
	}
	return out
}

// segmentWords splits a lowercased segment on everything that is not a letter or digit.
func segmentWords(seg string) []string {
	return strings.FieldsFunc(seg, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
}

// Offensive tool headers. Only names are matched; values are neither read nor kept.
const (
	headerARTXKey          = "X-ARTX-KEY"      // ARTEX console and API key
	headerImplantToken     = "X-Implant-Token" // CyberStrikeAI beacon
	headerCyberStrike      = "X-CyberStrike-*" // CyberStrike header family
	headerCyberStrikeStart = "x-cyberstrike-"
	headerCairnWorker      = "X-Cairn-Worker" // Cairn, as reported by others
)

func matchOffensiveHeaders(h http.Header) (offensive string, sessionToken bool) {
	for k, vals := range h {
		if len(vals) == 0 || vals[0] == "" || vals[0] == "-" { // "-" is an unset field in access logs
			continue
		}
		name := strings.ToLower(strings.TrimSpace(k))
		match := ""
		switch {
		case name == "x-artx-key":
			match = headerARTXKey
		case name == "x-implant-token":
			match = headerImplantToken
		case name == "x-cairn-worker":
			match = headerCairnWorker
		case strings.HasPrefix(name, headerCyberStrikeStart):
			match = headerCyberStrike
		case name == "x-session-token":
			sessionToken = true
		}
		// Map order is random: keep the first name in sort order.
		if match != "" && (offensive == "" || match < offensive) {
			offensive = match
		}
	}
	return offensive, sessionToken
}

type rawParam struct {
	key, value string // key lowercased and decoded, value as received
}

func rawQueryParams(rawQuery string) []rawParam {
	if rawQuery == "" {
		return nil
	}
	out := make([]rawParam, 0, 8)
	for rawQuery != "" && len(out) < maxQueryPairs {
		pair := rawQuery
		if i := strings.IndexByte(rawQuery, '&'); i >= 0 {
			pair, rawQuery = rawQuery[:i], rawQuery[i+1:]
		} else {
			rawQuery = ""
		}
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		key, _ = decodePercent(key)
		out = append(out, rawParam{key: strings.ToLower(strings.TrimSpace(key)), value: value})
	}
	return out
}

// classifyOAuthCallback grades an OAuth callback whose code or state cannot come from a provider.
// Field reports show callback requests with code=AAAA and a state that is not valid base64.
//
// "undefined" and "null" are left out because front-end bugs produce them. An all-digit code without
// a state is left out because payment gateways send a result code to URLs named callback.
func classifyOAuthCallback(canonicalPath, rawQuery string) uint8 {
	if rawQuery == "" {
		return markerNone
	}
	var code, state string
	var hasCode, hasState bool
	for _, p := range rawQueryParams(rawQuery) {
		switch p.key {
		case "code":
			code, hasCode = p.value, true
		case "state":
			state, hasState = p.value, true
		}
	}
	if !hasCode || code == "" || !isOAuthCallbackPath(canonicalPath, hasState) {
		return markerNone
	}
	code, _ = decodePercent(code)
	codeBad := isPlaceholderValue(code)
	if codeBad && !hasState && isAllDigits(code) {
		return markerNone
	}
	stateBad := false
	if hasState && state != "" {
		decoded, _ := decodePercent(state)
		stateBad = isPlaceholderValue(decoded) || isUndecodableState(decoded)
	}
	switch {
	case codeBad && stateBad:
		return markerStrong
	case codeBad:
		return markerWeak
	case stateBad && len(code) < 8: // provider codes are longer than 8 characters
		return markerWeak
	}
	return markerNone
}

func isOAuthCallbackPath(path string, hasState bool) bool {
	for _, seg := range pathSegments(path) {
		if strings.Contains(seg, "callback") || seg == "signin-oidc" {
			return true
		}
		if hasState && (strings.HasPrefix(seg, "oauth") || strings.HasPrefix(seg, "oidc") || seg == "sso") {
			return true
		}
	}
	return false
}

var placeholderValues = map[string]bool{
	"test": true, "testcode": true, "teststate": true, "test123": true, "abc": true, "abcd": true, "abc123": true,
	"abcdef": true, "foo": true, "bar": true, "foobar": true, "asdf": true, "xyz": true, "code": true, "state": true,
	"123": true, "1234": true, "12345": true, "123456": true, "example": true, "placeholder": true,
}

func isPlaceholderValue(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || len(v) > 64 {
		return false
	}
	if placeholderValues[v] {
		return true
	}
	for _, prefix := range []string{"notvalid", "invalid", "fake", "bogus", "dummy"} {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	if len(v) < 3 {
		return false
	}
	return strings.Count(v, v[:1]) == len(v)
}

// isUndecodableState reports a state that is neither base64, a token, JSON, a URL nor a delimited list.
func isUndecodableState(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") || strings.HasPrefix(v, "/") || strings.Contains(v, "://") {
		return false
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c < 0x20 || c == 0x7f:
			return true
		case c == '!' || c == '`' || c == '^' || c == '\\' || c == '<' || c == '>':
			return true
		case c == '%': // left over from an invalid escape sequence
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

type recoveryKind uint8

const (
	recoveryNone recoveryKind = iota
	recoveryReset
	recoveryRegister
)

// recoveryRoute describes an account-recovery or registration route. Segments after tokenIndex are
// token material.
type recoveryRoute struct {
	kind       recoveryKind
	base       string
	tokenIndex int // index into the path segments, -1 when the path carries no token
}

var recoverySegments = map[string]recoveryKind{
	"forgotpassword": recoveryReset, "forgotpasswd": recoveryReset, "forgot": recoveryReset, "passwordforgot": recoveryReset,
	"lostpassword": recoveryReset, "recoverpassword": recoveryReset, "passwordrecovery": recoveryReset,
	"accountrecovery": recoveryReset, "resetpassword": recoveryReset, "passwordreset": recoveryReset,
	"resetpasswd": recoveryReset, "resettoken": recoveryReset, "requestpasswordreset": recoveryReset,
	"register": recoveryRegister, "registration": recoveryRegister, "signup": recoveryRegister,
	"createaccount": recoveryRegister, "accountcreate": recoveryRegister,
}

// recoveryStepSegments follow a recovery segment without being a token.
var recoveryStepSegments = map[string]bool{
	"confirm": true, "complete": true, "done": true, "request": true, "new": true, "edit": true, "email": true,
	"verify": true, "validate": true, "init": true, "start": true, "finish": true, "finalize": true, "token": true, "code": true,
	"password": true, "reset": true, "link": true, "send": true, "resend": true, "success": true, "sent": true, "change": true,
}

// registerOtherObjects are things that are registered in bulk by ordinary software: push tokens, devices, webhooks.
var registerOtherObjects = map[string]bool{
	"device": true, "devices": true, "push": true, "webhook": true, "webhooks": true, "service": true, "services": true,
	"client": true, "clients": true, "node": true, "nodes": true, "agent": true, "agents": true, "sensor": true, "sensors": true,
	"instance": true, "instances": true, "notification": true, "notifications": true, "fcm": true, "apns": true, "worker": true,
	"oauth": true, "oauth2": true, "connect": true,
}

func classifyRecoveryRoute(segs []string) recoveryRoute {
	accountContext, otherObject := false, false
	for i, seg := range segs {
		if i >= maxPathSegments {
			break
		}
		words := segmentWords(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(seg, ".php"), ".aspx"), ".html"))
		compact := strings.Join(words, "")
		kind := recoverySegments[compact]
		switch compact {
		case "reset", "recover", "recovery": // also names of unrelated actions deeper in a path
			kind = recoveryNone
			if accountContext || i == 0 {
				kind = recoveryReset
			}
		}
		if kind == recoveryRegister && otherObject {
			kind = recoveryNone
		}
		if kind != recoveryNone {
			rr := recoveryRoute{kind: kind, tokenIndex: -1}
			end := i + 1
			for end < len(segs) && recoveryStepSegments[segs[end]] {
				end++
			}
			rr.base = "/" + strings.Join(segs[:end], "/")
			if kind == recoveryReset && end < len(segs) {
				rr.tokenIndex = end
			}
			return rr
		}
		for _, w := range words {
			switch w {
			case "password", "passwords", "passwd", "account", "accounts", "auth", "user", "users":
				accountContext = true
			}
			if registerOtherObjects[w] {
				otherObject = true
			}
		}
	}
	return recoveryRoute{tokenIndex: -1}
}

var resetTokenParams = map[string]bool{
	"token": true, "reset_token": true, "resettoken": true, "reset-token": true, "reset_password_token": true,
	"password_reset_token": true, "key": true, "reset_key": true, "code": true, "reset_code": true, "otp": true, "pin": true,
}

// resetTokenKey returns the hash of the reset token presented on a recovery route, or 0.
func resetTokenKey(canonicalPath, rawQuery, body string) uint64 {
	segs := pathSegments(canonicalPath)
	rr := classifyRecoveryRoute(segs)
	if rr.kind != recoveryReset {
		return 0
	}
	for _, p := range rawQueryParams(rawQuery) {
		if resetTokenParams[p.key] && p.value != "" {
			return markerHash(p.value)
		}
	}
	if rr.tokenIndex >= 0 {
		return markerHash(strings.Join(segs[rr.tokenIndex:], "/"))
	}
	body = strings.TrimSpace(body)
	switch {
	case strings.HasPrefix(body, "{"):
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(body), &obj) != nil {
			return 0
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := string(obj[k]); resetTokenParams[strings.ToLower(k)] && v != `""` && v != "null" {
				return markerHash(v)
			}
		}
	case strings.Contains(body, "="):
		for _, p := range rawQueryParams(body) {
			if resetTokenParams[p.key] && p.value != "" {
				return markerHash(p.value)
			}
		}
	}
	return 0
}

// RedactRecoveryToken removes the token segments from password-reset paths such as /reset-password/<token>.
// Other paths are returned unchanged.
func RedactRecoveryToken(path string) string {
	if len(path) > maxRawTargetBytes {
		path = path[:maxRawTargetBytes]
	}
	segs := pathSegments(strings.ToLower(path))
	rr := classifyRecoveryRoute(segs)
	if rr.tokenIndex < 0 {
		return path
	}
	return rr.base + "/"
}

// provenanceHeaders name where a request came from. A click on a link in a request bin, or a site
// published through a quick tunnel, puts those hosts here in ordinary traffic.
var provenanceHeaders = map[string]bool{
	"host": true, "referer": true, "origin": true, "x-forwarded-host": true, "x-original-host": true, "forwarded": true, "via": true,
}

type oobTextIndex struct {
	matcher *egress.OOBMatcher
	domains []string
}

var loadOOBTextIndex = sync.OnceValue(func() oobTextIndex {
	m, err := egress.DefaultOOBMatcher()
	if err != nil {
		return oobTextIndex{}
	}
	var domains []string
	for _, svc := range m.Services() {
		for _, d := range svc.Domains {
			domains = append(domains, strings.TrimPrefix(d, "*."))
		}
	}
	sort.Strings(domains)
	return oobTextIndex{matcher: m, domains: domains}
})

type oobMatch struct {
	service, kind string
}

// isBlindInjectionKind reports services whose only use is to confirm blind injection.
func isBlindInjectionKind(kind string) bool {
	return kind == egress.OOBKindOAST || kind == egress.OOBKindDNSLog
}

// prefer reports whether m replaces cur: blind-injection services first, then the smaller name, so the
// result does not depend on map order.
func (m oobMatch) prefer(cur oobMatch) bool {
	if cur.service == "" {
		return true
	}
	if a, b := isBlindInjectionKind(m.kind), isBlindInjectionKind(cur.kind); a != b {
		return a
	}
	return m.service < cur.service
}

// matchOOBCallback looks for a hostname of the oob_capture_service list in the target, body and headers.
func matchOOBCallback(target, body, host string, h http.Header) (service, kind string) {
	idx := loadOOBTextIndex()
	if idx.matcher == nil {
		return "", ""
	}
	var best oobMatch
	idx.scan(target, false, &best)
	idx.scan(body, false, &best)
	idx.scan(host, true, &best)

	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	if len(names) > maxMarkerHeaders {
		names = names[:maxMarkerHeaders]
	}
	budget := maxMarkerHeaderTotalBytes
	for _, k := range names {
		blindOnly := provenanceHeaders[strings.ToLower(strings.TrimSpace(k))]
		for i, v := range h[k] {
			if i == 4 || budget <= 0 {
				break
			}
			v = v[:min(len(v), maxMarkerHeaderBytes, budget)]
			budget -= len(v)
			idx.scan(v, blindOnly, &best)
		}
	}
	return best.service, best.kind
}

// scan checks text as received and after one and two rounds of percent-decoding.
func (idx oobTextIndex) scan(text string, blindOnly bool, best *oobMatch) {
	if len(text) < 6 { // shorter than the shortest listed domain
		return
	}
	cur := text
	for round := 0; ; round++ {
		idx.scanPlain(strings.ToLower(cur), blindOnly, best)
		if round == 2 {
			return
		}
		next, changed := decodePercent(cur)
		if !changed {
			return
		}
		cur = next
	}
}

func (idx oobTextIndex) scanPlain(lower string, blindOnly bool, best *oobMatch) {
	candidates := 0
	for _, domain := range idx.domains {
		for from := 0; from < len(lower); {
			i := strings.Index(lower[from:], domain)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(domain)
			from = end
			if candidates++; candidates > maxOOBCandidates {
				return
			}
			for start > 0 && end-start < 253 && isHostByte(lower[start-1]) {
				start--
			}
			for end < len(lower) && end-start < 253 && isHostByte(lower[end]) {
				end++
			}
			svc, ok := idx.matcher.Lookup(strings.Trim(lower[start:end], ".-_"))
			if !ok || (blindOnly && !isBlindInjectionKind(svc.Kind)) {
				continue
			}
			if m := (oobMatch{service: svc.Name, kind: svc.Kind}); m.prefer(*best) {
				*best = m
			}
		}
	}
}

func isHostByte(c byte) bool {
	return isAlnumByte(c) || c == '.' || c == '-' || c == '_'
}
