package target

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

const (
	// Shorter strings than this are not credentials of any supported provider.
	minKeyWordLength = 16
	// Longer unbroken words are embedded fonts, images, and WebAssembly.
	maxKeyWordLength = 4096
	maxNamedLiteral  = 200
	maxPEMLength     = 16 << 10
	// A PEM header alone is a parser constant in crypto libraries; the smallest PKCS#8 key body is 64 characters.
	minPEMBodyLength = 64
	// Characters of context read on each side of a Google API key to tell which product it belongs to.
	googleKeyContext = 300
	// Bits per character. English words and identifiers stay below 3.0; random hex is about 3.7 at 32 characters.
	minSecretEntropy = 3.0
)

// Key kinds that are public by design, or not known to be secret. They are informational.
const (
	keyStripePublishable   = "stripe_publishable_key"
	keyClerkPublishable    = "clerk_publishable_key"
	keyFirebaseWeb         = "firebase_web_api_key"
	keyGoogleMaps          = "google_maps_browser_key"
	keyGoogleAPI           = "google_api_key"
	keySentryDSN           = "sentry_dsn"
	keySupabaseAnon        = "supabase_anon_key"
	keySupabasePublishable = "supabase_publishable_key"
	keyReCAPTCHASite       = "recaptcha_site_key"
	keyPostHogProject      = "posthog_project_key"
	keySegmentWrite        = "segment_write_key"
	keyMapboxPublic        = "mapbox_public_token"
	keyJWT                 = "jwt"
	keyUnclassifiedClient  = "unclassified_client_key"
)

// bundleKey is one key found in browser-delivered content. The value is hashed while scanning and never kept.
type bundleKey struct {
	rule        string
	name        string
	public      bool
	severity    core.RiskLevel
	offset      int
	source      string // module path inside a source map
	sourceIndex int
	fingerprint string
}

type keyLocation struct {
	path, source string
	offset       int
}

type bundleKeyEntry struct {
	bundleKey
	locations     []keyLocation
	locationCount int
}

func (e bundleKeyEntry) locationData() []map[string]any {
	out := make([]map[string]any, 0, len(e.locations))
	for _, l := range e.locations {
		loc := map[string]any{"path": l.path, "offset": l.offset}
		if l.source != "" {
			loc["source_module"] = l.source
		}
		out = append(out, loc)
	}
	return out
}

// bundleKeySet merges the same key seen in several files.
type bundleKeySet struct {
	entries map[string]*bundleKeyEntry
	order   []string
}

func newBundleKeySet() *bundleKeySet {
	return &bundleKeySet{entries: make(map[string]*bundleKeyEntry)}
}

func (s *bundleKeySet) add(path, source string, keys []bundleKey) {
	for _, k := range keys {
		e, ok := s.entries[k.fingerprint]
		if !ok {
			// Secrets are always kept; public keys stop at the cap.
			if len(s.order) >= maxBundleKeyFacts && (k.public || len(s.order) >= 2*maxBundleKeyFacts) {
				continue
			}
			e = &bundleKeyEntry{bundleKey: k}
			s.entries[k.fingerprint] = e
			s.order = append(s.order, k.fingerprint)
		} else if e.public && !k.public {
			e.bundleKey = k // the same value named as a secret elsewhere
		}
		e.locationCount++
		if len(e.locations) < maxKeyLocations {
			e.locations = append(e.locations, keyLocation{path: path, source: source, offset: k.offset})
		}
	}
}

func (s *bundleKeySet) list() []bundleKeyEntry {
	out := make([]bundleKeyEntry, 0, len(s.order))
	for _, fp := range s.order {
		out = append(out, *s.entries[fp])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].public != out[j].public {
			return !out[i].public
		}
		return out[i].severity.Weight() > out[j].severity.Weight()
	})
	return out
}

// scannerMarkers are literals present in every token format of the internal/secrets token detectors.
// They select which words are handed to secrets.ScanContent. TestScannerMarkersCoverSecretsDetectors
// fails when a listed detector stops being reached.
var scannerMarkers = []string{
	"AKIA", "ASIA", "ABIA", "ACCA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"xox", "hooks.slack.com", "sk_", "rk_", "sk-",
}

// webKeyDetector covers formats internal/secrets has no pattern for, which appear mostly in browser code.
type webKeyDetector struct {
	rule     string
	markers  []string
	re       *regexp.Regexp
	public   bool
	severity core.RiskLevel
}

var webKeyDetectors = []webKeyDetector{
	{rule: "supabase_secret_key", markers: []string{"sb_secret_"}, re: regexp.MustCompile(`\bsb_secret_[A-Za-z0-9_-]{16,}`), severity: core.RiskCritical},
	{rule: keySupabasePublishable, markers: []string{"sb_publishable_"}, re: regexp.MustCompile(`\bsb_publishable_[A-Za-z0-9_-]{16,}`), public: true},
	{rule: keyStripePublishable, markers: []string{"pk_live_", "pk_test_"}, re: regexp.MustCompile(`\bpk_(?:live|test)_[A-Za-z0-9]{16,}`), public: true},
	{rule: keyGoogleAPI, markers: []string{"AIza"}, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), public: true},
	{rule: "ai_api_key", markers: []string{"sk-"}, re: regexp.MustCompile(`\bsk-(?:(?:svcacct|admin|or-v1)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})`), severity: core.RiskHigh},
	{rule: "ai_api_key", markers: []string{"gsk_", "hf_", "r8_", "xai-"}, re: regexp.MustCompile(`\b(?:gsk_[A-Za-z0-9]{40,}|hf_[A-Za-z0-9]{30,}|r8_[A-Za-z0-9]{30,}|xai-[A-Za-z0-9]{40,})`), severity: core.RiskHigh},
	{rule: "sendgrid_api_key", markers: []string{"SG."}, re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{40,46}`), severity: core.RiskHigh},
	{rule: "gitlab_token", markers: []string{"glpat-"}, re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`), severity: core.RiskCritical},
	{rule: "npm_token", markers: []string{"npm_"}, re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}`), severity: core.RiskHigh},
	{rule: "google_oauth_client_secret", markers: []string{"GOCSPX-"}, re: regexp.MustCompile(`\bGOCSPX-[A-Za-z0-9_-]{20,}`), severity: core.RiskHigh},
	{rule: keyPostHogProject, markers: []string{"phc_"}, re: regexp.MustCompile(`\bphc_[A-Za-z0-9]{20,}`), public: true},
	{rule: "posthog_personal_api_key", markers: []string{"phx_"}, re: regexp.MustCompile(`\bphx_[A-Za-z0-9]{20,}`), severity: core.RiskHigh},
	{rule: keyMapboxPublic, markers: []string{"pk.eyJ"}, re: regexp.MustCompile(`\bpk\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), public: true},
	{rule: "mapbox_secret_token", markers: []string{"sk.eyJ"}, re: regexp.MustCompile(`\bsk\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), severity: core.RiskHigh},
	{rule: keySentryDSN, markers: []string{"@"}, re: regexp.MustCompile(`https?://[0-9a-f]{32}(?::[0-9a-f]{32})?@[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?/[0-9]{1,20}`), public: true},
	{rule: keyReCAPTCHASite, markers: []string{"6L"}, re: regexp.MustCompile(`\b6L[0-9A-Za-z_-]{38}\b`), public: true},
	{rule: keyJWT, markers: []string{"eyJ"}, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), public: true},
}

// wordByte marks the bytes that can occur inside a key or a credential URI.
var wordByte = func() (t [256]bool) {
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c], t[c-'a'+'A'] = true, true
	}
	for _, c := range "_-.:/@+=~%?&$#*!" {
		t[c] = true
	}
	return t
}()

// scanBundleKeys finds keys in browser-delivered text: provider token formats, PEM private keys, and
// string literals assigned to a secret-looking name. Only names, offsets, and SHA-256 fingerprints leave it.
func scanBundleKeys(text string) []bundleKey {
	var out []bundleKey
	seen := make(map[string]int)
	add := func(k bundleKey) {
		if i, dup := seen[k.fingerprint]; dup {
			if out[i].public && !k.public {
				out[i] = k
			}
			return
		}
		seen[k.fingerprint] = len(out)
		out = append(out, k)
	}
	scanPEMKeys(text, add)
	for i := 0; i < len(text); {
		if text[i] == '\\' { // "\n" before a key would otherwise glue an "n" to it
			i += 2
			continue
		}
		if !wordByte[text[i]] {
			i++
			continue
		}
		start := i
		for i < len(text) && wordByte[text[i]] {
			i++
		}
		if n := i - start; n >= minKeyWordLength && n <= maxKeyWordLength {
			scanKeyWord(text, start, i, add)
		}
	}
	scanNamedLiterals(text, add)
	return out
}

func containsAny(s string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func scanKeyWord(text string, start, end int, add func(bundleKey)) {
	word := text[start:end]
	if containsAny(word, scannerMarkers) || (strings.Contains(word, "://") && strings.Contains(word, "@")) {
		// The leading parenthesis keeps the line from being read as a KEY=value assignment.
		for _, hit := range secrets.ScanContent("bundle.js", core.AssetScopeHost, []byte("( "+word), 0) {
			if hit.SecretKind == secrets.KindDatabaseConnectionURI && isPlaceholderDatabaseURI(word) {
				continue
			}
			rule, severity := providerKeySeverity(hit.SecretKind, word)
			if rule == "" || looksLikePlaceholder(word) {
				continue
			}
			add(bundleKey{rule: rule, name: literalName(text, start), severity: severity, offset: start, fingerprint: hit.ValueSHA256})
		}
	}
	for _, d := range webKeyDetectors {
		if !containsAny(word, d.markers) {
			continue
		}
		for _, loc := range d.re.FindAllStringIndex(word, 8) {
			value, off := word[loc[0]:loc[1]], start+loc[0]
			if looksLikePlaceholder(value) || !mixedAlphanumeric(value) {
				continue
			}
			k := bundleKey{rule: d.rule, public: d.public, severity: d.severity, offset: off}
			k.name = literalName(text, off)
			if k.name == "" && off != start {
				k.name = literalName(text, start)
			}
			if !refineWebKey(&k, value, text) {
				continue
			}
			k.fingerprint = secrets.HashSecretValue(value)
			add(k)
		}
	}
}

// providerKeySeverity grades a hit of the internal/secrets token detectors.
func providerKeySeverity(kind, word string) (string, core.RiskLevel) {
	switch kind {
	case secrets.KindStripeAPIKey: // Clerk secret keys share the sk_live_ and sk_test_ prefixes
		switch {
		case strings.Contains(word, "sk_live_"):
			return kind, core.RiskCritical
		case strings.Contains(word, "rk_live_"):
			return kind, core.RiskHigh
		default:
			return kind, core.RiskMedium // test mode: no live customer data or funds
		}
	case secrets.KindDatabaseConnectionURI, secrets.KindGitHubToken:
		return kind, core.RiskCritical
	case secrets.KindAWSAccessKey, secrets.KindSlackToken, secrets.KindAIAPIKey:
		return kind, core.RiskHigh
	default:
		return "", ""
	}
}

// refineWebKey uses the surrounding text to separate keys that share one format. It reports false to drop the key.
func refineWebKey(k *bundleKey, value, text string) bool {
	name := strings.ToUpper(k.name)
	switch k.rule {
	case keyStripePublishable:
		// A Clerk publishable key is the base64 form of its frontend API host followed by "$".
		if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(value[len("pk_live_"):], "=")); err == nil && strings.HasSuffix(string(raw), "$") {
			k.rule = keyClerkPublishable
		}
	case keyReCAPTCHASite:
		if strings.Contains(name, "SECRET") { // site and secret keys share one format
			k.rule, k.public, k.severity = "recaptcha_secret_key", false, core.RiskHigh
		}
	case keyGoogleAPI:
		from, to := k.offset-googleKeyContext, k.offset+len(value)+googleKeyContext
		if from < 0 {
			from = 0
		}
		if to > len(text) {
			to = len(text)
		}
		around := strings.ToLower(text[from:to])
		switch {
		case containsAny(name, []string{"GEMINI", "GENAI", "GENERATIVE", "GOOGLE_AI", "GOOGLEAI", "PALM"}):
			k.rule, k.public, k.severity = "gemini_api_key", false, core.RiskHigh
		case containsAny(around, []string{"authdomain", "messagingsenderid", "firebaseapp.com"}):
			k.rule = keyFirebaseWeb
		case strings.Contains(name, "MAPS") || strings.Contains(around, "maps.googleapis.com"):
			k.rule = keyGoogleMaps
		case strings.Contains(around, "generativelanguage.googleapis.com"):
			k.rule, k.public, k.severity = "gemini_api_key", false, core.RiskHigh
		}
	case keyJWT:
		role, issuer, sample := jwtRole(value)
		switch {
		case sample:
			return false
		case role == "service_role":
			k.rule, k.public, k.severity = "supabase_service_role_key", false, core.RiskCritical
		case role == "anon" && issuer == "supabase":
			k.rule = keySupabaseAnon
		}
	}
	return true
}

// jwtRole reads the role and issuer claims of a JWT. sample marks the jwt.io documentation token.
func jwtRole(token string) (role, issuer string, sample bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", false
	}
	var claims struct {
		Role    any `json:"role"`
		Issuer  any `json:"iss"`
		Subject any `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", "", false
	}
	role, _ = claims.Role.(string)
	issuer, _ = claims.Issuer.(string)
	subject, _ := claims.Subject.(string)
	return role, issuer, subject == "1234567890"
}

// scanPEMKeys finds PEM private keys with a key body, in raw or string-escaped form.
func scanPEMKeys(text string, add func(bundleKey)) {
	const begin, end = "-----BEGIN ", "-----END "
	for off := 0; ; {
		i := strings.Index(text[off:], begin)
		if i < 0 {
			return
		}
		start := off + i
		off = start + len(begin)
		window := text[start:]
		if len(window) > maxPEMLength {
			window = window[:maxPEMLength]
		}
		if next := strings.Index(window[len(begin):], begin); next >= 0 { // keeps repeated headers linear
			window = window[:len(begin)+next]
		}
		stop := strings.Index(window, end)
		if stop < 0 {
			continue
		}
		tail := strings.Index(window[stop+len(end):], "-----")
		if tail < 0 {
			continue
		}
		block := strings.NewReplacer(`\r`, "", `\n`, "\n", `\/`, "/").Replace(window[:stop+len(end)+tail+len("-----")])
		header := strings.Index(block[len(begin):], "-----")
		if header < 0 || !strings.HasSuffix(block[:len(begin)+header], "PRIVATE KEY") {
			continue
		}
		body := block[len(begin)+header+len("-----") : strings.LastIndex(block, end)]
		size := 0
		for j := 0; j < len(body); j++ {
			if c := body[j]; c == '+' || c == '/' || c == '=' || isAlphanumeric(c) {
				size++
			}
		}
		if size < minPEMBodyLength || strings.ContainsAny(body, "{}()<>;") {
			continue
		}
		for _, hit := range secrets.ScanContent("bundle.js", core.AssetScopeHost, []byte(block), 0) {
			if hit.SecretKind == secrets.KindPEMPrivateKey {
				add(bundleKey{rule: hit.SecretKind, name: literalName(text, start), severity: core.RiskCritical, offset: start, fingerprint: hit.ValueSHA256})
			}
		}
	}
}

func isAlphanumeric(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentByte(c byte) bool {
	return isAlphanumeric(c) || c == '_' || c == '$' || c == '-' || c == '.'
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

// literalName returns the property or variable name a value at pos is assigned to: name:"value",
// name="value", or "name": "value". Comparisons (==, !=) have no name.
func literalName(text string, pos int) string {
	i := pos - 1
	if i >= 0 && isQuote(text[i]) {
		i--
	}
	if i >= 0 && text[i] == '\\' { // JSON embedded in a string: \"name\":\"value\"
		i--
	}
	for n := 0; i >= 0 && text[i] == ' ' && n < 4; n++ {
		i--
	}
	if i < 0 || (text[i] != ':' && text[i] != '=') {
		return ""
	}
	if i > 0 && strings.IndexByte("=!<>", text[i-1]) >= 0 {
		return ""
	}
	i--
	for n := 0; i >= 0 && text[i] == ' ' && n < 4; n++ {
		i--
	}
	if i >= 0 && isQuote(text[i]) {
		i--
		if i >= 0 && text[i] == '\\' {
			i--
		}
	}
	end := i + 1
	for i >= 0 && end-i <= 64 && isIdentByte(text[i]) {
		i--
	}
	name := text[i+1 : end]
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		name = name[dot+1:]
	}
	return core.SanitizeUntrustedText(strings.Trim(name, "-$"), 64)
}

// upperSnake turns clientSecret, client-secret, and CLIENT_SECRET into CLIENT_SECRET.
func upperSnake(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '-' || c == '.':
			c = '_'
		case c >= 'A' && c <= 'Z' && i > 0 && ((name[i-1] >= 'a' && name[i-1] <= 'z') || (name[i-1] >= '0' && name[i-1] <= '9')):
			b.WriteByte('_')
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

var namedLiteralStems = []string{"SECRET", "PASSW", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY", "MASTER_KEY", "WRITE_KEY"}

// scanNamedLiterals finds string literals assigned to a secret-looking name. Names are classified by
// internal/secrets; values must also look generated, because interface text uses the same names.
func scanNamedLiterals(text string, add func(bundleKey)) {
	for i := 2; i < len(text); i++ {
		q := text[i]
		if !isQuote(q) {
			continue
		}
		prev := text[i-1]
		if prev == ' ' && i >= 3 {
			prev = text[i-2]
		}
		if prev != ':' && prev != '=' {
			continue
		}
		stop := i + 1
		for stop < len(text) && stop-i <= maxNamedLiteral+1 && text[stop] != q && text[stop] != '\\' && text[stop] != '\n' {
			stop++
		}
		if stop >= len(text) || text[stop] != q || stop-i-1 < 8 {
			continue
		}
		name := literalName(text, i+1)
		upper := upperSnake(name)
		if name == "" || !containsAny(upper, namedLiteralStems) {
			continue
		}
		value := text[i+1 : stop]
		if k, ok := classifyNamedLiteral(upper, value); ok {
			k.name, k.offset, k.fingerprint = name, i+1, secrets.HashSecretValue(value)
			add(k)
		}
	}
}

func classifyNamedLiteral(upper, value string) (bundleKey, bool) {
	// Anti-forgery tokens are issued per page view and are meant to be in the page.
	if looksLikePlaceholder(value) || containsAny(upper, []string{"CSRF", "XSRF"}) {
		return bundleKey{}, false
	}
	if upper == "SECRET_ACCESS_KEY" || strings.HasSuffix(upper, "_SECRET_ACCESS_KEY") {
		if awsSecretRe.MatchString(value) && secretShaped(value) {
			return bundleKey{rule: secrets.KindAWSSecretKey, severity: core.RiskCritical}, true
		}
		return bundleKey{}, false
	}
	if strings.HasSuffix(upper, "WRITE_KEY") {
		if secretShaped(value) {
			return bundleKey{rule: keySegmentWrite, public: true}, true
		}
		return bundleKey{}, false
	}
	hits := secrets.ScanContent("bundle.js", core.AssetScopeHost, []byte(upper+`="`+value+`"`), 0)
	if len(hits) == 0 {
		return bundleKey{}, false
	}
	privileged := containsAny(upper, []string{"ADMIN", "ROOT", "MASTER", "SERVICE", "DATABASE", "DB_", "JWT", "SIGNING", "PRIVATE"})
	severity := core.RiskMedium // name and shape only: lower confidence than a provider format
	if privileged {
		severity = core.RiskHigh
	}
	switch hits[0].SecretKind {
	case secrets.KindDatabasePassword:
		return bundleKey{rule: "hardcoded_password", severity: severity}, passwordShaped(value)
	case secrets.KindLongLivedJWTSecret:
		if !strings.Contains(upper, "SECRET") {
			return bundleKey{rule: keyUnclassifiedClient, public: true}, secretShaped(value)
		}
		return bundleKey{rule: hits[0].SecretKind, severity: core.RiskHigh}, secretShaped(value)
	case secrets.KindStaticSecret:
		return bundleKey{rule: hits[0].SecretKind, severity: severity}, secretShaped(value)
	case secrets.KindAIAPIKey:
		return bundleKey{rule: hits[0].SecretKind, severity: core.RiskHigh}, secretShaped(value)
	case secrets.KindLongLivedAPIToken:
		if strings.Contains(upper, "SECRET") || strings.Contains(upper, "MASTER") || credfile.IsKnownLLMKeyName(upper) {
			return bundleKey{rule: "api_secret", severity: core.RiskHigh}, secretShaped(value)
		}
		// Analytics, search, and crash-reporting SDKs take an apiKey or token meant for browsers.
		return bundleKey{rule: keyUnclassifiedClient, public: true}, secretShaped(value)
	default:
		return bundleKey{}, false // provider formats are reported by scanKeyWord
	}
}

var (
	awsSecretRe  = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
	dottedTextRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[._:/-][A-Za-z][A-Za-z0-9]*)+$`)
	secretCharRe = regexp.MustCompile(`^[A-Za-z0-9+/=_.~!@#$%^&*:-]+$`)
)

// secretShaped reports whether a literal looks generated rather than written: 16 or more characters from the
// key alphabet, letters and digits mixed, and more entropy than words have.
func secretShaped(v string) bool {
	if len(v) < minKeyWordLength || !secretCharRe.MatchString(v) || !mixedAlphanumeric(v) {
		return false
	}
	if strings.Contains(v, "://") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "#") {
		return false
	}
	return (!dottedTextRe.MatchString(v) || digitCount(v) >= 4) && shannonEntropy(v) >= minSecretEntropy
}

// passwordShaped reports whether a literal looks like a password rather than a label, a translation key, or a
// field name: no spaces, letters and digits, and either a symbol or mixed case.
func passwordShaped(v string) bool {
	if len(v) < 8 || len(v) > 64 || strings.ContainsAny(v, " \t<>{}()") || !mixedAlphanumeric(v) {
		return false
	}
	if strings.Contains(v, "://") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "#") || dottedTextRe.MatchString(v) {
		return false
	}
	if strings.ContainsAny(v, "!@#$%^&*+=?") {
		return true
	}
	lower := strings.ToLower(v)
	return v != lower && v != strings.ToUpper(v) && !strings.Contains(lower, "passw")
}

func digitCount(v string) int {
	n := 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' {
			n++
		}
	}
	return n
}

func mixedAlphanumeric(v string) bool {
	digits := digitCount(v)
	if digits == 0 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if isAlphanumeric(v[i]) && (v[i] < '0' || v[i] > '9') {
			return true
		}
	}
	return false
}

func shannonEntropy(v string) float64 {
	var counts [256]int
	for i := 0; i < len(v); i++ {
		counts[v[i]]++
	}
	var bits float64
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(v))
			bits -= p * math.Log2(p)
		}
	}
	return bits
}

// looksLikePlaceholder rejects documentation values.
func looksLikePlaceholder(v string) bool {
	lower := strings.ToLower(v)
	return containsAny(lower, []string{
		"example", "placeholder", "changeme", "change_me", "change-me", "your_", "your-", "yourkey",
		"yourpassword", "xxxxx", "00000000", "redacted", "dummy", "insert_", "do_not_use",
	})
}

// isPlaceholderDatabaseURI rejects connection strings from library documentation and error messages.
func isPlaceholderDatabaseURI(word string) bool {
	i := strings.Index(word, "://")
	if i < 0 {
		return false
	}
	start := i
	for start > 0 && (isAlphanumeric(word[start-1]) || word[start-1] == '+') {
		start--
	}
	u, err := url.Parse(word[start:])
	if err != nil {
		return false
	}
	host := canonicalHost(u.Hostname())
	if host == "" || host == "localhost" || host == "host" || host == "hostname" || strings.HasPrefix(host, "127.") {
		return true
	}
	password, _ := u.User.Password()
	switch strings.ToLower(password) {
	case "", "password", "pass", "secret", "pwd", "randompassword", "mypassword":
		return true
	}
	return false
}
