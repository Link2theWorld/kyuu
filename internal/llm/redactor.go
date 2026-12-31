package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// DefaultRedactionMapTTL is the default lifetime for encrypted placeholder maps in SQLite.
const DefaultRedactionMapTTL = 24 * time.Hour

var (
	// Private & CGNAT/Tailscale CIDR blocks: IP_PRIV_01, IP_PRIV_02, ...
	privateAndTailscaleCIDRs = mustParsePrefixes([]string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10", // CGNAT & Tailscale
		"169.254.0.0/16",
		"fc00::/7",  // IPv6 ULA & Tailscale fd7a:115c:a1e0::/48
		"fe80::/10", // IPv6 link-local
	})
)

func mustParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			panic("llm: invalid CIDR " + raw + ": " + err.Error())
		}
		out = append(out, p)
	}
	return out
}

func inPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var (
	reExistingPlaceholder = regexp.MustCompile(`^(?:IP_LOOPBACK(?:_\d{2,})?|IP_PRIV_\d{2,}|IP_CF_\d{2,}|IP_PUB_\d{2,}|HOST_\d{2,}|DOMAIN_\d{2,}|USER_\d{2,}|PATH_\d{2,})$`)
	reCVE                 = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
	reBracketIPv6         = regexp.MustCompile(`\[([0-9a-fA-F:]+)\]`)
	reIPv4Candidate       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reUnixPath            = regexp.MustCompile(`(?:^|file://|[^\w./~%-])((?:~|/(?:etc|home\d*|root|var|srv|data|opt|usr|tmp|run|mnt|app|apps|workspace|Users|private|volumes|Volumes|volume(?:USB)?\d+|www|wwwroot|web|sites|vhosts|alidata|share|media|export|backup|docker))(?:/[\p{L}\p{M}\p{N}._@+~%-]+)+/?)`)
	reWindowsPath         = regexp.MustCompile(`\b[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]{1,64}\\)*[^\\/:*?"<>|\s,;)]*`)
	reUserAtHost          = regexp.MustCompile(`\b([a-z_][a-z0-9_-]{1,31})@([a-zA-Z0-9][a-zA-Z0-9.-]{1,63})\b`)
	reDomainCandidate     = regexp.MustCompile(`\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)\b`)
	reHostLabelCandidate  = regexp.MustCompile(`\b(host-\d{1,4}|(?:prod|stg|staging|dev|vps|node|srv|db|web|worker|edge)-[a-zA-Z0-9-]{1,32})\b`)
	reForeignDomain       = regexp.MustCompile(`[\p{L}\p{M}\p{N}-]+(?:\.[\p{L}\p{M}\p{N}-]+)+`)
	reForeignTLD          = regexp.MustCompile(`^(?:中国|中國|公司|网络|網絡|网址|网店|网站|在线|商城|商店|集团|中文网|手机|移动|香港|台湾|台灣|澳门|澳門|新加坡|政务|公益|企业|娱乐|购物|我爱你|みんな|ストア|コム|クラウド|한국|닷컴|닷넷|рф|рус|онлайн|сайт|дети|москва|бел|укр|срб|бг|ею|ευ|ελ)`)
)

// nonDomainFileExtensions prevents filenames like "compose.yml", "docker.sock", or "redis.conf" from being misclassified as domains.
var nonDomainFileExtensions = map[string]bool{
	"yml": true, "yaml": true, "json": true, "toml": true, "conf": true,
	"cfg": true, "ini": true, "env": true, "md": true, "txt": true,
	"sh": true, "bash": true, "zsh": true, "go": true, "mod": true,
	"sum": true, "py": true, "js": true, "ts": true, "lock": true,
	"sock": true, "socket": true, "service": true, "timer": true,
	"log": true, "bak": true, "old": true, "tmp": true, "sql": true,
	"db": true, "sqlite": true, "pem": true, "crt": true, "key": true,
	"pub": true, "xml": true, "html": true, "css": true, "tar": true,
	"gz": true, "tgz": true, "zip": true,
}

// countryFileExtensions are extensions of files and domains of countries. With two dots or more it is a domain.
var countryFileExtensions = map[string]bool{"md": true, "sh": true, "py": true}

// recognizedDomainTLDs identifies internal and public domain suffixes.
var recognizedDomainTLDs = map[string]bool{
	"internal": true, "local": true, "lan": true, "corp": true, "intranet": true,
	"private": true, "arpa": true, "home": true, "invalid": true, "test": true,
	"example": true, "localhost": true,
	"com": true, "net": true, "org": true, "io": true, "dev": true, "app": true,
	"cloud": true, "co": true, "ai": true, "me": true, "info": true, "biz": true,
	"xyz": true, "uk": true, "de": true, "fr": true, "jp": true, "cn": true,
	"au": true, "ca": true, "edu": true, "gov": true, "mil": true, "us": true,
	"eu": true, "ch": true, "nl": true, "se": true, "no": true, "fi": true,
	"gg": true,
}

// rawBlobForbiddenKeys are evidence keys that might hold raw logs, file contents, or configs (Layer 1 exclusion).
var rawBlobForbiddenKeys = map[string]bool{
	"raw":            true,
	"raw_log":        true,
	"raw_logs":       true,
	"log_lines":      true,
	"raw_file":       true,
	"file_content":   true,
	"file_body":      true,
	"config_body":    true,
	"config_content": true,
	"full_config":    true,
	"raw_config":     true,
	"raw_output":     true,
	"stdout":         true,
	"stderr":         true,
	"snippet":        true,
	"source_line":    true,
	"raw_line":       true,
}

// Redactor performs deterministic semantic placeholder substitution (Layer 2)
// and restores placeholders locally after verifying LLM outputs.
type Redactor struct {
	mu                sync.Mutex
	placeholderToOrig map[string]string
	origToPlaceholder map[string]string
	counters          map[string]int
	preservedLiterals map[string]bool
}

// NewRedactor creates an empty deterministic Redactor session.
func NewRedactor() *Redactor {
	return &Redactor{
		placeholderToOrig: make(map[string]string),
		origToPlaceholder: make(map[string]string),
		counters:          make(map[string]int),
		preservedLiterals: make(map[string]bool),
	}
}

// NewRedactorFromMap reconstructs a Redactor from a decrypted placeholder->original mapping.
func NewRedactorFromMap(mapping map[string]string) *Redactor {
	r := NewRedactor()
	for ph, orig := range mapping {
		r.placeholderToOrig[ph] = orig
		r.origToPlaceholder[orig] = ph
	}
	return r
}

// PreserveLiteral registers a non-sensitive package or version token (e.g. "golang.org/x/net" or "2.441")
// so free-text redaction preserves it verbatim.
func (r *Redactor) PreserveLiteral(token string) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return
	}
	r.mu.Lock()
	r.preservedLiterals[trimmed] = true
	r.mu.Unlock()
}

// Mapping returns a copy of the placeholder -> original value dictionary suitable for encrypted Vault storage.
func (r *Redactor) Mapping() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.placeholderToOrig))
	for k, v := range r.placeholderToOrig {
		out[k] = v
	}
	return out
}

func (r *Redactor) assignLocked(category, orig string) string {
	if orig == "" || reExistingPlaceholder.MatchString(orig) {
		return orig
	}
	if existing, ok := r.origToPlaceholder[orig]; ok {
		return existing
	}

	var ph string
	if category == "IP_LOOPBACK" {
		r.counters[category]++
		n := r.counters[category]
		if n == 1 {
			ph = "IP_LOOPBACK"
		} else {
			ph = fmt.Sprintf("IP_LOOPBACK_%02d", n)
		}
	} else {
		r.counters[category]++
		ph = fmt.Sprintf("%s_%02d", category, r.counters[category])
	}

	r.origToPlaceholder[orig] = ph
	r.placeholderToOrig[ph] = orig
	return ph
}

// RedactIP classifies an IPv4/IPv6 address (or ip:port / [ipv6]:port) and replaces the IP portion
// with its semantic placeholder while preserving "0.0.0.0", "::", and any ":port" verbatim.
func (r *Redactor) RedactIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || reExistingPlaceholder.MatchString(trimmed) {
		return trimmed
	}

	// Handle [IPv6]:port
	if strings.HasPrefix(trimmed, "[") {
		if endIdx := strings.IndexByte(trimmed, ']'); endIdx > 1 {
			inner := trimmed[1:endIdx]
			rest := trimmed[endIdx+1:] // e.g. ":8080"
			if addr, err := netip.ParseAddr(inner); err == nil {
				r.mu.Lock()
				ph := r.redactParsedAddrLocked(inner, addr)
				r.mu.Unlock()
				return "[" + ph + "]" + rest
			}
		}
	}

	// Direct IP (IPv4 or IPv6 without port)
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		r.mu.Lock()
		ph := r.redactParsedAddrLocked(trimmed, addr)
		r.mu.Unlock()
		return ph
	}

	// Handle IPv4:port
	if colon := strings.LastIndexByte(trimmed, ':'); colon > 0 && strings.Count(trimmed, ":") == 1 {
		hostPart := trimmed[:colon]
		portPart := trimmed[colon:] // includes ":" + port digits, preserved verbatim
		if addr, err := netip.ParseAddr(hostPart); err == nil {
			r.mu.Lock()
			ph := r.redactParsedAddrLocked(hostPart, addr)
			r.mu.Unlock()
			return ph + portPart
		}
	}

	return trimmed
}

func (r *Redactor) redactParsedAddrLocked(orig string, addr netip.Addr) string {
	unmapped := addr.Unmap()
	// Rule 1: 0.0.0.0 and :: preserved verbatim!
	if unmapped.IsUnspecified() {
		return orig
	}
	// Rule 2: Loopback (127.0.0.0/8, ::1) -> IP_LOOPBACK
	if unmapped.IsLoopback() {
		return r.assignLocked("IP_LOOPBACK", orig)
	}
	// Rule 3: Cloudflare CIDRs -> IP_CF_01, ...
	if inPrefixes(unmapped, core.CloudflareNetworks) {
		return r.assignLocked("IP_CF", orig)
	}
	// Rule 4: Private & CGNAT/Tailscale -> IP_PRIV_01, ...
	if inPrefixes(unmapped, privateAndTailscaleCIDRs) {
		return r.assignLocked("IP_PRIV", orig)
	}
	// Rule 5: Other public IPs -> IP_PUB_01, ...
	return r.assignLocked("IP_PUB", orig)
}

// RedactHost replaces a hostname with HOST_01, HOST_02, ... (delegating IPs to RedactIP and FQDNs to RedactDomain).
func (r *Redactor) RedactHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || reExistingPlaceholder.MatchString(trimmed) {
		return trimmed
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return r.RedactIP(trimmed)
	}
	if looksLikeDomain(trimmed) {
		return r.RedactDomain(trimmed)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignLocked("HOST", trimmed)
}

// RedactDomain replaces an internal or external domain name with DOMAIN_01, DOMAIN_02, ...
func (r *Redactor) RedactDomain(domain string) string {
	trimmed := strings.TrimSpace(domain)
	if trimmed == "" || reExistingPlaceholder.MatchString(trimmed) {
		return trimmed
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return r.RedactIP(trimmed)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignLocked("DOMAIN", trimmed)
}

// RedactUser replaces an account username with USER_01, USER_02, ...
func (r *Redactor) RedactUser(user string) string {
	trimmed := strings.TrimSpace(user)
	if trimmed == "" || reExistingPlaceholder.MatchString(trimmed) {
		return trimmed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignLocked("USER", trimmed)
}

// RedactPath replaces a filesystem path with PATH_01, PATH_02, ...
func (r *Redactor) RedactPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || reExistingPlaceholder.MatchString(trimmed) {
		return trimmed
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.assignLocked("PATH", trimmed)
}

var jsonString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"(:?)`)

// JSON encodes v with every text in it masked. In the encoded text itself a name such as DOMAIN\user looks different, and
// RedactText would miss it. The names of the fields stay.
func (r *Redactor) JSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	return jsonString.ReplaceAllStringFunc(string(raw), func(quoted string) string {
		var text string
		if strings.HasSuffix(quoted, ":") || json.Unmarshal([]byte(quoted), &text) != nil {
			return quoted
		}
		masked, _ := json.Marshal(r.RedactText(text))
		return string(masked)
	}), err
}

// RedactText scans a semi-structured string (such as an AttackPath hop or reachability detail),
// replacing already-known identifiers plus paths, user@host tokens, IPv4/IPv6 addresses, domains, and host labels,
// while preserving 0.0.0.0, ::, ports, software versions, and CVE IDs verbatim.
func (r *Redactor) RedactText(text string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}

	// Protect CVE IDs and explicitly preserved package/version literals from accidental pattern overlap.
	type guardToken struct {
		marker string
		orig   string
	}
	var guards []guardToken
	addGuard := func(orig string) string {
		m := fmt.Sprintf("__KYUU_KEEP_%d__", len(guards))
		guards = append(guards, guardToken{marker: m, orig: orig})
		return m
	}

	working := reCVE.ReplaceAllStringFunc(text, func(cve string) string {
		return addGuard(cve)
	})

	r.mu.Lock()
	preservedList := make([]string, 0, len(r.preservedLiterals))
	for lit := range r.preservedLiterals {
		if len(lit) >= 3 {
			preservedList = append(preservedList, lit)
		}
	}
	r.mu.Unlock()
	sort.Slice(preservedList, func(i, j int) bool {
		return len(preservedList[i]) > len(preservedList[j])
	})
	for _, lit := range preservedList {
		if strings.Contains(working, lit) {
			working = strings.ReplaceAll(working, lit, addGuard(lit))
		}
	}

	// Step 1: Replace filesystem paths first (longest paths before substrings).
	working = reUnixPath.ReplaceAllStringFunc(working, func(match string) string {
		sub := reUnixPath.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		prefix := match[:len(match)-len(sub[1])]
		name := strings.LastIndexByte(sub[1], '/') + 1
		end := name + proseAfter(sub[1][name:])
		return prefix + r.RedactPath(sub[1][:end]) + sub[1][end:]
	})
	working = reWindowsPath.ReplaceAllStringFunc(working, r.RedactPath)

	// Step 2: Replace already-registered exact values (longest first, word-bounded for short tokens).
	working = r.replaceKnownOriginals(working)

	// Step 3: Replace user@host patterns (e.g. ex-contractor@laptop -> USER_01@HOST_01).
	working = reUserAtHost.ReplaceAllStringFunc(working, func(match string) string {
		parts := strings.SplitN(match, "@", 2)
		if len(parts) != 2 {
			return match
		}
		u := r.RedactUser(parts[0])
		var h string
		if looksLikeDomain(parts[1]) {
			h = r.RedactDomain(parts[1])
		} else {
			h = r.RedactHost(parts[1])
		}
		return u + "@" + h
	})

	// Step 4: Replace bracketed [IPv6] (preserving any trailing :port).
	working = reBracketIPv6.ReplaceAllStringFunc(working, func(match string) string {
		inner := match[1 : len(match)-1]
		if addr, err := netip.ParseAddr(inner); err == nil {
			r.mu.Lock()
			ph := r.redactParsedAddrLocked(inner, addr)
			r.mu.Unlock()
			return "[" + ph + "]"
		}
		return match
	})

	// Step 5: Replace bare IPv6 addresses before IPv4 so IPv4-mapped forms such as
	// ::ffff:203.0.113.20 are redacted as one address rather than split at the dotted quad.
	working = replaceIPv6InText(working, r)

	// Step 6: Replace IPv4 addresses (skipping v1.2.3.4 software versions).
	working = replaceIPv4InText(working, r)

	// Step 7: Replace domain names, those in other scripts first (skipping filenames like compose.yml and numeric versions like 2.441).
	working = reForeignDomain.ReplaceAllStringFunc(working, r.redactForeignDomain)
	working = reDomainCandidate.ReplaceAllStringFunc(working, func(candidate string) string {
		if looksLikeDomain(candidate) {
			return r.RedactDomain(candidate)
		}
		return candidate
	})

	// Step 8: Replace host naming patterns like host-01, prod-db-01.
	working = reHostLabelCandidate.ReplaceAllStringFunc(working, func(candidate string) string {
		return r.RedactHost(candidate)
	})

	// Restore guarded CVEs and package/version tokens verbatim.
	for i := len(guards) - 1; i >= 0; i-- {
		working = strings.ReplaceAll(working, guards[i].marker, guards[i].orig)
	}
	return working
}

// writtenTogether reports whether c belongs to a script without spaces between words, or with endings on foreign names.
func writtenTogether(c rune) bool {
	return unicode.In(c, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul)
}

// proseAfter returns where the sentence goes on after a name in Latin letters, as in "example.com有没有问题".
func proseAfter(name string) int {
	for i, c := range name {
		if i > 0 && writtenTogether(c) && name[i-1] < utf8.RuneSelf {
			return i
		}
	}
	return len(name)
}

// redactForeignDomain masks names such as 商城.中国 and münchen.de. The next step finds those in ASCII.
func (r *Redactor) redactForeignDomain(text string) string {
	labels := strings.Split(text, ".")
	for n := len(labels); n > 1; n-- { // a sentence can go on after its full stop
		top := labels[n-1]
		end := proseAfter(top)
		if writtenTogether([]rune(top)[0]) || strings.IndexFunc(top[:end], func(c rune) bool { return c >= utf8.RuneSelf }) >= 0 {
			if end = len(reForeignTLD.FindString(strings.ToLower(top))); end == 0 {
				continue
			}
		} else if !looksLikeDomain("x." + top[:end]) {
			continue
		}
		start := 0 // the word before the name, as in "看看example.com"
		for i, c := range labels[0] {
			if i > 0 && c < utf8.RuneSelf {
				if last, _ := utf8.DecodeLastRuneInString(labels[0][:i]); writtenTogether(last) {
					start = i
				}
			}
		}
		size := end
		for _, l := range labels[:n-1] {
			size += len(l) + 1
		}
		if name := text[start:size]; strings.IndexFunc(name, func(c rune) bool { return c >= utf8.RuneSelf }) >= 0 {
			return text[:start] + r.RedactDomain(name) + text[size:]
		}
		return text
	}
	return text
}

func replaceIPv4InText(s string, r *Redactor) string {
	idxs := reIPv4Candidate.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, pair := range idxs {
		start, end := pair[0], pair[1]
		b.WriteString(s[last:start])
		candidate := s[start:end]

		// Preserve software version strings prefixed by 'v' or 'V' (e.g., v1.2.3.4), followed by
		// a distribution build suffix such as '+deb', or followed by a lettered prerelease suffix such as '-rc1'.
		// A hyphen followed by digits is not enough: IPv4 ranges commonly use that form.
		isVersion := false
		if start > 0 && (s[start-1] == 'v' || s[start-1] == 'V') {
			if start == 1 || !isIdentChar(s[start-2]) {
				isVersion = true
			}
		}
		if end < len(s) {
			switch {
			case s[end] == '+':
				isVersion = true
			case s[end] == '-' && end+1 < len(s) && isASCIILetter(s[end+1]):
				isVersion = true
			}
		}

		if !isVersion {
			if addr, err := netip.ParseAddr(candidate); err == nil && addr.Is4() {
				r.mu.Lock()
				ph := r.redactParsedAddrLocked(candidate, addr)
				r.mu.Unlock()
				b.WriteString(ph)
				last = end
				continue
			}
		}
		b.WriteString(candidate)
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIPv6TokenByte(c byte) bool {
	return c == ':' || c == '.' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'f') ||
		(c >= 'A' && c <= 'F')
}

func replaceIPv6InText(s string, r *Redactor) string {
	if !strings.Contains(s, ":") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if !isIPv6TokenByte(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		start := i
		for i < len(s) && isIPv6TokenByte(s[i]) {
			i++
		}
		b.WriteString(redactIPv6Token(s[start:i], r))
	}
	return b.String()
}

func redactIPv6Token(run string, r *Redactor) string {
	if !strings.Contains(run, ":") {
		return run
	}

	start := 0
	for start < len(run) && run[start] == '.' {
		start++
	}
	if start < len(run) && run[start] == ':' && !strings.HasPrefix(run[start:], "::") {
		// A single leading colon is usually punctuation separating a label from the address.
		start++
	}

	end := len(run)
	for end > start {
		candidate := run[start:end]
		if !strings.Contains(candidate, ":") {
			break
		}
		if addr, err := netip.ParseAddr(candidate); err == nil {
			r.mu.Lock()
			ph := r.redactParsedAddrLocked(candidate, addr)
			r.mu.Unlock()
			return run[:start] + ph + run[end:]
		}
		last := run[end-1]
		if last != '.' && last != ':' {
			break
		}
		end--
	}
	return run
}

func (r *Redactor) replaceKnownOriginals(s string) string {
	r.mu.Lock()
	type pair struct {
		orig string
		ph   string
	}
	pairs := make([]pair, 0, len(r.origToPlaceholder))
	for orig, ph := range r.origToPlaceholder {
		if len(orig) >= 2 {
			pairs = append(pairs, pair{orig: orig, ph: ph})
		}
	}
	r.mu.Unlock()

	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].orig) != len(pairs[j].orig) {
			return len(pairs[i].orig) > len(pairs[j].orig)
		}
		return pairs[i].orig < pairs[j].orig
	})

	out := s
	for _, p := range pairs {
		out = replaceTokenBounded(out, p.orig, p.ph)
	}
	return out
}

func replaceTokenBounded(s, target, replacement string) string {
	if target == "" || !strings.Contains(s, target) {
		return s
	}
	// Paths starting with '/' or '~' can be replaced directly whenever not preceded by an alphanumeric char.
	var b strings.Builder
	idx := 0
	for {
		pos := strings.Index(s[idx:], target)
		if pos < 0 {
			b.WriteString(s[idx:])
			break
		}
		absStart := idx + pos
		absEnd := absStart + len(target)

		leftOK := absStart == 0 || !isIdentChar(s[absStart-1])
		rightOK := absEnd == len(s) || !isIdentChar(s[absEnd])
		if leftOK && rightOK {
			b.WriteString(s[idx:absStart])
			b.WriteString(replacement)
		} else {
			b.WriteString(s[idx:absEnd])
		}
		idx = absEnd
	}
	return b.String()
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func looksLikeDomain(s string) bool {
	if !strings.Contains(s, ".") || strings.Contains(s, "/") || strings.Contains(s, ":") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	parts := strings.Split(strings.ToLower(s), ".")
	if len(parts) < 2 {
		return false
	}
	allDigits := true
	allLeadingLabelsDigits := true
	for idx, p := range parts {
		if p == "" {
			return false
		}
		labelDigits := true
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				allDigits = false
				labelDigits = false
				break
			}
		}
		if idx < len(parts)-1 && !labelDigits {
			allLeadingLabelsDigits = false
		}
	}
	if allDigits {
		return false
	}
	last := parts[len(parts)-1]
	if allLeadingLabelsDigits && last[0] >= '0' && last[0] <= '9' {
		// Dotted numeric versions with prerelease/build suffixes (for example 1.2.3.4-rc1)
		// are software versions, not hostnames.
		return false
	}
	tld := parts[len(parts)-1]
	if nonDomainFileExtensions[tld] {
		return countryFileExtensions[tld] && len(parts) > 2
	}
	if strings.HasSuffix(strings.ToLower(s), ".ts.net") || strings.HasSuffix(strings.ToLower(s), ".home.arpa") {
		return true
	}
	if recognizedDomainTLDs[tld] {
		return true
	}
	// Public and internal DNS namespaces are far larger than the common-TLD fast path above.
	// Treat any multi-label dotted name ending in an alphabetic/punycode-style suffix as a domain,
	// while the extension denylist above keeps filenames such as compose.yml and docker.sock verbatim.
	hasLetter := false
	for i := 0; i < len(tld); i++ {
		if isASCIILetter(tld[i]) {
			hasLetter = true
			break
		}
	}
	return len(tld) >= 2 && hasLetter
}

// Restore replaces semantic placeholders (IP_PUB_01, HOST_01, USER_01, PATH_01, etc.) in verified LLM output
// back with their original local values.
func (r *Redactor) Restore(text string) string {
	if text == "" {
		return ""
	}
	r.mu.Lock()
	keys := make([]string, 0, len(r.placeholderToOrig))
	mapping := make(map[string]string, len(r.placeholderToOrig))
	for ph, orig := range r.placeholderToOrig {
		keys = append(keys, ph)
		mapping[ph] = orig
	}
	r.mu.Unlock()

	if len(keys) == 0 {
		return text
	}
	// Sort longest placeholders first so IP_PUB_10 is restored before IP_PUB_1 could ever collide.
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})

	out := text
	for _, ph := range keys {
		out = replaceTokenBounded(out, ph, mapping[ph])
	}
	return out
}

// SaveRedactionMap encrypts and persists this Redactor's placeholder mapping in store.Store via security.Vault.
func (r *Redactor) SaveRedactionMap(ctx context.Context, st *store.Store, vault *security.Vault, sessionID string, ttl time.Duration) error {
	if st == nil {
		return errors.New("llm: store is required to persist redaction map")
	}
	if vault == nil {
		return errors.New("llm: vault is required to encrypt redaction map")
	}
	if ttl <= 0 {
		ttl = DefaultRedactionMapTTL
	}
	return st.SaveRedactionMap(ctx, sessionID, r.Mapping(), vault, ttl)
}

// LoadRedactionMap decrypts a persisted placeholder mapping from store.Store via security.Vault and returns a Redactor ready for Restore.
func LoadRedactionMap(ctx context.Context, st *store.Store, vault *security.Vault, sessionID string) (*Redactor, error) {
	if st == nil {
		return nil, errors.New("llm: store is required to load redaction map")
	}
	if vault == nil {
		return nil, errors.New("llm: vault is required to decrypt redaction map")
	}
	m, err := st.GetRedactionMap(ctx, sessionID, vault)
	if err != nil {
		return nil, err
	}
	return NewRedactorFromMap(m), nil
}

// RedactedReachability holds redacted exposure facts for an LLM prompt.
type RedactedReachability struct {
	Level    string   `json:"level"`
	Verified bool     `json:"verified"`
	Sources  []string `json:"sources,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

// RedactedVulnFacts holds vulnerability intelligence with versions and CVE IDs preserved verbatim.
type RedactedVulnFacts struct {
	ID               string   `json:"id,omitempty"`
	CVE              string   `json:"cve,omitempty"`
	Aliases          []string `json:"aliases,omitempty"`
	KEV              bool     `json:"kev"`
	EPSS             float64  `json:"epss"`
	CVSS             float64  `json:"cvss"`
	Package          string   `json:"package,omitempty"`
	Ecosystem        string   `json:"ecosystem,omitempty"`
	InstalledVersion string   `json:"installed_version,omitempty"`
	FixedVersion     string   `json:"fixed_version,omitempty"`
}

// RedactedFindingFacts is the Layer 1 + Layer 2 minimized structured payload sent to external LLMs.
// Raw files, logs, configs, and secret values are strictly excluded.
type RedactedFindingFacts struct {
	FindingID         string               `json:"finding_id"`
	RuleID            string               `json:"rule_id"`
	Module            string               `json:"module"`
	Title             string               `json:"title"`
	Severity          string               `json:"severity"`
	Impact            string               `json:"impact,omitempty"`
	AssetType         string               `json:"asset_type,omitempty"`
	AssetScope        string               `json:"asset_scope"`
	Host              string               `json:"host,omitempty"`
	Location          string               `json:"location,omitempty"`
	Reachability      RedactedReachability `json:"reachability"`
	Vuln              *RedactedVulnFacts   `json:"vuln,omitempty"`
	AttackPath        []string             `json:"attack_path,omitempty"`
	HistoryDays       *int                 `json:"history_days,omitempty"`
	CurrentTemplateID string               `json:"current_template_id,omitempty"`
	Facts             map[string]any       `json:"facts,omitempty"`
}

// RedactedIntrusionFacts is the Layer 1 + Layer 2 minimized structured payload for an Attacker Intel Brief.
type RedactedIntrusionFacts struct {
	TriggeredAt    string `json:"triggered_at"`
	TrapPluginID   string `json:"trap_plugin_id"`
	TrapTier       string `json:"trap_tier"`
	Host           string `json:"host,omitempty"`
	DecoyLocation  string `json:"decoy_location,omitempty"`
	SourceIP       string `json:"source_ip"`
	ASN            string `json:"asn,omitempty"`
	Country        string `json:"country,omitempty"`
	CredentialKind string `json:"credential_kind,omitempty"`
	RoutePath      string `json:"route_path,omitempty"`
	UserAgent      string `json:"user_agent,omitempty"`
	RequestSummary string `json:"request_summary,omitempty"`
}

// RedactFinding executes Layer 1 (structured fact extraction, dropping raw logs/configs/secrets)
// followed by Layer 2 (semantic placeholder substitution, preserving 0.0.0.0, ::, ports, versions, and CVEs).
func (r *Redactor) RedactFinding(f core.Finding) RedactedFindingFacts {
	// Register package names and software versions first so free-text redaction preserves them verbatim.
	if f.Vuln != nil {
		if f.Vuln.Package != "" {
			r.PreserveLiteral(f.Vuln.Package)
		}
		if f.Vuln.InstalledVersion != "" {
			r.PreserveLiteral(f.Vuln.InstalledVersion)
		}
		if f.Vuln.FixedVersion != "" {
			r.PreserveLiteral(f.Vuln.FixedVersion)
		}
	}

	var hostPH string
	if strings.TrimSpace(f.Asset.Host) != "" {
		hostPH = r.RedactHost(f.Asset.Host)
	}

	var locPH string
	if loc := strings.TrimSpace(f.Asset.Location); loc != "" {
		locPH = r.redactLocationField(loc)
	}
	if strings.EqualFold(strings.TrimSpace(f.Asset.Type), "user") && strings.TrimSpace(f.Asset.Name) != "" {
		_ = r.RedactUser(f.Asset.Name)
	}

	// Pre-extract structured evidence in deterministic sorted key order so USER_XX / PATH_XX / IP_XX are registered
	// before RedactText runs on Title and AttackPath.
	facts := r.extractAndRedactEvidence(f)

	var vulnOut *RedactedVulnFacts
	if f.Vuln != nil {
		aliases := make([]string, len(f.Vuln.Aliases))
		copy(aliases, f.Vuln.Aliases)
		vulnOut = &RedactedVulnFacts{
			ID:               f.Vuln.ID,
			CVE:              f.Vuln.CVE,
			Aliases:          aliases,
			KEV:              f.Vuln.KEV,
			EPSS:             f.Vuln.EPSS,
			CVSS:             f.Vuln.CVSS,
			Package:          f.Vuln.Package,
			Ecosystem:        f.Vuln.Ecosystem,
			InstalledVersion: f.Vuln.InstalledVersion,
			FixedVersion:     f.Vuln.FixedVersion,
		}
	}

	var attackPath []string
	if len(f.AttackPath) > 0 {
		attackPath = make([]string, len(f.AttackPath))
		for i, hop := range f.AttackPath {
			attackPath[i] = r.RedactText(SanitizeAttackerPayload(hop, 240))
		}
	}

	var sources []string
	if len(f.Reachability.Sources) > 0 {
		sources = make([]string, len(f.Reachability.Sources))
		copy(sources, f.Reachability.Sources)
	}

	scope := string(f.Asset.Scope)
	if scope == "" {
		scope = string(core.AssetScopeHost)
	}

	return RedactedFindingFacts{
		FindingID:  f.ShortID(),
		RuleID:     f.RuleID,
		Module:     f.Module,
		Title:      r.RedactText(SanitizeAttackerPayload(f.Title, 160)),
		Severity:   string(f.Severity),
		Impact:     string(f.EffectiveImpact()),
		AssetType:  f.Asset.Type,
		AssetScope: scope,
		Host:       hostPH,
		Location:   locPH,
		Reachability: RedactedReachability{
			Level:    string(f.Reachability.Level),
			Verified: f.Reachability.Verified,
			Sources:  sources,
			Detail:   r.RedactText(SanitizeAttackerPayload(f.Reachability.Detail, 160)),
		},
		Vuln:              vulnOut,
		AttackPath:        attackPath,
		HistoryDays:       f.HistoryDays,
		CurrentTemplateID: f.Remediation.TemplateID,
		Facts:             facts,
	}
}

func (r *Redactor) redactLocationField(loc string) string {
	// Support path:line (e.g. "/srv/app/compose.yml:26") while preserving ":26".
	if colon := strings.LastIndexByte(loc, ':'); colon > 0 {
		suffix := loc[colon+1:]
		allDigits := len(suffix) > 0
		for i := 0; i < len(suffix); i++ {
			if suffix[i] < '0' || suffix[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && (strings.HasPrefix(loc[:colon], "/") || strings.HasPrefix(loc[:colon], "~") || strings.Contains(loc[:colon], "/")) {
			return r.RedactPath(loc[:colon]) + ":" + suffix
		}
	}
	if strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "~") || strings.Contains(loc, "/") {
		return r.RedactPath(loc)
	}
	return r.RedactText(loc)
}

func (r *Redactor) extractAndRedactEvidence(f core.Finding) map[string]any {
	if len(f.Evidence) == 0 {
		return nil
	}
	// First pass through core.SanitizeEvidence to neutralize any accidental raw secret patterns.
	sanitized := core.SanitizeEvidence(f.Evidence)
	isSecretFinding := strings.Contains(strings.ToLower(f.Module), "secret") ||
		strings.Contains(strings.ToLower(f.RuleID), "secret") ||
		strings.Contains(strings.ToLower(f.RuleID), "plaintext") ||
		strings.Contains(strings.ToLower(f.RuleID), "token")

	keys := make([]string, 0, len(sanitized))
	for k := range sanitized {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// First pass for non-secret findings: pre-register all typed identifier keys (usernames, paths, hosts,
	// domains, IPs, and preserved versions/CVEs/ports) in deterministic key order BEFORE free-text / slice
	// fields like "groups" or "comment" are redacted via RedactText.
	if !isSecretFinding {
		for _, k := range keys {
			lower := strings.ToLower(strings.TrimSpace(k))
			if rawBlobForbiddenKeys[lower] || strings.HasSuffix(lower, "_sha256") || strings.HasSuffix(lower, "_hash") {
				continue
			}
			if val := sanitized[k]; val != nil {
				r.preRegisterTypedEvidenceValue(lower, val)
			}
		}
	}

	out := make(map[string]any)
	for _, k := range keys {
		lower := strings.ToLower(strings.TrimSpace(k))
		if rawBlobForbiddenKeys[lower] {
			continue
		}
		val := sanitized[k]
		if val == nil {
			continue
		}

		// Never forward secret values, hashes of secret values, or raw redacted secret value markers to external LLMs!
		// Secret values are never sent; only type, location placeholder, and age.
		if strVal, ok := val.(string); ok && strings.HasPrefix(strings.TrimSpace(strVal), "[REDACTED") {
			continue
		}
		if strings.HasSuffix(lower, "_sha256") || strings.HasSuffix(lower, "_hash") {
			continue
		}

		if isSecretFinding {
			// Strict whitelist for secret findings: ONLY kind/type/variable-kind, location placeholder, line, and age!
			switch {
			case lower == "secret_kind" || lower == "secret_type" || lower == "token_type" || lower == "kind" || lower == "type":
				if s, ok := val.(string); ok {
					out["secret_kind"] = SanitizeAttackerPayload(s, 64)
				}
			case lower == "key_name" || lower == "secret_key_name" || lower == "secret_var":
				if s, ok := val.(string); ok {
					if _, exists := out["secret_kind"]; !exists {
						out["secret_kind"] = SanitizeAttackerPayload(s, 64)
					}
				}
			case lower == "keys":
				if list, ok := toStringSlice(val); ok {
					out["secret_kind"] = fmt.Sprintf("%d_static_keys", len(list))
				}
			case lower == "path" || lower == "file" || lower == "location" || strings.HasSuffix(lower, "_path") || strings.HasSuffix(lower, "_location"):
				if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
					out["location"] = r.redactLocationField(s)
				}
			case lower == "age_days" || lower == "secret_age_days" || lower == "estimated_age_days" || strings.HasSuffix(lower, "_age_days"):
				out["age_days"] = val
			case lower == "line":
				out["line"] = val
			}
			continue
		}

		// Structured non-secret finding facts
		if mapped, keep := r.redactEvidenceValue(lower, val); keep {
			out[k] = mapped
		}
	}

	if isSecretFinding {
		if _, ok := out["secret_kind"]; !ok {
			out["secret_kind"] = f.RuleID
		}
		if _, ok := out["location"]; !ok && f.Asset.Location != "" {
			out["location"] = r.redactLocationField(f.Asset.Location)
		}
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

func (r *Redactor) preRegisterTypedEvidenceValue(lowerKey string, val any) {
	switch tv := val.(type) {
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" || strings.HasPrefix(trimmed, "[REDACTED") {
			return
		}
		if strings.Count(trimmed, "\n") >= 2 || len(trimmed) > 512 {
			return
		}
		switch {
		case lowerKey == "username" || lowerKey == "user" || lowerKey == "account" || lowerKey == "owner" || strings.HasSuffix(lowerKey, "_user") || strings.HasSuffix(lowerKey, "_username"):
			_ = r.RedactUser(trimmed)
		case lowerKey == "path" || lowerKey == "file" || lowerKey == "location" || strings.HasSuffix(lowerKey, "_path") || strings.HasSuffix(lowerKey, "_file") || strings.HasSuffix(lowerKey, "_location"):
			_ = r.redactLocationField(trimmed)
		case lowerKey == "host" || lowerKey == "hostname" || strings.HasSuffix(lowerKey, "_host"):
			_ = r.RedactHost(trimmed)
		case lowerKey == "domain" || lowerKey == "fqdn" || strings.HasSuffix(lowerKey, "_domain"):
			_ = r.RedactDomain(trimmed)
		case lowerKey == "ip" || strings.HasSuffix(lowerKey, "_ip") || lowerKey == "listen_addr" || lowerKey == "bind_addr":
			_ = r.RedactIP(trimmed)
		case lowerKey == "version" || strings.HasSuffix(lowerKey, "_version") || lowerKey == "cve" || lowerKey == "port":
			r.PreserveLiteral(trimmed)
		}
	case []string:
		for _, item := range tv {
			r.preRegisterTypedEvidenceValue(lowerKey, item)
		}
	case []any:
		for _, item := range tv {
			r.preRegisterTypedEvidenceValue(lowerKey, item)
		}
	}
}

func (r *Redactor) redactEvidenceValue(lowerKey string, val any) (any, bool) {
	switch tv := val.(type) {
	case bool, int, int64, float64:
		return tv, true
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" || strings.HasPrefix(trimmed, "[REDACTED") {
			return nil, false
		}
		// Drop multi-line raw config/log blobs (Layer 1).
		if strings.Count(trimmed, "\n") >= 2 || len(trimmed) > 512 {
			return nil, false
		}

		switch {
		case lowerKey == "username" || lowerKey == "user" || lowerKey == "account" || lowerKey == "owner" || strings.HasSuffix(lowerKey, "_user") || strings.HasSuffix(lowerKey, "_username"):
			return r.RedactUser(trimmed), true
		case lowerKey == "path" || lowerKey == "file" || lowerKey == "location" || strings.HasSuffix(lowerKey, "_path") || strings.HasSuffix(lowerKey, "_file") || strings.HasSuffix(lowerKey, "_location"):
			return r.redactLocationField(trimmed), true
		case lowerKey == "host" || lowerKey == "hostname" || strings.HasSuffix(lowerKey, "_host"):
			return r.RedactHost(trimmed), true
		case lowerKey == "domain" || lowerKey == "fqdn" || strings.HasSuffix(lowerKey, "_domain"):
			return r.RedactDomain(trimmed), true
		case lowerKey == "ip" || strings.HasSuffix(lowerKey, "_ip") || lowerKey == "listen_addr" || lowerKey == "bind_addr":
			return r.RedactIP(trimmed), true
		case lowerKey == "version" || strings.HasSuffix(lowerKey, "_version") || lowerKey == "cve" || lowerKey == "port":
			// Versions, CVEs, and ports preserved verbatim!
			r.PreserveLiteral(trimmed)
			return trimmed, true
		case strings.HasSuffix(lowerKey, "public_key") || strings.HasSuffix(lowerKey, "_fingerprint") || lowerKey == "fingerprint":
			// Do not send raw SSH public key comment (which may contain user@host) unredacted; keep only key type or redacted text.
			return r.RedactText(SanitizeAttackerPayload(trimmed, 128)), true
		default:
			return r.RedactText(SanitizeAttackerPayload(trimmed, 200)), true
		}
	case []string:
		res := make([]string, 0, len(tv))
		for _, item := range tv {
			if mapped, ok := r.redactEvidenceValue(lowerKey, item); ok {
				if s, ok := mapped.(string); ok {
					res = append(res, s)
				}
			}
		}
		return res, len(res) > 0
	case []any:
		res := make([]any, 0, len(tv))
		for _, item := range tv {
			if mapped, ok := r.redactEvidenceValue(lowerKey, item); ok {
				res = append(res, mapped)
			}
		}
		return res, len(res) > 0
	default:
		return nil, false
	}
}

// RedactIntrusion executes Layer 1 + Layer 2 minimization and semantic redaction on an IntrusionAlert,
// truncating and escaping all attacker-controlled strings (User-Agent, route path, request summary).
func (r *Redactor) RedactIntrusion(alert core.IntrusionAlert) RedactedIntrusionFacts {
	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	var tsStr string
	if !ts.IsZero() {
		tsStr = ts.UTC().Format(time.RFC3339)
	}

	hostRaw := strings.TrimSpace(alert.Event.Host)
	if hostRaw == "" {
		hostRaw = strings.TrimSpace(alert.Trap.Host)
	}
	var hostPH string
	if hostRaw != "" {
		hostPH = r.RedactHost(hostRaw)
	}

	var decoyLocPH string
	if loc := strings.TrimSpace(alert.Trap.Location); loc != "" {
		decoyLocPH = r.redactLocationField(loc)
	}

	var srcIPPH string
	if ip := strings.TrimSpace(alert.Event.SourceIP); ip != "" {
		srcIPPH = r.RedactIP(ip)
	}

	credKind := strings.TrimSpace(alert.Trap.PluginID)
	if credKind == "" && strings.TrimSpace(alert.Trap.CredentialHint) != "" {
		credKind = "canary_credential"
	}

	return RedactedIntrusionFacts{
		TriggeredAt:    tsStr,
		TrapPluginID:   SanitizeAttackerPayload(alert.Trap.PluginID, 64),
		TrapTier:       string(alert.Trap.Tier),
		Host:           hostPH,
		DecoyLocation:  decoyLocPH,
		SourceIP:       srcIPPH,
		ASN:            SanitizeAttackerPayload(alert.Event.ASN, 64),
		Country:        SanitizeAttackerPayload(alert.Event.Country, 32),
		CredentialKind: credKind,
		RoutePath:      r.RedactText(SanitizeAttackerPayload(alert.Event.RoutePath, 128)),
		UserAgent:      r.RedactText(SanitizeAttackerPayload(alert.Event.UserAgent, 160)),
		RequestSummary: r.RedactText(SanitizeAttackerPayload(alert.Event.RequestSummary, 200)),
	}
}

func toStringSlice(v any) ([]string, bool) {
	switch tv := v.(type) {
	case []string:
		return tv, true
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out, len(out) > 0
	default:
		return nil, false
	}
}
