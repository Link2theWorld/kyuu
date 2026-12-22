package target

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	maxAPIPathLength    = 160
	maxAPIPaths         = 2000
	maxInternalHosts    = 200
	maxAPIPathExamples  = 8
	maxInternalAddrs    = 16
	minOpaqueSegmentLen = 20
)

var (
	apiSegments = map[string]bool{
		"api": true, "apis": true, "graphql": true, "gql": true, "rest": true, "rpc": true, "trpc": true,
	}
	apiVersionRe  = regexp.MustCompile(`^v[0-9]{1,2}(?:\.[0-9]{1,2})?$`)
	adminSegments = map[string]bool{
		"admin": true, "admins": true, "administrator": true, "internal": true, "debug": true, "staff": true,
		"ops": true, "backoffice": true, "back-office": true, "superuser": true, "superadmin": true,
		"impersonate": true, "sudo": true, "root": true,
	}
	apiPathRe     = regexp.MustCompile(`^/[A-Za-z0-9_\-.~/{}@+%:]*$`)
	staticFileRe  = regexp.MustCompile(`(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm|pdf|html?|txt|xml|wasm)$`)
	templateRe    = regexp.MustCompile(`\$\{[^{}]{0,120}\}`)
	internalZone  = regexp.MustCompile(`(?i)\.(?:internal|local|corp|lan|intranet|consul|home\.arpa|svc|cluster\.local)$`)
	configValueRe = regexp.MustCompile("[\"'`](?:[a-z][a-z0-9+.-]{1,15}://)?([A-Za-z0-9.-]{3,253})(?::[0-9]{1,5})?(?:/[^\"'`\\s]{0,300})?[\"'`]")
)

// apiInventory collects distinct API paths and internal host names named in browser code.
type apiInventory struct {
	target string
	paths  map[string]bool // path -> admin-looking
	hosts  map[string]bool
}

func newAPIInventory(targetHost string) *apiInventory {
	return &apiInventory{target: canonicalHost(targetHost), paths: make(map[string]bool), hosts: make(map[string]bool)}
}

// scan reads the string literals of text that hold a path or an absolute URL.
func (a *apiInventory) scan(text string) {
	for i := 0; i+1 < len(text); i++ {
		q := text[i]
		if !isQuote(q) {
			continue
		}
		c := text[i+1]
		if c != '/' && c != 'h' && c != 'w' && (c != '$' || q != '`') {
			continue
		}
		stop := i + 1
		for stop < len(text) && stop-i <= maxNamedLiteral && text[stop] != q && text[stop] != '\n' && text[stop] != '\\' {
			stop++
		}
		if stop < len(text) && text[stop] == q {
			a.literal(text[i+1 : stop])
		}
	}
}

func (a *apiInventory) literal(raw string) {
	s := templateRe.ReplaceAllString(raw, "{}")
	s = strings.TrimPrefix(s, "{}") // `${base}/api/v1/users`
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		switch scheme {
		case "http", "https", "ws", "wss":
		default:
			return
		}
		authority, tail, _ := strings.Cut(rest, "/")
		u, err := url.Parse("http://" + authority)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return
		}
		host := canonicalHost(u.Hostname())
		sameSite := host == a.target || strings.HasSuffix(host, "."+a.target) || strings.HasSuffix(a.target, "."+parentDomain(host))
		// Labels such as "dev" or "admin" mean something only on the site's own domain.
		if (isInternalHost(host) || (sameSite && hasInternalDomainLabel(host))) && host != a.target && len(a.hosts) < maxInternalHosts {
			a.hosts[core.SanitizeUntrustedText(host, 253)] = true
		}
		// Paths of third-party APIs say nothing about this site.
		if !sameSite {
			return
		}
		s = "/" + tail
	}
	p, admin, ok := normalizeAPIPath(s)
	if !ok || (len(a.paths) >= maxAPIPaths && !a.paths[p]) {
		return
	}
	a.paths[p] = admin
}

// parentDomain drops the first label of names with three or more labels, so app.example.com and
// api.example.com are treated as one site.
func parentDomain(host string) string {
	if _, err := netip.ParseAddr(host); err == nil || strings.Count(host, ".") < 2 {
		return host
	}
	_, parent, _ := strings.Cut(host, ".")
	return parent
}

// normalizeAPIPath reduces a literal to a path template and reports whether it names an API or admin route.
func normalizeAPIPath(raw string) (p string, admin, ok bool) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if len(raw) < 2 || len(raw) > maxAPIPathLength || strings.HasPrefix(raw, "//") || !apiPathRe.MatchString(raw) || staticFileRe.MatchString(raw) {
		return "", false, false
	}
	segs := strings.Split(strings.Trim(raw, "/"), "/")
	api := false
	for i, seg := range segs {
		lower := strings.ToLower(seg)
		switch {
		case apiSegments[lower] || apiVersionRe.MatchString(lower):
			api = true
		case adminSegments[lower]:
			admin = true
		case strings.HasPrefix(seg, ":"),
			seg != "" && digitCount(seg) == len(seg),
			len(seg) >= minOpaqueSegmentLen && digitCount(seg) > 0:
			segs[i] = "{}"
		}
	}
	if !api && !admin {
		return "", false, false
	}
	return core.SanitizeUntrustedText("/"+strings.Join(segs, "/"), maxAPIPathLength), admin, true
}

// isInternalHost reports whether host is a private address or a name that does not resolve publicly.
// Loopback is excluded: it is the usual development fallback in shipped code.
func isInternalHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsPrivate() && !strings.HasSuffix(host, ".0")
	}
	return internalZone.MatchString(host)
}

// internalAddresses returns private addresses and internal zone names held by the values of a config file.
func internalAddresses(text string) []string {
	seen := make(map[string]bool)
	for _, m := range configValueRe.FindAllStringSubmatch(text, 2000) {
		host := canonicalHost(m[1])
		if seen[host] {
			continue
		}
		if isInternalHost(host) {
			seen[host] = true
			if len(seen) >= maxInternalAddrs {
				break
			}
		}
	}
	return sortedKeys(seen) // matched characters are limited to host names
}

func (a *apiInventory) pathCount() int { return len(a.paths) }

func (a *apiInventory) adminCount() int {
	n := 0
	for _, admin := range a.paths {
		if admin {
			n++
		}
	}
	return n
}

func (a *apiInventory) examples(admin bool) []string {
	out := make([]string, 0, maxAPIPathExamples)
	for p, isAdmin := range a.paths {
		if isAdmin == admin {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	if len(out) > maxAPIPathExamples {
		out = out[:maxAPIPathExamples]
	}
	return out
}

func (a *apiInventory) hostExamples() []string {
	out := sortedKeys(a.hosts)
	if len(out) > maxAPIPathExamples {
		out = out[:maxAPIPathExamples]
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
