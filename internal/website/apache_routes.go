package website

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"
)

// apacheRoutes returns what Apache passes on. The rewrite rules of a website come first, then a ProxyPass in a
// <Location>, then those for all websites and those of the website. A Redirect and the rules for directories do not count
// for a request that goes to another program.
func (f *Front) apacheRoutes() []Route {
	var out []Route
	closed := map[string]bool{}  // programs to which another website passes only some visitors
	var hosts, main []*directive // main is what each website takes over
	for _, d := range f.top {
		switch d.name() {
		case "virtualhost":
			hosts = append(hosts, d)
		case "proxypass", "proxy", "proxymatch", "location", "locationmatch", "if", "sslengine", "sslverifyclient":
			main = append(main, d)
		}
	}
	if len(hosts) == 0 {
		hosts = []*directive{{file: f.Conf, block: f.top}}
	}
	for _, h := range hosts {
		site := Site{Server: f.Server, File: h.file, Line: h.line}
		site.apacheAddress(h, f.top)
		settings := slices.Concat(main, h.block)
		f.spend(len(settings))
		var paths []string
		seen := map[string]bool{}
		for _, d := range settings {
			passes := func(p *directive) bool { return p.name() == "proxypass" }
			if (passes(d) || d.name() == "location" && slices.ContainsFunc(d.block, passes)) && !seen[d.arg(1)] {
				seen[d.arg(1)] = true
				paths = append(paths, d.arg(1))
			}
			site.TLS = site.TLS || d.name() == "sslengine" && strings.EqualFold(d.arg(1), "on")
		}
		sorts := false // its rewrite rules tell the visitors apart
		add := func(uri, to string) {
			switch to = withPort(program(to, nil)); {
			case !overHTTP.MatchString(to):
			case sorts || f.apacheRefuses(settings, uri, to):
				closed[to] = true
			default:
				site.Path = uri
				out = append(out, routeOf(site, []string{to}))
			}
		}
		// The rewrite rules without the conditions that every stranger meets.
		var rules []*directive
		var rule *directive
		for _, d := range h.block {
			switch d.name() {
			case "rewriteengine":
				rules = append(rules, d)
			case "rewritecond":
				switch about := d.arg(1); about {
				case "%{SERVER_NAME}":
				case "%{HTTPS}", "%{SERVER_PORT}", "%{REQUEST_SCHEME}":
					if site.TLS {
						rules = append(rules, d)
					}
				default:
					sorts = sorts || aboutWho.MatchString(about)
					rules = append(rules, d)
				}
			case "rewriterule":
				rules, rule = append(rules, d), d
			case "passes": // the program to which the rule before it sends a request
				if rule == nil {
					continue
				}
				for _, uri := range f.visits("~", rule.arg(1)) {
					if !f.apacheAnswers(rules[:len(rules)-1], uri) {
						add(uri, d.arg(1))
						break
					}
				}
			}
		}
		for _, uri := range paths {
			if !f.apacheAnswers(rules, uri) {
				add(uri, apachePasses(settings, uri))
			}
		}
	}
	// The rule of the fix is for a program, whichever website passes a visitor on to it.
	for i := range out {
		out[i].Fits = !closed[out[i].To[0]]
	}
	return out
}

var (
	overHTTP = regexp.MustCompile(`^(http|ws)s?://(\[[0-9A-Fa-f:.]+\]|[\w.-]+):\d+$`)
	// aboutWho matches the variables of Apache that tell the owner from a stranger, unlike X-Forwarded-Proto.
	aboutWho = regexp.MustCompile(`(?i)^%\{(REMOTE_.*|HTTP_COOKIE|HTTP:(X-([^F].*|Forwarded-For)|CF-Connecting-IP|Authorization)|SSL_CLIENT_.*)\}$`)
	// wildcards turns the pattern of a <Proxy> into a regular expression.
	wildcards = strings.NewReplacer(`\*`, ".*", `\?`, ".")
)

// under reports whether a path is that of a ProxyPass or a <Location>, or below it.
func under(uri, prefix string) bool {
	_, below := below(uri, prefix)
	return uri == prefix || below
}

// apachePasses returns the program to which a ProxyPass sends a request. The last section with one decides, then the first
// that fits.
func apachePasses(settings []*directive, uri string) string {
	to := ""
	for _, d := range settings {
		for _, p := range d.block {
			if d.name() == "location" && p.name() == "proxypass" && under(uri, d.arg(1)) {
				to = p.arg(2)
			}
		}
	}
	for _, d := range settings {
		if to == "" && d.name() == "proxypass" && under(uri, d.arg(1)) {
			to = d.arg(2)
		}
	}
	return to
}

// apacheRefuses reports whether a stranger is turned away on his way to a program. The last section with access rules
// decides, those about programs before those about addresses. An <If> comes behind them all. The audit does not know
// when that one counts, but who writes one that refuses means strangers.
func (f *Front) apacheRefuses(settings []*directive, uri, to string) bool {
	access, refuses := "", false
	apply := func(block []*directive) {
		access = cmp.Or(apacheAccess(block), access)
		refuses = refuses || slices.ContainsFunc(block, func(d *directive) bool {
			return d.name() == "if" && apacheAccess(d.block) == "denied" || d.name() == "sslverifyclient" && d.arg(1) == "require"
		})
	}
	covers := func(d *directive) bool {
		pattern, of := d.arg(1), uri
		switch d.name() {
		case "location":
			if pattern != "~" {
				m, _ := path.Match(pattern, uri)
				return m || under(uri, pattern)
			}
			pattern = d.arg(2)
		case "locationmatch":
		case "proxy":
			pattern, of = "^"+wildcards.Replace(regexp.QuoteMeta(pattern)), to+"/"
		case "proxymatch":
			of = to + "/"
		default:
			return false
		}
		m, known := f.try(pattern, of, false)
		return m || !known
	}
	apply(settings)
	for _, kind := range []string{"proxy", "location"} {
		for _, d := range settings {
			if strings.HasPrefix(d.name(), kind) && covers(d) {
				apply(d.block)
			}
		}
	}
	return refuses || access == "denied"
}
