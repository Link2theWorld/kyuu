package website

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Route is a part of a website that a web server passes on to another program, also for a visitor from anywhere.
type Route struct {
	Name string `json:"name,omitempty"` // of the website
	Port int    `json:"port"`
	TLS  bool   `json:"tls,omitempty"`
	Path string `json:"path"` // of an address there
	// Public is false for a website that only listens on the loopback address.
	Public bool     `json:"public"`
	To     []string `json:"to"` // the programs, each with its scheme, host and port
	// File and Line are where the block begins that passes the requests on, and Fits reports whether a rule on the line
	// after that one is for them alone. Match holds their paths when the block has other requests too.
	File  string   `json:"config_path"`
	Line  int      `json:"line"`
	Fits  bool     `json:"fits,omitempty"`
	Match []string `json:"match,omitempty"`
	// Sum is the checksum of File, which tells whether Line is still right.
	Sum string `json:"sum,omitempty"`
	// Silent is true when the header X-Forwarded-For does not end with the address of whoever connected here.
	Silent bool `json:"silent,omitempty"`
}

// URL is the address of the route. host stands in for a website without a name.
func (r Route) URL(host string) string {
	return Site{Name: r.Name, Port: r.Port, TLS: r.TLS, Path: r.Path}.URL(host)
}

// routes returns what the web server passes on.
func (f *Front) routes() []Route {
	var out []Route
	switch f.Kind {
	case "nginx":
		out = f.nginxRoutes()
	case "caddy":
		out = f.caddyRoutes()
	case "apache":
		out = f.apacheRoutes()
	}
	for i := range out {
		out[i].Sum, out[i].File = f.sums[out[i].File], f.realFile(out[i].File)
	}
	return out
}

func routeOf(site Site, to []string) Route {
	return Route{
		Name: site.Name, Port: site.Port, TLS: site.TLS, Path: site.Path, Public: site.Public,
		To: to, File: site.File, Line: site.Line, Fits: site.Fits,
	}
}

func (f *Front) nginxRoutes() []Route {
	var out []Route
	for _, http := range f.top {
		if http.name() != "http" {
			continue
		}
		groups := map[string][]string{}
		// Variables that say who the visitor is.
		var checks []string
		for _, d := range http.block {
			switch d.name() {
			case "upstream":
				groups[d.arg(1)] = append(groups[d.arg(1)], d.arg(2))
				f.spend(len(groups[d.arg(1)]))
			case "geo":
				checks = append(checks, d.arg(1))
			}
		}
		for _, srv := range http.block {
			if srv.name() != "server" || !srv.opens {
				continue
			}
			site := Site{Server: f.Server}
			site.address(srv)
			scope := nginxScope{}.enter(http.block, "").enter(srv.block, "")
			if turnsAway(srv.block, checks) {
				continue
			}
			var walk func(block []*directive, scope nginxScope)
			walk = func(block []*directive, scope nginxScope) {
				for _, l := range block {
					if l.name() != "location" {
						continue
					}
					modifier, pattern := l.location()
					inner := scope.enter(l.block, pattern)
					walk(l.block, inner)
					to := passedTo(l.block, values(srv.block, l.block), groups)
					f.spend(len(to))
					if len(to) == 0 || inner.closed || inner.login || turnsAway(l.block, checks) {
						continue
					}
					site.Path = ""
					for _, uri := range f.visits(modifier, pattern) {
						// A longer or a more exact location can take a request, or the server answers it before.
						chain, _, known := f.nginxLocate(srv.block, uri)
						here := !known || strings.HasPrefix(pattern, "@") || len(chain) > 0 && chain[len(chain)-1] == l
						if here && !f.nginxAnswers(srv.block, uri) && !f.nginxAnswers(l.block, uri) {
							site.Path = uri
							break
						}
					}
					if site.Path != "" {
						site.File, site.Line, site.Fits = l.file, l.line, l.alone
						r := routeOf(site, to)
						r.Silent = !tellsVisitor(http.block, srv.block, l.block)
						out = append(out, r)
					}
				}
			}
			walk(srv.block, scope)
		}
	}
	return out
}

// tellsVisitor reports whether the header X-Forwarded-For that nginx sends on ends with the address of whoever connected.
// A block with a header of its own takes over none of those outside.
func tellsVisitor(blocks ...[]*directive) bool {
	tells := false
	for _, block := range blocks {
		own := false
		for _, d := range block {
			if d.name() != "proxy_set_header" {
				continue
			}
			if !own {
				own, tells = true, false
			}
			tells = tells || d.arg(1) == "x-forwarded-for" && d.arg(2) == "visitor"
		}
	}
	return tells
}

// values returns the variables that blocks set.
func values(blocks ...[]*directive) map[string]string {
	out := map[string]string{}
	for _, block := range blocks {
		for _, d := range block {
			if d.name() == "set" {
				out[d.arg(1)] = d.arg(2)
			}
		}
	}
	return out
}

// turnsAway reports whether a block refuses a stranger by something other than allow and deny.
func turnsAway(block []*directive, checks []string) bool {
	return slices.ContainsFunc(block, func(d *directive) bool {
		switch d.name() {
		case "internal":
			return true
		case "ssl_verify_client":
			return d.arg(1) == "on"
		case "if":
			variable := d.arg(1)
			return (slices.Contains(checks, variable) || aboutVisitor.MatchString(variable)) &&
				slices.ContainsFunc(d.block, func(r *directive) bool { return r.name() == "return" && strings.HasPrefix(r.arg(1), "4") })
		}
		return false
	})
}

// aboutVisitor matches the variables of nginx that tell the owner from a stranger: by the address, a certificate, or
// something secret that he sends.
var aboutVisitor = regexp.MustCompile(`^\$(remote_addr|binary_remote_addr|realip_remote_addr|http_(x_|cf_connecting_ip|authorization).*|ssl_client_.*|cookie_.*)$`)

// passedTo returns the programs to which a location passes its requests.
func passedTo(block []*directive, vars map[string]string, groups map[string][]string) []string {
	var out []string
	for _, d := range block {
		if d.name() == "if" {
			out = append(out, passedTo(d.block, vars, groups)...)
		}
		if d.name() != "proxy_pass" && d.name() != "grpc_pass" {
			continue
		}
		scheme, to := program(d.arg(1), vars)
		hosts, isGroup := groups[to]
		if !isGroup {
			hosts = []string{to}
		}
		for _, h := range hosts {
			if a := withPort(scheme, h); a != "" && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

var (
	nginxVariable = regexp.MustCompile(`\$[A-Za-z0-9_]+`)
	// restOfRequest is what stands behind the address of a program when nginx passes the path on by itself.
	restOfRequest = regexp.MustCompile(`\$(request_uri|uri|document_uri|is_args|args|query_string|[0-9]).*$`)
)

// program splits the target of a proxy_pass into its scheme and the host with its port. It is "" when it depends on the
// request.
func program(target string, vars map[string]string) (scheme, host string) {
	for range 3 { // a variable can hold another one
		if len(target) > maxPattern {
			return "", ""
		}
		target = nginxVariable.ReplaceAllStringFunc(target, func(v string) string {
			if to, ok := vars[v]; ok {
				return to
			}
			return v
		})
	}
	scheme, host, ok := strings.Cut(target, "://")
	if !ok {
		scheme, host = "http", target
	}
	host = restOfRequest.ReplaceAllString(host, "")
	if host == "_" || strings.ContainsAny(scheme+host, "$*") {
		return scheme, ""
	}
	return scheme, host
}

// withPort writes the address of a program in full.
func withPort(scheme, host string) string {
	if host == "" || strings.HasPrefix(host, "unix:") {
		return ""
	}
	if strings.HasPrefix(host, ":") {
		host = "127.0.0.1" + host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		port := "80"
		if scheme == "https" || scheme == "grpcs" {
			port = "443"
		}
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	return scheme + "://" + host
}

var (
	// oneOf matches the choices in a regular expression, and beyondText what is not itself in one.
	oneOf      = regexp.MustCompile(`\((?:\?:)?([^()|]*)(?:\|[^()]*)?\)`)
	beyondText = regexp.MustCompile(`[.*+?()\[\]{}|\\$]`)
)

// visits returns paths that a location of nginx can be for.
func (f *Front) visits(modifier, pattern string) []string {
	switch {
	case strings.HasPrefix(pattern, "@"):
		return []string{"/"} // where other locations send what they do not have
	case modifier == "=":
		return []string{pattern}
	case !strings.HasPrefix(modifier, "~"):
		return []string{pattern, pattern + "x", strings.TrimSuffix(pattern, "/") + "/x"}
	}
	text, _ := strings.CutPrefix(oneOf.ReplaceAllString(pattern, "$1"), "^")
	text = strings.ReplaceAll(text, `\.`, "\x00")
	if i := beyondText.FindStringIndex(text); i != nil {
		text = text[:i[0]]
	}
	text = strings.ReplaceAll(text, "\x00", ".")
	if !strings.HasPrefix(text, "/") {
		text = "/" + text
	}
	return slices.DeleteFunc([]string{text, text + "/", text + "x"}, func(uri string) bool {
		m, known := f.try(pattern, uri, modifier == "~*")
		return !m || !known
	})
}

func (f *Front) caddyRoutes() []Route {
	var out []Route
	snippets := map[string][]*directive{}
	for _, d := range f.top {
		if d.name() == "snippet" {
			snippets[d.arg(1)] = d.block
		}
	}
	for _, d := range f.top {
		if d.name() != "site" && d.name() != "bare" {
			continue
		}
		c := &caddySite{server: f.Server, block: f.caddyImports(d.block, snippets, 0), matchers: map[string]*directive{}}
		site := Site{Server: f.Server}
		site.caddyAddress(c, d)
		c.collect(c.block)
		var seen []*directive
		for _, host := range c.hosts {
			for _, p := range c.paths(c.block, "") {
				proxy, in, block := c.passed(c.block, caddyVisit{host: host, path: p}, d, false)
				if proxy == nil || slices.Contains(seen, proxy) {
					continue
				}
				seen = append(seen, proxy)
				to := c.programs(block, proxy)
				if len(to) == 0 {
					continue
				}
				site.Name, site.Path, site.File, site.Line = host, p, in.file, in.line
				r := routeOf(site, to)
				r.Match, r.Fits = c.alone(block, proxy, to)
				r.Fits = r.Fits && in.alone && in.name() != "bare"
				out = append(out, r)
			}
		}
	}
	return out
}

// paths returns the paths that the directives of a block can be for, those of a request without a path of its own last.
func (c *caddySite) paths(block []*directive, prefix string) []string {
	var out []string
	add := func(p string) {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, d := range block {
		c.server.spend(0)
		if place(d) < 0 {
			continue
		}
		inside := prefix
		for _, p := range c.pathsOf(d) {
			at := strings.ReplaceAll(p, "*", "")
			if !strings.HasPrefix(at, "/") {
				at = "/x" + at
			}
			at = prefix + at
			add(at)
			if d.name() == "handle_path" {
				inside = strings.TrimRight(at, "/")
			}
		}
		for _, p := range c.paths(d.block, inside) {
			add(p)
		}
	}
	add(prefix + "/")
	return out
}

// pathsOf returns the paths that the matcher of a directive asks for.
func (c *caddySite) pathsOf(d *directive) []string {
	token := d.arg(1)
	if strings.HasPrefix(token, "/") {
		return []string{token}
	}
	if m := c.matchers[strings.TrimPrefix(token, "@")]; m != nil {
		for _, o := range conditions(m, 2) {
			if o.name() == "path" {
				return o.words[1:]
			}
		}
	}
	return nil
}

// passed follows a request like answer, up to the reverse_proxy that takes it. It returns that with the directives beside
// it, and the block that they are in.
func (c *caddySite) passed(block []*directive, v caddyVisit, in *directive, route bool) (proxy, around *directive, beside []*directive) {
	order := block
	if !route {
		order = slices.Clone(block)
		slices.SortStableFunc(order, c.order)
	}
	handled := false
	for _, d := range order {
		c.server.spend(0)
		handle := strings.TrimSuffix(d.name(), "_path") == "handle"
		if place(d) < 0 || handle && handled || !c.fits(d.arg(1), v) {
			continue
		}
		handled = handled || handle
		switch d.name() {
		case "root", "rewrite", "uri", "try_files":
		case "reverse_proxy":
			return d, in, block
		case "handle", "handle_path", "route":
			inner := v
			if d.name() == "handle_path" {
				inner.path = "/" + strings.TrimLeft(strings.TrimPrefix(v.path, caddyPrefix(d)), "/")
			}
			if proxy, around, beside := c.passed(d.block, inner, d, d.name() == "route"); around != nil {
				return proxy, around, beside
			}
		default:
			return nil, in, block
		}
	}
	return nil, nil, nil
}

// programs returns those that a reverse_proxy passes requests to.
func (c *caddySite) programs(block []*directive, proxy *directive) []string {
	var out []string
	c.server.spend(0)
	for _, d := range block {
		if d.name() == "passes" && d.file == proxy.file && d.line == proxy.line {
			if a := withPort(program(d.arg(1), nil)); a != "" && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

// alone reports whether a rule at the top of a block can be for the requests alone that a reverse_proxy in it takes, and
// for which paths the rule has to be then.
func (c *caddySite) alone(block []*directive, proxy *directive, to []string) (paths []string, fits bool) {
	if token := proxy.arg(1); token != "*" {
		m := c.matchers[strings.TrimPrefix(token, "@")]
		if m != nil && (len(conditions(m, 2)) != 1 || conditions(m, 2)[0].name() != "path") {
			return nil, false
		}
		paths = c.pathsOf(proxy)
		return paths, len(paths) > 0
	}
	return nil, !slices.ContainsFunc(block, func(d *directive) bool {
		return place(d) >= slices.Index(caddyOrder, "handle") && !slices.Equal(c.programs(block, d), to)
	})
}

// believes returns the networks from which the web server takes a request with the address of somebody else: whoever
// connects from there says himself which address he has.
func (f *Front) believes() []string {
	var out []string
	var walk func(block []*directive)
	walk = func(block []*directive) {
		for _, d := range block {
			switch d.name() {
			case "set_real_ip_from", "remoteipinternalproxy", "remoteiptrustedproxy", "trusted_proxies":
				words := d.words[1:]
				if slices.Contains(words, "private_ranges") { // what Caddy calls them
					words = append(slices.Clone(words), "192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1")
				}
				for _, from := range words {
					p, err := netip.ParsePrefix(from)
					if a, notOne := netip.ParseAddr(from); notOne == nil {
						p, err = netip.PrefixFrom(a, a.BitLen()), nil
					}
					if err == nil && !slices.Contains(out, p.String()) {
						out = append(out, p.String())
					}
				}
			}
			walk(d.block)
		}
	}
	walk(f.top)
	return out
}
