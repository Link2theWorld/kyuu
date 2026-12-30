package website

import (
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// caddyOrder is the order in which Caddy looks at the directives of a block, wherever they stand in it.
var caddyOrder = []string{"root", "redir", "rewrite", "uri", "try_files", "basic_auth", "forward_auth", "invoke", "handle", "route",
	"abort", "error", "respond", "reverse_proxy", "file_server"}

// caddySite is a website of Caddy, with what a request can be told apart by.
type caddySite struct {
	server   *Server
	site     Site
	block    []*directive
	matchers map[string]*directive
	// hosts are the names of the website. roots are the directories that it reads from, and prefixes what handle_path
	// takes off a path.
	hosts, roots, prefixes []string
}

func (s *Server) caddy() func(file string, run bool) []Site {
	top := s.caddyFiles(s.Conf, 0)
	snippets := map[string][]*directive{}
	for _, d := range top {
		if d.name() == "snippet" {
			snippets[d.arg(1)] = d.block
		}
	}
	var sites []*caddySite
	for _, d := range top {
		if d.name() != "site" && d.name() != "bare" {
			continue
		}
		c := &caddySite{server: s, block: s.caddyImports(d.block, snippets, 0), matchers: map[string]*directive{}, prefixes: []string{""}}
		c.site = Site{Server: s, File: d.file, Line: d.line, Fits: d.name() == "site"}
		c.site.caddyAddress(c, d)
		c.collect(c.block)
		sites = append(sites, c)
	}
	return func(file string, run bool) []Site {
		if run {
			return nil // nobody has looked at how Caddy starts scripts
		}
		var out []Site
		for _, c := range sites {
			site := c.site
			if !c.find(&site, file) {
				continue
			}
			hidden := *c
			hidden.matchers = maps.Clone(c.matchers)
			hidden.matchers["hidden"] = &directive{words: append([]string{"matcher", "hidden", "path"}, HidePaths(path.Base(file))...)}
			hidden.block = append([]*directive{{words: []string{"handle", "@hidden"}, block: []*directive{{words: []string{"respond", "*"}}}}}, c.block...)
			site.Fits = site.Fits && hidden.answer(hidden.block, caddyVisit{host: site.Name, path: site.Path}, file, false) != handedOut
			if out = append(out, site); len(out) == maxSites {
				break
			}
		}
		return out
	}
}

// caddyFiles returns the websites and snippets of a file and of those that it imports.
func (s *Server) caddyFiles(file string, depth int) []*directive {
	var out []*directive
	for _, d := range s.tree(file, depth) {
		if d.name() != "import" {
			out = append(out, d)
		} else {
			for _, f := range s.included(d.arg(1), path.Dir(d.file)) {
				out = append(out, s.caddyFiles(f, depth+1)...)
			}
		}
	}
	return out
}

// caddyImports puts snippets and files where a block imports them.
func (s *Server) caddyImports(block []*directive, snippets map[string][]*directive, depth int) []*directive {
	var out []*directive
	for _, d := range block {
		s.spend(1)
		if d.name() != "import" {
			c := *d
			c.block = s.caddyImports(d.block, snippets, depth)
			out = append(out, &c)
			continue
		}
		s.deeper(depth)
		if snippet, ok := snippets[d.arg(1)]; ok {
			out = append(out, s.caddyImports(snippet, snippets, depth+1)...)
			continue
		}
		for _, f := range s.included(d.arg(1), path.Dir(d.file)) {
			out = append(out, s.caddyImports(s.tree(f, 0), snippets, depth+1)...)
		}
	}
	return out
}

// caddyAddress reads the addresses of a website, the first of which is the one to name.
func (site *Site) caddyAddress(c *caddySite, d *directive) {
	for i, a := range d.words[1:] {
		scheme, rest, ok := strings.Cut(a, "://")
		if !ok {
			scheme, rest = "", a
		}
		host, port := rest, 0
		if j := strings.LastIndexByte(rest, ':'); j >= 0 && !strings.HasSuffix(rest, "]") && !strings.HasSuffix(rest, "}") {
			host = rest[:j]
			port, _ = strconv.Atoi(rest[j+1:])
		}
		// Caddy gets a certificate for every website that has a name.
		tls := scheme == "https" || port == 443 || scheme == "" && port != 80 && host != ""
		site.Public = site.Public || !loopback(host) && !strings.HasSuffix(host, ".localhost")
		if port == 0 && tls {
			port = 443
		} else if port == 0 {
			port = 80
		}
		if i == 0 {
			site.Port, site.TLS = port, tls
		}
		if strings.ContainsAny(host, "{*") {
			host = "" // The name comes from a variable, or there are many.
		}
		c.hosts = append(c.hosts, host)
	}
	for _, b := range c.block {
		if b.name() == "bind" {
			site.Public = slices.ContainsFunc(b.words[1:], func(a string) bool {
				return !loopback(a[strings.IndexByte(a, '/')+1:]) && !strings.HasPrefix(a, "unix")
			})
		}
	}
}

func (c *caddySite) collect(block []*directive) {
	for _, d := range block {
		switch d.name() {
		case "matcher":
			c.matchers[d.arg(1)] = d
			for _, m := range conditions(d, 2) {
				if m.name() == "host" {
					c.hosts = append(c.hosts, m.words[1:]...)
				}
			}
			continue
		case "root":
			c.roots = append(c.roots, d.arg(2))
		case "handle_path":
			c.prefixes = append(c.prefixes, caddyPrefix(d))
		}
		c.collect(d.block)
	}
}

// find looks for an address under which the website hands out a file.
func (c *caddySite) find(site *Site, file string) bool {
	for _, host := range c.hosts {
		for _, root := range c.roots {
			c.server.spend(0)
			dir, fits := c.server.fit(c.server.real(root), file)
			rest, ok := below(file, dir)
			if !fits || !ok {
				continue
			}
			for _, prefix := range c.prefixes {
				switch c.answer(c.block, caddyVisit{host: host, path: prefix + rest}, file, false) {
				case handedOut:
					site.Name, site.Path = host, prefix+rest
					return true
				case leftOpen:
					c.server.unsure = openDirectory
				}
			}
		}
	}
	return false
}

// caddyVisit is a request on its way through the blocks of a website. root is where files are looked for.
type caddyVisit struct{ host, path, root string }

type caddyAnswer int

const (
	passedOn  caddyAnswer = iota // no directive has answered yet
	refused                      // the answer is not the file
	handedOut                    // the answer is the file
	leftOpen                     // the answer is the file, if a variable has the right value
)

// answer follows a request through the directives of a block. Those of a route keep the order that they are in.
func (c *caddySite) answer(block []*directive, v caddyVisit, file string, route bool) caddyAnswer {
	if !route {
		block = slices.Clone(block)
		slices.SortStableFunc(block, c.order)
	}
	taken := map[string]bool{}
	for _, d := range block {
		c.server.spend(0)
		// Of these, the first one that fits a request is the only one.
		group := strings.TrimSuffix(d.name(), "_path")
		if place(d) < 0 || taken[group] || !c.fits(d.arg(1), v) {
			continue
		}
		taken[group] = group == "root" || group == "handle"
		switch d.name() {
		case "root":
			v.root = d.arg(2)
		case "try_files":
			// The path stays when it is the first one of those that exist.
			i := slices.Index(d.words, "{path}")
			if i < 2 || slices.ContainsFunc(d.words[2:i], func(w string) bool { return !strings.Contains(w, "{path}") }) {
				return refused
			}
		case "handle", "handle_path", "route":
			inner := v
			if d.name() == "handle_path" {
				inner.path = strings.TrimPrefix(v.path, caddyPrefix(d))
			}
			if a := c.answer(d.block, inner, file, d.name() == "route"); a != passedOn {
				return a
			}
		case "file_server":
			var hide []string
			for _, o := range d.block {
				switch o.name() {
				case "root":
					v.root = o.arg(2)
				case "hide":
					hide = append(hide, o.words[1:]...)
				}
			}
			root := c.server.real(v.root)
			dir, fits := c.server.fit(root, file)
			switch {
			case v.root == "" || !fits || path.Join(dir, "/", v.path) != file || caddyHides(hide, file):
				return refused
			case dir != root:
				return leftOpen
			}
			return handedOut
		default:
			return refused
		}
	}
	return passedOn
}

func place(d *directive) int { return slices.Index(caddyOrder, strings.TrimSuffix(d.name(), "_path")) }

// order follows sortRoutes of Caddy: by directive, then the longer path first, and last what every request fits.
func (c *caddySite) order(a, b *directive) int {
	if n := place(a) - place(b); n != 0 {
		return n
	}
	if i, j := c.pathLength(a), c.pathLength(b); i > 0 && j > 0 {
		return j - i
	}
	switch all := a.arg(1) == "*"; {
	case all == (b.arg(1) == "*"):
		return 0
	case all:
		return 1
	}
	return -1
}

func (c *caddySite) pathLength(d *directive) int {
	c.server.spend(0)
	token := d.arg(1)
	if strings.HasPrefix(token, "/") {
		return len(token)
	}
	if m := c.matchers[strings.TrimPrefix(token, "@")]; m != nil {
		for _, o := range conditions(m, 2) {
			if o.name() == "path" && len(o.words) == 2 {
				return len(o.arg(1))
			}
		}
	}
	return 0
}

// conditions returns what a matcher asks for: the lines of its block, or its words from the given one on.
func conditions(d *directive, from int) []*directive {
	if d.opens {
		return d.block
	}
	if len(d.words) <= from {
		return nil
	}
	return []*directive{{words: d.words[from:]}}
}

func (c *caddySite) fits(token string, v caddyVisit) bool {
	if name, ok := strings.CutPrefix(token, "@"); ok {
		m := c.matchers[name]
		return m != nil && c.allHold(conditions(m, 2), v)
	}
	return token == "*" || caddyPath(token, v.path)
}

func (c *caddySite) allHold(conditions []*directive, v caddyVisit) bool {
	return !slices.ContainsFunc(conditions, func(d *directive) bool { return !c.holds(d, v) })
}

// holds reports whether a request meets a condition. What depends on the visitor is not met by a stranger.
func (c *caddySite) holds(d *directive, v caddyVisit) bool {
	switch d.name() {
	case "path":
		return slices.ContainsFunc(d.words[1:], func(p string) bool { return caddyPath(p, v.path) })
	case "path_regexp":
		m, _ := c.server.matches(d.arg(1), v.path, false)
		return m
	case "host":
		return slices.Contains(d.words[1:], v.host)
	case "file":
		return len(d.words) == 1 || slices.Contains(d.words, "{path}")
	case "not":
		return !c.allHold(conditions(d, 1), v)
	}
	return false
}

// caddyPath follows MatchPath of Caddy. A star at one end or at both ends also stands for a slash.
func caddyPath(pattern, p string) bool {
	pattern, p = strings.ToLower(pattern), strings.ToLower(p)
	first, last := strings.HasPrefix(pattern, "*"), strings.HasSuffix(pattern, "*")
	switch n := strings.Count(pattern, "*"); {
	case pattern == "*":
		return true
	case n == 2 && first && last:
		return strings.Contains(p, pattern[1:len(pattern)-1])
	case n == 1 && first:
		return strings.HasSuffix(p, pattern[1:])
	case n == 1 && last:
		return strings.HasPrefix(p, pattern[:len(pattern)-1])
	}
	m, _ := path.Match(pattern, p)
	return m
}

func caddyPrefix(d *directive) string {
	return strings.TrimRight(strings.TrimSuffix(d.arg(1), "*"), "/")
}

// caddyHides follows fileHidden of Caddy.
func caddyHides(hide []string, file string) bool {
	return slices.ContainsFunc(hide, func(h string) bool {
		if !strings.Contains(h, "/") {
			return slices.ContainsFunc(strings.Split(file, "/"), func(part string) bool { m, _ := path.Match(h, part); return m })
		}
		m, _ := path.Match(h, file)
		return m || strings.HasPrefix(file, h+"/")
	})
}
