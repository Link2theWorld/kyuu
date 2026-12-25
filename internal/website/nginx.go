package website

import (
	"path"
	"strings"
)

// nginxScope holds the settings that the blocks of a configuration pass on to the blocks inside.
type nginxScope struct {
	root string
	// alias is the length of the part of a path that root replaces.
	alias  int
	closed bool // by allow and deny, for a visitor from anywhere
	login  bool
}

func (sc nginxScope) enter(block []*directive, location string) nginxScope {
	rules := false
	for _, d := range block {
		switch d.name() {
		case "root":
			sc.root, sc.alias = d.arg(1), 0
		case "alias":
			sc.root, sc.alias = d.arg(1), len(location)
		case "allow", "deny":
			if !rules {
				rules, sc.closed = true, false
				for _, r := range block {
					if (r.name() == "allow" || r.name() == "deny") && r.arg(1) == "all" {
						sc.closed = r.name() == "deny"
						break
					}
				}
			}
		case "auth_basic":
			sc.login = d.arg(1) != "off"
		case "auth_request":
			sc.login = true
		}
	}
	return sc
}

func (s *Server) nginx() func(file string) []Site {
	type block struct {
		http    nginxScope
		srv     *directive
		folders []folder
		// taken are directories of which a part is taken from the address.
		taken []string
	}
	var blocks []block
	for _, d := range s.tree(s.Conf, 0) {
		if d.name() != "http" {
			continue
		}
		http := nginxScope{}.enter(d.block, "")
		for _, srv := range d.block {
			if srv.name() == "server" && srv.opens {
				folders, taken := s.nginxFolders(http, srv)
				blocks = append(blocks, block{http, srv, folders, taken})
			}
		}
	}
	return func(file string) []Site {
		var out []Site
		for _, b := range blocks {
			for _, dir := range b.taken {
				if m, _ := s.matches("^"+shape(dir, ".*", ".*")+"$", file, false); m {
					s.unsure = openDirectory
				}
			}
			for _, f := range b.folders {
				dir, fits := s.fit(f.dir, file)
				uri, ok := folder{dir, f.prefix}.address(file)
				if !fits || !ok {
					continue
				}
				served, open := s.nginxServes(b.http, b.srv, uri, file)
				if !served {
					continue
				}
				if open {
					s.unsure = openDirectory
					continue
				}
				site := Site{Server: s, Path: uri, File: b.srv.file, Line: b.srv.line}
				site.address(b.srv)
				hidden := *b.srv
				hidden.block = append([]*directive{{words: []string{"location", "~", Hide(path.Base(file))},
					block: []*directive{{words: []string{"return", "404"}}}, opens: true}}, b.srv.block...)
				served, _ = s.nginxServes(b.http, &hidden, uri, file)
				site.Fits = b.srv.alone && !served
				if out = append(out, site); len(out) == maxSites {
					return out
				}
				break
			}
		}
		return out
	}
}

func (site *Site) address(srv *directive) {
	var addrs []string
	for _, d := range srv.block {
		switch d.name() {
		case "listen":
			addrs = append(addrs, d.arg(1))
			for _, w := range d.words[1:] {
				site.TLS = site.TLS || w == "ssl"
			}
		case "server_name":
			for _, n := range d.words[1:] {
				if site.Name == "" && n != "_" && !strings.ContainsAny(n, "~*$") {
					site.Name = strings.TrimPrefix(n, ".")
				}
			}
		}
	}
	if len(addrs) == 0 {
		addrs = []string{"80"}
	}
	for _, a := range addrs {
		port := portOf(a)
		if port == 0 && !strings.HasPrefix(a, "unix:") {
			port = 80
		}
		if site.Port == 0 || port == 443 {
			site.Port = port
		}
		site.Public = site.Public || !loopback(a)
	}
}

func (d *directive) location() (modifier, pattern string) {
	if len(d.words) > 2 {
		return d.words[1], d.words[2]
	}
	return "", d.arg(1)
}

// nginxFolders returns the directories that a server block names, and those of which a part is taken from the address.
func (s *Server) nginxFolders(http nginxScope, srv *directive) (out []folder, taken []string) {
	add := func(root, location string) {
		if root != "" {
			out = append(out, folder{s.real(root), location})
		}
	}
	add(http.enter(srv.block, "").root, "")
	var walk func(block []*directive)
	walk = func(block []*directive) {
		for _, l := range block {
			if l.name() != "location" {
				continue
			}
			modifier, pattern := l.location()
			for _, d := range l.block {
				if d.name() == "root" {
					add(d.arg(1), "")
				} else if d.name() == "alias" && (modifier == "" || modifier == "^~") {
					add(d.arg(1), pattern)
				} else if d.name() == "alias" && variable.MatchString(d.arg(1)) {
					taken = append(taken, d.arg(1))
				}
			}
			walk(l.block)
		}
	}
	walk(srv.block)
	return out, taken
}

// nginxServes reports whether a server block answers a request for a path with the content of a file. open is set when
// that depends on a variable.
func (s *Server) nginxServes(scope nginxScope, srv *directive, uri, file string) (served, open bool) {
	if s.nginxAnswers(srv.block, uri) {
		return false, false
	}
	chain, _, known := s.nginxLocate(srv.block, uri)
	if !known {
		return false, false
	}
	scope = scope.enter(srv.block, "")
	last := srv
	for _, l := range chain {
		_, pattern := l.location()
		scope = scope.enter(l.block, pattern)
		last = l
	}
	if last != srv && s.nginxAnswers(last.block, uri) || scope.closed || scope.login {
		return false, false
	}
	for _, d := range last.block {
		switch name := d.name(); {
		case last != srv && (strings.HasSuffix(name, "_pass") || strings.HasPrefix(name, "content_by_") || name == "internal" || name == "perl" || name == "stub_status"):
			return false, false
		case name == "try_files":
			tried := false
			for i := 1; i < len(d.words)-1; i++ {
				tried = tried || d.words[i] == "$uri" || d.words[i] == "$request_uri"
			}
			if !tried {
				return false, false
			}
		}
	}
	if scope.root == "" || len(uri) < scope.alias {
		return false, false
	}
	root := s.real(scope.root)
	dir, fits := s.fit(root, file)
	return fits && path.Join(dir, "/", uri[scope.alias:]) == file, dir != root
}

// nginxAnswers reports whether the return, rewrite and if directives of a block take a request before a file is
// looked for.
func (s *Server) nginxAnswers(block []*directive, uri string) bool {
	s.spend(0)
	for _, d := range block {
		switch d.name() {
		case "return":
			return true
		case "rewrite":
			if m, known := s.matches(d.arg(1), uri, false); m || !known {
				return true
			}
		case "if":
			// Any other condition has no words here. What it does depends on the visitor.
			if len(d.words) < 4 {
				continue
			}
			op, expr := d.arg(2), strings.TrimSuffix(strings.Join(d.words[3:], " "), ")")
			var hit bool
			switch strings.TrimPrefix(op, "!") {
			case "~", "~*":
				m, known := s.matches(strings.TrimSpace(expr), uri, strings.HasSuffix(op, "*"))
				if !known {
					return true
				}
				hit = m != strings.HasPrefix(op, "!")
			case "=":
				hit = (strings.TrimSpace(expr) == uri) != strings.HasPrefix(op, "!")
			}
			if hit && s.nginxAnswers(d.block, uri) {
				return true
			}
		}
	}
	return false
}

// nginxLocate follows ngx_http_core_find_location: the longest prefix, the locations inside of it, then the regular
// expressions in their order. final is set when an exact name or a regular expression matched.
func (s *Server) nginxLocate(block []*directive, uri string) (chain []*directive, final, known bool) {
	var best *directive
	longest := -1
	for _, l := range block {
		if l.name() != "location" {
			continue
		}
		switch modifier, pattern := l.location(); modifier {
		case "=":
			if pattern == uri {
				return []*directive{l}, true, true
			}
		case "", "^~":
			if strings.HasPrefix(uri, pattern) && !strings.HasPrefix(pattern, "@") && len(pattern) > longest {
				best, longest = l, len(pattern)
			}
		}
	}
	if best != nil {
		inner, final, known := s.nginxLocate(best.block, uri)
		chain = append([]*directive{best}, inner...)
		modifier, _ := best.location()
		if final || !known || modifier == "^~" {
			return chain, final, known
		}
	}
	for _, l := range block {
		modifier, pattern := l.location()
		if l.name() != "location" || modifier != "~" && modifier != "~*" {
			continue
		}
		m, known := s.matches(pattern, uri, modifier == "~*")
		if !known {
			return nil, false, false
		}
		if m {
			inner, _, known := s.nginxLocate(l.block, uri)
			return append([]*directive{l}, inner...), true, known
		}
	}
	return chain, false, true
}
