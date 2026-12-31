package website

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func (s *Server) apache() func(file string, run bool) []Site {
	main := s.apacheTree(s.Conf, s.files[s.Conf], map[string]string{}, 0)
	aliases, root := s.apacheFolders(main)
	type host struct {
		*directive
		folders []folder
	}
	var hosts []host
	for _, d := range main {
		if d.name() == "virtualhost" {
			own, ownRoot := s.apacheFolders(d.block)
			hosts = append(hosts, host{d, append(own, cmp.Or(ownRoot, root))})
		}
	}
	if len(hosts) == 0 {
		hosts = append(hosts, host{&directive{file: s.Conf, block: main}, []folder{root}})
	}
	return func(file string, run bool) []Site {
		var out []Site
		rule := &directive{words: []string{"redirectmatch", "404", Hide(path.Base(file))}}
		for _, h := range hosts {
			s.spend(0)
			for _, f := range slices.Concat(aliases, h.folders) {
				dir, fits := s.fit(f.dir, file)
				uri, ok := folder{dir, f.prefix}.address(file)
				if f.dir == "" || !fits || !ok || !s.apacheServes(main, h.directive, uri, file, run) {
					continue
				}
				if dir != f.dir {
					s.unsure = openDirectory
					continue
				}
				site := Site{Server: s, Path: uri, File: h.file, Line: h.line}
				site.apacheAddress(h.directive, main)
				site.Fits = !s.apacheServes(append([]*directive{rule}, main...), h.directive, uri, file, run)
				if out = append(out, site); len(out) == maxSites {
					return out
				}
				break
			}
		}
		return out
	}
}

func (site *Site) apacheAddress(h *directive, main []*directive) {
	addrs := h.words
	if len(addrs) > 0 {
		addrs = addrs[1:]
	}
	if len(addrs) == 0 {
		for _, d := range main {
			if d.name() == "listen" {
				addrs = append(addrs, d.arg(1))
			}
		}
	}
	for _, a := range addrs {
		if site.Port == 0 {
			site.Port = portOf(a)
		}
		site.Public = site.Public || !loopback(a)
	}
	site.TLS = site.Port == 443
	for _, d := range h.block {
		if d.name() == "servername" && site.Name == "" {
			name := d.arg(1)
			if i := strings.Index(name, "://"); i >= 0 {
				name = name[i+3:]
			}
			site.Name, _, _ = strings.Cut(name, ":")
		}
	}
}

var apacheVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// apacheTree returns the directives of a file, with those of the files it includes in their place and without the
// sections that only ask for a module.
func (s *Server) apacheTree(file string, lines []string, vars map[string]string, depth int) []*directive {
	s.deeper(depth)
	root := &directive{}
	stack := []*directive{root}
	for _, l := range lines {
		w := strings.Split(strings.TrimRight(l, "\t"), "\t")
		line, _ := strconv.Atoi(w[0])
		if w = w[1:]; len(w) == 0 {
			continue
		}
		for i := range w {
			if !strings.Contains(w[i], "${") {
				continue
			}
			w[i] = apacheVar.ReplaceAllStringFunc(w[i], func(v string) string {
				if to, ok := vars[v[2:len(v)-1]]; ok {
					return to
				}
				return v
			})
			// A variable that has itself twice doubles with each line.
			if len(w[i]) > maxPattern {
				panic(giveUp("they are too long"))
			}
		}
		s.spend(1)
		top := stack[len(stack)-1]
		switch {
		case strings.HasPrefix(w[0], "</"):
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
				// A module that is asked for is there, one that must be missing is not. Without the module of PHP, the
				// server passes scripts on to PHP-FPM.
				if n := top.name(); n == "ifmodule" || n == "ifversion" || n == "ifdefine" || strings.HasPrefix(n, "require") {
					up := stack[len(stack)-1]
					if up.block = up.block[:len(up.block)-1]; !strings.HasPrefix(top.arg(1), "!") || strings.Contains(top.arg(1), "php") && setsHandler(top.block) {
						up.block = append(up.block, top.block...)
					}
				}
			}
		case strings.HasPrefix(w[0], "<"):
			w[0] = w[0][1:]
			d := &directive{file: file, line: line, words: w, opens: true}
			top.block = append(top.block, d)
			stack = append(stack, d)
		case w[0] == "define" && len(w) == 3:
			vars[w[1]] = w[2]
		case w[0] == "include" || w[0] == "includeoptional":
			dir := path.Dir(s.Conf)
			for _, r := range s.files[s.Conf] {
				if f := strings.Split(r, "\t"); len(f) == 3 && f[1] == "serverroot" {
					dir = f[2]
				}
			}
			if len(w) > 1 {
				for _, f := range s.included(w[1], dir) {
					top.block = append(top.block, s.apacheTree(f, s.files[f], vars, depth+1)...)
				}
			}
		default:
			top.block = append(top.block, &directive{file: file, line: line, words: w})
		}
	}
	return root.block
}

func setsHandler(block []*directive) bool {
	return slices.ContainsFunc(block, func(d *directive) bool { return d.name() == "sethandler" || setsHandler(d.block) })
}

// apacheBelow returns the directives in the .htaccess file of a directory.
func (s *Server) apacheBelow(dir string) []*directive {
	file := strings.TrimRight(dir, "/") + "/.htaccess"
	lines, mine := s.below[file]
	if s.Outside != nil && !mine {
		file = s.Outside(file)
	}
	tree, known := s.trees[file]
	if !known {
		if !mine {
			lines = s.htaccess[file]
		}
		tree = s.apacheTree(file, lines, map[string]string{}, 0)
		s.trees[file] = tree
	}
	return tree
}

// apacheFolders returns the directories that the settings of a server or of a virtual host name.
func (s *Server) apacheFolders(block []*directive) (aliases []folder, root folder) {
	for _, d := range block {
		switch d.name() {
		case "documentroot", "virtualdocumentroot":
			root = folder{dir: s.real(d.arg(1))}
		case "alias":
			aliases = append(aliases, folder{s.real(d.arg(2)), d.arg(1)})
		}
	}
	return aliases, root
}

// apacheServes reports whether a virtual host answers a request for a path with the content of a file, or with run, by
// having PHP run it.
func (s *Server) apacheServes(main []*directive, h *directive, uri, file string, run bool) bool {
	var php phpState
	php.read(slices.DeleteFunc(slices.Concat(main, h.block), func(d *directive) bool { return d.opens }))
	blocks := [][]*directive{main}
	if len(h.words) > 0 {
		blocks = append(blocks, h.block)
	}
	// Virtual hosts take over these, but not the rewrite rules.
	inherited := slices.DeleteFunc(slices.Clone(main), func(d *directive) bool {
		return d.name() != "redirect" && d.name() != "redirectmatch" && d.name() != "proxypass"
	})
	if s.apacheAnswers(h.block, uri) || s.apacheAnswers(inherited, uri) {
		return false
	}
	var sections []*directive
	for _, b := range blocks {
		for _, d := range b {
			if d.opens && d.name() != "virtualhost" {
				sections = append(sections, d)
			}
		}
	}
	access := ""
	apply := func(block []*directive) {
		php.read(block)
		if a := apacheAccess(block); a != "" {
			access = a
		}
	}
	type files struct{ block []*directive }
	var inside []files
	// Directories from the top down, each followed by its .htaccess file.
	override := "none"
	dirs := []string{"/"}
	for i, c := range file {
		if c == '/' && i > 0 {
			dirs = append(dirs, file[:i])
		}
	}
	for _, dir := range dirs {
		s.spend(0)
		for _, d := range sections {
			if d.name() != "directory" || strings.HasPrefix(d.arg(1), "~") {
				continue
			}
			if ok, _ := path.Match(strings.TrimRight(s.real(d.arg(1)), "/"), strings.TrimRight(dir, "/")); !ok {
				continue
			}
			for _, o := range d.block {
				if o.name() == "allowoverride" {
					override = strings.ToLower(o.arg(1))
				}
			}
			if s.apacheAnswers(d.block, strings.TrimPrefix(file, strings.TrimRight(dir, "/")+"/")) {
				return false
			}
			apply(d.block)
			inside = append(inside, files{d.block})
		}
		if override != "none" {
			block := s.apacheBelow(dir)
			if s.apacheAnswers(block, strings.TrimPrefix(file, strings.TrimRight(dir, "/")+"/")) {
				return false
			}
			apply(block)
			inside = append(inside, files{block})
		}
	}
	pattern := func(d *directive) string {
		if d.arg(1) == "~" {
			return d.arg(2)
		}
		return d.arg(1)
	}
	for _, d := range sections {
		if d.name() == "directorymatch" || d.name() == "directory" && d.arg(1) == "~" {
			if m, known := s.matches(pattern(d), path.Dir(file)+"/", false); !known {
				return false
			} else if m {
				apply(d.block)
				inside = append(inside, files{d.block})
			}
		}
	}
	inside = append(inside, files{sections})
	for _, in := range inside {
		for _, d := range in.block {
			var m, known bool
			switch {
			case d.name() == "filesmatch" || d.name() == "files" && d.arg(1) == "~":
				m, known = s.matches(pattern(d), path.Base(file), false)
			case d.name() == "files":
				m, _ = path.Match(d.arg(1), path.Base(file))
				known = true
			default:
				continue
			}
			if !known {
				return false
			}
			if m {
				apply(d.block)
			}
		}
	}
	for _, d := range sections {
		var m, known bool
		switch {
		case d.name() == "locationmatch" || d.name() == "location" && d.arg(1) == "~":
			m, known = s.matches(pattern(d), uri, false)
		case d.name() == "location":
			m, known = strings.HasPrefix(uri, d.arg(1)), true
		default:
			continue
		}
		if !known {
			return false
		}
		if m {
			apply(d.block)
			if slices.ContainsFunc(d.block, func(x *directive) bool { return x.name() == "proxypass" || x.name() == "sethandler" }) {
				return false
			}
		}
	}
	return access != "denied" && (!run || php.runs && !php.stopped)
}

// apacheAccess returns what the access rules of a section mean for a visitor from anywhere: granted, denied, or "" when
// it has none.
func apacheAccess(block []*directive) string {
	access := ""
	for _, d := range block {
		what := strings.ToLower(strings.Join(d.words[1:], " "))
		switch d.name() {
		case "require":
			if what == "all granted" {
				return "granted"
			}
			access = "denied"
		case "deny":
			if what == "from all" {
				access = "denied"
			}
		case "allow":
			if what == "from all" && access == "" {
				access = "granted"
			}
		}
	}
	return access
}

// apacheAnswers reports whether the redirects and rewrite rules of a section take a request before a file is looked
// for. uri has no leading slash for the rules of a directory.
func (s *Server) apacheAnswers(block []*directive, uri string) bool {
	s.spend(0)
	rewrite, direct := false, false
	conditions := true
	for _, d := range block {
		switch d.name() {
		case "redirect":
			from := d.arg(len(d.words) - 1)
			if strings.HasPrefix("/"+strings.TrimPrefix(uri, "/"), strings.TrimRight(from, "/")+"/") || from == uri {
				return true
			}
		case "redirectmatch":
			if m, known := s.matches(d.arg(len(d.words)-1), "/"+strings.TrimPrefix(uri, "/"), false); m || !known {
				return true
			}
		case "proxypass":
			// The first one that matches decides.
			if !direct && strings.HasPrefix(uri, d.arg(1)) {
				if d.arg(2) != "!" {
					return true
				}
				direct = true
			}
		case "rewriteengine":
			rewrite = strings.EqualFold(d.arg(1), "on")
		case "rewritecond":
			// The file exists, so a condition on a missing one fails. What the visitor sends is not known.
			met := false
			if expr := d.arg(2); len(d.words) > 2 && !strings.HasPrefix(strings.TrimPrefix(expr, "!"), "-") {
				m, known := s.matches(strings.TrimPrefix(expr, "!"), "/"+strings.TrimPrefix(uri, "/"), false)
				met = known && m != strings.HasPrefix(expr, "!")
			} else if expr == "-f" {
				met = true
			}
			conditions = conditions && met
		case "rewriterule":
			fires := conditions
			conditions = true
			if !rewrite || !fires {
				continue
			}
			expr := d.arg(1)
			m, known := s.matches(strings.TrimPrefix(expr, "!"), uri, strings.Contains(d.arg(3), "NC"))
			if !known {
				return true
			}
			if m == strings.HasPrefix(expr, "!") {
				continue
			}
			flags := strings.Split(strings.Trim(d.arg(3), "[]"), ",")
			ends := slices.ContainsFunc(flags, func(f string) bool {
				return f == "F" || f == "G" || strings.HasPrefix(f, "R=4") || f == "forbidden" || f == "gone"
			})
			if ends || d.arg(2) != "-" {
				return true
			}
			if slices.ContainsFunc(flags, func(f string) bool { return f == "L" || f == "END" || f == "last" }) {
				return false
			}
		}
	}
	return false
}
