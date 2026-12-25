// Package website tells which files of a host its web servers hand out to visitors. It reads the "websites" section of
// scripts/kyuu-readonly-collect.sh: the configuration of the running servers, reduced to the directives that matter
// here. Whatever it cannot work out counts as not handed out.
package website

import (
	"cmp"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Server is a running web server.
type Server struct {
	Kind string // nginx, apache, caddy
	Exe  string
	Conf string // main configuration file
	// Container is the ID of the container the server runs in. The paths of its configuration are those inside.
	Container string

	// rooted is set when no other account than root can change the program, nor chose the settings it started with.
	rooted  bool
	files   map[string][]string
	names   []string // of files, in the order they were read
	origins map[string]origin
	links   map[string]string
}

// origin is where a configuration file is without links, and who can change it: rooted is set when only root can.
type origin struct {
	path   string
	owner  int
	rooted bool
}

// Site is a website that hands out a file.
type Site struct {
	Server *Server
	Name   string // "" when it has none
	Port   int
	TLS    bool
	Path   string // of the file on the website
	// Public is false for a website that only listens on the loopback address.
	Public bool
	// File and Line are where the configuration of the website begins. Real is File without links, and Owner the
	// account that it belongs to.
	File  string
	Line  int
	Real  string
	Owner int
	// Fits reports whether a rule on the line after that one keeps the file from visitors.
	Fits bool
}

// URL is the address of the file on the website. host stands in for a website without a name.
func (s Site) URL(host string) string {
	if s.Name != "" {
		host = s.Name
	}
	scheme, usual := "http", 80
	if s.TLS {
		scheme, usual = "https", 443
	}
	if s.Port != 0 && s.Port != usual {
		host += ":" + strconv.Itoa(s.Port)
	}
	return scheme + "://" + host + (&url.URL{Path: s.Path}).EscapedPath()
}

// Parse reads the section.
func Parse(section string) []*Server {
	var servers []*Server
	var cur *Server
	file := ""
	for _, line := range strings.Split(section, "\n") {
		f := strings.Split(line, "|")
		switch {
		case f[0] == "server" && (len(f) == 5 || len(f) == 6):
			cur = &Server{
				Kind: f[1], Exe: f[2], Conf: f[3], rooted: len(f) == 6 && f[5] == "root",
				files: map[string][]string{}, origins: map[string]origin{}, links: map[string]string{},
			}
			if f[4] != "-" {
				cur.Container = f[4]
			}
			servers = append(servers, cur)
			file = ""
		case cur == nil, f[0] == "unread":
		case f[0] == "conf" && (len(f) == 2 || len(f) == 5):
			file = f[1]
			if len(f) == 5 {
				owner, _ := strconv.Atoi(f[3])
				cur.origins[file] = origin{path: f[2], owner: owner, rooted: f[4] == "root"}
			}
			// The .htaccess files come last and are for every Apache.
			for _, s := range servers {
				if s == cur || path.Base(file) == ".htaccess" && s.Kind == cur.Kind {
					s.names = append(s.names, file)
					s.files[file] = nil
				}
			}
		case f[0] == "link" && len(f) == 3:
			cur.links[f[1]] = f[2]
		case file != "" && line != "":
			for _, s := range servers {
				if _, ok := s.files[file]; ok && (s == cur || path.Base(file) == ".htaccess") {
					s.files[file] = append(s.files[file], line)
				}
			}
		}
	}
	return servers
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// CanHide reports whether a rule for a file means what it says. Its name is part of the rule, unless it begins with
// .env, and web servers read other characters as the end of a word or as a pattern.
func CanHide(base string) bool { return strings.HasPrefix(base, ".env") || plainName.MatchString(base) }

// Hide is the regular expression of the addresses that a rule refuses to keep a file from visitors: everything that is
// called .env, which is where passwords from the file move to, and the file itself.
func Hide(base string) string {
	if strings.HasPrefix(base, ".env") {
		return `/\.env`
	}
	return `/(\.env|` + strings.ReplaceAll(base, ".", `\.`) + `$)`
}

// HidePaths is the same for Caddy. It sorts rules with a single path by its length, so that there are always two.
func HidePaths(base string) []string {
	if strings.HasPrefix(base, ".env") {
		return []string{"*/.env", "*/.env*"}
	}
	return []string{"*/.env*", "*/" + base}
}

// Sites returns the websites of the server that hand out a file, given with its path as the server sees it.
func (s *Server) Sites(file string) []Site {
	var out []Site
	switch s.Kind {
	case "nginx":
		out = s.nginxSites(file)
	case "apache":
		out = s.apacheSites(file)
	case "caddy":
		out = s.caddySites(file)
	}
	for i := range out {
		at := s.origins[out[i].File]
		out[i].Real, out[i].Owner = cmp.Or(at.path, out[i].File), at.owner
		out[i].Fits = out[i].Fits && CanHide(path.Base(file))
	}
	return out
}

// Trusted reports whether root can run the program of the server and have it load its settings again: no other account
// can change them. The settings of a container may belong to an account of the host.
func (s *Server) Trusted() bool {
	if s.Container != "" {
		return s.rooted
	}
	for file := range s.files {
		if path.Base(file) != ".htaccess" && !s.origins[file].rooted {
			return false
		}
	}
	return s.rooted
}

// Roots returns the directories the websites of the server hand out.
func (s *Server) Roots() []string {
	var out []string
	add := func(dir string) {
		if dir = s.real(dir); strings.HasPrefix(dir, "/") && !strings.ContainsAny(dir, "$%") && !slices.Contains(out, dir) {
			out = append(out, dir)
		}
	}
	for _, lines := range s.files {
		for _, l := range lines {
			w := strings.Split(l, "\t")
			switch {
			case len(w) == 3 && (w[1] == "root" || w[1] == "documentroot"):
				add(w[2])
			case len(w) == 3 && w[1] == "alias" && s.Kind == "nginx", len(w) == 4 && w[1] == "alias", len(w) == 4 && w[1] == "root":
				add(w[len(w)-1])
			}
		}
	}
	slices.Sort(out)
	return out
}

// User is the account the configuration names for the workers, or "".
func (s *Server) User() string {
	for _, l := range s.files[s.Conf] {
		if w := strings.Split(l, "\t"); len(w) >= 3 && w[1] == "user" {
			return w[2]
		}
	}
	return ""
}

func (s *Server) real(dir string) string {
	dir = strings.TrimRight(dir, "/")
	if to, ok := s.links[dir]; ok {
		return to
	}
	return dir
}

// directive is a line of a configuration, with the lines inside when it opens a block.
type directive struct {
	file  string
	line  int
	words []string
	block []*directive
	// opens is set for a block, and alone when nothing follows its opening line on the same line.
	opens, alone bool
}

func (d *directive) name() string { return d.words[0] }

func (d *directive) arg(i int) string {
	if i < len(d.words) {
		return d.words[i]
	}
	return ""
}

// tree returns the directives of a file. Those of the files that nginx includes are in their place.
func (s *Server) tree(file string, depth int) []*directive {
	if depth > 8 {
		return nil
	}
	root := &directive{}
	stack := []*directive{root}
	for _, l := range s.files[file] {
		w := strings.Split(l, "\t")
		line, _ := strconv.Atoi(w[0])
		w = w[1:]
		if len(w) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		if top.opens && len(top.block) == 0 && line == top.line {
			top.alone = false
		}
		if w[0] == "}" {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		d := &directive{file: file, line: line, words: w}
		if w[len(w)-1] == "{" {
			if d.words = w[:len(w)-1]; len(d.words) == 0 {
				d.words = []string{"?"}
			}
			d.opens, d.alone = true, true
			top.block = append(top.block, d)
			stack = append(stack, d)
			continue
		}
		if d.name() == "include" {
			for _, f := range s.included(d.arg(1), path.Dir(s.Conf)) {
				top.block = append(top.block, s.tree(f, depth+1)...)
			}
			continue
		}
		top.block = append(top.block, d)
	}
	return root.block
}

// included returns the files that an include directive names, in the order the server reads them.
func (s *Server) included(pattern, dir string) []string {
	if !strings.HasPrefix(pattern, "/") {
		pattern = path.Join(dir, pattern)
	}
	var out []string
	for _, f := range s.names {
		if ok, _ := path.Match(pattern, f); (ok || f == pattern) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// below returns the path of a file under a directory, with a leading slash.
func below(file, dir string) (string, bool) {
	rest, ok := strings.CutPrefix(file, strings.TrimRight(dir, "/")+"/")
	return "/" + rest, ok
}

// loopback reports whether a listen address is only reachable on the host itself.
func loopback(addr string) bool {
	if strings.HasPrefix(addr, "unix:") || strings.HasPrefix(addr, "localhost") {
		return true
	}
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().IsLoopback()
	}
	ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
	return err == nil && ip.IsLoopback()
}

func portOf(addr string) int {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		addr = addr[i+1:]
	}
	n, _ := strconv.Atoi(addr)
	return n
}

// matches reports whether a regular expression of a web server matches a path. known is false for one that Go cannot
// read.
func matches(expr, s string, fold bool) (matched, known bool) {
	flags := ""
	if fold {
		flags = "(?i)"
	}
	// Go has no look-ahead, which "location ~ /\.(?!well-known)" uses.
	if i := strings.Index(expr, "(?!"); i >= 0 {
		end := closing(expr, i)
		if end < 0 || strings.Count(expr[:i], "(")-strings.Count(expr[:i], `\(`) != strings.Count(expr[:i], ")")-strings.Count(expr[:i], `\)`) {
			return false, false
		}
		before, err1 := regexp.Compile(flags + "(?:" + expr[:i] + ")$")
		not, err2 := regexp.Compile(flags + "^(?:" + expr[i+3:end] + ")")
		after, err3 := regexp.Compile(flags + "^(?:" + expr[end+1:] + ")")
		if err1 != nil || err2 != nil || err3 != nil {
			return false, false
		}
		for at := range len(s) + 1 {
			if before.MatchString(s[:at]) && !not.MatchString(s[at:]) && after.MatchString(s[at:]) {
				return true, true
			}
		}
		return false, true
	}
	re, err := regexp.Compile(flags + expr)
	if err != nil {
		return false, false
	}
	return re.MatchString(s), true
}

// closing returns the index of the parenthesis that closes the one at i, or -1.
func closing(expr string, i int) int {
	depth := 0
	for ; i < len(expr); i++ {
		switch expr[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}
