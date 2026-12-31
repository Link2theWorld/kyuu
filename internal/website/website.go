// Package website tells which files of a host its web servers hand out to visitors. It reads the "websites" section of
// scripts/kyuu-readonly-collect.sh: the configuration of the running servers, reduced to the directives that matter
// here. Whatever it cannot work out counts as not handed out, and Unread says so.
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
	"time"
)

// Every account of a host can run a web server with settings of its own, and files that include each other grow with
// each round. These limits are far above what the settings of real servers need.
const (
	maxServers    = 50
	maxDepth      = 20 // of files that include each other
	maxDirectives = 100_000
	maxTime       = 3 * time.Second
	forAll        = 4  // times as much for all servers of a host together
	maxSites      = 20 // that hand out one file
	maxPattern    = 2000
)

// Server is a running web server. Its methods are not safe for concurrent use.
type Server struct {
	Kind string // nginx, apache, caddy
	Exe  string
	Conf string // main configuration file
	// Container is the ID of the container the server runs in. The paths of its configuration are those inside.
	Container string
	// Outside gives the path on the host of a file that the server has in its container, where the .htaccess files were
	// read. It is nil for a server on the host.
	Outside func(file string) string

	// rooted is set when no other account than root can change the program, nor chose the settings it started with.
	rooted  bool
	files   map[string][]string
	names   []string // of files, in the order they were read
	origins map[string]origin
	links   map[string]string
	// htaccess are the lines of the .htaccess files on the host, and trees what this server read of them.
	htaccess map[string][]string
	trees    map[string][]*directive
	// below are the lines of the .htaccess files above the directories in Uploads, by their paths as the server sees them.
	below map[string][]string

	// Packages, Uploads and patched are what the collector found in the directories of the websites, see programs.go.
	Packages []Package
	Uploads  []Upload
	patched  map[string][]string

	// find looks for the websites that hand out a file, or run it as a script. It is there once the settings have been
	// put together.
	find  func(file string, run bool) []Site
	roots []string
	// unread says why nothing is known about the websites, and unsure what is not known about a file that was asked for.
	unread, unsure string
	// since is when the current question was asked, spent what this server took so far, and all what the servers of the
	// host took.
	since      time.Time
	spent, all *cost
}

type cost struct {
	directives int
	time       time.Duration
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
	all, htaccess := &cost{}, map[string][]string{}
	files, file := htaccess, "" // where the lines belong
	for _, line := range strings.Split(section, "\n") {
		f := strings.Split(line, "|")
		switch {
		case f[0] == "server" && (len(f) == 5 || len(f) == 6):
			cur = &Server{
				Kind: f[1], Exe: f[2], Conf: f[3], rooted: len(f) == 6 && f[5] == "root",
				files: map[string][]string{}, origins: map[string]origin{}, links: map[string]string{},
				htaccess: htaccess, trees: map[string][]*directive{}, spent: &cost{}, all: all,
				below: map[string][]string{}, patched: map[string][]string{},
			}
			if f[4] != "-" {
				cur.Container = f[4]
			}
			if file = ""; len(servers) == maxServers {
				servers[maxServers-1].unread = "there are too many web servers"
				continue
			}
			servers = append(servers, cur)
		case cur == nil, f[0] == "unread":
		case f[0] == "conf" && (len(f) == 2 || len(f) == 5):
			files, file = cur.files, f[1]
			if len(f) == 5 {
				owner, _ := strconv.Atoi(f[3])
				cur.origins[file] = origin{path: f[2], owner: owner, rooted: f[4] == "root"}
			}
			if _, known := files[file]; !known {
				cur.names = append(cur.names, file)
			}
			files[file] = nil
		case f[0] == "htaccess" && len(f) == 2:
			files, file = htaccess, f[1]
		case f[0] == "link" && len(f) == 3:
			cur.links[f[1]] = f[2]
		case f[0] == "below" && len(f) == 2:
			files, file = cur.below, f[1]
			files[file] = nil
		case cur.program(f):
			file = ""
		case file != "" && line != "":
			files[file] = append(files[file], line)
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

// giveUp is what ends the work on the settings of a server, with the reason.
type giveUp string

// spend counts directives that were read, and gives up when they or the time are too much.
func (s *Server) spend(directives int) {
	s.spent.directives += directives
	s.all.directives += directives
	if s.spent.directives > maxDirectives || s.all.directives > forAll*maxDirectives {
		panic(giveUp("there are too many of them"))
	}
	if now := time.Since(s.since); s.spent.time+now > maxTime || s.all.time+now > forAll*maxTime {
		panic(giveUp("they take too long to work out"))
	}
}

// within does work with the settings, and says in unread why it did not come to an end. Whatever is in the settings, the
// audit goes on.
func (s *Server) within(work func()) {
	s.since = time.Now()
	defer func() {
		took := time.Since(s.since)
		s.spent.time += took
		s.all.time += took
		switch reason := recover().(type) {
		case nil:
		case giveUp:
			s.unread = string(reason)
		default:
			s.unread = "they are not what KYUU expects"
		}
	}()
	work()
}

// Unread says why it is not known whether the server hands out the files that Sites was asked for, or "".
func (s *Server) Unread() string { return cmp.Or(s.unread, s.unsure) }

// Sites returns the websites of the server that hand out a file, given with its path as the server sees it. It returns
// none, and Unread the reason, when it cannot work out the settings.
func (s *Server) Sites(file string) []Site { return s.sites(file, false) }

func (s *Server) sites(file string, run bool) (out []Site) {
	if s.unread != "" {
		return nil
	}
	s.within(func() {
		if s.find == nil {
			switch s.Kind {
			case "nginx":
				s.find = s.nginx()
			case "apache":
				s.find = s.apache()
			case "caddy":
				s.find = s.caddy()
			default:
				return
			}
		}
		out = s.find(file, run)
		for i := range out {
			out[i].Real, out[i].Owner = s.realFile(out[i].File), s.origins[out[i].File].owner
			out[i].Fits = out[i].Fits && CanHide(path.Base(file))
		}
	})
	if s.unread != "" {
		s.find = nil
		return nil
	}
	return out
}

// realFile returns the path of a configuration file without links.
func (s *Server) realFile(file string) string { return cmp.Or(s.origins[file].path, file) }

// Trusted reports whether root can run the program of the server and have it load its settings again: no other account
// can change them. The settings of a container may belong to an account of the host.
func (s *Server) Trusted() bool {
	if s.Container != "" {
		return s.rooted
	}
	for file := range s.files {
		if !s.origins[file].rooted {
			return false
		}
	}
	return s.rooted
}

// Roots returns the directories the websites of the server hand out.
func (s *Server) Roots() []string {
	if s.roots != nil {
		return s.roots
	}
	s.roots = []string{}
	add := func(dir string) {
		if dir = s.real(dir); strings.HasPrefix(dir, "/") && !strings.ContainsAny(dir, "$%") {
			s.roots = append(s.roots, dir)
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
	slices.Sort(s.roots)
	s.roots = slices.Compact(s.roots)
	return s.roots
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

func (d *directive) name() string { return d.arg(0) }

func (d *directive) arg(i int) string {
	if i < len(d.words) {
		return d.words[i]
	}
	return ""
}

// tree returns the directives of a file. Those of the files that nginx includes are in their place.
func (s *Server) tree(file string, depth int) []*directive {
	s.deeper(depth)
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
		s.spend(1)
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

// deeper gives up on files and blocks that include themselves.
func (s *Server) deeper(depth int) {
	if depth > maxDepth {
		panic(giveUp("they include themselves"))
	}
}

// included returns the files that an include directive names, in the order the server reads them.
func (s *Server) included(pattern, dir string) []string {
	s.spend(0)
	if !strings.HasPrefix(pattern, "/") {
		pattern = path.Join(dir, pattern)
	}
	var out []string
	for _, f := range s.names {
		if ok, _ := path.Match(pattern, f); ok || f == pattern {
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

// folder is a directory that a website hands out, and the part of the address that stands for it.
type folder struct{ dir, prefix string }

func (f folder) address(file string) (string, bool) {
	rest, ok := below(file, f.dir)
	return strings.TrimSuffix(f.prefix, "/") + rest, ok
}

// variable matches a part of a directory that the settings leave open: $host, ${WEB}, {host}, %1.
var variable = regexp.MustCompile(`\$\{[^}]*\}|\$\w+|\{[^}]*\}|%-?\d\+?(\.-?\d\+?)?`)

// shape is the regular expression for a directory with variables. The first word of a path can be all of it.
func shape(dir, first, others string) string {
	var out strings.Builder
	last := 0
	for _, v := range variable.FindAllStringIndex(dir, -1) {
		out.WriteString(regexp.QuoteMeta(dir[last:v[0]]))
		if last = v[1]; v[0] == 0 {
			out.WriteString(first)
		} else {
			out.WriteString(others)
		}
	}
	return out.String() + regexp.QuoteMeta(dir[last:])
}

// fit puts parts of the path of a file where a directory has variables. ok is false when the file cannot be below it.
func (s *Server) fit(dir, file string) (fitted string, ok bool) {
	if !variable.MatchString(dir) {
		return dir, true
	}
	s.spend(0)
	if len(dir) > maxPattern {
		return "", false
	}
	re, err := regexp.Compile("^(" + shape(dir, ".*", "[^/]+") + ")/")
	if err != nil {
		return "", false
	}
	m := re.FindStringSubmatch(file)
	if m == nil {
		return "", false
	}
	return m[1], true
}

const openDirectory = "a directory of a website has a variable"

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
func (s *Server) matches(expr, text string, fold bool) (matched, known bool) {
	if matched, known = s.try(expr, text, fold); !known {
		s.unsure = "KYUU does not know how to read a pattern"
	}
	return matched, known
}

func (s *Server) try(expr, text string, fold bool) (matched, known bool) {
	s.spend(0)
	return try(expr, text, fold)
}

func try(expr, text string, fold bool) (matched, known bool) {
	if len(expr) > maxPattern {
		return false, false
	}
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
		for at := range len(text) + 1 {
			if before.MatchString(text[:at]) && !not.MatchString(text[at:]) && after.MatchString(text[at:]) {
				return true, true
			}
		}
		return false, true
	}
	re, err := regexp.Compile(flags + expr)
	if err != nil {
		return false, false
	}
	return re.MatchString(text), true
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
