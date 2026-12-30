package website

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Package is a program or library that was found in the directories of a website.
type Package struct {
	Name, Version string
	File          string // that names it, as the server sees it
	Patched       []string
}

// Upload is a directory into which a program lets others put files.
type Upload struct{ Dir, Program string }

// ScriptDir is an Upload on a website that has PHP run what is in it.
type ScriptDir struct {
	Dir     string `json:"path"`
	Program string `json:"program"`
	URL     string `json:"url"`
	Port    int    `json:"port"`
	// File and Line are where the website begins in the settings.
	File string `json:"config_path"`
	Line int    `json:"line"`
	// Rule goes on the line after that one and has the website refuse scripts from the directory. It is "" when another
	// rule may come first.
	Rule string `json:"rule,omitempty"`
}

// program reads a line about what is in the directories of the websites.
func (s *Server) program(f []string) bool {
	switch {
	case f[0] == "package" && len(f) == 4:
		s.Packages = append(s.Packages, Package{Name: f[1], Version: f[2], File: f[3]})
	case f[0] == "patched" && len(f) == 3:
		s.patched[f[2]] = append(s.patched[f[2]], f[1])
	case f[0] == "upload" && len(f) == 3:
		s.Uploads = append(s.Uploads, Upload{Dir: f[1], Program: f[2]})
	default:
		return false
	}
	return true
}

// PatchesOf returns the holes that patches closed in the program whose files are in the directory of file.
func (s *Server) PatchesOf(file string) []string { return s.patched[path.Dir(file)] }

// Runs returns the websites for which PHP runs a script that somebody puts into a directory. It returns none when the
// settings leave that open: a rule for the directory may be one that KYUU does not know.
func (s *Server) Runs(dir string) []Site {
	defer func(unread, unsure string) { s.unread, s.unsure = unread, unsure }(s.unread, s.unsure)
	sites := s.sites(path.Join(dir, "kyuu.php"), true)
	if s.unsure != "" {
		return nil
	}
	for i := range sites {
		sites[i].Path = path.Dir(sites[i].Path)
	}
	return sites
}

var plainPath = regexp.MustCompile(`^(/[\w.-]+)+$`)

// RefuseScripts is the line for the settings that has a website refuse the scripts below one of its paths, or "".
func (s Site) RefuseScripts() string {
	if !s.Fits || !plainPath.MatchString(s.Path) {
		return ""
	}
	expr := "^" + strings.ReplaceAll(s.Path, ".", `\.`) + `/.*\.(php[0-9]?|phtml|phar)(/|$)`
	switch s.Server.Kind {
	case "nginx":
		return "location ~* " + expr + " { deny all; }"
	case "apache":
		return `RedirectMatch 403 "(?i)` + expr + `"`
	}
	return ""
}

// phpState is what the settings that apply to a script say about running it.
type phpState struct{ runs, stopped bool }

// read takes the directives of a section. Some orders of sections let a later one win. Whatever speaks against running a
// script counts here, wherever it stands.
func (p *phpState) read(block []*directive) {
	for _, d := range block {
		what := d.arg(1)
		aboutPHP := slices.ContainsFunc(d.words, func(w string) bool { return strings.EqualFold(strings.TrimPrefix(w, "."), "php") })
		switch d.name() {
		case "sethandler":
			p.runs, p.stopped = p.runs || what == "php", p.stopped || what != "php"
		case "addhandler", "addtype":
			if slices.ContainsFunc(d.words[min(2, len(d.words)):], func(w string) bool { return strings.EqualFold(strings.TrimPrefix(w, "."), "php") }) {
				p.runs, p.stopped = p.runs || what == "php", p.stopped || what != "php"
			}
		case "removehandler", "removetype":
			p.stopped = p.stopped || aboutPHP
		case "php_flag", "php_admin_flag":
			p.stopped = p.stopped || !strings.EqualFold(d.arg(2), "on")
		case "other":
			// <If>, <Limit> and others of which nothing is known.
			p.stopped = p.stopped || slices.ContainsFunc(d.block, func(x *directive) bool {
				return x.name() == "require" || x.name() == "deny" || x.name() == "sethandler"
			})
		}
	}
}
