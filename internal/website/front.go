package website

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Front is a running web server with what a visitor meets before he gets a file: the certificate, and what the server
// tells about itself. It joins the "websites" section with the "web_servers" section, which has the settings that the
// first one leaves out.
type Front struct {
	*Server
	version string
	rejects bool
	strict  bool
	others  []string
	gateway netip.Addr
	logs    []accessLog

	certificates map[string]certificate // by the path in the settings
	sums         map[string]string      // checksums of the files
	top          []*directive           // its settings
}

type certificate struct {
	names  []string
	origin bool // only Cloudflare trusts it
}

// Fronts reads the "web_servers" section of the servers.
func Fronts(servers []*Server, section string) []*Front {
	var out []*Front
	var cur *Front
	more := map[string][]string{}
	file := ""
	done := func() {
		if cur == nil {
			return
		}
		for f, lines := range more {
			cur.files[f] = join(cur.files[f], lines)
		}
		clear(more)
		out = append(out, cur)
		cur = nil
	}
	for _, line := range strings.Split(section, "\n") {
		f := strings.Split(line, "|")
		switch {
		case f[0] == "server" && len(f) == 6:
			done()
			file = ""
			i := slices.IndexFunc(servers, func(s *Server) bool {
				return s.Kind == f[1] && s.Exe == f[2] && s.Conf == f[3] && cmp.Or(s.Container, "-") == f[4]
			})
			if i >= 0 {
				own := *servers[i]
				own.files, own.links, own.spent = maps.Clone(own.files), maps.Clone(own.links), &cost{}
				cur = &Front{Server: &own, certificates: map[string]certificate{}, sums: map[string]string{}}
			}
		case cur == nil:
		case f[0] == "unread" && len(f) == 3:
			cur.unread = cmp.Or(cur.unread, f[2])
		case f[0] == "version" && len(f) == 2:
			cur.version = f[1]
		case f[0] == "rejects":
			cur.rejects = true
		case f[0] == "strict":
			cur.strict = true
		case f[0] == "gateway" && len(f) == 2:
			cur.gateway, _ = netip.ParseAddr(f[1])
		case (f[0] == "log" || f[0] == "from") && len(f) > 3:
			cur.sourceLines(f)
		case f[0] == "others" && len(f) == 2:
			cur.others = append(cur.others, f[1])
		case f[0] == "cert" && len(f) >= 3 && f[2] != "":
			cur.certificates[f[1]] = certificate{strings.Split(strings.ToLower(f[2]), ","), len(f) > 3}
		case f[0] == "link" && len(f) == 3:
			cur.links[f[1]] = f[2]
		case f[0] == "conf" && len(f) == 2:
			file = f[1]
		case f[0] == "sum" && len(f) == 2:
			cur.sums[file] = f[1]
		case file != "" && line != "":
			more[file] = append(more[file], line)
		}
	}
	done()
	return out
}

// WebServer works out what visitors meet. unread says why that is not known, or is "".
func (f *Front) WebServer() (w WebServer, unread string) {
	if f.unread == "" {
		f.within(func() {
			switch f.Kind {
			case "nginx":
				f.top = f.tree(f.Conf, 0)
			case "apache":
				f.top = f.apacheTree(f.Conf, f.files[f.Conf], map[string]string{}, 0)
			case "caddy":
				f.top = f.caddyFiles(f.Conf, 0)
			}
			w = WebServer{
				Kind: f.Kind, Exe: f.Exe, Conf: f.Conf, Version: f.version, Rejects: f.rejects, Strict: f.strict, Others: f.others,
				Include: f.include(OwnFile), TLS: f.tls(), Routes: f.routes(), Believes: f.believes(),
			}
			w.VersionShown, w.VersionLines = f.versionShown()
			w.Hidden = f.hiding(w.Believes)
			w.LogsPeer = f.logsPeer()
			w.Options = f.Kind == "caddy" && slices.ContainsFunc(f.top, func(d *directive) bool { return d.name() == "servers" })
		})
	}
	if f.unread != "" {
		return WebServer{}, f.unread
	}
	return w, ""
}

func lineOf(l string) (number int, name string) {
	w := strings.SplitN(l, "\t", 3)
	number, _ = strconv.Atoi(w[0])
	if len(w) > 1 {
		name = w[1]
	}
	return number, name
}

// join puts the lines of the "web_servers" section among those that "websites" has of the same file. There, nginx
// settings and sections of Apache that it leaves out are called "other", and the rest is missing.
func join(lines, more []string) []string {
	out := make([]string, 0, len(lines)+len(more))
	for _, l := range lines {
		n, name := lineOf(l)
		for len(more) > 0 {
			if m, _ := lineOf(more[0]); m >= n {
				break
			}
			out, more = append(out, more[0]), more[1:]
		}
		if len(more) > 0 {
			if m, other := lineOf(more[0]); m == n && (name == "other" || name == "<other" || name == other) {
				l, more = more[0], more[1:]
			}
		}
		out = append(out, l)
	}
	return append(out, more...)
}

// TLSAddress is an address at which a web server answers TLS connections.
type TLSAddress struct {
	Listen string `json:"listen"` // the way nginx writes it: 443, [::]:443, 192.0.2.10:443
	Port   int    `json:"port"`
	Public bool   `json:"public"` // false for the loopback address
	// Options are the words of the listen directive that all websites on the address share: http2, proxy_protocol.
	Options []string `json:"options,omitempty"`
	// Names are those of the websites on the address.
	Names []string `json:"names,omitempty"`

	// File and Line are where the website begins that answers a visitor who names none. Chosen is true when the
	// settings say so, and false when it is only the first one.
	File   string `json:"config_path"`
	Line   int    `json:"line"`
	Chosen bool   `json:"chosen,omitempty"`
	// Unnamed is true when this website has no name of its own.
	Unnamed bool `json:"unnamed,omitempty"`
	// Refuses is true when it ends the connection instead, and TurnsAway when it only does so after the certificate.
	Refuses   bool `json:"refuses,omitempty"`
	TurnsAway bool `json:"turns_away,omitempty"`
	// Settings are those of this website that nginx applies to all the others on the address too.
	Settings []string `json:"settings,omitempty"`
	// Certificate holds the names in its certificate, and Origin is true when only Cloudflare trusts that.
	Certificate []string `json:"certificate_names,omitempty"`
	Origin      bool     `json:"origin_certificate,omitempty"`
}

// Lone returns the names in the certificate that no website on the address has. Whoever asks for one of them gets the
// website that answers those who name none.
func (a TLSAddress) Lone() []string {
	return slices.DeleteFunc(slices.Clone(a.Certificate), func(name string) bool {
		return Placeholder(name) || slices.ContainsFunc(a.Names, func(n string) bool { return serves(n, name) })
	})
}

// serves reports whether a server_name of nginx stands for a name, which can be a wildcard itself.
func serves(pattern, name string) bool {
	if expr, ok := strings.CutPrefix(pattern, "~"); ok {
		m, _ := try(expr, name, true)
		return m && !strings.HasPrefix(name, "*")
	}
	pattern = strings.ToLower(pattern)
	if rest, ok := strings.CutPrefix(pattern, "."); ok {
		return name == rest || strings.HasSuffix(name, pattern)
	}
	if rest, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(name, rest)
	}
	if rest, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, rest)
	}
	return pattern == name
}

// Placeholder reports whether a name in a certificate says nothing about the websites of a host.
func Placeholder(name string) bool {
	name = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(name), "*."), ".")
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
		return true
	}
	return slices.ContainsFunc([]string{
		".localhost", ".local", ".localdomain", ".invalid", ".home.arpa", ".svc", ".snakeoil",
	}, func(end string) bool { return strings.HasSuffix(name, end) })
}

// tls returns the addresses at which nginx answers TLS connections.
func (f *Front) tls() []TLSAddress {
	if f.Kind != "nginx" {
		return nil
	}
	var out []*TLSAddress
	encrypted := map[*TLSAddress]bool{}
	for _, http := range f.top {
		if http.name() != "http" {
			continue
		}
		for _, srv := range http.block {
			if srv.name() != "server" || !srv.opens {
				continue
			}
			var names []string
			for _, d := range srv.block {
				if d.name() == "server_name" {
					names = append(names, d.words[1:]...)
				}
			}
			names = slices.DeleteFunc(names, func(n string) bool { return n == "" || n == "_" })
			for _, d := range srv.block {
				if d.name() != "listen" || d.arg(1) == "" || strings.HasPrefix(d.arg(1), "unix:") || slices.Contains(d.words, "quic") {
					continue
				}
				f.spend(len(names))
				listen := nginxAddress(d.arg(1))
				i := slices.IndexFunc(out, func(a *TLSAddress) bool { return a.Listen == listen })
				if i < 0 {
					i = len(out)
					out = append(out, &TLSAddress{Listen: listen, Port: portOf(listen), Public: !loopback(listen)})
				}
				a := out[i]
				encrypted[a] = encrypted[a] || slices.Contains(d.words, "ssl")
				for _, w := range d.words[2:] {
					if (w == "http2" || w == "proxy_protocol") && !slices.Contains(a.Options, w) {
						a.Options = append(a.Options, w)
					}
				}
				chosen := slices.Contains(d.words, "default_server") || slices.Contains(d.words, "default")
				if a.File == "" || chosen {
					a.File, a.Line, a.Chosen = srv.file, srv.line, chosen
					a.Unnamed = !slices.ContainsFunc(names, func(n string) bool { return !Placeholder(n) })
					f.show(a, http, srv)
				}
				a.Names = append(a.Names, names...)
			}
		}
	}
	var tls []TLSAddress
	for _, a := range out {
		if encrypted[a] {
			a.File = f.realFile(a.File)
			slices.Sort(a.Names)
			a.Names = slices.Compact(a.Names)
			// Lone compares them all.
			f.spend(len(a.Names) * len(a.Certificate) / 100)
			for _, n := range a.Names {
				if strings.HasPrefix(n, "~") {
					f.spend(len(a.Certificate))
				}
			}
			tls = append(tls, *a)
		}
	}
	return tls
}

// show describes what a visitor gets who names no website.
func (f *Front) show(a *TLSAddress, http, srv *directive) {
	a.Refuses, a.TurnsAway, a.Settings, a.Certificate, a.Origin = false, false, nil, nil, false
	var files []string
	for _, block := range []*directive{http, srv} {
		var own []string
		for _, d := range block.block {
			switch d.name() {
			case "ssl_reject_handshake":
				a.Refuses = d.arg(1) == "on"
			case "return":
				a.TurnsAway = strings.HasPrefix(d.arg(1), "4")
			case "ssl_certificate":
				own = append(own, d.arg(1))
			case "ssl_protocols", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_ecdh_curve":
				if block == srv {
					a.Settings = append(a.Settings, strings.Join(d.words, " "))
				}
			}
		}
		if len(own) > 0 {
			files = own
		}
	}
	for _, c := range files {
		a.Origin = a.Origin || f.certificates[c].origin
		for _, n := range f.certificates[c].names {
			if !slices.Contains(a.Certificate, n) {
				a.Certificate = append(a.Certificate, n)
			}
		}
	}
}

// nginxAddress writes a listen address in its short form, so that those that mean the same are equal.
func nginxAddress(a string) string {
	a = strings.TrimPrefix(strings.TrimPrefix(a, "*:"), "0.0.0.0:")
	switch _, err := strconv.Atoi(a); {
	case err == nil:
		return a
	case a == "*" || a == "0.0.0.0":
		return "80"
	case strings.HasSuffix(a, "]") || !strings.Contains(a, ":"):
		return a + ":80"
	}
	return a
}

// include returns the directory of the settings from which nginx reads a file with the given name inside of its http
// block, or "".
func (f *Front) include(name string) string {
	depth, http := 0, false
	for _, l := range f.files[f.Conf] {
		w := strings.Split(l, "\t")[1:]
		switch {
		case len(w) == 0:
		case w[0] == "}":
			depth--
		case w[len(w)-1] == "{":
			if depth == 0 {
				http = w[0] == "http"
			}
			depth++
		case depth == 1 && http && w[0] == "include" && len(w) > 1:
			dir, pattern := path.Split(w[1])
			if !path.IsAbs(dir) {
				dir = path.Join(path.Dir(f.Conf), dir)
			}
			if ok, _ := path.Match(pattern, name); ok && !strings.ContainsAny(dir, "*?[") {
				return f.real(path.Clean(dir))
			}
		}
	}
	return ""
}

// versionShown reports whether the answers of the server carry its version, and which lines of its settings ask for it.
func (f *Front) versionShown() (shown bool, lines []Line) {
	switch f.Kind {
	case "nginx":
		var walk func(block *directive, on bool)
		walk = func(block *directive, on bool) {
			for _, d := range block.block {
				f.spend(0)
				if d.name() == "server_tokens" {
					if on = d.arg(1) != "off"; on {
						lines = append(lines, Line{f.realFile(d.file), d.line, d.arg(1), f.alone(d)})
					}
				}
			}
			shown = shown || on && block.name() != "http"
			for _, d := range block.block {
				if d.opens {
					walk(d, on)
				}
			}
		}
		for _, d := range f.top {
			if d.name() == "http" {
				walk(d, true)
			}
		}
	case "apache":
		shown = true
		for _, d := range f.top {
			if d.name() == "servertokens" {
				// The last one counts. With Major, the name is followed by a 2 and nothing else.
				shown = !slices.Contains([]string{"prod", "productonly", "major"}, strings.ToLower(d.arg(1)))
			}
		}
	}
	return shown, lines
}

// alone reports whether a line of the settings holds nothing but a directive.
func (f *Front) alone(d *directive) bool {
	n := 0
	for _, l := range f.files[d.file] {
		if line, _ := lineOf(l); line == d.line {
			n++
		}
	}
	return n == 1
}

// OwnFile is the file in which KYUU keeps the settings that it adds to all websites of an nginx.
const OwnFile = "kyuu.conf"

// WebServer is a running web server the way the rules and the fixes see it. The paths of its settings are those on the
// host, and "" for a file that is part of the image of a container.
type WebServer struct {
	Kind      string `json:"server"`
	Exe       string `json:"exe"`
	Conf      string `json:"main_config_path"` // as the web server sees it
	Container string `json:"container,omitempty"`
	Engine    string `json:"engine,omitempty"`
	Version   string `json:"version,omitempty"`   // such as nginx/1.18.0, or "" when not read
	Rejects   bool   `json:"rejects,omitempty"`   // this nginx knows ssl_reject_handshake
	Strict    bool   `json:"strict,omitempty"`    // this Caddy knows trusted_proxies_strict
	Options   bool   `json:"options,omitempty"`   // the settings of this Caddy have options for its servers
	LogsPeer  string `json:"logs_peer,omitempty"` // log formats of an old Apache show who connects: stock or own ones
	// Others are files and directories of the web server that accounts other than root can change.
	Others []string `json:"others,omitempty"`
	// Include is the directory in which nginx finds more settings for all websites.
	Include string       `json:"include_path,omitempty"`
	TLS     []TLSAddress `json:"tls,omitempty"`
	// VersionShown is true when the answers carry the version, and VersionLines are the settings that ask for it. There
	// are none when that is what the server does by itself.
	VersionShown bool   `json:"version_shown,omitempty"`
	VersionLines []Line `json:"version_lines,omitempty"`
	// Routes are what it passes on to other programs, and Believes the networks from which it takes the address of a
	// visitor from the request itself.
	Routes   []Route  `json:"routes,omitempty"`
	Believes []string `json:"believes,omitempty"`
	// Hidden is who is in its access log in place of the visitors.
	Hidden *Proxy `json:"visitors_hidden,omitempty"`
	// Scripts are directories for files of visitors in which PHP runs scripts.
	Scripts []ScriptDir `json:"scripts_in_uploads,omitempty"`
}

// Line is a line of the settings that gives something a value.
type Line struct {
	File  string `json:"config_path"`
	Line  int    `json:"line"`
	Value string `json:"value"`
	Alone bool   `json:"alone,omitempty"` // nothing else is on the line
}

// Data returns the web server as a fact holds it.
func (w WebServer) Data() map[string]any {
	var data map[string]any
	raw, _ := json.Marshal(w)
	_ = json.Unmarshal(raw, &data)
	return data
}

// FromData reads the web server from a fact.
func FromData(data map[string]any) (w WebServer) {
	raw, _ := json.Marshal(data)
	_ = json.Unmarshal(raw, &w)
	return w
}
