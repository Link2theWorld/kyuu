package remediation

import (
	_ "embed"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

//go:embed scripts/caddy-options.sh
var caddyOptions string

// renderVisitorAddress makes a web server take the address of a visitor from the proxy that passes him on, and from nobody
// else. A visitor can send the same header himself: of several addresses, the last one is that which the proxy added.
func renderVisitorAddress(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	w := h.webServer(f)
	if w == nil || w.Hidden == nil {
		return withheld(note("services_unread"))
	}
	header, from := "X-Forwarded-For", w.Hidden.From
	variant := w.Kind
	switch w.Hidden.Kind {
	case website.ProxyCloudflare:
		header, from, variant = "CF-Connecting-IP", nil, variant+"_cloudflare"
		for _, n := range core.CloudflareNetworks {
			from = append(from, n.String())
		}
	case website.ProxyLocal:
		if w.Container == "" {
			from = []string{"127.0.0.1", "::1"}
		}
	}

	var before []core.PlanNote
	switch front, route := h.frontOf(w); {
	case w.Hidden.Kind != website.ProxyLocal:
	case front == nil:
		before = append(before, note("visitors_program_sends"))
	case front.Hidden != nil && front != w:
		return withheld(note("visitors_front_first", "name", nameOf(front)))
	case route.Silent:
		return withheld(note("visitors_front_silent", "name", nameOf(front), "file", route.File, "line", strconv.Itoa(route.Line),
			"rule", "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"))
	}
	if w.Hidden.Kind == website.ProxyNetwork {
		before = append(before, note("visitors_proxy_sends", "proxy", strings.Join(from, ", ")))
	}

	rule := believe(w, header, from)
	switch {
	case w.Container != "":
		return withheld(append(before, note("visitors_in_container", "name", w.Container, "rule", rule))...)
	case len(w.Others) > 0:
		return withheld(othersChange(w))
	case w.Kind == "caddy" && !w.Strict:
		return withheld(note("visitors_caddy_old"))
	case w.LogsPeer == "own":
		return withheld(note("visitors_log_format"))
	case len(w.Believes) > 0 || w.Options || !plainPath(w.Exe) || !plainPath(w.Conf):
		return withheld(append(before, note("visitors_by_hand", "name", nameOf(w), "rule", rule))...)
	}

	plan := core.RemediationPlan{Variant: variant, Before: append(before, note("visitors_rules")), After: []core.PlanNote{note("visitors_check")}}
	const comment = "# Added by KYUU: the address of a visitor in place of the proxy's.\n"
	var change, undo []step
	switch w.Kind {
	case "nginx":
		if plainPath(w.Include) {
			args := ownNginxFile(w, "kyuu-visitors.conf", comment+rule+"\n", "")
			change, undo = []step{script(nginxFile, append([]string{"add"}, args...)...)}, []step{script(nginxFile, append([]string{"remove"}, args...)...)}
		}
	case "apache":
		module := "/usr/lib/apache2/modules/mod_remoteip.so"
		if w.Conf == "/etc/httpd/conf/httpd.conf" {
			module = "modules/mod_remoteip.so"
		}
		content := comment + "<IfModule !remoteip_module>\n    LoadModule remoteip_module " + module + "\n</IfModule>\n" + rule + "\n"
		if w.LogsPeer != "" {
			content += apacheLogFormats
		}
		_, change, undo, _ = ownApacheFile(w, "kyuu-visitors.conf", content)
	case "caddy":
		if w.Conf == "/etc/caddy/Caddyfile" {
			change, undo = []step{script(caddyOptions, "add", w.Conf, rule)}, []step{script(caddyOptions, "remove", w.Conf, rule)}
		}
	}
	if change == nil {
		return withheld(append(before, note("visitors_by_hand", "name", nameOf(w), "rule", rule))...)
	}
	h.apply(&plan, change, undo)
	return plan
}

// apacheLogFormats are the log formats that Apache comes with. An old Apache writes the address of the proxy for %h, and that
// of the visitor for %a.
const apacheLogFormats = `# This Apache writes the address of the proxy for %h.
LogFormat "%a %l %u %t \"%r\" %>s %b"
LogFormat "%a %l %u %t \"%r\" %>s %b" common
LogFormat "%a %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
<IfModule logio_module>
    LogFormat "%a %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" %I %O" combinedio
</IfModule>
`

// believe returns the settings with which a web server takes the address of a visitor from a header that these addresses
// send.
func believe(w *website.WebServer, header string, from []string) string {
	switch w.Kind {
	case "apache":
		// The other directive for this also takes addresses of a private network from the header.
		trust := "RemoteIPTrustedProxy "
		if w.Hidden.Kind != website.ProxyCloudflare {
			trust = "RemoteIPInternalProxy "
		}
		return "RemoteIPHeader " + header + "\n" + trust + strings.Join(from, " ")
	case "caddy":
		return "    servers {\n        trusted_proxies static " + strings.Join(from, " ") + "\n        trusted_proxies_strict\n        client_ip_headers " + header + "\n    }"
	}
	return "set_real_ip_from " + strings.Join(from, ";\nset_real_ip_from ") + ";\nreal_ip_header " + header + ";"
}

// frontOf returns the web server of the host that passes visitors on to w, and the part of its settings that does. Without
// one, another program does.
func (h *Host) frontOf(w *website.WebServer) (*website.WebServer, website.Route) {
	mine := func(to string) bool {
		_, at, _ := strings.Cut(to, "://")
		_, port, err := net.SplitHostPort(at)
		return err == nil && slices.ContainsFunc(h.Sockets, func(s HostSocket) bool {
			return strconv.Itoa(s.Port) == port && s.Container == w.Container && (w.Container != "" || s.Process == path.Base(w.Exe))
		})
	}
	for i := range h.WebServers {
		for _, r := range h.WebServers[i].Routes {
			if slices.ContainsFunc(r.To, mine) {
				return &h.WebServers[i], r
			}
		}
	}
	return nil, website.Route{}
}
