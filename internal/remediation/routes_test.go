package remediation_test

import (
	"maps"
	"regexp"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// behindNginx is a panel at one website of nginx. The changes go to the finding, whose evidence ev holds, and to the web server.
func behindNginx(t *testing.T, change func(ev map[string]any, site map[string]any, w *website.WebServer), more ...core.Fact) core.RemediationPlan {
	t.Helper()
	w := website.WebServer{Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf"}
	site := map[string]any{"url": "https://docker.example.com/", "name": "docker.example.com", "config_path": "/etc/nginx/conf.d/docker.conf", "line": 4, "fits": true, "sum": "4038471504"}
	ev := map[string]any{"service": "portainer", "service_port": 9000, "service_container": "portainer", "service_address": "172.17.0.2",
		"port": 443, "upstream": "http://172.17.0.2:9000", "server": "nginx", "websites": []map[string]any{site}}
	if change != nil {
		change(ev, site, &w)
	}
	ev["main_config_path"], ev["container"] = w.Conf, w.Container
	f := core.Finding{RuleID: "zt02.public_management_panel", Asset: core.Asset{Type: "proxy_route", ID: "web:proxy:portainer:portainer", Host: "web", Name: "Portainer"}}
	f.SetEvidence(ev)
	return secretPlan(t, f, appServer(append(more, networkFact("eth0 203.0.113.10/24", "docker0 172.17.0.1/16"), hostFact(core.FactKindHostWebServer, w.Kind, w.Data()))...))
}

func TestStrangersAreRefusedAtTheWebServer(t *testing.T) {
	grafana := func(ev map[string]any, _ map[string]any, _ *website.WebServer) {
		ev["service"], ev["service_port"], ev["upstream"] = "grafana", 3000, "http://127.0.0.1:3000"
		delete(ev, "service_address")
	}
	caddy := func(ev map[string]any, site map[string]any, w *website.WebServer) {
		grafana(ev, site, w)
		w.Kind, w.Exe, w.Conf = "caddy", "/usr/bin/caddy", "/etc/caddy/Caddyfile"
		site["config_path"] = "/etc/caddy/Caddyfile"
	}
	apache := func(conf string) func(ev, site map[string]any, w *website.WebServer) {
		return func(_, site map[string]any, w *website.WebServer) {
			w.Kind, w.Exe, w.Conf = "apache", "/usr/sbin/apache2", conf
			site["to"] = []string{"ws://localhost:9000", "http://127.0.0.1:9000", "http://172.17.0.2:80"}
		}
	}
	inBox := func(more func(ev, site map[string]any, w *website.WebServer)) func(ev, site map[string]any, w *website.WebServer) {
		return func(ev, site map[string]any, w *website.WebServer) {
			more(ev, site, w)
			w.Container, w.Engine = "web", "docker"
		}
	}
	tailscale := hostFact("host.tunnel", "ts", map[string]any{"kind": "tailscale", "interface": "tailscale0", "addresses": []string{"100.101.102.103/32"}, "active": true})
	const guarded = "route_closes,route_ssh_first"
	for name, c := range map[string]struct {
		change                 func(ev, site map[string]any, w *website.WebServer)
		facts                  []core.Fact
		variant, before, after string
		want, undo             []string
	}{
		"nginx, a way into a shell": {nil, nil, "nginx", guarded, "route_check", []string{
			`sudo sh -c '[ "$(grep -avF kyuu-`, ` /etc/nginx/conf.d/docker.conf | cksum | cut -d" " -f1)" = 4038471504 ] || { echo "/etc/nginx/conf.d/docker.conf has changed since the audit. Run kyuu audit again."; exit 1; }' &&`, "After=ufw.service firewalld.service nginx.service\n", `ExecStart=-/usr/bin/env sh -c '\''umask 077; `, `stat -L -c %%h `, "systemctl enable --quiet kyuu-undo-route-",
			` kyuu '' '' '/usr/sbin/nginx' '/etc/nginx/nginx.conf' '    allow 10.0.0.0/8; allow 192.168.0.0/16; allow fc00::/7; deny all; # Added by KYUU for docker.example.com, kyuu-`, `' '4:/etc/nginx/conf.d/docker.conf'`},
			[]string{`exec 3</etc/nginx/conf.d/docker.conf && [ "$(readlink $it) $(stat -L -c %h $it)" = "/etc/nginx/conf.d/docker.conf 1" ] && grep -avF kyuu-`, " $it >/run/kyuu-", " >$it && rm /run/kyuu-", "/usr/sbin/nginx -t -q -c /etc/nginx/nginx.conf", "/usr/sbin/nginx -s reload -c /etc/nginx/nginx.conf"}},
		"nginx": {grafana, nil, "nginx", "route_closes", "route_over_ssh,route_check", []string{"deny all; # Added by KYUU for docker.example.com, kyuu-"}, nil},
		"nginx in a container": {inBox(grafana), []core.Fact{hostFact("container.runtime", "web", map[string]any{"name": "web", "engine": "docker", "network_mode": "bridge"})},
			"nginx_container", "route_closes", "route_over_ssh,route_check", []string{" kyuu 'docker' 'web' '/usr/sbin/nginx' ", "allow 10.0.0.0/8; allow 192.168.0.0/16; "}, []string{"docker exec web /usr/sbin/nginx -s reload"}},
		"several websites": {func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			more := func(file string, line int) map[string]any {
				other := maps.Clone(site)
				other["config_path"], other["line"] = file, line
				return other
			}
			ev["websites"] = []map[string]any{more("/etc/nginx/conf.d/docker.conf", 20), site, more("/etc/nginx/conf.d/api.conf", 2), site}
		}, nil, "nginx", "route_closes", "route_over_ssh,route_check", []string{"/etc/nginx/conf.d/api.conf | cksum", "/etc/nginx/conf.d/docker.conf | cksum", "' '2:/etc/nginx/conf.d/api.conf' '4,20:/etc/nginx/conf.d/docker.conf'"}, nil},
		"settings of Nginx Proxy Manager": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			site["config_path"] = "/opt/npm/data/nginx/proxy_host/2.conf"
		}), nil, "nginx_container", "route_closes", "route_over_ssh,route_check,route_rewritten", nil, nil},
		"settings of an account in a container": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			w.Others = []string{"/home/deploy/web"}
		}), nil, "nginx_container", "route_closes", "route_over_ssh,route_check", nil, nil},
		"program of an account in a container": {inBox(func(_, _ map[string]any, w *website.WebServer) { w.Others = []string{"/usr/sbin/nginx"} }), nil, "", "route_by_hand", "", nil, nil},
		"Tailscale":                            {grafana, []core.Fact{tailscale}, "nginx", "route_closes", "route_over_ssh,route_check", []string{"allow fc00::/7; allow 100.64.0.0/10; deny all;"}, nil},
		"private network of the provider": {grafana, []core.Fact{hostFact("host.network", "more", map[string]any{"addresses": []string{"eth1 172.31.5.9/20", "docker0 172.17.0.1/16"}, "address": "203.0.113.10"})},
			"nginx", "route_closes", "route_over_ssh,route_check", nil, nil},
		"strangers choose their address": {func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			w.Believes = []string{"0.0.0.0/0"}
		}, nil, "nginx_all",
			"route_closes_all", "route_over_ssh,route_check", []string{"'    deny all; # Added by KYUU"}, nil},
		"nginx behind Cloudflare": {func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			w.Believes = []string{"173.245.48.0/20"}
		}, nil, "nginx",
			"route_closes", "route_over_ssh,route_check", []string{"allow 10.0.0.0/8;"}, nil},
		"visitors over IPv6 choose their address": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			w.Believes = []string{"10.0.0.0/8", "172.16.0.0/12"}
		}), nil, "nginx_container_all",
			"route_closes_all", "route_over_ssh,route_check", []string{"'    deny all; # Added by KYUU"}, nil},
		"Caddy": {caddy, nil, "caddy", "route_closes", "route_over_ssh,route_check", []string{" kyuu '' '' '/usr/bin/caddy' '/etc/caddy/Caddyfile' '    @kyuu-",
			" not remote_ip 10.0.0.0/8 192.168.0.0/16 fc00::/7 # Added by KYUU for docker.example.com, kyuu-", "\n    respond @kyuu-", " 403 # Added by KYUU for docker.example.com, kyuu-"}, []string{"systemctl reload caddy"}},
		"Caddy for some paths": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			caddy(ev, site, w)
			site["match"] = []string{"/stats/*"}
		}), nil, "caddy_container", "route_closes", "route_over_ssh,route_check",
			[]string{"'    @kyuu-", " {\n        not remote_ip ", "\n        path /stats/* # Added", "\n    } # Added", "\n    respond @kyuu-"}, []string{"docker exec web /usr/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile"}},
		"Caddy for everybody": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			caddy(ev, site, w)
			w.Believes = []string{"0.0.0.0/0"}
		}), nil, "caddy_container_all", "route_closes_all", "route_over_ssh,route_check",
			[]string{" path * # Added by KYUU"}, nil},
		"Apache": {apache("/etc/apache2/apache2.conf"), nil, "apache", guarded, "route_check",
			[]string{"sudo sh -c 'apache2ctl -t 2>/dev/null || { apache2ctl -t; exit 1; }' &&", "After=ufw.service firewalld.service apache2.service\n", "ExecStart=-/usr/bin/env rm -f /etc/apache2/conf-enabled/kyuu-",
				`<ProxyMatch "^(http|ws)s?://((127[.]0[.]0[.]1|localhost|[[]::1]):9000|172[.]17[.]0[.]2(:80)?)(/|$)">`, "AuthMerging And\n", "Require ip 10.0.0.0/8 192.168.0.0/16 fc00::/7\n", "|| { rm /etc/apache2/conf-enabled/kyuu-"},
			[]string{"rm -f /etc/apache2/conf-enabled/kyuu-", "systemctl reload apache2"}},
		"Apache of a panel": {apache("/www/server/apache/conf/httpd.conf"), nil, "", "route_by_hand", "", nil, nil},
		"website without a name": {func(ev, site map[string]any, w *website.WebServer) { grafana(ev, site, w); site["name"] = "" }, nil, "nginx", "route_closes", "route_over_ssh,route_check",
			[]string{"deny all; # Added by KYUU kyuu-"}, nil},
		// What stands in the settings goes into no command unless it looks as usual.
		"odd name": {func(ev, site map[string]any, w *website.WebServer) {
			grafana(ev, site, w)
			site["name"] = "a.example.com; root /"
		}, nil, "nginx", "route_closes", "route_over_ssh,route_check",
			[]string{"deny all; # Added by KYUU kyuu-"}, nil},
		"odd file": {func(_, site map[string]any, _ *website.WebServer) { site["config_path"] = "/etc/nginx/my site.conf" }, nil, "", "route_by_hand", "", nil, nil},
		"odd path": {inBox(func(ev, site map[string]any, w *website.WebServer) {
			caddy(ev, site, w)
			site["match"] = []string{"/a{b}"}
		}), nil, "", "route_by_hand", "", nil, nil},
		"odd program":   {func(_, _ map[string]any, w *website.WebServer) { w.Exe = "/opt/$(id)/nginx" }, nil, "", "route_by_hand", "", nil, nil},
		"odd container": {func(_, _ map[string]any, w *website.WebServer) { w.Container = "web;id" }, nil, "", "route_by_hand", "", nil, nil},

		"no checksum":               {func(_, site map[string]any, _ *website.WebServer) { delete(site, "sum") }, nil, "", "route_by_hand", "", nil, nil},
		"others on the line":        {func(_, site map[string]any, _ *website.WebServer) { site["fits"] = false }, nil, "", "route_by_hand", "", nil, nil},
		"Caddy with other settings": {func(ev, site map[string]any, w *website.WebServer) { caddy(ev, site, w); w.Conf = "/srv/Caddyfile" }, nil, "", "route_by_hand", "", nil, nil},
		"settings in the image":     {inBox(func(_, site map[string]any, _ *website.WebServer) { site["config_path"] = "" }), nil, "", "route_in_image", "", nil, nil},
		// Whoever can write there makes root run it.
		"others can change it": {func(_, _ map[string]any, w *website.WebServer) { w.Others = []string{"/etc/nginx/conf.d"} }, nil, "", "web_others", "", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			plan := behindNginx(t, c.change, c.facts...)
			if plan.TemplateID != remediation.TemplateZT02CloseRoute || plan.Variant != c.variant || noteCodes(plan) != c.before || afterCodes(plan) != c.after || (len(plan.Commands) == 1) != (c.variant != "") {
				t.Fatalf("plan %+v", plan)
			}
			if c.variant == "" {
				return
			}
			inOrder(t, plan.Commands[0], c.want)
			inOrder(t, plan.Undo[0], c.undo)
			if (len(plan.Confirm) == 1) != (c.before == guarded) {
				t.Errorf("confirm %q", plan.Confirm)
			}
		})
	}
}

// Without SSH, the way through the panel can be the only one.
func TestThePanelStaysWhenItIsTheOnlyWayIn(t *testing.T) {
	f := core.Finding{RuleID: "zt02.public_management_panel", Asset: core.Asset{Type: "proxy_route", ID: "web:proxy:portainer:", Host: "web", Name: "Portainer"}}
	f.SetEvidence(map[string]any{"service": "portainer", "port": 443, "server": "nginx", "main_config_path": "/etc/nginx/nginx.conf",
		"websites": []map[string]any{{"url": "https://docker.example.com/", "config_path": "/etc/nginx/conf.d/docker.conf", "line": 4, "fits": true, "sum": "4038471504"}}})
	plan := secretPlan(t, f, []core.Fact{
		hostFact("host.meta", "web", map[string]any{"os_id": "debian", "os_version": "12"}), hostFact("host.services", "web", map[string]any{"init": "systemd"}), socketFact(443, nil),
		hostFact(core.FactKindHostWebServer, "nginx", (website.WebServer{Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf"}).Data()),
	})
	if noteCodes(plan) != "need_ssh" || len(plan.Commands) > 0 {
		t.Errorf("plan %+v", plan)
	}
}

// Two panels in one file have rules of their own, and the undo of one leaves the rule of the other.
func TestUndoLeavesTheRulesOfOtherWebsites(t *testing.T) {
	mark := regexp.MustCompile(`kyuu-[0-9a-f]{8}`)
	marks := func(plan core.RemediationPlan) string {
		found := map[string]bool{}
		for _, m := range mark.FindAllString(plan.Commands[0]+plan.Undo[0], -1) {
			found[m] = true
		}
		if len(found) != 1 {
			t.Fatalf("marks %v", found)
		}
		for m := range maps.Keys(found) {
			return m
		}
		return ""
	}
	one := behindNginx(t, nil)
	other := behindNginx(t, func(_, site map[string]any, _ *website.WebServer) {
		site["url"], site["name"], site["line"] = "https://stats.example.com/", "stats.example.com", 12
	})
	if a, b := marks(one), marks(other); a == b || strings.Contains(one.Undo[0], b) || strings.Contains(other.Undo[0], a) {
		t.Errorf("marks %s and %s", a, b)
	}
	if !strings.Contains(other.Commands[0], "# Added by KYUU for stats.example.com, ") {
		t.Errorf("the rule does not say for which website it is:\n%s", other.Commands[0])
	}
}

// What only a file told, or an audit without root, and Traefik.
func TestRouteOfAProxyThatNobodyRead(t *testing.T) {
	for kind, code := range map[string]string{"nginx": "route_by_hand", "caddy": "route_by_hand", "traefik": "route_traefik"} {
		f := core.Finding{RuleID: "zt02.public_management_panel", Asset: core.Asset{Type: "proxy_route", ID: "web:proxy:grafana", Host: "web", Name: "Grafana"},
			Evidence: map[string]any{"service": "grafana", "proxy_kind": kind, "host": "stats.example.com", "config_path": "/etc/" + kind}}
		plan := secretPlan(t, f, appServer())
		if noteCodes(plan) != code || len(plan.Commands) > 0 {
			t.Errorf("%s: %+v", kind, plan)
		}
	}
}
