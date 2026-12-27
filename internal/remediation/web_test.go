package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// webServer is nginx on a host with one website. change makes another one of it.
func webServer(change func(w *website.WebServer)) website.WebServer {
	w := website.WebServer{
		Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf", Include: "/etc/nginx/conf.d", Version: "nginx/1.24.0", Rejects: true,
		TLS: []website.TLSAddress{
			{Listen: "443", Port: 443, Public: true, Options: []string{"http2"}, Names: []string{"shop.example.com"}, File: "/etc/nginx/sites-enabled/shop", Line: 4,
				Settings: []string{"ssl_protocols TLSv1.2 TLSv1.3", "ssl_session_cache shared:le:10m"}, Certificate: []string{"shop.example.com"}},
			{Listen: "[::]:443", Port: 443, Public: true, Options: []string{"http2"}, Names: []string{"shop.example.com"}, File: "/etc/nginx/sites-enabled/shop", Line: 4,
				Settings: []string{"ssl_protocols TLSv1.2 TLSv1.3", "ssl_session_cache shared:le:10m"}, Certificate: []string{"shop.example.com"}},
		},
		VersionShown: true,
	}
	if change != nil {
		change(&w)
	}
	return w
}

func webPlan(t *testing.T, rule string, w website.WebServer) core.RemediationPlan {
	t.Helper()
	f := core.Finding{RuleID: rule, Asset: core.Asset{Type: "proxy_config", ID: "web:nginx", Host: "web"}}
	var listen []string
	for _, a := range w.TLS {
		listen = append(listen, a.Listen)
	}
	f.SetEvidence(map[string]any{"server": w.Kind, "main_config_path": w.Conf, "container": w.Container, "port": 443, "listen": listen})
	return secretPlan(t, f, appServer(hostFact(core.FactKindHostWebServer, w.Kind, w.Data())))
}

func TestWebsiteForVisitorsWhoNameNone(t *testing.T) {
	each := func(change func(a *website.TLSAddress)) func(w *website.WebServer) {
		return func(w *website.WebServer) {
			for i := range w.TLS {
				change(&w.TLS[i])
			}
		}
	}
	for name, c := range map[string]struct {
		change        func(w *website.WebServer)
		variant, code string
		want          []string
	}{
		"nginx": {nil, "reject", "", []string{" kyuu 'add' '' '' '/usr/sbin/nginx' '/etc/nginx/nginx.conf' '/etc/nginx/conf.d/kyuu-default.conf' '",
			"server {\n    listen 443 ssl http2 default_server;\n    listen [::]:443 ssl http2 default_server;\n    server_name default.invalid;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_session_cache shared:le:10m;\n    ssl_reject_handshake on;\n    return 444;\n}\n' ''"}},
		"before 1.19.4": {func(w *website.WebServer) { w.Rejects = false }, "certificate", "", []string{
			"    ssl_certificate /etc/nginx/kyuu-default.pem;\n    ssl_certificate_key /etc/nginx/kyuu-default.pem;\n    return 444;\n}\n' '/etc/nginx/kyuu-default.pem'"}},
		"in a container": {func(w *website.WebServer) {
			w.Container, w.Engine, w.Conf, w.Include = "openresty", "docker", "/usr/local/openresty/nginx/conf/nginx.conf", "/opt/1panel/www/conf.d"
		}, "reject_container", "", []string{" kyuu 'add' 'docker' 'openresty' '/usr/sbin/nginx' '/usr/local/openresty/nginx/conf/nginx.conf' '/opt/1panel/www/conf.d/kyuu-default.conf' '"}},
		"every address keeps its settings": {func(w *website.WebServer) { w.TLS[1].Settings = nil }, "reject", "", []string{
			"server {\n    listen [::]:443 ssl http2 default_server;\n    server_name default.invalid;\n    ssl_reject_handshake on;",
			"server {\n    listen 443 ssl http2 default_server;\n    server_name default.invalid;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_session_cache shared:le:10m;\n    ssl_reject_handshake on;"}},
		"wildcard": {each(func(a *website.TLSAddress) { a.Certificate = []string{"*.example.com"} }), "reject", "default_wildcard", nil},

		"a container with an old nginx": {func(w *website.WebServer) { w.Container, w.Engine, w.Rejects = "web", "docker", false }, "", "nginx_too_old", nil},
		"one is chosen":                 {each(func(a *website.TLSAddress) { a.Chosen = true }), "", "default_chosen", nil},
		"without a name":                {each(func(a *website.TLSAddress) { a.Unnamed = true }), "", "default_unnamed", nil},
		"chosen without a name":         {each(func(a *website.TLSAddress) { a.Unnamed, a.Chosen = true, true }), "", "default_unnamed,default_chosen", nil},
		"turns visitors away":           {each(func(a *website.TLSAddress) { a.Unnamed, a.TurnsAway = true, true }), "", "default_turns_away", nil},
		"turns them away before 1.19.4": {func(w *website.WebServer) { w.Rejects, w.TLS[0].Unnamed, w.TLS[0].TurnsAway = false, true, true }, "", "default_certificate", nil},
		"name without a website":        {each(func(a *website.TLSAddress) { a.Certificate = append(a.Certificate, "www.shop.example.com") }), "", "default_lone", nil},
		"settings in the image":         {func(w *website.WebServer) { w.Container, w.Engine, w.Include = "web", "docker", "" }, "", "default_by_hand", nil},
		// Whoever can write there makes root run it.
		"others can change it": {func(w *website.WebServer) { w.Others = []string{"/etc/nginx/conf.d"} }, "", "web_others", nil},
		"settings of an account in a container": {func(w *website.WebServer) {
			w.Container, w.Engine, w.Others = "web", "docker", []string{"/home/deploy/web"}
		}, "", "default_by_hand", nil},
		// What stands in the settings goes into no command unless it looks as usual.
		"odd address":   {each(func(a *website.TLSAddress) { a.Listen = "443;}" }), "", "default_by_hand", nil},
		"odd settings":  {each(func(a *website.TLSAddress) { a.Settings = []string{"ssl_protocols TLSv1.2; include /tmp/x"} }), "", "default_by_hand", nil},
		"odd directory": {func(w *website.WebServer) { w.Include = "/etc/nginx/my sites" }, "", "default_by_hand", nil},
		"odd program":   {func(w *website.WebServer) { w.Exe = "/opt/$(id)/nginx" }, "", "default_by_hand", nil},
	} {
		t.Run(name, func(t *testing.T) {
			plan := webPlan(t, "proxy.missing_ssl_reject_handshake", webServer(c.change))
			if plan.Variant != c.variant || noteCodes(plan) != c.code || (len(plan.Commands) == 1) != (c.variant != "") {
				t.Fatalf("plan %+v", plan)
			}
			if c.variant == "" {
				return
			}
			inOrder(t, plan.Commands[0], c.want)
			if want := strings.Replace(plan.Commands[0], " kyuu 'add' ", " kyuu 'remove' ", 1); plan.Undo[0] != want {
				t.Errorf("undo %s", plan.Undo[0])
			}
			if afterCodes(plan) != "default_by_address" {
				t.Errorf("after the commands %q", afterCodes(plan))
			}
		})
	}
	// Seen from outside, or a web server whose settings nobody read.
	f := core.Finding{RuleID: "l0.tls_ip_cert_leak", Asset: core.Asset{ID: "web:tls", Host: "web"}, Evidence: map[string]any{"port": 443}}
	if plan := secretPlan(t, f, appServer()); noteCodes(plan) != "default_by_hand" || len(plan.Commands) > 0 {
		t.Errorf("without the settings %+v", plan)
	}
}

func TestVersionOfAWebServer(t *testing.T) {
	line := func(l website.Line) func(w *website.WebServer) {
		return func(w *website.WebServer) { w.VersionLines = []website.Line{l} }
	}
	apache := func(conf string) func(w *website.WebServer) {
		return func(w *website.WebServer) { w.Kind, w.Exe, w.Conf = "apache", "/usr/sbin/apache2", conf }
	}
	for name, c := range map[string]struct {
		change        func(w *website.WebServer)
		variant, code string
		want          []string
	}{
		"nginx": {nil, "nginx", "", []string{"'/etc/nginx/conf.d/kyuu-version.conf' '# Added by KYUU", "\nserver_tokens off;\n' ''"}},
		"Ubuntu 26.04": {line(website.Line{File: "/etc/nginx/nginx.conf", Line: 22, Value: "build", Alone: true}), "nginx_line", "",
			[]string{" kyuu 'change' '' '' '/usr/sbin/nginx' '/etc/nginx/nginx.conf' '22:build:/etc/nginx/nginx.conf'"}},
		"in a container": {func(w *website.WebServer) { w.Container, w.Engine = "web", "podman" }, "nginx_container", "", []string{" 'podman' 'web' "}},
		"Debian": {apache("/etc/apache2/apache2.conf"), "apache", "",
			[]string{"ServerTokens Prod", "tee /etc/apache2/conf-enabled/zz-kyuu-version.conf", "apache2ctl -t", "systemctl reload apache2"}},
		"Red Hat":               {apache("/etc/httpd/conf/httpd.conf"), "apache", "", []string{"tee /etc/httpd/conf.d/zz-kyuu-version.conf", "httpd -t", "systemctl reload httpd"}},
		"Apache of a panel":     {apache("/www/server/apache/conf/httpd.conf"), "", "version_by_hand", nil},
		"settings in the image": {func(w *website.WebServer) { w.Container, w.Include = "web", "" }, "", "version_by_hand", nil},
		"others on the line":    {line(website.Line{File: "/etc/nginx/nginx.conf", Line: 22, Value: "on"}), "", "version_by_hand", nil},
		"odd file":              {line(website.Line{File: "/etc/nginx/a;b", Line: 22, Value: "on", Alone: true}), "", "version_by_hand", nil},
		"others can change it":  {func(w *website.WebServer) { w.Others = []string{"/usr/sbin/nginx"} }, "", "web_others", nil},
		"settings of an account in a container": {func(w *website.WebServer) {
			w.Container, w.Engine, w.Others = "web", "docker", []string{"/home/deploy/web"}
		}, "", "version_by_hand", nil},
	} {
		t.Run(name, func(t *testing.T) {
			plan := webPlan(t, "proxy.version_shown", webServer(c.change))
			if plan.TemplateID != remediation.TemplateProxyHideVersion || plan.Variant != c.variant || noteCodes(plan) != c.code || (len(plan.Commands) == 1) != (c.variant != "") {
				t.Fatalf("plan %+v", plan)
			}
			if c.variant != "" {
				inOrder(t, plan.Commands[0], c.want)
				if len(plan.Undo) != 1 {
					t.Errorf("undo %q", plan.Undo)
				}
			}
		})
	}
}

// A web server takes the address of a visitor only from the proxy, and only when the proxy tells it.
func TestAddressOfAVisitor(t *testing.T) {
	behind := func(p website.Proxy, change func(w *website.WebServer)) func(w *website.WebServer) {
		return func(w *website.WebServer) {
			if w.Hidden = &p; change != nil {
				change(w)
			}
		}
	}
	cloudflare, local, balancer := website.Proxy{Kind: website.ProxyCloudflare}, website.Proxy{Kind: website.ProxyLocal, From: []string{"127.0.0.1"}},
		website.Proxy{Kind: website.ProxyNetwork, From: []string{"10.0.0.2"}}
	caddy := func(strict, options bool) func(w *website.WebServer) {
		return func(w *website.WebServer) {
			w.Kind, w.Exe, w.Conf, w.Include, w.Strict, w.Options = "caddy", "/usr/bin/caddy", "/etc/caddy/Caddyfile", "", strict, options
		}
	}
	for name, c := range map[string]struct {
		change        func(w *website.WebServer)
		variant, code string
		want          []string
	}{
		"nginx behind Cloudflare": {behind(cloudflare, nil), "nginx_cloudflare", "visitors_rules", []string{"set_real_ip_from 173.245.48.0/20;", "real_ip_header CF-Connecting-IP;"}},
		"nginx behind a balancer": {behind(balancer, nil), "nginx", "visitors_proxy_sends,visitors_rules", []string{"set_real_ip_from 10.0.0.2;\nreal_ip_header X-Forwarded-For;"}},
		"nginx behind another program": {behind(local, nil), "nginx", "visitors_program_sends,visitors_rules",
			[]string{"set_real_ip_from 127.0.0.1;\nset_real_ip_from ::1;\nreal_ip_header X-Forwarded-For;"}},
		"Caddy": {behind(balancer, caddy(true, false)), "caddy", "visitors_proxy_sends,visitors_rules",
			[]string{"trusted_proxies static 10.0.0.2\n", "trusted_proxies_strict\n", "client_ip_headers X-Forwarded-For\n"}},

		"Caddy that takes the first address": {behind(balancer, caddy(false, false)), "", "visitors_caddy_old", nil},
		"Caddy with options":                 {behind(cloudflare, caddy(true, true)), "", "visitors_by_hand", nil},
		"another proxy is trusted":           {behind(cloudflare, func(w *website.WebServer) { w.Believes = []string{"10.0.0.2/32"} }), "", "visitors_by_hand", nil},
		"in a container":                     {behind(cloudflare, func(w *website.WebServer) { w.Container, w.Engine = "web", "docker" }), "", "visitors_in_container", nil},
		"others can change it":               {behind(cloudflare, func(w *website.WebServer) { w.Others = []string{"/etc/nginx/conf.d"} }), "", "web_others", nil},
	} {
		t.Run(name, func(t *testing.T) {
			plan := webPlan(t, "proxy.visitors_hidden", webServer(c.change))
			if plan.Variant != c.variant || noteCodes(plan) != c.code || (len(plan.Commands) == 1) != (c.variant != "") {
				t.Fatalf("plan %+v", plan)
			}
			if c.variant != "" {
				inOrder(t, plan.Commands[0], c.want)
			}
		})
	}
}
