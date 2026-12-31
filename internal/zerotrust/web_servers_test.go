package zerotrust_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// webServerFindings evaluates the rules about web servers and the one that sees the certificate from outside.
func webServerFindings(t *testing.T, facts ...core.Fact) []string {
	t.Helper()
	eval := core.NewEvalContext(facts, nil, time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC))
	var out []string
	for _, r := range zerotrust.DefaultRules() {
		if !zerotrust.IsWebServerRule(r.ID()) && r.ID() != zerotrust.RuleL0TLSIPCertLeak {
			continue
		}
		found, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			out = append(out, fmt.Sprintf("%s %s: %s", strings.ToLower(string(f.Severity)), f.RuleID, f.Title))
		}
	}
	return out
}

func TestWebServerRules(t *testing.T) {
	socket := func(process, bind string, port int, container string) core.Fact {
		return core.NewFact("ssh", "vm", "host.socket", fmt.Sprintf("tcp:%s:%d", bind, port), map[string]any{
			"proto": "tcp", "bind_address": bind, "port": port, "process": process, "container": container, "firewall_allowed": true})
	}
	server := func(change func(w *website.WebServer)) core.Fact {
		w := website.WebServer{Kind: "nginx", Exe: "/usr/sbin/nginx", Conf: "/etc/nginx/nginx.conf", Version: "nginx/1.18.0", TLS: []website.TLSAddress{
			{Listen: "443", Port: 443, Public: true, Names: []string{"shop.example.com"}, File: "/etc/nginx/conf.d/shop.conf", Line: 1, Certificate: []string{"shop.example.com", "www.shop.example.com"}}}}
		if change != nil {
			change(&w)
		}
		return core.NewFact("ssh", "vm", core.FactKindHostWebServer, w.Kind+w.Container, w.Data())
	}
	outside := core.NewFact(core.CollectorTargetL0, "vm", core.FactKindL0TLSIPCertLeak, "203.0.113.5:443", map[string]any{
		"host": "203.0.113.5", "port": 443, "leaked_domains": []string{"shop.example.com"}, "vantage": core.VantageExternal})
	record := func(name, content string) core.Fact {
		return core.NewFact("cloudflare", "cf:zone", "cloudflare.dns_record", name, map[string]any{"name": name, "type": "A", "content": content, "proxied": true})
	}
	inside := core.NewFact(core.CollectorTargetL0, "vm", core.FactKindL0TLSIPCertLeak, "10.0.0.5:443", map[string]any{
		"host": "10.0.0.5", "port": 443, "leaked_domains": []string{"shop.example.com"}, "vantage": core.VantageExternal})
	meta := core.NewFact("ssh", "vm", "host.meta", "vm", map[string]any{"public_ip": "203.0.113.5"})
	open := socket("nginx", "0.0.0.0", 443, "")
	const certificate = "proxy.missing_ssl_reject_handshake: Certificate on port 443 names shop.example.com and 1 more to everybody · nginx"
	for name, c := range map[string]struct {
		facts []core.Fact
		want  string
	}{
		"certificate":           {[]core.Fact{open, server(nil)}, "low " + certificate},
		"seen from outside too": {[]core.Fact{open, server(nil), outside}, "low " + certificate},
		"seen from outside":     {[]core.Fact{open, outside}, "low l0.tls_ip_cert_leak: Bare-IP TLS certificate leaks domain shop.example.com on 203.0.113.5:443"},
		"seen from the inside":  {[]core.Fact{open, inside}, ""},
		"another port seen": {[]core.Fact{open, server(func(w *website.WebServer) { w.TLS[0].Port = 8443 }), outside},
			"low l0.tls_ip_cert_leak: Bare-IP TLS certificate leaks domain shop.example.com on 203.0.113.5:443"},
		"for the host only":                     {[]core.Fact{socket("nginx", "127.0.0.1", 443, ""), server(nil)}, ""},
		"another program there":                 {[]core.Fact{socket("haproxy", "0.0.0.0", 443, ""), server(nil)}, ""},
		"no certificate at all":                 {[]core.Fact{open, server(func(w *website.WebServer) { w.TLS[0].Refuses = true })}, ""},
		"certificate without names":             {[]core.Fact{open, server(func(w *website.WebServer) { w.TLS[0].Certificate = []string{"default.invalid", "203.0.113.5"} })}, ""},
		"behind Cloudflare, by the certificate": {[]core.Fact{open, server(func(w *website.WebServer) { w.TLS[0].Origin = true })}, "medium " + certificate},
		"behind Cloudflare, by the name":        {[]core.Fact{open, server(nil), record("shop.example.com", "203.0.113.5")}, "medium " + certificate},
		"behind Cloudflare, by the address":     {[]core.Fact{open, meta, server(nil), record("other.example.com", "203.0.113.5")}, "medium " + certificate},
		"another server behind Cloudflare":      {[]core.Fact{open, meta, server(nil), record("other.example.com", "203.0.113.6")}, "low " + certificate},
		"in a container": {[]core.Fact{socket("docker-proxy", "0.0.0.0", 443, "web"), server(func(w *website.WebServer) { w.Container = "web" })},
			"low " + certificate + " · web"},
		"version": {[]core.Fact{socket("nginx", "0.0.0.0", 80, ""), server(func(w *website.WebServer) { w.VersionShown = true })},
			"low proxy.version_shown: nginx sends its version with every answer · nginx"},
		"scripts in uploads": {[]core.Fact{socket("nginx", "0.0.0.0", 80, ""), server(func(w *website.WebServer) {
			w.Scripts = []website.ScriptDir{{Dir: "/var/www/wp/wp-content/uploads", Program: "WordPress", Port: 80}}
		})},
			"medium proxy.scripts_in_uploads: Scripts run in the upload directory of WordPress · nginx"},
		"scripts in uploads, for the host only": {[]core.Fact{socket("nginx", "127.0.0.1", 80, ""), server(func(w *website.WebServer) {
			w.Scripts = []website.ScriptDir{{Dir: "/var/www/wp/wp-content/uploads", Program: "WordPress", Port: 80}}
		})}, ""},
		"version for the host only": {[]core.Fact{socket("nginx", "127.0.0.1", 80, ""), server(func(w *website.WebServer) { w.VersionShown = true })}, ""},
	} {
		if got := strings.Join(webServerFindings(t, c.facts...), "\n"); got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", name, got, c.want)
		}
	}
}
