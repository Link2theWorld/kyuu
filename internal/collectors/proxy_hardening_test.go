package collectors_test

import (
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestParseNginxAndCaddyHardeningPosture(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// 1. Unhardened Nginx TLS + proxied API without ssl_reject_handshake or proxy_intercept_errors.
	unhardenedNginx := `
http {
	server {
		listen 443 ssl;
		listen [::]:443 ssl;
		server_name api.example.test;
		ssl_certificate /etc/ssl/api.crt;
		location /api/v1/ {
			proxy_pass http://127.0.0.1:8000;
		}
		location /static/ {
			root /var/www/static;
		}
	}
}
`
	postures := collectors.ParseNginxHardening("/etc/nginx/sites-enabled/pay-api.conf", unhardenedNginx)
	if len(postures) != 1 {
		t.Fatalf("expected 1 nginx posture, got %d", len(postures))
	}
	p := postures[0]
	if !p.HasPublicTLS || p.HasSSLRejectHandshake {
		t.Fatalf("expected HasPublicTLS=true and HasSSLRejectHandshake=false, got %+v", p)
	}
	if !p.HasProxiedAPI || p.HasProxyInterceptErrors || len(p.UninterceptedAPIRoutes) != 1 || p.UninterceptedAPIRoutes[0] != "/api/v1/" {
		t.Fatalf("expected unintercepted /api/v1/ route, got %+v", p)
	}

	facts := collectors.BuildProxyHardeningFacts("ssh", "edge-01", postures, now)
	if len(facts) != 1 || facts[0].Kind != core.FactKindHostProxyHardening {
		t.Fatalf("unexpected BuildProxyHardeningFacts output: %+v", facts)
	}
	if err := core.ValidateEvidence(facts[0].Data); err != nil {
		t.Fatalf("ValidateEvidence: %v", err)
	}

	// 2. Hardened multi-file Nginx section: separate 00-default-reject.conf + http-level proxy_intercept_errors on.
	hardenedSection := `
[/etc/nginx/conf.d/00-default-reject.conf]
server {
	listen 443 ssl default_server;
	listen [::]:443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
[/etc/nginx/sites-enabled/pay-api.conf]
http {
	proxy_intercept_errors on;
	server {
		listen 443 ssl;
		server_name api.example.test;
		ssl_certificate /etc/ssl/api.crt;
		location /api/v1/ {
			proxy_pass http://127.0.0.1:8000;
		}
	}
}
`
	secPostures := collectors.ParseProxyHardeningSection(hardenedSection)
	if len(secPostures) != 2 {
		t.Fatalf("expected 2 section postures, got %d (%+v)", len(secPostures), secPostures)
	}
	for _, sp := range secPostures {
		if !sp.HasSSLRejectHandshake {
			t.Fatalf("expected global ssl_reject_handshake propagation on %s, got %+v", sp.ConfigPath, sp)
		}
		if sp.HasProxiedAPI && !sp.HasProxyInterceptErrors {
			t.Fatalf("expected inherited proxy_intercept_errors=true on %s, got %+v", sp.ConfigPath, sp)
		}
	}

	// 3. Location-level override `proxy_intercept_errors off;` overrides server-level `on`.
	overrideNginx := `
server {
	listen 443 ssl;
	server_name api.example.test;
	proxy_intercept_errors on;
	location /api/v1/ {
		proxy_intercept_errors off;
		proxy_pass http://127.0.0.1:8000;
	}
}
`
	ovPostures := collectors.ParseNginxHardening("/etc/nginx/nginx.conf", overrideNginx)
	if len(ovPostures) != 1 || ovPostures[0].HasProxyInterceptErrors || len(ovPostures[0].UninterceptedAPIRoutes) != 1 {
		t.Fatalf("expected location off override to flag /api/v1/, got %+v", ovPostures)
	}

	// 4. Loopback-only Nginx config must emit 0 public hardening postures.
	loopbackNginx := `
server {
	listen 127.0.0.1:8088;
	server_name internal.example.test;
	location /api/v1/ {
		proxy_pass http://127.0.0.1:3000;
	}
}
`
	if got := collectors.ParseNginxHardening("/etc/nginx/local.conf", loopbackNginx); len(got) != 0 {
		t.Fatalf("loopback-only nginx must emit 0 postures, got %+v", got)
	}

	// 5. Caddyfile with explicit :443 catch-all without abort + proxied API lacking handle_errors vs hardened Caddyfile.
	unhardenedCaddy := `
:443 {
	respond "hello" 200
}
api.example.test {
	handle /api/v1/* {
		reverse_proxy 127.0.0.1:8000
	}
}
`
	cp := collectors.ParseCaddyHardening("/etc/caddy/Caddyfile", unhardenedCaddy)
	if len(cp) != 1 || !cp[0].CatchAllTLSWithoutAbort || cp[0].HasSSLRejectHandshake || cp[0].HasProxyInterceptErrors {
		t.Fatalf("unexpected unhardened Caddy posture: %+v", cp)
	}

	hardenedCaddy := `
:443 {
	abort
}
api.example.test {
	handle_errors {
		respond "not found" 404
	}
	handle /api/v1/* {
		reverse_proxy 127.0.0.1:8000
	}
}
`
	cpOK := collectors.ParseCaddyHardening("/etc/caddy/Caddyfile", hardenedCaddy)
	if len(cpOK) != 1 || !cpOK[0].HasSSLRejectHandshake || !cpOK[0].HasProxyInterceptErrors {
		t.Fatalf("unexpected hardened Caddy posture: %+v", cpOK)
	}
}

func TestParseProxyHardeningCrossFileNginxHTTPInheritance(t *testing.T) {
	// Standard multi-file Nginx layout: /etc/nginx/nginx.conf sets `http { proxy_intercept_errors on; }`
	// while vhosts live in /etc/nginx/sites-enabled/*.conf. Inherited `on` protects vhosts without a
	// local directive, while explicit server-level or location-level `off` still overrides it.
	multiFileSection := `
[/etc/nginx/nginx.conf]
http {
	proxy_intercept_errors on;
	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
[/etc/nginx/conf.d/00-default-reject.conf]
server {
	listen 443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
[/etc/nginx/sites-enabled/pay-api.conf]
server {
	listen 443 ssl;
	server_name api.example.test;
	ssl_certificate /etc/ssl/pay-api.crt;
	location /api/v1/ {
		proxy_pass http://127.0.0.1:8000;
	}
}
[/etc/nginx/sites-enabled/legacy-server-off.conf]
server {
	listen 443 ssl;
	server_name legacy.example.test;
	ssl_certificate /etc/ssl/legacy.crt;
	proxy_intercept_errors off;
	location /api/v1/ {
		proxy_pass http://127.0.0.1:8001;
	}
}
[/etc/nginx/sites-enabled/partial-loc-off.conf]
server {
	listen 443 ssl;
	server_name portal.example.test;
	ssl_certificate /etc/ssl/portal.crt;
	location /api/v1/ {
		proxy_pass http://127.0.0.1:8002;
	}
	location /api/v2/ {
		proxy_intercept_errors off;
		proxy_pass http://127.0.0.1:8003;
	}
}
`
	postures := collectors.ParseProxyHardeningSection(multiFileSection)
	byPath := make(map[string]collectors.ProxyHardeningPosture, len(postures))
	for _, p := range postures {
		byPath[p.ConfigPath] = p
	}
	if _, ok := byPath["/etc/nginx/nginx.conf"]; ok {
		t.Fatalf("nginx.conf with no server block should not emit its own posture")
	}

	payAPI, ok := byPath["/etc/nginx/sites-enabled/pay-api.conf"]
	if !ok {
		t.Fatalf("missing pay-api.conf posture: %+v", postures)
	}
	if !payAPI.HasSSLRejectHandshake || !payAPI.HasProxyInterceptErrors || len(payAPI.UninterceptedAPIRoutes) != 0 {
		t.Fatalf("pay-api.conf should inherit http proxy_intercept_errors=on and ssl_reject_handshake=on, got %+v", payAPI)
	}

	legacy, ok := byPath["/etc/nginx/sites-enabled/legacy-server-off.conf"]
	if !ok {
		t.Fatalf("missing legacy-server-off.conf posture: %+v", postures)
	}
	if legacy.HasProxyInterceptErrors || len(legacy.UninterceptedAPIRoutes) != 1 || legacy.UninterceptedAPIRoutes[0] != "/api/v1/" {
		t.Fatalf("server-level proxy_intercept_errors off must override inherited http on, got %+v", legacy)
	}

	partial, ok := byPath["/etc/nginx/sites-enabled/partial-loc-off.conf"]
	if !ok {
		t.Fatalf("missing partial-loc-off.conf posture: %+v", postures)
	}
	if partial.HasProxyInterceptErrors || len(partial.UninterceptedAPIRoutes) != 1 || partial.UninterceptedAPIRoutes[0] != "/api/v2/" {
		t.Fatalf("location-level proxy_intercept_errors off must override only /api/v2/, got %+v", partial)
	}
}
