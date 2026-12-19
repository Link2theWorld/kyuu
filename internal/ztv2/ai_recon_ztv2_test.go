package ztv2_test

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func TestStaticAuthCollectorProxyHardeningAndZTv2Monotonicity(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	unhardenedCol := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{
		Files: map[string]string{
			"/etc/nginx/sites-enabled/pay-api.conf": `
server {
	listen 443 ssl;
	server_name api.example.test;
	ssl_certificate /etc/ssl/pay-api.crt;
	location /api/v1/ {
		limit_req zone=api burst=20 nodelay;
		proxy_pass http://127.0.0.1:8000;
	}
}
`,
		},
	})
	unhardenedFacts, err := unhardenedCol.Collect(context.Background(), core.TargetConfig{ID: "edge-01"})
	if err != nil {
		t.Fatalf("unhardened Collect: %v", err)
	}
	unhardenedZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(unhardenedFacts, nil, now), nil)
	zt02Before := ztLaw(t, unhardenedZT, core.LawZT02)
	zt05Before := ztLaw(t, unhardenedZT, core.LawZT05)
	if zt02Before.ResolvedScore() != 85 || zt02Before.Status != core.ZTPartial {
		t.Fatalf("unhardened nginx ZT-02 = (%s, %d), want (partial, 85)", zt02Before.Status, zt02Before.ResolvedScore())
	}
	if zt05Before.ResolvedScore() != 85 || zt05Before.Status != core.ZTPartial {
		t.Fatalf("unhardened nginx ZT-05 = (%s, %d), want (partial, 85)", zt05Before.Status, zt05Before.ResolvedScore())
	}

	hardenedCol := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{
		Files: map[string]string{
			"/etc/nginx/conf.d/00-default-reject.conf": `
server {
	listen 443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
`,
			"/etc/nginx/sites-enabled/pay-api.conf": `
server {
	listen 443 ssl;
	server_name api.example.test;
	ssl_certificate /etc/ssl/pay-api.crt;
	proxy_intercept_errors on;
	location /api/v1/ {
		limit_req zone=api burst=20 nodelay;
		proxy_pass http://127.0.0.1:8000;
	}
}
`,
		},
	})
	hardenedFacts, err := hardenedCol.Collect(context.Background(), core.TargetConfig{ID: "edge-01"})
	if err != nil {
		t.Fatalf("hardened Collect: %v", err)
	}
	hardenedZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(hardenedFacts, nil, now), nil)
	zt02After := ztLaw(t, hardenedZT, core.LawZT02)
	zt05After := ztLaw(t, hardenedZT, core.LawZT05)
	if zt02After.Status != core.ZTPass || zt02After.ResolvedScore() != 100 {
		t.Fatalf("hardened nginx ZT-02 = (%s, %d), want (pass, 100)", zt02After.Status, zt02After.ResolvedScore())
	}
	if zt05After.Status != core.ZTPass || zt05After.ResolvedScore() != 100 {
		t.Fatalf("hardened nginx ZT-05 = (%s, %d), want (pass, 100)", zt05After.Status, zt05After.ResolvedScore())
	}
	if hardenedZT.Score <= unhardenedZT.Score {
		t.Fatalf("hardening proxy did not increase score: after=%d <= before=%d", hardenedZT.Score, unhardenedZT.Score)
	}

	// Verify L0-only AI recon progression: vulnerable (L0 TLS leak + OpenAPI + 404 diff) -> fixed (clean L0) is strictly monotonic.
	l0VulnFacts := []core.Fact{
		core.NewFact(core.CollectorTargetL0, "edge-02", "external.exposure", "l0_external_probe:198.51.100.40", map[string]any{
			"public_ip": "198.51.100.40", "open_ports": []int{443},
		}),
		core.NewFact(core.CollectorTargetL0, "edge-02", core.FactKindL0TLSIPCertLeak, "198.51.100.40:443", map[string]any{
			"host": "198.51.100.40", "port": 443, "leaked_domains": []string{"api.example.test"}, "vantage": core.VantageExternal,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-02", core.FactKindL0AIReconMetadata, "198.51.100.40:443", map[string]any{
			"host": "198.51.100.40", "port": 443, "origin": "https://198.51.100.40", "probed": true, "has_leak": true,
			"exposed_openapi_paths": []string{"/openapi.json"}, "vantage": core.VantageExternal,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-02", core.FactKindL0ErrorFingerprintDiff, "198.51.100.40:443", map[string]any{
			"host": "198.51.100.40", "port": 443, "origin": "https://198.51.100.40",
			"root_status": 404, "api_status": 404, "root_body_class": "html", "api_body_class": "json",
			"different": true, "diff_reasons": []string{"body_class:html_vs_json"}, "vantage": core.VantageExternal,
		}),
	}
	l0VulnZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(l0VulnFacts, nil, now), nil)
	if ztLaw(t, l0VulnZT, core.LawZT02).ResolvedScore() != 85 || ztLaw(t, l0VulnZT, core.LawZT05).ResolvedScore() != 60 {
		t.Fatalf("unexpected L0 vuln scores: ZT-02=%d ZT-05=%d",
			ztLaw(t, l0VulnZT, core.LawZT02).ResolvedScore(), ztLaw(t, l0VulnZT, core.LawZT05).ResolvedScore())
	}

	l0CleanFacts := []core.Fact{
		core.NewFact(core.CollectorTargetL0, "edge-02", "external.exposure", "l0_external_probe:198.51.100.40", map[string]any{
			"public_ip": "198.51.100.40", "open_ports": []int{443},
		}),
		core.NewFact(core.CollectorTargetL0, "edge-02", core.FactKindL0AIReconMetadata, "198.51.100.40:443", map[string]any{
			"host": "198.51.100.40", "port": 443, "origin": "https://198.51.100.40", "probed": true, "has_leak": false, "vantage": core.VantageExternal,
		}),
	}
	l0CleanZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(l0CleanFacts, nil, now), nil)
	if l0CleanZT.Summary() != "100/100 · 2/6" {
		t.Fatalf("hardened L0 ZeroTrust = %q, want \"100/100 · 2/6\"", l0CleanZT.Summary())
	}
	if l0CleanZT.Score <= l0VulnZT.Score {
		t.Fatalf("fixing L0 AI recon leaks did not improve score: clean=%d <= vuln=%d", l0CleanZT.Score, l0VulnZT.Score)
	}

	// Verify supplemental CDN origin bypass triggers cleanly in EvaluateAllLaws even when existing host findings were supplied.
	cfBypassFacts := []core.Fact{
		core.NewFact("ssh", "origin-01", "host.meta", "origin-01", map[string]any{"host_id": "origin-01", "public_ip": "203.0.113.80"}),
		core.NewFact("ssh", "origin-01", "host.socket", "tcp:0.0.0.0:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "ssh", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "origin-01", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": true,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:pay-api.example.test", map[string]any{
			"name": "pay-api.example.test", "type": "A", "content": "203.0.113.80", "proxied": true,
		}),
	}
	existingSSH := []core.Finding{
		{ID: "ssh-1", RuleID: zerotrust.RuleZT02PublicSSH, Severity: core.RiskMedium, Status: core.StatusNew, Asset: core.Asset{ID: "origin-01:tcp:22"}},
	}
	bypassZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(cfBypassFacts, nil, now), existingSSH)
	// ZT-02: 100 - 15 (SSH) - 25 (8443 CDN bypass) = 60.
	if got := ztLaw(t, bypassZT, core.LawZT02).ResolvedScore(); got != 60 {
		t.Fatalf("SSH + Cloudflare 8443 bypass ZT-02 = %d, want 60", got)
	}
}

func TestStaticAuthCollectorCrossFileNginxHTTPInterceptInheritance(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// 1. Multi-file Nginx config with `http { proxy_intercept_errors on; }` in nginx.conf and vhost in sites-enabled/.
	col := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{
		Files: map[string]string{
			"/etc/nginx/nginx.conf": `
http {
	proxy_intercept_errors on;
	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
`,
			"/etc/nginx/conf.d/00-default-reject.conf": `
server {
	listen 443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
`,
			"/etc/nginx/sites-enabled/pay-api.conf": `
server {
	listen 443 ssl;
	server_name api.example.test;
	ssl_certificate /etc/ssl/pay-api.crt;
	location /api/v1/ {
		limit_req zone=api burst=20 nodelay;
		proxy_pass http://127.0.0.1:8000;
	}
}
`,
		},
	})
	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "edge-01"})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	zt := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(facts, nil, now), nil)
	if l := ztLaw(t, zt, core.LawZT02); l.Status != core.ZTPass || l.ResolvedScore() != 100 {
		t.Fatalf("multi-file hardened nginx ZT-02 = (%s, %d), want (pass, 100)", l.Status, l.ResolvedScore())
	}
	if l := ztLaw(t, zt, core.LawZT05); l.Status != core.ZTPass || l.ResolvedScore() != 100 {
		t.Fatalf("multi-file hardened nginx ZT-05 = (%s, %d), want (pass, 100)", l.Status, l.ResolvedScore())
	}

	// 2. Adding a vhost with explicit `proxy_intercept_errors off;` overrides inherited nginx.conf `on` and fires ZT-05 deduction.
	colOverride := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{
		Files: map[string]string{
			"/etc/nginx/nginx.conf": `
http {
	proxy_intercept_errors on;
	include /etc/nginx/sites-enabled/*;
}
`,
			"/etc/nginx/conf.d/00-default-reject.conf": `
server {
	listen 443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
`,
			"/etc/nginx/sites-enabled/pay-api.conf": `
server {
	listen 443 ssl;
	server_name api.example.test;
	ssl_certificate /etc/ssl/pay-api.crt;
	location /api/v1/ {
		limit_req zone=api burst=20 nodelay;
		proxy_pass http://127.0.0.1:8000;
	}
}
`,
			"/etc/nginx/sites-enabled/legacy.conf": `
server {
	listen 443 ssl;
	server_name legacy.example.test;
	ssl_certificate /etc/ssl/legacy.crt;
	proxy_intercept_errors off;
	location /api/v1/ {
		limit_req zone=api burst=20 nodelay;
		proxy_pass http://127.0.0.1:8001;
	}
}
`,
		},
	})
	overrideFacts, err := colOverride.Collect(context.Background(), core.TargetConfig{ID: "edge-01"})
	if err != nil {
		t.Fatalf("override Collect: %v", err)
	}
	overrideEval := core.NewEvalContext(overrideFacts, nil, now)
	var interceptFindings []core.Finding
	for _, r := range zerotrust.DefaultRules() {
		if r.ID() != zerotrust.RuleProxyMissingErrorInterception {
			continue
		}
		fs, rErr := r.Evaluate(context.Background(), overrideEval)
		if rErr != nil {
			t.Fatalf("evaluate %s: %v", r.ID(), rErr)
		}
		interceptFindings = append(interceptFindings, fs...)
	}
	if len(interceptFindings) != 1 || interceptFindings[0].Evidence["config_path"] != "/etc/nginx/sites-enabled/legacy.conf" {
		t.Fatalf("expected only legacy.conf to trigger proxy.missing_error_interception, got %+v", interceptFindings)
	}
}
