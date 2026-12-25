package ztv2_test

import (
	"context"
	"go/parser"
	"go/token"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func TestBackwardCompatibilityV01GoldenSetExact47And3Of6(t *testing.T) {
	fixturesRoot := filepath.Join("..", "..", "demo", "fixtures")
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	cfg := core.DefaultConfig()
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Trust = core.TrustConfig{
		GitHubUsers: []string{"alice"},
		TrustedSSHPublicKeys: []string{
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKyuuTrustedAdminAliceKey0000000000000000001 alice@workstation",
		},
		TrustedSSHKeyFingerprints: []string{
			"SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001",
		},
	}

	var facts []core.Fact
	ghCol := identity.NewGitHubKeysCollector(cfg.Trust, nil)
	ghCol.Offline = true
	ghFacts, err := ghCol.Collect(context.Background(), core.TargetConfig{ID: "global"})
	if err != nil {
		t.Fatalf("ghCol.Collect: %v", err)
	}
	facts = append(facts, ghFacts...)

	fc := collectors.NewFixtureCollector(&cfg)
	for _, hostID := range []string{"host-01", "host-02", "host-03"} {
		target := core.TargetConfig{
			ID:          hostID,
			Type:        core.TargetTypeFixture,
			FixturePath: filepath.Join(fixturesRoot, hostID),
		}
		cfg.Targets = append(cfg.Targets, target)
		hostFacts, err := fc.Collect(context.Background(), target)
		if err != nil {
			t.Fatalf("FixtureCollector(%s): %v", hostID, err)
		}
		facts = append(facts, hostFacts...)
	}

	reg := core.NewRegistry()
	_ = identity.RegisterRules(reg)
	_ = secrets.RegisterRules(reg)
	_ = cloud.RegisterAll(reg)
	_ = k8s.RegisterAll(reg)
	if err := ztv2.RegisterAll(reg); err != nil {
		t.Fatalf("ztv2.RegisterAll: %v", err)
	}

	eval := core.NewEvalContext(facts, &cfg, refNow)
	var findings []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}
	remediation.AttachRemediations(reg, findings, nil)

	if len(findings) != 9 {
		t.Fatalf("v0.1 3-host golden set findings len = %d, want exact 9: %+v", len(findings), findings)
	}

	zt := ztv2.EvaluateAllLaws(context.Background(), eval, findings)
	if zt.Summary() != "47/100 · 3/6" {
		t.Fatalf("EvaluateAllLaws on v0.1 golden set = %q, want exact \"47/100 · 3/6\" (laws=%+v)", zt.Summary(), zt.Laws)
	}
	if zt.Score != 47 || zt.AssessedCount != 3 || zt.TotalLaws != 6 {
		t.Fatalf("unexpected ZeroTrustScore fields: %+v", zt)
	}

	wantLaws := map[core.ZeroTrustLawID]struct {
		status core.ZeroTrustStatus
		score  int
	}{
		core.LawZT01: {status: core.ZTPartial, score: 65},
		core.LawZT02: {status: core.ZTPartial, score: 25},
		core.LawZT03: {status: core.ZTNotAssessed, score: 0},
		core.LawZT04: {status: core.ZTNotAssessed, score: 0},
		core.LawZT05: {status: core.ZTNotAssessed, score: 0},
		core.LawZT06: {status: core.ZTPartial, score: 50},
	}

	for _, law := range zt.Laws {
		want := wantLaws[law.ID]
		if law.Status != want.status {
			t.Errorf("%s status = %s, want %s", law.ID, law.Status, want.status)
		}
		if want.status == core.ZTNotAssessed {
			if law.Score != nil {
				t.Errorf("%s score = %v, want nil", law.ID, *law.Score)
			}
			if law.Summary != "Not assessed" {
				t.Errorf("violation on %s: summary = %q, want exact \"Not assessed\"", law.ID, law.Summary)
			}
		} else if law.ResolvedScore() != want.score {
			t.Errorf("%s resolved score = %d, want %d", law.ID, law.ResolvedScore(), want.score)
		}
	}
}

func TestZT04EastWestDisabledByDefaultAndZeroByteTCPHandshake(t *testing.T) {
	var totalConnections atomic.Int32
	var totalBytesReceived atomic.Int64

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	doneCh := make(chan struct{})
	acceptedCh := make(chan struct{}, 8)
	go func() {
		defer close(doneCh)
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			totalConnections.Add(1)
			acceptedCh <- struct{}{}
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			data, _ := io.ReadAll(conn)
			totalBytesReceived.Add(int64(len(data)))
			_ = conn.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	openPort, _ := strconv.Atoi(portStr)

	// Find an unused closed port by opening & immediately closing a listener.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("closed listener: %v", err)
	}
	_, closedPortStr, _ := net.SplitHostPort(closedLn.Addr().String())
	closedPort, _ := strconv.Atoi(closedPortStr)
	_ = closedLn.Close()

	// 1. Default Enabled=false MUST NOT dial a single TCP connection and MUST leave ZT-04 Not assessed.
	disabledCol := ztv2.NewEastWestProbeCollector(ztv2.EastWestProbeConfig{
		Enabled:    false,
		SourceNode: "edge-runner-01",
		Targets: []ztv2.EastWestTarget{
			{Host: "127.0.0.1", Port: openPort, Service: "postgresql", Kind: "database"},
		},
	})
	disabledFacts, err := disabledCol.Collect(context.Background(), core.TargetConfig{ID: "edge-runner-01"})
	if err != nil {
		t.Fatalf("disabled EastWestProbeCollector.Collect: %v", err)
	}
	if len(disabledFacts) != 0 || totalConnections.Load() != 0 {
		t.Fatalf("disabled east-west collector must perform 0 probes and emit 0 facts, got facts=%d conns=%d",
			len(disabledFacts), totalConnections.Load())
	}

	// 2. Explicit user opt-in (Enabled=true): dials TCP handshake, sends ZERO bytes, closes immediately.
	optInCol := ztv2.NewEastWestProbeCollector(ztv2.EastWestProbeConfig{
		Enabled:    true,
		SourceNode: "edge-runner-01",
		Timeout:    1 * time.Second,
		Targets: []ztv2.EastWestTarget{
			{Host: "127.0.0.1", Port: openPort, Service: "postgresql", Kind: "database"},
			{Host: "127.0.0.1", Port: closedPort, Service: "redis", Kind: "database"},
		},
	})
	facts, err := optInCol.Collect(context.Background(), core.TargetConfig{ID: "edge-runner-01"})
	if err != nil {
		t.Fatalf("opt-in EastWestProbeCollector.Collect: %v", err)
	}
	// The probe closes right after the handshake, so the connection can still sit in the accept
	// queue when Collect returns. Closing the listener then would drop it; wait for Accept first.
	select {
	case <-acceptedCh:
	case <-time.After(5 * time.Second):
	}
	_ = ln.Close()
	<-doneCh

	if totalConnections.Load() != 1 {
		t.Fatalf("expected 1 TCP handshake to open port, got %d", totalConnections.Load())
	}
	if totalBytesReceived.Load() != 0 {
		t.Fatalf("violation: EastWestProbeCollector sent %d payload bytes, want strictly 0", totalBytesReceived.Load())
	}
	if len(facts) != 2 {
		t.Fatalf("expected 2 zt04.eastwest_probe facts, got %d", len(facts))
	}
	for _, f := range facts {
		source, target := f.Data["source_address"], f.Data["target_address"]
		if reached := f.Data["reachable"] == true; reached != (source == "127.0.0.1") || reached != (target == "127.0.0.1") {
			t.Errorf("%s: from %v to %v, want both addresses of a connection that was made", f.Key, source, target)
		}
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	zt := ztv2.EvaluateAllLaws(context.Background(), eval, nil)

	var zt04 core.ZeroTrustLawAssessment
	for _, l := range zt.Laws {
		if l.ID == core.LawZT04 {
			zt04 = l
		}
	}
	if zt04.Status != core.ZTPartial || zt04.ResolvedScore() != 50 {
		t.Fatalf("ZT-04 (1 of 2 segmented) = %+v, want status=partial score=50", zt04)
	}
}

func TestZT05StrictlyStaticZeroNetImportsAndConfigCodeParsers(t *testing.T) {
	// 1. AST verification that static_auth.go imports neither "net" nor "net/http".
	fset := token.NewFileSet()
	parsedFile, err := parser.ParseFile(fset, "static_auth.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("ParseFile(static_auth.go): %v", err)
	}
	for _, imp := range parsedFile.Imports {
		pkgPath := strings.Trim(imp.Path.Value, `"`)
		if pkgPath == "net" || strings.HasPrefix(pkgPath, "net/") {
			t.Fatalf("ZT-05 violation: static_auth.go imports network package %q", pkgPath)
		}
	}

	// 2. Static inspection across Caddy, Nginx, Traefik, K8s Ingress YAML, .env, Go, JS, and Python.
	staticCol := ztv2.NewStaticAuthCollector(ztv2.StaticAuthCollectorConfig{
		Files: map[string]string{
			"/etc/caddy/Caddyfile": `
app.acme.example {
	handle /admin/* {
		reverse_proxy admin-backend:8080
	}
	handle /internal/protected/* {
		forward_auth authelia:9091 {
			uri /api/verify
		}
		reverse_proxy internal-svc:8081
	}
}
`,
			"/etc/nginx/nginx.conf": `
server {
	listen 80;
	server_name api.acme.example;
	location /metrics {
		proxy_pass http://127.0.0.1:9090;
	}
	location /api/v1/ {
		proxy_pass http://127.0.0.1:3000;
	}
}
`,
			"/etc/traefik/dynamic.yml": `
http:
  middlewares:
    corp-auth:
      forwardAuth:
        address: "http://oauth2-proxy:4180/"
  routers:
    ops-unprotected:
      rule: "Host(` + "`ops.acme.example`" + `)"
      service: ops-svc
    ops-protected:
      rule: "Host(` + "`grafana.acme.example`" + `)"
      middlewares:
        - corp-auth
      service: grafana-svc
`,
			"/srv/k8s/ingress.yaml": `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: debug-ingress
  annotations: {}
spec:
  rules:
    - host: debug.acme.example
      http:
        paths:
          - path: /pprof
            backend:
              service:
                name: worker
                port:
                  number: 6060
`,
			"/srv/app/.env": `
JWT_SIGNING_SECRET=super-secret-value-that-must-never-be-stored
JWT_TTL=none
API_KEY_TTL=0
`,
			"/srv/app/auth.js": `
const express = require('express');
const app = express();
app.post('/login', (req, res) => {
  const tok = jwt.sign({ sub: req.user.id }, process.env.JWT_SECRET);
  res.json({ tok });
});
`,
			"/srv/app/token.go": `
package app
func sign() {
	_ = jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "user-1",
	})
}
`,
			"/srv/app/main.py": `
from fastapi import FastAPI
app = FastAPI()
@app.post("/api/orders")
def orders():
    return jwt.encode({"sub": "u1"}, key, algorithm="HS256")
`,
		},
	})

	facts, err := staticCol.Collect(context.Background(), core.TargetConfig{ID: "host-app"})
	if err != nil {
		t.Fatalf("StaticAuthCollector.Collect: %v", err)
	}
	if len(facts) == 0 {
		t.Fatal("expected static ZT-05 facts")
	}

	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	var findings []core.Finding
	for _, r := range ztv2.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", r.ID(), err)
		}
		findings = append(findings, fs...)
	}

	byRule := map[string]int{}
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("ValidateEvidence(%s) failed: %v (ev=%+v)", f.RuleID, err, f.Evidence)
		}
		if strings.Contains(f.Asset.Name, "protected") || strings.Contains(f.Asset.Name, "grafana.acme.example") {
			t.Fatalf("authenticated route triggered false positive: %+v", f)
		}
		byRule[f.RuleID]++
	}

	// Unprotected routes: Caddy /admin/*, Nginx /metrics, Traefik ops.acme.example, K8s Ingress debug.acme.example/pprof -> 4
	if byRule[ztv2.RuleZT05UnauthAdminRoute] != 4 {
		t.Errorf("unauthenticated_admin_route count = %d, want 4", byRule[ztv2.RuleZT05UnauthAdminRoute])
	}
	// Missing expiration: .env JWT_TTL=none, .env API_KEY_TTL=0, auth.js jwt.sign, token.go jwt.NewWithClaims, main.py jwt.encode -> 5
	if byRule[ztv2.RuleZT05MissingTokenExpiry] != 5 {
		t.Errorf("token_missing_expiration count = %d, want 5", byRule[ztv2.RuleZT05MissingTokenExpiry])
	}
	// Missing rate limits: Nginx /api/v1/, auth.js /login, main.py /api/orders -> 3
	if byRule[ztv2.RuleZT05MissingRateLimit] < 3 {
		t.Errorf("missing_rate_limit count = %d, want >= 3", byRule[ztv2.RuleZT05MissingRateLimit])
	}
}

func TestFullV03SixOfSixLawsDeterministicScoringAndHardened100(t *testing.T) {
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()

	// Case A: Mixed-findings full v0.3 enterprise multi-cloud + Org/IdP + East-West + Static-Auth + K3s + Cloudflare facts.
	mixedFacts := []core.Fact{
		// ZT-01: 1 stale AWS key (>90d -> MEDIUM -> -15) -> ZT-01 = 85
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMFederation, "aws:1", map[string]any{
			"provider": "aws", "account_id": "1", "sts_oidc_enabled": true, "long_lived_keys_count": 1,
		}),
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMAccessKey, "aws:1:k1", map[string]any{
			"provider": "aws", "account_id": "1", "username": "legacy-svc", "key_id": "AKIA...0001",
			"key_fingerprint": "fp1", "active": true, "age_days": 200, "sts_oidc_enabled": true,
		}),
		// ZT-02: 1 Cloudflare unprotected SSH DNS record (HIGH -> -25) + 1 Cloudflare Tunnel Grafana record (suppressed) -> ZT-02 = 75
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "ssh-rec", map[string]any{
			"name": "ssh.acme.example", "type": "A", "content": "203.0.113.40", "proxied": false,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "grafana-tunnel", map[string]any{
			"name": "grafana.acme.example", "type": "CNAME", "content": "uuid.cfargotunnel.com", "proxied": true, "tunnel": true,
		}),
		// ZT-03: 3 of 4 privileged accounts across GitHub Org + AWS + Workspace enforce MFA -> ZT-03 = 75
		core.NewFact("cloud.github_org", "gh:acme", cloud.FactKindOrgMember, "gh:a1", map[string]any{
			"provider": "github", "org": "acme", "username": "admin1", "role": "admin", "privileged": true, "two_factor_disabled": false, "mfa_enabled": true, "active": true,
		}),
		core.NewFact("cloud.github_org", "gh:acme", cloud.FactKindOrgMember, "gh:a2", map[string]any{
			"provider": "github", "org": "acme", "username": "admin2", "role": "admin", "privileged": true, "two_factor_disabled": false, "mfa_enabled": true, "active": true,
		}),
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMUser, "aws:root-ops", map[string]any{
			"provider": "aws", "account_id": "1", "username": "root-ops", "active": true, "privileged": true, "console_access": true, "mfa_enabled": true,
		}),
		core.NewFact("idp.google_workspace", "gws", cloud.FactKindIdPUser, "gws:admin", map[string]any{
			"provider": "google_workspace", "email": "breakglass@acme.example", "username": "breakglass", "offboarded": false, "privileged": true, "mfa_enabled": false,
		}),
		// ZT-04: 3 of 4 probed internal DB/API ports segmented -> ZT-04 = 75
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p1", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "target_kind": "database", "service": "postgres", "reachable": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p2", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.11", "target_port": 6379, "target_kind": "database", "service": "redis", "reachable": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p3", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.12", "target_port": 3306, "target_kind": "database", "service": "mysql", "reachable": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p4", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.20", "target_port": 8081, "target_kind": "internal_api", "service": "billing-internal", "reachable": true,
		}),
		// ZT-05: 1 missing JWT expiration (-20) -> ZT-05 = 80
		core.NewFact("ztv2.static_auth", "repo-1", ztv2.FactKindZT05AuthPolicy, "jwt-no-exp", map[string]any{
			"config_path": "/srv/app/config.yaml", "line": 12, "policy_kind": "jwt_lifecycle",
			"subject_name": "jwt_ttl", "expiry_enabled": false, "rate_limit_enabled": true, "finding_reason": "JWT TTL disabled",
		}),
		// ZT-06: 1 compliant Docker container + 2 compliant K3s pods + 1 privileged K3s pod (3 of 4 = 75) -> ZT-06 = 75
		core.NewFact("docker", "host-1", "container.runtime", "web", map[string]any{
			"name": "web", "user": "1000:1000", "privileged": false, "docker_sock_mounted": false,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "p1", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "api-1", "is_system_namespace": false,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "p2", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "api-2", "is_system_namespace": false,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "p3", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "priv-worker", "is_system_namespace": false,
			"container_rights": []map[string]any{{"name": "worker", "privileged": true}},
		}),
	}

	mixedEval := core.NewEvalContext(mixedFacts, &cfg, refNow)
	mixedZT := ztv2.EvaluateAllLaws(context.Background(), mixedEval, nil)
	// (85 + 75 + 75 + 75 + 80 + 75) / 6 = 465 / 6 = 77.5 -> 78/100 · 6/6!
	if mixedZT.AssessedCount != 6 || mixedZT.TotalLaws != 6 {
		t.Fatalf("expected all 6/6 laws assessed in full v0.3 mode, got %s (%+v)", mixedZT.Summary(), mixedZT.Laws)
	}
	if mixedZT.Summary() != "78/100 · 6/6" {
		t.Fatalf("mixed v0.3 ZeroTrust Summary() = %q, want \"78/100 · 6/6\" (laws=%+v)", mixedZT.Summary(), mixedZT.Laws)
	}

	// Case B: Hardened full v0.3 snapshot -> exact "100/100 · 6/6" with all 6 laws ZTPass!
	hardenedFacts := []core.Fact{
		core.NewFact("fixture", "host-1", "host.meta", "host-1", map[string]any{"host_id": "host-1"}),
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMFederation, "aws:1", map[string]any{
			"provider": "aws", "account_id": "1", "sts_oidc_enabled": true, "long_lived_keys_count": 0,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "coolify-tunnel", map[string]any{
			"name": "coolify.acme.example", "type": "CNAME", "content": "abc.cfargotunnel.com", "proxied": true, "tunnel": true,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sService, "grafana-ts", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "grafana", "service_type": "LoadBalancer", "ports": []int{3000}, "tunnel_isolated": true,
		}),
		core.NewFact("cloud.github_org", "gh:acme", cloud.FactKindOrgMember, "gh:a1", map[string]any{
			"provider": "github", "org": "acme", "username": "admin1", "role": "admin", "privileged": true, "two_factor_disabled": false, "mfa_enabled": true, "active": true,
		}),
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "okta:admin1", map[string]any{
			"provider": "okta", "email": "admin1@acme.example", "username": "admin1", "offboarded": false, "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p1", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "target_kind": "database", "service": "postgres", "reachable": false,
		}),
		core.NewFact("ztv2.static_auth", "host-1", ztv2.FactKindZT05RouteAuth, "r1", map[string]any{
			"proxy_kind": "caddy", "config_path": "/etc/caddy/Caddyfile", "host": "admin.acme.example", "path": "/*",
			"upstream": "admin:8080", "public": true, "requires_auth": true, "auth_configured": true, "auth_mechanism": "caddy_forward_auth",
			"requires_rate_limit": true, "rate_limit_configured": true,
		}),
		core.NewFact("ztv2.static_auth", "host-1", ztv2.FactKindZT05AuthPolicy, "pol1", map[string]any{
			"config_path": "/srv/app/config.yaml", "line": 4, "policy_kind": "jwt_lifecycle",
			"subject_name": "jwt_ttl", "expiry_enabled": true, "rate_limit_enabled": true,
		}),
		core.NewFact("docker", "host-1", "container.runtime", "web", map[string]any{
			"name": "web", "user": "1000:1000", "privileged": false, "docker_sock_mounted": false,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "pod1", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "web-0", "is_system_namespace": false,
		}),
	}

	hardenedEval := core.NewEvalContext(hardenedFacts, &cfg, refNow)
	hardenedZT := ztv2.EvaluateAllLaws(context.Background(), hardenedEval, nil)
	if hardenedZT.Summary() != "100/100 · 6/6" {
		t.Fatalf("hardened v0.3 ZeroTrust Summary() = %q, want \"100/100 · 6/6\" (laws=%+v)", hardenedZT.Summary(), hardenedZT.Laws)
	}
	for _, law := range hardenedZT.Laws {
		if law.Status != core.ZTPass || law.ResolvedScore() != 100 {
			t.Errorf("hardened law %s = (%s, %d), want (pass, 100)", law.ID, law.Status, law.ResolvedScore())
		}
	}
}

// The machine that has the port is the one that can refuse the other.
func TestEastWestFindingIsAboutTheHostThatHasThePort(t *testing.T) {
	network := func(id string, addresses ...string) core.Fact {
		return core.NewFact("ssh", id, "host.network", id, map[string]any{"addresses": addresses})
	}
	probe := core.NewFact("ztv2.eastwest_probe", "laptop", ztv2.FactKindZT04EastWestProbe, "p", map[string]any{
		"source_node": "laptop", "target_host": "db.example.com", "target_port": 5432, "service": "postgresql", "reachable": true,
		"source_address": "10.77.0.4", "target_address": "10.77.1.51",
	})
	for name, tc := range map[string]struct {
		facts []core.Fact
		want  string
	}{
		"audited":          {[]core.Fact{network("web-01", "eth0 10.77.1.52/16"), network("db-01", "eth0 203.0.113.51/24", "eth1 10.77.1.51/16")}, "db-01"},
		"not audited":      {[]core.Fact{network("web-01", "eth0 10.77.1.52/16")}, "laptop"},
		"two have it":      {[]core.Fact{network("db-01", "eth1 10.77.1.51/16"), network("other", "eth0 10.77.1.51/24")}, "laptop"},
		"twice on one":     {[]core.Fact{network("db-01", "eth1 10.77.1.51/16", "vip 10.77.1.51/32")}, "db-01"},
		"a longer address": {[]core.Fact{network("db-01", "eth1 10.77.1.5/16")}, "laptop"},
	} {
		eval := core.NewEvalContext(append(tc.facts, probe), nil, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		var got []core.Finding
		for _, r := range ztv2.DefaultRules() {
			if r.ID() == ztv2.RuleZT04EastWestUnsegmented {
				got, _ = r.Evaluate(context.Background(), eval)
			}
		}
		if len(got) != 1 || got[0].Asset.Host != tc.want || got[0].Asset.ID != "laptop:eastwest:db.example.com:5432" {
			t.Errorf("%s: %+v, want one finding on %s", name, got, tc.want)
		}
		if got[0].Remediation.TemplateID != remediation.TemplateZT04SegmentNetwork || len(got[0].Remediation.Commands) > 0 {
			t.Errorf("%s: plan %+v", name, got[0].Remediation)
		}
	}
}
