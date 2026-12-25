package ztv2_test

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func TestAIReconProgression(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// Verify L0-only AI recon progression: vulnerable (L0 TLS leak + OpenAPI) -> fixed (clean L0) is strictly monotonic.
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
	}
	l0VulnZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(l0VulnFacts, nil, now), nil)
	if ztLaw(t, l0VulnZT, core.LawZT02).ResolvedScore() != 90 || ztLaw(t, l0VulnZT, core.LawZT05).ResolvedScore() != 85 {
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
