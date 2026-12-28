package zerotrust_test

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func TestAIReconProxyAndCDNOriginBypassRulesAndMonotonicity(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	// 1. The rules trigger cleanly on vulnerable facts.
	vulnFacts := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{
			"host_id": "edge-01", "os_id": "debian", "public_ip": "203.0.113.50",
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": true,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:api.example.test", map[string]any{
			"name": "api.example.test", "type": "A", "content": "203.0.113.50", "proxied": true,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-01", core.FactKindL0TLSIPCertLeak, "203.0.113.50:443", map[string]any{
			"host": "203.0.113.50", "port": 443, "leaked_domains": []string{"api.example.test", "admin.example.test"},
			"leaked_domain_count": 2, "has_internal_subdomain": true, "vantage": core.VantageExternal,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-01", core.FactKindL0AIReconMetadata, "api.example.test:443", map[string]any{
			"host": "api.example.test", "port": 443, "origin": "https://api.example.test", "probed": true, "has_leak": true,
			"exposed_openapi_paths": []string{"/openapi.json"},
			"vantage":               core.VantageExternal,
		}),
	}

	findings := evaluateAll(t, vulnFacts, now)
	wantSev := map[string]core.RiskLevel{
		zerotrust.RuleL0TLSIPCertLeak:                    core.RiskMedium,
		zerotrust.RuleL0AIReconMetadataLeak:              core.RiskMedium,
		zerotrust.RuleNetworkNonstandardOriginAPIExposed: core.RiskHigh,
	}
	gotSev := make(map[string]core.RiskLevel)
	for _, f := range findings {
		gotSev[f.RuleID] = f.Severity
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Fatalf("finding %s failed ValidateEvidence: %v", f.RuleID, err)
		}
		for _, text := range []string{f.Title, f.Explanation, f.Remediation.Notes} {
			if err := ui.ValidateCopy(text); err != nil {
				t.Fatalf("finding %s copy %q failed ValidateCopy: %v", f.RuleID, text, err)
			}
		}
	}
	for ruleID, sev := range wantSev {
		if got, ok := gotSev[ruleID]; !ok || got != sev {
			t.Fatalf("rule %s = (%v, %v), want (%s, true); all=%v", ruleID, got, ok, sev, gotSev)
		}
	}

	// Score vulnerable state in both v0.1 and v2.
	vulnEval := core.NewEvalContext(vulnFacts, nil, now)
	vulnV1 := zerotrust.EvaluateZeroTrust(vulnEval, findings)
	vulnV2 := ztv2.EvaluateAllLaws(context.Background(), vulnEval, findings)
	if lawByID(t, vulnV1, core.LawZT02).ResolvedScore() != 60 || lawByID(t, vulnV2, core.LawZT02).ResolvedScore() != 60 {
		t.Fatalf("ZT-02 vulnerable score v1=%d v2=%d, want 60 (100 - 25 - 15)",
			lawByID(t, vulnV1, core.LawZT02).ResolvedScore(), lawByID(t, vulnV2, core.LawZT02).ResolvedScore())
	}
	if lawByID(t, vulnV1, core.LawZT05).ResolvedScore() != 85 || lawByID(t, vulnV2, core.LawZT05).ResolvedScore() != 85 {
		t.Fatalf("ZT-05 vulnerable score v1=%d v2=%d, want 85 (100 - 15)",
			lawByID(t, vulnV1, core.LawZT05).ResolvedScore(), lawByID(t, vulnV2, core.LawZT05).ResolvedScore())
	}

	// 2. Hardened state: 8443 firewalled, bare-IP TLS rejected, no public API documentation.
	// Fixing all issues MUST raise ZT-02 and ZT-05 monotonically to 100/100 (ZTPass), never dropping to Not assessed.
	hardenedFacts := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{
			"host_id": "edge-01", "os_id": "debian", "public_ip": "203.0.113.50",
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 443, "process": "nginx", "service": "https", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": false,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:api.example.test", map[string]any{
			"name": "api.example.test", "type": "A", "content": "203.0.113.50", "proxied": true,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-01", core.FactKindL0AIReconMetadata, "api.example.test:443", map[string]any{
			"host": "api.example.test", "port": 443, "origin": "https://api.example.test", "probed": true, "has_leak": false,
			"vantage": core.VantageExternal,
		}),
	}
	hardenedFindings := evaluateAll(t, hardenedFacts, now)
	if len(hardenedFindings) != 0 {
		t.Fatalf("expected 0 findings on hardened config, got %v", ruleAssets(hardenedFindings))
	}
	hardenedEval := core.NewEvalContext(hardenedFacts, nil, now)
	for name, zt := range zeroTrustBoth(hardenedEval, hardenedFindings) {
		for _, id := range []core.ZeroTrustLawID{core.LawZT02, core.LawZT05} {
			l := lawByID(t, zt, id)
			if l.Status != core.ZTPass || l.ResolvedScore() != 100 {
				t.Fatalf("%s hardened %s = (%s, %d), want (pass, 100)", name, id, l.Status, l.ResolvedScore())
			}
			if err := ui.ValidateCopy(l.Summary); err != nil {
				t.Fatalf("%s %s summary failed ValidateCopy: %v", name, id, err)
			}
		}
		if zt.Score <= vulnV2.Score {
			t.Fatalf("%s fixing findings did not increase overall score: hardened=%d <= vuln=%d", name, zt.Score, vulnV2.Score)
		}
	}

	// 3. Unrelated host IP must NOT trigger network.nonstandard_origin_api_exposed.
	unrelatedHostFacts := []core.Fact{
		core.NewFact("ssh", "other-02", "host.meta", "other-02", map[string]any{
			"host_id": "other-02", "public_ip": "198.51.100.99",
		}),
		core.NewFact("ssh", "other-02", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": true,
		}),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "rec:api.example.test", map[string]any{
			"name": "api.example.test", "type": "A", "content": "203.0.113.50", "proxied": true,
		}),
	}
	for _, f := range evaluateAll(t, unrelatedHostFacts, now) {
		if f.RuleID == zerotrust.RuleNetworkNonstandardOriginAPIExposed {
			t.Fatalf("unrelated host IP falsely triggered network.nonstandard_origin_api_exposed: %+v", f)
		}
	}

	// 4. Multi-host external.cdn_exposure scoping: when Cloudflare fronting comes solely from
	// external.cdn_exposure (no literal origin IPs from DNS records), non-Cloudflare sibling hosts
	// listening on 8443/8080 must NOT be flagged.
	multiHostCDNFacts := []core.Fact{
		core.NewFact("external", "web-cf", "external.cdn_exposure", "app.example.test", map[string]any{
			"host": "app.example.test", "cdn_fronted": true, "provider": "cloudflare",
		}),
		core.NewFact("ssh", "web-cf", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "sibling-02", "host.socket", "tcp:0.0.0.0:8443:nginx", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8443, "process": "nginx", "service": "https-alt", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "sibling-02", "host.socket", "tcp:0.0.0.0:8080:pay-api", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8080, "process": "pay-api", "service": "http-alt", "firewall_allowed": true,
		}),
	}
	var originFindings []core.Finding
	for _, f := range evaluateAll(t, multiHostCDNFacts, now) {
		if f.RuleID == zerotrust.RuleNetworkNonstandardOriginAPIExposed {
			originFindings = append(originFindings, f)
		}
	}
	if len(originFindings) != 1 || originFindings[0].Asset.Host != "web-cf" {
		t.Fatalf("expected only web-cf to trigger network.nonstandard_origin_api_exposed, got %v", ruleAssets(originFindings))
	}
}

// A website behind Cloudflare says something about a server only when its name leads there.
func TestOriginAPIOfOtherWebsites(t *testing.T) {
	record := func(kind, name, target string, proxied bool) core.Fact {
		return core.NewFact("cloudflare.exposure", "cloudflare", "cloudflare.dns_record", name, map[string]any{
			"name": name, "record_type": kind, "target": target, "proxied": proxied})
	}
	server := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{"public_ip": "203.0.113.50"}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:8080:pay-api", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 8080, "process": "pay-api", "firewall_allowed": true}),
	}
	for name, c := range map[string]struct {
		records []core.Fact
		want    int
	}{
		"this server":            {[]core.Fact{record("A", "example.com", "203.0.113.50", true)}, 1},
		"another server":         {[]core.Fact{record("A", "example.com", "203.0.113.60", true)}, 0},
		"by another name":        {[]core.Fact{record("A", "origin.example.com", "203.0.113.50", false), record("CNAME", "www.example.com", "origin.example.com", true)}, 1},
		"at a hosting company":   {[]core.Fact{record("CNAME", "www.example.com", "shop.pages.dev", true)}, 0},
		"names that go in rings": {[]core.Fact{record("CNAME", "a.example.com", "b.example.com", true), record("CNAME", "b.example.com", "a.example.com", true)}, 0},
	} {
		got := findingsByRule(evaluateAll(t, append(c.records, server...), time.Now()), zerotrust.RuleNetworkNonstandardOriginAPIExposed)
		if len(got) != c.want {
			t.Errorf("%s: findings = %v", name, ruleAssets(got))
		}
	}
}

// Versions alone matter less than a description of the whole API.
func TestPublicVersionsAreALowRisk(t *testing.T) {
	health := core.NewFact(core.CollectorTargetL0, "edge-01", core.FactKindL0AIReconMetadata, "api.example.test:443", map[string]any{
		"host": "api.example.test", "port": 443, "origin": "https://api.example.test", "probed": true, "has_leak": true,
		"health_leaked_fields": []string{"version"}, "vantage": core.VantageExternal,
	})
	got := evaluateAll(t, []core.Fact{health}, time.Now())
	if len(got) != 1 || got[0].RuleID != zerotrust.RuleL0AIReconMetadataLeak || got[0].Severity != core.RiskLow {
		t.Fatalf("findings = %+v", got)
	}
	if plan := notesByRule(t, got)[zerotrust.RuleL0AIReconMetadataLeak]; plan != "health_short" {
		t.Fatalf("plan = %q", plan)
	}
}
