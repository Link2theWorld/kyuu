package ztv2_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/k8s"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func ztLaw(t *testing.T, zt core.ZeroTrustScore, id core.ZeroTrustLawID) core.ZeroTrustLawAssessment {
	t.Helper()
	for _, l := range zt.Laws {
		if l.ID == id {
			return l
		}
	}
	t.Fatalf("law %s missing from %+v", id, zt.Laws)
	return core.ZeroTrustLawAssessment{}
}

func TestZT02AddingCloudflareVulnerabilityNeverIncreasesScore(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	hostFacts := []core.Fact{
		core.NewFact("ssh", "vps-01", "host.meta", "vps-01", map[string]any{"host_id": "vps-01", "public_ip": "203.0.113.40"}),
		core.NewFact("ssh", "vps-01", "host.socket", "tcp:0.0.0.0:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "ssh", "firewall_allowed": true,
		}),
	}
	var hostFindings []core.Finding
	for _, r := range zerotrust.DefaultRules() {
		fs, err := r.Evaluate(context.Background(), core.NewEvalContext(hostFacts, nil, now))
		if err != nil {
			t.Fatalf("eval %s: %v", r.ID(), err)
		}
		hostFindings = append(hostFindings, fs...)
	}

	before := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(hostFacts, nil, now), hostFindings)
	beforeZT02 := ztLaw(t, before, core.LawZT02)
	if beforeZT02.ResolvedScore() != 85 {
		t.Fatalf("single public SSH ZT-02 = %d, want 85", beforeZT02.ResolvedScore())
	}

	// Add an unprotected Cloudflare management DNS exposure (HIGH -25) -> score must drop 85 -> 60.
	withCF := append(append([]core.Fact(nil), hostFacts...),
		core.NewFact("cloudflare", "cf:zone1", "cloudflare.dns_record", "portainer-rec", map[string]any{
			"name": "portainer.acme.example", "type": "A", "content": "203.0.113.40", "proxied": false,
		}),
	)
	after := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(withCF, nil, now), hostFindings)
	afterZT02 := ztLaw(t, after, core.LawZT02)
	if afterZT02.ResolvedScore() != 60 || afterZT02.ResolvedScore() >= beforeZT02.ResolvedScore() {
		t.Fatalf("adding CF exposure gave ZT-02=%d (before=%d), want 60 < 85", afterZT02.ResolvedScore(), beforeZT02.ResolvedScore())
	}
}

func TestCleanPartialScopesAndActiveDirectoryMonotonicity(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Clean host-only ZT-01 returns ZTPass (100) while preserving "(partial scope)" in Summary.
	hostEval := core.NewEvalContext([]core.Fact{
		core.NewFact("ssh", "lin-01", "host.meta", "lin-01", map[string]any{"host_id": "lin-01"}),
	}, nil, now)
	hostZT := ztv2.EvaluateAllLaws(context.Background(), hostEval, nil)
	l1 := ztLaw(t, hostZT, core.LawZT01)
	if l1.Status != core.ZTPass || l1.ResolvedScore() != 100 || l1.Summary != "No exposed passwords or keys found on hosts or in repositories (partial scope)" {
		t.Fatalf("clean host-only ZT-01 = %+v", l1)
	}

	// 2. Clean org-only ZT-03 returns ZTPass (100) while preserving "(partial scope: org 2FA)" in Summary.
	orgEval := core.NewEvalContext([]core.Fact{
		core.NewFact("cloud.github_org", "gh:acme", cloud.FactKindOrgMember, "gh:a1", map[string]any{
			"provider": "github", "org": "acme", "username": "alice", "role": "admin", "privileged": true,
			"two_factor_disabled": false, "mfa_enabled": true, "active": true,
		}),
	}, nil, now)
	orgZT := ztv2.EvaluateAllLaws(context.Background(), orgEval, nil)
	l3 := ztLaw(t, orgZT, core.LawZT03)
	if l3.Status != core.ZTPass || l3.ResolvedScore() != 100 || l3.Summary != "1 of 1 privileged accounts enforce MFA (partial scope: org 2FA)" {
		t.Fatalf("clean org-only ZT-03 = %+v", l3)
	}

	// 3. Clean AD-only domain assesses ZT-01 and ZT-05 as ZTPass (100/100 · 2/6) instead of N/A · 0/6,
	//    so fixing AD vulnerabilities increases the score from 75 to 100.
	adFacts := []core.Fact{
		core.NewFact("ad.ldap", "ad:corp.example", ad.FactKindDomain, "domain", map[string]any{
			"dns_name": "corp.example", "krbtgt_found": true, "krbtgt_age_days": 30, "machine_account_quota": 0,
		}),
		core.NewFact("ad.ldap", "ad:corp.example", ad.FactKindUser, "S-1-5-21-1-1001", map[string]any{
			"username": "svc-clean", "enabled": true, "privileged": true,
		}),
	}
	adCleanZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(adFacts, nil, now), nil)
	if adCleanZT.Summary() != "100/100 · 2/6" {
		t.Fatalf("clean AD ZeroTrust = %q, want \"100/100 · 2/6\" (laws=%+v)", adCleanZT.Summary(), adCleanZT.Laws)
	}

	adFindings := []core.Finding{
		{
			ID:       "ad-kerb-1",
			RuleID:   ad.RuleKerberoastable,
			Module:   ad.ModuleID,
			Severity: core.RiskCritical,
			Status:   core.StatusNew,
			Evidence: map[string]any{"zt_law": string(core.LawZT01)},
		},
		{
			ID:       "ad-deleg-1",
			RuleID:   ad.RuleUnconstrainedDelegation,
			Module:   ad.ModuleID,
			Severity: core.RiskHigh,
			Status:   core.StatusNew,
			Evidence: map[string]any{"zt_law": string(core.LawZT05)},
		},
	}
	adVulnZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(adFacts, nil, now), adFindings)
	if adVulnZT.Summary() != "75/100 · 2/6" {
		t.Fatalf("vulnerable AD ZeroTrust = %q, want \"75/100 · 2/6\"", adVulnZT.Summary())
	}
	if adCleanZT.Score <= adVulnZT.Score {
		t.Fatalf("fixing AD findings did not improve score: clean=%d <= vuln=%d", adCleanZT.Score, adVulnZT.Score)
	}
}

func TestZT03ZT04ZT06RoundingSuppressionDedupAndFilterParity(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. 199/200 compliance across ZT-03, ZT-04, ZT-06 MUST score 99 (partial), NEVER 100 and NEVER 50.
	var largeFacts []core.Fact
	for i := 0; i < 200; i++ {
		ok := i < 199
		largeFacts = append(largeFacts,
			core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, fmt.Sprintf("u-%03d", i), map[string]any{
				"provider": "okta", "email": fmt.Sprintf("admin%03d@acme.example", i), "privileged": true, "mfa_enabled": ok,
			}),
			core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, fmt.Sprintf("p-%03d", i), map[string]any{
				"source_node": "edge-1", "target_host": fmt.Sprintf("10.0.1.%d", i+1), "target_port": 5432,
				"target_kind": "database", "service": "postgres", "reachable": !ok,
			}),
			core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, fmt.Sprintf("pod-%03d", i), map[string]any{
				"cluster": "k3s-1", "namespace": "prod", "name": fmt.Sprintf("api-%03d", i), "is_system_namespace": false,
				"container_rights": []map[string]any{{"name": "worker", "privileged": !ok}},
			}),
		)
	}
	largeZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(largeFacts, nil, now), nil)
	for _, id := range []core.ZeroTrustLawID{core.LawZT03, core.LawZT04, core.LawZT06} {
		l := ztLaw(t, largeZT, id)
		if l.Status != core.ZTPartial || l.ResolvedScore() != 99 {
			t.Fatalf("199/200 %s = (%s, %d), want (partial, 99)", id, l.Status, l.ResolvedScore())
		}
	}

	// 2. Suppression of ZT-03 (IdP), ZT-04 (east-west), and ZT-06 (K8s) violations clears score to 100 (pass).
	supFacts := []core.Fact{
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "u1", map[string]any{
			"provider": "okta", "email": "breakglass@acme.example", "privileged": true, "mfa_enabled": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p1", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "target_kind": "database", "service": "postgres", "reachable": true,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "pod1", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "priv-worker", "is_system_namespace": false,
			"container_rights": []map[string]any{{"name": "worker", "privileged": true}},
		}),
	}
	supFindings := []core.Finding{
		{
			ID:       "f-zt03",
			RuleID:   cloud.RuleIdPPrivilegedMFADisabled,
			Severity: core.RiskCritical,
			Status:   core.StatusAccepted,
			Asset:    core.Asset{ID: "okta:user:breakglass@acme.example"},
		},
		{
			ID:       "f-zt04",
			RuleID:   ztv2.RuleZT04EastWestUnsegmented,
			Severity: core.RiskCritical,
			Status:   core.StatusAllowlisted,
			Asset:    core.Asset{ID: "edge-1:eastwest:10.0.1.10:5432"},
		},
		{
			ID:       "f-zt06",
			RuleID:   k8s.RuleK8sPrivilegedPod,
			Severity: core.RiskCritical,
			Status:   core.StatusAccepted,
			Asset:    core.Asset{ID: "k8s:k3s-1:prod:pod:priv-worker"},
		},
	}
	supZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(supFacts, nil, now), supFindings)
	for _, id := range []core.ZeroTrustLawID{core.LawZT03, core.LawZT04, core.LawZT06} {
		l := ztLaw(t, supZT, id)
		if l.Status != core.ZTPass || l.ResolvedScore() != 100 {
			t.Fatalf("suppressed %s = (%s, %d), want (pass, 100)", id, l.Status, l.ResolvedScore())
		}
	}

	// 3. Partial suppression on a multi-violation K8s pod keeps it non-compliant until ALL violations are suppressed.
	multiViolPod := []core.Fact{
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "pod2", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "dual", "is_system_namespace": false,
			"container_rights": []map[string]any{{"name": "app", "root": true, "privileged": true, "caps": []string{"SYS_ADMIN"}}},
		}),
	}
	partialSup := []core.Finding{
		{
			ID:       "f-priv-only",
			RuleID:   k8s.RuleK8sPrivilegedPod,
			Severity: core.RiskCritical,
			Status:   core.StatusAccepted,
			Asset:    core.Asset{ID: "k8s:k3s-1:prod:pod:dual"},
		},
	}
	dualZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(multiViolPod, nil, now), partialSup)
	if l := ztLaw(t, dualZT, core.LawZT06); l.Status != core.ZTFail || l.ResolvedScore() != 0 {
		t.Fatalf("partially suppressed dual-violation pod ZT-06 = (%s, %d), want (fail, 0)", l.Status, l.ResolvedScore())
	}

	// 4. When a service does not say whether an administrator has a second factor, it counts neither as on nor as off.
	unknownMFAFacts := []core.Fact{
		core.NewFact("cloud.github_org", "gh:acme", cloud.FactKindOrgMember, "gh:unknown", map[string]any{
			"provider": "github", "org": "acme", "username": "mystery", "role": "admin", "privileged": true, "active": true,
		}),
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "okta:unknown", map[string]any{
			"provider": "okta", "email": "mystery@acme.example", "privileged": true,
		}),
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMUser, "aws:unknown", map[string]any{
			"provider": "aws", "account_id": "1", "username": "mystery", "active": true, "privileged": true, "console_access": true,
		}),
	}
	unknownZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(unknownMFAFacts, nil, now), nil)
	if l := ztLaw(t, unknownZT, core.LawZT03); l.Status != core.ZTNotAssessed {
		t.Fatalf("administrators with unknown MFA state must be Not assessed, got %+v", l)
	}

	// Somebody who is no administrator of a cloud account does not count for the law about administrators.
	ordinaryUser := []core.Fact{
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMUser, "aws:admin", map[string]any{
			"provider": "aws", "account_id": "1", "username": "ann", "active": true, "privileged": true, "console_access": true, "mfa_enabled": true,
		}),
		core.NewFact("cloud.aws", "aws:1", cloud.FactKindCloudIAMUser, "aws:reader", map[string]any{
			"provider": "aws", "account_id": "1", "username": "bo", "active": true, "privileged": false, "console_access": true, "mfa_enabled": false,
		}),
	}
	ordinaryZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(ordinaryUser, nil, now), nil)
	if l := ztLaw(t, ordinaryZT, core.LawZT03); l.Status != core.ZTPass || l.Summary != "1 of 1 privileged accounts enforce MFA" {
		t.Fatalf("an account that is no administrator changed the score: %+v", l)
	}

	// 5. Duplicate facts in ZT-03 and ZT-04 do not distort denominators.
	dupFacts := []core.Fact{
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "dup1", map[string]any{
			"provider": "okta", "email": "alice@acme.example", "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "dup2", map[string]any{
			"provider": "okta", "email": "alice@acme.example", "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "bob", map[string]any{
			"provider": "okta", "email": "bob@acme.example", "privileged": true, "mfa_enabled": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "ew1", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "reachable": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "ew2", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "reachable": false,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "ew3", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.11", "target_port": 6379, "reachable": true,
		}),
	}
	dupZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(dupFacts, nil, now), nil)
	if l := ztLaw(t, dupZT, core.LawZT03); l.ResolvedScore() != 50 {
		t.Fatalf("deduped ZT-03 (1 of 2) = %d, want 50 (%s)", l.ResolvedScore(), l.Summary)
	}
	if l := ztLaw(t, dupZT, core.LawZT04); l.ResolvedScore() != 50 {
		t.Fatalf("deduped ZT-04 (1 of 2) = %d, want 50 (%s)", l.ResolvedScore(), l.Summary)
	}

	// 6. Benign container mounts/caps and benign K8s caps do NOT fail ZT-06 compliance,
	//    and container-only facts do NOT falsely mark ZT-02 as assessed.
	benignFacts := []core.Fact{
		core.NewFact("docker", "lin-01", "container.runtime", "web", map[string]any{
			"name": "web", "user": "1000:1000", "privileged": false, "docker_sock_mounted": false,
			"sensitive_host_mounts": []string{"/srv/data:/data"},
			"dangerous_caps":        []string{"NET_BIND_SERVICE"},
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "web-pod", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "web-0", "is_system_namespace": false,
			"container_rights": []map[string]any{{"name": "web", "root": true, "caps": []string{"NET_BIND_SERVICE"}}},
		}),
	}
	benignZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(benignFacts, nil, now), nil)
	if l := ztLaw(t, benignZT, core.LawZT06); l.Status != core.ZTPass || l.ResolvedScore() != 100 {
		t.Fatalf("benign mounts/caps must pass ZT-06, got %+v", l)
	}
	if l := ztLaw(t, benignZT, core.LawZT02); l.Status != core.ZTNotAssessed {
		t.Fatalf("container-only facts must not mark ZT-02 assessed, got %+v", l)
	}

	// 7. Monotonicity when 100%-compliant facts coexist with BOTH an unmatched built-in finding (CRITICAL -35)
	//    and an extra finding (LOW -10): fixing the LOW finding must RAISE score 55 -> 65 across ZT-03, ZT-04, ZT-06.
	cleanBaseFacts := []core.Fact{
		core.NewFact("idp.okta", "okta", cloud.FactKindIdPUser, "u-ok", map[string]any{
			"provider": "okta", "email": "ok@acme.example", "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", ztv2.FactKindZT04EastWestProbe, "p-ok", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "reachable": false,
		}),
		core.NewFact("k8s.cluster", "k3s-1", k8s.FactKindK8sPod, "pod-ok", map[string]any{
			"cluster": "k3s-1", "namespace": "prod", "name": "api-0", "is_system_namespace": false,
		}),
	}
	critFindings := []core.Finding{
		{ID: "c-zt03", RuleID: cloud.RuleIdPPrivilegedMFADisabled, Severity: core.RiskCritical, Status: core.StatusNew},
		{ID: "c-zt04", RuleID: ztv2.RuleZT04EastWestUnsegmented, Severity: core.RiskCritical, Status: core.StatusNew},
		{ID: "c-zt06", RuleID: k8s.RuleK8sPrivilegedPod, Severity: core.RiskCritical, Status: core.StatusNew},
	}
	lowExtraFindings := []core.Finding{
		{ID: "l-zt03", RuleID: "zt03.custom_mfa_gap", Severity: core.RiskLow, Status: core.StatusNew},
		{ID: "l-zt04", RuleID: "zt04.custom_lateral_gap", Severity: core.RiskLow, Status: core.StatusNew},
		{ID: "l-zt06", RuleID: zerotrust.RuleZT06WindowsWritableAutorun, Severity: core.RiskLow, Status: core.StatusNew},
	}
	bothZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(cleanBaseFacts, nil, now), append(append([]core.Finding(nil), critFindings...), lowExtraFindings...))
	critOnlyZT := ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(cleanBaseFacts, nil, now), critFindings)
	for _, id := range []core.ZeroTrustLawID{core.LawZT03, core.LawZT04, core.LawZT06} {
		b := ztLaw(t, bothZT, id).ResolvedScore()
		a := ztLaw(t, critOnlyZT, id).ResolvedScore()
		if b != 55 || a != 65 || a <= b {
			t.Fatalf("%s monotonicity failed when fixing LOW extra finding: before=%d after=%d (want 55 -> 65)", id, b, a)
		}
	}

	// 8. All generated summaries obey UI copy rules.
	for _, zt := range []core.ZeroTrustScore{largeZT, supZT, dupZT, benignZT, bothZT, critOnlyZT} {
		for _, l := range zt.Laws {
			if err := ui.ValidateCopy(l.Summary); err != nil {
				t.Errorf("law %s summary %q failed ValidateCopy: %v", l.ID, l.Summary, err)
			}
		}
	}
}
