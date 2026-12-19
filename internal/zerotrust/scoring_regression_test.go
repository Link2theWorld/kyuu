package zerotrust_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

func TestZT02MonotonicityNoCliffOnSingleHostOrL0(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Single host with ONLY public SSH (MEDIUM -> -15) must score 85 (partial), never 0.
	sshOnlyFacts := []core.Fact{
		core.NewFact("ssh", "vps-01", "host.meta", "vps-01", map[string]any{"host_id": "vps-01", "public_ip": "203.0.113.20"}),
		core.NewFact("ssh", "vps-01", "host.socket", "tcp:0.0.0.0:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 22, "process": "sshd", "service": "ssh", "firewall_allowed": true,
		}),
	}
	sshFindings := evaluateAll(t, sshOnlyFacts, now)
	if len(sshFindings) != 1 || sshFindings[0].RuleID != zerotrust.RuleZT02PublicSSH {
		t.Fatalf("expected 1 public SSH finding, got %+v", sshFindings)
	}
	sshEval := core.NewEvalContext(sshOnlyFacts, nil, now)
	for name, zt := range zeroTrustBoth(sshEval, sshFindings) {
		l := lawByID(t, zt, core.LawZT02)
		if l.Status != core.ZTPartial || l.Score == nil || *l.Score != 85 {
			t.Fatalf("%s single-SSH ZT-02 = (%s, %v), want (partial, 85)", name, l.Status, l.Score)
		}
	}

	// 2. L0 external scan with ONLY port 22 open must ALSO score 85 (partial), never 0.
	l0SSHFacts := []core.Fact{
		core.NewFact(core.CollectorTargetL0, "edge-01", "host.meta", "edge-01", map[string]any{"host_id": "edge-01", "public_ip": "203.0.113.21"}),
		core.NewFact(core.CollectorTargetL0, "edge-01", "host.socket", "tcp:203.0.113.21:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "203.0.113.21", "port": 22, "process": "sshd", "service": "ssh", "external_verified": true,
		}),
		core.NewFact(core.CollectorTargetL0, "edge-01", "external.exposure", "l0_external_probe:203.0.113.21", map[string]any{
			"public_ip": "203.0.113.21", "open_ports": []int{22},
		}),
	}
	l0Findings := evaluateAll(t, l0SSHFacts, now)
	l0Eval := core.NewEvalContext(l0SSHFacts, nil, now)
	for name, zt := range zeroTrustBoth(l0Eval, l0Findings) {
		l := lawByID(t, zt, core.LawZT02)
		if l.Status != core.ZTPartial || l.Score == nil || *l.Score != 85 {
			t.Fatalf("%s L0-SSH ZT-02 = (%s, %v), want (partial, 85)", name, l.Status, l.Score)
		}
	}

	// 3. Adding an unrelated local isolated DB socket must NOT inflate the score of public SSH.
	withLocalDB := append(append([]core.Fact(nil), sshOnlyFacts...),
		core.NewFact("ssh", "vps-01", "host.socket", "tcp:127.0.0.1:5432:postgres", map[string]any{
			"proto": "tcp", "bind_address": "127.0.0.1", "port": 5432, "process": "postgres", "service": "postgresql",
		}),
	)
	localDBZT := zerotrust.EvaluateZeroTrust(core.NewEvalContext(withLocalDB, nil, now), sshFindings)
	if got := lawByID(t, localDBZT, core.LawZT02).ResolvedScore(); got != 85 {
		t.Fatalf("adding local postgres changed ZT-02 score from 85 to %d", got)
	}

	// 4. Severity ordering: public SSH (MEDIUM, 85) > public unauth Redis (CRITICAL, 65).
	redisFacts := []core.Fact{
		core.NewFact("ssh", "vps-02", "host.meta", "vps-02", map[string]any{"host_id": "vps-02", "public_ip": "203.0.113.22"}),
		core.NewFact("ssh", "vps-02", "host.socket", "tcp:0.0.0.0:6379:redis-server", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 6379, "process": "redis-server", "service": "redis", "firewall_allowed": true,
		}),
		core.NewFact("ssh", "vps-02", "host.socket", "tcp:127.0.0.1:22:sshd", map[string]any{
			"proto": "tcp", "bind_address": "127.0.0.1", "port": 22, "process": "sshd", "service": "ssh",
		}),
	}
	redisFindings := evaluateAll(t, redisFacts, now)
	redisScore := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(redisFacts, nil, now), redisFindings), core.LawZT02).ResolvedScore()
	if redisScore != 65 || !(85 > redisScore) {
		t.Fatalf("expected public SSH (85) > public Redis (65), got Redis=%d", redisScore)
	}

	// 5. Non-endpoint ZT-02 finding (Windows firewall off) uses accurate non-misleading copy.
	fwFinding := core.Finding{
		ID:       "fw-off-1",
		RuleID:   zerotrust.RuleZT02WindowsFirewallOff,
		Severity: core.RiskMedium,
		Status:   core.StatusNew,
	}
	fwLaw := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(nil, nil, now), []core.Finding{fwFinding}), core.LawZT02)
	if fwLaw.Summary != "1 management plane exposure finding" {
		t.Fatalf("windows firewall ZT-02 summary = %q, want %q", fwLaw.Summary, "1 management plane exposure finding")
	}
	if err := ui.ValidateCopy(fwLaw.Summary); err != nil {
		t.Fatalf("ZT-02 summary failed ValidateCopy: %v", err)
	}
}

func TestZT06MonotonicityNoCliffAt995PercentAndMixedWindows(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makeContainers := func(total, compliant int) []core.Fact {
		facts := make([]core.Fact, 0, total)
		for i := 0; i < total; i++ {
			priv := i >= compliant
			facts = append(facts, core.NewFact("docker", "lin-01", "container.runtime", fmt.Sprintf("c-%03d", i), map[string]any{
				"name": fmt.Sprintf("c-%03d", i), "user": "1000:1000", "privileged": priv, "docker_sock_mounted": false,
			}))
		}
		return facts
	}

	// 198/200 -> 99, 199/200 -> 99 (NO cliff drop to 50!), 200/200 -> 100 (pass).
	score198 := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(makeContainers(200, 198), nil, now), nil), core.LawZT06)
	score199 := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(makeContainers(200, 199), nil, now), nil), core.LawZT06)
	score200 := lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(makeContainers(200, 200), nil, now), nil), core.LawZT06)
	if score198.ResolvedScore() != 99 || score199.ResolvedScore() != 99 || score199.Status != core.ZTPartial {
		t.Fatalf("198/200=%+v, 199/200=%+v; want both partial with score 99", score198, score199)
	}
	if score200.ResolvedScore() != 100 || score200.Status != core.ZTPass {
		t.Fatalf("200/200=%+v; want pass with score 100", score200)
	}

	// Mixed Linux (9/10 compliant) + Windows (Defender off HIGH -> -25) must deduct Windows findings.
	mixedFacts := makeContainers(10, 9)
	winDefFinding := core.Finding{
		ID:       "win-def-1",
		RuleID:   zerotrust.RuleZT06WindowsDefenderOff,
		Severity: core.RiskHigh,
		Status:   core.StatusNew,
	}
	for name, zt := range zeroTrustBoth(core.NewEvalContext(mixedFacts, nil, now), []core.Finding{winDefFinding}) {
		l := lawByID(t, zt, core.LawZT06)
		if l.ResolvedScore() != 65 || l.Status != core.ZTPartial {
			t.Fatalf("%s mixed Linux(9/10)+Windows(HIGH) ZT-06 = (%s, %d), want (partial, 65)", name, l.Status, l.ResolvedScore())
		}
		if err := ui.ValidateCopy(l.Summary); err != nil {
			t.Fatalf("%s ZT-06 summary failed ValidateCopy: %v", name, err)
		}
	}

	// 10/10 compliant Linux containers + 1 HIGH Windows finding -> 75 (not flat 50) with accurate summary.
	allCleanContainers := makeContainers(10, 10)
	for name, zt := range zeroTrustBoth(core.NewEvalContext(allCleanContainers, nil, now), []core.Finding{winDefFinding}) {
		l := lawByID(t, zt, core.LawZT06)
		if l.ResolvedScore() != 75 || l.Status != core.ZTPartial {
			t.Fatalf("%s 10/10 containers + 1 HIGH Windows finding ZT-06 = (%s, %d), want (partial, 75)", name, l.Status, l.ResolvedScore())
		}
		if l.Summary != "10 of 10 containers meet least-privilege baseline; 1 host least-privilege finding" {
			t.Fatalf("%s ZT-06 summary = %q", name, l.Summary)
		}
	}

	// Regression: 10/10 compliant containers + 1 CRITICAL runtime finding (-35) + 1 LOW Windows finding (-10)
	// must deduct both (55); fixing the LOW finding must RAISE the score to 65 (never drop).
	critRuntime := core.Finding{
		ID:       "rt-crit-1",
		RuleID:   zerotrust.RuleZT06ContainerPrivilege,
		Severity: core.RiskCritical,
		Status:   core.StatusNew,
	}
	lowHost := core.Finding{
		ID:       "win-low-1",
		RuleID:   zerotrust.RuleZT06WindowsWritableAutorun,
		Severity: core.RiskLow,
		Status:   core.StatusNew,
	}
	for name, ztBoth := range zeroTrustBoth(core.NewEvalContext(allCleanContainers, nil, now), []core.Finding{critRuntime, lowHost}) {
		beforeScore := lawByID(t, ztBoth, core.LawZT06).ResolvedScore()
		var afterScore int
		if name == "v0.1" {
			afterScore = lawByID(t, zerotrust.EvaluateZeroTrust(core.NewEvalContext(allCleanContainers, nil, now), []core.Finding{critRuntime}), core.LawZT06).ResolvedScore()
		} else {
			afterScore = lawByID(t, ztv2.EvaluateAllLaws(context.Background(), core.NewEvalContext(allCleanContainers, nil, now), []core.Finding{critRuntime}), core.LawZT06).ResolvedScore()
		}
		if beforeScore != 55 || afterScore != 65 || afterScore <= beforeScore {
			t.Fatalf("%s ZT-06 mixed unmatched+host monotonicity failed: both=%d, after fixing LOW=%d (want 55 -> 65)", name, beforeScore, afterScore)
		}
	}
}

func TestWindowsZT05AndZT06CleanHostPassesInBothEvaluators(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	const tid = "win-clean"

	facts := windowsCollectionFacts(tid, nil)
	facts = append(facts,
		core.NewFact("ssh", tid, "windows.rdp", "rdp", map[string]any{"enabled": true, "nla_required": true, "listening": true}),
		core.NewFact("ssh", tid, "windows.smb", "smb", map[string]any{"smb1_enabled": false, "listening": false}),
		core.NewFact("ssh", tid, "windows.defender", "defender", map[string]any{"realtime_enabled": true, "antivirus_known": true}),
	)
	findings := evaluateAll(t, facts, now)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened Windows host, got %v", ruleAssets(findings))
	}

	eval := core.NewEvalContext(facts, nil, now)
	for name, zt := range zeroTrustBoth(eval, findings) {
		if zt.Summary() != "100/100 · 4/6" {
			t.Fatalf("%s hardened Windows ZeroTrust = %q, want \"100/100 · 4/6\" (laws=%+v)", name, zt.Summary(), zt.Laws)
		}
		for _, id := range []core.ZeroTrustLawID{core.LawZT01, core.LawZT02, core.LawZT05, core.LawZT06} {
			l := lawByID(t, zt, id)
			if l.Status != core.ZTPass || l.ResolvedScore() != 100 {
				t.Errorf("%s hardened Windows %s = (%s, %d), want (pass, 100)", name, id, l.Status, l.ResolvedScore())
			}
			if err := ui.ValidateCopy(l.Summary); err != nil {
				t.Errorf("%s %s summary failed ValidateCopy: %v", name, id, err)
			}
		}
	}

	// Introducing Windows ZT-05 findings lowers ZT-05 consistently in both v0.1 and v2.
	vulnFacts := windowsCollectionFacts(tid, nil)
	vulnFacts = append(vulnFacts,
		core.NewFact("ssh", tid, "windows.rdp", "rdp", map[string]any{"enabled": true, "nla_required": false, "listening": true}),
		core.NewFact("ssh", tid, "windows.smb", "smb", map[string]any{"smb1_enabled": true, "listening": true}),
		core.NewFact("ssh", tid, "windows.defender", "defender", map[string]any{"realtime_enabled": true, "antivirus_known": true}),
	)
	vulnFindings := evaluateAll(t, vulnFacts, now)
	vulnEval := core.NewEvalContext(vulnFacts, nil, now)
	v1 := zerotrust.EvaluateZeroTrust(vulnEval, vulnFindings)
	v2 := ztv2.EvaluateAllLaws(context.Background(), vulnEval, vulnFindings)
	if v1.Summary() != v2.Summary() {
		t.Fatalf("v0.1 (%s) and v2 (%s) diverged on Windows ZT-05 findings", v1.Summary(), v2.Summary())
	}
	if lawByID(t, v1, core.LawZT05).ResolvedScore() >= 100 {
		t.Fatalf("vulnerable Windows ZT-05 should score < 100, got %+v", lawByID(t, v1, core.LawZT05))
	}
}

func TestZT06SuppressionNonViolationSeverityAndDedup(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Accepted container finding clears ZT-06 penalty.
	facts := []core.Fact{
		core.NewFact("docker", "app-01", "container.runtime", "worker", map[string]any{
			"name": "worker", "user": "root", "privileged": true, "docker_sock_mounted": false,
		}),
	}
	findings := evaluateAll(t, facts, now)
	if len(findings) != 1 {
		t.Fatalf("expected 1 container finding, got %d", len(findings))
	}
	eval := core.NewEvalContext(facts, nil, now)
	before := lawByID(t, zerotrust.EvaluateZeroTrust(eval, findings), core.LawZT06)
	if before.ResolvedScore() != 0 || before.Status != core.ZTFail {
		t.Fatalf("before suppression ZT-06 = (%s, %d), want (fail, 0)", before.Status, before.ResolvedScore())
	}
	suppressed := append([]core.Finding(nil), findings...)
	suppressed[0].Status = core.StatusAccepted
	for name, zt := range zeroTrustBoth(eval, suppressed) {
		after := lawByID(t, zt, core.LawZT06)
		if after.Status != core.ZTPass || after.ResolvedScore() != 100 || len(after.FindingIDs) != 0 {
			t.Fatalf("%s after suppression ZT-06 = %+v, want pass/100 with 0 finding IDs", name, after)
		}
	}

	// 2. Non-violation severities (PASS/N/A/RECON) deduct 0 points.
	hostFacts := []core.Fact{
		core.NewFact("ssh", "app-01", "host.meta", "app-01", map[string]any{"host_id": "app-01"}),
	}
	nonViolations := []core.Finding{
		{ID: "p1", RuleID: "secrets.pass", Severity: core.RiskPass, Status: core.StatusNew},
		{ID: "n1", RuleID: "zt02.na", Severity: core.RiskNA, Status: core.StatusNew},
		{ID: "r1", RuleID: "zt02.recon", Severity: core.RiskRecon, Status: core.StatusNew},
	}
	for name, zt := range zeroTrustBoth(core.NewEvalContext(hostFacts, nil, now), nonViolations) {
		if l := lawByID(t, zt, core.LawZT01); l.Status != core.ZTPass || l.ResolvedScore() != 100 {
			t.Fatalf("%s ZT-01 penalized by non-violation finding: %+v", name, l)
		}
		if l := lawByID(t, zt, core.LawZT02); l.Status != core.ZTPass || l.ResolvedScore() != 100 {
			t.Fatalf("%s ZT-02 penalized by non-violation finding: %+v", name, l)
		}
	}

	// 3. Duplicate findings (same Fingerprint) deduct only once; distinct CRITICAL ZT-01 deducts -25.
	fCrit := core.Finding{
		ID:          "cred-1",
		Fingerprint: "fp-cred-1",
		RuleID:      "secrets.credential_file",
		Module:      "module-2-secrets",
		Severity:    core.RiskCritical,
		Status:      core.StatusNew,
	}
	dups := []core.Finding{fCrit, fCrit}
	for name, zt := range zeroTrustBoth(core.NewEvalContext(hostFacts, nil, now), dups) {
		l := lawByID(t, zt, core.LawZT01)
		if l.ResolvedScore() != 75 || len(l.FindingIDs) != 1 {
			t.Fatalf("%s duplicate CRITICAL ZT-01 = (score=%d, ids=%v), want (75, 1 id)", name, l.ResolvedScore(), l.FindingIDs)
		}
	}
}
