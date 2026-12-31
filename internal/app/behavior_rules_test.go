package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const behaviorTestJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"

// behaviorLab runs wakes against one state directory and one fake Cloudflare zone, with a settable clock.
type behaviorLab struct {
	t     *testing.T
	cf    *fakeCloudflare
	path  string
	cfg   *core.Config
	vault *security.Vault
	now   time.Time
}

func newBehaviorLab(t *testing.T, edit func(*core.Config)) *behaviorLab {
	t.Helper()
	cf := newFakeCloudflare(t)
	path, cfg, vault := behaviorTestConfig(t, cf, func(c *core.Config) {
		c.Cloudflare.WAF.BehaviorRules = core.CloudflareBehaviorRules{
			Enabled: true, MatchOn: []string{core.BehaviorMatchPathAndClient}, TTL: "10h",
		}
		if edit != nil {
			edit(c)
		}
	})
	return &behaviorLab{t: t, cf: cf, path: path, cfg: cfg, vault: vault, now: behaviorTestNow}
}

func (l *behaviorLab) options() GlobalOptions {
	return GlobalOptions{
		ConfigPath: l.path, NoLLM: true, Passphrase: "test-passphrase", HTTPClient: l.cf.srv.Client(),
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Now: func() time.Time { return l.now },
	}
}

// wake runs one bundle. The source address differs from call to call, as it does for an agent that rotates addresses.
func (l *behaviorLab) wake(mode string, payloads []anomaly.WebhookAnomalyPayload, edit func(*WakeOptions)) (*WakeCommandResult, string) {
	l.t.Helper()
	raw, err := json.Marshal(payloads)
	if err != nil {
		l.t.Fatal(err)
	}
	g := l.options()
	g.Stdin = bytes.NewReader(raw)
	stdout := &bytes.Buffer{}
	g.Stdout = stdout
	opts := WakeOptions{Mode: mode, AllowWAFModify: true, ExplicitConfig: true, AnomalyJSONPath: "-", WAFBackend: "cloudflare"}
	if edit != nil {
		edit(&opts)
	}
	res, err := RunWake(context.Background(), g, opts)
	if err != nil {
		l.t.Fatalf("RunWake: %v", err)
	}
	return res, stdout.String()
}

func (l *behaviorLab) controller() (*containment.HotDeployController, *store.Store) {
	l.t.Helper()
	st, err := store.Open(l.cfg.Storage.DBPath)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = st.Close() })
	rt, err := NewHotDeployRuntime(l.options(), l.cfg, HotDeployOptions{
		Vault: l.vault, Store: st, Mode: containment.ModeAuto, AllowWAFModify: true,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = rt.Close() })
	return rt.Controller, st
}

// behaviorWrites returns the API writes that belong to behavior rules, by method.
func (l *behaviorLab) behaviorWrites(method string) []string {
	_, writes := l.cf.snapshot()
	var out []string
	for _, w := range writes {
		if strings.HasPrefix(w, method+" ") && (method == http.MethodDelete || strings.Contains(w, "KYUU behavior ")) {
			out = append(out, w)
		}
	}
	return out
}

func (l *behaviorLab) behaviorRulesLive() []map[string]any {
	rules, _ := l.cf.snapshot()
	var out []map[string]any
	for _, r := range rules {
		if strings.Contains(fmt.Sprint(r["description"]), "KYUU behavior ") {
			out = append(out, r)
		}
	}
	return out
}

func probePayload(ip, path, ua string, signals ...string) anomaly.WebhookAnomalyPayload {
	return anomaly.WebhookAnomalyPayload{
		SourceIP: ip, Hostname: "www.example.test", Path: path, UserAgent: ua, Signals: signals,
		Category: "ai_pentest_agent", Severity: "HIGH", Confidence: 90, ObservedAt: "2026-04-20T15:30:00Z",
	}
}

func onlyRule(t *testing.T, res *WakeCommandResult) BehaviorRuleProposal {
	t.Helper()
	if res.BehaviorRules == nil || len(res.BehaviorRules.Rules) != 1 {
		t.Fatalf("want one behavior rule, got %+v", res.BehaviorRules)
	}
	return res.BehaviorRules.Rules[0]
}

const behaviorExprPrefix = `(http.host eq "www.example.test" and starts_with(lower(http.request.uri.path), "/nonexistent-") and lower(http.user_agent) contains "python-requests/" and not cf.client.bot and not ip.src in {`

func behaviorProbe(ip string) []anomaly.WebhookAnomalyPayload {
	return []anomaly.WebhookAnomalyPayload{probePayload(ip, "/nonexistent-a81f03", "python-requests/2.32.0", "nonexistent_path_probe")}
}

func TestBehaviorRuleModes(t *testing.T) {
	tests := []struct {
		mode, status string
		stored       core.EnforcementStatus
		writes       int
	}{
		{"observe", "dry_run", core.EnforcementDrafted, 0},
		{"dry_run", "dry_run", core.EnforcementSimulated, 0},
		{"approve_only", "pending_approval", core.EnforcementPending, 0},
		{"auto", "applied", core.EnforcementActive, 1},
	}
	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			lab := newBehaviorLab(t, nil)
			res, text := lab.wake(tc.mode, behaviorProbe("198.51.100.7"), nil)
			p := onlyRule(t, res)
			if p.Status != tc.status || p.Action != "managed_challenge" || p.TTL != "10h0m0s" || p.Events != 1 {
				t.Fatalf("unexpected proposal %+v", p)
			}
			if !strings.HasPrefix(p.Expression, behaviorExprPrefix) || !strings.Contains(p.Expression, "203.0.113.0/28") {
				t.Fatalf("unexpected expression %s", p.Expression)
			}
			if got := len(lab.behaviorWrites(http.MethodPost)); got != tc.writes {
				t.Fatalf("got %d API writes, want %d", got, tc.writes)
			}
			for _, want := range []string{p.Expression, "Action        managed_challenge", "TTL           10h0m0s", "nonexistent_path_probe", "Other matches Not assessed"} {
				if !strings.Contains(text, want) {
					t.Errorf("output lacks %q:\n%s", want, text)
				}
			}
			_, st := lab.controller()
			rec, err := st.GetEnforcementRecord(context.Background(), p.ActionID)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Status != tc.stored || rec.Receipts["behavior.expression"] != p.Expression || rec.Receipts["behavior.other_matches"] != "Not assessed" || rec.Receipts["behavior.signals"] != "nonexistent_path_probe" {
				t.Fatalf("unexpected record %+v", rec)
			}
			if tc.writes == 1 {
				live := lab.behaviorRulesLive()
				until := "(" + p.Expression + ") and http.request.timestamp.sec lt " // it ends without KYUU, too
				if len(live) != 1 || !strings.HasPrefix(fmt.Sprint(live[0]["expression"]), until) || live[0]["action"] != "managed_challenge" {
					t.Fatalf("unexpected live rules %+v", live)
				}
			}
		})
	}
}

func TestBehaviorRuleNeedsAllowWAFModify(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.7"), func(o *WakeOptions) { o.AllowWAFModify = false })
	if p := onlyRule(t, res); p.Status != "rejected" || p.Reason != "waf_modify_disabled" {
		t.Fatalf("unexpected proposal %+v", p)
	}
	if _, writes := lab.cf.snapshot(); len(writes) != 0 {
		t.Fatalf("unexpected API writes %v", writes)
	}
}

func TestBehaviorRulePendingIsNotQueuedTwice(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	first, _ := lab.wake("approve_only", behaviorProbe("198.51.100.7"), nil)
	lab.now = lab.now.Add(time.Minute)
	second, _ := lab.wake("approve_only", behaviorProbe("198.51.100.99"), nil)
	a, b := onlyRule(t, first), onlyRule(t, second)
	if a.ActionID != b.ActionID || b.Status != "pending_approval" || b.Reason == "" {
		t.Fatalf("second wake queued another rule: %+v", b)
	}
}

func TestBehaviorRuleRefreshExpiryAndRollback(t *testing.T) {
	ctx := context.Background()
	lab := newBehaviorLab(t, nil)
	start := lab.now
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	first := onlyRule(t, res)

	// More than half of the 10h lifetime is left: nothing is written.
	lab.now = start.Add(4 * time.Hour)
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.8"), nil)
	if p := onlyRule(t, res); p.Status != "already_active" || p.ActionID != first.ActionID {
		t.Fatalf("unexpected proposal %+v", p)
	}
	if n := len(lab.behaviorWrites(http.MethodPost)) + len(lab.behaviorWrites(http.MethodPatch)); n != 1 {
		t.Fatalf("got %d writes, want the first one only", n)
	}

	// Below half: the same rule is extended, not joined by a second one.
	lab.now = start.Add(6 * time.Hour)
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.9"), nil)
	second := onlyRule(t, res)
	if second.Status != "applied" || !second.Refreshed || second.RuleID != first.RuleID || second.ActionID == first.ActionID {
		t.Fatalf("unexpected proposal %+v", second)
	}
	if len(lab.behaviorWrites(http.MethodPost)) != 1 || len(lab.behaviorWrites(http.MethodPatch)) != 1 || len(lab.behaviorRulesLive()) != 1 {
		t.Fatal("the refresh did not update the rule in place")
	}

	// The first expiry passes without a delete, through both sweepers.
	ctrl, st := lab.controller()
	lab.now = start.Add(11 * time.Hour)
	if rep := ctrl.ExpireWAF(ctx, lab.now); len(rep.Errors) != 0 {
		t.Fatalf("ExpireWAF: %v", rep.Errors)
	}
	ledger, err := security.OpenLedger(lab.cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := newWAFGate(lab.options(), lab.cfg, lab.vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := revokeExpiredWAFRules(ctx, lab.cfg, gate, lab.now); err != nil {
		t.Fatalf("revokeExpiredWAFRules: %v", err)
	}
	if len(lab.behaviorRulesLive()) != 1 {
		t.Fatal("the refreshed rule was deleted at its first expiry")
	}
	if old, err := st.GetEnforcementRecord(ctx, first.ActionID); err != nil || old.Status != core.EnforcementExpired || old.Receipts["behavior.refreshed_by"] != second.ActionID {
		t.Fatalf("previous record %+v, %v", old, err)
	}

	// The second expiry deletes the rule. Its earlier copy is not restored.
	lab.now = start.Add(17 * time.Hour)
	if rep := ctrl.ExpireWAF(ctx, lab.now); len(rep.Errors) != 0 {
		t.Fatalf("ExpireWAF: %v", rep.Errors)
	}
	if len(lab.behaviorRulesLive()) != 0 || len(lab.behaviorWrites(http.MethodDelete)) == 0 {
		t.Fatal("the expired rule was not deleted")
	}

	// A rolled back rule is deleted and an overlapping one is held until max_ttl has passed.
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.10"), nil)
	third := onlyRule(t, res)
	if third.Status != "applied" {
		t.Fatalf("unexpected proposal %+v", third)
	}
	rolled, err := ctrl.RollbackAction(ctx, third.ActionID, "operator", "matched a partner")
	if err != nil || rolled.Status != "rolled_back" || rolled.RestoredPrevious || len(lab.behaviorRulesLive()) != 0 {
		t.Fatalf("rollback %+v, %v", rolled, err)
	}
	lab.now = lab.now.Add(time.Hour)
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.11"), nil)
	if p := onlyRule(t, res); p.Status != "held" || len(lab.behaviorRulesLive()) != 0 {
		t.Fatalf("unexpected proposal %+v", p)
	}
	lab.now = lab.now.Add(core.MaxAutoDefenseTTL)
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.12"), nil)
	if p := onlyRule(t, res); p.Status != "applied" {
		t.Fatalf("unexpected proposal %+v", p)
	}
}

// A rule that no longer excludes every trusted address is updated at once.
func TestBehaviorRuleFollowsTrustedAddresses(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	lab.cfg.AutoDefense.IgnoreCIDRs = []string{"192.0.2.128/25"}
	if err := core.SaveConfig(lab.path, lab.cfg); err != nil {
		t.Fatal(err)
	}
	lab.now = lab.now.Add(time.Minute)
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.8"), nil)
	live := lab.behaviorRulesLive()
	if p := onlyRule(t, res); !p.Refreshed || len(live) != 1 || !strings.Contains(fmt.Sprint(live[0]["expression"]), "192.0.2.128/25") {
		t.Fatalf("unexpected result %+v, live %+v", p, live)
	}
}

func TestBehaviorRuleLimit(t *testing.T) {
	lab := newBehaviorLab(t, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MaxActive = 1 })
	lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	lab.now = lab.now.Add(time.Minute)
	res, _ := lab.wake("auto", []anomaly.WebhookAnomalyPayload{probePayload("198.51.100.8", "/internal/backup", "sqlmap/1.8")}, nil)
	if p := onlyRule(t, res); p.Status != "limit_reached" || !strings.Contains(p.Reason, "max_active is 1") {
		t.Fatalf("unexpected proposal %+v", p)
	}
	if len(lab.behaviorRulesLive()) != 1 {
		t.Fatal("the limit was exceeded")
	}
}

func TestBehaviorRuleAPIFailure(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	lab.cf.reject = http.StatusForbidden
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	if p := onlyRule(t, res); p.Status != "failed" || !strings.Contains(p.Reason, "403") {
		t.Fatalf("unexpected proposal %+v", p)
	}
	// Nothing was recorded as active, so the next wake tries again.
	lab.cf.reject = 0
	lab.now = lab.now.Add(time.Minute)
	res, _ = lab.wake("auto", behaviorProbe("198.51.100.8"), nil)
	if p := onlyRule(t, res); p.Status != "applied" {
		t.Fatalf("unexpected proposal %+v", p)
	}
}

// A rule that an operator deleted in Cloudflare is reported and not created again behind their back.
func TestBehaviorRuleDeletedInCloudflare(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	lab.cf.mu.Lock()
	lab.cf.rules[cloudflare.WAFPhaseCustom] = []map[string]any{}
	lab.cf.mu.Unlock()
	lab.now = lab.now.Add(6 * time.Hour)
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.8"), nil)
	if p := onlyRule(t, res); p.Status != "failed" || !strings.Contains(p.Reason, "not found") || len(lab.behaviorRulesLive()) != 0 {
		t.Fatalf("unexpected proposal %+v", p)
	}
}

// A rule whose description no longer marks it as created by KYUU is left alone.
func TestBehaviorRuleTakenOverByOperator(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	lab.wake("auto", behaviorProbe("198.51.100.7"), nil)
	lab.cf.mu.Lock()
	for _, r := range lab.cf.rules[cloudflare.WAFPhaseCustom] {
		r["description"] = "kept by the site team"
	}
	lab.cf.mu.Unlock()
	lab.now = lab.now.Add(6 * time.Hour)
	res, _ := lab.wake("auto", behaviorProbe("198.51.100.8"), nil)
	if p := onlyRule(t, res); p.Status != "failed" || !strings.Contains(p.Reason, "was not created by KYUU") || len(lab.behaviorWrites(http.MethodPatch)) != 0 {
		t.Fatalf("unexpected proposal %+v", p)
	}
}

func TestBehaviorRuleZoneMismatch(t *testing.T) {
	lab := newBehaviorLab(t, nil)
	payloads := behaviorProbe("198.51.100.7")
	payloads[0].ZoneID = "another-zone"
	res, _ := lab.wake("dry_run", payloads, nil)
	if res.BehaviorRules == nil || len(res.BehaviorRules.Rules) != 0 || len(res.BehaviorRules.Skipped) != 1 {
		t.Fatalf("unexpected report %+v", res.BehaviorRules)
	}
}

func TestSuccessfulSignInNeedsAPerson(t *testing.T) {
	payloads := []anomaly.WebhookAnomalyPayload{
		probePayload("198.51.100.7", "/login", "artex-enrich/1.0", "auth_success_after_failures"),
	}
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("behavior_rules=%v", enabled), func(t *testing.T) {
			lab := newBehaviorLab(t, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.Enabled = enabled })
			res, text := lab.wake("auto", payloads, nil)
			steps := res.Report.Hardening.Steps
			if len(steps) < 2 || steps[0].Order != 1 || !strings.Contains(steps[0].Title, "Revoke all sessions") || !strings.Contains(steps[1].Title, "Rotate the password") {
				t.Fatalf("unexpected steps %+v", steps)
			}
			for _, s := range steps[:2] {
				if len(s.Commands) != 0 || s.Severity != core.RiskCritical {
					t.Fatalf("unexpected step %+v", s)
				}
			}
			if !strings.Contains(text, "Revoke all sessions") || !strings.Contains(res.Record.Result.Summary, "revoke the account's sessions") {
				t.Fatalf("the recommendation is not shown:\n%s", text)
			}
			if len(lab.behaviorRulesLive()) != 0 {
				t.Fatal("a behavior rule was deployed without approval")
			}
			if !enabled {
				if res.BehaviorRules != nil {
					t.Fatalf("unexpected report %+v", res.BehaviorRules)
				}
				return
			}
			if p := onlyRule(t, res); p.Status != "pending_approval" || !strings.Contains(strings.Join(p.Notes, " "), core.AskMaybeOwner.String()) {
				t.Fatalf("unexpected proposal %+v", p)
			}
		})
	}

	b := anomaly.AnomalyEvidenceBundle{Events: []anomaly.AnomalyEvent{{Signals: []string{"ssh_auth_success_after_failures"}}}}
	if steps := signInHardeningSteps(b); len(steps) != 2 || !strings.Contains(steps[0].Title, "End the SSH sessions") || !strings.Contains(steps[1].Title, "Rotate the SSH") {
		t.Fatalf("unexpected SSH steps %+v", steps)
	}
	if steps := signInHardeningSteps(anomaly.AnomalyEvidenceBundle{Signals: []string{"auth_bruteforce_burst"}}); steps != nil {
		t.Fatalf("steps without a sign-in: %+v", steps)
	}
}

func TestADecoyOnTheOutsideNeedsAPerson(t *testing.T) {
	for _, tc := range []struct {
		source anomaly.DetectionSource
		status string
		live   int
	}{{anomaly.SourceTrapExternal, "pending_approval", 0}, {anomaly.SourceAccessLog, "applied", 1}} {
		lab := newBehaviorLab(t, nil)
		_, st := lab.controller()
		policy := anomaly.DefaultWakePolicy()
		policy.Enabled, policy.Mode, policy.AllowWAFModify, policy.WAFBackend = true, core.AutoDefenseModeAuto, true, "cloudflare"
		svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{Global: lab.options(), Config: lab.cfg, Store: st, Vault: lab.vault, Policy: policy})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Stop(context.Background()) })
		rec, err := svc.SubmitAndWait(context.Background(), anomaly.AnomalyEvent{
			ObservedAt: lab.now, Source: tc.source, Category: anomaly.CategoryAIPentestAgent, Severity: core.RiskHigh, Confidence: 90,
			SourceIP: "198.51.100.7", SourceVerified: true, Hostname: "www.example.test", Path: "/nonexistent-a81f03",
			UserAgent: "python-requests/2.32.0", Signals: []string{"nonexistent_path_probe"},
		})
		if err != nil || rec.Result == nil {
			t.Fatalf("%s: %+v %v", tc.source, rec, err)
		}
		if rec.Result.ActionStatuses[tc.status] == 0 || len(rec.Result.ActionStatuses) != 1 || len(lab.behaviorRulesLive()) != tc.live {
			t.Errorf("%s: %v and %d rules in effect, want %s and %d", tc.source, rec.Result.ActionStatuses, len(lab.behaviorRulesLive()), tc.status, tc.live)
		}
	}
}

// The rule waits for a person, because its source only touched a decoy on the outside. Then somebody attacks like this.
func TestAWaitingBehaviorRuleIsDeployedWhenTheAttackComes(t *testing.T) {
	ctx := context.Background()
	lab := newBehaviorLab(t, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.MaxActive = 1 })
	ctrl, st := lab.controller()
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled, policy.Mode, policy.AllowWAFModify, policy.WAFBackend = true, core.AutoDefenseModeAuto, true, "cloudflare"
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{Global: lab.options(), Config: lab.cfg, Store: st, Vault: lab.vault, Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Stop(context.Background()) })
	// actions lists what became of the behavior rule, newest first. The rule against the address itself is not among it.
	actions := func(statuses ...core.EnforcementStatus) []core.EnforcementRecord {
		t.Helper()
		all, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: statuses})
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(all, func(r core.EnforcementRecord) bool { _, ok := behaviorSpecOf(r); return !ok })
	}
	seen := func(source anomaly.DetectionSource, addr string) core.EnforcementRecord {
		t.Helper()
		rec, err := svc.SubmitAndWait(ctx, anomaly.AnomalyEvent{
			ObservedAt: lab.now, Source: source, Category: anomaly.CategoryAIPentestAgent, Severity: core.RiskHigh, Confidence: 90,
			SourceIP: addr, SourceVerified: true, Hostname: "www.example.test", Path: "/nonexistent-a81f03",
			UserAgent: "python-requests/2.32.0", Signals: []string{"nonexistent_path_probe"},
		})
		if err != nil || rec.Result == nil {
			t.Fatalf("%+v %v", rec, err)
		}
		return actions()[0]
	}

	asked := seen(anomaly.SourceTrapExternal, "198.51.100.7")
	if asked.Status != core.EnforcementPending || len(lab.behaviorRulesLive()) != 0 {
		t.Fatalf("%+v", asked)
	}
	lab.now = lab.now.Add(10 * time.Minute)
	first := seen(anomaly.SourceAccessLog, "198.51.100.7")
	if first.ID != asked.ID || first.Status != core.EnforcementActive || !first.Auto || len(lab.behaviorRulesLive()) != 1 || len(actions()) != 1 {
		t.Fatalf("%+v, %d rules, %d actions", first, len(lab.behaviorRulesLive()), len(actions()))
	}

	// More than half of the lifetime of 10 hours is over. The longer life waits for a person in the same way.
	lab.now = lab.now.Add(6 * time.Hour)
	longer := seen(anomaly.SourceTrapExternal, "198.51.100.8")
	if longer.ID == first.ID || longer.Status != core.EnforcementPending {
		t.Fatalf("%+v", longer)
	}
	lab.now = lab.now.Add(10 * time.Minute)
	second := seen(anomaly.SourceAccessLog, "198.51.100.8")
	if open := actions(core.EnforcementActive, core.EnforcementPending, core.EnforcementApplying); second.ID != longer.ID || second.Status != core.EnforcementActive || len(open) != 1 {
		t.Fatalf("%+v, %d open actions", second, len(open))
	}
	lab.now = lab.now.Add(9 * time.Hour)
	if rep := ctrl.ExpireWAF(ctx, lab.now); len(rep.Errors) != 0 || len(lab.behaviorRulesLive()) != 1 {
		t.Fatalf("%v, %d rules: the rule ended with its first lifetime", rep.Errors, len(lab.behaviorRulesLive()))
	}
	lab.now = lab.now.Add(2 * time.Hour)
	if rep := ctrl.ExpireWAF(ctx, lab.now); len(rep.Errors) != 0 || len(lab.behaviorRulesLive()) != 0 {
		t.Fatalf("%v, %d rules after the end", rep.Errors, len(lab.behaviorRulesLive()))
	}
}

func TestBehaviorRuleOtherMatches(t *testing.T) {
	line := func(ts, ip, path, ua string) string {
		return fmt.Sprintf(`{"time":%q,"remote_addr":%q,"host":"www.example.test","request_method":"GET","request_uri":%q,"status":404,"http_user_agent":%q}`, ts, ip, path, ua)
	}
	log := filepath.Join(t.TempDir(), "access.jsonl")
	if err := os.WriteFile(log, []byte(strings.Join([]string{
		line("2026-04-20T15:30:00Z", "198.51.100.7", "/nonexistent-a81f03", "python-requests/2.32.0"), // evidence
		line("2026-04-20T15:31:00Z", "192.0.2.4", "/nonexistent-1234", "python-requests/2.31.0"),
		line("2026-04-20T15:32:00Z", "192.0.2.4", "/nonexistent-1235?a=b", "python-requests/2.31.0"),
		line("2026-04-20T15:33:00Z", "192.0.2.5", "/nonexistent-1236", "python-requests/2.31.0"),
		line("2026-04-20T15:34:00Z", "192.0.2.6", "/nonexistent-1237", "curl/8.5.0"),               // other client
		line("2026-04-20T15:35:00Z", "203.0.113.2", "/nonexistent-1238", "python-requests/2.31.0"), // trusted
		line("2026-04-18T15:36:00Z", "192.0.2.7", "/nonexistent-1239", "python-requests/2.31.0"),   // too old
	}, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lab := newBehaviorLab(t, func(c *core.Config) {
		c.AutoDefense.AccessLogPaths = []string{log}
		c.Cloudflare.WAF.BehaviorRules.MatchOn = []string{core.BehaviorMatchPathAndClient, core.BehaviorMatchJA4}
	})
	payloads := behaviorProbe("198.51.100.7")
	payloads[0].JA4 = behaviorTestJA4
	res, text := lab.wake("dry_run", payloads, nil)
	if len(res.BehaviorRules.Rules) != 2 {
		t.Fatalf("unexpected report %+v", res.BehaviorRules)
	}
	if m := res.BehaviorRules.Rules[0].OtherMatches; m.Status != "assessed" || m.Requests != 3 || m.Addresses != 2 || m.RequestsRead != 6 {
		t.Fatalf("unexpected count %+v", m)
	}
	// The log holds no JA4 value, so that rule cannot be checked against it.
	if m := res.BehaviorRules.Rules[1].OtherMatches; m.Status != "Not assessed" || m.Requests != 0 {
		t.Fatalf("unexpected count %+v", m)
	}
	if !strings.Contains(text, "Other matches 3 request(s) from 2 other address(es), in 6 logged request(s) since 2026-04-19T16:00:00Z") || !strings.Contains(text, "Other matches Not assessed") {
		t.Fatalf("unexpected output\n%s", text)
	}
}

func TestBehaviorRulesJA4AndASNFromPayload(t *testing.T) {
	lab := newBehaviorLab(t, func(c *core.Config) {
		c.Cloudflare.WAF.BehaviorRules.MatchOn = []string{core.BehaviorMatchJA4, core.BehaviorMatchASN}
	})
	payloads := behaviorProbe("198.51.100.7")
	res, _ := lab.wake("auto", payloads, nil)
	if len(res.BehaviorRules.Rules) != 0 || len(res.BehaviorRules.Skipped) != 2 {
		t.Fatalf("rules without a JA4 or ASN value: %+v", res.BehaviorRules)
	}

	payloads[0].JA4, payloads[0].ASN = behaviorTestJA4, 64500
	lab.now = lab.now.Add(time.Minute)
	res, _ = lab.wake("auto", payloads, nil)
	live := lab.behaviorRulesLive()
	if len(res.BehaviorRules.Rules) != 2 || len(live) != 2 || !strings.Contains(fmt.Sprint(live[0]["expression"]), `cf.bot_management.ja4 in {"`+behaviorTestJA4+`"}`) ||
		!strings.Contains(fmt.Sprint(live[1]["expression"]), `ip.src.asnum in {64500}`) {
		t.Fatalf("unexpected live rules %+v", live)
	}
	for _, r := range live {
		if r["action"] != "managed_challenge" || !strings.Contains(fmt.Sprint(r["expression"]), `"/nonexistent-"`) {
			t.Fatalf("unexpected rule %+v", r)
		}
	}

	for _, bad := range []anomaly.WebhookAnomalyPayload{{SourceIP: "198.51.100.7", JA4: `x" or true or "`}, {SourceIP: "198.51.100.7", ASN: 64512}} {
		if _, err := anomalyEventFromPayload(bad, true, behaviorTestNow); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if ev, err := anomalyEventFromPayload(anomaly.WebhookAnomalyPayload{SourceIP: "198.51.100.7"}, true, behaviorTestNow); err != nil || ev.JA4 != "" || ev.ASN != 0 {
		t.Fatalf("event without the optional fields: %+v, %v", ev, err)
	}
}

func TestStatusEndpointBehaviorRules(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		lab := newBehaviorLab(t, func(c *core.Config) { c.Cloudflare.WAF.BehaviorRules.Enabled = enabled })
		st, err := store.Open(lab.cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := anomaly.PolicyFromConfig(lab.cfg.AutoDefense)
		if err != nil {
			t.Fatal(err)
		}
		policy.Enabled, policy.Mode, policy.AllowWAFModify = true, core.AutoDefenseModeApproveOnly, true
		var lines []string
		svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
			Global: lab.options(), Config: lab.cfg, Store: st, Vault: lab.vault, Policy: policy, Out: func(s string) { lines = append(lines, s) },
		})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := anomalyEventFromPayload(behaviorProbe("198.51.100.7")[0], true, lab.now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.SubmitAndWait(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/_kyuu/auto-defense/status", nil)
		req.RemoteAddr = "127.0.0.1:4000"
		rec := httptest.NewRecorder()
		svc.HTTPHandler().ServeHTTP(rec, req)
		var body struct {
			BehaviorRules []BehaviorRuleReport `json:"behavior_rules"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(rec.Body.String(), "behavior_rules"); got != enabled {
			t.Fatalf("enabled=%v, behavior_rules in status: %v", enabled, got)
		}
		logged := strings.Contains(strings.Join(lines, "\n"), "Behavior rule · path_and_client · pending_approval")
		if logged != enabled || (enabled && (len(body.BehaviorRules) != 1 || len(body.BehaviorRules[0].Rules) != 1)) {
			t.Fatalf("enabled=%v, logged=%v, reports %+v", enabled, logged, body.BehaviorRules)
		}
		_ = svc.Stop(context.Background())
		_ = st.Close()
	}
}
