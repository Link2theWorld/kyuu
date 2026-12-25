package containment

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// reuseController is a controller over the harness store, ledger, host channel and clock.
func reuseController(t *testing.T, h *enforceHarness, mode Mode, st EnforcementStore) *HotDeployController {
	t.Helper()
	ctrl, err := NewHotDeployController(HotDeployConfig{
		Mode: mode, AllowWAFModify: true, AllowFirewallHotDeploy: true, Enforcer: h.e,
		WAFGuard: BuildWAFGuardFromPolicy(DefaultPolicy(), nil, nil), Store: st, Ledger: h.ledger,
		DefaultTTL: time.Hour, ApprovalTTL: 24 * time.Hour, Clock: h.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ctrl
}

func blockRequest(src string, sev core.RiskLevel, reason string) FirewallHotDeployRequest {
	return FirewallHotDeployRequest{
		TargetID: "web-1", Kind: ActionBlockSource, Source: src, Severity: sev, Reason: reason, TTL: time.Hour,
	}
}

func openRecords(t *testing.T, st EnforcementStore) []core.EnforcementRecord {
	t.Helper()
	recs, err := st.ListEnforcementRecords(context.Background(), core.EnforcementFilter{
		Statuses: []core.EnforcementStatus{core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive},
	})
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func countLedger(t *testing.T, h *enforceHarness, action string) int {
	t.Helper()
	entries, err := h.ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if e.Action == action {
			n++
		}
	}
	return n
}

func TestHotDeployFirewallReusesTheOpenAction(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl := reuseController(t, h, ModeApproveOnly, h.store)

	first, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskHigh, "decoy password used"))
	if err != nil || first.Status != "queued_approval" || first.Reused {
		t.Fatalf("first: %+v %v", first, err)
	}
	before := openRecords(t, h.store)[0]

	h.now = h.now.Add(time.Minute)
	second, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskCritical, "same source scans"))
	if err != nil || second.Status != "queued_approval" || !second.Reused || second.ActionID != first.ActionID {
		t.Fatalf("second: %+v %v, want the pending action %s", second, err, first.ActionID)
	}
	open := openRecords(t, h.store)
	if len(open) != 1 {
		t.Fatalf("%d open actions for one block: %+v", len(open), open)
	}
	// As with findings, the open action keeps what the operator already sees.
	if got := open[0]; got.Severity != before.Severity || got.Reason != before.Reason || got.Summary != before.Summary || !got.ExpiresAt.Equal(*before.ExpiresAt) {
		t.Fatalf("the open action changed:\n%+v\n%+v", before, got)
	}
	if n := countLedger(t, h, LedgerEnforcementQueued); n != 1 {
		t.Fatalf("%d queued entries in the ledger", n)
	}

	if other, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.45", core.RiskHigh, "")); err != nil || other.Reused || other.ActionID == first.ActionID {
		t.Fatalf("another source: %+v %v", other, err)
	}

	// An approved action is in effect; nothing new waits for approval.
	if _, err := h.e.Approve(ctx, first.ActionID, "operator", "cli"); err != nil {
		t.Fatal(err)
	}
	active, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskHigh, ""))
	if err != nil || active.Status != "applied" || !active.Reused || active.ActionID != first.ActionID {
		t.Fatalf("active: %+v %v", active, err)
	}

	// Once it has ended, the block is proposed again.
	if _, err := h.e.Rollback(ctx, first.ActionID, "operator", ""); err != nil {
		t.Fatal(err)
	}
	again, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskHigh, ""))
	if err != nil || again.Reused || again.Status != "queued_approval" || again.ActionID == first.ActionID {
		t.Fatalf("after rollback: %+v %v", again, err)
	}
	h.now = h.now.Add(25 * time.Hour)
	expired, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskHigh, ""))
	if err != nil || expired.Reused || expired.ActionID == again.ActionID {
		t.Fatalf("after the approval window: %+v %v", expired, err)
	}
}

// Every ad-hoc egress block of a host has the same key, and one port can be limited at different rates.
func TestHotDeployFirewallKeepsDifferentRulesUnderOneKey(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl := reuseController(t, h, ModeApproveOnly, h.store)
	egress := func(domain string) FirewallHotDeployRequest {
		return FirewallHotDeployRequest{TargetID: "web-1", Kind: ActionBlockOOBEgress, Domains: []string{domain}, TTL: time.Hour}
	}
	limit := func(rate int) FirewallHotDeployRequest {
		return FirewallHotDeployRequest{TargetID: "web-1", Kind: ActionRateLimitPort, Port: 443, RatePerSec: rate, Burst: 40, TTL: time.Hour}
	}
	for _, pair := range [][2]FirewallHotDeployRequest{
		{egress("a.exfil.example.net"), egress("b.exfil.example.net")},
		{limit(20), limit(5)},
	} {
		var ids []string
		for _, req := range []FirewallHotDeployRequest{pair[0], pair[1], pair[0]} {
			res, err := ctrl.HotDeployFirewallRule(ctx, req)
			if err != nil || res.Status != "queued_approval" {
				t.Fatalf("%+v: %+v %v", req, res, err)
			}
			ids = append(ids, res.ActionID)
		}
		if ids[0] == ids[1] || ids[0] != ids[2] {
			t.Fatalf("%s: action ids %v, want the first twice and another one between", pair[0].Kind, ids)
		}
	}
}

func TestHotDeployAutoModeReusesOnlyForAutomaticDefense(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl := reuseController(t, h, ModeAuto, h.store)
	req := blockRequest("203.0.113.44", core.RiskHigh, "")
	req.Confirmed = true
	first, err := ctrl.HotDeployFirewallRule(ctx, req)
	if err != nil || first.Status != "applied" {
		t.Fatalf("first: %+v %v", first, err)
	}
	second, err := ctrl.HotDeployFirewallRule(ctx, req)
	if err != nil || second.Status != "applied" || !second.Reused || second.ActionID != first.ActionID {
		t.Fatalf("second: %+v %v", second, err)
	}
	if n := strings.Count(strings.Join(h.reqs, ","), "apply"); n != 1 {
		t.Fatalf("the host got the same block %d times: %v", n, h.reqs)
	}
	req.Actor, req.TTL = "cli:operator", 48*time.Hour
	person, err := ctrl.HotDeployFirewallRule(ctx, req)
	if err != nil || person.Status != "applied" || person.Reused {
		t.Fatalf("a person's own command: %+v %v", person, err)
	}
}

func TestDeployWAFRuleReusesTheOpenAction(t *testing.T) {
	ctx := context.Background()
	h := newApproveHarness(t, nil)
	deploy := func(edit func(*cloudflare.WAFRuleSpec)) WAFRuleDeployResult {
		t.Helper()
		spec := cloudflare.WAFRuleSpec{
			Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour,
			TargetID: "web-1", Name: "kyuu auto-defense: ai_pentest_agent (abnd_1)", AnomalyID: "abnd_1",
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.44"}},
		}
		if edit != nil {
			edit(&spec)
		}
		res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: spec})
		if err != nil {
			t.Fatalf("DeployWAFRule: %+v %v", res, err)
		}
		return res
	}
	first := deploy(nil)
	h.now = h.now.Add(time.Minute)
	second := deploy(func(s *cloudflare.WAFRuleSpec) {
		s.Name, s.AnomalyID, s.Action = "kyuu auto-defense: canary_intrusion (abnd_2)", "abnd_2", cloudflare.WAFActionBlock
	})
	if second.Status != "queued_approval" || !second.Reused || second.ActionID != first.ActionID || second.Action != cloudflare.WAFActionManagedChallenge {
		t.Fatalf("same expression: %+v, want the pending action %s", second, first.ActionID)
	}
	if n := len(openRecords(t, h.store)); n != 1 {
		t.Fatalf("%d open actions for one expression", n)
	}
	for name, edit := range map[string]func(*cloudflare.WAFRuleSpec){
		"other source": func(s *cloudflare.WAFRuleSpec) { s.Predicate.SourceIPs = []string{"203.0.113.45"} },
		"with a path":  func(s *cloudflare.WAFRuleSpec) { s.Predicate.PathPrefixes = []string{"/admin"} },
		"other target": func(s *cloudflare.WAFRuleSpec) { s.TargetID = "web-2" },
	} {
		if res := deploy(edit); res.Reused || res.ActionID == first.ActionID || res.Status != "queued_approval" {
			t.Fatalf("%s: %+v", name, res)
		}
	}

	if _, err := h.ctrl.ApproveWAFRule(ctx, first.ActionID, "operator", "cli"); err != nil {
		t.Fatal(err)
	}
	active := deploy(nil)
	if active.Status != "applied" || !active.Reused || active.ActionID != first.ActionID || active.RuleID == "" {
		t.Fatalf("active rule: %+v", active)
	}
	// An update names the rule it changes, so the active rule does not stand in for it.
	update := deploy(func(s *cloudflare.WAFRuleSpec) { s.RuleID, s.Action = active.RuleID, cloudflare.WAFActionBlock })
	if update.Reused || update.Status != "queued_approval" || update.ActionID == first.ActionID {
		t.Fatalf("update: %+v", update)
	}
}

// Two wakes for one attacker can run at the same time, and they share one controller.
func TestHotDeployConcurrentWakesQueueOneAction(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h.e.cfg.Store = st
	ctrl := reuseController(t, h, ModeApproveOnly, st)

	const wakes = 12
	fw, waf := make([]string, wakes), make([]string, wakes)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range wakes {
		wg.Go(func() {
			<-start
			if res, err := ctrl.HotDeployFirewallRule(ctx, blockRequest("203.0.113.44", core.RiskHigh, "")); err != nil {
				t.Error(err)
			} else {
				fw[i] = res.ActionID
			}
			res, err := ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
				Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionBlock, TargetID: "web-1", TTL: time.Hour,
				Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.44"}},
			}})
			if err != nil {
				t.Error(err)
			} else {
				waf[i] = res.ActionID
			}
		})
	}
	close(start)
	wg.Wait()
	for i := range wakes {
		if fw[i] != fw[0] || waf[i] != waf[0] {
			t.Fatalf("the wakes got different actions: firewall %v, waf %v", fw, waf)
		}
	}
	if open := openRecords(t, st); len(open) != 2 {
		t.Fatalf("%d open actions, want one firewall block and one WAF rule", len(open))
	}
}

// What a person undid or refused does not come back with the next line of a log.
func TestAttackWhileAPersonUndoesTheBlock(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl, req := reuseController(t, h, ModeAuto, h.store), blockRequest("203.0.113.44", core.RiskHigh, "")
	req.Confirmed = true
	first, err := ctrl.HotDeployFirewallRule(ctx, req)
	if err != nil || first.Status != "applied" {
		t.Fatalf("%+v %v", first, err)
	}
	var again FirewallHotDeployResult
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceRollback: func() { again, err = ctrl.HotDeployFirewallRule(ctx, req) }}
	if _, uerr := h.e.Rollback(ctx, first.ActionID, "web:operator", ""); uerr != nil || err != nil {
		t.Fatal(uerr, err)
	}
	if rec := h.get(again.ActionID); again.Status != "queued_approval" || rec.Reason != string(core.AskUndoneBefore) || h.blocks("web-1", "203.0.113.44") {
		t.Fatalf("%+v\n%+v", again, rec)
	}
}

func TestAutomaticDefenceKeepsToTheDecisionOfAPerson(t *testing.T) {
	ctx := context.Background()
	type side struct {
		again    func() (status, id, why string) // KYUU sees the same attack again
		undo     func(id string) error
		deny     func(id string) error
		inEffect func() bool
		later    func(time.Duration)
		store    *memEnforcementStore
	}
	sides := map[string]func(t *testing.T) side{
		"firewall": func(t *testing.T) side {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			ctrl := reuseController(t, h, ModeAuto, h.store)
			req := blockRequest("203.0.113.44", core.RiskHigh, "")
			req.Confirmed = true
			return side{
				store: h.store,
				again: func() (string, string, string) {
					res, err := ctrl.HotDeployFirewallRule(ctx, req)
					if err != nil {
						t.Fatal(err)
					}
					return res.Status, res.ActionID, res.RefusalReason + res.Summary
				},
				undo:     func(id string) error { _, err := h.e.Rollback(ctx, id, "web:operator", ""); return err },
				deny:     func(id string) error { _, err := h.e.Reject(ctx, id, "web:operator", "web"); return err },
				inEffect: func() bool { return h.blocks("web-1", "203.0.113.44") },
				later:    func(d time.Duration) { h.now = h.now.Add(d); h.minute() },
			}
		},
		"cloudflare": func(t *testing.T) side {
			h, e, _ := ownWAFHarness(t, nil)
			return side{
				store: h.store.memEnforcementStore,
				again: func() (string, string, string) {
					res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
						Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour,
						Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.44"}}, Reason: "scans for backups",
					}, Confirmed: true})
					if err != nil {
						t.Fatal(err)
					}
					return res.Status, res.ActionID, res.RefusalReason + res.Summary
				},
				undo:     func(id string) error { _, err := h.ctrl.RollbackAction(ctx, id, "web:operator", ""); return err },
				deny:     func(id string) error { _, err := e.Reject(ctx, id, "web:operator", "web"); return err },
				inEffect: func() bool { return len(h.zone.live()) > 0 },
				later: func(d time.Duration) {
					h.now = h.now.Add(d)
					if _, err := e.ExpireDue(ctx); err != nil {
						t.Fatal(err)
					}
				},
			}
		},
	}
	for name, open := range sides {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			status, id, _ := s.again()
			if status != "applied" || !s.inEffect() {
				t.Fatalf("first time: %s", status)
			}
			if err := s.undo(id); err != nil || s.inEffect() {
				t.Fatal(err)
			}
			s.later(time.Minute)
			status, asked, why := s.again()
			if status != "queued_approval" || s.inEffect() {
				t.Fatalf("a minute after a person undid it: %s %s", status, why)
			}
			if rec, err := s.store.GetEnforcementRecord(ctx, asked); err != nil || rec.Reason != "undone_before" {
				t.Fatalf("the request does not say why it asks: %q %v", rec.Reason, err)
			}
			if err := s.deny(asked); err != nil {
				t.Fatal(err)
			}
			s.later(time.Minute)
			if status, _, why := s.again(); status != "refused" || s.inEffect() || !strings.Contains(why, "web:operator") {
				t.Fatalf("a minute after a person refused it: %s %s", status, why)
			}
			s.later(MaxBlockTTL)
			if status, _, why := s.again(); status != "applied" || !s.inEffect() {
				t.Fatalf("after the quiet time: %s %s", status, why)
			}
		})
	}
}

// The configuration changed while the request waited, so another rule waits now. It asks for the same reason.
func TestRequeuedRuleSaysWhyItAsks(t *testing.T) {
	ctx := context.Background()
	h, _, _ := ownWAFHarness(t, func(c *HotDeployConfig) {
		c.RecheckWAF = func(_ context.Context, _ core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
			spec.TTL /= 2
			return spec, nil
		}
	})
	deploy := func() WAFRuleDeployResult {
		res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
			Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour,
			Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.44"}},
		}, Confirmed: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if _, err := h.ctrl.RollbackAction(ctx, deploy().ActionID, "web:operator", ""); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Minute)
	res, err := h.ctrl.ApproveWAFRule(ctx, deploy().ActionID, "cli:operator", "cli")
	if !errors.Is(err, ErrWAFRuleRequeued) || res.Requeued == nil || res.Requeued.Reason != "undone_before" {
		t.Fatalf("%+v %v", res.Requeued, err)
	}
}
