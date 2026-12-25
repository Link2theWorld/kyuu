package containment

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestWrongActionsAreCounted(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl := reuseController(t, h, ModeAuto, h.store)
	block := func(addr, actor string) string {
		t.Helper()
		req := blockRequest(addr, core.RiskHigh, "")
		req.Confirmed, req.Actor = true, actor
		res, err := ctrl.HotDeployFirewallRule(ctx, req)
		if err != nil || res.Status != "applied" {
			t.Fatalf("%s: %+v %v", addr, res, err)
		}
		return res.ActionID
	}
	undo := func(id, reason string) {
		t.Helper()
		if _, err := h.e.Rollback(ctx, id, "web:operator", reason); err != nil {
			t.Fatal(err)
		}
	}
	counted := func(taken, wrong int) {
		t.Helper()
		if rep, err := h.e.Status(ctx); err != nil || rep.Auto != taken || rep.AutoWrong != wrong {
			t.Fatalf("%d actions, %d wrong, want %d and %d (%v)", rep.Auto, rep.AutoWrong, taken, wrong, err)
		}
	}
	counted(0, 0)
	mistake := block("203.0.113.41", "")
	undo(mistake, core.EndedMistake)
	undo(block("203.0.113.42", ""), "")
	block("203.0.113.43", "")
	counted(3, 1)
	if rec := h.get(mistake); rec.Ended != core.EndedMistake || rec.Reason != "attack_seen" {
		t.Fatalf("%+v", rec)
	}

	// KYUU finds out by itself that it blocked the owner.
	h.used("203.0.113.43")
	h.minute()
	counted(3, 2)

	// What a person did is no mistake of KYUU.
	byHand := block("203.0.113.44", "web:operator")
	undo(byHand, core.EndedMistake)
	counted(3, 2)
	if rec := h.get(byHand); rec.Reason != "by_hand" {
		t.Fatalf("%+v", rec)
	}

	h.now = h.now.Add(autoCounted)
	h.minute()
	counted(0, 0)
}

func TestWrongRuleAtCloudflareIsCounted(t *testing.T) {
	ctx := context.Background()
	h, e, _ := ownWAFHarness(t, nil)
	res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"203.0.113.44"}},
	}, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := e.Rollback(ctx, res.ActionID, "web:operator", core.EndedMistake); err != nil || rec.Ended != core.EndedMistake {
		t.Fatalf("%+v %v", rec, err)
	}
	if rep, err := e.Status(ctx); err != nil || rep.Auto != 1 || rep.AutoWrong != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}
