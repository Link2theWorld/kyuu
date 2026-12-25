package containment

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// KYUU's clock was ahead when it blocked, and was set right since. After a reboot of the server the rules are put back.
func TestRulesThatArePutBackLastNoLongerThanBefore(t *testing.T) {
	for _, life := range []time.Duration{time.Hour, MaxBlockTTL} {
		h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
		out, err := h.e.ProcessDirect(context.Background(), blockCand("web-1", "203.0.113.7", true, false), life, "cli:alice", "", false)
		if err != nil {
			t.Fatal(err)
		}
		h.ahead = -72 * time.Hour
		h.reboot("web-1")
		h.minute()
		if got := h.life("web-1", out.Record.ID); got > life || got < life-2*time.Minute {
			t.Errorf("blocked for %s, and after the reboot for another %s: %+v", life, got, h.get(out.Record.ID))
		}
	}
}

func TestAPersonsActionIsNotExtended(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	c := portCand("web-1", "ollama", 11434, core.RiskCritical, true)
	out, err := h.e.ProcessDirect(context.Background(), c, time.Hour, "cli:alice", "", false)
	if err != nil {
		t.Fatal(err)
	}
	h.wait(50 * time.Minute)
	if rep := h.process(c); len(rep.Outcomes) != 0 {
		t.Fatalf("%+v", rep.Outcomes)
	}
	if got := h.get(out.Record.ID); !got.ExpiresAt.Equal(*out.Record.ExpiresAt) || h.life("web-1", got.ID) > 10*time.Minute {
		t.Fatalf("alice closed the port for an hour, and 50 minutes later: %+v, %s left on the server", got, h.life("web-1", got.ID))
	}
	h.wait(11 * time.Minute)
	h.minute()
	if rep := h.process(c); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted || !rep.Outcomes[0].Record.Auto {
		t.Fatalf("once it is over KYUU decides for itself: %+v", rep.Outcomes)
	}
}

// Two entries for one block: the first undo leaves the address blocked.
func TestAnOpenActionIsNotTakenTwice(t *testing.T) {
	c := blockCand("web-1", "203.0.113.7", true, false)
	for name, hide := range map[string]func(t *testing.T, h *enforceHarness){
		"a person added one for a shorter time": func(t *testing.T, h *enforceHarness) {
			h.process(c)
			h.wait(time.Minute)
			if _, err := h.e.ProcessDirect(context.Background(), c, 2*time.Minute, "cli:alice", "", false); err != nil {
				t.Fatal(err)
			}
			h.wait(3 * time.Minute)
		},
		"a person's is over and cannot be ended": func(t *testing.T, h *enforceHarness) {
			h.process(c)
			h.wait(time.Minute)
			if _, err := h.e.ProcessDirect(context.Background(), c, 2*time.Minute, "cli:alice", "", false); err != nil {
				t.Fatal(err)
			}
			h.servers["web-1"].down = true
			h.wait(3 * time.Minute)
		},
		"the clock was set back": func(t *testing.T, h *enforceHarness) {
			h.ahead = 72 * time.Hour
			h.process(c)
			h.ahead = 0
			h.wait(25 * time.Hour)
			h.minute()
			h.process(c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			hide(t, h)
			h.minute()
			open := len(openRecords(t, h.store))
			if rep := h.process(c); len(rep.Outcomes) != 0 || len(openRecords(t, h.store)) != open {
				t.Fatalf("%+v, %d records open, %d before", rep.Outcomes, len(openRecords(t, h.store)), open)
			}
		})
	}
}

func TestApprovedRequestLastsAsLongAsItAskedFor(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	req := blockRequest("203.0.113.7", core.RiskHigh, "waits")
	req.ModeOverride, req.TTL = ModeApproveOnly, 0
	res, err := reuseController(t, h, ModeAuto, h.store).HotDeployFirewallRule(ctx, req) // its default is an hour
	if err != nil || res.Status != "queued_approval" {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := h.e.Approve(ctx, res.ActionID, "cli:alice", "cli"); err != nil {
		t.Fatal(err)
	}
	if got := h.life("web-1", res.ActionID); got != time.Hour {
		t.Fatalf("the rules last %s", got)
	}
}

// The clock was ahead when alice blocked an address for the first time. Later she ended the second block of it.
func TestUndoCountsWhenTheClockWasSetBack(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	c := blockCand("web-1", "203.0.113.7", true, false)
	block := func(life time.Duration) string {
		t.Helper()
		out, err := h.e.ProcessDirect(ctx, c, life, "cli:alice", "", false)
		if err != nil {
			t.Fatal(err)
		}
		return out.Record.ID
	}
	h.ahead = 72 * time.Hour
	first := block(time.Hour)
	h.ahead = 0
	second := block(48 * time.Hour)
	h.wait(25 * time.Hour)
	h.minute()
	if got := h.get(first); got.Status != core.EnforcementExpired {
		t.Fatalf("the first block: %+v", got)
	}
	if _, err := h.e.Rollback(ctx, second, "cli:alice", ""); err != nil {
		t.Fatal(err)
	}
	h.wait(time.Hour)
	if rep := h.process(c); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || rep.Outcomes[0].Record.Reason != string(core.AskUndoneBefore) {
		t.Fatalf("an hour after a person undid the block: %+v", rep.Outcomes)
	}
}
