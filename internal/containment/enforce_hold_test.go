package containment

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestHoldBlocksWhileAPersonDecides(t *testing.T) {
	ctx := context.Background()
	const src = "203.0.113.7"
	flood := blockCand("web-1", src, true, false)
	flood.Deed = core.DeedFlood
	for name, tc := range map[string]struct {
		before func(h *enforceHarness)
		cand   *Candidate
		held   bool
		then   func(h *enforceHarness, id string)
		blocks bool // afterwards
	}{
		"nobody switched it on": {before: func(h *enforceHarness) { _ = h.e.SetHold(ctx, false, "cli:alice") }},
		"nobody answers":        {held: true, then: func(h *enforceHarness, _ string) { h.wait(15 * time.Minute); h.minute() }},
		"refused": {held: true, then: func(h *enforceHarness, id string) {
			if _, err := h.e.Reject(ctx, id, "cli:alice", "cli"); err != nil {
				t.Error(err)
			}
		}},
		"approved": {held: true, blocks: true, then: func(h *enforceHarness, id string) {
			if _, err := h.e.Approve(ctx, id, "cli:alice", "cli"); err != nil {
				t.Error(err)
			}
			h.wait(time.Hour)
			h.minute()
		}},
		"KYUU was cut short after the answer": {held: true, then: func(h *enforceHarness, id string) {
			rec := h.get(id)
			rec.Status = core.EnforcementRejected
			_ = h.store.PutEnforcementRecord(ctx, rec)
			h.wait(time.Minute)
			h.minute()
		}},
		"the owner": {before: func(h *enforceHarness) { h.used(src) }},
		"the owner is logged in": {before: func(h *enforceHarness) {
			h.servers["web-1"].logins = []simLogin{{src, core.OwnerByKey, "root", h.now, true}}
		}},
		"many visitors": {cand: &flood},
		"the site goes down with it": {before: func(h *enforceHarness) {
			h.servers["web-1"].sites = map[string]func([]EnforceRequest) int{shop: unless(blocksAddr(src), 200, 0)}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{})
			h.e.cfg.HoldChoice = true
			if err := h.e.SetHold(ctx, true, "cli:alice"); err != nil {
				t.Fatal(err)
			}
			if tc.before != nil {
				tc.before(h)
			}
			c := blockCand("web-1", src, true, false)
			if tc.cand != nil {
				c = *tc.cand
			}
			rep := h.process(c)
			if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || rep.Outcomes[0].Record.Status != core.EnforcementPending {
				t.Fatalf("%+v", rep)
			}
			id, asked := rep.Outcomes[0].Record.ID, 0
			for _, n := range h.notices {
				if n.Event == core.NoticePending {
					if asked++; (n.HeldUntil != nil) != tc.held {
						t.Fatalf("the message is wrong about the hold: %+v", n)
					}
				}
			}
			if h.blocks("web-1", src) != tc.held || asked != 1 {
				t.Fatalf("blocked %v, asked %d times: %+v", !tc.held, asked, h.get(id))
			}
			h.process(c)
			if n := len(openRecords(t, h.store)); tc.held && n != 2 || !tc.held && n != 1 {
				t.Fatalf("%d records are open or wait", n)
			}
			if tc.then != nil {
				tc.then(h, id)
			}
			if h.blocks("web-1", src) != tc.blocks {
				t.Fatalf("blocked %v afterwards", !tc.blocks)
			}
			// It is over, and does not make the next block a longer one.
			if n, err := h.e.blockedBefore(ctx, src); err != nil || n != 0 {
				t.Fatal(n, err)
			}
		})
	}
}

// Whoever wrote a strict mode into the configuration keeps it.
func TestHoldNeedsTheConfiguration(t *testing.T) {
	h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{})
	if err := h.e.SetHold(context.Background(), true, "cli:alice"); err == nil {
		t.Fatal("switched on")
	}
	if life, err := h.e.Hold(context.Background()); life != 0 || err != nil {
		t.Fatal(life, err)
	}
}

// A rule at Cloudflare that waits for a person has the same short block, at Cloudflare only.
func TestHoldAtCloudflare(t *testing.T) {
	ctx := context.Background()
	edge := &fakeEdge{}
	h, e, notices := ownWAFHarness(t, func(c *HotDeployConfig) { c.Mode = ModeApproveOnly })
	e.cfg.Edge, e.cfg.HoldChoice = edge, true
	if err := e.SetHold(ctx, true, "cli:alice"); err != nil {
		t.Fatal(err)
	}
	res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Confirmed: true, Spec: cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionBlock, TTL: time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{"198.51.100.77", "198.51.100.78"}},
	}})
	if err != nil || res.Status != "queued_approval" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(edge.applied) != 2 || len(h.zone.live()) != 0 {
		t.Fatalf("blocked %v, rules %v, told %+v", edge.applied, h.zone.live(), *notices)
	}
	if _, err := e.Reject(ctx, res.ActionID, "cli:alice", "cli"); err != nil {
		t.Fatal(err)
	}
	if len(edge.revoked) != 2 {
		t.Fatalf("still blocked: %v", edge.revoked)
	}
}
