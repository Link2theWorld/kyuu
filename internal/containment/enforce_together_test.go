package containment

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const thief = "203.0.113.7"

// stolen is what a use of the fake login on web-1 that names db-1 calls for.
func (h *enforceHarness) stolen(noFirewall ...string) []Candidate {
	now := h.clock()
	alert := core.IntrusionAlert{
		Severity: core.RiskIntrusion,
		Trap:     core.IssuedTrap{ID: "trap-1", TargetID: "web-1", Tier: core.TrapTierInternal},
		Event: core.TrapTriggerEvent{ID: "ev-" + now.Format(time.RFC3339), TrapID: "trap-1", Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal,
			SourceIP: thief, SourceVerified: true, TriggeredAt: now,
			Headers: map[string]string{core.LoginSeenOnHeader: "db-1", core.LoginNoticedHeader: now.Format(time.RFC3339Nano)}},
	}
	cc := CandidateContext{NoHostFirewall: make(map[string]bool)}
	for _, server := range noFirewall {
		cc.NoHostFirewall[server] = true
	}
	return CandidatesFromUses([]core.IntrusionAlert{alert}, cc)
}

func (h *enforceHarness) on(server string) core.EnforcementRecord {
	h.t.Helper()
	recs, err := h.store.ListEnforcementRecords(context.Background(), core.EnforcementFilter{Subject: thief})
	if err != nil {
		h.t.Fatal(err)
	}
	i := slices.IndexFunc(recs, func(r core.EnforcementRecord) bool { return r.TargetID == server && r.Hold == "" })
	if i < 0 {
		h.t.Fatalf("nothing about %s", server)
	}
	return recs[i]
}

func (h *enforceHarness) blocked() [2]bool {
	return [2]bool{h.blocks("web-1", thief), h.blocks("db-1", thief)}
}

func TestOneAnswerForBothServersOfAFakeLogin(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{}, "web-1", "db-1")
	h.process(h.stolen()...)
	if len(h.notices) != 1 || h.blocked() != [2]bool{} {
		t.Fatalf("notices %+v, blocked %v, want one question", h.notices, h.blocked())
	}
	if _, err := h.e.Approve(ctx, h.on("db-1").ID, "cli:alice", "cli"); err != nil || h.blocked() != [2]bool{true, true} {
		t.Fatalf("approved: blocked %v, %v", h.blocked(), err)
	}
	h.servers["db-1"].down = true
	rec, err := h.e.Rollback(ctx, h.on("web-1").ID, "cli:alice", "")
	if err == nil || rec.TargetID != "db-1" || h.blocked() != [2]bool{false, true} || !h.on("db-1").Open() || h.on("web-1").Status != core.EnforcementRolledBack {
		t.Fatalf("undone while db-1 is away: %+v, %v, blocked %v", rec, err, h.blocked())
	}
	h.servers["db-1"].down = false
	if _, err = h.e.Rollback(ctx, rec.ID, "cli:alice", ""); err != nil || h.blocked() != [2]bool{} {
		t.Fatalf("undone again: blocked %v, %v", h.blocked(), err)
	}
}

func TestOneServerThatCannotBlockDoesNotStopTheOther(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		servers    []string
		noFirewall []string
		mode       Mode
		prepare    func(h *enforceHarness)
		blocked    [2]bool
	}{
		"db-1 has no way to block": {servers: []string{"web-1"}, mode: ModeApproveOnly, blocked: [2]bool{true, false}},
		"web-1 has no firewall":    {noFirewall: []string{"web-1"}, mode: ModeApproveOnly, blocked: [2]bool{false, true}},
		"web-1 has none, auto":     {noFirewall: []string{"web-1"}, mode: ModeAuto, blocked: [2]bool{false, true}},
		"web-1 refuses":            {mode: ModeApproveOnly, prepare: func(h *enforceHarness) { h.servers["web-1"].refuse = 9 }, blocked: [2]bool{false, true}},
		"the site on db-1 goes down with it": {mode: ModeAuto, blocked: [2]bool{true, false}, prepare: func(h *enforceHarness) {
			h.servers["db-1"].sites = map[string]func([]EnforceRequest) int{shop: unless(blocksAddr(thief), 200, 0)}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			servers := tc.servers
			if servers == nil {
				servers = []string{"web-1", "db-1"}
			}
			h := newEnforceHarness(t, tc.mode, core.EnforcementRules{}, servers...)
			if tc.prepare != nil {
				tc.prepare(h)
			}
			h.process(h.stolen(tc.noFirewall...)...)
			if tc.mode == ModeApproveOnly {
				rec := h.on("web-1")
				if rec.Status != core.EnforcementPending {
					rec = h.on("db-1")
				}
				if _, err := h.e.Approve(ctx, rec.ID, "cli:alice", "cli"); err != nil {
					t.Error(err)
				}
			}
			h.minute()
			got := [2]bool{h.blocks("web-1", thief), len(servers) == 2 && h.blocks("db-1", thief)}
			if got != tc.blocked {
				t.Errorf("blocked %v, want %v\n%+v\n%+v", got, tc.blocked, h.on("web-1"), h.on("db-1"))
			}
		})
	}
}

// Nothing is tried again on a server that could not block. A later question still says that it is open there.
func TestALaterQuestionNamesTheServerThatCannotBlock(t *testing.T) {
	h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{}, "db-1")
	h.process(h.stolen()...)
	if _, err := h.e.Reject(context.Background(), h.on("db-1").ID, "cli:alice", "cli"); err != nil {
		t.Fatal(err)
	}
	h.wait(time.Hour)
	h.process(h.stolen()...)
	if asked, unable := h.on("db-1"), h.on("web-1"); asked.Status != core.EnforcementPending || unable.Error != core.NoEnforcementChannel || unable.Question() != asked.Question() {
		t.Errorf("asked %+v\nunable %+v", asked, unable)
	}
}

// The owner tried the fake login. Their address is only known on one of the servers.
func TestTheOwnerIsBlockedOnNeitherServer(t *testing.T) {
	for _, server := range []string{"web-1", "db-1"} {
		for name, prepare := range map[string]func(h *enforceHarness){
			"uses the console": func(h *enforceHarness) { h.used(thief) },
			"is logged in": func(h *enforceHarness) {
				h.servers[server].logins = []simLogin{{thief, core.OwnerByKey, "root", h.now, true}}
			},
			"was logged in": func(h *enforceHarness) {
				h.servers[server].logins = []simLogin{{thief, core.OwnerByKey, "root", h.now, false}}
			},
		} {
			for _, mode := range []Mode{ModeAuto, ModeApproveOnly} {
				h := newEnforceHarness(t, mode, core.EnforcementRules{}, "web-1", "db-1")
				h.e.cfg.HoldChoice = true
				if err := h.e.SetHold(context.Background(), true, "cli:alice"); err != nil {
					t.Fatal(err)
				}
				prepare(h)
				h.process(h.stolen()...)
				if h.blocked() != [2]bool{} {
					t.Errorf("%s, %s on %s: blocked %v", mode, name, server, h.blocked())
				}
			}
		}
	}
}

// After a person let go of an address, KYUU asks about a new use of a decoy, once a day, and never blocks by itself.
func TestANewUseAsksAgainAndNeverBlocks(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []Mode{ModeAuto, ModeApproveOnly} {
		for _, answer := range []string{"undone", "refused", "released"} {
			h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{}, "web-1", "db-1", "cache-1")
			old := h.stolen()
			h.process(old...)
			id, err := h.on("web-1").ID, error(nil)
			if answer == "refused" {
				_, err = h.e.Reject(ctx, id, "cli:alice", "cli")
			} else if _, err = h.e.Approve(ctx, id, "cli:alice", "cli"); err == nil {
				h.wait(time.Minute)
				if answer == "undone" {
					_, err = h.e.Rollback(ctx, id, "cli:alice", "")
				} else {
					_, err = h.e.Release(ctx, thief, "cli:alice", "")
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			h.e = h.enforcer(mode, core.EnforcementRules{})
			h.e.cfg.HoldChoice = true
			if err := h.e.SetHold(ctx, true, "cli:alice"); err != nil {
				t.Fatal(err)
			}
			h.wait(10 * time.Minute)
			h.notices = nil
			h.process(old...) // a restart, or the log read again
			if len(h.notices) != 0 || h.on("web-1").Status == core.EnforcementPending {
				t.Errorf("%s, %s: the same use asks again: %+v", mode, answer, h.notices)
			}
			fresh := h.stolen()
			h.process(append(fresh, old...)...)
			h.minute()
			if len(h.notices) != 1 || h.on("web-1").Status != core.EnforcementPending || h.on("db-1").Status != core.EnforcementPending || h.blocked() != [2]bool{} {
				t.Errorf("%s, %s: after a new use: notices %+v, web-1 %s, db-1 %s, blocked %v",
					mode, answer, h.notices, h.on("web-1").Status, h.on("db-1").Status, h.blocked())
			}

			if _, err = h.e.Reject(ctx, h.on("db-1").ID, "cli:alice", "cli"); err != nil {
				t.Fatal(err)
			}
			h.notices, h.e = nil, h.enforcer(mode, core.EnforcementRules{})
			other := func() Candidate { // the decoy of a server that nobody was asked about
				c := h.stolen()[1]
				c.Key, c.TargetID, c.Began = candidateKey(ActionBlockSource, "cache-1", thief), "cache-1", ""
				c.Block = &SourceBlockSpec{TargetID: "cache-1", Source: thief}
				return c
			}
			for range 23 {
				h.wait(time.Hour)
				h.process(append(h.stolen(), other())...)
			}
			h.minute()
			if len(h.notices) != 0 || h.blocked() != [2]bool{} || h.blocks("cache-1", thief) {
				t.Errorf("%s, %s: within a day of the last question: notices %+v", mode, answer, h.notices)
			}
			h.wait(time.Hour)
			for range 3 {
				h.process(append(h.stolen(), other())...)
			}
			if len(h.notices) != 1 || h.on("web-1").Status != core.EnforcementPending || h.blocked() != [2]bool{} {
				t.Errorf("%s, %s: a day later: notices %+v, web-1 %s", mode, answer, h.notices, h.on("web-1").Status)
			}

			if _, err = h.e.Reject(ctx, h.on("web-1").ID, "cli:alice", "cli"); err != nil {
				t.Fatal(err)
			}
			h.wait(8 * 24 * time.Hour)
			h.process(h.stolen()...)
			h.minute()
			if h.on("web-1").Status != core.EnforcementPending || h.blocked() != [2]bool{} {
				t.Errorf("%s, %s: a week later: web-1 %s, blocked %v", mode, answer, h.on("web-1").Status, h.blocked())
			}
		}
	}
}
