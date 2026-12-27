package containment

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const shop = "https://shop.example.com/"

func always(status int) func([]EnforceRequest) int {
	return func([]EnforceRequest) int { return status }
}

// unless answers with status as long as no rule has what stops it.
func unless(stops func(EnforceRequest) bool, status, otherwise int) func([]EnforceRequest) int {
	return func(rules []EnforceRequest) int {
		if slices.ContainsFunc(rules, stops) {
			return otherwise
		}
		return status
	}
}

func blocksAddr(addr string) func(EnforceRequest) bool {
	return func(r EnforceRequest) bool {
		return r.Src == addr || slices.ContainsFunc(r.Sources, func(s SourceBlock) bool { return s.Source == addr })
	}
}

// life is how long the rules of an action still last on the server.
func (h *enforceHarness) life(server, id string) time.Duration {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.servers[server].rules[id]
	if r == nil {
		return 0
	}
	return r.ends.Sub(h.now)
}

func TestAutomaticActionBeginsWithATrial(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.servers["web-1"].sites = map[string]func([]EnforceRequest) int{shop: always(200)}
	var trial time.Duration
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: func() { trial = h.life("web-1", "enf_001000000000") }}
	rec := h.block("web-1", "203.0.113.7", true)
	if trial <= time.Minute || trial > trialLife {
		t.Fatalf("the rules of the trial last %s", trial)
	}
	if life := h.life("web-1", rec.ID); life != 24*time.Hour {
		t.Fatalf("after the trial they last %s", life)
	}
	stored := h.get(rec.ID)
	want := map[string]string{"login": "ok", shop: "200"}
	if tr := stored.Trial; tr == nil || tr.Result != core.TrialPassed || !maps.Equal(tr.Before, want) || !maps.Equal(tr.After, want) || len(tr.NotChecked) != 0 {
		t.Fatalf("%+v", tr)
	}
	if stored.Status != core.EnforcementActive || !stored.ExpiresAt.Equal(h.now.Add(24*time.Hour)) || stored.Receipts["host.rules"] != "2" || len(h.edge.applied) != 1 {
		t.Fatalf("%+v", stored)
	}
	if rep := h.minute(); len(rep.Outcomes)+len(rep.Errors) != 0 || countLedger(t, h, LedgerEnforcementExecuted) != 1 || len(h.notices) != 1 {
		t.Fatalf("%+v, ledger %v, notices %v", rep, h.ledgerActions(), h.notices)
	}
}

// KYUU can die at every request of a trial. What it began ends without it, by the clock of the server.
func TestTrialEndsWithoutKYUU(t *testing.T) {
	for _, op := range []EnforceOp{EnforceLogins, EnforceApply} {
		t.Run(string(op), func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			kyuu := h.mortal()
			h.servers["web-1"].during = map[EnforceOp]func(){op: kyuu.die}
			kyuu.run(func() { h.process(blockCand("web-1", "203.0.113.7", true, false)) })
			if op == EnforceApply && !h.blocks("web-1", "203.0.113.7") {
				t.Fatal("the request did not arrive")
			}
			h.wait(trialLife)
			if h.blocks("web-1", "203.0.113.7") {
				t.Fatal("still blocked")
			}
			h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
			h.minute()
			recs := openRecords(t, h.store)
			if op == EnforceLogins {
				// Nothing was sent. The next KYUU begins the trial.
				if len(recs) != 1 || recs[0].Status != core.EnforcementActive || recs[0].Trial.Result != core.TrialPassed {
					t.Fatalf("%+v", recs)
				}
				return
			}
			if len(recs) != 0 || len(h.servers["web-1"].rules) != 0 {
				t.Fatalf("open %+v, rules %v", recs, h.servers["web-1"].rules)
			}
			if rec := h.get("enf_001000000000"); rec.Status != core.EnforcementExpired || rec.Error != stoppedHalfWay {
				t.Fatalf("%+v", rec)
			}
			// The attack goes on.
			h.block("web-1", "203.0.113.7", false)
		})
	}
}

// The next KYUU does not take over a trial. It cannot know what the server was like before.
func TestTrialOfADeadKYUUIsUndone(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	kyuu := h.mortal()
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: kyuu.die}
	kyuu.run(func() { h.process(blockCand("web-1", "203.0.113.7", true, false)) })
	h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
	h.minute()
	if len(openRecords(t, h.store)) != 1 {
		t.Fatal("another KYUU can still be at work on it")
	}
	h.wait(2 * time.Minute)
	h.minute()
	if h.blocks("web-1", "203.0.113.7") || len(openRecords(t, h.store)) != 0 {
		t.Fatalf("%+v", openRecords(t, h.store))
	}
}

func TestTrialThatMadeItWorseIsUndone(t *testing.T) {
	ctx := context.Background()
	proxy := blocksAddr("203.0.113.7")
	for name, tc := range map[string]struct {
		setup func(*simServer)
		cand  Candidate
		says  string
	}{
		"KYUU cannot log in": {func(s *simServer) { s.cutsOff = proxy }, blockCand("web-1", "203.0.113.7", true, true), "log in"},
		"a site is gone": {func(s *simServer) {
			s.sites = map[string]func([]EnforceRequest) int{shop: unless(proxy, 200, 0), "https://www.example.com/": always(200)}
		}, blockCand("web-1", "203.0.113.7", true, true), shop + " answered 200 before and nothing afterwards"},
		"a site fails": {func(s *simServer) {
			s.sites = map[string]func([]EnforceRequest) int{shop: unless(func(r EnforceRequest) bool { return r.Port == 11434 }, 301, 502)}
		}, portCand("web-1", "ollama", 11434, core.RiskHigh, true), shop + " answered 301 before and 502 afterwards"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			s := h.servers["web-1"]
			tc.setup(s)
			rep := h.process(tc.cand)
			if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventUndone {
				t.Fatalf("%+v", rep)
			}
			if s.cutsOff != nil {
				// KYUU cannot reach the server to undo it. The kernel does, and then the record says so.
				if rec := h.get(rep.Outcomes[0].Record.ID); rec.Status != core.EnforcementApplying || rec.Undo == nil {
					t.Fatalf("%+v", rec)
				}
				h.wait(trialLife)
				h.minute()
			}
			rec := h.get(rep.Outcomes[0].Record.ID)
			if rec.Status != core.EnforcementRolledBack || rec.Trial.Result != core.TrialWorse || !strings.Contains(rec.Error, tc.says) || len(s.rules) != 0 {
				t.Fatalf("%+v, rules %v", rec, s.rules)
			}
			if tc.cand.Block != nil && len(h.edge.revoked) != 1 {
				t.Fatalf("the rule at Cloudflare is still there: %+v", h.edge)
			}
			if len(h.notices) != 1 || h.notices[0].Event != "undone" || !strings.Contains(h.notices[0].Reason, tc.says) {
				t.Fatalf("notices %+v", h.notices)
			}

			// KYUU does not try it again by itself. A person can.
			h.wait(time.Minute)
			rep = h.process(tc.cand)
			if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || rep.Outcomes[0].Record.Reason != "worse_before" || rep.Outcomes[0].Record.Trial == nil {
				t.Fatalf("%+v", rep)
			}
			s.cutsOff = nil
			got, err := h.e.Approve(ctx, rep.Outcomes[0].Record.ID, "alice", "cli")
			if err != nil || got.Status != core.EnforcementActive || got.Trial != nil || h.life("web-1", got.ID) != 24*time.Hour {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
}

// What did not answer before says nothing, and neither does what nobody knows about.
func TestTrialSaysWhatItCouldNotCheck(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2")
	h.servers["web-1"].sites = map[string]func([]EnforceRequest) int{shop: always(0), "https://old.example.com/": always(503)}
	for _, server := range []string{"web-1", "web-2"} {
		rec := h.get(h.block(server, "203.0.113.7", false).ID)
		if rec.Trial.Result != core.TrialPassed || !slices.Equal(rec.Trial.NotChecked, []string{"sites"}) {
			t.Fatalf("%s: %+v", server, rec.Trial)
		}
	}
	// The port that the action closes is no site that it broke.
	h.servers["web-1"].sites["http://llm.example.com:11434/"] = unless(func(r EnforceRequest) bool { return r.Port == 11434 }, 200, 0)
	rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted {
		t.Fatalf("%+v", rep)
	}
}

// A site that misses one request, or a login that is slow, is no reason to undo anything.
func TestTrialLooksAgain(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	n := 0
	h.servers["web-1"].sites = map[string]func([]EnforceRequest) int{shop: func([]EnforceRequest) int {
		if n++; n == 2 {
			return 0
		}
		return 200
	}}
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: func() { h.servers["web-1"].lose = 2 }} // the answer to the look after it, too
	h.block("web-1", "203.0.113.7", false)
}

func TestTrialWithLostAnswers(t *testing.T) {
	for _, op := range []EnforceOp{EnforceApply, EnforceRenew} {
		for _, arrived := range []bool{true, false} {
			t.Run(string(op)+map[bool]string{true: " arrived", false: " did not arrive"}[arrived], func(t *testing.T) {
				h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
				s := h.servers["web-1"]
				s.lost = map[EnforceOp]bool{op: arrived}
				h.process(blockCand("web-1", "203.0.113.7", true, false))
				if rec := openRecords(t, h.store); len(rec) != 1 {
					t.Fatalf("%+v", rec)
				}
				h.minute()
				rec := openRecords(t, h.store)[0]
				if rec.Status != core.EnforcementActive || rec.Error != "" || rec.Trial.Result != core.TrialPassed || h.life("web-1", rec.ID) != rec.ExpiresAt.Sub(h.now) {
					t.Fatalf("%+v, life %s", rec, h.life("web-1", rec.ID))
				}
				if countLedger(t, h, LedgerEnforcementExecuted) != 1 || len(h.notices) != 1 {
					t.Fatalf("ledger %v, notices %+v", h.ledgerActions(), h.notices)
				}
			})
		}
	}
}

// The clock of KYUU is wrong, or is set right during a trial.
// The first request got lost on the way to the server, and Cloudflare had the rule by then. The server refuses the second.
func TestTrialThatBeginsAgainAndIsRefused(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.servers["web-1"].lost = map[EnforceOp]bool{EnforceApply: false}
	rec := h.process(blockCand("web-1", "203.0.113.7", true, true)).Outcomes[0].Record
	if rec.Status != core.EnforcementApplying || len(h.edge.applied) != 1 {
		t.Fatalf("%+v, at Cloudflare %v", rec, h.edge.applied)
	}
	h.servers["web-1"].oldScript = true
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementFailed || len(h.edge.revoked) != 1 {
		t.Fatalf("revoked at Cloudflare %v, %+v", h.edge.revoked, got)
	}
}

func TestTrialAndWrongClocks(t *testing.T) {
	for _, jump := range []time.Duration{-10 * time.Minute, -time.Minute, time.Minute, 10 * time.Minute} {
		t.Run(jump.String(), func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			h.ahead = jump
			rec := h.block("web-1", "203.0.113.7", false)
			if life := h.life("web-1", rec.ID); life != 24*time.Hour {
				t.Fatalf("a clock that is wrong: the rules last %s", life)
			}
			h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: func() {
				if life := h.life("web-1", "enf_002000000000"); life <= time.Minute || life > trialLife {
					t.Errorf("the rules of the trial last %s", life)
				}
				h.mu.Lock()
				h.ahead = 0
				h.mu.Unlock()
			}}
			h.process(blockCand("web-1", "203.0.113.8", true, false))
			h.wait(3 * time.Minute)
			h.minute()
			recs := openRecords(t, h.store)
			for _, rec := range recs {
				if late := h.life("web-1", rec.ID) - rec.ExpiresAt.Sub(h.now); rec.Status != core.EnforcementActive || late.Abs() > jump.Abs() {
					t.Errorf("%+v, the rules end %s later than the record", rec, late)
				}
			}
			if len(recs) != 2 {
				t.Fatalf("%d actions are in effect", len(recs))
			}
		})
	}
}

func TestAPersonsActionHasNoTrial(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.servers["web-1"].sites = map[string]func([]EnforceRequest) int{shop: unless(blocksAddr("203.0.113.7"), 200, 0)}
	out, err := h.e.ProcessDirect(ctx, blockCand("web-1", "203.0.113.7", true, false), time.Hour, "cli:alice", "", false)
	if err != nil || out.Event != EventExecuted || out.Record.Trial != nil || h.life("web-1", out.Record.ID) != time.Hour {
		t.Fatalf("%+v %v", out, err)
	}
	out, err = h.e.ProcessDirect(ctx, blockCand("web-1", "203.0.113.8", true, false), 2*time.Minute, "kyuu:auto-defense", "", false)
	if err != nil || out.Event != EventExecuted || out.Record.Trial == nil || h.life("web-1", out.Record.ID) != 2*time.Minute {
		t.Fatalf("%+v %v", out, err)
	}
}

// KYUU does not log in to the machine it runs on.
func TestTrialOnThisMachine(t *testing.T) {
	onFirewalls(t, func(t *testing.T, s *fakeServer, _ string) {
		h, _ := localHarness(t, s)
		rec := h.get(h.process(blockCand("web-1", "203.0.113.7", true, false)).Outcomes[0].Record.ID)
		if rec.Status != core.EnforcementActive || !slices.Equal(rec.Trial.NotChecked, []string{"login", "sites"}) {
			t.Fatalf("%+v", rec)
		}
		rc, err := s.channel(t, "web-1").Enforce(context.Background(), "web-1", EnforceRequest{Op: EnforceList})
		if err != nil || len(rc.Actions) != 1 || rc.Actions[0].Expires != enforceTime(*rec.ExpiresAt) {
			t.Fatalf("%+v %v", rc, err)
		}
	})
}

// New sources of a list that make it worse are taken off again, also where the server only takes whole lists.
func TestSourcesThatMadeItWorseAreTakenOff(t *testing.T) {
	for _, whole := range []bool{false, true} {
		h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
		s := h.servers["web-1"]
		s.wholeLists, s.sites = whole, map[string]func([]EnforceRequest) int{shop: unless(blocksAddr("203.0.113.9"), 200, 0)}
		attack := func(source string) AttackersBlocked {
			t.Helper()
			out, err := h.e.BlockAttackers(context.Background(), Attackers{Server: "web-1", Deed: core.DeedPasswords, Severity: core.RiskHigh, Sources: []netip.Prefix{netip.MustParsePrefix(source + "/32")}}, "")
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		first := attack("203.0.113.7")
		out := attack("203.0.113.9")
		if first.Added != 1 || out.Added != 0 || out.Record.Trial.Result != core.TrialWorse {
			t.Fatalf("whole lists %t: %+v, then %+v", whole, first, out)
		}
		h.wait(time.Hour)
		if left := s.rules[first.Record.ID].now(h.now).Sources; len(left) != 1 || left[0].Source != "203.0.113.7" {
			t.Fatalf("whole lists %t: an hour later %v are blocked", whole, left)
		}
	}
}

// A person can block one address of a /64, which KYUU blocks as a whole by itself.
func TestOneAddressOfAClientIsLetInAgain(t *testing.T) {
	h, ctx := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}), context.Background()
	out, err := h.e.ProcessDirect(ctx, blockCand("web-1", "2001:db8::7", true, false), time.Hour, "cli:alice", "", false)
	if err != nil || !out.Record.Open() || out.Record.Subject != "2001:db8::7" {
		t.Fatalf("%v %+v", err, out)
	}
	recs, err := h.e.Release(ctx, "2001:db8::7", "cli:alice", "")
	if err != nil || len(recs) != 1 || recs[0].Status != core.EnforcementRolledBack || h.blocks("web-1", "2001:db8::7") {
		t.Fatalf("%v %+v", err, recs)
	}
}

// KYUU cannot read who logs in to a Mac, so a person decides.
func TestNoActionWithoutAPersonOnAFirewallThatEndsNoRules(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.e.cfg.Host = NewLocalHostChannel(LocalHostChannelConfig{TargetIDs: []string{"web-1"}, OS: "darwin", Clock: h.clock,
		Run: func(context.Context, string, ...string) (string, error) {
			t.Error("a command ran")
			return "", nil
		}})
	rep := h.process(blockCand("web-1", "203.0.113.8", true, false))
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued || rep.Outcomes[0].Record.Reason != "no_expiry" {
		t.Fatalf("%+v", rep)
	}
}

// Whoever comes back is blocked for longer, unless a block was a mistake.
func TestBlocksGetLonger(t *testing.T) {
	const day = 24 * time.Hour
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	again := func(want time.Duration) core.EnforcementRecord {
		t.Helper()
		rec := h.block("web-1", "203.0.113.7", false)
		if life := h.life("web-1", rec.ID); life != want {
			t.Fatalf("blocked for %s, want %s", life, want)
		}
		return rec
	}
	for _, want := range []time.Duration{day, 3 * day, 7 * day, 7 * day} {
		again(want)
		h.wait(want)
		h.minute()
	}
	rec := again(7 * day)
	if _, err := h.e.Rollback(context.Background(), rec.ID, "cli:alice", core.EndedMistake); err != nil {
		t.Fatal(err)
	}
	h.wait(7*day + time.Hour)
	h.minute()
	again(day)
}
