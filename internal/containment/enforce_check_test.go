package containment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// block puts a block of addr on a server and returns its record.
func (h *enforceHarness) block(server, addr string, edge bool) core.EnforcementRecord {
	h.t.Helper()
	rep := h.process(blockCand(server, addr, true, edge))
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted {
		h.t.Fatalf("block %s: %+v", addr, rep)
	}
	return rep.Outcomes[0].Record
}

// minute is one minute of kyuu serve.
func (h *enforceHarness) minute() EnforcementReport {
	h.t.Helper()
	h.wait(time.Minute)
	rep, err := h.e.ExpireDue(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return rep
}

// Rules go with a reboot, with `nft -f` and with `ufw reload`. The record says that the address is blocked, so the next
// attack from it changes nothing.
func TestRulesThatVanishedComeBack(t *testing.T) {
	for name, lose := range map[string]func(*simServer){
		"reboot":           func(s *simServer) { s.rules = map[string]*simRules{} },
		"one rule deleted": func(s *simServer) { s.rules["enf_001000000000"].have-- },
	} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			rec := h.block("web-1", "203.0.113.7", false)
			h.servers["web-1"].others["ufw"] = "-A ufw-user-input -p tcp --dport 22 -j ACCEPT"
			h.minute()
			lose(h.servers["web-1"])
			rep := h.minute()
			if len(rep.Outcomes) != 1 || rep.Outcomes[0].Record.ID != rec.ID {
				t.Fatalf("the correction was not reported: %+v", rep)
			}
			if r := h.servers["web-1"].rules[rec.ID]; r == nil || r.have != r.total || !r.ends.Equal(h.now.Add(rec.ExpiresAt.Sub(h.now))) {
				t.Fatalf("rules on the server: %+v", r)
			}
			if now := h.get(rec.ID); now.Status != core.EnforcementActive || !now.ExpiresAt.Equal(*rec.ExpiresAt) || now.Error != "" {
				t.Fatalf("record: %+v", now)
			}
			if rep := h.minute(); len(rep.Outcomes) != 0 || len(h.servers["web-1"].others) != 1 {
				t.Fatalf("a check of a server that is in order: %+v", rep)
			}
			if rec := h.get(rec.ID); countLedger(t, h, "enforcement.corrected") != 1 || h.now.After(*rec.ExpiresAt) {
				t.Fatalf("ledger: %v", h.ledgerActions())
			}
		})
	}
}

// An observing KYUU adds nothing, and its records do not claim rules that are gone.
func TestVanishedRulesAreNotPutBackWhileObserving(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rec := h.block("web-1", "203.0.113.7", false)
	h.e = h.enforcer(ModeObserve, core.EnforcementRules{}) // kyuu.yaml was changed
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementActive {
		t.Fatalf("a change of the mode ended an action: %+v", got)
	}
	h.reboot("web-1")
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementExpired || got.Error == "" || len(h.inEffect("web-1")) != 0 {
		t.Fatalf("record %+v, on the server %v", got, h.inEffect("web-1"))
	}
}

func TestExpiryThatFailedIsTriedAgain(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rec := h.block("web-1", "203.0.113.7", false)
	h.servers["web-1"].down = true
	h.wait(24 * time.Hour)
	for range 3 {
		h.minute()
		if got := h.get(rec.ID); got.Status != core.EnforcementActive {
			t.Fatalf("nobody could look at the server, and the record says %s", got.Status)
		}
	}
	if _, err := h.e.Rollback(ctx, rec.ID, "cli:alice", ""); err == nil {
		t.Fatal("an undo without an answer was reported as done")
	}
	if got := h.get(rec.ID); got.Status != core.EnforcementActive || !strings.Contains(got.Error, "timeout") {
		t.Fatalf("the record does not say why it is still open: %+v", got)
	}
	h.servers["web-1"].down = false
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementRolledBack || got.Actor != "cli:alice" || got.Error != "" || len(h.servers["web-1"].rules) != 0 {
		t.Fatalf("after the server came back: %+v, rules %v", got, h.servers["web-1"].rules)
	}
}

func TestExpiryWithoutTheChannelOfTheRule(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rec := h.block("web-1", "203.0.113.7", true)
	h.edge.gone = errors.New("cloudflare.waf.zone_id is required")
	h.wait(25 * time.Hour)
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementActive || !strings.Contains(got.Error, "cloudflare.waf.zone_id") {
		t.Fatalf("the rule is still at Cloudflare: %+v", got)
	}
	h.edge.gone = nil
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementExpired || len(h.edge.revoked) != 1 {
		t.Fatalf("%+v, revoked %v", got, h.edge.revoked)
	}
}

// The owner turned the writes to Cloudflare off, because a block hit the wrong person.
func TestEdgeThatIsSwitchedOff(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rec := h.block("web-1", "203.0.113.7", true)
	h.edge.off = true
	if later := h.block("web-1", "203.0.113.8", true); later.Status != core.EnforcementActive || len(h.edge.applied) != 1 {
		t.Fatalf("%+v, written there %v", later, h.edge.applied)
	}
	if rep, err := h.e.Status(context.Background()); err != nil || rep.Edge {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := h.e.Rollback(context.Background(), rec.ID, "cli:alice", ""); err != nil || len(h.edge.revoked) != 1 {
		t.Fatalf("%v, revoked %v", err, h.edge.revoked)
	}
}

func TestEmergencyStopSaysWhatIsLeft(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2")
	stays, goes := h.block("web-1", "203.0.113.7", false), h.block("web-2", "203.0.113.7", false)
	h.servers["web-1"].refuse = 99
	rep, err := h.e.Off(ctx, "cli:alice")
	if err != nil || len(rep.Errors) != 1 || !strings.HasPrefix(rep.Errors[0], "web-1: ") || !strings.Contains(rep.Errors[0], "nftables,inet_kyuu,1") ||
		!slices.Equal(rep.Cleared, []string{"web-2"}) || !slices.Equal(rep.RolledBack, []string{goes.ID}) {
		t.Fatalf("%+v %v", rep, err)
	}
	if got := h.get(stays.ID); got.Status != core.EnforcementActive || !h.blocks("web-1", "203.0.113.7") {
		t.Fatalf("still blocked, and the record says %s", got.Status)
	}
	// Nothing new goes to a server after the stop, and serve goes on with what is left.
	h.servers["web-1"].refuse = 0
	h.minute()
	if got := h.get(stays.ID); got.Status != core.EnforcementRolledBack || got.Actor != "cli:alice" || h.blocks("web-1", "203.0.113.7") {
		t.Fatalf("one minute later: %+v", got)
	}
}

// fullDisk refuses to store the mode, or the end of an action.
type fullDisk struct {
	*memEnforcementStore
	mode, records bool
}

func (s *fullDisk) SetEnforcementState(ctx context.Context, key, value string) error {
	if s.mode && key == EnforcementStateModeOverride {
		return errors.New("no space left on device")
	}
	return s.memEnforcementStore.SetEnforcementState(ctx, key, value)
}

func (s *fullDisk) SwapEnforcementRecord(ctx context.Context, rec, prev core.EnforcementRecord) (bool, error) {
	if s.records && rec.Undo != nil {
		return false, errors.New("no space left on device")
	}
	return s.memEnforcementStore.SwapEnforcementRecord(ctx, rec, prev)
}

// kyuu serve goes on with a server that did not answer. Nobody goes on with what KYUU could not store, so the stop fails.
func TestEmergencyStopThatIsNotStoredFails(t *testing.T) {
	for name, disk := range map[string]fullDisk{"mode": {mode: true}, "action": {records: true}} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			h.block("web-1", "203.0.113.7", false)
			disk.memEnforcementStore = h.store
			h.e.cfg.Store = &disk
			rep, err := h.e.Off(context.Background(), "cli:alice")
			if err == nil || !strings.Contains(err.Error(), "no space left") || len(rep.Errors) == 0 || len(h.inEffect("web-1")) != 0 {
				t.Fatalf("%+v, error %v, rules %v", rep, err, h.inEffect("web-1"))
			}
		})
	}
}

// The terminal was closed in the middle of the stop.
func TestEmergencyStopThatWasCutOffIsFinished(t *testing.T) {
	ctx := context.Background()
	for calls := range 6 {
		h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2")
		h.block("web-1", "203.0.113.7", true)
		h.block("web-2", "203.0.113.8", false)
		if _, err := reuseController(t, h, ModeApproveOnly, h.store).HotDeployFirewallRule(ctx, blockRequest("203.0.113.9", core.RiskHigh, "waits")); err != nil {
			t.Fatal(err)
		}
		terminal, left := h.mortal(), calls
		terminal.between = func(string, bool) {
			if left--; left < 0 {
				terminal.die()
			}
		}
		terminal.run(func() { _, _ = h.e.Off(ctx, "cli:alice") })
		if !terminal.dead.Load() {
			t.Fatal("the stop was done before the terminal was closed")
		}
		h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
		h.minute()
		if open := openRecords(t, h.store); len(open)+len(h.inEffect("web-1"))+len(h.inEffect("web-2")) != 0 || len(h.edge.revoked) == 0 {
			t.Fatalf("closed at call %d: %d records open, rules %v %v, revoked at Cloudflare %v", calls, len(open), h.inEffect("web-1"), h.inEffect("web-2"), h.edge.revoked)
		}
	}
}

func TestNothingIsAskedForAfterTheStop(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	for _, mode := range []Mode{ModeAuto, ModeApproveOnly} {
		ctrl := reuseController(t, h, mode, h.store)
		if _, err := h.e.Off(ctx, "cli:alice"); err != nil {
			t.Fatal(err)
		}
		req := blockRequest("203.0.113.7", core.RiskHigh, "only touched a decoy")
		req.ModeOverride = ModeApproveOnly
		if res, err := ctrl.HotDeployFirewallRule(ctx, req); err != nil || res.Status != "drafted" || len(openRecords(t, h.store)) != 0 {
			t.Fatalf("%s: %+v %v, %d records wait or are open", mode, res, err, len(openRecords(t, h.store)))
		}
	}
}

func TestEmergencyStopDoesNotWaitForTheDead(t *testing.T) {
	ctx, giveUp := context.WithCancel(context.Background())
	defer giveUp()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2", "web-3")
	h.block("web-2", "203.0.113.100", false)
	for i := range 30 {
		h.wait(time.Second)
		h.block("web-1", fmt.Sprintf("203.0.113.%d", i+1), false)
	}
	h.block("web-3", "203.0.113.100", false)
	h.servers["web-1"].hang = true
	done := make(chan OffReport)
	go func() {
		rep, _ := h.e.Off(ctx, "cli:alice")
		done <- rep
	}()
	for deadline := time.Now().Add(5 * time.Second); len(h.inEffect("web-2"))+len(h.inEffect("web-3")) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the servers that answer wait for the one that does not")
		}
	}
	giveUp() // stands for the time limit
	rep := <-done
	if !slices.Equal(rep.Cleared, []string{"web-2", "web-3"}) || len(rep.Errors) != 1 || !strings.HasPrefix(rep.Errors[0], "web-1: ") || !strings.Contains(rep.Errors[0], "30 open actions") {
		t.Fatalf("%+v", rep)
	}
	if h.servers["web-1"].unlimited != 0 {
		t.Fatal("a request without a time limit")
	}
	h.servers["web-1"].hang = false
	h.minute()
	if left := h.inEffect("web-1"); len(left) != 0 || len(openRecords(t, h.store)) != 0 {
		t.Fatalf("after the server came back: %v, open %d", left, len(openRecords(t, h.store)))
	}
}

// The change was made and its answer got lost, or the server was away for a moment.
func TestActionWithoutAnswerIsLookedUp(t *testing.T) {
	for _, arrived := range []bool{true, false} {
		t.Run(fmt.Sprintf("arrived=%t", arrived), func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			if arrived {
				h.servers["web-1"].lose = 1
			} else {
				h.servers["web-1"].down = true
			}
			rep := h.process(blockCand("web-1", "203.0.113.7", true, false))
			if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventUnconfirmed || len(h.notices) != 0 {
				t.Fatalf("%+v, notices %v", rep, h.notices)
			}
			rec := h.get(rep.Outcomes[0].Record.ID)
			if rec.Status != core.EnforcementApplying || rec.Error == "" {
				t.Fatalf("%+v", rec)
			}
			if rep := h.process(blockCand("web-1", "203.0.113.7", true, false)); len(rep.Outcomes) != 0 {
				t.Fatalf("a second action for the same address: %+v", rep.Outcomes)
			}
			h.servers["web-1"].down = false
			h.minute()
			got := h.get(rec.ID)
			if got.Status != core.EnforcementActive || got.Error != "" || !got.ExpiresAt.Equal(*rec.ExpiresAt) || !h.blocks("web-1", "203.0.113.7") || len(h.notices) != 1 {
				t.Fatalf("%+v, notices %v", got, h.notices)
			}
			if r := h.servers["web-1"].rules[rec.ID]; !r.ends.Equal(*rec.ExpiresAt) {
				t.Fatalf("ends %s, want %s", r.ends, rec.ExpiresAt)
			}
		})
	}
}

// kyuu serve and a command on the terminal share the records, the ledger and the servers.
func TestTwoProcessesOneServer(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	terminal := h.enforcer(ModeAuto, core.EnforcementRules{})

	// A stop while serve waits for the answer to its request.
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: func() {
		if rep, err := terminal.Off(ctx, "cli:alice"); err != nil || len(rep.Errors) != 0 {
			t.Errorf("%+v %v", rep, err)
		}
	}}
	rep := h.process(blockCand("web-1", "203.0.113.7", true, false))
	if len(openRecords(t, h.store)) != 0 || len(h.inEffect("web-1")) != 0 {
		t.Fatalf("after the stop: %v in effect, %+v", h.inEffect("web-1"), rep)
	}
	if err := terminal.On(ctx, "cli:alice"); err != nil {
		t.Fatal(err)
	}

	// The undo of a person arrives before the request that it undoes.
	h.wait(time.Hour)
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceApply: func() {
		rec := openRecords(t, h.store)[0]
		h.servers["web-1"].rules = map[string]*simRules{}
		if _, err := terminal.Rollback(ctx, rec.ID, "cli:alice", ""); err != nil {
			t.Error(err)
		}
		h.servers["web-1"].rules[rec.ID] = &simRules{req: h.servers["web-1"].last[EnforceApply], have: 2, total: 2, ends: h.now.Add(24 * time.Hour)}
	}}
	h.process(blockCand("web-1", "203.0.113.8", true, false))
	if got := h.inEffect("web-1"); len(got) != 0 || len(openRecords(t, h.store)) != 0 {
		t.Fatalf("after the undo: %v in effect", got)
	}

	// Both find the same action over.
	port := portCand("web-1", "ollama", 11434, core.RiskHigh, true)
	h.process(port)
	h.wait(25 * time.Hour)
	h.servers["web-1"].during = map[EnforceOp]func(){EnforceRollback: func() {
		if _, err := terminal.ExpireDue(ctx); err != nil {
			t.Error(err)
		}
	}}
	h.minute()
	if n := countLedger(t, h, LedgerEnforcementExpired); n != 1 || len(openRecords(t, h.store)) != 0 {
		t.Fatalf("%d entries for one expiry, open %d", n, len(openRecords(t, h.store)))
	}
}

func TestRulesWithoutARecordAreRemoved(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	s := h.servers["web-1"]
	s.others["nginx"] = "tcp dport 443 accept"
	stray := EnforceRequest{Op: EnforceApply, ID: "enf_f00000000000", Kind: ActionBlockSource, Src: "203.0.113.9", Expires: h.now.Add(24 * time.Hour)}
	if _, err := h.Enforce(context.Background(), "web-1", stray); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if len(s.rules) != 0 || len(s.others) != 1 || countLedger(t, h, LedgerEnforcementCorrected) != 1 {
		t.Fatalf("rules %v, others %v, ledger %v", s.rules, s.others, h.ledgerActions())
	}

	// A person ran the script of a draft. That is an action in effect, with the lifetime that the script gave it.
	h.e = h.enforcer(ModeObserve, core.EnforcementRules{})
	draft := h.process(blockCand("web-1", "203.0.113.7", true, false)).Outcomes[0].Record
	byHand := stray
	byHand.ID, byHand.Src = draft.ID, "203.0.113.7"
	if _, err := h.Enforce(context.Background(), "web-1", byHand); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if got := h.get(draft.ID); got.Status != core.EnforcementActive || got.ExpiresAt == nil || !got.ExpiresAt.Equal(byHand.Expires) || !h.blocks("web-1", "203.0.113.7") {
		t.Fatalf("%+v", got)
	}
	h.wait(24 * time.Hour)
	h.minute()
	if got := h.get(draft.ID); got.Status != core.EnforcementExpired || len(s.rules) != 0 {
		t.Fatalf("%+v, rules %v", got, s.rules)
	}
}

// failingStore fails to read single records.
type failingStore struct {
	*memEnforcementStore
	fail bool
}

func (s *failingStore) ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
	if s.fail && f.ID != "" {
		return nil, errors.New("disk I/O error")
	}
	return s.memEnforcementStore.ListEnforcementRecords(ctx, f)
}

func TestCheckHasNoNumbersForAServerItCannotRead(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2")
	check := func(server string) core.ServerCheck {
		t.Helper()
		all, err := h.e.Checks(ctx)
		if err != nil || len(all) != 2 {
			t.Fatalf("%+v %v", all, err)
		}
		return all[slices.IndexFunc(all, func(c core.ServerCheck) bool { return c.Server == server })]
	}
	if c := check("web-2"); !c.At.IsZero() {
		t.Fatalf("never read, and it has numbers: %+v", c)
	}
	for i := range 3 {
		h.block("web-1", fmt.Sprintf("203.0.113.%d", i+1), false)
	}
	h.servers["web-2"].down = true
	h.minute()
	read := h.now
	if c := check("web-1"); c.Ledger != 3 || c.Rules != 3 || c.Differ != 0 || !c.At.Equal(read) || c.Error != "" {
		t.Fatalf("%+v", c)
	}
	if c := check("web-2"); !c.At.IsZero() || !strings.Contains(c.Error, "timeout") {
		t.Fatalf("%+v", c)
	}
	h.servers["web-1"].down = true
	h.minute()
	if c := check("web-1"); c.Rules != 3 || !c.At.Equal(read) || !c.Tried.Equal(h.now) || c.Error == "" {
		t.Fatalf("the numbers are those of the last time the server was read: %+v", c)
	}

	// Rules are removed only when it is certain that no record asks for them.
	h.servers["web-1"].down, h.servers["web-2"].down = false, false
	st := &failingStore{memEnforcementStore: h.store, fail: true}
	h.e.cfg.Store = st
	if _, err := h.Enforce(ctx, "web-1", EnforceRequest{Op: EnforceApply, ID: "enf_f00000000000", Kind: ActionBlockSource, Src: "203.0.113.9", Expires: h.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if c := check("web-1"); len(h.servers["web-1"].rules) != 4 || c.Rules != 4 || c.Ledger != 3 || c.Differ != 1 || !strings.Contains(c.Error, "disk") {
		t.Fatalf("%+v", c)
	}
	st.fail = false
	h.minute()
	if c := check("web-1"); len(h.servers["web-1"].rules) != 3 || c.Rules != 3 || c.Differ != 0 || c.Error != "" {
		t.Fatalf("%+v", c)
	}
}

// KYUU died after the rules of the server were in place and before the rule of Cloudflare was.
func TestActionThatStoppedHalfWayIsUndone(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	st, err := h.e.direct(context.Background(), blockCand("web-1", "203.0.113.7", true, true), wish{ttl: time.Hour, actor: "cli:alice"}, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := st.out.Record
	if _, err := h.e.applyLeg(context.Background(), LegHost, rec, blockCand("web-1", "203.0.113.7", true, true)); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementApplying {
		t.Fatalf("it can still be under way: %+v", got)
	}
	h.wait(5 * time.Minute)
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementFailed || got.Error == "" || len(h.servers["web-1"].rules) != 0 || len(h.edge.revoked) != 1 {
		t.Fatalf("%+v, rules %v, edge %v", got, h.servers["web-1"].rules, h.edge.revoked)
	}
}

// One machine can have two names: two entries in kyuu.yaml, or its entry and the one of `kyuu defend /`.
func TestTwoNamesForOneServer(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{}, "web-1", "web-2")
	h.servers["web-2"] = h.servers["web-1"]
	first, second := h.block("web-1", "203.0.113.7", false), h.block("web-2", "203.0.113.8", false)
	for range 2 {
		if rep := h.minute(); len(rep.Outcomes) != 0 || len(rep.Errors) != 0 {
			t.Fatalf("a machine that is in order was corrected: %+v", rep)
		}
	}
	if got := h.inEffect("web-1"); !slices.Equal(got, []string{first.ID, second.ID}) {
		t.Fatalf("in effect: %v", got)
	}
	checks, err := h.e.Checks(context.Background())
	if err != nil || len(checks) != 2 {
		t.Fatalf("checks %+v, err %v", checks, err)
	}
	for _, c := range checks {
		if c.Ledger != 1 || c.Rules != 1 || c.Differ != 0 {
			t.Errorf("check: %+v", c)
		}
	}
	if _, err := h.e.Rollback(context.Background(), first.ID, "owner", ""); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if got := h.inEffect("web-1"); !slices.Equal(got, []string{second.ID}) || countLedger(t, h, LedgerEnforcementCorrected) != 0 {
		t.Fatalf("in effect after one rollback: %v, ledger %v", got, h.ledgerActions())
	}
	if rep, err := h.e.Off(context.Background(), "owner"); err != nil || len(rep.Errors) != 0 || len(h.inEffect("web-1")) != 0 {
		t.Fatalf("stop: %+v, err %v, in effect %v", rep, err, h.inEffect("web-1"))
	}

	// A person runs the script of a draft for the first name. The check under the second name can come before the other.
	draft := h.process(blockCand("web-1", "203.0.113.9", true, false)).Outcomes[0].Record
	byHand := EnforceRequest{Op: EnforceApply, ID: draft.ID, Kind: ActionBlockSource, Src: "203.0.113.9", Expires: h.now.Add(time.Hour)}
	if _, err := h.Enforce(context.Background(), "web-1", byHand); err != nil {
		t.Fatal(err)
	}
	h.e.check(context.Background(), "web-2")
	h.minute()
	if got := h.get(draft.ID); got.Status != core.EnforcementActive || !h.blocks("web-1", "203.0.113.9") {
		t.Fatalf("draft run by hand: %+v, in effect %v", got, h.inEffect("web-1"))
	}
}

// `kyuu defend /` acts on a machine that kyuu.yaml does not list.
func TestServerThatIsNotConfigured(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.addServer("local-rootfs")
	names := func() (out []string) {
		checks, err := h.e.Checks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range checks {
			out = append(out, c.Server)
		}
		return out
	}
	if got := names(); !slices.Equal(got, []string{"web-1"}) {
		t.Fatalf("nothing was done there: %v", got)
	}
	h.block("local-rootfs", "203.0.113.7", false)
	stray := EnforceRequest{Op: EnforceApply, ID: "enf_f00000000000", Kind: ActionBlockSource, Src: "203.0.113.9", Expires: h.now.Add(time.Hour)}
	if _, err := h.Enforce(ctx, "local-rootfs", stray); err != nil {
		t.Fatal(err)
	}
	if got := names(); !slices.Equal(got, []string{"local-rootfs", "web-1"}) {
		t.Fatalf("checks: %v", got)
	}
	rep, err := h.e.Off(ctx, "owner")
	if err != nil || len(rep.Errors) != 0 || !slices.Contains(rep.Cleared, "local-rootfs") || len(h.servers["local-rootfs"].rules) != 0 {
		t.Fatalf("stop: %+v, err %v, rules %v", rep, err, h.servers["local-rootfs"].rules)
	}
}
