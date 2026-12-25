package containment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// waitingSide is one of the ways in which KYUU puts something into effect by itself.
type waitingSide struct {
	asks, acts func() (status, id string) // the same action, left to a person and taken directly
	inEffect   func() bool
	later      func(time.Duration)
	now        func() time.Time
	e          *Enforcer
	store      EnforcementStore
	mem        *memEnforcementStore
	hook       func(beforeSwap func(core.EnforcementRecord) error)
	ledger     AuditLedger
}

const attacker = "203.0.113.7"

func firewallSide(t *testing.T, req FirewallHotDeployRequest) (*enforceHarness, waitingSide) {
	t.Helper()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	st := &hookedStore{memEnforcementStore: h.store}
	h.e.cfg.Store = st
	ctrl := reuseController(t, h, ModeAuto, st)
	req.TargetID, req.Severity, req.Confirmed, req.TTL = "web-1", core.RiskHigh, true, time.Hour
	deploy := func(mode Mode) (string, string) {
		t.Helper()
		req.ModeOverride = mode
		res, err := ctrl.HotDeployFirewallRule(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return res.Status, res.ActionID
	}
	return h, waitingSide{
		asks:     func() (string, string) { return deploy(ModeApproveOnly) },
		acts:     func() (string, string) { return deploy("") },
		inEffect: func() bool { return len(h.inEffect("web-1")) > 0 },
		later:    func(d time.Duration) { h.wait(d); h.minute() },
		now:      h.clock, e: h.e, store: st, mem: h.store, ledger: h.ledger,
		hook: func(f func(core.EnforcementRecord) error) { st.onSwap = f },
	}
}

func processSide(t *testing.T, h *enforceHarness, s waitingSide, c Candidate) waitingSide {
	s.acts = func() (string, string) {
		t.Helper()
		rep := h.process(c)
		if len(rep.Errors) != 0 {
			t.Fatal(rep.Errors)
		}
		if len(rep.Outcomes) != 1 {
			return "nothing done", ""
		}
		if o := rep.Outcomes[0]; o.Event != EventExecuted {
			return o.Event, o.Record.ID
		}
		return "applied", rep.Outcomes[0].Record.ID
	}
	return s
}

func wafSide(t *testing.T, spec cloudflare.WAFRuleSpec, edit func(*HotDeployConfig)) (*approveHarness, waitingSide) {
	t.Helper()
	h, e, _ := ownWAFHarness(t, edit)
	deploy := func(mode Mode) (string, string) {
		t.Helper()
		res, err := h.ctrl.DeployWAFRule(context.Background(), WAFRuleDeployRequest{Spec: spec, ModeOverride: mode, Confirmed: true})
		if err != nil {
			t.Fatal(err)
		}
		return res.Status, res.ActionID
	}
	return h, waitingSide{
		asks:     func() (string, string) { return deploy(ModeApproveOnly) },
		acts:     func() (string, string) { return deploy("") },
		inEffect: func() bool { return len(h.zone.live()) > 0 },
		later: func(d time.Duration) {
			h.now = h.now.Add(d)
			if _, err := e.ExpireDue(context.Background()); err != nil {
				t.Fatal(err)
			}
		},
		now: func() time.Time { return h.now }, e: e, store: h.store, mem: h.store.memEnforcementStore, ledger: h.ctrl.cfg.Ledger,
		hook: func(f func(core.EnforcementRecord) error) { h.store.onSwap = f },
	}
}

func waitingSides() map[string]func(*testing.T) waitingSide {
	block := FirewallHotDeployRequest{Kind: ActionBlockSource, Source: attacker}
	from := cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: time.Hour,
		Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{attacker}},
	}
	return map[string]func(*testing.T) waitingSide{
		"block": func(t *testing.T) waitingSide { _, s := firewallSide(t, block); return s },
		"port limit": func(t *testing.T) waitingSide {
			_, s := firewallSide(t, FirewallHotDeployRequest{Kind: ActionRateLimitPort, Port: 443, RatePerSec: 20, Burst: 40})
			return s
		},
		// The source touched a decoy on the outside first. Then it used one from the inside.
		"decoy": func(t *testing.T) waitingSide {
			h, s := firewallSide(t, block)
			return processSide(t, h, s, blockCand("web-1", attacker, true, true))
		},
		"finding": func(t *testing.T) waitingSide {
			h, s := firewallSide(t, block)
			s = processSide(t, h, s, portCand("web-1", "ollama", 11434, core.RiskCritical, true))
			mode := func(m Mode) {
				if err := h.e.SetMode(context.Background(), m, "cli:alice"); err != nil {
					t.Fatal(err)
				}
			}
			acts := s.acts
			s.asks = func() (string, string) {
				mode(ModeApproveOnly)
				defer mode(ModeAuto)
				if event, id := acts(); event != EventQueued {
					return event, id
				}
				return "queued_approval", openRecords(t, h.store)[0].ID
			}
			return s
		},
		"cloudflare": func(t *testing.T) waitingSide { _, s := wafSide(t, from, nil); return s },
		"nginx": func(t *testing.T) waitingSide {
			spec, dir := from, t.TempDir()
			spec.Backend, spec.Action = cloudflare.WAFBackendLocalNginx, cloudflare.WAFActionBlock
			var local *cloudflare.LocalWAFDriver
			_, s := wafSide(t, spec, func(c *HotDeployConfig) {
				var err error
				if local, err = cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
					Enabled: true, Engine: "nginx", SnippetDir: dir, Runner: &stubLocalWAFRunner{}, Ledger: c.Ledger.(*security.Ledger), Clock: c.Clock,
				}); err != nil {
					t.Fatal(err)
				}
				c.LocalWAF = local
			})
			s.inEffect = func() bool {
				rules, err := local.Inspect(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				return len(rules) > 0
			}
			return s
		},
	}
}

// A source touched a decoy that anybody can find, and a person is asked about it. Minutes later it attacks. The request
// that waits does not stand in the way of the block: it becomes the block.
func TestWaitingRequestIsCarriedOutWhenItsSourceAttacks(t *testing.T) {
	ctx := context.Background()
	for name, open := range waitingSides() {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			status, asked := s.asks()
			if status != "queued_approval" || s.inEffect() {
				t.Fatalf("%s, in effect %v", status, s.inEffect())
			}
			s.later(10 * time.Minute)
			status, acted := s.acts()
			recs := openRecords(t, s.store)
			if status != "applied" || acted != asked || !s.inEffect() || len(recs) != 1 {
				t.Fatalf("%s as %s, in effect %v, want the request %s carried out: %+v", status, acted, s.inEffect(), asked, recs)
			}
			rec := recs[0]
			if rec.Status != core.EnforcementActive || !rec.Auto || !rec.CreatedAt.Equal(s.now()) || rec.Verdict != string(VerdictExecute) || rec.Reason == "approve_only_mode" {
				t.Fatalf("%+v", rec)
			}
			if rec.Kind != string(ActionRestrictServicePort) && !rec.ExpiresAt.Equal(s.now().Add(time.Hour)) && !rec.ExpiresAt.Equal(s.now().Add(24*time.Hour)) {
				t.Fatalf("it ends at %s, now is %s", rec.ExpiresAt, s.now())
			}
			// The ledger says that KYUU did it, and that the request had waited.
			entries, err := s.ledger.List()
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(entries, func(e security.LedgerEntry) bool { return e.Details["waited_since"] != "" }); i < 0 ||
				entries[i].Details["id"] != asked && entries[i].Details["action_id"] != asked || !isKYUUIdentity(entries[i].Actor) && entries[i].Actor != s.e.cfg.Actor {
				t.Fatalf("no word of it in the ledger: %+v", entries)
			}
			if _, err := s.e.Reject(ctx, asked, "web:operator", "web"); !errors.Is(err, ErrEnforcementNotPending) {
				t.Fatalf("somebody can still deny what is in effect: %v", err)
			}
			if again, id := s.acts(); again != "applied" && again != "nothing done" || id != "" && id != asked && rec.Kind != string(ActionRateLimitPort) {
				t.Fatalf("%s %s", again, id)
			}
			for _, r := range openRecords(t, s.store) {
				if _, err := s.e.Rollback(ctx, r.ID, "web:operator", ""); err != nil {
					t.Fatal(err)
				}
			}
			if s.inEffect() {
				t.Fatal("still in effect after the undo")
			}
		})
	}
}

// What a person has to decide on stays with the person.
func TestWaitingRequestGoesOnWaiting(t *testing.T) {
	ctx := context.Background()
	for _, side := range []string{"block", "decoy", "cloudflare"} {
		for name, tc := range map[string]struct {
			before, between func(t *testing.T, s waitingSide)
			owner           bool
		}{
			"the owner's address": {before: seenOwner, between: func(t *testing.T, s waitingSide) {
				if _, err := s.e.RemoveOwner(ctx, attacker, "cli:alice"); err != nil {
					t.Fatal(err)
				}
			}, owner: true},
			"the owner turned up there": {between: seenOwner, owner: true},
			"KYUU only writes by now":   {between: setMode(ModeDryRun)},
			"KYUU only asks by now":     {between: setMode(ModeApproveOnly)},
			"a person undid it once": {before: func(t *testing.T, s waitingSide) {
				_, id := s.acts()
				if _, err := s.e.Rollback(ctx, id, "web:operator", ""); err != nil {
					t.Fatal(err)
				}
				s.later(time.Minute)
			}},
		} {
			t.Run(side+"/"+name, func(t *testing.T) {
				s := waitingSides()[side](t)
				if tc.before != nil {
					tc.before(t, s)
				}
				status, asked := s.asks()
				if status != "queued_approval" {
					t.Fatal(status)
				}
				before, _ := s.store.GetEnforcementRecord(ctx, asked)
				s.later(10 * time.Minute)
				if tc.between != nil {
					tc.between(t, s)
				}
				status, id := s.acts()
				if still := (status == "queued_approval" || status == EventQueued) && id == asked || status == "nothing done"; !still && status != "simulated" || s.inEffect() {
					t.Fatalf("%s as %s, in effect %v", status, id, s.inEffect())
				}
				s.later(time.Minute) // whoever decides reads whom it would hit, also when KYUU learned of it after the request
				recs := openRecords(t, s.store)
				if len(recs) != 1 || recs[0].ID != asked || recs[0].Status != core.EnforcementPending || !recs[0].ExpiresAt.Equal(*before.ExpiresAt) || (recs[0].Owner != nil) != tc.owner {
					t.Fatalf("%+v", recs)
				}
			})
		}
	}
}

// Another action can have the same key. It is carried out for itself, and the request goes on waiting.
func TestAnotherActionDoesNotTakeTheRequest(t *testing.T) {
	limit := func(rate int) FirewallHotDeployRequest {
		return FirewallHotDeployRequest{TargetID: "web-1", Kind: ActionRateLimitPort, Port: 443, RatePerSec: rate, Burst: 40, TTL: time.Hour, Severity: core.RiskHigh, Confirmed: true}
	}
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	ctrl := reuseController(t, h, ModeAuto, h.store)
	asks := limit(5)
	asks.ModeOverride = ModeApproveOnly
	asked, err := ctrl.HotDeployFirewallRule(context.Background(), asks)
	if err != nil || asked.Status != "queued_approval" {
		t.Fatalf("%+v %v", asked, err)
	}
	done, err := ctrl.HotDeployFirewallRule(context.Background(), limit(20))
	if err != nil || done.Status != "applied" || done.ActionID == asked.ActionID || h.get(asked.ActionID).Status != core.EnforcementPending {
		t.Fatalf("%+v %v", done, err)
	}
	// The same with what a finding brings.
	stop := func(domain string) Candidate {
		return oobCand("web-1", "interactsh", []string{domain}, nil, core.RiskHigh, false)
	}
	if err := h.e.SetMode(context.Background(), ModeApproveOnly, "cli:alice"); err != nil {
		t.Fatal(err)
	}
	h.process(stop("a.example.net"))
	if err := h.e.SetMode(context.Background(), ModeAuto, "cli:alice"); err != nil {
		t.Fatal(err)
	}
	if rep := h.process(stop("b.example.net")); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventExecuted || len(openRecords(t, h.store)) != 4 {
		t.Fatalf("%+v, %d open", rep, len(openRecords(t, h.store)))
	}
}

// The decoy was used through a proxy that names its visitors, so a person is asked to block at Cloudflare as well. The
// automatic defence, which sees the same address attack, only thinks of the server.
func TestWaitingRequestKeepsItsChannels(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rep := h.process(blockCand("web-1", attacker, false, true))
	if len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued {
		t.Fatalf("%+v", rep)
	}
	req := blockRequest(attacker, core.RiskHigh, "")
	req.Confirmed = true
	res, err := reuseController(t, h, ModeAuto, h.store).HotDeployFirewallRule(context.Background(), req)
	if err != nil || res.Status != "applied" || res.ActionID != rep.Outcomes[0].Record.ID || !h.blocks("web-1", attacker) || !slices.Equal(h.edge.applied, []string{attacker}) {
		t.Fatalf("%+v %v, at the edge %v", res, err, h.edge.applied)
	}
}

// nginx does not take the rule. The request is over, and says why.
func TestWaitingRequestThatCannotBeCarriedOut(t *testing.T) {
	runner := &stubLocalWAFRunner{}
	h, _, _ := ownWAFHarness(t, func(c *HotDeployConfig) {
		local, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
			Enabled: true, Engine: "nginx", SnippetDir: t.TempDir(), Runner: runner, Ledger: c.Ledger.(*security.Ledger), Clock: c.Clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.LocalWAF = local
	})
	req := WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
		Backend: cloudflare.WAFBackendLocalNginx, Action: cloudflare.WAFActionBlock, TTL: time.Hour, Predicate: cloudflare.WAFRulePredicate{SourceIPs: []string{attacker}},
	}, ModeOverride: ModeApproveOnly, Confirmed: true}
	asked, err := h.ctrl.DeployWAFRule(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	runner.err, req.ModeOverride = errors.New("syntax error"), ""
	if res, err := h.ctrl.DeployWAFRule(context.Background(), req); err == nil || res.Status != "failed" {
		t.Fatalf("%+v %v", res, err)
	}
	rec, err := h.store.GetEnforcementRecord(context.Background(), asked.ActionID)
	if err != nil || rec.Status != core.EnforcementFailed || rec.Error == "" || len(h.store.recs) != 1 {
		t.Fatalf("%+v %v", rec, err)
	}
}

// A person approves or denies the request at the moment at which KYUU wants to carry it out. The person counts.
func TestAPersonDecidesFirst(t *testing.T) {
	ctx := context.Background()
	for _, side := range []string{"block", "decoy", "cloudflare", "nginx"} {
		for _, approve := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/approved=%v", side, approve), func(t *testing.T) {
				s := waitingSides()[side](t)
				_, asked := s.asks()
				s.later(time.Minute)
				decided := core.EnforcementRejected
				if approve {
					decided = core.EnforcementApplying
				}
				first := func(rec core.EnforcementRecord) error {
					if now, _ := s.mem.GetEnforcementRecord(ctx, asked); now.Status == core.EnforcementPending && rec.Actor != "web:operator" {
						now.Status, now.Actor, now.UpdatedAt = decided, "web:operator", s.now()
						return s.mem.PutEnforcementRecord(ctx, now)
					}
					return nil
				}
				s.hook(first)
				status, id := s.acts()
				rec, _ := s.mem.GetEnforcementRecord(ctx, asked)
				if status == "applied" || s.inEffect() || id != "" && id != asked || rec.Status != decided || rec.Actor != "web:operator" || len(s.mem.recs) != 1 {
					t.Fatalf("%s as %s, in effect %v, %+v", status, id, s.inEffect(), rec)
				}
			})
		}
	}
}

func seenOwner(t *testing.T, s waitingSide) {
	t.Helper()
	if err := s.store.SeeOwner(context.Background(), core.Owner{Address: attacker, How: core.OwnerByConsole, FirstSeen: s.now(), LastSeen: s.now()}); err != nil {
		t.Fatal(err)
	}
}

func setMode(m Mode) func(*testing.T, waitingSide) {
	return func(t *testing.T, s waitingSide) {
		t.Helper()
		if err := s.e.SetMode(context.Background(), m, "cli:alice"); err != nil {
			t.Fatal(err)
		}
	}
}
