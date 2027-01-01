package containment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const day = 24 * time.Hour

// used records that somebody used the console from an address.
func (h *enforceHarness) used(addr string) {
	h.t.Helper()
	if err := h.store.SeeOwner(context.Background(), core.Owner{Address: core.ClientKey(addr), How: core.OwnerByConsole, FirstSeen: h.clock(), LastSeen: h.clock()}); err != nil {
		h.t.Fatal(err)
	}
}

// The owner used an internal decoy from home, or mistyped the password a few times.
func TestOwnerIsNotBlockedWithoutAPerson(t *testing.T) {
	ctx := context.Background()
	login := func(addr, how string, ago time.Duration, open bool) func(*enforceHarness) string {
		return func(h *enforceHarness) string {
			h.servers["web-1"].logins = []simLogin{{addr, how, "deploy", h.now.Add(-ago), open}}
			return "deploy"
		}
	}
	for name, tc := range map[string]struct {
		source string
		// known brings KYUU to know the owner and returns what the request says about it.
		known func(h *enforceHarness) string
		// blocked: this address is not one of the owner's.
		blocked bool
	}{
		"logged in with a key yesterday": {known: login("203.0.113.7", core.OwnerByKey, day, false)},
		"on another server": {known: func(h *enforceHarness) string {
			h.addServer("web-2")
			h.servers["web-2"].logins = []simLogin{{"203.0.113.7", core.OwnerByKey, "root", h.now.Add(-day), false}}
			h.e = h.enforcer(ModeAuto, core.EnforcementRules{})
			h.minute()
			return "on web-2 as root"
		}},
		"logged in with a password, still open": {known: login("203.0.113.7", core.OwnerByPass, time.Hour, true)},
		"logged in, nobody knows how, open":     {known: login("203.0.113.7", core.OwnerByLogin, 0, true)},
		"uses the console":                      {known: func(h *enforceHarness) string { h.used("203.0.113.7"); return "console" }},
		"added by hand": {known: func(h *enforceHarness) string {
			if _, err := h.e.AddOwner(ctx, "203.0.113.0/29", "cli:alice"); err != nil {
				t.Fatal(err)
			}
			h.wait(300 * day)
			return "by hand"
		}},
		"another server of the owner": {source: "2001:db8:1:2:ffff::9", known: func(h *enforceHarness) string {
			h.own = []core.Owner{{Address: "2001:db8:1:2::/64", How: core.OwnerServer, Server: "web-2"}}
			return "web-2"
		}},
		"another address of the same home": {source: "2001:db8:1:2:ffff::9", known: login("2001:db8:1:2::7", core.OwnerByKey, day, false)},
		"a network with the owner in it":   {source: "203.0.113.0/26", known: login("203.0.113.7", core.OwnerByKey, day, false)},

		"logged in with a password, over":       {blocked: true, known: login("203.0.113.7", core.OwnerByPass, time.Hour, false)},
		"logged in with a key, a long time ago": {blocked: true, known: login("203.0.113.7", core.OwnerByKey, 31*day, false)},
		"used the console a long time ago": {blocked: true, known: func(h *enforceHarness) string {
			h.used("203.0.113.7")
			h.wait(31 * day)
			return ""
		}},
		"the login from another address":    {blocked: true, known: login("203.0.113.8", core.OwnerByKey, day, false)},
		"another home of the same provider": {blocked: true, source: "2001:db8:1:3::7", known: login("2001:db8:1:2::7", core.OwnerByKey, day, false)},
		"a person said that this is not theirs": {blocked: true, known: func(h *enforceHarness) string {
			h.used("203.0.113.7")
			if _, err := h.e.RemoveOwner(ctx, "203.0.113.7", "cli:alice"); err != nil {
				t.Fatal(err)
			}
			h.wait(time.Hour)
			h.used("203.0.113.7")
			return login("203.0.113.7", core.OwnerByKey, time.Minute, true)(h)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{Allow: []string{"block_source"}})
			says, source := tc.known(h), firstNonEmpty(tc.source, "203.0.113.7")
			rep := h.process(blockCand("web-1", source, true, true))
			if len(rep.Outcomes) != 1 || len(rep.Errors) != 0 {
				t.Fatalf("%+v", rep)
			}
			rec, addr := h.get(rep.Outcomes[0].Record.ID), strings.TrimSuffix(source, "/26")
			if blocked := h.blocks("web-1", addr); blocked != tc.blocked {
				t.Fatalf("blocked %v: %+v", blocked, rec)
			}
			if tc.blocked {
				if rec.Owner != nil || rec.Status != core.EnforcementActive {
					t.Fatalf("%+v", rec)
				}
				return
			}
			if rep.Outcomes[0].Event != EventQueued || rec.Status != core.EnforcementPending || rec.Verdict != string(VerdictAsk) || rec.Reason != askAbout(rec.Owner) || rec.Trial != nil {
				t.Fatalf("%s: %+v", rep.Outcomes[0].Event, rec)
			}
			if len(h.edge.applied) != 0 || countLedger(t, h, LedgerEnforcementQueued) != 1 {
				t.Fatalf("edge %v, ledger %v", h.edge.applied, h.ledgerActions())
			}
			if n := h.notices; len(n) != 1 || n[0].Event != "pending" || n[0].Owner == nil || !strings.Contains(n[0].Owner.Sign(), says) {
				t.Fatalf("the request does not say who it is: %+v", n)
			}
			// The attack goes on, and a person knows better.
			if rep := h.process(blockCand("web-1", source, true, true)); len(rep.Outcomes) != 0 {
				t.Fatalf("asked twice: %+v", rep)
			}
			got, err := h.e.Approve(ctx, rec.ID, "cli:alice", "cli")
			if err != nil || got.Status != core.EnforcementActive || got.Owner == nil || !h.blocks("web-1", addr) || h.life("web-1", rec.ID) != 24*time.Hour {
				t.Fatalf("%v %+v", err, got)
			}
			if h.minute(); !h.blocks("web-1", addr) {
				t.Fatal("KYUU took back what a person approved")
			}
		})
	}
}

// An action that a person decides on anyway says whom it would hit.
func TestRequestNamesTheOwner(t *testing.T) {
	h := newEnforceHarness(t, ModeApproveOnly, core.EnforcementRules{})
	h.used("203.0.113.7")
	rep := h.process(blockCand("web-1", "203.0.113.7", true, true), blockCand("web-1", "203.0.113.8", true, true))
	if len(rep.Outcomes) != 2 || len(h.notices) != 2 {
		t.Fatalf("%+v %+v", rep, h.notices)
	}
	for i, address := range []string{"203.0.113.7", ""} {
		o := h.get(rep.Outcomes[i].Record.ID).Owner
		if (o != nil) != (address != "") || o != nil && (o.Address != address || h.notices[i].Owner == nil) {
			t.Errorf("%d: %+v", i, o)
		}
	}
}

// KYUU blocked an address, and then the owner turns up there.
func TestBlockIsTakenBackWhenItHitsTheOwner(t *testing.T) {
	for name, server := range map[string]string{"on a server": "web-1", "at the edge only": "shop"} {
		t.Run(name, func(t *testing.T) {
			h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
			rec := h.block(server, "203.0.113.7", true)
			other := h.block(server, "203.0.113.8", true)
			h.minute()
			h.notices = nil
			h.used("203.0.113.7")
			rep := h.minute()
			if got := h.get(rec.ID); got.Status != core.EnforcementRolledBack || h.blocks("web-1", "203.0.113.7") || len(h.edge.revoked) != 1 || !strings.Contains(got.Error, "console") {
				t.Fatalf("%+v, edge %v", got, h.edge.revoked)
			}
			if got := h.get(other.ID); got.Status != core.EnforcementActive || len(rep.Errors) != 0 {
				t.Fatalf("%+v, %v", got, rep.Errors)
			}
			if n := h.notices; len(n) != 1 || n[0].Event != "undone" || n[0].ActionID != rec.ID || !strings.Contains(n[0].Reason, "console") {
				t.Fatalf("%+v", n)
			}
			if rep := h.process(blockCand(server, "203.0.113.7", true, true)); len(rep.Outcomes) != 1 || rep.Outcomes[0].Event != EventQueued {
				t.Fatalf("it comes back: %+v", rep)
			}
		})
	}
}

// The owner logs in from a hotel, and the server cannot be reached.
func TestBlockOfTheOwnerIsTakenBackOnceTheServerAnswers(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	rec := h.block("web-1", "203.0.113.7", false)
	h.notices = nil
	h.used("203.0.113.7")
	h.servers["web-1"].lose = 2 // the logins, and the undo
	h.minute()
	h.minute()
	if len(h.notices) != 0 {
		t.Fatalf("undone, KYUU says, and nobody confirmed it: %+v", h.notices)
	}
	h.minute()
	if got := h.get(rec.ID); got.Status != core.EnforcementRolledBack || h.blocks("web-1", "203.0.113.7") || len(h.notices) != 1 {
		t.Fatalf("%+v %+v", got, h.notices)
	}
}

// A port that is closed or limited stays open to the owner, also at an address that is new.
func TestPortStaysOpenToTheOwner(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	web := h.servers["web-1"]
	web.logins = []simLogin{{"203.0.113.7", core.OwnerByKey, "deploy", h.now.Add(-day), false}}
	rep := h.process(portCand("web-1", "ollama", 11434, core.RiskHigh, true))
	rec := h.get(rep.Outcomes[0].Record.ID)
	allowed := func() []string { return web.rules[rec.ID].req.Allow }
	if want := []string{"198.51.100.0/24", "203.0.113.7/32"}; rec.Status != core.EnforcementActive || !slices.Equal(allowed(), want) {
		t.Fatalf("%v: %+v", allowed(), rec)
	}
	if rep := h.minute(); len(rep.Outcomes) != 0 {
		t.Fatalf("%+v", rep)
	}
	h.used("2001:db8:5::1")
	ends := web.rules[rec.ID].ends
	if rep := h.minute(); len(rep.Outcomes) != 1 || !slices.Contains(allowed(), "2001:db8:5::/64") || !web.rules[rec.ID].ends.Equal(ends) {
		t.Fatalf("%v: %+v", allowed(), rep)
	}
	if rep := h.minute(); len(rep.Outcomes) != 0 || countLedger(t, h, LedgerEnforcementCorrected) != 1 {
		t.Fatalf("%+v %v", rep, h.ledgerActions())
	}
	for i := range MaxEnforceAllows {
		h.wait(time.Second)
		h.used(fmt.Sprintf("192.0.2.%d", i))
	}
	if h.minute(); len(allowed()) != MaxEnforceAllows || !slices.Contains(allowed(), "198.51.100.0/24") || !slices.Contains(allowed(), "192.0.2.127/32") {
		t.Fatalf("%v", allowed())
	}
}

// A person blocks a network. The owner's open connections from there go on, unless it is their address that is blocked.
func TestOwnersConnectionsFromABlockedNetworkGoOn(t *testing.T) {
	for src, want := range map[string][]string{
		"203.0.113.0/26": {"203.0.113.7/32"}, "203.0.113.7": nil, "2001:db8:1::/48": {"2001:db8:1:2::/64"}, "2001:db8:1:2::9": nil, "203.0.113.64/26": nil,
	} {
		h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{Allow: []string{"block_source"}})
		h.used("203.0.113.7")
		h.used("2001:db8:1:2::7")
		out, err := h.e.ProcessDirect(context.Background(), blockCand("web-1", src, true, false), time.Hour, "cli:alice", "", false)
		if err != nil || out.Event != EventExecuted {
			t.Fatalf("%s: %+v %v", src, out, err)
		}
		if got := h.servers["web-1"].last[EnforceApply].Owners; !slices.Equal(got, want) {
			t.Errorf("%s: owners %v, want %v", src, got, want)
		}
	}
}

// ownWAFRules stands for what internal/app puts between the enforcer and the controller.
type ownWAFRules struct{ *HotDeployController }

func (r *ownWAFRules) RollbackWAFRule(ctx context.Context, id, actor, reason string) (core.EnforcementRecord, error) {
	_, err := r.RollbackAction(ctx, id, actor, reason)
	rec, gerr := r.cfg.Store.GetEnforcementRecord(ctx, id)
	return rec, errors.Join(err, gerr)
}

// ownWAFHarness is a zone at Cloudflare that KYUU changes by itself, and the enforcer that looks after the rules.
func ownWAFHarness(t *testing.T, edit func(*HotDeployConfig)) (h *approveHarness, e *Enforcer, notices *[]core.EnforcementNotice) {
	t.Helper()
	notices = new([]core.EnforcementNotice)
	rules := &ownWAFRules{}
	h = newApproveHarness(t, func(c *HotDeployConfig) {
		var err error
		if e, err = NewEnforcer(EnforcerConfig{
			Store: c.Store, Ledger: c.Ledger, Clock: c.Clock, WAFRules: rules, Actor: "kyuu-enforcement",
			Notify: func(_ context.Context, n core.EnforcementNotice) { *notices = append(*notices, n) },
		}); err != nil {
			t.Fatal(err)
		}
		c.Mode, c.WAFApproverID, c.Enforcer = ModeAuto, "operator", e
		if edit != nil {
			edit(c)
		}
	})
	rules.HotDeployController = h.ctrl
	return h, e, notices
}

func (h *approveHarness) used(addr string) {
	h.t.Helper()
	if err := h.store.SeeOwner(context.Background(), core.Owner{Address: core.ClientKey(addr), How: core.OwnerByConsole, LastSeen: h.now}); err != nil {
		h.t.Fatal(err)
	}
}

// KYUU also writes rules at Cloudflare by itself. One against an address of the owner waits for a person, one against
// everybody who does something leaves the owner alone.
func TestAutomaticWAFRuleLeavesTheOwnerAlone(t *testing.T) {
	ctx := context.Background()
	h, e, notices := ownWAFHarness(t, nil)
	against := func(actor string, p cloudflare.WAFRulePredicate) (WAFRuleDeployResult, core.EnforcementRecord) {
		t.Helper()
		res, err := h.ctrl.DeployWAFRule(ctx, WAFRuleDeployRequest{Spec: cloudflare.WAFRuleSpec{
			Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour, Predicate: p, Actor: actor,
		}, Confirmed: true})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := h.store.GetEnforcementRecord(ctx, res.ActionID)
		if err != nil {
			t.Fatal(err)
		}
		return res, rec
	}
	from := func(source string) cloudflare.WAFRulePredicate {
		return cloudflare.WAFRulePredicate{SourceIPs: []string{source}}
	}
	h.used("203.0.113.7")

	res, asked := against(cloudflare.AutoDefenseApproverID, from("203.0.113.7"))
	if res.Status != "queued_approval" || len(h.zone.live()) != 0 || asked.Status != core.EnforcementPending || asked.Owner == nil || asked.Owner.How != core.OwnerByConsole {
		t.Fatalf("%+v, %d rules", asked, len(h.zone.live()))
	}
	if res, _ := against(cloudflare.AutoDefenseApproverID, from("203.0.113.7")); !res.Reused || res.ActionID != asked.ID {
		t.Fatalf("asked twice: %+v", res)
	}

	// A rule without a source is against everybody. A person decides, and the owner is left alone all the same.
	path := cloudflare.WAFRulePredicate{PathPrefixes: []string{"/old-admin"}}
	_, pattern := against(cloudflare.AutoDefenseApproverID, path)
	if pattern.Status != core.EnforcementPending || pattern.Reason != "all_visitors" || pattern.WaitsWithAttack() || len(h.zone.live()) != 0 {
		t.Fatalf("%+v, %d rules", pattern, len(h.zone.live()))
	}
	if pattern, err := e.Approve(ctx, pattern.ID, "cli:operator", "cli"); err != nil || pattern.Status != core.EnforcementActive {
		t.Fatalf("%+v %v", pattern, err)
	}
	pattern, _ = h.store.GetEnforcementRecord(ctx, pattern.ID)
	if live := h.zone.live(); len(live) != 1 || !strings.Contains(live[0]["expression"].(string), "203.0.113.7") {
		t.Fatalf("%v", live)
	}
	h.used("203.0.113.9")
	if res, _ := against(cloudflare.AutoDefenseApproverID, path); !res.Reused || res.ActionID != pattern.ID || len(h.zone.live()) != 1 {
		t.Fatalf("a new address of the owner puts the same rule there once more: %+v, %d rules", res, len(h.zone.live()))
	}
	spec := cloudflare.WAFRuleSpec{Backend: cloudflare.WAFBackendCloudflare, Action: cloudflare.WAFActionManagedChallenge, TTL: 2 * time.Hour, Predicate: path}
	if !h.ctrl.SameWAFRule(spec, pattern) {
		t.Fatalf("the rule counts as another one: %+v", pattern.Receipts)
	}
	if spec.Predicate.PathPrefixes = []string{"/old-shop"}; h.ctrl.SameWAFRule(spec, pattern) {
		t.Fatal("another rule counts as the same one")
	}
	if _, err := h.ctrl.RollbackAction(ctx, pattern.ID, "cli:operator", ""); err != nil {
		t.Fatal(err)
	}

	// The owner turns up where KYUU blocks. What a person asked for stays.
	_, own := against(cloudflare.AutoDefenseApproverID, from("203.0.113.8"))
	if own.Status != core.EnforcementActive || own.Owner != nil || len(h.zone.live()) != 1 {
		t.Fatalf("%+v", own)
	}
	*notices = nil
	h.used("203.0.113.8")
	if rep, err := e.ExpireDue(ctx); err != nil || len(rep.Errors) != 0 || len(h.zone.live()) != 0 || h.status(own.ID) != core.EnforcementRolledBack {
		t.Fatalf("%+v %v, %d rules, %s", rep, err, len(h.zone.live()), h.status(own.ID))
	}
	if n := *notices; len(n) != 1 || n[0].Event != "undone" || n[0].ActionID != own.ID || !strings.Contains(n[0].Reason, "console") {
		t.Fatalf("%+v", n)
	}
	_, theirs := against("cli:alice", from("203.0.113.9"))
	if _, err := e.ExpireDue(ctx); err != nil || len(h.zone.live()) != 1 || h.status(theirs.ID) != core.EnforcementActive {
		t.Fatalf("%v, %d rules, %s", err, len(h.zone.live()), h.status(theirs.ID))
	}
}

// nginx cannot match some IPv6 networks. The rule is written without such an address, not left out.
func TestLocalWAFRuleLeavesOutWhatTheProxyCannotMatch(t *testing.T) {
	dir := t.TempDir()
	h, _, _ := ownWAFHarness(t, func(c *HotDeployConfig) {
		local, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
			Enabled: true, Engine: "nginx", SnippetDir: dir, Runner: &stubLocalWAFRunner{}, Ledger: c.Ledger.(*security.Ledger), Clock: c.Clock,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.LocalWAF = local
	})
	h.used("203.0.113.7")
	h.used("2001:db8:1::7")
	h.used("2001:db8:1:2::7")
	id := h.queue(func(s *cloudflare.WAFRuleSpec) {
		s.Backend, s.Predicate = cloudflare.WAFBackendLocalNginx, cloudflare.WAFRulePredicate{PathPrefixes: []string{"/old-admin"}}
	})
	res, err := h.ctrl.ApproveWAFRule(context.Background(), id, "cli:operator", "cli")
	if rec := res.Record; err != nil || rec.Status != core.EnforcementActive || !strings.Contains(rec.Receipts[receiptWAFOwners], "203.0.113.7") || strings.Contains(rec.Receipts[receiptWAFOwners], "2001:db8:1::/64") {
		t.Fatalf("%v %q", err, rec.Receipts[receiptWAFOwners])
	}
}

// Another part of KYUU asks for the block of an address, and a person decides on everything.
func TestFirewallRequestNamesTheOwner(t *testing.T) {
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	h.used("203.0.113.7")
	ctrl, err := NewHotDeployController(HotDeployConfig{
		Mode: ModeAuto, AllowFirewallHotDeploy: true, Enforcer: h.e, Store: h.store, Ledger: h.ledger, Clock: h.clock, NewID: h.e.cfg.NewID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for mode, source := range map[Mode]string{ModeAuto: "203.0.113.7", ModeApproveOnly: "203.0.113.0/28"} {
		res, err := ctrl.HotDeployFirewallRule(context.Background(), FirewallHotDeployRequest{
			TargetID: "web-1", Kind: ActionBlockSource, Source: source, Severity: core.RiskHigh, Confirmed: true, TTL: time.Hour, ModeOverride: mode,
		})
		if err != nil || res.Status != "queued_approval" || mode == ModeAuto && !strings.Contains(res.Summary, "console") {
			t.Fatalf("%s: %+v %v", mode, res, err)
		}
		if rec := h.get(res.ActionID); rec.Status != core.EnforcementPending || rec.Owner == nil || rec.Owner.Address != "203.0.113.7" || h.blocks("web-1", "203.0.113.7") {
			t.Fatalf("%s: %+v", mode, rec)
		}
	}
}

func TestOwnerList(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	list := func() string {
		t.Helper()
		owners, err := h.e.Owners(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, o := range owners {
			line := o.Address + " " + o.How
			if o.Removed {
				line += " removed"
			}
			out = append(out, line)
		}
		return strings.Join(out, ", ")
	}
	want := func(want string) {
		t.Helper()
		if got := list(); got != want {
			t.Fatalf("\n got %s\nwant %s", got, want)
		}
	}
	h.used("203.0.113.7")
	h.wait(20 * day)
	h.servers["web-1"].logins = []simLogin{{"203.0.113.9", core.OwnerByPass, "deploy", h.now, true}}
	h.minute()
	for address, listed := range map[string]string{"203.0.113.8": "203.0.113.8", " 2001:db8:1:2::7 ": "2001:db8:1:2::/64", "203.0.113.65/28": "203.0.113.64/28"} {
		if o, err := h.e.AddOwner(ctx, address, "cli:alice"); err != nil || o.Address != listed {
			t.Fatalf("%q: %+v %v", address, o, err)
		}
	}
	for _, address := range []string{"", "home", "0.0.0.0/0", "203.0.0.0/8", "2001::/16", "127.0.0.1", "::1", "fe80::1%en0", "203.0.113.7; reboot"} {
		if _, err := h.e.AddOwner(ctx, address, "cli:alice"); !errors.Is(err, ErrEnforcementInvalid) {
			t.Errorf("%q was accepted: %v", address, err)
		}
	}
	want("2001:db8:1:2::/64 hand, 203.0.113.64/28 hand, 203.0.113.8 hand, 203.0.113.7 console, 203.0.113.9 password")

	h.wait(11 * day)
	h.servers["web-1"].logins = nil
	h.minute()
	want("2001:db8:1:2::/64 hand, 203.0.113.64/28 hand, 203.0.113.8 hand")
	if _, err := h.e.RemoveOwner(ctx, "2001:db8:1:2::99", "cli:alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.e.RemoveOwner(ctx, "203.0.113.7", "cli:alice"); !errors.Is(err, ErrOwnerNotListed) {
		t.Fatalf("not on the list: %v", err)
	}
	want("2001:db8:1:2::/64 hand removed, 203.0.113.64/28 hand, 203.0.113.8 hand")
	if countLedger(t, h, LedgerOwnerAdded) != 3 || countLedger(t, h, LedgerOwnerRemoved) != 1 {
		t.Fatalf("%v", h.ledgerActions())
	}
	h.wait(30 * day)
	h.minute()
	want("203.0.113.64/28 hand, 203.0.113.8 hand")
}

// A server without rules is asked now and then, and never for more than is new.
func TestServersAreAskedForLogins(t *testing.T) {
	ctx := context.Background()
	h := newEnforceHarness(t, ModeAuto, core.EnforcementRules{})
	web := h.servers["web-1"]
	asked := func() (n int) {
		for _, r := range h.reqs {
			if r == "web-1 logins" {
				n++
			}
		}
		h.reqs = nil
		return n
	}
	h.minute()
	if n := asked(); n != 1 || web.last[EnforceLogins].Since != ownerFor {
		t.Fatalf("at the start: %d times, of the last %s", n, web.last[EnforceLogins].Since)
	}
	for range 60 {
		h.minute()
	}
	if n := asked(); n != 4 || web.last[EnforceLogins].Since != 20*time.Minute {
		t.Fatalf("within an hour: %d times, of the last %s", n, web.last[EnforceLogins].Since)
	}

	// The login of the time without an answer is not lost.
	web.down = true
	web.logins = []simLogin{{"203.0.113.7", core.OwnerByKey, "deploy", h.now.Add(time.Hour), false}}
	h.wait(2 * time.Hour)
	h.minute()
	web.down = false
	h.minute()
	if owners, err := h.e.Owners(ctx); err != nil || len(owners) != 1 || !owners[0].LastSeen.Equal(web.logins[0].at) {
		t.Fatalf("%+v %v", owners, err)
	}

	// Not every sshd writes to the journal. Whom a block would hit is then for a person to say.
	web.noJournal = true
	rec := h.process(blockCand("web-1", "203.0.113.8", true, false)).Outcomes[0].Record
	if rec.Status != core.EnforcementPending || rec.Reason != string(core.AskLoginsUnread) {
		t.Fatalf("%+v", rec)
	}
	if _, err := h.e.Approve(ctx, rec.ID, "cli:alice", "cli"); err != nil {
		t.Fatal(err)
	}
	h.minute()
	if ck := h.e.lastCheck(ctx, "web-1"); ck.Error != "" || ck.LoginsError == "" || ck.Differ != 0 || ck.Rules != 1 {
		t.Fatalf("%+v", ck)
	}
	web.noJournal = false
	if h.minute(); h.e.lastCheck(ctx, "web-1").LoginsError != "" {
		t.Fatalf("%+v", h.e.lastCheck(ctx, "web-1"))
	}

	// The script of an earlier KYUU cannot tell either, and takes no new action. What it blocks already stays on record.
	web.oldScript = true
	h.minute()
	if ck := h.e.lastCheck(ctx, "web-1"); ck.Error != "" || ck.LoginsError != ErrEnforceScriptOld.Error() || ck.Rules != 1 {
		t.Fatalf("%+v", ck)
	}
	out, err := h.e.ProcessDirect(ctx, blockCand("web-1", "203.0.113.9", true, false), time.Hour, "cli:alice", "", false)
	if !errors.Is(err, ErrEnforceScriptOld) || out.Record.Status != core.EnforcementFailed || !strings.Contains(out.Record.Error, "kyuu-target-init.sh --enforce") {
		t.Fatalf("%+v %v", out.Record, err)
	}
}
