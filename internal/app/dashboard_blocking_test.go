package app

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// answers is a write channel whose servers answer every request in the same way.
type answers map[string]func() (containment.EnforceReceipt, error)

func (a answers) Name() string { return "answers" }

func (a answers) Available(id string) bool { return a[id] != nil }

func (a answers) Enforce(_ context.Context, id string, req containment.EnforceRequest) (containment.EnforceReceipt, error) {
	rc, err := a[id]()
	if rc.Error == "invalid_op" && req.Op == containment.EnforceList {
		rc.Status, rc.Error = "ok", ""
	}
	return rc, err
}

func answer(status, failure string, logins, log bool) func() (containment.EnforceReceipt, error) {
	rc := containment.EnforceReceipt{Status: status, Error: failure, Backend: "nftables"}
	rc.LoginsRead.Open, rc.LoginsRead.Log = logins, log
	return func() (containment.EnforceReceipt, error) { return rc, nil }
}

func noAnswer() (containment.EnforceReceipt, error) {
	return containment.EnforceReceipt{}, errors.New("dial tcp 192.0.2.10:22: i/o timeout")
}

// newBlockingConsole is the console of a kyuu serve with these servers.
func newBlockingConsole(t *testing.T, host answers, enforcement core.EnforcementConfig) (*enforcementRuntime, *dashboardConsoleController, *dashboard.Server) {
	t.Helper()
	return newConsoleWith(t, slices.Sorted(maps.Keys(host)), enforcement, GlobalOptions{}, enforcementOptions{NoNotify: true, ReadOnly: true, Host: host})
}

func newConsoleWith(t *testing.T, servers []string, enforcement core.EnforcementConfig, g GlobalOptions, opts enforcementOptions) (*enforcementRuntime, *dashboardConsoleController, *dashboard.Server) {
	t.Helper()
	cfg := enforceTestConfig(t, t.TempDir())
	cfg.Enforcement = enforcement
	for _, id := range servers {
		cfg.Targets = append(cfg.Targets, core.TargetConfig{ID: id, Type: core.TargetTypeSSH, Host: "192.0.2.10", SSHUser: "kyuu-ro"})
	}
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	opts.Ledger = ledger
	rt, err := newEnforcementRuntime(g, &cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	c := dashboardConsoleConfig{Global: g, Config: &cfg, Store: st, Ledger: ledger, Enforcer: rt.enforcer, Interactive: true}
	if cfg.EnforcementEnabled() {
		c.EnforceRT = rt
	}
	console := newDashboardConsoleController(c)
	t.Cleanup(console.Close)
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, Ledger: ledger, AppConfig: &cfg, EnableInteractive: true, Console: console})
	if err != nil {
		t.Fatal(err)
	}
	return rt, console, srv
}

// The page has copy for the reasons that the check gives. kyuu serve checks the servers without `enforcement:` too.
func TestConsoleSaysWhatTheCheckFound(t *testing.T) {
	ctx := context.Background()
	rt, _, srv := newBlockingConsole(t, answers{
		"fine": answer("ok", "", true, true), "gone": noAnswer, "old": answer("error", "invalid_op", false, false),
		"journal": answer("ok", "", true, false), "ss": answer("ok", "", false, true), "nft": answer("error", "nft_failed", false, false),
	}, core.EnforcementConfig{})
	if _, err := rt.enforcer.ExpireDue(ctx); err != nil {
		t.Fatal(err)
	}
	home, err := srv.Home(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, r := range home.Blocking.Rules {
		got[r.ID] = strings.TrimSpace(r.Why + " " + r.Logins)
		if r.Read != (r.Why == "") || r.Tried == "" {
			t.Errorf("%+v", r)
		}
	}
	want := map[string]string{"fine": "", "gone": "unreachable", "old": dashboard.CodeOldScript, "journal": "journal", "ss": "ss", "nft": "other"}
	if !maps.Equal(got, want) || home.Blocking.Enabled {
		t.Errorf("%q, want %q; %+v", got, want, home.Blocking)
	}
}

func TestConsoleChangesTheListOfTheOwner(t *testing.T) {
	ctx := context.Background()
	_, console, srv := newBlockingConsole(t, answers{}, core.EnforcementConfig{})
	listed := func() (out []string) {
		t.Helper()
		home, err := srv.Home(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range home.Blocking.Owners {
			out = append(out, o.Address+" "+o.How)
		}
		return out
	}
	for _, tc := range []struct {
		address string
		add     bool
		code    string
		want    []string
	}{
		{"203.0.113.5", true, "", []string{"203.0.113.5 hand"}},
		{"nonsense", true, dashboard.CodeNotAddress, []string{"203.0.113.5 hand"}},
		{"0.0.0.0/0", true, dashboard.CodeNotAddress, []string{"203.0.113.5 hand"}},
		{"203.0.113.6", false, dashboard.CodeHandled, []string{"203.0.113.5 hand"}},
		{"203.0.113.5", false, "", nil},
		{"203.0.113.5", false, dashboard.CodeHandled, nil},
	} {
		err := console.ChangeOwner(ctx, tc.address, tc.add, "web:loopback")
		code := ""
		if coded := new(*dashboard.CodedError); errors.As(err, coded) {
			code = (*coded).Code
		} else if err != nil {
			code = err.Error()
		}
		if got := listed(); code != tc.code || !slices.Equal(got, tc.want) {
			t.Errorf("%s add=%t: code %q, listed %q", tc.address, tc.add, code, got)
		}
	}
}

// "Watch only" is in effect as soon as it is stored. A server that does not answer is no reason to refuse it: the page
// goes on to show what is left there.
func TestWatchOnlyDoesNotNeedEveryServer(t *testing.T) {
	ctx := context.Background()
	rt, _, srv := newBlockingConsole(t, answers{"fine": answer("ok", "", true, true), "gone": noAnswer}, core.EnforcementConfig{Mode: core.EnforcementModeAuto})
	left := core.EnforcementRecord{
		ID: "enf_000000000001", Key: "block_source|gone|203.0.113.9", Kind: "block_source", TargetID: "gone", Subject: "203.0.113.9",
		Status: core.EnforcementActive, Channels: []string{containment.LegHost}, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := rt.store.PutEnforcementRecord(ctx, left); err != nil {
		t.Fatal(err)
	}
	chat, err := newDashboardChat(dashboardChatConfig{
		Config: rt.cfg, Store: rt.store, EnforceRT: rt, Home: srv.Home, Publish: func(dashboard.StreamEvent) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(chat.Close)
	if err := chat.SetBlockingMode(ctx, core.EnforcementModeObserve, "web:loopback"); err != nil {
		t.Fatal(err)
	}
	home, err := srv.Home(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b := home.Blocking; b.Mode != core.EnforcementModeObserve || b.Active != 1 || home.Actions[0].State != dashboard.StateUndoing || home.Actions[0].Failure != "unreachable" {
		t.Errorf("%+v, action %+v", b, home.Actions[0])
	}
}
