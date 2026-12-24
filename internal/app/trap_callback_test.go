package app

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// A decoy works only when its callback address answers, so an address that was not contacted is no pass.
func TestTrapTestNamesCallbacksThatWereNotContacted(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t)
	savePartialAuditConfig(t, cfgPath, &cfg)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	reg := core.NewRegistry()
	if err := traps.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{Store: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	live := httptest.NewServer(receiver)
	defer live.Close()
	closed := httptest.NewServer(nil)
	closed.Close()

	plan := func(id, callback string) {
		t.Helper()
		if err := st.SaveTrap(ctx, core.IssuedTrap{
			ID: id, TokenID: "tok-" + id, PluginID: traps.PluginIDFakeEnv, Tier: core.TrapTierInternal, TargetID: "host-01", Host: "host-01",
			Location: "/srv/app/.env", CallbackURL: callback + "/canary/internal/tok-" + id, Active: true,
		}); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)

	plan("live", live.URL)
	if res, err := RunTrapTest(ctx, g, TrapTestOptions{}); err != nil || len(res) != 1 || res[0].NotTested != "" {
		t.Fatalf("callback that answers: %+v %v\n%s", res, err, out.String())
	}

	plan("placeholder-1", "https://canary.example.com")
	plan("placeholder-2", "https://canary.example.com")
	plan("closed", closed.URL)
	out.Reset()
	res, err := RunTrapTest(ctx, g, TrapTestOptions{})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || len(partial.Failed) != 2 || !strings.HasPrefix(err.Error(), "app: self-test incomplete: callback ") {
		t.Fatalf("callbacks that were not contacted: %v", err)
	}
	reasons := map[string]string{}
	for _, r := range res {
		reasons[r.TrapID] = r.NotTested
	}
	if len(reasons) != 4 || reasons["live"] != "" ||
		!strings.Contains(reasons["placeholder-1"], "--callback-url") || !strings.Contains(reasons["closed"], "connection refused") {
		t.Errorf("results: %+v", res)
	}
	text := out.String()
	for _, want := range []string{
		" Not tested · hxxps[://]canary[.]example[.]com · contacted only with --callback-url\n",
		" Not tested · " + core.DefangURL(closed.URL) + " · ",
		" Self-test passed · placeholder-2 · local receiver · recorded as self_test\n",
		" Self-test passed · live · HTTP 200 · recorded as self_test (" + core.DefangURL(live.URL) + "/canary/internal/tok-live)\n",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("want %q once in\n%s", want, text)
		}
	}
	if err := ui.ValidateCopy(text); err != nil {
		t.Errorf("%v\n%s", err, text)
	}
}
