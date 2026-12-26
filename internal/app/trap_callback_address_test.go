package app

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// A decoy whose address belongs to nobody never reports, so none is planned without one.
func TestTrapPlanNeedsAnAddressToReportTo(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	outDir := filepath.Join(t.TempDir(), "bundle")
	for _, mode := range []string{"", "cloudflare_worker", "thinkst_canarytokens", "direct_serve", "protocol_listener"} {
		_, err := RunTrapPlan(context.Background(), partialAuditGlobals(cfgPath, io.Discard), TrapPlanOptions{OutputDir: outDir, CallbackMode: mode})
		if err == nil || !strings.Contains(err.Error(), "--callback-url") || !strings.Contains(err.Error(), "serve.canary_callback_url") {
			t.Errorf("mode %q: %v, want an error that says where to set the address", mode, err)
		}
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if saved, err := st.ListTraps(context.Background(), "", false); err != nil || len(saved) != 0 {
		t.Errorf("stored decoys: %+v %v", saved, err)
	}
}

func TestDefendProposesDecoysButPlacesNoneWithoutAnAddress(t *testing.T) {
	findings, facts := storedFindingsAndFacts(t, linuxFixtureHost(t, "web-a"))
	res, err := (&V4DeceptionProvider{}).PlanDeception(context.Background(), agents.DeceptionPlanRequest{
		Target:   agents.TargetSpec{Raw: "web-a", TargetID: "web-a", Host: "web-a"},
		Findings: findings,
		Facts:    facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Bundle != nil || len(res.Proposals) == 0 || !strings.Contains(res.PlanError, "serve.canary_callback_url") {
		t.Errorf("bundle %v, %d proposals, error %q", res.Bundle, len(res.Proposals), res.PlanError)
	}
}

func TestTrapPlanTellsTheWorkerWhereToReport(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	for _, tc := range []struct{ serve, webhook, note string }{
		{"", "https://kyuu.example.com/api/v1/traps/callback", "kyuu.example.com stands for the public address of kyuu serve"},
		{"https://ops.example.com", "https://ops.example.com/api/v1/traps/callback", ""},
		{"https://ops.example.com/", "https://ops.example.com/api/v1/traps/callback", ""},
		{"https://ops.example.com/in/webhook", "https://ops.example.com/in/webhook", ""},
	} {
		cfg.Serve.CanaryCallbackURL = tc.serve
		savePartialAuditConfig(t, cfgPath, &cfg)
		var out bytes.Buffer
		if _, err := RunTrapPlan(context.Background(), partialAuditGlobals(cfgPath, &out), TrapPlanOptions{
			OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackURL: "https://sync-relay.example.workers.dev",
		}); err != nil {
			t.Fatalf("%q: %v", tc.serve, err)
		}
		text := out.String()
		if !strings.Contains(text, "'KYUU_WEBHOOK_URL:"+tc.webhook+"'") || strings.Contains(text, "stands for") != (tc.note != "") || !strings.Contains(text, tc.note) {
			t.Errorf("%q:\n%s", tc.serve, text)
		}
		if strings.Contains(text, "The address contains") {
			t.Errorf("a plain address is called telling:\n%s", text)
		}
	}
}

// Without the address of a Worker the decoys call kyuu serve itself, so no Worker is to be deployed.
func TestTrapPlanWithoutAWorker(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Serve.CanaryCallbackURL = "https://ops.example.com/in"
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: filepath.Join(t.TempDir(), "bundle")})
	if err != nil {
		t.Fatal(err)
	}
	if res.CallbackPlan.Mode != traps.CallbackModeDirectServe || strings.Contains(out.String(), "wrangler") {
		t.Errorf("mode %s:\n%s", res.CallbackPlan.Mode, out.String())
	}
	for _, trap := range res.Bundle.Traps {
		if !strings.HasPrefix(trap.CallbackURL, "https://ops.example.com/in/relay/") {
			t.Errorf("%s calls %s", trap.Location, trap.CallbackURL)
		}
	}
	_, err = RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackMode: "cloudflare_worker"})
	if err == nil || !strings.Contains(err.Error(), "needs --callback-url") {
		t.Errorf("a Worker without an address: %v", err)
	}
}

func TestTrapPlanWarnsAboutAnAddressThatGivesTheDecoysAway(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	if _, err := RunTrapPlan(context.Background(), partialAuditGlobals(cfgPath, &out), TrapPlanOptions{
		OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackURL: "https://my-canary.example.workers.dev",
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), ` The address contains "canary" · an intruder who reads a decoy sees it`) {
		t.Errorf("no warning:\n%s", out.String())
	}
}

// kyuu serve answers callbacks of old and new decoys itself, with the dashboard or without it.
func TestServeSendsCallbacksToTheReceiver(t *testing.T) {
	receiver := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	handler := buildServeHTTPHandler(receiver, nil, false, &chatopsRuntime{handler: http.NotFoundHandler()}, nil)
	for _, path := range []string{
		traps.CallbackPath("internal", "tok_1"), "/canary/internal/tok_1", "/in" + traps.CallbackPath("internal", "tok_1") + "/sync",
		"/api/v1/traps/callback", "/_kyuu/webhook",
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusTeapot {
			t.Errorf("%s: status %d, not from the receiver", path, w.Code)
		}
	}
}

// Without the secret, a receiver would take any report for a signed one, and any visitor could pass for a self-test.
func TestReceiversNeedTheirSecret(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.Serve.CanaryHMACVaultRef = "gone"
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for name, run := range map[string]func() error{
		"serve":       func() error { return RunServe(ctx, g, ServeOptions{}) },
		"trap listen": func() error { return RunTrapListen(ctx, g, TrapListenOptions{PostgresAddr: "127.0.0.1:0"}) },
		"trap test":   func() error { _, err := RunTrapTest(ctx, g, TrapTestOptions{}); return err },
		"inference export": func() error {
			_, err := RunTrapInferenceExportKeys(ctx, g, filepath.Join(t.TempDir(), "keys"))
			return err
		},
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "kyuu vault set gone") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
