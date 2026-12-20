package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/tui"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestBuildTUISnapshotAndRunTUISnapshotAndJSON(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "kyuu.db")
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = dbPath
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "edge-01", Type: core.TargetTypeLocal, LocalRoot: dir},
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("save cfg: %v", err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	facts := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{
			"host_id": "edge-01", "os_id": "debian", "public_ip": "203.0.113.10",
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:11434:ollama", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 11434, "process": "ollama", "service": "ollama", "firewall_allowed": true,
		}),
	}
	if _, err := st.UpsertFacts(context.Background(), facts); err != nil {
		t.Fatalf("UpsertFacts: %v", err)
	}
	finding := core.Finding{
		ID:           "f-ollama-1",
		RuleID:       "zt02.public_ai_service",
		Module:       "zerotrust",
		Title:        "Ollama API exposed publicly on edge-01",
		Severity:     core.RiskCritical,
		Asset:        core.Asset{Type: "socket", ID: "edge-01:tcp:11434", Name: "ollama", Host: "edge-01", Scope: core.AssetScopeHost},
		Reachability: core.Reachability{Level: core.ReachPublicInferred},
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
	finding.SetEvidence(map[string]any{"zt_law": "ZT-02", "port": 11434})
	finding.EnsureFingerprint("edge-01:tcp:11434")
	if _, err := st.UpsertScanFindings(context.Background(), []core.Finding{finding}, now); err != nil {
		t.Fatalf("UpsertScanFindings: %v", err)
	}
	if err := st.SaveTrap(context.Background(), core.IssuedTrap{
		ID:             "trap-1",
		TokenID:        "tok-secret-never-leak",
		PluginID:       "env_canary",
		Tier:           core.TrapTierInternal,
		TargetID:       "edge-01",
		Host:           "edge-01",
		Location:       "/etc/pay-api/.env.decoy",
		CallbackURL:    "https://canary.example.test/c/tok-secret",
		CredentialHint: "hint-secret-never-leak",
		Metadata:       map[string]string{"secret_note": "top-secret-meta", "tier_hint": "internal"},
		Active:         true,
		CreatedAt:      now,
	}); err != nil {
		t.Fatalf("SaveTrap: %v", err)
	}
	if err := st.RecordTrapEvent(context.Background(), core.TrapTriggerEvent{
		ID:             "tev-secret-1",
		TrapID:         "trap-1",
		TokenID:        "tok-event-secret-val",
		Tier:           core.TrapTierInternal,
		Kind:           core.TrapEventIntrusion,
		Host:           "edge-01",
		SourceIP:       "198.51.100.77",
		CredentialUsed: "cred-secret-val",
		RoutePath:      "/c/env_canary",
		Headers: map[string]string{
			"Authorization": "Bearer super-secret-jwt-value",
			"Cookie":        "session=secret-cookie-value",
			"X-Trace":       "trace-ok-1",
		},
		TriggeredAt: now.Add(-1 * time.Minute),
	}); err != nil {
		t.Fatalf("RecordTrapEvent: %v", err)
	}
	if err := st.PutEnforcementRecord(context.Background(), core.EnforcementRecord{
		ID:        "enf-pend-0001",
		Key:       "block_source:198.51.100.77",
		Kind:      "block_source",
		TargetID:  "edge-01",
		Subject:   "198.51.100.77",
		Summary:   "Block scanner IP",
		Status:    core.EnforcementPending,
		Severity:  core.RiskHigh,
		Source:    "auto_defense",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("PutEnforcementRecord: %v", err)
	}

	// 1. JSON mode emits structured Snapshot without requiring TTY.
	var jsonBuf bytes.Buffer
	g := app.GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Stdout:     &jsonBuf,
		Stderr:     &bytes.Buffer{},
		Stdin:      bytes.NewReader(nil),
		Now:        func() time.Time { return now },
	}
	snap, err := app.RunTUI(context.Background(), g, app.TUIOptions{JSON: true})
	if err != nil {
		t.Fatalf("RunTUI --json: %v", err)
	}
	if snap == nil || snap.Graph.Stats.NodeCount < 3 || len(snap.EnforcementRecords) != 1 {
		t.Fatalf("unexpected TUI snapshot: %+v", snap)
	}
	var decoded tui.Snapshot
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal TUI JSON: %v\n%s", err, jsonBuf.String())
	}
	rawJSON := jsonBuf.String()
	for _, secret := range []string{
		"https://canary.example.test/c/tok-secret",
		"tok-secret-never-leak",
		"hint-secret-never-leak",
		"top-secret-meta",
		"tok-event-secret-val",
		"cred-secret-val",
		"super-secret-jwt-value",
		"secret-cookie-value",
	} {
		if strings.Contains(rawJSON, secret) {
			t.Fatalf("TUI JSON leaked secret %q in output:\n%s", secret, rawJSON)
		}
	}
	if !strings.Contains(rawJSON, "trace-ok-1") || !strings.Contains(rawJSON, "internal") {
		t.Fatalf("expected non-sensitive metadata/headers to remain in TUI JSON:\n%s", rawJSON)
	}

	// 1b. NonInteractive without --snapshot/--json must fail closed with ErrNotInteractiveTTY.
	gNonInt := g
	gNonInt.NonInteractive = true
	if _, err := app.RunTUI(context.Background(), gNonInt, app.TUIOptions{}); err == nil || !strings.Contains(err.Error(), "interactive terminal required") {
		t.Fatalf("expected ErrNotInteractiveTTY for NonInteractive without snapshot/json, got %v", err)
	}

	// 2. Snapshot mode renders plain frame across topology tab cleanly.
	var frameBuf bytes.Buffer
	g.Stdout = &frameBuf
	if _, err := app.RunTUI(context.Background(), g, app.TUIOptions{
		Tab:      "graph",
		Theme:    "light",
		Snapshot: true,
		ReadOnly: true,
		Width:    120,
		Height:   32,
	}); err != nil {
		t.Fatalf("RunTUI --snapshot: %v", err)
	}
	out := frameBuf.String()
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("--no-color snapshot emitted ANSI codes: %q", out)
	}
	if !strings.Contains(out, "Asset Topology") || !strings.Contains(out, "edge-01") {
		t.Fatalf("expected topology frame content, got:\n%s", out)
	}
	for _, ln := range strings.Split(out, "\n") {
		if err := ui.ValidateCopy(ln); err != nil {
			t.Fatalf("snapshot line failed ValidateCopy: %v (%q)", err, ln)
		}
	}

	// 3. Read-only tarpit telemetry SQLite ingestion populates Defense tab anomalies and Topology attacker node.
	tarpitDB := filepath.Join(dir, "tarpit.db")
	ts, err := tarpit.OpenSQLiteTelemetryStore(tarpitDB)
	if err != nil {
		t.Fatalf("OpenSQLiteTelemetryStore: %v", err)
	}
	if err := ts.RecordTelemetry(context.Background(), tarpit.TelemetryRecord{
		ID:              "tp-1",
		RecordedAt:      now.Add(-30 * time.Second),
		ExpiresAt:       now.Add(24 * time.Hour),
		SourceIP:        "198.51.100.88",
		Method:          "GET",
		Path:            "/.env",
		NormalizedShape: "GET /.env",
		Classification:  tarpit.LabelExperimentalAgentSuspected,
		AgentScore:      90,
		Signals:         []string{"proxy_bypass_header_probe", "low_and_slow_enum"},
		LureSource:      "robots",
		TemplateID:      "env_lure",
		StatusCode:      200,
	}); err != nil {
		t.Fatalf("RecordTelemetry: %v", err)
	}
	_ = ts.Close()

	snapWithTarpit, err := app.BuildTUISnapshot(context.Background(), g, app.TUIOptions{TarpitDBPath: tarpitDB})
	if err != nil {
		t.Fatalf("BuildTUISnapshot with tarpit DB: %v", err)
	}
	if len(snapWithTarpit.Anomalies) != 1 || snapWithTarpit.Anomalies[0].SourceIP != "198.51.100.88" {
		t.Fatalf("expected 1 tarpit anomaly for 198.51.100.88, got %+v", snapWithTarpit.Anomalies)
	}
	if _, ok := snapWithTarpit.Graph.NodeByID("attacker_ip:198.51.100.88"); !ok {
		t.Fatalf("expected attacker_ip:198.51.100.88 node in topology graph")
	}
}
