package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// A sign-in finding stays active for days. It must wake once, not after every audit, and a submission that was
// suppressed must be tried again.
func TestSubmitFindingsWakesOncePerSignInAfterSpray(t *testing.T) {
	if anomaly.RuleIdPSignInAfterSpray != cloud.RuleIdPSignInAfterSpray {
		t.Fatalf("rule ID differs: %s, %s", anomaly.RuleIdPSignInAfterSpray, cloud.RuleIdPSignInAfterSpray)
	}
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	wakes := make(chan anomaly.WakeRecord, 8)
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeDryRun
	policy.CoalesceWindow = 10 * time.Millisecond
	policy.Cooldown = 0
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global: GlobalOptions{NoLLM: true}, Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		OnWakeCompleted: func(rec anomaly.WakeRecord) { wakes <- rec },
	})
	if err != nil {
		t.Fatal(err)
	}
	finding := core.Finding{
		RuleID: cloud.RuleIdPSignInAfterSpray, Severity: core.RiskCritical, Status: core.StatusNew,
		Title: "Account signed in after password spray · user@example.com", Fingerprint: "fp-spray",
		Asset:      core.Asset{ID: "entra_id:tenant:user:user@example.com", Host: "entra_id:tenant"},
		Evidence:   map[string]any{"sign_in_address": "198.51.100.7"},
		LastSeenAt: time.Now().UTC(),
	}
	ctx := context.Background()

	svc.SubmitFindings(ctx, []core.Finding{finding}) // not started: the submission is refused or queued
	svc.Start(ctx)
	defer func() { _ = svc.Stop(context.Background()) }()
	for range 3 {
		finding.LastSeenAt = finding.LastSeenAt.Add(time.Minute)
		svc.SubmitFindings(ctx, []core.Finding{finding})
		time.Sleep(60 * time.Millisecond)
	}

	select {
	case rec := <-wakes:
		if len(rec.Bundle.SourceIPs) != 0 {
			t.Errorf("sign-in address became a block target: %v", rec.Bundle.SourceIPs)
		}
		if rec.Bundle.TargetID != "entra_id:tenant" {
			t.Errorf("target = %q", rec.Bundle.TargetID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no wake")
	}
	select {
	case rec := <-wakes:
		t.Fatalf("second wake for the same finding: %s", rec.Status)
	case <-time.After(300 * time.Millisecond):
	}
}
