package app

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// wakeLab runs an automatic defense over two SSH hosts on which nothing can be written, as `kyuu serve` does.
type wakeLab struct {
	svc    *AutoDefenseService
	st     *store.Store
	cfg    *core.Config
	ledger *security.Ledger

	mu    sync.Mutex
	now   time.Time
	lines []string
}

func (l *wakeLab) clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now
}

func (l *wakeLab) log() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// wake submits one event for 198.51.100.44, ten minutes after the previous one.
func (l *wakeLab) wake(t *testing.T, cat anomaly.ThreatCategory, sev core.RiskLevel) anomaly.WakeRecord {
	t.Helper()
	l.mu.Lock()
	l.now = l.now.Add(10 * time.Minute)
	at := l.now.Add(-time.Second)
	l.mu.Unlock()
	rec, err := l.svc.SubmitAndWait(context.Background(), anomaly.AnomalyEvent{
		ID: "ev-" + string(cat), ObservedAt: at, Source: anomaly.SourceManual, Category: cat, Severity: sev, Confidence: 95,
		SourceIP: "198.51.100.44", SourceVerified: true, TargetID: "host-01", Summary: string(cat), Signals: []string{string(cat)},
	})
	if err != nil || rec.Status != anomaly.DecisionExecuted {
		t.Fatalf("%s: status %s (%s) %v", cat, rec.Status, rec.Reason, err)
	}
	return rec
}

func newWakeLab(t *testing.T, mode string, edit func(*AutoDefenseServiceConfig)) *wakeLab {
	t.Helper()
	dir := t.TempDir()
	lab := &wakeLab{now: time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)}
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "host-01", Type: core.TargetTypeSSH, Host: "192.0.2.11", SSHUser: "kyuu-ro"},
		{ID: "host-02", Type: core.TargetTypeSSH, Host: "192.0.2.12", SSHUser: "kyuu-ro"},
	}
	cfg.ApplyDefaults()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled, policy.Mode = true, mode
	policy.AllowWAFModify, policy.AllowFirewallHotDeploy = true, true
	policy.CoalesceWindow = 0
	opts := AutoDefenseServiceConfig{
		Global: GlobalOptions{NoLLM: true, Now: lab.clock},
		Config: &cfg, Store: st, Ledger: ledger, Policy: policy,
		Out: func(line string) {
			lab.mu.Lock()
			defer lab.mu.Unlock()
			lab.lines = append(lab.lines, line)
		},
	}
	if edit != nil {
		edit(&opts)
	}
	svc, err := NewAutoDefenseService(opts)
	if err != nil {
		t.Fatal(err)
	}
	svc.Start(context.Background())
	t.Cleanup(func() { _ = svc.Stop(context.Background()) })
	lab.svc, lab.st, lab.cfg, lab.ledger = svc, st, &cfg, ledger
	return lab
}

func TestWakesForOneAttackerShareOnePendingBlock(t *testing.T) {
	lab := newWakeLab(t, core.AutoDefenseModeApproveOnly, nil)
	for _, rec := range []anomaly.WakeRecord{
		lab.wake(t, anomaly.CategoryCanaryIntrusion, core.RiskIntrusion),
		lab.wake(t, anomaly.CategoryAIPentestAgent, core.RiskHigh),
	} {
		if got := rec.Result.ActionStatuses; len(got) != 1 || got["pending_approval"] != rec.Result.WAFActionsCount+rec.Result.FWActionsCount {
			t.Fatalf("%s: action statuses %v", rec.Bundle.Category, got)
		}
	}
	recs, err := lab.st.ListEnforcementRecords(context.Background(), core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
	if err != nil {
		t.Fatal(err)
	}
	byKey := make(map[string]int)
	for _, r := range recs {
		byKey[r.Key]++
	}
	if byKey["block_source|host-01|198.51.100.44"] != 1 {
		t.Fatalf("pending actions by key: %v", byKey)
	}
	for key, n := range byKey {
		if n != 1 {
			t.Fatalf("%s is queued %d times", key, n)
		}
	}
	if lines := lab.log(); len(lines) != 2 {
		t.Fatalf("log lines: %q", lines)
	}
	for _, line := range lab.log() {
		if !strings.Contains(line, "status=pending_approval · waf=1 · firewall=1") || strings.Contains(line, "executed") {
			t.Fatalf("nothing was applied, and the log says %q", line)
		}
	}
}

func TestWakeLogNamesWhatHappened(t *testing.T) {
	run := func(mode string, edit func(*AutoDefenseServiceConfig)) string {
		t.Helper()
		lab := newWakeLab(t, mode, edit)
		lab.wake(t, anomaly.CategoryCanaryIntrusion, core.RiskIntrusion)
		return strings.Join(lab.log(), "\n")
	}
	if line := run(core.AutoDefenseModeDryRun, nil); !strings.Contains(line, "status=dry_run ") {
		t.Errorf("dry_run: %q", line)
	}
	runners := &recordingHotDeployRunners{}
	applied := run(core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
		o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: filepath.Join(t.TempDir(), "waf")}
		o.Policy.WAFBackend = "local_nginx"
		o.Config.Targets[0].Type = "local"
		o.HotDeployOptions = HotDeployOptions{
			LocalCommandRunner: recordingFWRunner{parent: runners}, LocalWAFRunner: recordingWAFRunner{parent: runners}, LocalFirewallBackend: "nftables",
		}
	})
	if !strings.Contains(applied, "status=applied · waf=1 · firewall=1") {
		t.Errorf("auto: %q", applied)
	}
}

// A model looks at an attack once. The other sources of the attack are left to the rules.
func TestAModelLooksAtAnAttackOnce(t *testing.T) {
	lab := newWakeLab(t, core.AutoDefenseModeDryRun, func(o *AutoDefenseServiceConfig) {
		o.Global.NoLLM, o.LLMClient = false, &mockWakeLLMClient{}
		o.Config.LLM = core.LLMConfig{Provider: "openai", Model: "mock-llm"}
	})
	for _, tc := range []struct {
		source, signal string
		model          bool
	}{
		{"198.51.100.44", "secret_path_enumeration", true},
		{"198.51.100.45", "secret_path_enumeration", false},
		{"198.51.100.46", "secret_path_enumeration", false},
		{"198.51.100.47", "exploit_payload_detected", true},
	} {
		rec, err := lab.svc.SubmitAndWait(context.Background(), anomaly.AnomalyEvent{
			ID: "ev-" + tc.source, ObservedAt: lab.clock(), Source: anomaly.SourceAccessLog, Category: anomaly.CategoryAIPentestAgent,
			Severity: core.RiskHigh, Confidence: 95, SourceIP: tc.source, SourceVerified: true, TargetID: "host-01", Signals: []string{tc.signal},
		})
		if err != nil || rec.Result == nil {
			t.Fatalf("%s: %+v %v", tc.source, rec, err)
		}
		if rec.Result.LLMUsed != tc.model || rec.Result.FWActionsCount != 1 {
			t.Errorf("%s: model %v, %d firewall actions", tc.source, rec.Result.LLMUsed, rec.Result.FWActionsCount)
		}
	}
}

func TestWakeOutcome(t *testing.T) {
	for want, rec := range map[string]anomaly.WakeRecord{
		"no_action":                {Status: anomaly.DecisionExecuted, Result: &anomaly.WakeExecutionResult{}},
		"applied,pending_approval": {Status: anomaly.DecisionExecuted, Result: &anomaly.WakeExecutionResult{ActionStatuses: map[string]int{"pending_approval": 1, "applied": 2}}},
		"failed":                   {Status: anomaly.DecisionFailed, Result: &anomaly.WakeExecutionResult{}},
		"suppressed_cooldown":      {Status: anomaly.DecisionSuppressedCooldown},
	} {
		if got := rec.Outcome(); got != want {
			t.Errorf("outcome %q, want %q", got, want)
		}
	}
}
