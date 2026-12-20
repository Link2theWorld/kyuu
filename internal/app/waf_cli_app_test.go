package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestParseWAFRateLimitAndHeaderMatchFlags(t *testing.T) {
	rl, err := ParseWAFRateLimitFlag("15/60:600")
	if err != nil || rl == nil || rl.RequestsPerPeriod != 15 || rl.PeriodSeconds != 60 || rl.MitigationTimeoutSeconds != 600 {
		t.Fatalf("ParseWAFRateLimitFlag(15/60:600) = %+v, %v", rl, err)
	}
	rl2, err := ParseWAFRateLimitFlag("20/60")
	if err != nil || rl2 == nil || rl2.MitigationTimeoutSeconds != 600 {
		t.Fatalf("ParseWAFRateLimitFlag(20/60) = %+v, %v", rl2, err)
	}
	for _, bad := range []string{"0/60", "15", "15/0", "15/60:5", "abc/60"} {
		if _, err := ParseWAFRateLimitFlag(bad); err == nil {
			t.Fatalf("expected error for invalid --rate-limit %q", bad)
		}
	}

	hm, err := ParseHeaderMatchFlags([]string{"X-Test-Header=probe-token", "X-Other=val=1"})
	if err != nil || hm["X-Test-Header"] != "probe-token" || hm["X-Other"] != "val=1" {
		t.Fatalf("ParseHeaderMatchFlags unexpected: %+v, %v", hm, err)
	}
	for _, bad := range []string{"NoEquals", "=MissingKey", "MissingVal="} {
		if _, err := ParseHeaderMatchFlags([]string{bad}); err == nil {
			t.Fatalf("expected error for invalid --header-match %q", bad)
		}
	}
}

func TestJSONLStreamAndFailOnThreshold(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	s := NewJSONLStream(&buf, "audit", func() time.Time { return now })
	if err := s.Emit("start", "init", "Starting audit", map[string]any{"targets": 1}); err != nil {
		t.Fatalf("Emit start: %v", err)
	}
	if err := s.Emit("result", "complete", "Audit complete", map[string]any{"findings": 2}); err != nil {
		t.Fatalf("Emit result: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines, got %d:\n%s", len(lines), buf.String())
	}
	var ev1, ev2 StreamEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil || ev1.Seq != 1 || ev1.Event != "start" {
		t.Fatalf("bad frame 1: %+v (%v)", ev1, err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil || ev2.Seq != 2 || ev2.Event != "result" {
		t.Fatalf("bad frame 2: %+v (%v)", ev2, err)
	}

	thresh, err := ParseFailOnLevel("high")
	if err != nil || thresh != core.RiskHigh {
		t.Fatalf("ParseFailOnLevel(high) = %q, %v", thresh, err)
	}
	if _, err := ParseFailOnLevel("INVALID"); err == nil {
		t.Fatalf("expected error on invalid --fail-on")
	}
	matched := FilterFindingsAtOrAbove([]core.Finding{
		{RuleID: "r1", Severity: core.RiskMedium, Status: core.StatusNew},
		{RuleID: "r2", Severity: core.RiskHigh, Status: core.StatusFixed},
		{RuleID: "r3", Severity: core.RiskCritical, Status: core.StatusNew},
	}, core.RiskHigh)
	if len(matched) != 1 || matched[0].RuleID != "r3" {
		t.Fatalf("expected only active CRITICAL finding r3, got %+v", matched)
	}
}

func TestRunWAFUpsertRollbackAndEnforceApplyLiveLocalNginxAndNftables(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	nginxDir := filepath.Join(tmp, "nginx-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatalf("mkdir nginxDir: %v", err)
	}
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "edge-01", Type: "local", Host: "127.0.0.1"},
	}
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	cfg.AutoDefense = core.AutoDefenseConfig{
		Enabled:                true,
		Mode:                   core.AutoDefenseModeAuto,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	runners := &recordingHotDeployRunners{}
	hdOpts := HotDeployOptions{
		LocalCommandRunner:   recordingFWRunner{parent: runners},
		LocalWAFRunner:       recordingWAFRunner{parent: runners},
		LocalFirewallBackend: "nftables",
	}

	// 1. Live `kyuu waf upsert` with Anti-ARTEX proxy-bypass preset -> writes Nginx drop-in + reloads.
	var wafOut bytes.Buffer
	wafRes, err := RunWAFUpsert(ctx, GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		JSON:       true,
		Stdout:     &wafOut,
		Stderr:     &bytes.Buffer{},
	}, WAFUpsertOptions{
		Backend:          "local_nginx",
		Preset:           "anti-artex-proxy-bypass",
		Action:           "block",
		TTL:              "2h",
		Mode:             "auto",
		AllowWAFModify:   true,
		Reason:           "Block proxy bypass probes",
		HotDeployOptions: hdOpts,
	})
	if err != nil {
		t.Fatalf("RunWAFUpsert: %v", err)
	}
	if wafRes.Status != "applied" || wafRes.ActionID == "" {
		t.Fatalf("expected applied WAF rule, got %+v", wafRes)
	}
	entries, err := os.ReadDir(nginxDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected written Nginx drop-in in %s", nginxDir)
	}

	// 2. Roll back the WAF rule by action ID.
	rbRes, err := RunWAFRollback(ctx, GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		JSON:       true,
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
	}, wafRes.ActionID, WAFRollbackOptions{
		Reason:           "rollback test",
		HotDeployOptions: hdOpts,
	})
	if err != nil || rbRes.Status != "rolled_back" {
		t.Fatalf("RunWAFRollback: res=%+v err=%v", rbRes, err)
	}

	// 3. Live `kyuu enforce apply` for block_source on 198.51.100.77.
	var fwOut bytes.Buffer
	fwRes, err := RunEnforceApply(ctx, GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		JSON:       true,
		Stdout:     &fwOut,
		Stderr:     &bytes.Buffer{},
	}, EnforceApplyOptions{
		TargetID:               "edge-01",
		Kind:                   "block_source",
		Source:                 "198.51.100.77",
		TTL:                    "1h",
		Mode:                   "auto",
		AllowFirewallHotDeploy: true,
		Confirmed:              true,
		Severity:               "CRITICAL",
		Reason:                 "Block verified ARTEX probe",
		HotDeployOptions:       hdOpts,
	})
	if err != nil {
		t.Fatalf("RunEnforceApply: %v", err)
	}
	if fwRes.Status != "applied" || !fwRes.Atomic {
		t.Fatalf("expected atomic applied firewall rule, got %+v", fwRes)
	}
	runners.mu.Lock()
	fwJoined := strings.Join(runners.fwStdins, "\n")
	runners.mu.Unlock()
	if !strings.Contains(fwJoined, "198.51.100.77") {
		t.Fatalf("expected nftables stdin to contain 198.51.100.77, got:\n%s", fwJoined)
	}

	// 4. Verify SHA-256 audit ledger integrity.
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}

	// 5. Verify capabilities manifest reflects local posture without opening vault or leaking secrets.
	m := BuildCapabilitiesManifest(GlobalOptions{ConfigPath: cfgPath, NoLLM: true})
	if !m.ConfigPresent || m.RuntimePosture == nil || !m.RuntimePosture.AutoDefense.Enabled || !m.RuntimePosture.Enforcement.LocalWAFEnabled {
		t.Fatalf("unexpected capabilities runtime posture: %+v", m.RuntimePosture)
	}
	if len(m.MCPTools) != 10 {
		t.Fatalf("expected 10 read-only MCP tools in capabilities manifest, got %d", len(m.MCPTools))
	}
}
