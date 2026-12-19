package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

type testAppLocalWAFRunner struct{}

func (testAppLocalWAFRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, error) {
	return []byte("syntax is ok"), nil
}

func TestNewHotDeployRuntimeLocalWAFAndAtomicFirewall(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "audit_ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "local-box", Type: core.TargetTypeLocal, LocalRoot: dir},
	}
	cfg.Enforcement = core.EnforcementConfig{
		Mode:       core.EnforcementModeAuto,
		AllowCIDRs: []string{"198.51.100.0/24"},
		LocalWAF: core.LocalWAFConfig{
			Enabled:    true,
			Engine:     "nginx",
			SnippetDir: filepath.Join(dir, "kyuu-waf.d"),
			BinaryPath: "/usr/sbin/nginx",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	g := GlobalOptions{Now: func() time.Time { return now }}
	fwRunner := containment.NewRecordingCommandRunner()
	rt, err := NewHotDeployRuntime(g, &cfg, HotDeployOptions{
		Mode:                   containment.ModeAuto,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		LocalCommandRunner:     fwRunner,
		LocalWAFRunner:         testAppLocalWAFRunner{},
		LocalFirewallBackend:   "nftables",
		NoNotify:               true,
	})
	if err != nil {
		t.Fatalf("NewHotDeployRuntime: %v", err)
	}
	defer rt.Close()

	ctx := context.Background()

	// Deploy local Nginx WAF rule through auto backend resolution.
	wafRes, err := rt.Controller.DeployWAFRule(ctx, containment.WAFRuleDeployRequest{
		Spec: cloudflare.WAFRuleSpec{
			Backend:   "auto",
			TargetID:  "local-box",
			Action:    cloudflare.WAFActionBlock,
			Predicate: cloudflare.WAFRulePredicate{PathPrefixes: []string{"/graphql"}, UserAgentContains: []string{"artex"}},
			TTL:       6 * time.Hour,
			Reason:    "block ARTEX agent",
		},
	})
	if err != nil || wafRes.Status != "applied" || wafRes.Backend != cloudflare.WAFBackendLocalNginx {
		t.Fatalf("DeployWAFRule: %+v err=%v", wafRes, err)
	}

	// Hot-deploy atomic nftables rule on local target.
	fwRes, err := rt.Controller.HotDeployFirewallRule(ctx, containment.FirewallHotDeployRequest{
		TargetID:   "local-box",
		Kind:       containment.ActionRateLimitPort,
		Port:       11434,
		Proto:      "tcp",
		RatePerSec: 15,
		Burst:      30,
		Confirmed:  true,
		Severity:   core.RiskHigh,
		TTL:        4 * time.Hour,
		Reason:     "throttle Ollama port",
	})
	if err != nil || fwRes.Status != "applied" || !fwRes.Atomic || fwRes.Backend != "nftables" {
		t.Fatalf("HotDeployFirewallRule: %+v err=%v", fwRes, err)
	}

	// Inspect and roll back both actions cleanly.
	snap, err := rt.Controller.InspectDefenseState(ctx, "local-box", "")
	if err != nil || len(snap.LocalWAFRules) != 1 || len(snap.FirewallRules) != 1 {
		t.Fatalf("InspectDefenseState: snap=%+v err=%v", snap, err)
	}
	if rb, err := rt.Controller.RollbackAction(ctx, wafRes.ActionID, "operator", "done"); err != nil || rb.Status != "rolled_back" {
		t.Fatalf("RollbackAction WAF: %+v err=%v", rb, err)
	}
	if rb, err := rt.Controller.RollbackAction(ctx, fwRes.ActionID, "operator", "done"); err != nil || rb.Status != "rolled_back" {
		t.Fatalf("RollbackAction FW: %+v err=%v", rb, err)
	}
}
