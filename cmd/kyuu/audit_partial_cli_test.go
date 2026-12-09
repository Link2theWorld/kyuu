package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCLI_AuditWithFailedSourceExitsOne(t *testing.T) {
	dir := t.TempDir()
	fixture, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures", "host-01"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, ".kyuu", "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, ".kyuu", "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, ".kyuu", "audit_ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "host-01", Type: core.TargetTypeFixture, FixturePath: fixture},
		{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(dir, "missing")},
	}
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := runCLI(t, "--config", cfgPath, "--no-color", "--no-llm", "audit", "--no-notify")
	if code != 1 {
		t.Fatalf("kyuu audit exited %d, want 1\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, " Source failed · target host-02 · collectors: stat fixture_path ") || !strings.Contains(out, "host-01") {
		t.Fatalf("audit summary:\n%s", out)
	}
	if !strings.HasPrefix(errOut, "kyuu: app: audit incomplete: target host-02: collectors: stat fixture_path ") || strings.Count(errOut, "\n") != 1 {
		t.Fatalf("audit error output: %q", errOut)
	}
	assertCleanCopy(t, "partial audit", out)
}
