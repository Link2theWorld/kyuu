package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tui"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestRunTUICmdSnapshotJSONHelpAndNonTTYExit(t *testing.T) {
	// 1. Topic help obeys ui.ValidateCopy.
	var helpBuf bytes.Buffer
	printTUITopicHelp(&helpBuf)
	if err := ui.ValidateCopy(helpBuf.String()); err != nil {
		t.Fatalf("tui help text failed ValidateCopy: %v", err)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{{ID: "web-01", Type: core.TargetTypeLocal, LocalRoot: dir}}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("save cfg: %v", err)
	}
	storeHost(t, cfg.Storage.DBPath, "web-01")

	// 2. Non-TTY interactive invocation returns exit code 2 cleanly.
	var out, errBuf bytes.Buffer
	g := app.GlobalOptions{ConfigPath: cfgPath, NoColor: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
	if code := runTUICmd(context.Background(), &g, nil, bytes.NewReader(nil), &out, &errBuf); code != app.ExitUsageError {
		t.Fatalf("non-TTY interactive runTUICmd exit=%d, want %d (stderr=%q)", code, app.ExitUsageError, errBuf.String())
	}

	// 3. --snapshot --no-color renders a clean frame and exits 0.
	out.Reset()
	errBuf.Reset()
	g = app.GlobalOptions{ConfigPath: cfgPath, NoColor: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
	if code := runTUICmd(context.Background(), &g, []string{"--snapshot", "--tab", "overview", "--read-only"}, bytes.NewReader(nil), &out, &errBuf); code != app.ExitOK {
		t.Fatalf("--snapshot exit=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "KYUU") || strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("unexpected plain snapshot output:\n%s", out.String())
	}

	// 4. --json emits structured Snapshot JSON and exits 0.
	out.Reset()
	errBuf.Reset()
	g = app.GlobalOptions{ConfigPath: cfgPath, JSON: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
	if code := runTUICmd(context.Background(), &g, []string{"--json"}, bytes.NewReader(nil), &out, &errBuf); code != app.ExitOK {
		t.Fatalf("--json exit=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
	var snap tui.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal tui --json output: %v\n%s", err, out.String())
	}
	if snap.Header != "web-01" {
		t.Fatalf("snap.Header = %q, want web-01", snap.Header)
	}

	// 5. Prohibited accent / invalid tab returns ExitUsageError (2).
	for _, badArgs := range [][]string{{"--tab", "bogus"}, {"--accent", "red"}, {"--theme", "neon"}} {
		out.Reset()
		errBuf.Reset()
		g = app.GlobalOptions{ConfigPath: cfgPath, NoColor: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
		if code := runTUICmd(context.Background(), &g, append(badArgs, "--snapshot"), bytes.NewReader(nil), &out, &errBuf); code != app.ExitUsageError {
			t.Fatalf("bad args %v exit=%d, want %d (stderr=%q)", badArgs, code, app.ExitUsageError, errBuf.String())
		}
	}

	// 6. --non-interactive without --snapshot/--json fails closed with ExitUsageError (2); with --snapshot succeeds (0).
	out.Reset()
	errBuf.Reset()
	g = app.GlobalOptions{ConfigPath: cfgPath, NonInteractive: true, NoColor: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
	if code := runTUICmd(context.Background(), &g, []string{"--non-interactive"}, bytes.NewReader(nil), &out, &errBuf); code != app.ExitUsageError {
		t.Fatalf("--non-interactive without snapshot exit=%d, want %d (stderr=%q)", code, app.ExitUsageError, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	g = app.GlobalOptions{ConfigPath: cfgPath, NonInteractive: true, NoColor: true, Stdin: bytes.NewReader(nil), Stdout: &out, Stderr: &errBuf}
	if code := runTUICmd(context.Background(), &g, []string{"--non-interactive", "--snapshot"}, bytes.NewReader(nil), &out, &errBuf); code != app.ExitOK {
		t.Fatalf("--non-interactive --snapshot exit=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
}
