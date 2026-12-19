package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func TestCLI_WakeHelpAndDryRunExecution(t *testing.T) {
	// 1. `kyuu help wake` and `kyuu help serve` pass restrained copy checks and list flags.
	for _, topic := range []string{"wake", "serve", "defend"} {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), []string{"help", topic}, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("kyuu help %s failed (%d): %s", topic, code, errBuf.String())
		}
		assertCleanCopy(t, "help "+topic, out.String())
		if !strings.Contains(out.String(), "--allow-waf-modify") || !strings.Contains(out.String(), "--allow-firewall-hot-deploy") {
			t.Fatalf("help %s missing auto-defense flags:\n%s", topic, out.String())
		}
	}

	// 2. One-shot `kyuu wake` dry_run with ARTEX User-Agent and --no-llm --json.
	stateDir := filepath.Join(t.TempDir(), "wake-state")
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{
		"--no-llm",
		"--no-color",
		"--passphrase", "test-wake-cli",
		"wake",
		"--target", "local",
		"--source-ip", "203.0.113.66",
		"--user-agent", "Artex-Agent/2.0",
		"--path", "/graphql",
		"--mode", "dry_run",
		"--allow-waf-modify",
		"--allow-firewall-hot-deploy",
		"--state-dir", stateDir,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("kyuu wake failed (%d): stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	var parsed app.WakeCommandResult
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("decode kyuu wake --json: %v\n%s", err, out.String())
	}
	if parsed.Record == nil || parsed.Record.Bundle.Category != "artex_agent" {
		t.Fatalf("expected artex_agent category in wake result, got %+v", parsed.Record)
	}
	if parsed.Report == nil {
		t.Fatalf("expected MissionReport in wake result")
	}
}
