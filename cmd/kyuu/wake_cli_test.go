package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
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
		if topic == "serve" && (!strings.Contains(out.String(), "--access-log") || !strings.Contains(out.String(), "--ssh-log")) {
			t.Fatalf("help serve missing --access-log/--ssh-log flags:\n%s", out.String())
		}
		if topic == "wake" && (!strings.Contains(out.String(), "--from-access-log") || !strings.Contains(out.String(), "--from-ssh-log")) {
			t.Fatalf("help wake missing --from-access-log/--from-ssh-log flags:\n%s", out.String())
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

	// 3. One-shot `kyuu wake --from-ssh-log --from-access-log` cross-port correlation test.
	logDir := t.TempDir()
	sshPath := filepath.Join(logDir, "auth.log")
	accessPath := filepath.Join(logDir, "access.jsonl")
	if err := os.WriteFile(sshPath, []byte("2026-04-15T10:00:00Z edge-01 sshd[11]: Invalid user ops from 198.51.100.77 port 50111\n"), 0o600); err != nil {
		t.Fatalf("write ssh log: %v", err)
	}
	if err := os.WriteFile(accessPath, []byte(`{"time_iso8601":"2026-04-15T10:02:00Z","remote_addr":"198.51.100.77","host":"pay-api.example.test","request_method":"GET","request_uri":"/status","status":404,"http_user_agent":"Mozilla/5.0","http_x_original_url":"/admin"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	var logOut, logErr bytes.Buffer
	logCode := Execute(context.Background(), []string{
		"--no-llm",
		"--no-color",
		"wake",
		"--target", "pay-api.example.test",
		"--from-ssh-log", sshPath,
		"--from-access-log", accessPath,
		"--mode", "dry_run",
		"--allow-waf-modify",
		"--allow-firewall-hot-deploy",
		"--state-dir", filepath.Join(logDir, "state"),
		"--json",
	}, strings.NewReader(""), &logOut, &logErr)
	if logCode != 0 {
		t.Fatalf("kyuu wake --from-access-log/--from-ssh-log failed (%d): stderr=%s stdout=%s", logCode, logErr.String(), logOut.String())
	}
	var logParsed app.WakeCommandResult
	if err := json.Unmarshal(logOut.Bytes(), &logParsed); err != nil {
		t.Fatalf("decode log replay wake JSON: %v\n%s", err, logOut.String())
	}
	if logParsed.Record == nil || len(logParsed.Record.Bundle.ProxyBypassHeaders) == 0 {
		t.Fatalf("expected ProxyBypassHeaders in log-replay wake bundle, got %+v", logParsed.Record)
	}
	var sawCrossPort bool
	for _, s := range logParsed.Record.Bundle.Signals {
		if s == "multi_port_stage_progression" {
			sawCrossPort = true
		}
	}
	if !sawCrossPort {
		t.Fatalf("expected multi_port_stage_progression signal, got %v", logParsed.Record.Bundle.Signals)
	}
}
