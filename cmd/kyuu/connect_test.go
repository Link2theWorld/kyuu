package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func TestConnectUsesNativeManagersAndNoSecrets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX fixture executables")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("KYUU_PASSPHRASE", "fixture-only")
	config := filepath.Join(dir, "with spaces.yaml")
	if err := os.WriteFile(config, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
set -eu
test -z "${KYUU_PASSPHRASE:-}"
printf '%s\n' "$@" > "$0.log"
`
	for _, exe := range []string{"claude", "codex", "agy"} {
		if err := os.WriteFile(filepath.Join(dir, exe), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	run := func(args ...string) int {
		return Execute(context.Background(), append([]string{"connect", "--config", config}, args...), nil, &stdout, &stderr)
	}
	if run("all", "--dry-run") != 0 || !strings.Contains(stdout.String(), "agy") {
		t.Fatalf("dry run: %v / %v", stdout.String(), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "agy.log")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote client settings")
	}
	if run("all") != 0 {
		t.Fatal(stderr.String())
	}
	for _, exe := range []string{"claude", "codex", "agy"} {
		data, err := os.ReadFile(filepath.Join(dir, exe+".log"))
		args := string(data)
		if err != nil || !strings.Contains(args, "kyuu\n--\n") ||
			!strings.Contains(args, "\nmcp\n--stdio\n--config\n"+config+"\n--storage-root\n") ||
			!strings.HasSuffix(args, "--no-llm\n") || strings.Contains(args, "fixture-only") {
			t.Fatalf("invalid registration for %s: %q (%v)", exe, args, err)
		}
	}
	if run("unsupported") != 2 {
		t.Fatal("unexpected client accepted")
	}
}

func TestAskCLIOverrideAndNoLLM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX fixture executables")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("KYUU_PASSPHRASE", "fixture-only")
	config := filepath.Join(dir, "kyuu.yaml")
	settings := "storage:\n  db_path: " + filepath.Join(dir, "db") + "\n  vault_path: " + filepath.Join(dir, "vault") +
		"\nllm:\n  provider: openai\n  model: api-only\n  api_key_vault_ref: fixture-key\n"
	if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFacts(context.Background(), []core.Fact{core.NewFact("ssh", "host-01", "host.meta", "meta", nil)}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	const script = `#!/bin/sh
set -eu
case "$*" in *api-only*) exit 1 ;; esac
IFS= read -r frame
case "$frame" in *'"event":"user"'*'"content":'*) ;; *) exit 2 ;; esac
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"{\"clauses\":[{\"public_only\":true}]}"}}'
`
	exe := filepath.Join(dir, "agy")
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{false, true} {
		args := []string{"ask", "fixture-query", "--config", config, "--provider", "antigravity", "--json"}
		if disabled {
			if err := os.Remove(exe); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--no-llm")
		}
		var stdout, stderr bytes.Buffer
		if Execute(context.Background(), args, strings.NewReader(""), &stdout, &stderr) != 0 {
			t.Fatal(stderr.String())
		}
		var result struct {
			Used     bool `json:"llm_used"`
			ReadOnly bool `json:"read_only"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil || result.Used == disabled || !result.ReadOnly {
			t.Fatalf("disabled=%v result=%s err=%v", disabled, stdout.String(), err)
		}
	}
}
