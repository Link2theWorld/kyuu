package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
