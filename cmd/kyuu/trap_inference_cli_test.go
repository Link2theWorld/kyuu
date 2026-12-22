package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_TrapInference(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "kyuu.yaml")
	yaml := "version: 1\nllm:\n  provider: none\nstorage:\n  db_path: " + filepath.Join(dir, "kyuu.db") + "\n  vault_path: " + filepath.Join(dir, "vault.enc") +
		"\n  ledger_path: " + filepath.Join(dir, "ledger.jsonl") + "\n  retention_days: 90\n"
	if err := os.WriteFile(cfg, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), append([]string{"trap", "inference"}, args...), strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	for _, args := range [][]string{{}, {"help"}, {"--help"}, {"listen", "--help"}, {"show", "--help"}} {
		code, out, errOut := run(args...)
		if code != 0 || !strings.Contains(out, "export-keys --output") || !strings.Contains(out, "third parties") || !strings.Contains(out, "Spends tokens") {
			t.Errorf("%v: code %d out %q err %q", args, code, out, errOut)
		}
		assertCleanCopy(t, "trap inference help", out)
	}
	for _, args := range [][]string{
		{"start"}, {"show"}, {"show", "a", "b"}, {"delete"}, {"delete", "a", "--all"}, {"list", "x"}, {"list", "--limit", "-1"}, {"export-keys"}, {"purge", "x"}, {"listen", "x"},
	} {
		if code, out, errOut := run(append(args, "--config", cfg)...); code != 2 || errOut == "" {
			t.Errorf("%v: code %d out %q err %q, want a usage error", args, code, out, errOut)
		}
	}
	// Without the service, the commands report empty results and create no database.
	for args, want := range map[string]string{"list": "[]", "summary": `"captures": 0`, "purge": `"deleted": 0`, "delete --all": `"deleted": 0`} {
		code, out, errOut := run(append(strings.Fields(args), "--json", "--config", cfg)...)
		if code != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, want) {
			t.Errorf("%s: code %d out %q err %q", args, code, out, errOut)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "kyuu.db")); err == nil {
		t.Error("a read command created the database")
	}
	if code, _, errOut := run("show", "dic_none", "--config", cfg); code == 0 || !strings.Contains(errOut, "not found") {
		t.Errorf("show unknown: code %d err %q", code, errOut)
	}
	if code, _, errOut := run("listen", "--config", cfg); code == 0 || !strings.Contains(errOut, "traps.inference_decoy.enabled") {
		t.Errorf("listen while disabled: code %d err %q", code, errOut)
	}
	if code, _, errOut := run("export-keys", "--output", filepath.Join(dir, "keys.json"), "--config", cfg); code == 0 || !strings.Contains(errOut, "kyuu trap plan") {
		t.Errorf("export without decoys: code %d err %q", code, errOut)
	}
}
