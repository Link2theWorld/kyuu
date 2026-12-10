package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCLI_VaultSetListDelete(t *testing.T) {
	dir := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.LedgerPath = filepath.Join(dir, "audit_ledger.jsonl")
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	run := func(stdin string, argv ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		argv = append([]string{"--no-color"}, argv...)
		argv = append(argv, "--config", cfgPath, "--passphrase", "vault-cli-passphrase")
		code := Execute(context.Background(), argv, strings.NewReader(stdin), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	code, out, errOut := run("tok-value-123\n", "vault", "set", "okta_token")
	if code != 0 || !strings.Contains(out, "Stored okta_token") {
		t.Fatalf("vault set: code=%d out=%q err=%q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "tok-value-123") {
		t.Fatal("vault set echoed the secret")
	}
	if code, out, errOut = run("", "vault", "list"); code != 0 || out != "okta_token\n" {
		t.Fatalf("vault list: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut = run("", "vault", "delete", "okta_token"); code != 0 || !strings.Contains(out, "Deleted okta_token") {
		t.Fatalf("vault delete: code=%d out=%q err=%q", code, out, errOut)
	}
	for _, argv := range [][]string{{"vault", "set"}, {"vault", "list", "extra"}, {"vault", "bogus"}} {
		if code, _, _ := run("", argv...); code != 2 {
			t.Errorf("kyuu %v exited %d, want 2", argv, code)
		}
	}
	if code, out, _ := run("", "help", "vault"); code != 0 || !strings.Contains(out, "kyuu vault set <key>") {
		t.Errorf("help vault: code=%d out=%q", code, out)
	}
}
