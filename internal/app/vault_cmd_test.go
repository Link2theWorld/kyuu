package app

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestVaultSetListDelete(t *testing.T) {
	dir := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.LedgerPath = filepath.Join(dir, "audit_ledger.jsonl")
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	g := GlobalOptions{ConfigPath: cfgPath, Passphrase: "vault-test-passphrase"}

	if _, err := RunVaultList(g); err == nil {
		t.Fatal("list without a vault should fail")
	}
	if err := RunVaultSet(g, "ad_corp_bind", func() (string, error) { return "bind secret\n2", nil }); err != nil {
		t.Fatal(err)
	}
	if keys, err := RunVaultList(g); err != nil || !slices.Equal(keys, []string{"ad_corp_bind"}) {
		t.Fatalf("list = %v, %v", keys, err)
	}
	v, err := security.OpenVault(cfg.Storage.VaultPath, "vault-test-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Get("ad_corp_bind"); err != nil || got != "bind secret\n2" {
		t.Fatalf("stored value = %q, %v", got, err)
	}
	for _, bad := range []string{"", "../x", "a b", strings.Repeat("k", 129)} {
		if err := RunVaultSet(g, bad, func() (string, error) { return "x", nil }); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
	if err := RunVaultSet(g, "empty_value", func() (string, error) { return "", nil }); err == nil {
		t.Error("empty value accepted")
	}
	if err := RunVaultDelete(g, "ad_corp_bind"); err != nil {
		t.Fatal(err)
	}
	if keys, err := RunVaultList(g); err != nil || len(keys) != 0 {
		t.Fatalf("list after delete = %v, %v", keys, err)
	}
	if err := RunVaultDelete(g, "ad_corp_bind"); err == nil {
		t.Error("deleting a missing key succeeded")
	}
}

func TestReadVaultSecretFromPipe(t *testing.T) {
	for in, want := range map[string]string{
		"tok-value\n":    "tok-value",
		"tok-value\r\n":  "tok-value",
		"line1\nline2\n": "line1\nline2",
		"no-newline":     "no-newline",
	} {
		got, err := ReadVaultSecret(strings.NewReader(in), io.Discard, "k")
		if err != nil || got != want {
			t.Errorf("ReadVaultSecret(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "\n", "  \n", strings.Repeat("a", maxVaultValueBytes+1)} {
		if _, err := ReadVaultSecret(strings.NewReader(in), io.Discard, "k"); err == nil {
			t.Errorf("ReadVaultSecret accepted %d bytes of %q...", len(in), in[:min(len(in), 8)])
		}
	}
}
