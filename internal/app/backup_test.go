package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const backupTestPassword = "a password for the tests"

// backupHome is a KYUU of its own, with one server and one secret.
func backupHome(t *testing.T, passphrase, server, secret string) (GlobalOptions, *core.Config) {
	t.Helper()
	dir := t.TempDir()
	g := GlobalOptions{ConfigPath: filepath.Join(dir, "kyuu.yaml"), Passphrase: passphrase, NonInteractive: true, Version: "9.9.9", Stdout: &bytes.Buffer{}}
	cfg := core.DefaultConfig()
	cfg.Storage = core.StorageConfig{DBPath: filepath.Join(dir, "state", "kyuu.db"), VaultPath: filepath.Join(dir, "state", "vault.enc"), LedgerPath: filepath.Join(dir, "state", "audit_ledger.jsonl"), RetentionDays: 90}
	hosts := filepath.Join(dir, "known_hosts")
	cfg.Targets = []core.TargetConfig{{ID: server, Type: core.TargetTypeSSH, Host: "203.0.113.7", SSHUser: "kyuu", SSHPort: 2222, PrivateKeyVaultRef: "key", KnownHostsPath: hosts}}
	key, err := generateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hosts, []byte(knownhosts.Line([]string{"[203.0.113.7]:2222"}, key.public)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Storage.DBPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := core.SaveConfig(g.ConfigPath, &cfg); err != nil {
		t.Fatal(err)
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(vault.Set("key", secret), vault.Save()); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.UpsertFacts(t.Context(), []core.Fact{core.NewFact("test", server, "host.meta", "host", map[string]any{"hostname": server})}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "state", consoleStateFile), []byte(`{"of":"`+server+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := security.OpenLedgerForRemoval(cfg.Storage.LedgerPath).Append("test", "test", server, nil); err != nil {
		t.Fatal(err)
	}
	return g, &cfg
}

func whatIsThere(t *testing.T, g GlobalOptions) (server, secret, console string) {
	t.Helper()
	cfg, err := core.LoadConfig(g.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, g.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ = vault.Get("key")
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	facts, err := st.ListFacts(context.Background(), "", "")
	if err != nil || len(facts) != 1 || facts[0].TargetID != cfg.Targets[0].ID {
		t.Fatalf("facts of another KYUU: %v, %v", facts, err)
	}
	if err := security.OpenLedgerForRemoval(cfg.Storage.LedgerPath).Verify(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(cfg.Storage.DBPath), consoleStateFile))
	return cfg.Targets[0].ID, secret, string(raw)
}

func TestBackupMovesToAnotherComputer(t *testing.T) {
	from, _ := backupHome(t, "first passphrase", "web", "secret-of-web")
	file := filepath.Join(t.TempDir(), "kyuu.backup")
	if _, err := RunBackupCreate(t.Context(), from, BackupOptions{File: file, Password: backupTestPassword}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte("secret-of-web")) || bytes.Contains(raw, []byte("203.0.113.7")) {
		t.Fatalf("the backup shows what is in it, or is not there: %v", err)
	}

	to, cfg := backupHome(t, "second passphrase", "old", "secret-of-old")
	if err := os.WriteFile(cfg.Targets[0].KnownHostsPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := BackupOptions{File: file, Password: backupTestPassword}

	// It fails without a trace while something else uses the data, and while there is something that only the data can end.
	release, err := holdState(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunBackupRestore(t.Context(), to, restore); !errors.Is(err, errServeRuns) {
		t.Fatalf("restored under a KYUU that runs: %v", err)
	}
	release()
	if _, err := RunBackupRestore(t.Context(), to, BackupOptions{File: file, Password: "another password"}); err == nil {
		t.Fatal("restored with a wrong password")
	}
	if server, secret, _ := whatIsThere(t, to); server != "old" || secret != "secret-of-old" {
		t.Fatalf("a refused restore changed the data: %s, %s", server, secret)
	}

	rep, err := RunBackupRestore(t.Context(), to, restore)
	if err != nil {
		t.Fatal(err)
	}
	server, secret, console := whatIsThere(t, to)
	if server != "web" || secret != "secret-of-web" || !strings.Contains(console, "web") {
		t.Errorf("after the restore: %s, %s, %s", server, secret, console)
	}
	now, err := core.LoadConfig(to.ConfigPath)
	if err != nil || now.Storage.DBPath != cfg.Storage.DBPath {
		t.Errorf("the data went to another place: %v, %v", now.Storage, err)
	}
	known, err := collectors.LoadKnownHosts(now.Targets[0].KnownHostsPath)
	if err != nil || len(known.Keys("203.0.113.7:2222")) != 1 {
		t.Errorf("the restored KYUU does not know its server: %v", err)
	}
	if old, err := core.LoadConfig(filepath.Join(rep.Kept, "kyuu.yaml")); err != nil || old.Targets[0].ID != "old" {
		t.Errorf("the data from before is gone: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(upkeepDir(cfg), "restore-*")); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A restore that stops halfway leaves neither the old data nor the new, so it puts back what it moved.
func TestRestoreThatFailsPutsBack(t *testing.T) {
	from, _ := backupHome(t, "first passphrase", "web", "secret-of-web")
	file := filepath.Join(t.TempDir(), "kyuu.backup")
	if _, err := RunBackupCreate(t.Context(), from, BackupOptions{File: file, Password: backupTestPassword}); err != nil {
		t.Fatal(err)
	}
	to, cfg := backupHome(t, "second passphrase", "old", "secret-of-old")
	in, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	b, err := openBackup(t.Context(), cfg, backupTestPassword, in)
	if err != nil {
		t.Fatal(err)
	}
	// The ledger of the backup cannot go to a place below a file.
	broken := *cfg
	broken.Storage.LedgerPath = filepath.Join(to.ConfigPath, "ledger")
	if _, _, err := b.install(to, &broken, to.Passphrase); err == nil {
		t.Fatal("installed over a file")
	}
	if server, secret, console := whatIsThere(t, to); server != "old" || secret != "secret-of-old" || !strings.Contains(console, "old") {
		t.Errorf("after a restore that failed: %s, %s, %s", server, secret, console)
	}
}

func TestRestoreRefusesWhileSomethingIsBlocked(t *testing.T) {
	g, cfg := backupHome(t, "a passphrase", "web", "secret")
	file := filepath.Join(t.TempDir(), "kyuu.backup")
	opts := BackupOptions{File: file, Password: backupTestPassword}
	if _, err := RunBackupCreate(t.Context(), g, opts); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	err = st.PutEnforcementRecord(t.Context(), core.EnforcementRecord{ID: "e1", Key: "k1", Kind: "firewall_drop", TargetID: "web", Subject: "198.51.100.9", Status: core.EnforcementActive, CreatedAt: now})
	if err := errors.Join(err, st.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := RunBackupRestore(t.Context(), g, opts); !errors.Is(err, errBlocksActive) {
		t.Fatalf("restored over an active block: %v", err)
	}
}
