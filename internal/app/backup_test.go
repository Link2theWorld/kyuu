package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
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
	if _, _, err := b.install(t.Context(), to, &broken, to.Passphrase); err == nil {
		t.Fatal("installed over a file")
	}
	if server, secret, console := whatIsThere(t, to); server != "old" || secret != "secret-of-old" || !strings.Contains(console, "old") {
		t.Errorf("after a restore that failed: %s, %s, %s", server, secret, console)
	}
}

// A restore changes no file on a server. KYUU goes on with the decoys as they are now, and reads again who used them since.
func TestRestoreKnowsTheDecoysOfToday(t *testing.T) {
	g, cfg := backupHome(t, "a passphrase", "web", "secret")
	opts := BackupOptions{File: filepath.Join(t.TempDir(), "kyuu.backup"), Password: backupTestPassword}
	now := time.Now().UTC().Truncate(time.Second)
	later := now.Add(7 * 24 * time.Hour)
	with := func(do func(st *store.Store) error) {
		t.Helper()
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(do(st), st.Close()); err != nil {
			t.Fatal(err)
		}
	}
	place := func(st *store.Store, id, server, to string) error {
		d := core.LoginDecoy{TrapID: id, Server: server, PointsTo: to, NameSum: "sum of " + id, File: "/etc/default/" + id, ContentSum: "x", State: core.LoginDecoyWaiting, MadeAt: now}
		trap := core.IssuedTrap{TokenID: "token-" + id, PluginID: traps.PluginIDLogin, Tier: core.TrapTierInternal, TargetID: server, Host: server}
		return errors.Join(st.SaveLoginDecoy(t.Context(), d, trap), st.SetLoginDecoyState(t.Context(), id, core.LoginDecoyPlaced, now))
	}
	with(func(st *store.Store) error {
		return errors.Join(place(st, "old", "web", "web"), st.WatchLogins(t.Context(), "web"),
			st.SaveLoginRead(t.Context(), core.LoginWatch{Server: "web", ReadUntil: now.Add(-time.Hour), ReadAt: now.Add(-time.Hour)}))
	})
	if _, err := RunBackupCreate(t.Context(), g, opts); err != nil {
		t.Fatal(err)
	}

	// Since then the server got another name here, KYUU a second server, and both servers new decoys.
	cfg.Targets[0].ID = "shop"
	second := cfg.Targets[0]
	second.ID, second.Host = "db", "203.0.113.8"
	cfg.Targets = append(cfg.Targets, second)
	waits := filepath.Join(filepath.Dir(cfg.Storage.VaultPath), decoysFileName)
	if err := errors.Join(core.SaveConfig(g.ConfigPath, cfg), os.WriteFile(waits, []byte("{}"), 0o600)); err != nil {
		t.Fatal(err)
	}
	with(func(st *store.Store) error {
		return errors.Join(st.SetLoginDecoyState(t.Context(), "old", core.LoginDecoyRetired, now), place(st, "new", "shop", "db"), place(st, "far", "db", "shop"),
			st.WatchLogins(t.Context(), "shop"), st.SaveLoginRead(t.Context(), core.LoginWatch{Server: "shop", ReadUntil: now, ReadAt: now}), st.MarkLoginUse(t.Context(), "far", "shop", "198.51.100.9", now),
			// Of this one KYUU told, and a person let go of the address.
			st.RecordTrapEvent(t.Context(), core.TrapTriggerEvent{ID: "ev-told", TrapID: "new", TokenID: "token-new", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, Host: "shop", SourceIP: "198.51.100.10", TriggeredAt: now, Headers: map[string]string{core.LoginSeenOnHeader: "shop"}}),
			st.MarkLoginUse(t.Context(), "new", "shop", "198.51.100.10", now),
			st.PutEnforcementRecord(t.Context(), core.EnforcementRecord{ID: "enf_1", Key: "block_source|shop|198.51.100.10", Kind: "block_source", TargetID: "shop", Subject: "198.51.100.10", Status: core.EnforcementRolledBack, Actor: "dashboard:alice",
				Candidate: `{"key":"block_source|shop|198.51.100.10","kind":"block_source","target_id":"shop","block":{"target_id":"shop","source":"198.51.100.10"}}`, CreatedAt: now, UpdatedAt: now.Add(time.Minute), ExpiresAt: &later}))
	})
	if _, err := RunBackupRestore(t.Context(), g, opts); err != nil {
		t.Fatal(err)
	}
	with(func(st *store.Store) error {
		decoys, err := st.LoginDecoys(t.Context())
		if err != nil {
			return err
		}
		got := map[string]string{}
		for _, d := range decoys {
			trap, err := st.GetTrap(t.Context(), d.TrapID)
			if err != nil {
				return err
			}
			got[d.TrapID] = fmt.Sprintf("%s %s %s, trap on %s: %v", d.State, d.Server, d.PointsTo, trap.Host, trap.Active)
		}
		want := map[string]string{
			"old": "retired web web, trap on web: false",
			"new": "placed web 203.0.113.8:2222, trap on web: true",
			"far": "retired db web, trap on db: false", // the backup does not have that server, and whoever read the file can still use it
		}
		if !maps.Equal(got, want) {
			t.Errorf("after the restore: %v", got)
		}
		watches, err := st.LoginWatches(t.Context())
		if w := watches["web"]; len(watches) != 1 || !w.Watched || !w.ReadUntil.Equal(now.Add(-time.Hour)) {
			t.Errorf("the logins are read from %+v", watches)
		}
		told, seenErr := st.SeenLoginUse(t.Context(), "far", "web", "198.51.100.9", now)
		if told {
			t.Error("KYUU will not tell again of a use that the backup does not know")
		}
		told, toldErr := st.SeenLoginUse(t.Context(), "new", "web", "198.51.100.10", now)
		recs, recErr := st.ListEnforcementRecords(t.Context(), core.EnforcementFilter{Key: "block_source|web|198.51.100.10"})
		if !told || len(recs) != 1 || recs[0].Status != core.EnforcementRolledBack || recs[0].TargetID != "web" {
			t.Errorf("the restore forgot what a person decided: told %v, %+v", told, recs)
		}
		return errors.Join(err, seenErr, toldErr, recErr)
	})
	if there(waits) {
		t.Error("KYUU still waits for the command from before the restore")
	}
}

// What the owner let go of, refused or switched off since the backup stays so, and nobody whom KYUU knows as the owner is a
// stranger again.
func TestRestoreKeepsWhatTheOwnerDecidedSince(t *testing.T) {
	g, cfg := backupHome(t, "a passphrase", "web", "secret")
	opts := BackupOptions{File: filepath.Join(t.TempDir(), "kyuu.backup"), Password: backupTestPassword}
	made := time.Now().UTC().Add(-48 * time.Hour)
	later := made.Add(7 * 24 * time.Hour)
	with := func(do func(st *store.Store) error) {
		t.Helper()
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(do(st), st.Close()); err != nil {
			t.Fatal(err)
		}
	}
	record := func(id, kind, about string, status core.EnforcementStatus, at time.Time) core.EnforcementRecord {
		return core.EnforcementRecord{ID: id, Key: kind + "|web|" + about, Kind: kind, TargetID: "web", Subject: about, Status: status, CreatedAt: made, UpdatedAt: at, ExpiresAt: &later,
			Candidate: `{"key":"` + kind + `|web|` + about + `","kind":"` + kind + `","target_id":"web"}`}
	}
	answer := func(server string, deed core.Deed, block bool) (key, raw string) {
		a := core.AttackAnswer{ID: core.AttackID(server, deed), Server: server, Deed: deed, Block: block, At: made, Until: later}
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return core.AttackStatePrefix + a.ID, string(data)
	}
	consent, yes := answer("web", core.DeedPasswords, true)
	g.Now = func() time.Time { return made }
	with(func(st *store.Store) error {
		return errors.Join(st.PutEnforcementRecord(t.Context(), record("enf_released", "block_source", "198.51.100.9", core.EnforcementActive, made)),
			st.PutEnforcementRecord(t.Context(), record("enf_refused", "restrict_service_port", "11434", core.EnforcementPending, made)),
			st.PutEnforcementRecord(t.Context(), record("enf_gone", "block_source", "198.51.100.10", core.EnforcementActive, made)),
			st.SetEnforcementState(t.Context(), containment.EnforcementStateModeOverride, string(containment.ModeAuto)),
			st.SetEnforcementState(t.Context(), containment.EnforcementStateHold, "on"), st.SetEnforcementState(t.Context(), consent, yes))
	})
	if _, err := RunBackupCreate(t.Context(), g, opts); err != nil {
		t.Fatal(err)
	}

	g.Now = func() time.Time { return made.Add(24 * time.Hour) }
	since := g.Now().Add(-time.Hour)
	cfg.Targets[0].ID = "shop" // the same server
	cfg.Enforcement.AllowCIDRs = []string{"192.0.2.0/24"}
	if err := core.SaveConfig(g.ConfigPath, cfg); err != nil {
		t.Fatal(err)
	}
	refusal, no := answer("shop", core.DeedProbes, false)
	with(func(st *store.Store) error {
		released := record("enf_released", "block_source", "198.51.100.9", core.EnforcementRolledBack, since)
		released.TargetID, released.Key = "shop", "block_source|shop|198.51.100.9"
		return errors.Join(st.PutEnforcementRecord(t.Context(), released),
			st.PutEnforcementRecord(t.Context(), record("enf_refused", "restrict_service_port", "11434", core.EnforcementRejected, since)),
			st.PutEnforcementRecord(t.Context(), record("enf_gone", "block_source", "198.51.100.10", core.EnforcementRolledBack, since)), // of the server with the name from before
			st.SetEnforcementState(t.Context(), containment.EnforcementStateModeOverride, ""),
			st.SetEnforcementState(t.Context(), containment.EnforcementStateHold, "off"), st.SetEnforcementState(t.Context(), consent, ""),
			st.SetEnforcementState(t.Context(), refusal, no),
			st.PutOwner(t.Context(), core.Owner{Address: "203.0.113.50", How: core.OwnerByHand, FirstSeen: since, LastSeen: since}))
	})
	rep, err := RunBackupRestore(t.Context(), g, opts)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := core.LoadConfig(g.ConfigPath)
	if err != nil || !slices.Contains(restored.Enforcement.AllowCIDRs, "192.0.2.0/24") {
		t.Errorf("trusted after the restore: %v, %v", restored.Enforcement.AllowCIDRs, err)
	}
	with(func(st *store.Store) error {
		recs, err := st.ListEnforcementRecords(t.Context(), core.EnforcementFilter{})
		for _, r := range recs {
			if r.TargetID != "web" || !strings.Contains(r.Key, "|web|") || r.Open() || r.Status == core.EnforcementPending {
				t.Errorf("%s after the restore: %s on %s, %s", r.ID, r.Status, r.TargetID, r.Key)
			}
		}
		if len(recs) != 3 {
			t.Errorf("%d actions after the restore", len(recs))
		}
		mode, hold, modeErr := workingMode(t.Context(), st, restored)
		if mode != containment.ModeApproveOnly || hold != 0 || rep.Mode != string(mode) {
			t.Errorf("after the restore KYUU works in the mode %q with a hold of %v, and says %q", mode, hold, rep.Mode)
		}
		answers, answerErr := st.EnforcementStates(t.Context(), core.AttackStatePrefix)
		kept, _ := answer("web", core.DeedProbes, false)
		if len(answers) != 1 || answers[kept] == "" {
			t.Errorf("the answers after the restore: %v", answers)
		}
		owners, ownerErr := st.Owners(t.Context())
		if len(owners) != 1 || owners[0].Address != "203.0.113.50" {
			t.Errorf("the owner after the restore: %+v", owners)
		}
		return errors.Join(err, modeErr, answerErr, ownerErr)
	})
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
