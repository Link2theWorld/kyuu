package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

// A backup is one encrypted file with everything that KYUU knows and could not find out again. The synced advisories are not
// in it. The vault goes in without its own encryption: the computer that restores it has another passphrase.
const (
	backupFormat      = 1
	minBackupPassword = 10

	backupManifestName = "manifest.json"
	backupConfigName   = "kyuu.yaml"
	backupSecretsName  = "secrets.json"
	backupHostsName    = "hosts.json"
	backupDBName       = "state/kyuu.db"
	backupLedgerName   = "state/audit_ledger.jsonl"
	backupRecoveryName = "state/audit_ledger.recovery.jsonl"
	backupFilesDir     = "state/files"
)

// backedUpState are the files and folders next to the database that go into a backup. It is a list because the database
// can lie in a folder with other things.
var backedUpState = []string{
	consoleStateFile, "cloudflare_waf_rules.json", "cloudflare_pending", enforcementDraftDirName, "containment", "forensics", abuseFolder,
}

var (
	errShortPassword = fmt.Errorf("app: the password of a backup has at least %d characters", minBackupPassword)
	errNewerBackup   = errors.New("app: a newer version of KYUU made this backup")
	errServeRuns     = errors.New("app: kyuu serve uses this data; stop it first")
	errBlocksActive  = errors.New("app: KYUU still blocks something; end that first")
)

type backupManifest struct {
	Format  int       `json:"format"`
	Version string    `json:"version"`
	Made    time.Time `json:"made"`
	Servers int       `json:"servers"`
}

// hostKeys are the keys by which KYUU knows a server. They lie outside of its own folder.
type hostKeys struct {
	Address string `json:"address"`
	Keys    string `json:"keys"` // lines of authorized_keys
}

// upkeepDir is where KYUU keeps what is about itself. Nothing in it goes into a backup.
func upkeepDir(cfg *core.Config) string {
	return filepath.Join(filepath.Dir(cfg.Storage.DBPath), "upkeep")
}

func auditedServers(cfg *core.Config) (n int) {
	for _, t := range cfg.Targets {
		if t.Type == core.TargetTypeSSH {
			n++
		}
	}
	return n
}

// writeBackup writes a backup of the KYUU of cfg into w. vault is nil when there is none.
func writeBackup(ctx context.Context, g GlobalOptions, cfg *core.Config, vault *security.Vault, password string, w io.Writer) error {
	if utf8.RuneCountInString(password) < minBackupPassword {
		return errShortPassword
	}
	saved, err := core.LoadConfig(g.configFile())
	if err != nil {
		return err
	}
	now := g.nowUTC()
	items := []upkeep.Item{}
	add := func(name string, value any) error {
		raw, err := json.Marshal(value)
		items = append(items, upkeep.Item{Name: name, Data: raw})
		return err
	}
	secrets := map[string]string{}
	if vault != nil {
		for _, key := range vault.ListKeys() {
			if secrets[key], err = vault.Get(key); err != nil {
				return err
			}
		}
	}
	if err := errors.Join(
		add(backupManifestName, backupManifest{backupFormat, g.Version, now, auditedServers(saved)}),
		add(backupSecretsName, secrets),
		add(backupHostsName, knownHostKeys(saved)),
	); err != nil {
		return err
	}
	items = append(items, upkeep.Item{Name: backupConfigName, Path: g.configFile()})

	// The database goes on changing. A copy of the file would not be whole.
	if err := os.MkdirAll(upkeepDir(cfg), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(upkeepDir(cfg), "snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	snapshot := filepath.Join(tmp, "kyuu.db")
	if err := errors.Join(st.Snapshot(ctx, snapshot), st.Close()); err != nil {
		return err
	}
	items = append(items, upkeep.Item{Name: backupDBName, Path: snapshot})

	for name, file := range ledgerFiles(cfg) {
		if _, err := os.Stat(file); err == nil {
			items = append(items, upkeep.Item{Name: name, Path: file})
		}
	}
	top := filepath.Dir(cfg.Storage.DBPath)
	for _, name := range backedUpState {
		err := filepath.WalkDir(filepath.Join(top, name), func(file string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			rel, err := filepath.Rel(top, file)
			items = append(items, upkeep.Item{Name: backupFilesDir + "/" + filepath.ToSlash(rel), Path: file})
			return err
		})
		if err != nil {
			return err
		}
	}
	return upkeep.Pack(w, password, now, items)
}

func ledgerFiles(cfg *core.Config) map[string]string {
	return map[string]string{
		backupLedgerName:   cfg.Storage.LedgerPath,
		backupRecoveryName: security.OpenLedgerForRemoval(cfg.Storage.LedgerPath).RecoveryPath(),
	}
}

func knownHostKeys(cfg *core.Config) []hostKeys {
	out := []hostKeys{}
	for _, t := range cfg.Targets {
		if t.Type != core.TargetTypeSSH {
			continue
		}
		known, err := collectors.LoadKnownHosts(resolveKnownHostsPath(t.KnownHostsPath))
		if err != nil {
			continue // the audit reports that
		}
		h := hostKeys{Address: serverAddress(t)}
		for _, key := range known.Keys(h.Address) {
			h.Keys += string(ssh.MarshalAuthorizedKey(key))
		}
		if h.Keys != "" {
			out = append(out, h)
		}
	}
	return out
}

func serverAddress(t core.TargetConfig) string {
	port := t.SSHPort
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(port))
}

// openedBackup is a backup that was read and checked, and that is not in use yet. Its secrets are only here.
type openedBackup struct {
	backupManifest
	dir     string
	cfg     *core.Config
	secrets map[string]string
	hosts   []hostKeys
}

func (b *openedBackup) drop() { _ = os.RemoveAll(b.dir) }

// openBackup unpacks a backup next to the data of cfg and checks all of it, so that installing it does not fail halfway.
func openBackup(ctx context.Context, cfg *core.Config, password string, r io.Reader) (_ *openedBackup, err error) {
	if err := os.MkdirAll(upkeepDir(cfg), 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(upkeepDir(cfg), "restore-")
	if err != nil {
		return nil, err
	}
	b := &openedBackup{dir: dir}
	defer func() {
		if err != nil {
			b.drop()
		}
	}()
	held, err := upkeep.Unpack(r, password, dir, backupSecretsName, backupHostsName, backupManifestName)
	if err != nil {
		return nil, err
	}
	for name, into := range map[string]any{backupManifestName: &b.backupManifest, backupSecretsName: &b.secrets, backupHostsName: &b.hosts} {
		if err := json.Unmarshal(held[name], into); err != nil {
			return nil, upkeep.ErrDamaged
		}
	}
	if b.Format > backupFormat {
		return nil, errNewerBackup
	}
	switch err := store.CheckFile(ctx, filepath.Join(dir, filepath.FromSlash(backupDBName))); {
	case errors.Is(err, store.ErrNewer):
		return nil, errNewerBackup
	case err != nil:
		return nil, fmt.Errorf("%w: %w", upkeep.ErrDamaged, err)
	}
	if b.cfg, err = core.LoadConfig(filepath.Join(dir, backupConfigName)); err != nil {
		return nil, err
	}
	b.Servers = auditedServers(b.cfg)
	return b, nil
}

// blocksActive reports whether KYUU has something in effect on a server or on Cloudflare. The data that is replaced knows how
// to end that, and the data of a backup does not.
func blocksActive(ctx context.Context, st *store.Store, cfg *core.Config) error {
	open, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return err
	}
	if slices.ContainsFunc(open, core.EnforcementRecord.Open) {
		return errBlocksActive
	}
	if active, err := hasOpenCloudflareRules(ctx, st, cfg); err != nil || active {
		return errors.Join(err, errBlocksActive)
	}
	return nil
}

// install puts the backup in the place of the data of cfg, which moves to the folder kept. Nothing else may use the data:
// with an error everything is as it was. undo makes it so again later, until the backup is dropped. The new vault gets
// passphrase.
func (b *openedBackup) install(ctx context.Context, g GlobalOptions, cfg *core.Config, passphrase string) (kept string, undo func(), err error) {
	release, err := holdState(cfg, true)
	if err != nil {
		return "", nil, err
	}
	defer release()

	// Everything that can go wrong goes wrong before the first file moves.
	restored := *b.cfg
	paths := cfg.Storage
	paths.RetentionDays = restored.Storage.RetentionDays
	restored.Storage = paths
	restored.Targets = slices.Clone(b.cfg.Targets)
	for i, t := range restored.Targets {
		// The folder of known_hosts is that of a person, who can have another name here.
		if t.KnownHostsPath == "" {
			continue
		}
		if _, err := os.Stat(filepath.Dir(resolveKnownHostsPath(t.KnownHostsPath))); err != nil {
			restored.Targets[i].KnownHostsPath = resolveKnownHostsPath("")
		}
	}
	newConfig, newVault := filepath.Join(b.dir, "new.yaml"), filepath.Join(b.dir, "vault.enc")
	if err := core.SaveConfig(newConfig, &restored); err != nil {
		return "", nil, err
	}
	if len(b.secrets) > 0 {
		vault, err := security.OpenVault(newVault, passphrase)
		if err != nil {
			return "", nil, err
		}
		for key, value := range b.secrets {
			if err := vault.Set(key, value); err != nil {
				return "", nil, err
			}
		}
		if err := vault.Save(); err != nil {
			return "", nil, err
		}
	}
	for _, t := range restored.Targets {
		if t.Type != core.TargetTypeSSH {
			continue
		}
		address := serverAddress(t)
		if i := slices.IndexFunc(b.hosts, func(h hostKeys) bool { return h.Address == address }); i >= 0 {
			if err := recordHostKeys(resolveKnownHostsPath(t.KnownHostsPath), address, []byte(b.hosts[i].Keys)); err != nil {
				return "", nil, err
			}
		}
	}
	if err := b.carryPresent(ctx, g.nowUTC(), cfg, &restored); err != nil {
		return "", nil, err
	}

	kept, err = filepath.Abs(filepath.Join(upkeepDir(cfg), "before-restore", g.nowUTC().Local().Format("20060102-150405")))
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(kept, 0o700); err != nil {
		return "", nil, err
	}
	var moved []func()
	moveBack := func() {
		for _, back := range slices.Backward(moved) {
			back()
		}
	}
	defer func() {
		if err != nil {
			moveBack()
			kept, undo = "", nil
		}
	}()
	move := func(from, to string) error {
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		if err := os.Rename(from, to); err != nil {
			return err
		}
		moved = append(moved, func() { _ = os.Rename(to, from) })
		return nil
	}

	top := filepath.Dir(cfg.Storage.DBPath)
	type place struct{ from, at, old string }
	places := []place{
		{newConfig, g.configFile(), backupConfigName},
		{newVault, cfg.Storage.VaultPath, "vault.enc"},
		{filepath.Join(b.dir, filepath.FromSlash(backupDBName)), cfg.Storage.DBPath, "kyuu.db"},
		// What these two hold belongs to the database that moves away.
		{"", cfg.Storage.DBPath + "-wal", "kyuu.db-wal"},
		{"", cfg.Storage.DBPath + "-shm", "kyuu.db-shm"},
		// Nobody waits for the command any more, so the next start takes it away.
		{"", filepath.Join(filepath.Dir(cfg.Storage.VaultPath), decoysFileName), decoysFileName},
	}
	for name, file := range ledgerFiles(cfg) {
		places = append(places, place{filepath.Join(b.dir, filepath.FromSlash(name)), file, filepath.Base(filepath.FromSlash(name))})
	}
	for _, name := range backedUpState {
		places = append(places, place{filepath.Join(b.dir, filepath.FromSlash(backupFilesDir), name), filepath.Join(top, name), name})
	}
	for _, p := range places {
		if err := move(p.at, filepath.Join(kept, p.old)); err != nil {
			return "", nil, err
		}
	}
	for _, p := range places {
		if p.from == "" {
			continue
		}
		if err := move(p.from, p.at); err != nil {
			return "", nil, err
		}
	}
	return kept, func() {
		// These would belong to the database that goes away, and not to the one that comes back.
		_ = os.Remove(cfg.Storage.DBPath + "-wal")
		_ = os.Remove(cfg.Storage.DBPath + "-shm")
		moveBack()
	}, nil
}

// carryPresent has the backup know what a restore does not change: which addresses KYUU blocked and what a person said about
// them, and the decoys on the servers, with who used them.
func (b *openedBackup) carryPresent(ctx context.Context, at time.Time, cfg, restored *core.Config) error {
	if _, err := os.Stat(cfg.Storage.DBPath); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	now, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer now.Close()
	st, err := store.Open(filepath.Join(b.dir, filepath.FromSlash(backupDBName)))
	if err != nil {
		return err
	}
	ids := make(map[string]string)
	for _, t := range cfg.Targets {
		if i := slices.IndexFunc(restored.Targets, func(r core.TargetConfig) bool { return serverAddress(r) == serverAddress(t) }); i >= 0 {
			ids[t.ID] = restored.Targets[i].ID
		}
	}
	return errors.Join(b.carryDecisions(ctx, now, st, ids), carryDecoys(ctx, at, now, st, cfg, ids), st.Close())
}

// carryDecisions takes the blocks of addresses that changed since the backup. None is in effect at a restore. Without them,
// KYUU would block again what a person let go of, and ask again what they answered.
func (b *openedBackup) carryDecisions(ctx context.Context, now, st *store.Store, ids map[string]string) error {
	for _, kind := range []containment.ActionKind{containment.ActionBlockSource, containment.ActionBlockSources} {
		recs, err := now.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(kind)})
		if err != nil {
			return err
		}
		for _, rec := range recs {
			if rec.UpdatedAt.Before(b.Made.Add(-time.Minute)) {
				continue
			}
			if moved, ok := containment.Moved(rec, func(id string) string { return ids[id] }); ok {
				if err := st.PutEnforcementRecord(ctx, moved); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// carryDecoys takes the decoys as they are now: a restore changes no file on a server, and somebody may still use one that was
// placed since.
func carryDecoys(ctx context.Context, at time.Time, now, st *store.Store, cfg *core.Config, ids map[string]string) error {
	decoys, err := now.LoginDecoys(ctx)
	if err != nil {
		return err
	}
	watches, err := now.LoginWatches(ctx)
	if err != nil || len(decoys) == 0 && len(watches) == 0 {
		return err
	}
	named := make(map[string]string)
	for _, t := range cfg.Targets {
		named[t.ID] = firstNonEmpty(ids[t.ID], shownAddress(decoyAddress(t), t.SSHPort))
	}
	issued := make(map[string]core.IssuedTrap, len(decoys))
	for i, d := range decoys {
		trap, err := now.GetTrap(ctx, d.TrapID)
		if err != nil {
			return err
		}
		if id, ok := ids[d.Server]; ok {
			decoys[i].Server, trap.TargetID, trap.Host = id, id, id
		} else if d.State != core.LoginDecoyRetired { // the backup does not have this server
			decoys[i].State, decoys[i].RetiredAt = core.LoginDecoyRetired, at
		}
		issued[d.TrapID] = *trap
		decoys[i].PointsTo = firstNonEmpty(named[d.PointsTo], d.PointsTo)
	}
	var known []core.LoginWatch
	for id, w := range watches {
		if to, ok := ids[id]; ok {
			w.Server = to
			known = append(known, w)
		}
	}
	if err := st.CarryLoginDecoys(ctx, decoys, issued, known); err != nil {
		return err
	}
	return st.CarryLoginUses(ctx, now, decoys, func(id string) string { return firstNonEmpty(ids[id], id) })
}

// holdState marks the data of cfg as in use. kyuu serve holds it with others, and a restore holds it alone.
func holdState(cfg *core.Config, alone bool) (release func(), err error) {
	if err := os.MkdirAll(upkeepDir(cfg), 0o700); err != nil {
		return nil, err
	}
	release, err = security.Hold(filepath.Join(upkeepDir(cfg), "in-use.lock"), alone)
	if _, unopened := errors.AsType[*fs.PathError](err); unopened {
		return nil, err
	}
	if err != nil {
		return nil, errServeRuns
	}
	return release, nil
}

// noteRestored writes the restore into the ledger that came with the backup.
func noteRestored(cfg *core.Config, actor string, b *openedBackup) error {
	_, err := security.OpenLedgerForRemoval(cfg.Storage.LedgerPath).AppendRemoval("backup.restored", actor, "data", map[string]string{
		"made": b.Made.Format(time.RFC3339), "version": core.SanitizeUntrustedText(b.Version, 32),
	})
	return err
}

// BackupOptions are those of kyuu backup.
type BackupOptions struct {
	File     string
	Password string // asked for when empty
	Actor    string
}

// BackupReport is what kyuu backup prints.
type BackupReport struct {
	File    string    `json:"file"`
	Made    time.Time `json:"made"`
	Servers int       `json:"servers"`
	Kept    string    `json:"kept,omitempty"` // where the data went that a restore replaced
}

// RunBackupCreate writes a backup into a new file.
func RunBackupCreate(ctx context.Context, g GlobalOptions, opts BackupOptions) (_ *BackupReport, err error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(cfg.Storage.DBPath); err != nil {
		return nil, fmt.Errorf("app: nothing to back up: %w", err)
	}
	vault, err := openExistingVault(g, cfg)
	if err != nil {
		return nil, err
	}
	if opts.Password, err = backupPassword(g, terminalLang(cfg), opts.Password, true); err != nil {
		return nil, err
	}
	out, err := os.OpenFile(opts.File, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(writeBackup(ctx, g, cfg, vault, opts.Password, out), out.Close()); err != nil {
		_ = os.Remove(opts.File)
		return nil, err
	}
	rep := &BackupReport{File: opts.File, Made: g.nowUTC(), Servers: auditedServers(cfg)}
	_, _ = fmt.Fprintf(g.stdout(), " KYUU backup · %s\n Whoever has this file and its password can log in to the servers as KYUU does.\n", rep.File)
	return rep, nil
}

// RunBackupRestore replaces the data of KYUU with that of a backup.
func RunBackupRestore(ctx context.Context, g GlobalOptions, opts BackupOptions) (*BackupReport, error) {
	cfg, err := loadOptionalConfig(g)
	if err != nil {
		return nil, err
	}
	release, err := holdState(cfg, true)
	if err != nil {
		return nil, err
	}
	release()
	in, err := os.Open(opts.File)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	if _, err := os.Stat(cfg.Storage.DBPath); err == nil {
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(blocksActive(ctx, st, cfg), st.Close()); err != nil {
			return nil, err
		}
	}
	if opts.Password, err = backupPassword(g, terminalLang(cfg), opts.Password, false); err != nil {
		return nil, err
	}
	b, err := openBackup(ctx, cfg, opts.Password, in)
	if err != nil {
		return nil, err
	}
	defer b.drop()
	var passphrase string
	if len(b.secrets) > 0 {
		if _, passphrase, err = openVaultIfNeeded(g, cfg, true); err != nil {
			return nil, err
		}
	}
	kept, _, err := b.install(ctx, g, cfg, passphrase)
	if err != nil {
		return nil, err
	}
	notes := readUpkeepNotes(cfg)
	notes.digestsFrom(g.nowUTC())
	if err := errors.Join(noteRestored(cfg, wafActor(opts.Actor), b), notes.save(cfg)); err != nil {
		return nil, err
	}
	rep := &BackupReport{File: opts.File, Made: b.Made, Servers: b.Servers, Kept: kept}
	_, _ = fmt.Fprintf(g.stdout(), " KYUU restored · backup of %s · %d servers\n The data from before is in %s\n", b.Made.Local().Format("2006-01-02 15:04"), b.Servers, kept)
	return rep, nil
}

// backupPassword returns the password of a backup: the one that was given, that of the environment, or one from the terminal.
func backupPassword(g GlobalOptions, l wording.Lang, given string, making bool) (password string, err error) {
	password = firstNonEmpty(given, os.Getenv("KYUU_BACKUP_PASSWORD"))
	if password == "" {
		if !g.asks() {
			return "", errors.New("app: set KYUU_BACKUP_PASSWORD to the password of the backup")
		}
		defer hideTyping(g)()
		again := ""
		if making {
			again = "sameBackupPass"
		}
		if password, err = askHidden(g, l, "backupPass", again, 0); err != nil {
			return "", err
		}
	}
	if password = strings.TrimSpace(password); making && utf8.RuneCountInString(password) < minBackupPassword {
		return "", errShortPassword
	}
	return password, nil
}
