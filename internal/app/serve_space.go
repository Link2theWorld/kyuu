package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/seo"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

const (
	spaceFresh  = 10 * time.Second // sizes that were just read are read again after this time
	undoWaits   = 7 * upkeepDay
	tempWaits   = upkeepDay
	diskLow     = int64(1_000_000_000)
	diskFine    = int64(1_500_000_000) // the warning goes away here, so it does not come and go
	previousLog = "kyuu-previous.log"
	undoFolder  = "undo-" // and when: a person who has the database among websites can have folders that are only a time
)

var (
	keepChoices = []int{30, 90, 180, 365}
	stampName   = regexp.MustCompile(`^\d{8}-\d{6}$`)
	// The demos, which another KYUU may run right now, are not among them.
	tempFolders = []string{"kyuu-inference-", "kyuu-bridge-", "kyuu-abuse-", "kyuu-ai-db-", "kyuu-ai-export-", moveDirPrefix}
	errAtWork   = &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: KYUU still works on its files")}
)

// retention is how many days the records stay. The page can change that while serve runs with cfg.
func (u *upkeeper) retention(cfg *core.Config) int {
	if u == nil {
		return cfg.Storage.RetentionDays
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.days
}

// keep writes what the page changed into cfg, after serve has ended: it can begin again with the same one.
func (u *upkeeper) keep(cfg *core.Config) {
	u.own.keep(cfg)
	u.mu.Lock()
	defer u.mu.Unlock()
	cfg.Upkeep, cfg.Storage.RetentionDays = u.choice, u.days
}

// hold lets one thing at a time work on the files of KYUU: a cleaning, a backup or a restore.
func (u *upkeeper) hold() (release func(), err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.held {
		return nil, errAtWork
	}
	u.held = true
	return func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.held, u.filesAt = false, time.Now()
	}, nil
}

// watchDisk warns before the disk is full: then no attack is recorded any more.
func (u *upkeeper) watchDisk() {
	disk, err := store.DiskOf(filepath.Dir(u.cfg.Storage.DBPath))
	if err != nil || disk.Total == 0 {
		return
	}
	u.mu.Lock()
	was := u.diskLow
	u.diskLow = disk.Free < diskLow || was && disk.Free < diskFine
	is := u.diskLow
	u.mu.Unlock()
	if is != was {
		u.changed()
	}
}

// ownFiles lists everything of this KYUU by its name. The database can lie in a folder of a person, so no folder counts as a
// whole that KYUU did not make.
func (u *upkeeper) ownFiles(sites []store.SiteCheck) map[string][]string {
	db := u.cfg.Storage.DBPath
	top, own := filepath.Dir(db), upkeepDir(u.cfg)
	all := func(patterns ...string) (out []string) {
		for _, pattern := range patterns {
			found, _ := filepath.Glob(pattern)
			out = append(out, found...)
		}
		return out
	}
	intel, conf, home := StateIntelDir(u.cfg), filepath.Dir(u.g.configFile()), filepath.Dir(u.cfg.Storage.VaultPath)
	files := map[string][]string{
		"records": {db, db + "-wal", db + "-shm", filepath.Join(top, consoleStateFile), filepath.Join(top, "cloudflare_waf_rules.json"),
			filepath.Join(top, "cloudflare_pending"), filepath.Join(own, "notes.json"), filepath.Join(own, "alive.json")},
		"keys":     {u.cfg.Storage.VaultPath},
		"evidence": {filepath.Join(top, "forensics"), filepath.Join(top, abuseFolder), filepath.Join(top, "containment"), filepath.Join(top, enforcementDraftDirName)},
		"backups":  all(filepath.Join(own, "backup-*"), filepath.Join(own, "snapshot-*"), filepath.Join(own, "restore-*")),
		"before":   {filepath.Join(own, "before-restore")},
		"intel":    append(all(filepath.Join(intel, "*_sync.json")), filepath.Join(intel, "sync_meta.json"), filepath.Join(top, "codecheck")),
		"logs":     {filepath.Join(conf, "kyuu.log"), filepath.Join(conf, previousLog)},
		"temp":     upkeep.Forgotten(os.TempDir(), time.Now().Add(upkeepDay), append([]string{"kyuu-code-"}, tempFolders...)...),
	}
	for _, name := range []string{connectScriptName, pendingFileName, decoysScriptName, decoysFileName, bringScriptName, bringFileName} {
		files["temp"] = append(files["temp"], filepath.Join(home, name))
	}
	for _, paths := range setupFiles(home) {
		files["temp"] = append(files["temp"], paths...)
	}
	for _, path := range ledgerFiles(u.cfg) {
		files["keys"] = append(files["keys"], path)
	}
	for _, s := range sites {
		files["sites"] = append(files["sites"], filepath.Join(sitesDir(u.cfg), s.Site))
	}
	for _, path := range all(filepath.Join(picturesDir(u.cfg), "*.jpg")) {
		if name := strings.TrimSuffix(filepath.Base(path), ".jpg"); isSiteName(name) {
			files["sites"] = append(files["sites"], path)
		}
	}
	return files
}

func isSiteName(name string) bool {
	site, err := seo.SiteName(name)
	return err == nil && site == name
}

// leftovers lists what a cleaning deletes, besides the empty space in the database.
func (u *upkeeper) leftovers(sites []store.SiteCheck) map[string][]string {
	files := map[string][]string{
		"temp": upkeep.Forgotten(os.TempDir(), time.Now().Add(-tempWaits), tempFolders...),
		"undo": u.oldUndo(sites),
	}
	dead := codecopy.Left()
	for _, dir := range upkeep.Forgotten(os.TempDir(), time.Now().Add(upkeepDay), "kyuu-code-") { // all that are of this user
		if slices.Contains(dead, dir) {
			files["temp"] = append(files["temp"], dir)
		}
	}
	if u.setups != nil {
		files["temp"] = append(files["temp"], u.setups(time.Now().Add(-tempWaits))...)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.backup != nil && u.backup.Taken {
		files["backup"] = []string{u.backup.path}
	}
	// After a crash, the log can say why.
	if p := u.notes.Pause; p == nil || p.Why != upkeep.Crashed {
		files["log"] = []string{filepath.Join(filepath.Dir(u.g.configFile()), previousLog)}
	}
	return files
}

// oldUndo lists the folders with the original files of changes to a website that nothing can take back any more.
func (u *upkeeper) oldUndo(sites []store.SiteCheck) (out []string) {
	used := map[string]bool{}
	for _, s := range sites {
		if s.Applied == "" {
			continue
		}
		var a siteApplied
		if json.Unmarshal([]byte(s.Applied), &a) != nil || a.Keep == "" {
			return nil // nobody knows which one it needs
		}
		used[filepath.Base(a.Keep)] = true
	}
	for _, s := range sites {
		dir := filepath.Join(sitesDir(u.cfg), s.Site)
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			stamp, ours := strings.CutPrefix(e.Name(), undoFolder)
			if !e.IsDir() || !ours || used[e.Name()] || !stampName.MatchString(stamp) {
				continue
			}
			if at, err := time.Parse("20060102-150405", stamp); err == nil && u.g.nowUTC().Sub(at) > undoWaits {
				out = append(out, filepath.Join(dir, e.Name()))
			}
		}
	}
	return out
}

// beforeRestores lists the data that restores replaced. It has the keys of that time, and only the owner deletes it.
func (u *upkeeper) beforeRestores(ctx context.Context) []dashboard.BeforeFolder {
	out := []dashboard.BeforeFolder{}
	dir := filepath.Join(upkeepDir(u.cfg), "before-restore")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		at, err := time.ParseInLocation("20060102-150405", e.Name(), time.Local)
		if e.IsDir() && stampName.MatchString(e.Name()) && err == nil {
			out = append(out, dashboard.BeforeFolder{ID: e.Name(), Size: upkeep.SizeOf(ctx, filepath.Join(dir, e.Name())), At: timeText(at)})
		}
	}
	return out
}

// Space implements dashboard.UpkeepDesk.
func (u *upkeeper) Space(ctx context.Context) (dashboard.SpaceUse, error) {
	u.mu.Lock()
	use, began := u.space, time.Now()
	fresh := u.spaceAt.After(u.filesAt) && began.Sub(u.spaceAt) < spaceFresh
	u.mu.Unlock()
	if !fresh {
		sites, err := u.st.SiteChecks(ctx)
		if err != nil {
			return use, err
		}
		gaps, err := u.st.Gaps(ctx)
		if err != nil {
			return use, err
		}
		since, err := u.st.OldestRecord(ctx)
		if err != nil {
			return use, err
		}
		use = dashboard.SpaceUse{Parts: []dashboard.SpacePart{}, Clean: []dashboard.SpacePart{}, Before: u.beforeRestores(ctx), Since: timeText(since)}
		if disk, err := store.DiskOf(filepath.Dir(u.cfg.Storage.DBPath)); err == nil {
			use.Disk = dashboard.DiskSpace(disk)
		}
		files := u.ownFiles(sites)
		for _, kind := range []string{"records", "evidence", "sites", "intel", "backups", "logs", "temp", "keys", "before"} {
			if size := upkeep.SizeOf(ctx, files[kind]...); size > 0 {
				use.Parts = append(use.Parts, dashboard.SpacePart{Kind: kind, Size: size})
			}
		}
		left := u.leftovers(sites)
		for _, kind := range []string{"temp", "backup", "undo", "log"} {
			if size := upkeep.SizeOf(ctx, left[kind]...); size > 0 {
				use.Clean = append(use.Clean, dashboard.SpacePart{Kind: kind, Size: size})
			}
		}
		if gaps > 0 {
			use.Clean = append(use.Clean, dashboard.SpacePart{Kind: "gaps", Size: gaps})
		}
		if err := ctx.Err(); err != nil {
			return use, err // the sizes are not whole
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !fresh {
		u.space, u.spaceAt = use, began
	}
	use.Days, use.Busy = u.days, u.held
	return use, nil
}

// Clean implements dashboard.UpkeepDesk. What cannot be deleted stays, and does not keep the rest.
func (u *upkeeper) Clean(ctx context.Context, before string) (dashboard.Cleaned, error) {
	out := dashboard.Cleaned{Left: []dashboard.CleanLeft{}}
	release, err := u.hold()
	if err != nil {
		return out, err
	}
	defer release()
	if before != "" {
		out.Freed, err = u.dropBefore(ctx, before)
		return out, err
	}
	sites, err := u.st.SiteChecks(ctx)
	if err != nil {
		return out, err
	}
	left := u.leftovers(sites)
	for _, kind := range []string{"temp", "backup", "undo", "log"} {
		freed, err := drop(ctx, left[kind])
		if out.Freed += freed; err != nil {
			u.failed(err)
			out.Left = append(out.Left, dashboard.CleanLeft{Kind: kind})
		}
	}
	u.mu.Lock()
	if u.backup != nil && slices.Contains(left["backup"], u.backup.path) {
		u.backup = nil
	}
	u.mu.Unlock()
	freed, stays := u.compact(ctx)
	if out.Freed += freed; stays != nil {
		out.Left = append(out.Left, *stays)
	}
	u.changed()
	return out, nil
}

// drop deletes the files and folders at paths, and returns how much that was.
func drop(ctx context.Context, paths []string) (freed int64, err error) {
	for _, path := range paths {
		size := upkeep.SizeOf(ctx, path)
		if e := os.RemoveAll(path); e != nil {
			err = errors.Join(err, e)
			size -= upkeep.SizeOf(ctx, path)
		}
		freed += size
	}
	return freed, err
}

// compact gives the disk back the empty space in the database, or says why not.
func (u *upkeeper) compact(ctx context.Context) (int64, *dashboard.CleanLeft) {
	left := &dashboard.CleanLeft{Kind: "gaps"}
	gaps, err := u.st.Gaps(ctx)
	if err == nil && gaps == 0 {
		return 0, nil
	}
	freed, noRoom := int64(0), &store.NoRoomError{}
	if err == nil {
		if err = store.ErrInUse; u.audits == nil || !u.audits.works() {
			freed, err = u.st.Compact(ctx)
		}
	}
	switch {
	case err == nil:
		return freed, nil
	case errors.As(err, &noRoom):
		left.Code, left.Need = dashboard.CodeNoRoom, noRoom.Need
	case errors.Is(err, store.ErrInUse):
		left.Code = dashboard.CodeDBInUse
	default:
		u.failed(err)
	}
	return freed, left
}

func (u *upkeeper) dropBefore(ctx context.Context, id string) (int64, error) {
	if !stampName.MatchString(id) {
		return 0, fmt.Errorf("app: %q is no data from before a restore", id)
	}
	dir := filepath.Join(upkeepDir(u.cfg), "before-restore", id)
	if info, err := os.Lstat(dir); err != nil {
		return 0, err
	} else if !info.IsDir() {
		return 0, fs.ErrInvalid
	}
	freed, err := drop(ctx, []string{dir})
	u.note(func(n *upkeepNotes) {
		if n.Restored != nil && filepath.Base(n.Restored.Kept) == id {
			n.Restored = nil // the page would name a folder that is gone
		}
	})
	return freed, err
}

func oldRecords(s store.PruneStats) dashboard.OldRecords {
	return dashboard.OldRecords{Traps: s.TrapEventsDeleted, Findings: s.FixedFindingsDeleted, Facts: s.FactsDeleted, Blocks: s.BlocksDeleted, Digests: s.DigestsDeleted,
		Rest: s.OtherDeleted + s.TokenUsageDeleted + s.RedactionMapsDeleted}
}

// WouldForget implements dashboard.UpkeepDesk.
func (u *upkeeper) WouldForget(ctx context.Context, days int) (dashboard.OldRecords, error) {
	if err := errors.Join(u.mayKeep(days), u.clockRight(ctx, days)); err != nil {
		return dashboard.OldRecords{}, err
	}
	stats, err := u.st.WouldPrune(ctx, days, u.g.nowUTC())
	return oldRecords(stats), err
}

func (u *upkeeper) mayKeep(days int) error {
	if !slices.Contains(keepChoices, days) && days != u.retention(u.cfg) {
		return fmt.Errorf("app: records cannot stay for %d days", days)
	}
	return nil
}

// clockRight fails with a clock that may be wrong: what goes because of it does not come back.
func (u *upkeeper) clockRight(ctx context.Context, days int) error {
	ahead, err := u.st.ClockAhead(ctx, days, u.g.nowUTC())
	if ahead {
		return &dashboard.CodedError{Code: dashboard.CodeClockAhead, Err: errors.New("app: the clock may be wrong, no records were deleted")}
	}
	return err
}

// Retain implements dashboard.UpkeepDesk.
func (u *upkeeper) Retain(ctx context.Context, days int, sure bool) (gone dashboard.OldRecords, err error) {
	release, err := u.hold()
	if err != nil {
		return gone, err
	}
	defer release()
	if err := u.mayKeep(days); err != nil {
		return gone, err
	}
	if sure {
		err = u.clockRight(ctx, days)
	} else if days < u.retention(u.cfg) {
		err = errors.New("app: a shorter time deletes records, and nobody agreed to that")
	}
	if err != nil {
		return gone, err
	}
	if err := u.change(func(cfg *core.Config) error {
		cfg.Storage.RetentionDays = days
		return nil
	}); err != nil {
		return gone, err
	}
	u.mu.Lock()
	u.days = days
	u.mu.Unlock()
	u.changed()
	if !sure {
		return gone, nil
	}
	stats, err := u.st.PruneRetention(ctx, days, u.g.nowUTC())
	return oldRecords(stats), err
}
