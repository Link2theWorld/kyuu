package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

const (
	upkeepDay     = 24 * time.Hour
	upkeepRetry   = time.Hour // after a question that got no answer
	pingEvery     = 5 * time.Minute
	backupWaits   = time.Hour // for the person to take it
	pauseShows    = 7 * upkeepDay
	restoredShows = upkeepDay
	pingURLRef    = "upkeep_ping_url"
)

// upkeeper keeps KYUU itself in order while kyuu serve runs, and is the dashboard.UpkeepDesk of its page.
type upkeeper struct {
	g       GlobalOptions
	cfg     *core.Config
	st      *store.Store
	audits  *serveAudits
	tell    func(context.Context, core.UpkeepNotice) error
	say     func(string)
	changed func()
	own     *ownChannel
	desk    *setupDesk                      // nil on a page that changes nothing
	setups  func(before time.Time) []string // see serverDesk.unused, nil without one
	feeds   IntelSyncOptions                // other places to ask, for the tests

	auditEvery time.Duration
	channels   func() []core.Notifier // that messages go to now
	digestOf   func(ctx context.Context, since, until time.Time, open []string) (dashboard.DigestFacts, []string, error)
	digestAI   func() (llm.Client, core.LLMConfig, error) // nil without a console that has a chat

	alive *upkeep.Alive
	woke  wakeUps
	wake  chan struct{}
	wg    sync.WaitGroup

	mu           sync.Mutex
	choice       core.UpkeepConfig
	notes        upkeepNotes
	releaseTried time.Time
	compareTried time.Time
	compareSoon  bool
	comparing    bool
	ping         string // an address, and a secret
	pinged       time.Time
	pingFailed   bool
	backup       *madeBackup
	opened       *openedBackup
	days         int  // that records stay
	diskLow      bool // almost nothing is left
	held         bool // see hold
	filesAt      time.Time
	space        dashboard.SpaceUse
	spaceAt      time.Time
	digesting    bool
	newest       *store.Digest
	trying       bool
	tried        *dashboard.DigestTry

	// Only the one who digests looks at these.
	digestDone  time.Time // a slot
	digestAsked time.Time // for an audit
}

type madeBackup struct {
	dashboard.HomeBackup
	path string
	at   time.Time
}

// upkeepNotes outlive the process.
type upkeepNotes struct {
	Release       *upkeep.Release         `json:"release,omitempty"`
	CheckedAt     time.Time               `json:"checked_at,omitzero"`
	Told          string                  `json:"told,omitempty"`       // the version that the last message was about
	ComparedAt    time.Time               `json:"compared_at,omitzero"` // all programs
	ExposedAt     time.Time               `json:"exposed_at,omitzero"`  // at least those that strangers reach
	CompareFailed bool                    `json:"compare_failed,omitempty"`
	Pause         *upkeep.Pause           `json:"pause,omitempty"`    // the last one
	Pauses        []upkeep.Pause          `json:"pauses,omitempty"`   // of the last days, for the summaries
	DigestOn      time.Time               `json:"digest_on,omitzero"` // when the summaries were turned on
	BackupAt      time.Time               `json:"backup_at,omitzero"`
	Restored      *dashboard.HomeRestored `json:"restored,omitempty"`
}

func readUpkeepNotes(cfg *core.Config) (n upkeepNotes) {
	if raw, err := readFileLimit(filepath.Join(upkeepDir(cfg), "notes.json"), 64<<10); err == nil {
		_ = json.Unmarshal(raw, &n)
	}
	return n
}

func (n upkeepNotes) save(cfg *core.Config) error {
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	file := filepath.Join(upkeepDir(cfg), "notes.json")
	if err := os.WriteFile(file+".new", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}

// start begins the work of the upkeeper, which ends with ctx. vault is nil when there is none. The page can ask it already.
func (u *upkeeper) start(ctx context.Context, vault *security.Vault) {
	u.mu.Lock()
	defer u.mu.Unlock()
	dir := upkeepDir(u.cfg)
	// What a KYUU that ended too early left behind. It was never in use.
	for _, pattern := range []string{"backup-*", "restore-*", "snapshot-*"} {
		left, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, path := range left {
			_ = os.RemoveAll(path)
		}
	}
	u.notes = readUpkeepNotes(u.cfg)
	if u.notes.ExposedAt.IsZero() { // of a version before 0.14
		u.notes.ExposedAt = u.notes.ComparedAt
	}
	if r := u.notes.Release; r != nil && !upkeep.Newer(r.Version, u.g.Version) {
		u.notes.Release = nil // this is it
	}
	if ref := strings.TrimSpace(u.cfg.Upkeep.PingURLVaultRef); ref != "" && vault != nil {
		u.ping, _ = vault.Get(ref)
	}
	alive, pause, err := upkeep.OpenAlive(filepath.Join(dir, "alive.json"), u.g.nowUTC())
	if err != nil {
		u.failed(err)
	}
	u.alive = alive
	u.wg.Go(func() {
		u.digestsBegin(ctx)
		u.paused(ctx, pause)
		minute := time.NewTicker(time.Minute)
		defer minute.Stop()
		for {
			now := u.g.nowUTC()
			pause, err := u.alive.Beat(now)
			if err != nil {
				u.failed(err)
			}
			u.paused(ctx, pause)
			if u.woke.settled(now, pause, func() bool { return serverAnswers(ctx, u.cfg.Targets) }) {
				u.audits.refresh() // its ticker slept too
			}
			u.sendPing(ctx)
			u.checkRelease(ctx, false)
			u.compare(ctx)
			u.dropOldBackup()
			u.digest(ctx)
			u.watchDisk()
			select {
			case <-ctx.Done():
				return
			case <-minute.C:
			case <-u.wake:
			}
		}
	})
}

// wakeUps tells a computer that is in use again from one that wakes for some seconds in its sleep, or that has no network
// yet. An audit at such a time reads nothing and reports every server as lost.
type wakeUps struct {
	mu   sync.Mutex
	beat time.Time // the last one
	at   time.Time // of the last wake-up, until it is dealt with
	owed bool      // an audit follows then
}

const (
	wakeGap     = 2 * time.Minute  // between two beats: the computer slept, if only for a short time
	wakeSettles = 50 * time.Second // less than a beat
	wakeGivesUp = 5 * time.Minute  // servers that do not answer by then are news
)

// settled is called at every beat, and is true when an audit that waited for the end of a sleep can begin. online reports
// whether a server can be reached.
func (w *wakeUps) settled(now time.Time, p *upkeep.Pause, online func() bool) bool {
	now = now.Round(0)
	w.mu.Lock()
	if p != nil && p.Why == upkeep.Slept {
		w.at, w.owed = now, true
	} else if w.slept(now) || now.Before(w.at) { // or the clock went back
		w.at = now
	}
	w.beat = now
	at := w.at
	w.mu.Unlock()
	if at.IsZero() || now.Sub(at) < wakeSettles || now.Sub(at) < wakeGivesUp && !online() {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	owed := w.owed
	w.at, w.owed = time.Time{}, false
	return owed
}

func (w *wakeUps) slept(now time.Time) bool { return !w.beat.IsZero() && now.Sub(w.beat) >= wakeGap }

// mayAudit reports whether an audit that nobody asked for can begin now. If not, settled is true for it soon.
func (w *wakeUps) mayAudit(now time.Time) bool {
	now = now.Round(0)
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.at.IsZero() && w.slept(now) {
		w.at = now
	}
	w.owed = w.owed || !w.at.IsZero()
	return w.at.IsZero()
}

// serverAnswers reports whether one of the first servers takes a connection. Without a server to call there is nothing to wait for.
func serverAnswers(ctx context.Context, targets []core.TargetConfig) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	calls := 0
	done := make(chan bool, len(targets))
	for _, t := range targets {
		if t.Type != core.TargetTypeSSH || strings.TrimSpace(t.Host) == "" || calls == 5 {
			continue
		}
		calls++
		go func() {
			conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(cmp.Or(t.SSHPort, 22))))
			if err == nil {
				_ = conn.Close()
			}
			done <- err == nil
		}()
	}
	for range calls {
		if <-done {
			return true
		}
	}
	return calls == 0
}

// stop waits for the work to end, after its ctx is done.
func (u *upkeeper) stop() {
	u.wg.Wait()
	_ = u.alive.Stop(u.g.nowUTC())
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.backup != nil {
		_ = os.Remove(u.backup.path)
	}
	if u.opened != nil {
		u.opened.drop()
	}
}

func (u *upkeeper) failed(err error) {
	u.say(" KYUU upkeep · " + core.SanitizeUntrustedText(err.Error(), 240))
}

func (u *upkeeper) wakeUp() {
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// note changes what is remembered. The caller does not hold mu.
func (u *upkeeper) note(change func(*upkeepNotes)) {
	u.mu.Lock()
	change(&u.notes)
	notes := u.notes
	err := notes.save(u.cfg)
	u.mu.Unlock()
	if err != nil {
		u.failed(err)
	}
	u.changed()
}

// paused remembers that nobody watched the servers for a while. The owner knows of the times when they ended KYUU or closed
// their computer; a message is for the others.
func (u *upkeeper) paused(ctx context.Context, p *upkeep.Pause) {
	if p == nil {
		return
	}
	if err := u.st.ClockJumped(ctx, u.retention(u.cfg), p.From, p.To); err != nil {
		u.failed(err)
	}
	if !hasAuditSources(u.cfg) {
		return
	}
	u.note(func(n *upkeepNotes) { n.addPause(*p) })
	if p.Why != upkeep.Crashed {
		return
	}
	if err := u.tell(ctx, core.UpkeepNotice{From: p.From, To: p.To, Why: string(p.Why)}); err != nil {
		u.failed(err)
	}
}

func (u *upkeeper) checkRelease(ctx context.Context, now bool) error {
	at := u.g.nowUTC()
	u.mu.Lock()
	allowed := u.choice.CheckReleases != nil && *u.choice.CheckReleases
	due := now || allowed && at.Sub(u.notes.CheckedAt) >= upkeepDay && at.Sub(u.releaseTried) >= upkeepRetry
	if due {
		u.releaseTried = at
	}
	u.mu.Unlock()
	if !due {
		return nil
	}
	api := ""
	if base := strings.TrimSpace(u.g.GitHubAPIBaseURL); base != "" {
		api = strings.TrimRight(base, "/") + "/repos/Link2theWorld/kyuu/releases?per_page=30"
	}
	release, err := upkeep.NewerRelease(ctx, u.g.HTTPClient, api, u.g.Version)
	if err != nil {
		u.failed(err)
		return err
	}
	news := false
	u.note(func(n *upkeepNotes) {
		n.Release, n.CheckedAt = release, at
		if news = release != nil && n.Told != release.Version; news {
			n.Told = release.Version
		}
	})
	if news {
		if err := u.tell(ctx, core.UpkeepNotice{Release: release.Version, Security: release.Security, URL: release.URL}); err != nil {
			u.failed(err)
		}
	}
	return nil
}

// compareDue says what compare has to look up now: all programs, only those that strangers reach, or nothing. The caller
// holds mu.
func (u *upkeeper) compareDue(at time.Time) (all, exposed bool) {
	if u.choice.CompareAdvisories == nil || !*u.choice.CompareAdvisories || u.comparing {
		return false, false
	}
	exposedPace, pace := u.choice.ComparePace()
	if !u.compareSoon && at.Sub(u.compareTried) < min(upkeepRetry, exposedPace, pace) {
		return false, false
	}
	all = u.compareSoon || at.Sub(u.notes.ComparedAt) >= pace
	return all, !all && at.Sub(u.notes.ExposedAt) >= exposedPace
}

// compare looks up the known holes in what the servers run, as often as the owner chose, and has the next audit use them.
func (u *upkeeper) compare(ctx context.Context) {
	if u.audits == nil || u.audits.State().First || !hasAuditSources(u.cfg) {
		return // nobody knows yet what the servers run
	}
	at := u.g.nowUTC()
	u.mu.Lock()
	all, exposed := u.compareDue(at)
	if all || exposed {
		u.comparing, u.compareTried = true, at
		if all {
			u.compareSoon = false
		}
	}
	u.mu.Unlock()
	if !all && !exposed {
		return
	}
	u.changed()
	u.wg.Go(func() {
		g := u.g
		g.Stdout = io.Discard
		feeds := u.feeds
		feeds.Inventory, feeds.Exposed = all, exposed
		rep, err := RunIntelSync(ctx, g, feeds)
		failed := rep == nil || rep.FeedErrors["osv"] != "" || rep.FeedErrors["fedora"] != ""
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			u.failed(err)
		}
		u.mu.Lock()
		u.comparing = false
		u.mu.Unlock()
		u.note(func(n *upkeepNotes) {
			if n.CompareFailed = failed; failed {
				return
			}
			n.ExposedAt = at
			if all {
				n.ComparedAt = at
			}
		})
		// The next audit follows soon anyway. News about a program that strangers reach does not wait for it.
		if !failed && (all || rep.OSVNew+rep.FedoraNew > 0 || rep.KernelScores > 0 || !rep.KEVNotModified) && u.woke.mayAudit(u.g.nowUTC()) {
			u.audits.Request()
		}
	})
}

// audited looks, after an audit, for a server whose programs were never compared: a new one does not wait for a day.
func (u *upkeeper) audited(ctx context.Context) {
	u.mu.Lock()
	recent := u.g.nowUTC().Sub(u.compareTried) < upkeepRetry
	u.mu.Unlock()
	if recent {
		return
	}
	facts, err := u.st.ListFacts(ctx, "", core.FactKindUnread)
	if err == nil && slices.ContainsFunc(core.UnreadParts(facts), func(p core.UnreadPart) bool { return strings.Contains(p.Part, nday.NeedsSync) }) {
		_ = u.CompareNow()
	}
}

func (u *upkeeper) sendPing(ctx context.Context) {
	at := u.g.nowUTC()
	u.mu.Lock()
	address := u.ping
	due := address != "" && at.Sub(u.pinged) >= pingEvery
	was := u.pingFailed
	u.mu.Unlock()
	if !due {
		return
	}
	err := upkeep.Ping(ctx, u.g.HTTPClient, address)
	if ctx.Err() != nil {
		return
	}
	u.mu.Lock()
	if u.ping == address {
		u.pinged, u.pingFailed = at, err != nil
	}
	u.mu.Unlock()
	if (err != nil) != was {
		if err != nil {
			u.failed(err)
		}
		u.changed()
	}
}

func (u *upkeeper) dropOldBackup() {
	u.mu.Lock()
	old := u.backup
	due := old != nil && u.g.nowUTC().Sub(old.at) >= backupWaits
	if due {
		_ = os.Remove(old.path)
		u.backup = nil
	}
	u.mu.Unlock()
	if due {
		u.changed()
	}
}

// paceText is a number of minutes as kyuu.yaml has it: 6h, or 90m.
func paceText(minutes int) string {
	if minutes%60 == 0 {
		return fmt.Sprintf("%dh", minutes/60)
	}
	return fmt.Sprintf("%dm", minutes)
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// coverage is that of results, by what the owner chose on the page since KYUU began.
func (u *upkeeper) coverage(results resultStore) func(context.Context) (core.Coverage, error) {
	if u == nil {
		return results.Coverage
	}
	return func(ctx context.Context) (core.Coverage, error) {
		cfg := *results.cfg
		u.mu.Lock()
		cfg.Upkeep = u.choice
		u.mu.Unlock()
		return resultStore{results.Store, &cfg}.Coverage(ctx)
	}
}

// UpkeepState implements dashboard.UpkeepDesk.
func (u *upkeeper) UpkeepState() dashboard.HomeUpkeep {
	now := u.g.nowUTC()
	u.mu.Lock()
	defer u.mu.Unlock()
	n := u.notes
	exposedPace, pace := u.choice.ComparePace()
	out := dashboard.HomeUpkeep{
		Version:  u.g.Version,
		Releases: u.choice.CheckReleases, CheckedAt: timeText(n.CheckedAt),
		Compare: u.choice.CompareAdvisories, Comparing: u.comparing, ComparedAt: timeText(n.ComparedAt), CompareFailed: n.CompareFailed,
		CompareEvery: int(pace.Minutes()), ExposedAt: timeText(n.ExposedAt), ExposedEvery: int(exposedPace.Minutes()), Unfixed: u.choice.ReportUnfixed,
		Ping: u.ping != "", PingAt: timeText(u.pinged), PingFailed: u.pingFailed,
		Notify:   u.notifyState(),
		BackupAt: timeText(n.BackupAt),

		RetentionDays: u.days, DiskLow: u.diskLow,

		Digest: u.digestState(now),
	}
	if u.desk != nil {
		out.Passphrase = u.desk.key.asks(u.cfg.Storage.VaultPath)
	}
	if r := n.Release; r != nil {
		out.Release = &dashboard.HomeRelease{Version: r.Version, URL: r.URL, Security: r.Security, At: timeText(r.Published)}
	}
	if p := n.Pause; p != nil && now.Sub(p.To) < pauseShows {
		out.Pause = &dashboard.HomePause{From: timeText(p.From), To: timeText(p.To), Why: string(p.Why)}
	}
	if u.backup != nil {
		made := u.backup.HomeBackup
		out.Backup = &made
	}
	if u.opened != nil {
		out.Opened = &dashboard.OpenedBackup{Made: timeText(u.opened.Made), Version: core.SanitizeUntrustedText(u.opened.Version, 32), Servers: u.opened.Servers, Secrets: len(u.opened.secrets) > 0}
	}
	if r := n.Restored; r != nil {
		if at, err := time.Parse(time.RFC3339, r.At); err == nil && now.Sub(at) < restoredShows {
			out.Restored = r
		}
	}
	return out
}

// change writes the section of kyuu.yaml. serve goes on, and its next audit gets the choice from audit.
func (u *upkeeper) change(edit func(*core.Config) error) error {
	u.desk.mu.Lock()
	defer u.desk.mu.Unlock()
	file := u.g.configFile()
	cfg, _, err := initConfig(file)
	if err != nil {
		return err
	}
	if err := edit(&cfg); err != nil {
		return err
	}
	if err := core.SaveConfig(file, &cfg); err != nil {
		return err
	}
	u.mu.Lock()
	u.choice = cfg.Upkeep
	u.mu.Unlock()
	u.wakeUp()
	return nil
}

// Choose implements dashboard.UpkeepDesk.
func (u *upkeeper) Choose(_ context.Context, choice dashboard.UpkeepChoice) error {
	err := u.change(func(cfg *core.Config) error {
		if choice.Releases != nil {
			cfg.Upkeep.CheckReleases = choice.Releases
		}
		if choice.Compare != nil {
			cfg.Upkeep.CompareAdvisories = choice.Compare
		}
		if choice.CompareEvery != nil {
			cfg.Upkeep.CompareEvery = paceText(*choice.CompareEvery)
		}
		if choice.ExposedEvery != nil {
			cfg.Upkeep.CompareExposedEvery = paceText(*choice.ExposedEvery)
		}
		if choice.Unfixed != nil {
			cfg.Upkeep.ReportUnfixed = *choice.Unfixed
		}
		return nil
	})
	if err != nil || choice.Unfixed == nil {
		return err
	}
	if *choice.Unfixed {
		return u.CompareNow() // KYUU has not looked for those in the kernels yet
	}
	if u.audits != nil {
		u.audits.Request()
	}
	return nil
}

// CompareNow implements dashboard.UpkeepDesk.
func (u *upkeeper) CompareNow() error {
	u.mu.Lock()
	u.compareSoon = true
	u.mu.Unlock()
	u.wakeUp()
	return nil
}

// CheckReleaseNow implements dashboard.UpkeepDesk.
func (u *upkeeper) CheckReleaseNow(ctx context.Context) error {
	if err := u.checkRelease(ctx, true); err != nil {
		return &dashboard.CodedError{Code: dashboard.CodeNoRelease, Err: err}
	}
	return nil
}

// SetPing implements dashboard.UpkeepDesk.
func (u *upkeeper) SetPing(ctx context.Context, req dashboard.PingRequest) error {
	address := strings.TrimSpace(req.URL)
	if address != "" {
		var err error
		if address, err = upkeep.CheckPingURL(address); err != nil {
			return &dashboard.CodedError{Code: dashboard.CodePingAddress, Err: err}
		}
		if err := upkeep.Ping(ctx, u.g.HTTPClient, address); err != nil {
			return &dashboard.CodedError{Code: dashboard.CodePingFailed, Err: err}
		}
	}
	if err := u.change(func(cfg *core.Config) error {
		if address == "" {
			cfg.Upkeep.PingURLVaultRef = ""
			// The vault stays locked when nobody knows its passphrase here. KYUU does not use the address any more.
			if u.desk.key.asks(cfg.Storage.VaultPath) == "" {
				if vault, err := u.desk.key.open(cfg, "", false); err == nil && vault != nil {
					_ = vault.Delete(pingURLRef)
				}
			}
			return nil
		}
		vault, err := u.desk.key.open(cfg, req.Passphrase, true)
		if err != nil {
			return err
		}
		cfg.Upkeep.PingURLVaultRef = pingURLRef
		return vault.Set(pingURLRef, address)
	}); err != nil {
		return err
	}
	u.mu.Lock()
	u.ping, u.pingFailed, u.pinged = address, false, time.Time{}
	if address != "" {
		u.pinged = u.g.nowUTC()
	}
	u.mu.Unlock()
	return nil
}

// codedBackupError names what the page can explain about a backup.
func codedBackupError(err error) error {
	for _, known := range []struct {
		err  error
		code string
	}{
		{errShortPassword, dashboard.CodeTooShort},
		{errNewerBackup, dashboard.CodeBackupNewer},
		{errBlocksActive, dashboard.CodeActiveBlocks},
		{upkeep.ErrNotBackup, dashboard.CodeNotBackup},
		{upkeep.ErrPassword, dashboard.CodeBackupKey},
		{upkeep.ErrDamaged, dashboard.CodeBackupDamaged},
	} {
		if errors.Is(err, known.err) {
			return &dashboard.CodedError{Code: known.code, Err: err}
		}
	}
	return err
}

// Backup implements dashboard.UpkeepDesk.
func (u *upkeeper) Backup(ctx context.Context, req dashboard.BackupRequest) error {
	release, err := u.hold()
	if err != nil {
		return err
	}
	defer release()
	var vault *security.Vault
	if _, err := os.Stat(u.cfg.Storage.VaultPath); err == nil {
		if vault, err = u.desk.key.open(u.cfg, req.Passphrase, false); err != nil {
			return err
		}
	}
	id, err := randomHexBytes(16)
	if err != nil {
		return err
	}
	made := &madeBackup{path: filepath.Join(upkeepDir(u.cfg), "backup-"+id), at: u.g.nowUTC()}
	out, err := os.OpenFile(made.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(writeBackup(ctx, u.g, u.cfg, vault, strings.TrimSpace(req.Password), out), out.Close()); err != nil {
		_ = os.Remove(made.path)
		return codedBackupError(err)
	}
	info, err := os.Stat(made.path)
	if err != nil {
		return err
	}
	made.HomeBackup = dashboard.HomeBackup{ID: id, Name: "KYUU-" + made.at.Local().Format("2006-01-02") + ".kyuubackup", Size: info.Size(), Until: timeText(made.at.Add(backupWaits))}
	u.mu.Lock()
	old := u.backup
	u.backup = made
	u.mu.Unlock()
	if old != nil {
		_ = os.Remove(old.path)
	}
	u.changed()
	return nil
}

// BackupFile implements dashboard.UpkeepDesk.
func (u *upkeeper) BackupFile(id string) (path, name string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.backup == nil || u.backup.ID != id {
		return "", "", false
	}
	return u.backup.path, u.backup.Name, true
}

// BackupTaken implements dashboard.UpkeepDesk.
func (u *upkeeper) BackupTaken(id string) {
	u.mu.Lock()
	b := u.backup
	taken := b != nil && b.ID == id && !b.Taken
	if taken {
		b.Taken = true
	}
	u.mu.Unlock()
	if taken {
		u.note(func(n *upkeepNotes) { n.BackupAt = b.at })
	}
}

// OpenBackup implements dashboard.UpkeepDesk.
func (u *upkeeper) OpenBackup(ctx context.Context, password string, file io.Reader) error {
	release, err := u.hold()
	if err != nil {
		return err
	}
	defer release()
	b, err := openBackup(ctx, u.cfg, password, file)
	if err != nil {
		return codedBackupError(err)
	}
	u.mu.Lock()
	old := u.opened
	u.opened = b
	u.mu.Unlock()
	if old != nil {
		old.drop()
	}
	return nil
}

// DropOpened implements dashboard.UpkeepDesk.
func (u *upkeeper) DropOpened() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.opened != nil {
		u.opened.drop()
		u.opened = nil
	}
}

// Restore implements dashboard.UpkeepDesk. The data changes after serve has ended, see RunServe.
func (u *upkeeper) Restore(ctx context.Context, passphrase, actor string) (err error) {
	release, err := u.hold()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil { // otherwise nothing else begins before serve ends
			release()
		}
	}()
	if err := blocksActive(ctx, u.st, u.cfg); err != nil {
		return codedBackupError(err)
	}
	u.mu.Lock()
	b := u.opened
	u.mu.Unlock()
	if b == nil {
		return errors.New("app: no backup is open")
	}
	if len(b.secrets) > 0 {
		if _, err := u.desk.key.open(u.cfg, passphrase, true); err != nil {
			return err
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.opened != b {
		return errors.New("app: another backup was opened meanwhile")
	}
	u.opened = nil
	u.desk.restart(&serveConfig{cfg: u.cfg, passphrase: firstNonEmpty(u.desk.key.known(), u.g.Passphrase), restore: &restore{b: b, actor: actor}})
	return nil
}

// restore is a backup that takes the place of the data between two runs of serve.
type restore struct {
	b      *openedBackup
	actor  string
	kept   string
	before *core.Config // of the data that moved away
	undo   func()
}

// install returns the config to go on with: that of the backup, or cfg when nothing changed.
func (r *restore) install(ctx context.Context, g GlobalOptions, cfg *core.Config, load func(GlobalOptions) (*core.Config, error)) *core.Config {
	var err error
	r.before = cfg
	if r.kept, r.undo, err = r.b.install(ctx, g, cfg, g.Passphrase); err != nil {
		r.end(g, err)
		return cfg
	}
	restored, err := load(g)
	if err != nil {
		r.back(g, err)
		return cfg
	}
	return restored
}

// back puts the data from before in its place again: KYUU does not run with that of the backup.
func (r *restore) back(g GlobalOptions, why error) {
	r.undo()
	r.kept, r.undo = "", nil
	r.end(g, why)
}

// end notes how it went, for the page and for the ledger.
func (r *restore) end(g GlobalOptions, err error) {
	r.b.drop()
	if err != nil {
		_, _ = fmt.Fprintln(g.stdout(), " KYUU backup · not restored · "+core.SanitizeUntrustedText(err.Error(), 240))
	} else {
		err = noteRestored(r.before, r.actor, r.b)
		_, _ = fmt.Fprintln(g.stdout(), " KYUU backup · restored · the data from before is in "+r.kept)
	}
	notes := readUpkeepNotes(r.before)
	if r.kept != "" {
		notes.digestsFrom(g.nowUTC())
	}
	notes.Restored = &dashboard.HomeRestored{At: timeText(g.nowUTC()), Made: timeText(r.b.Made), Kept: r.kept, Mode: r.b.mode, AsksFirst: r.b.asksFirst}
	if err = errors.Join(err, notes.save(r.before)); err != nil {
		_, _ = fmt.Fprintln(g.stdout(), " KYUU backup · "+core.SanitizeUntrustedText(err.Error(), 240))
	}
}
