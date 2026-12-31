package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"

	_ "modernc.org/sqlite"
)

var (
	// ErrNotFound is returned when a requested entity does not exist in SQLite.
	ErrNotFound = errors.New("store: record not found")
	// ErrAmbiguousShortID is returned when an ID prefix matches multiple findings.
	ErrAmbiguousShortID = errors.New("store: ambiguous short finding ID prefix")
	// ErrExpiryRequired is returned when transitioning a finding to 'accepted' without an expiration timestamp.
	ErrExpiryRequired = errors.New("store: accepted status requires a non-zero expires_at timestamp")
	// ErrInvalidLifecycleTransition is returned when a terminal or suppressed finding is moved back into an active workflow state.
	ErrInvalidLifecycleTransition = errors.New("store: invalid finding lifecycle transition")
)

// Store wraps the embedded SQLite database for KYUU state persistence.
type Store struct {
	db   *sql.DB
	path string

	alertsRefused atomic.Bool // see AlertsGetThrough
}

// Open opens (or creates) a pure-Go SQLite database at dbPath and applies all schema migrations.
// Pass ":memory:" for an isolated in-memory database in unit tests.
func Open(dbPath string) (*Store, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("store: database path cannot be empty")
	}
	isMemory := trimmed == ":memory:" || strings.Contains(trimmed, "mode=memory")
	s, err := open(trimmed, isMemory)
	if err != nil && !isMemory {
		name, _, _ := strings.Cut(strings.TrimPrefix(trimmed, "file:"), "?")
		err = OnFullDisk(name, err)
	}
	return s, err
}

func open(trimmed string, isMemory bool) (*Store, error) {
	if !isMemory && !strings.HasPrefix(trimmed, "file:") {
		if err := os.MkdirAll(filepath.Dir(trimmed), 0o700); err != nil {
			return nil, fmt.Errorf("store: mkdir %s: %w", filepath.Dir(trimmed), err)
		}
		name, _, _ := strings.Cut(trimmed, "?")
		if err := ownerOnly(name); err != nil {
			return nil, fmt.Errorf("store: create %s: %w", name, err)
		}
	}

	// A transaction that reads first and asks for the right to write later fails at once when another process has written
	// meanwhile. With immediate it asks at its start, and busy_timeout holds.
	options := "?"
	if strings.Contains(trimmed, "?") {
		options = "&"
	}
	db, err := sql.Open("sqlite", trimmed+options+"_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// Single connection eliminates SQLITE_BUSY contention and preserves :memory: state across goroutines.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, path: trimmed}
	if err := s.configurePragmas(isMemory); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

var creating sync.Mutex

// ownerOnly keeps the other accounts of the computer out of the database, also of one that an earlier KYUU made. SQLite
// gives its two files beside it the same mode.
func ownerOnly(path string) error {
	// Closing a file drops every lock that this process has on it, so the file is never opened once SQLite can use it.
	creating.Lock()
	defer creating.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(name, 0o600) // the file can belong to somebody else, who then decides
		}
	}
	return nil
}

// Close cleanly closes the underlying SQLite connection pool.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB for diagnostic inspection if needed.
func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) configurePragmas(isMemory bool) error {
	const wait = 5 * time.Second
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		fmt.Sprintf("PRAGMA busy_timeout = %d;", wait.Milliseconds()),
	}
	if !isMemory {
		pragmas = append(pragmas,
			"PRAGMA journal_mode = WAL;",
			"PRAGMA synchronous = NORMAL;",
			"PRAGMA journal_size_limit = 16777216;", // the file would keep the size of the largest write
		)
	}
	for _, p := range pragmas {
		_, err := s.db.Exec(p)
		// SQLite does not wait before it changes a new database to WAL, while another process that opens it does the same.
		for end := time.Now().Add(wait); isBusy(err) && time.Now().Before(end); _, err = s.db.Exec(p) {
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			return fmt.Errorf("store: pragma %q: %w", p, err)
		}
	}
	return nil
}

func isBusy(err error) bool {
	const sqliteBusy = 5
	return isCode(err, sqliteBusy)
}

type migration struct {
	version int
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		sql: `
CREATE TABLE IF NOT EXISTS facts (
	id           TEXT PRIMARY KEY,
	collector    TEXT NOT NULL,
	target_id    TEXT NOT NULL,
	kind         TEXT NOT NULL,
	fact_key     TEXT NOT NULL,
	data_json    TEXT NOT NULL,
	content_hash TEXT NOT NULL,
	collected_at TEXT NOT NULL,
	updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_facts_target_kind ON facts(target_id, kind);
CREATE INDEX IF NOT EXISTS idx_facts_content_hash ON facts(content_hash);
CREATE INDEX IF NOT EXISTS idx_facts_updated_at ON facts(updated_at);

CREATE TABLE IF NOT EXISTS findings (
	fingerprint      TEXT PRIMARY KEY,
	id               TEXT NOT NULL,
	rule_id          TEXT NOT NULL,
	module           TEXT NOT NULL,
	title            TEXT NOT NULL,
	severity         TEXT NOT NULL,
	impact           TEXT NOT NULL DEFAULT '',
	asset_json       TEXT NOT NULL,
	asset_host       TEXT NOT NULL DEFAULT '',
	asset_scope      TEXT NOT NULL DEFAULT 'host',
	reach_json       TEXT NOT NULL,
	vuln_json        TEXT NOT NULL DEFAULT '',
	evidence_json    TEXT NOT NULL DEFAULT '{}',
	attack_path_json TEXT NOT NULL DEFAULT '[]',
	history_days     INTEGER,
	remediation_json TEXT NOT NULL DEFAULT '{}',
	explanation      TEXT NOT NULL DEFAULT '',
	ai_explanation   TEXT NOT NULL DEFAULT '',
	status           TEXT NOT NULL,
	ticket_url       TEXT NOT NULL DEFAULT '',
	expires_at       TEXT,
	first_seen_at    TEXT NOT NULL,
	last_seen_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_scope ON findings(asset_scope);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(asset_host);

CREATE TABLE IF NOT EXISTS login_history (
	target_id         TEXT NOT NULL,
	username          TEXT NOT NULL,
	first_observed_at TEXT NOT NULL,
	last_observed_at  TEXT NOT NULL,
	last_login_at     TEXT,
	source            TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (target_id, username)
);

CREATE TABLE IF NOT EXISTS traps (
	id              TEXT PRIMARY KEY,
	token_id        TEXT NOT NULL UNIQUE,
	plugin_id       TEXT NOT NULL,
	tier            TEXT NOT NULL,
	target_id       TEXT NOT NULL,
	host            TEXT NOT NULL DEFAULT '',
	location        TEXT NOT NULL,
	callback_url    TEXT NOT NULL DEFAULT '',
	defanged_url    TEXT NOT NULL DEFAULT '',
	credential_hint TEXT NOT NULL DEFAULT '',
	active          INTEGER NOT NULL DEFAULT 1,
	metadata_json   TEXT NOT NULL DEFAULT '{}',
	created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_traps_tier ON traps(tier);

CREATE TABLE IF NOT EXISTS trap_events (
	id              TEXT PRIMARY KEY,
	trap_id         TEXT NOT NULL,
	token_id        TEXT NOT NULL,
	tier            TEXT NOT NULL,
	kind            TEXT NOT NULL,
	host            TEXT NOT NULL DEFAULT '',
	source_ip       TEXT NOT NULL,
	asn             TEXT NOT NULL DEFAULT '',
	country         TEXT NOT NULL DEFAULT '',
	user_agent      TEXT NOT NULL DEFAULT '',
	credential_used TEXT NOT NULL DEFAULT '',
	route_path      TEXT NOT NULL DEFAULT '',
	request_summary TEXT NOT NULL DEFAULT '',
	self_test       INTEGER NOT NULL DEFAULT 0,
	public_scanner  INTEGER NOT NULL DEFAULT 0,
	headers_json    TEXT NOT NULL DEFAULT '{}',
	triggered_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trap_events_triggered_at ON trap_events(triggered_at);
CREATE INDEX IF NOT EXISTS idx_trap_events_tier_kind ON trap_events(tier, kind);

CREATE TABLE IF NOT EXISTS redaction_maps (
	session_id TEXT PRIMARY KEY,
	ciphertext BLOB NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_redaction_maps_created_at ON redaction_maps(created_at);

CREATE TABLE IF NOT EXISTS token_usage (
	usage_date        TEXT NOT NULL,
	provider          TEXT NOT NULL,
	model             TEXT NOT NULL,
	prompt_tokens     INTEGER NOT NULL DEFAULT 0,
	completion_tokens INTEGER NOT NULL DEFAULT 0,
	total_tokens      INTEGER NOT NULL DEFAULT 0,
	calls             INTEGER NOT NULL DEFAULT 0,
	updated_at        TEXT NOT NULL,
	PRIMARY KEY (usage_date, provider, model)
);
`,
	},
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}

	for _, m := range migrations {
		if done, err := isApplied(ctx, s.db, m); err != nil {
			return err
		} else if done {
			continue
		}
		if err := s.applyMigration(ctx, m); err != nil {
			return fmt.Errorf("store: apply migration v%d: %w", m.version, err)
		}
	}
	return nil
}

func isApplied(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, m migration) (bool, error) {
	var count int
	err := q.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count)
	return count > 0, err
}

func (s *Store) applyMigration(ctx context.Context, m migration) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Another process that opens the database can have been first. Nobody else writes during the transaction.
	if done, err := isApplied(ctx, tx, m); err != nil || done {
		return err
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, m.version, formatTime(time.Now().UTC())); err != nil {
		return err
	}
	return tx.Commit()
}

// PruneStats reports the number of expired rows removed by retention rotation.
type PruneStats struct {
	TrapEventsDeleted    int64
	RedactionMapsDeleted int64
	FactsDeleted         int64
	FixedFindingsDeleted int64
	TokenUsageDeleted    int64
	BlocksDeleted        int64
	DigestsDeleted       int64
	OtherDeleted         int64 // alerts about servers that are gone, what honeypots reported, and the hours of Cloudflare
}

// PruneRetention enforces KYUU's data retention policy (default 90 days),
// removing aged trap events, redaction maps, stale facts, old fixed findings, daily summaries, and aged token usage rows.
func (s *Store) PruneRetention(ctx context.Context, retentionDays int, now time.Time) (PruneStats, error) {
	return s.prune(ctx, retentionDays, now, true)
}

// WouldPrune returns what PruneRetention would delete now, and deletes nothing.
func (s *Store) WouldPrune(ctx context.Context, retentionDays int, now time.Time) (PruneStats, error) {
	return s.prune(ctx, retentionDays, now, false)
}

// OldestRecord returns the time of the oldest one that PruneRetention deletes some day, or zero.
func (s *Store) OldestRecord(ctx context.Context) (time.Time, error) {
	var raw sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(at) FROM (
SELECT MIN(triggered_at) AS at FROM trap_events UNION ALL SELECT MIN(updated_at) FROM facts UNION ALL SELECT MIN(last_seen_at) FROM findings WHERE status = ?
UNION ALL SELECT MIN(until) FROM digests)`,
		string(core.StatusFixed)).Scan(&raw); err != nil {
		return time.Time{}, err
	}
	return parseTime(raw.String)
}

func (s *Store) prune(ctx context.Context, retentionDays int, now time.Time, really bool) (PruneStats, error) {
	if retentionDays <= 0 {
		retentionDays = core.DefaultRetentionDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	cutoffStr := formatTime(cutoff)
	nowStr := formatTime(now)
	cutoffDate := cutoff.Format("2006-01-02")

	var stats PruneStats
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return stats, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := preserveRecordHistoryTx(ctx, tx, cutoffStr); err != nil {
		return stats, err
	}

	for _, x := range []struct {
		count *int64
		query string
		args  []any
	}{
		{&stats.TrapEventsDeleted, `DELETE FROM trap_events WHERE triggered_at < ?`, []any{cutoffStr}},
		{&stats.RedactionMapsDeleted, `DELETE FROM redaction_maps WHERE created_at < ? OR (expires_at IS NOT NULL AND expires_at != '' AND expires_at <= ?)`, []any{cutoffStr, nowStr}},
		{&stats.FactsDeleted, `DELETE FROM facts WHERE updated_at < ?`, []any{cutoffStr}},
		{&stats.FixedFindingsDeleted, `DELETE FROM findings WHERE status = ? AND last_seen_at < ?`, []any{string(core.StatusFixed), cutoffStr}},
		{&stats.OtherDeleted, `DELETE FROM findings WHERE asset_host IN (SELECT target_id FROM uncovered_targets) AND last_seen_at < ?`, []any{cutoffStr}},
		{nil, `DELETE FROM finding_runs WHERE fingerprint NOT IN (SELECT fingerprint FROM findings)`, nil},
		{&stats.TokenUsageDeleted, `DELETE FROM token_usage WHERE usage_date < ?`, []any{cutoffDate}},
		{nil, `DELETE FROM unsent_alerts WHERE used_at < ?`, []any{formatTime(now.Add(-unsentAlertsKept))}},
		{&stats.DigestsDeleted, `DELETE FROM digests WHERE until < ?`, []any{cutoffStr}},
		{&stats.OtherDeleted, `DELETE FROM honeypots WHERE read_at < ?`, []any{cutoffStr}},
		{&stats.OtherDeleted, `DELETE FROM cloudflare_edge_hours WHERE hour_utc < ?`, []any{cutoffStr}},
		{nil, `DELETE FROM cloudflare_edge_seen WHERE event_at < ?`, []any{cutoffStr}},
		{nil, `DELETE FROM cloudflare_zones WHERE updated_at < ?`, []any{cutoffStr}},
	} {
		res, err := tx.ExecContext(ctx, x.query, x.args...)
		if err != nil {
			return stats, err
		}
		if x.count != nil {
			n, _ := res.RowsAffected()
			*x.count += n
		}
	}
	if stats.BlocksDeleted, err = pruneEnforcementTx(ctx, tx, cutoff, now); err != nil {
		return stats, err
	}
	if !really {
		return stats, nil
	}

	if err := tx.Commit(); err != nil {
		return stats, err
	}
	s.shrink(ctx)
	return stats, nil
}

// shrink gives the disk back what was deleted, once that is a third of the file. Nothing is lost when it fails.
func (s *Store) shrink(ctx context.Context) {
	if pages, free, _, err := s.pages(ctx); err == nil && free > 1000 && free*3 > pages {
		_, _ = s.Compact(ctx)
	}
}

// The key in enforcement_state under which ClockAhead keeps a clock that it does not trust: the last time that it did trust,
// and the time that the clock showed then.
const clockDoubtKey = "store.clock_doubt"

// clockProven is how long a clock has to go on from a doubtful time until it is right after all: KYUU was off that long.
const clockProven = 7 * 24 * time.Hour

// ClockAhead reports whether now is so long after everything in the store that the clock is more likely wrong than KYUU was
// off. What PruneRetention deletes at such a time does not come back. What KYUU stores meanwhile has the wrong time too, so
// the doubt stays until the clock is back or has gone on for a week.
func (s *Store) ClockAhead(ctx context.Context, retentionDays int, now time.Time) (bool, error) {
	if retentionDays <= 0 {
		retentionDays = core.DefaultRetentionDays
	}
	states, err := s.EnforcementStates(ctx, clockDoubtKey)
	if err != nil {
		return false, err
	}
	var trusted, shown time.Time
	if last, first, ok := strings.Cut(states[clockDoubtKey], " "); ok {
		if trusted, err = parseTime(last); err == nil {
			shown, err = parseTime(first)
		}
		if err != nil {
			return false, err
		}
	} else {
		var raw sql.NullString
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(at) FROM (
SELECT MAX(updated_at) AS at FROM facts UNION ALL SELECT MAX(last_seen_at) FROM findings UNION ALL SELECT MAX(triggered_at) FROM trap_events)`).Scan(&raw); err != nil || !raw.Valid {
			return false, err
		}
		if trusted, err = parseTime(raw.String); err != nil {
			return false, err
		}
		shown = now
	}
	ahead := now.Sub(trusted) > time.Duration(retentionDays)*12*time.Hour && now.Sub(shown) < clockProven
	switch known := len(states) > 0; {
	case ahead && !known:
		err = s.SetEnforcementState(ctx, clockDoubtKey, formatTime(trusted)+" "+formatTime(now))
	case !ahead && known:
		err = s.SetEnforcementState(ctx, clockDoubtKey, "")
	}
	return ahead, err
}

// ClockJumped notes that the clock went from one time to another while KYUU did nothing. ClockAhead cannot see that any more once
// an audit or an attack was stored with the new time.
func (s *Store) ClockJumped(ctx context.Context, retentionDays int, from, to time.Time) error {
	if to.Sub(from) <= time.Duration(retentionDays)*12*time.Hour {
		return nil
	}
	states, err := s.EnforcementStates(ctx, clockDoubtKey)
	if err != nil || len(states) > 0 {
		return err
	}
	return s.SetEnforcementState(ctx, clockDoubtKey, formatTime(from)+" "+formatTime(to))
}

// formatTime formats timestamps using fixed-width 9-digit nanoseconds in UTC so lexicographical SQLite comparisons match chronological order.
const sqliteTimeLayout = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeLayout)
}

func parseTime(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(sqliteTimeLayout, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
