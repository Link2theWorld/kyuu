package tarpit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const tarpitTimeLayout = "2006-01-02T15:04:05.000000000Z"

// SQLiteTelemetryStore persists passive, secret-hashed tarpit telemetry inside the isolated container's own SQLite DB
// (never touching KYUU's main control-plane database or Vault) with 90-day automatic retention pruning.
type SQLiteTelemetryStore struct {
	db *sql.DB
}

// OpenSQLiteTelemetryStore opens or initializes an isolated tarpit telemetry SQLite database (supports ":memory:" in tests).
func OpenSQLiteTelemetryStore(dbPath string) (*SQLiteTelemetryStore, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return nil, errors.New("tarpit: sqlite path cannot be empty")
	}
	isMem := trimmed == ":memory:" || strings.Contains(trimmed, "mode=memory")
	if !isMem && !strings.HasPrefix(trimmed, "file:") {
		if err := os.MkdirAll(filepath.Dir(trimmed), 0o700); err != nil {
			return nil, fmt.Errorf("tarpit: mkdir %s: %w", filepath.Dir(trimmed), err)
		}
	}

	db, err := sql.Open("sqlite", trimmed)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !isMem {
		_, _ = db.Exec(`PRAGMA journal_mode = WAL;`)
	}

	if _, err := db.Exec(`
CREATE TABLE IF NOT EXISTS tarpit_telemetry (
	id               TEXT PRIMARY KEY,
	recorded_at      TEXT NOT NULL,
	expires_at       TEXT NOT NULL,
	source_ip        TEXT NOT NULL,
	method           TEXT NOT NULL,
	path             TEXT NOT NULL,
	normalized_shape TEXT NOT NULL,
	query_summary    TEXT NOT NULL DEFAULT '',
	headers_json     TEXT NOT NULL DEFAULT '{}',
	body_summary     TEXT NOT NULL DEFAULT '',
	classification   TEXT NOT NULL,
	experimental     INTEGER NOT NULL DEFAULT 1,
	agent_score      INTEGER NOT NULL DEFAULT 0,
	scanner_score    INTEGER NOT NULL DEFAULT 0,
	signals_json     TEXT NOT NULL DEFAULT '[]',
	lure_source      TEXT NOT NULL,
	template_id      TEXT NOT NULL,
	status_code      INTEGER NOT NULL,
	tokens_used      INTEGER NOT NULL DEFAULT 0,
	delay_ms         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tarpit_telemetry_expires_at ON tarpit_telemetry(expires_at);
CREATE INDEX IF NOT EXISTS idx_tarpit_telemetry_recorded_at ON tarpit_telemetry(recorded_at);
`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := ensureTelemetryScoreColumns(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	return &SQLiteTelemetryStore{db: db}, nil
}

func ensureTelemetryScoreColumns(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(tarpit_telemetry)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		cols[strings.ToLower(name)] = true
	}
	_ = rows.Close()
	if !cols["agent_score"] {
		if _, err := db.Exec(`ALTER TABLE tarpit_telemetry ADD COLUMN agent_score INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if !cols["scanner_score"] {
		if _, err := db.Exec(`ALTER TABLE tarpit_telemetry ADD COLUMN scanner_score INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the underlying SQLite connection.
func (s *SQLiteTelemetryStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// RecordTelemetry persists a sanitized TelemetryRecord and opportunistically prunes rows past expires_at.
func (s *SQLiteTelemetryStore) RecordTelemetry(ctx context.Context, rec TelemetryRecord) error {
	hdrBytes, err := json.Marshal(rec.Headers)
	if err != nil || len(hdrBytes) == 0 || string(hdrBytes) == "null" {
		hdrBytes = []byte("{}")
	}
	sigBytes, err := json.Marshal(rec.Signals)
	if err != nil || len(sigBytes) == 0 || string(sigBytes) == "null" {
		sigBytes = []byte("[]")
	}
	expInt := 0
	if rec.Experimental {
		expInt = 1
	}

	nowStr := rec.RecordedAt.UTC().Format(tarpitTimeLayout)
	expStr := rec.ExpiresAt.UTC().Format(tarpitTimeLayout)

	_, _ = s.db.ExecContext(ctx, `DELETE FROM tarpit_telemetry WHERE expires_at <= ?`, nowStr)

	_, err = s.db.ExecContext(ctx, `
INSERT INTO tarpit_telemetry (
	id, recorded_at, expires_at, source_ip, method, path, normalized_shape,
	query_summary, headers_json, body_summary, classification, experimental,
	agent_score, scanner_score,
	signals_json, lure_source, template_id, status_code, tokens_used, delay_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO NOTHING`,
		rec.ID, nowStr, expStr, rec.SourceIP, rec.Method, rec.Path, rec.NormalizedShape,
		rec.QuerySummary, string(hdrBytes), rec.BodySummary, string(rec.Classification), expInt,
		rec.AgentScore, rec.ScannerScore,
		string(sigBytes), string(rec.LureSource), rec.TemplateID, rec.StatusCode, rec.TokensUsed, rec.DelayMs,
	)
	return err
}

// PruneExpiredTelemetry deletes all telemetry rows whose expires_at <= now (default 90-day retention).
func (s *SQLiteTelemetryStore) PruneExpiredTelemetry(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM tarpit_telemetry WHERE expires_at <= ?`, now.UTC().Format(tarpitTimeLayout))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// Count returns the number of currently retained telemetry rows.
func (s *SQLiteTelemetryStore) Count(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM tarpit_telemetry`).Scan(&n)
	return n, err
}

// VisitTelemetrySnapshot streams correlation metadata from a read-only snapshot newest-first.
func VisitTelemetrySnapshot(ctx context.Context, path string, since, until time.Time, visit func(id, source string, at time.Time)) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, `SELECT id, source_ip, recorded_at
FROM tarpit_telemetry WHERE recorded_at >= ? AND recorded_at <= ? ORDER BY recorded_at DESC, id DESC`,
		since.UTC().Format(tarpitTimeLayout), until.UTC().Format(tarpitTimeLayout))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, source, ts string
		if err := rows.Scan(&id, &source, &ts); err != nil {
			return err
		}
		at, err := time.Parse(tarpitTimeLayout, ts)
		if err != nil {
			return err
		}
		visit(id, source, at)
	}
	return rows.Err()
}

// ReadTelemetrySince reads sanitized telemetry rows from a read-only SQLite tarpit snapshot strictly
// after the (afterRecordedAt, afterID) watermark, ordered oldest-first so pollers advance cleanly
// without skipping or replaying rows. Older tarpit DBs without score columns default scores to 0.
func ReadTelemetrySince(ctx context.Context, path string, afterRecordedAt time.Time, afterID string, limit int) ([]TelemetryRecord, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 2000 {
		limit = 256
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	hasScores := hasTelemetryScoreColumns(ctx, db)
	scoreCols := "0, 0"
	if hasScores {
		scoreCols = "agent_score, scanner_score"
	}

	var (
		query string
		args  []any
	)
	if afterRecordedAt.IsZero() {
		query = fmt.Sprintf(`SELECT id, recorded_at, expires_at, source_ip, method, path, normalized_shape,
query_summary, headers_json, body_summary, classification, experimental, %s,
signals_json, lure_source, template_id, status_code, tokens_used, delay_ms
FROM tarpit_telemetry
ORDER BY recorded_at ASC, id ASC
LIMIT ?`, scoreCols)
		args = []any{limit}
	} else {
		ts := afterRecordedAt.UTC().Format(tarpitTimeLayout)
		query = fmt.Sprintf(`SELECT id, recorded_at, expires_at, source_ip, method, path, normalized_shape,
query_summary, headers_json, body_summary, classification, experimental, %s,
signals_json, lure_source, template_id, status_code, tokens_used, delay_ms
FROM tarpit_telemetry
WHERE recorded_at > ? OR (recorded_at = ? AND id > ?)
ORDER BY recorded_at ASC, id ASC
LIMIT ?`, scoreCols)
		args = []any{ts, ts, afterID, limit}
	}

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []TelemetryRecord
	for rows.Next() {
		var (
			rec          TelemetryRecord
			recStr       string
			expStr       string
			hdrJSON      string
			classStr     string
			expInt       int
			sigJSON      string
			lureStr      string
		)
		if err := rows.Scan(
			&rec.ID, &recStr, &expStr, &rec.SourceIP, &rec.Method, &rec.Path, &rec.NormalizedShape,
			&rec.QuerySummary, &hdrJSON, &rec.BodySummary, &classStr, &expInt,
			&rec.AgentScore, &rec.ScannerScore,
			&sigJSON, &lureStr, &rec.TemplateID, &rec.StatusCode, &rec.TokensUsed, &rec.DelayMs,
		); err != nil {
			return nil, err
		}
		if t, err := time.Parse(tarpitTimeLayout, recStr); err == nil {
			rec.RecordedAt = t
		}
		if t, err := time.Parse(tarpitTimeLayout, expStr); err == nil {
			rec.ExpiresAt = t
		}
		rec.Classification = CadenceLabel(classStr)
		rec.Experimental = expInt != 0
		rec.LureSource = LureSource(lureStr)
		_ = json.Unmarshal([]byte(hdrJSON), &rec.Headers)
		_ = json.Unmarshal([]byte(sigJSON), &rec.Signals)
		out = append(out, rec)
	}
	return out, rows.Err()
}

func hasTelemetryScoreColumns(ctx context.Context, db *sql.DB) bool {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(tarpit_telemetry)`)
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	hasAgent, hasScanner := false, false
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return false
		}
		switch strings.ToLower(name) {
		case "agent_score":
			hasAgent = true
		case "scanner_score":
			hasScanner = true
		}
	}
	return hasAgent && hasScanner
}
