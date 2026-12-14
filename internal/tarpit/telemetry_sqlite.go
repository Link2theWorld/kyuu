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

	return &SQLiteTelemetryStore{db: db}, nil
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
	signals_json, lure_source, template_id, status_code, tokens_used, delay_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO NOTHING`,
		rec.ID, nowStr, expStr, rec.SourceIP, rec.Method, rec.Path, rec.NormalizedShape,
		rec.QuerySummary, string(hdrBytes), rec.BodySummary, string(rec.Classification), expInt,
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

type TelemetryObservation struct {
	ID, SourceIP string
	RecordedAt   time.Time
}

// ReadTelemetrySnapshot reads only correlation metadata from an operator-exported SQLite snapshot.
func ReadTelemetrySnapshot(ctx context.Context, path string, since, until time.Time, limit int) ([]TelemetryObservation, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(abs), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT id, source_ip, recorded_at
FROM tarpit_telemetry WHERE recorded_at >= ? AND recorded_at <= ? ORDER BY recorded_at DESC, id DESC LIMIT ?`,
		since.UTC().Format(tarpitTimeLayout), until.UTC().Format(tarpitTimeLayout), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TelemetryObservation
	for rows.Next() {
		var event TelemetryObservation
		var at string
		if err := rows.Scan(&event.ID, &event.SourceIP, &at); err != nil {
			return nil, err
		}
		event.RecordedAt, err = time.Parse(tarpitTimeLayout, at)
		if err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	return out, rows.Err()
}
