package decoyinference

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Sealer encrypts stored request bodies. security.Vault implements it.
type Sealer interface {
	EncryptBlob(plaintext, aad []byte) ([]byte, error)
	DecryptBlob(blob, aad []byte) ([]byte, error)
}

const (
	// maxCapturesPerDay bounds stored rows per UTC day. An agent sends a few thousand requests a day; ten
	// thousand rows of about 2 KiB keep the database growth near 20 MiB a day.
	maxCapturesPerDay = 10000
	timeLayout        = "2006-01-02T15:04:05.000Z"
	dayLayout         = "2006-01-02"
)

// ErrCaptureNotFound is returned for an unknown or expired capture ID.
var ErrCaptureNotFound = errors.New("decoyinference: capture not found")

// ErrVaultNeeded is returned by Get for a stored body when the store was opened without a sealer.
var ErrVaultNeeded = errors.New("decoyinference: the vault is needed to decrypt a capture")

// CaptureMeta is what is stored about every request. It holds no request content besides names: the model,
// tools, headers, and hosts, all sanitized and bounded.
type CaptureMeta struct {
	Mode             string            `json:"mode"`
	Method           string            `json:"method"`
	Endpoint         string            `json:"endpoint"`
	Status           int               `json:"status"`
	Model            string            `json:"model,omitempty"`
	Stream           bool              `json:"stream,omitempty"`
	Messages         int               `json:"messages,omitempty"`
	Roles            map[string]int    `json:"roles,omitempty"`
	RoleChars        map[string]int    `json:"role_chars,omitempty"`
	Images           int               `json:"images,omitempty"`
	Inputs           int               `json:"inputs,omitempty"` // embedding inputs
	Tools            []string          `json:"tools,omitempty"`
	ToolCount        int               `json:"tool_count,omitempty"`
	RequestBytes     int64             `json:"request_bytes"`
	PromptTokens     int               `json:"prompt_tokens,omitempty"`
	CompletionTokens int               `json:"completion_tokens,omitempty"`
	PromptSHA256     string            `json:"prompt_sha256,omitempty"`
	Hosts            []string          `json:"hosts,omitempty"`
	HostCount        int               `json:"host_count,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	Responder        string            `json:"responder,omitempty"`
	Redactions       int               `json:"redactions,omitempty"`
	BodyNote         string            `json:"body_note,omitempty"` // why no body is stored
}

// Capture is one stored request.
type Capture struct {
	ID         string        `json:"id"`
	RecordedAt time.Time     `json:"recorded_at"`
	ExpiresAt  time.Time     `json:"expires_at"`
	SourceIP   string        `json:"source_ip"`
	KeySHA256  string        `json:"key_sha256,omitempty"`
	KeyKind    string        `json:"key_kind,omitempty"`
	TrapID     string        `json:"trap_id,omitempty"`
	Tier       core.TrapTier `json:"tier"`
	BodyBytes  int64         `json:"body_bytes"` // stored body size before encryption, 0 without a body
	Meta       CaptureMeta   `json:"meta"`
}

// CaptureStore keeps captures, daily counters, and the deployment seed in the KYUU database.
type CaptureStore struct {
	db     *sql.DB
	sealer Sealer
}

const captureSchema = `
CREATE TABLE IF NOT EXISTS decoy_inference_captures (
	id          TEXT PRIMARY KEY,
	recorded_at TEXT NOT NULL,
	expires_at  TEXT NOT NULL,
	source_ip   TEXT NOT NULL,
	key_sha256  TEXT NOT NULL DEFAULT '',
	key_kind    TEXT NOT NULL DEFAULT '',
	trap_id     TEXT NOT NULL DEFAULT '',
	tier        TEXT NOT NULL,
	body_bytes  INTEGER NOT NULL DEFAULT 0,
	meta_json   TEXT NOT NULL,
	body        BLOB
);
CREATE INDEX IF NOT EXISTS idx_decoy_inference_expires ON decoy_inference_captures(expires_at);
CREATE INDEX IF NOT EXISTS idx_decoy_inference_recorded ON decoy_inference_captures(recorded_at);
CREATE TABLE IF NOT EXISTS decoy_inference_days (
	day        TEXT PRIMARY KEY,
	row_count  INTEGER NOT NULL DEFAULT 0,
	open_rows  INTEGER NOT NULL DEFAULT 0,
	body_bytes INTEGER NOT NULL DEFAULT 0,
	open_bytes INTEGER NOT NULL DEFAULT 0,
	dropped    INTEGER NOT NULL DEFAULT 0,
	llm_tokens INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS decoy_inference_settings (
	name  TEXT PRIMARY KEY,
	value TEXT NOT NULL
);`

// OpenCaptureStore creates the tables in db when they are missing. sealer may be nil: then bodies can be
// neither stored nor shown.
func OpenCaptureStore(ctx context.Context, db *sql.DB, sealer Sealer) (*CaptureStore, error) {
	if db == nil {
		return nil, errors.New("decoyinference: nil database")
	}
	if _, err := db.ExecContext(ctx, captureSchema); err != nil {
		return nil, fmt.Errorf("decoyinference: create tables: %w", err)
	}
	return &CaptureStore{db: db, sealer: sealer}, nil
}

// CaptureTablesExist reports whether the service has ever run with db, without creating anything.
func CaptureTablesExist(ctx context.Context, db *sql.DB) bool {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='decoy_inference_captures'`).Scan(&n)
	return err == nil && n > 0
}

// seed returns the random value that makes answers, IDs, and model details differ between deployments, and
// the time it was created.
func (s *CaptureStore) seed(ctx context.Context, now time.Time) ([]byte, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoyinference: crypto/rand read: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO decoy_inference_settings (name, value) VALUES ('seed', ?), ('installed_at', ?)`,
		hex.EncodeToString(raw), now.UTC().Format(timeLayout)); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoyinference: store seed: %w", err)
	}
	var seedHex, installed string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM decoy_inference_settings WHERE name='seed'`).Scan(&seedHex); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoyinference: read seed: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM decoy_inference_settings WHERE name='installed_at'`).Scan(&installed); err != nil {
		return nil, time.Time{}, fmt.Errorf("decoyinference: read seed: %w", err)
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) == 0 {
		return nil, time.Time{}, errors.New("decoyinference: stored seed is damaged")
	}
	at, err := time.Parse(timeLayout, installed)
	if err != nil {
		at = now
	}
	return seed, at, nil
}

// captureLimits are the daily bounds applied by add. Requests without an issued key (Ollama) get half of
// each, so scanners cannot use up the room for decoy key uses.
type captureLimits struct {
	rows  int64
	bytes int64
}

// add stores c, with body sealed when it is not nil. The daily counters are updated in one statement each,
// so several processes sharing the database stay within the limits together. It returns false when the row
// limit of the day is reached.
func (s *CaptureStore) add(ctx context.Context, c Capture, body []byte, keyed bool, limits captureLimits) (Capture, bool, error) {
	day := c.RecordedAt.UTC().Format(dayLayout)
	openOne := 1
	if keyed {
		openOne = 0
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return c, false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO decoy_inference_days (day) VALUES (?)`, day); err != nil {
		return c, false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE decoy_inference_days SET row_count = row_count + 1, open_rows = open_rows + ?1
		WHERE day = ?2 AND row_count < ?3 AND (?1 = 0 OR open_rows < ?3 / 2)`, openOne, day, limits.rows)
	if err != nil {
		return c, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE decoy_inference_days SET dropped = dropped + 1 WHERE day = ?`, day); err != nil {
			return c, false, err
		}
		return c, false, tx.Commit()
	}
	var sealed []byte
	if body != nil {
		res, err := tx.ExecContext(ctx, `UPDATE decoy_inference_days SET body_bytes = body_bytes + ?1, open_bytes = open_bytes + ?1 * ?2
			WHERE day = ?3 AND body_bytes + ?1 <= ?4 AND (?2 = 0 OR open_bytes + ?1 <= ?4 / 2)`, len(body), openOne, day, limits.bytes)
		if err != nil {
			return c, false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			c.Meta.BodyNote = "daily_bytes used up"
		} else {
			if s.sealer == nil {
				return c, false, errors.New("decoyinference: no vault to encrypt a request body")
			}
			if sealed, err = s.sealer.EncryptBlob(body, captureAAD(c.ID)); err != nil {
				return c, false, fmt.Errorf("decoyinference: encrypt capture: %w", err)
			}
			c.BodyBytes = int64(len(body))
		}
	}
	meta, err := json.Marshal(c.Meta)
	if err != nil {
		return c, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO decoy_inference_captures
		(id, recorded_at, expires_at, source_ip, key_sha256, key_kind, trap_id, tier, body_bytes, meta_json, body)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.RecordedAt.UTC().Format(timeLayout), c.ExpiresAt.UTC().Format(timeLayout), c.SourceIP, c.KeySHA256,
		c.KeyKind, c.TrapID, string(c.Tier), c.BodyBytes, string(meta), sealed); err != nil {
		return c, false, err
	}
	return c, true, tx.Commit()
}

func captureAAD(id string) []byte { return []byte("kyuu/decoy-inference/v1|" + id) }

const captureColumns = `id, recorded_at, expires_at, source_ip, key_sha256, key_kind, trap_id, tier, body_bytes, meta_json`

func scanCapture(row interface{ Scan(...any) error }, extra ...any) (Capture, error) {
	var c Capture
	var recorded, expires, tier, meta string
	dest := append([]any{&c.ID, &recorded, &expires, &c.SourceIP, &c.KeySHA256, &c.KeyKind, &c.TrapID, &tier, &c.BodyBytes, &meta}, extra...)
	if err := row.Scan(dest...); err != nil {
		return c, err
	}
	c.Tier = core.TrapTier(tier)
	var err error
	if c.RecordedAt, err = time.Parse(timeLayout, recorded); err != nil {
		return c, fmt.Errorf("decoyinference: capture %s: %w", c.ID, err)
	}
	if c.ExpiresAt, err = time.Parse(timeLayout, expires); err != nil {
		return c, fmt.Errorf("decoyinference: capture %s: %w", c.ID, err)
	}
	if err := json.Unmarshal([]byte(meta), &c.Meta); err != nil {
		return c, fmt.Errorf("decoyinference: capture %s: %w", c.ID, err)
	}
	return c, nil
}

// List returns the newest captures without bodies (limit 0 returns all).
func (s *CaptureStore) List(ctx context.Context, limit int) ([]Capture, error) {
	if limit <= 0 {
		limit = -1
	}
	var out []Capture
	err := s.each(ctx, `ORDER BY recorded_at DESC, rowid DESC LIMIT ?`, func(c Capture) { out = append(out, c) }, limit)
	return out, err
}

// each calls fn for the captures selected by tail, without bodies.
func (s *CaptureStore) each(ctx context.Context, tail string, fn func(Capture), args ...any) error {
	rows, err := s.db.QueryContext(ctx, `SELECT `+captureColumns+` FROM decoy_inference_captures `+tail, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			return err
		}
		fn(c)
	}
	return rows.Err()
}

// Get returns one capture and its decrypted body (nil when none is stored).
func (s *CaptureStore) Get(ctx context.Context, id string) (Capture, []byte, error) {
	var sealed []byte
	c, err := scanCapture(s.db.QueryRowContext(ctx, `SELECT `+captureColumns+`, body FROM decoy_inference_captures WHERE id = ?`, id), &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil, ErrCaptureNotFound
	}
	if err != nil || len(sealed) == 0 {
		return c, nil, err
	}
	if s.sealer == nil {
		return c, nil, ErrVaultNeeded
	}
	body, err := s.sealer.DecryptBlob(sealed, captureAAD(c.ID))
	if err != nil {
		return c, nil, fmt.Errorf("decoyinference: decrypt capture %s: %w", c.ID, err)
	}
	return c, body, nil
}

// Delete removes one capture.
func (s *CaptureStore) Delete(ctx context.Context, id string) error {
	n, err := s.remove(ctx, `id = ?`, id)
	if err == nil && n == 0 {
		return ErrCaptureNotFound
	}
	return err
}

// DeleteAll removes every capture.
func (s *CaptureStore) DeleteAll(ctx context.Context) (int64, error) {
	return s.remove(ctx, `1 = 1`)
}

// Purge removes captures past their expiry or older than retentionDays, whichever comes first, and old
// daily counters.
func (s *CaptureStore) Purge(ctx context.Context, now time.Time, retentionDays int) (int64, error) {
	if retentionDays <= 0 || retentionDays > core.MaxInferenceRetentionDays {
		retentionDays = core.MaxInferenceRetentionDays
	}
	now = now.UTC()
	n, err := s.remove(ctx, `expires_at <= ? OR recorded_at <= ?`, now.Format(timeLayout), now.AddDate(0, 0, -retentionDays).Format(timeLayout))
	if err != nil {
		return n, err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM decoy_inference_days WHERE day < ?`, now.AddDate(0, 0, -core.MaxInferenceRetentionDays).Format(dayLayout))
	return n, err
}

// remove deletes the matching rows and overwrites their pages, then folds the write-ahead log into the
// database file so that deleted content does not stay in either file.
func (s *CaptureStore) remove(ctx context.Context, where string, args ...any) (int64, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	var secure int
	if err := conn.QueryRowContext(ctx, `PRAGMA secure_delete`).Scan(&secure); err != nil {
		return 0, err
	}
	setSecure := func(v int) error {
		var got int
		return conn.QueryRowContext(ctx, fmt.Sprintf(`PRAGMA secure_delete = %d`, v)).Scan(&got)
	}
	if err := setSecure(1); err != nil {
		return 0, err
	}
	defer func() { _ = setSecure(secure) }()
	res, err := conn.ExecContext(ctx, `DELETE FROM decoy_inference_captures WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return n, err
	}
	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return n, fmt.Errorf("decoyinference: checkpoint after delete: %w", err)
	}
	return n, nil
}

// reserveLLM books tokens of the day's budget for the llm responder.
func (s *CaptureStore) reserveLLM(ctx context.Context, now time.Time, tokens, budget int) (bool, error) {
	day := now.UTC().Format(dayLayout)
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO decoy_inference_days (day) VALUES (?)`, day); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE decoy_inference_days SET llm_tokens = llm_tokens + ?1 WHERE day = ?2 AND llm_tokens + ?1 <= ?3`, tokens, day, budget)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// settleLLM replaces a reservation with the tokens the provider reported.
func (s *CaptureStore) settleLLM(ctx context.Context, now time.Time, reserved, used int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE decoy_inference_days SET llm_tokens = MAX(0, llm_tokens + ?) WHERE day = ?`, used-reserved, now.UTC().Format(dayLayout))
	return err
}

// DayUsage is the use of the daily limits.
type DayUsage struct {
	Day       string `json:"day"`
	Captures  int64  `json:"captures"`
	BodyBytes int64  `json:"body_bytes"`
	Dropped   int64  `json:"dropped"`
	LLMTokens int64  `json:"llm_tokens"`
}

// Usage returns the counters of now's UTC day.
func (s *CaptureStore) Usage(ctx context.Context, now time.Time) (DayUsage, error) {
	u := DayUsage{Day: now.UTC().Format(dayLayout)}
	err := s.db.QueryRowContext(ctx, `SELECT row_count, body_bytes, dropped, llm_tokens FROM decoy_inference_days WHERE day = ?`, u.Day).
		Scan(&u.Captures, &u.BodyBytes, &u.Dropped, &u.LLMTokens)
	if errors.Is(err, sql.ErrNoRows) {
		return u, nil
	}
	return u, err
}

// HostMention is one host named in captured requests.
type HostMention struct {
	Host     string `json:"host"`
	Captures int    `json:"captures"`
	// WithKey counts the captures that presented an issued decoy key.
	WithKey   int       `json:"with_decoy_key"`
	Sources   int       `json:"sources"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Summary describes the stored captures and the hosts they mention.
type Summary struct {
	Captures  int            `json:"captures"`
	WithBody  int            `json:"with_body"`
	Sources   int            `json:"sources"`
	Keys      int            `json:"keys"`
	FirstSeen *time.Time     `json:"first_seen,omitempty"`
	LastSeen  *time.Time     `json:"last_seen,omitempty"`
	Models    map[string]int `json:"models,omitempty"`
	Tools     map[string]int `json:"tools,omitempty"`
	Hosts     []HostMention  `json:"hosts"`
	// HostsComplete is false when a capture mentions more hosts than are stored, or the captures together
	// more than the summary lists.
	HostsComplete bool     `json:"hosts_complete"`
	Today         DayUsage `json:"today"`
}

const (
	// maxSummaryHosts bounds the hosts of a summary: names are sent by the intruder.
	maxSummaryHosts = 10000
	// maxSummaryNames bounds the distinct model and tool names of a summary.
	maxSummaryNames = 200
)

// Summarize aggregates the metadata of every stored capture. No body is decrypted. Captures with an issued
// key are read first, so requests without one cannot use up the room for hosts.
func (s *CaptureStore) Summarize(ctx context.Context, now time.Time) (Summary, error) {
	sum := Summary{HostsComplete: true, Models: make(map[string]int), Tools: make(map[string]int), Hosts: []HostMention{}}
	count := func(m map[string]int, name string) {
		if _, ok := m[name]; ok || len(m) < maxSummaryNames {
			m[name]++
		}
	}
	sources, keys := make(map[string]bool), make(map[string]bool)
	type hostAgg struct {
		HostMention
		sources map[string]bool
	}
	hosts := make(map[string]*hostAgg)
	err := s.each(ctx, `ORDER BY key_sha256 = '', recorded_at`, func(c Capture) {
		sum.Captures++
		if c.BodyBytes > 0 {
			sum.WithBody++
		}
		sources[c.SourceIP] = true
		if c.KeySHA256 != "" {
			keys[c.KeySHA256] = true
		}
		if sum.LastSeen == nil || c.RecordedAt.After(*sum.LastSeen) {
			at := c.RecordedAt
			sum.LastSeen = &at
		}
		if sum.FirstSeen == nil || c.RecordedAt.Before(*sum.FirstSeen) {
			at := c.RecordedAt
			sum.FirstSeen = &at
		}
		if c.Meta.Model != "" {
			count(sum.Models, c.Meta.Model)
		}
		for _, t := range c.Meta.Tools {
			count(sum.Tools, t)
		}
		if c.Meta.HostCount > len(c.Meta.Hosts) {
			sum.HostsComplete = false
		}
		for _, name := range c.Meta.Hosts {
			h := hosts[name]
			if h == nil {
				if len(hosts) >= maxSummaryHosts {
					sum.HostsComplete = false
					continue
				}
				h = &hostAgg{HostMention: HostMention{Host: name, FirstSeen: c.RecordedAt, LastSeen: c.RecordedAt}, sources: make(map[string]bool)}
				hosts[name] = h
			}
			h.Captures++
			if c.KeySHA256 != "" {
				h.WithKey++
			}
			h.sources[c.SourceIP] = true
			if c.RecordedAt.Before(h.FirstSeen) {
				h.FirstSeen = c.RecordedAt
			}
			if c.RecordedAt.After(h.LastSeen) {
				h.LastSeen = c.RecordedAt
			}
		}
	})
	if err != nil {
		return Summary{}, err
	}
	sum.Sources, sum.Keys = len(sources), len(keys)
	for _, h := range hosts {
		h.Sources = len(h.sources)
		sum.Hosts = append(sum.Hosts, h.HostMention)
	}
	sort.Slice(sum.Hosts, func(i, j int) bool {
		if sum.Hosts[i].Captures != sum.Hosts[j].Captures {
			return sum.Hosts[i].Captures > sum.Hosts[j].Captures
		}
		return strings.Compare(sum.Hosts[i].Host, sum.Hosts[j].Host) < 0
	})
	sum.Today, err = s.Usage(ctx, now)
	return sum, err
}
