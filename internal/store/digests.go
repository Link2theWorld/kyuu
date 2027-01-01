package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// digestsMigrationVersion is outside the sequential range, like unsentAlertsMigrationVersion.
const digestsMigrationVersion = 1110

func init() {
	migrations = append(migrations, migration{
		version: digestsMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS digests (
	slot       TEXT PRIMARY KEY,
	since      TEXT NOT NULL,
	until      TEXT NOT NULL,
	state      TEXT NOT NULL,
	facts      TEXT NOT NULL DEFAULT '{}',
	open       TEXT NOT NULL DEFAULT '[]',
	text       TEXT NOT NULL DEFAULT '',
	written_by TEXT NOT NULL DEFAULT '',
	tokens     INTEGER NOT NULL DEFAULT 0,
	tries      INTEGER NOT NULL DEFAULT 0,
	tried_at   TEXT NOT NULL DEFAULT '',
	sent_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_digests_until ON digests(until);
`,
	})
}

// States of a Digest.
const (
	DigestPage    = "page"    // it was only for the page
	DigestWaiting = "waiting" // it has to go out
	DigestSending = "sending" // it may be out already
	DigestSent    = "sent"
	DigestUnsure  = "unsure" // KYUU ended while it sent it, or got no answer
	DigestUnsent  = "unsent" // KYUU gave up
)

// Digest is a daily summary. Its slot is the time it was due.
type Digest struct {
	Slot         time.Time
	Since, Until time.Time
	State        string
	Facts        json.RawMessage
	Open         []string // the alerts that were open and the actions that waited, for the next one
	Text, By     string   // what an AI wrote, and which one
	Tokens       int
	Tries        int
	TriedAt      time.Time
	SentAt       time.Time
}

// ClaimDigest stores a summary and returns true, unless there is one for its slot already.
func (s *Store) ClaimDigest(ctx context.Context, d Digest) (bool, error) {
	open, err := json.Marshal(append([]string{}, d.Open...))
	if err != nil {
		return false, fmt.Errorf("store: claim digest: %w", err)
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO digests (slot, since, until, state, facts, open) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(slot) DO NOTHING`,
		formatTime(d.Slot), formatTime(d.Since), formatTime(d.Until), d.State, string(d.Facts), string(open))
	if err != nil {
		return false, fmt.Errorf("store: claim digest: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetDigestText keeps what an AI wrote for a summary, and what that took.
func (s *Store) SetDigestText(ctx context.Context, slot time.Time, text, by string, tokens int) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE digests SET text = ?, written_by = ?, tokens = ? WHERE slot = ?`, text, by, tokens, formatTime(slot)); err != nil {
		return fmt.Errorf("store: set digest text: %w", err)
	}
	return nil
}

// SetDigestState moves a summary from one state to another, and returns false when it is not in the first. at counts as a
// try for DigestSending, and is when it went out for DigestSent.
func (s *Store) SetDigestState(ctx context.Context, slot time.Time, from, to string, at time.Time) (bool, error) {
	set, args := `state = ?`, []any{to}
	switch to {
	case DigestSending:
		set, args = set+`, tries = tries + 1, tried_at = ?`, append(args, formatTime(at))
	case DigestSent:
		set, args = set+`, sent_at = ?`, append(args, formatTime(at))
	}
	res, err := s.db.ExecContext(ctx, `UPDATE digests SET `+set+` WHERE slot = ? AND state = ?`, append(args, formatTime(slot), from)...)
	if err != nil {
		return false, fmt.Errorf("store: set digest state: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// DigestsCutShort marks the summaries that a KYUU was sending when it ended. Nobody knows whether they arrived.
func (s *Store) DigestsCutShort(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE digests SET state = ? WHERE state = ?`, DigestUnsure, DigestSending); err != nil {
		return fmt.Errorf("store: digests cut short: %w", err)
	}
	return nil
}

// Digests returns the newest summaries up to a time, the newest first. The clock of the computer can have been ahead.
func (s *Store) Digests(ctx context.Context, until time.Time, limit int) ([]Digest, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT slot, since, until, state, facts, open, text, written_by, tokens, tries, tried_at, sent_at FROM digests WHERE until <= ?
ORDER BY until DESC, slot DESC LIMIT ?`, formatTime(until), limit)
	if err != nil {
		return nil, fmt.Errorf("store: list digests: %w", err)
	}
	defer rows.Close()
	var out []Digest
	for rows.Next() {
		var (
			d                                                Digest
			slot, since, until, facts, open, triedAt, sentAt string
		)
		if err := rows.Scan(&slot, &since, &until, &d.State, &facts, &open, &d.Text, &d.By, &d.Tokens, &d.Tries, &triedAt, &sentAt); err != nil {
			return nil, err
		}
		d.Facts = json.RawMessage(facts)
		if err := json.Unmarshal([]byte(open), &d.Open); err != nil {
			return nil, fmt.Errorf("store: list digests: %w", err)
		}
		for to, raw := range map[*time.Time]string{&d.Slot: slot, &d.Since: since, &d.Until: until, &d.TriedAt: triedAt, &d.SentAt: sentAt} {
			if *to, err = parseTime(raw); err != nil {
				return nil, fmt.Errorf("store: list digests: %w", err)
			}
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
