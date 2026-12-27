package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// honeypotsMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const honeypotsMigrationVersion = 1060

func init() {
	migrations = append(migrations, migration{
		version: honeypotsMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS honeypots (
	server  TEXT PRIMARY KEY,
	read_at TEXT NOT NULL,
	data    TEXT NOT NULL
);
`,
	})
}

// ReplaceHoneypots stores the latest reading of each server and drops those of all other servers, except the ones in keep.
func (s *Store) ReplaceHoneypots(ctx context.Context, readings []core.HoneypotReading, keep []string) error {
	kept, err := json.Marshal(append([]string{}, keep...))
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM honeypots WHERE server NOT IN (SELECT value FROM json_each(?))`, string(kept)); err != nil {
		return fmt.Errorf("store: drop honeypots: %w", err)
	}
	for _, r := range readings {
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO honeypots (server, read_at, data) VALUES (?, ?, ?)`,
			r.Server, formatTime(r.ReadAt), string(data)); err != nil {
			return fmt.Errorf("store: add honeypot: %w", err)
		}
	}
	return tx.Commit()
}

// Honeypots lists the latest reading of each server that the audits look at.
func (s *Store) Honeypots(ctx context.Context) ([]core.HoneypotReading, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT data FROM honeypots WHERE server NOT IN (SELECT target_id FROM uncovered_targets) ORDER BY server`)
	if err != nil {
		return nil, fmt.Errorf("store: list honeypots: %w", err)
	}
	defer rows.Close()
	var out []core.HoneypotReading
	for rows.Next() {
		var data string
		var r core.HoneypotReading
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return nil, fmt.Errorf("store: read honeypot: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
