package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// enforcementMigrationVersion is outside the sequential range so parallel schema work does not collide.
const enforcementMigrationVersion = 1001

func init() {
	migrations = append(migrations, migration{
		version: enforcementMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS enforcement_actions (
	id          TEXT PRIMARY KEY,
	action_key  TEXT NOT NULL,
	kind        TEXT NOT NULL,
	target_id   TEXT NOT NULL DEFAULT '',
	status      TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	expires_at  TEXT,
	data        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enforcement_actions_key ON enforcement_actions(action_key, created_at);
CREATE INDEX IF NOT EXISTS idx_enforcement_actions_status ON enforcement_actions(status);
CREATE TABLE IF NOT EXISTS enforcement_state (
	key        TEXT PRIMARY KEY,
	value      TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
`,
	})
}

// ErrAmbiguousEnforcementID is returned when an ID prefix matches several enforcement actions.
var ErrAmbiguousEnforcementID = errors.New("store: ambiguous enforcement action ID prefix")

// PutEnforcementRecord inserts or replaces one enforcement action.
func (s *Store) PutEnforcementRecord(ctx context.Context, rec core.EnforcementRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Key) == "" {
		return errors.New("store: enforcement record needs id and key")
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var expires any
	if rec.ExpiresAt != nil {
		expires = formatTime(*rec.ExpiresAt)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO enforcement_actions (id, action_key, kind, target_id, status, created_at, updated_at, expires_at, data)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	action_key = excluded.action_key, kind = excluded.kind, target_id = excluded.target_id,
	status = excluded.status, updated_at = excluded.updated_at, expires_at = excluded.expires_at, data = excluded.data`,
		rec.ID, rec.Key, rec.Kind, rec.TargetID, string(rec.Status), formatTime(rec.CreatedAt), formatTime(rec.UpdatedAt), expires, string(data))
	if err != nil {
		return fmt.Errorf("store: put enforcement record: %w", err)
	}
	return nil
}

// GetEnforcementRecord returns one action by full ID or by a unique prefix of at least 8 characters.
func (s *Store) GetEnforcementRecord(ctx context.Context, idOrPrefix string) (core.EnforcementRecord, error) {
	id := strings.TrimSpace(idOrPrefix)
	if id == "" {
		return core.EnforcementRecord{}, ErrNotFound
	}
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT data FROM enforcement_actions WHERE id = ?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) && len(id) >= 8 {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(id)
		rows, qerr := s.db.QueryContext(ctx, `SELECT data FROM enforcement_actions WHERE id LIKE ? ESCAPE '\' LIMIT 2`, escaped+"%")
		if qerr != nil {
			return core.EnforcementRecord{}, qerr
		}
		defer rows.Close()
		var found []string
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				return core.EnforcementRecord{}, err
			}
			found = append(found, d)
		}
		if err := rows.Err(); err != nil {
			return core.EnforcementRecord{}, err
		}
		switch len(found) {
		case 0:
			return core.EnforcementRecord{}, ErrNotFound
		case 1:
			data, err = found[0], nil
		default:
			return core.EnforcementRecord{}, ErrAmbiguousEnforcementID
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return core.EnforcementRecord{}, ErrNotFound
	}
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	var rec core.EnforcementRecord
	if err := json.Unmarshal([]byte(data), &rec); err != nil {
		return core.EnforcementRecord{}, fmt.Errorf("store: decode enforcement record: %w", err)
	}
	return rec, nil
}

// ListEnforcementRecords returns actions matching f, newest first.
func (s *Store) ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
	q := `SELECT data FROM enforcement_actions`
	var where []string
	var args []any
	if f.ID != "" {
		where = append(where, "id = ?")
		args = append(args, f.ID)
	}
	if k := strings.TrimSpace(f.Key); k != "" {
		where = append(where, "action_key = ?")
		args = append(args, k)
	}
	if len(f.Statuses) > 0 {
		marks := make([]string, len(f.Statuses))
		for i, st := range f.Statuses {
			marks[i] = "?"
			args = append(args, string(st))
		}
		where = append(where, "status IN ("+strings.Join(marks, ",")+")")
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list enforcement records: %w", err)
	}
	defer rows.Close()
	var out []core.EnforcementRecord
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var rec core.EnforcementRecord
		if err := json.Unmarshal([]byte(data), &rec); err != nil {
			return nil, fmt.Errorf("store: decode enforcement record: %w", err)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// EnforcementState returns a runtime enforcement setting, or "" when unset.
func (s *Store) EnforcementState(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM enforcement_state WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// EnforcementStates returns the runtime enforcement settings whose keys begin with prefix.
func (s *Store) EnforcementStates(ctx context.Context, prefix string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM enforcement_state WHERE substr(key, 1, length(?1)) = ?1`, prefix)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

// SetEnforcementState stores a runtime enforcement setting; an empty value removes it.
func (s *Store) SetEnforcementState(ctx context.Context, key, value string) error {
	if strings.TrimSpace(value) == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM enforcement_state WHERE key = ?`, key)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO enforcement_state (key, value, updated_at) VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, formatTime(time.Now().UTC()))
	return err
}
