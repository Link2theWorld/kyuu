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

const enforcementColumns = `id, action_key, kind, target_id, status, created_at, updated_at, expires_at, data`

// scanEnforcement reads one row of enforcementColumns. An action whose record cannot be decoded can still be in effect: it
// is returned with what can be read, the rest from the columns, and Error says so.
func scanEnforcement(row interface{ Scan(dest ...any) error }) (core.EnforcementRecord, error) {
	var (
		stored, rec            core.EnforcementRecord
		created, updated, data string
		expires                sql.NullString
	)
	if err := row.Scan(&stored.ID, &stored.Key, &stored.Kind, &stored.TargetID, &stored.Status, &created, &updated, &expires, &data); err != nil {
		return core.EnforcementRecord{}, err
	}
	err := json.Unmarshal([]byte(data), &rec)
	if err == nil && rec.ID == stored.ID {
		return rec, nil
	}
	if err == nil {
		err, rec = fmt.Errorf("it is the record of %q", rec.ID), core.EnforcementRecord{}
	}
	rec.ID, rec.Key, rec.Kind, rec.TargetID, rec.Status = stored.ID, stored.Key, stored.Kind, stored.TargetID, stored.Status
	rec.CreatedAt, _ = parseTime(created)
	rec.UpdatedAt, _ = parseTime(updated)
	rec.ExpiresAt = nil
	if at, terr := parseTime(expires.String); terr == nil && !at.IsZero() {
		rec.ExpiresAt = &at
	}
	if rec.Subject == "" {
		rec.Subject = rec.Key
	}
	rec.Error = core.SanitizeUntrustedText("the record in the database cannot be read: "+err.Error(), 240)
	return rec, nil
}

// GetEnforcementRecord returns one action by full ID or by a unique prefix of at least 8 characters.
func (s *Store) GetEnforcementRecord(ctx context.Context, idOrPrefix string) (core.EnforcementRecord, error) {
	id := strings.TrimSpace(idOrPrefix)
	if id == "" {
		return core.EnforcementRecord{}, ErrNotFound
	}
	rec, err := scanEnforcement(s.db.QueryRowContext(ctx, `SELECT `+enforcementColumns+` FROM enforcement_actions WHERE id = ?`, id))
	if !errors.Is(err, sql.ErrNoRows) {
		return rec, err
	}
	if len(id) < 8 {
		return core.EnforcementRecord{}, ErrNotFound
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(id)
	found, err := s.queryEnforcement(ctx, ` WHERE id LIKE ? ESCAPE '\' LIMIT 2`, escaped+"%")
	switch {
	case err != nil:
		return core.EnforcementRecord{}, err
	case len(found) == 0:
		return core.EnforcementRecord{}, ErrNotFound
	case len(found) > 1:
		return core.EnforcementRecord{}, ErrAmbiguousEnforcementID
	}
	return found[0], nil
}

func (s *Store) queryEnforcement(ctx context.Context, where string, args ...any) ([]core.EnforcementRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+enforcementColumns+` FROM enforcement_actions`+where, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list enforcement records: %w", err)
	}
	defer rows.Close()
	var out []core.EnforcementRecord
	for rows.Next() {
		rec, err := scanEnforcement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListEnforcementRecords returns actions matching f, newest first.
func (s *Store) ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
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
	if f.Subject != "" {
		where = append(where, "json_extract(data, '$.subject') = ?")
		args = append(args, f.Subject)
	}
	if f.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, f.Kind)
	}
	if len(f.Statuses) > 0 {
		marks := make([]string, len(f.Statuses))
		for i, st := range f.Statuses {
			marks[i] = "?"
			args = append(args, string(st))
		}
		where = append(where, "status IN ("+strings.Join(marks, ",")+")")
	}
	q := ""
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY created_at DESC, id DESC"
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	return s.queryEnforcement(ctx, q, args...)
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
