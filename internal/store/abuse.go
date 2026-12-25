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

// abuseMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const abuseMigrationVersion = 1030

func init() {
	migrations = append(migrations, migration{
		version: abuseMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS abuse_reports (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	status     TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_status ON abuse_reports(status);
`,
	})
}

// AddAbuseReport stores a new report and gives it a number. write gets the number before anything is stored for others to see,
// and stops it with an error.
func (s *Store) AddAbuseReport(ctx context.Context, rep *core.AbuseReport, write func(*core.AbuseReport) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `INSERT INTO abuse_reports (status, updated_at, data) VALUES (?, ?, '{}')`, string(rep.Status), formatTime(time.Now().UTC()))
	if err != nil {
		return fmt.Errorf("store: add abuse report: %w", err)
	}
	if rep.ID, err = res.LastInsertId(); err != nil {
		return err
	}
	if err := write(rep); err != nil {
		return err
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE abuse_reports SET data = ? WHERE id = ?`, string(data), rep.ID); err != nil {
		return fmt.Errorf("store: add abuse report: %w", err)
	}
	return tx.Commit()
}

// ChangeAbuseReport changes a report whose status is one of from, and returns it. If another program was faster, or the report
// is not there, the error is ErrNotFound.
func (s *Store) ChangeAbuseReport(ctx context.Context, id int64, from []core.AbuseStatus, change func(*core.AbuseReport)) (core.AbuseReport, error) {
	var rep core.AbuseReport
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return rep, err
	}
	defer func() { _ = tx.Rollback() }()
	marks, args := inStatuses(from)
	var data string
	err = tx.QueryRowContext(ctx, `SELECT data FROM abuse_reports WHERE id = ? AND status IN (`+marks+`)`, append([]any{id}, args...)...).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return rep, ErrNotFound
	}
	if err != nil {
		return rep, fmt.Errorf("store: read abuse report: %w", err)
	}
	if err := json.Unmarshal([]byte(data), &rep); err != nil {
		return rep, fmt.Errorf("store: read abuse report: %w", err)
	}
	change(&rep)
	changed, err := json.Marshal(rep)
	if err != nil {
		return rep, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE abuse_reports SET status = ?, updated_at = ?, data = ? WHERE id = ? AND status IN (`+marks+`)`,
		append([]any{string(rep.Status), formatTime(time.Now().UTC()), string(changed), id}, args...)...)
	if err != nil {
		return rep, fmt.Errorf("store: change abuse report: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return rep, errors.Join(ErrNotFound, err)
	}
	return rep, tx.Commit()
}

// ListAbuseReports returns the reports with one of the statuses, or all, the newest first.
func (s *Store) ListAbuseReports(ctx context.Context, statuses ...core.AbuseStatus) ([]core.AbuseReport, error) {
	query := `SELECT data FROM abuse_reports`
	var args []any
	if len(statuses) > 0 {
		var marks string
		marks, args = inStatuses(statuses)
		query += ` WHERE status IN (` + marks + `)`
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY id DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list abuse reports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []core.AbuseReport{}
	for rows.Next() {
		var data string
		var rep core.AbuseReport
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &rep); err != nil {
			return nil, fmt.Errorf("store: read abuse report: %w", err)
		}
		out = append(out, rep)
	}
	return out, rows.Err()
}

// DropAbuseReport removes a report that nobody got. It returns ErrNotFound for others.
func (s *Store) DropAbuseReport(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM abuse_reports WHERE id = ? AND status IN (?, ?)`, id, string(core.AbuseReady), string(core.AbuseRefused))
	if err != nil {
		return fmt.Errorf("store: drop abuse report: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrNotFound, err)
	}
	return nil
}

func inStatuses(statuses []core.AbuseStatus) (marks string, args []any) {
	for _, st := range statuses {
		args = append(args, string(st))
	}
	return strings.TrimSuffix(strings.Repeat("?,", len(statuses)), ","), args
}
