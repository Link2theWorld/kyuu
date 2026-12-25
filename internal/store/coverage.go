package store

import (
	"context"
	"fmt"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// coverageMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const coverageMigrationVersion = 1002

func init() {
	migrations = append(migrations, migration{
		version: coverageMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS failed_sources (
	kind      TEXT NOT NULL,
	id        TEXT NOT NULL,
	collector TEXT NOT NULL,
	error     TEXT NOT NULL,
	notified  INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (kind, id)
);
CREATE TABLE IF NOT EXISTS stale_targets (
	target_id TEXT PRIMARY KEY
);
`,
	})
}

// ReplaceFailedSources records the sources that an audit round could not collect. A source that the
// round before also missed stays marked as notified. Stored targets that are not in read become stale.
func (s *Store) ReplaceFailedSources(ctx context.Context, failed []core.SourceFailure, read []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT kind, id FROM failed_sources WHERE notified = 1`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type source struct{ kind, id string }
	notified := make(map[source]bool)
	for rows.Next() {
		var src source
		if err := rows.Scan(&src.kind, &src.id); err != nil {
			return err
		}
		notified[src] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM failed_sources`); err != nil {
		return err
	}
	for _, f := range failed {
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO failed_sources (kind, id, collector, error, notified) VALUES (?, ?, ?, ?, ?)`,
			f.Kind, f.ID, f.Collector, f.Error, notified[source{f.Kind, f.ID}]); err != nil {
			return fmt.Errorf("store: record failed source: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM stale_targets`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO stale_targets (target_id) SELECT DISTINCT target_id FROM facts`); err != nil {
		return err
	}
	for _, id := range read {
		if _, err := tx.ExecContext(ctx, `DELETE FROM stale_targets WHERE target_id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetTargetFailure records the outcome of a run that covered one target: what failed, or nil, and whether the
// run renewed the stored results of the target.
func (s *Store) SetTargetFailure(ctx context.Context, targetID string, failure *core.SourceFailure, read bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM failed_sources WHERE kind = ? AND id = ?`, core.SourceKindTarget, targetID); err != nil {
		return err
	}
	if failure != nil {
		if _, err := tx.ExecContext(ctx, `INSERT INTO failed_sources (kind, id, collector, error) VALUES (?, ?, ?, ?)`,
			core.SourceKindTarget, targetID, failure.Collector, failure.Error); err != nil {
			return err
		}
	}
	mark := `INSERT OR IGNORE INTO stale_targets (target_id) VALUES (?)`
	if read {
		mark = `DELETE FROM stale_targets WHERE target_id = ?`
	}
	if _, err := tx.ExecContext(ctx, mark, targetID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM uncovered_targets WHERE target_id = ?`, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// FailedSourcesToNotify reports whether a recorded failed source was in no notification yet.
func (s *Store) FailedSourcesToNotify(ctx context.Context) (bool, error) {
	var due bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM failed_sources WHERE notified = 0)`).Scan(&due)
	return due, err
}

// MarkFailedSourcesNotified records that a notification listed the failed sources.
func (s *Store) MarkFailedSourcesNotified(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE failed_sources SET notified = 1`)
	return err
}

// Coverage says what the stored results cover.
func (s *Store) Coverage(ctx context.Context) (core.Coverage, error) {
	var cov core.Coverage
	rows, err := s.db.QueryContext(ctx, `SELECT kind, id, collector, error FROM failed_sources ORDER BY rowid`)
	if err != nil {
		return cov, err
	}
	defer rows.Close()
	for rows.Next() {
		var f core.SourceFailure
		if err := rows.Scan(&f.Kind, &f.ID, &f.Collector, &f.Error); err != nil {
			return cov, err
		}
		cov.FailedSources = append(cov.FailedSources, f)
	}
	if err := rows.Err(); err != nil {
		return cov, err
	}

	stale, err := s.db.QueryContext(ctx, `SELECT target_id FROM stale_targets ORDER BY target_id`)
	if err != nil {
		return cov, err
	}
	defer stale.Close()
	for stale.Next() {
		var id string
		if err := stale.Scan(&id); err != nil {
			return cov, err
		}
		cov.Stale = append(cov.Stale, id)
	}
	if err := stale.Err(); err != nil {
		return cov, err
	}

	meta, err := s.ListFacts(ctx, "", "host.meta")
	if err != nil {
		return cov, err
	}
	unread, err := s.ListFacts(ctx, "", core.FactKindUnread)
	if err != nil {
		return cov, err
	}
	meta, _ = cov.Read(append(meta, unread...), nil)
	for _, f := range core.UnansweredHosts(meta) {
		cov.FailedSources = append(cov.FailedSources, f)
		cov.Stale = append(cov.Stale, f.ID)
	}
	cov.Unread = core.UnreadParts(meta)

	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM failed_sources) OR EXISTS (SELECT 1 FROM facts) OR EXISTS (SELECT 1 FROM findings)`).Scan(&cov.Audited)
	return cov, err
}
