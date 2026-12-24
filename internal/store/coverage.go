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
`,
	})
}

// ReplaceFailedSources records the sources that an audit round could not collect. A source that the
// round before also missed stays marked as notified.
func (s *Store) ReplaceFailedSources(ctx context.Context, failed []core.SourceFailure) error {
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

	meta, err := s.ListFacts(ctx, "", "host.meta")
	if err != nil {
		return cov, err
	}
	cov.Unread = core.UnreadParts(meta)

	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM failed_sources) OR EXISTS (SELECT 1 FROM facts) OR EXISTS (SELECT 1 FROM findings)`).Scan(&cov.Audited)
	return cov, err
}
