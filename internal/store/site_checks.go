package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// siteChecksMigrationVersion is outside the sequential range, like honeypotsMigrationVersion.
const siteChecksMigrationVersion = 1080

func init() {
	migrations = append(migrations, migration{
		version: siteChecksMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS site_checks (
	site       TEXT PRIMARY KEY,
	checked_at TEXT NOT NULL DEFAULT '',
	report     TEXT NOT NULL DEFAULT '',
	folder     TEXT NOT NULL DEFAULT '',
	applied    TEXT NOT NULL DEFAULT ''
);
`,
	})
}

// SiteCheck is what KYUU knows about how a site is found: the last report, the folder with its source code, and what
// it changed there. Report and Applied are JSON.
type SiteCheck struct {
	Site      string
	CheckedAt time.Time
	Report    string
	Folder    string
	Applied   string
}

// SiteChecks lists what is known about all sites.
func (s *Store) SiteChecks(ctx context.Context) ([]SiteCheck, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT site, checked_at, report, folder, applied FROM site_checks ORDER BY site`)
	if err != nil {
		return nil, fmt.Errorf("store: list site checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []SiteCheck
	for rows.Next() {
		var c SiteCheck
		var at string
		if err := rows.Scan(&c.Site, &at, &c.Report, &c.Folder, &c.Applied); err != nil {
			return nil, err
		}
		if at != "" {
			if c.CheckedAt, err = parseTime(at); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateSiteCheck changes what is known about a site.
func (s *Store) UpdateSiteCheck(ctx context.Context, site string, change func(*SiteCheck)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	c, at := SiteCheck{Site: site}, ""
	err = tx.QueryRowContext(ctx, `SELECT checked_at, report, folder, applied FROM site_checks WHERE site = ?`, site).Scan(&at, &c.Report, &c.Folder, &c.Applied)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: read site check: %w", err)
	}
	if at != "" {
		if c.CheckedAt, err = parseTime(at); err != nil {
			return err
		}
	}
	change(&c)
	if at = ""; !c.CheckedAt.IsZero() {
		at = formatTime(c.CheckedAt)
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO site_checks (site, checked_at, report, folder, applied) VALUES (?, ?, ?, ?, ?)`,
		site, at, c.Report, c.Folder, c.Applied); err != nil {
		return fmt.Errorf("store: write site check: %w", err)
	}
	return tx.Commit()
}

// DropSiteCheck forgets a site.
func (s *Store) DropSiteCheck(ctx context.Context, site string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM site_checks WHERE site = ?`, site); err != nil {
		return fmt.Errorf("store: drop site check: %w", err)
	}
	return nil
}
