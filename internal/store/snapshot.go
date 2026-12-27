package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
)

// ErrNewer says that a later KYUU wrote the database.
var ErrNewer = errors.New("store: a newer version of KYUU wrote this database")

// Snapshot writes the database as it is now into a new file at path. Other processes can go on writing.
func (s *Store) Snapshot(ctx context.Context, path string) error {
	_, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path)
	return err
}

// CheckFile reports whether the file at path is a whole database that this version of KYUU can open.
func CheckFile(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", path+"?_pragma=query_only(1)")
	if err != nil {
		return err
	}
	defer db.Close()
	var state string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&state); err != nil {
		return err
	}
	if state != "ok" {
		return fmt.Errorf("store: %s", state)
	}
	var version int
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version); err != nil {
		return err
	}
	if !slices.ContainsFunc(migrations, func(m migration) bool { return m.version >= version }) {
		return ErrNewer
	}
	return nil
}
