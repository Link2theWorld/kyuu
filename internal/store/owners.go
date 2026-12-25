package store

import (
	"context"
	"fmt"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ownersMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const ownersMigrationVersion = 1020

func init() {
	migrations = append(migrations, migration{
		version: ownersMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS enforcement_owners (
	address    TEXT PRIMARY KEY,
	how        TEXT NOT NULL,
	account    TEXT NOT NULL DEFAULT '',
	server     TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	removed    INTEGER NOT NULL DEFAULT 0
);
`,
	})
}

// Owners lists the addresses of the owner, last seen first. Those that a person removed are among them.
func (s *Store) Owners(ctx context.Context) ([]core.Owner, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT address, how, account, server, first_seen, last_seen, removed FROM enforcement_owners ORDER BY last_seen DESC, address`)
	if err != nil {
		return nil, fmt.Errorf("store: list owners: %w", err)
	}
	defer rows.Close()
	var out []core.Owner
	for rows.Next() {
		var o core.Owner
		var first, last string
		if err := rows.Scan(&o.Address, &o.How, &o.Account, &o.Server, &first, &last, &o.Removed); err != nil {
			return nil, err
		}
		if o.FirstSeen, err = parseTime(first); err != nil {
			return nil, err
		}
		if o.LastSeen, err = parseTime(last); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// SeeOwner records where the owner or visitors were seen. An entry that a person added or removed keeps that mark, and
// visitors do not change what is known about an address of the owner.
func (s *Store) SeeOwner(ctx context.Context, o core.Owner) error {
	if o.FirstSeen.IsZero() {
		o.FirstSeen = o.LastSeen
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO enforcement_owners (address, how, account, server, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(address) DO UPDATE SET
	how = CASE how WHEN ? THEN how ELSE excluded.how END,
	removed = CASE WHEN how <> excluded.how AND how = ? THEN 0 ELSE removed END,
	account = excluded.account, server = excluded.server, last_seen = excluded.last_seen
WHERE CASE WHEN how = excluded.how OR ? NOT IN (how, excluded.how) THEN excluded.last_seen > last_seen ELSE how = ? END`,
		o.Address, o.How, o.Account, o.Server, formatTime(o.FirstSeen), formatTime(o.LastSeen),
		core.OwnerByHand, core.SeenVisitors, core.SeenVisitors, core.SeenVisitors)
	if err != nil {
		return fmt.Errorf("store: see owner: %w", err)
	}
	return nil
}

// PutOwner stores what a person decided about an address. The time when it was first seen stays.
func (s *Store) PutOwner(ctx context.Context, o core.Owner) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO enforcement_owners (address, how, account, server, first_seen, last_seen, removed) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(address) DO UPDATE SET
	how = excluded.how, account = excluded.account, server = excluded.server, last_seen = excluded.last_seen, removed = excluded.removed`,
		o.Address, o.How, o.Account, o.Server, formatTime(o.FirstSeen), formatTime(o.LastSeen), o.Removed)
	if err != nil {
		return fmt.Errorf("store: put owner: %w", err)
	}
	return nil
}

// ForgetOwners drops the addresses that were last seen before a time. What a person added stays until a person removes it.
func (s *Store) ForgetOwners(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM enforcement_owners WHERE last_seen < ? AND (how <> ? OR removed)`,
		formatTime(before), core.OwnerByHand)
	return err
}
