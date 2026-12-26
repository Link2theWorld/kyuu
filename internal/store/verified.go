package store

import "context"

// verifiedMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const verifiedMigrationVersion = 1041

func init() {
	migrations = append(migrations, migration{
		version: verifiedMigrationVersion,
		// Nobody knows any more whether the addresses of older events were verified.
		sql: `ALTER TABLE trap_events ADD COLUMN source_verified INTEGER NOT NULL DEFAULT 0;`,
	})
}

// VerifiedTrapEvents returns the IDs of the events whose source address was more than a claim.
func (s *Store) VerifiedTrapEvents(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM trap_events WHERE source_verified = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
