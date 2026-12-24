package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Kinds of runs that store findings.
const (
	RunAudit   = "audit"
	RunMission = "mission"
	RunWatch   = "watch" // of the logs, for live findings
)

// runsMigrationVersion is outside the sequential range, like enforcementMigrationVersion.
const runsMigrationVersion = 1010

func init() {
	migrations = append(migrations, migration{
		version: runsMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS finding_runs (
	fingerprint TEXT NOT NULL,
	run         TEXT NOT NULL,
	seen_at     TEXT NOT NULL,
	PRIMARY KEY (fingerprint, run)
);
CREATE TABLE IF NOT EXISTS unread_parts (
	run       TEXT NOT NULL,
	target_id TEXT NOT NULL,
	part      TEXT NOT NULL,
	since     TEXT NOT NULL,
	PRIMARY KEY (run, target_id, part)
);
CREATE TABLE IF NOT EXISTS uncovered_targets (
	target_id TEXT PRIMARY KEY
);
`,
	})
}

// Run is a collection that findings come from. It marks an active finding that it did not see as fixed only
// when it can tell.
type Run struct {
	// Kind is one of the kinds above. A run cannot tell about a finding that only runs of the other kinds saw. Empty
	// stands for all of them.
	Kind string
	Time time.Time
	// Also lists the other kinds of runs that see a finding of this one, too.
	Also func(core.Finding) []string
	// Keep reports that this run cannot tell whether an unseen finding is fixed. seen is when a run of its kind
	// saw it last, or zero when none did yet.
	Keep func(f core.Finding, seen time.Time) bool
}

// Gap is a part of a target that the runs of one kind have not read since a time. Since is zero for a part that
// was missing when the store began to track the target.
type Gap struct {
	Part  string
	Since time.Time
}

// TrackUnread records the parts that a run of the kind could not read of the targets it covered, and returns
// since when the runs of that kind miss them.
func (s *Store) TrackUnread(ctx context.Context, kind string, targets []string, unread []core.UnreadPart, now time.Time) (map[string][]Gap, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	since := make(map[core.UnreadPart]time.Time)
	rows, err := tx.QueryContext(ctx, `SELECT target_id, part, since FROM unread_parts WHERE run = ?`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p core.UnreadPart
		var at string
		if err := rows.Scan(&p.TargetID, &p.Part, &at); err != nil {
			return nil, err
		}
		if since[p], err = parseTime(at); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	add := func(p core.UnreadPart, at time.Time) error {
		stamp := ""
		if !at.IsZero() {
			stamp = formatTime(at)
		}
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO unread_parts (run, target_id, part, since) VALUES (?, ?, ?, ?)`, kind, p.TargetID, p.Part, stamp)
		return err
	}
	out := make(map[string][]Gap)
	for _, id := range targets {
		if _, err := tx.ExecContext(ctx, `DELETE FROM unread_parts WHERE run = ? AND target_id = ?`, kind, id); err != nil {
			return nil, err
		}
		// The row without a part says that the target is tracked.
		tracked := core.UnreadPart{TargetID: id}
		if err := add(tracked, time.Time{}); err != nil {
			return nil, err
		}
		_, known := since[tracked]
		for _, p := range unread {
			if p.TargetID != id {
				continue
			}
			at, before := since[p]
			if !before && known {
				at = now
			}
			if err := add(p, at); err != nil {
				return nil, err
			}
			out[id] = append(out[id], Gap{Part: p.Part, Since: at})
		}
	}
	return out, tx.Commit()
}

// FactTargets lists the targets that have stored facts.
func (s *Store) FactTargets(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT target_id FROM facts ORDER BY target_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUncovered records the targets that have stored results and that the audits do not look at, such as a server that
// was removed from kyuu.yaml. ListFindings leaves out their findings, which nobody looks for any more.
func (s *Store) SetUncovered(ctx context.Context, targets []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM uncovered_targets`); err != nil {
		return err
	}
	for _, id := range targets {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO uncovered_targets (target_id) VALUES (?)`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// loadSeenByTx returns when each kind of run saw each finding last. A finding from an older version is not in it.
func loadSeenByTx(ctx context.Context, tx *sql.Tx) (map[string]map[string]time.Time, error) {
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint, run, seen_at FROM finding_runs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]map[string]time.Time)
	for rows.Next() {
		var fp, kind, at string
		if err := rows.Scan(&fp, &kind, &at); err != nil {
			return nil, err
		}
		if out[fp] == nil {
			out[fp] = make(map[string]time.Time)
		}
		if out[fp][kind], err = parseTime(at); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

func recordSeenTx(ctx context.Context, tx *sql.Tx, f core.Finding, run Run) error {
	if run.Kind == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO finding_runs (fingerprint, run, seen_at) VALUES (?, ?, ?)`, f.Fingerprint, run.Kind, formatTime(run.Time)); err != nil {
		return err
	}
	if run.Also == nil {
		return nil
	}
	for _, kind := range run.Also(f) {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO finding_runs (fingerprint, run, seen_at) VALUES (?, ?, '')`, f.Fingerprint, kind); err != nil {
			return err
		}
	}
	return nil
}

// fixes reports whether run can tell that the active finding prev, which it did not see, is fixed.
func (run Run) fixes(prev core.Finding, seenBy map[string]time.Time) bool {
	seen := prev.LastSeenAt
	if run.Kind != "" {
		at, ok := seenBy[run.Kind]
		switch {
		case ok:
			seen = at
		case len(seenBy) > 0 || run.Kind != RunAudit: // a finding without a record is left to the audits
			return false
		}
	}
	return run.Keep == nil || !run.Keep(prev, seen)
}
