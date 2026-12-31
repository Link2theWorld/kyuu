package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Kinds of runs that store findings.
const (
	RunAudit   = "audit"
	RunMission = "mission"
	RunWatch   = "watch" // of the logs, for live findings
)

// The migrations of runs are outside the sequential range, like enforcementMigrationVersion.
const (
	runsMigrationVersion     = 1010
	versionsMigrationVersion = 1011
)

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
	}, migration{
		version: versionsMigrationVersion,
		sql:     `ALTER TABLE finding_runs ADD COLUMN version TEXT NOT NULL DEFAULT ''`,
	})
}

// Run is a collection that findings come from. It marks an active finding that it did not see as fixed only
// when it can tell.
type Run struct {
	// Kind is one of the kinds above. A run cannot tell about a finding that only runs of the other kinds saw. Empty
	// stands for all of them.
	Kind string
	// Version is that of KYUU. A finding that only other versions saw is not fixed when this one does not see it: it may
	// look for the problem in another way, under another fingerprint, or no longer.
	Version string
	Time    time.Time
	// Also lists the other kinds of runs that see a finding of this one, too.
	Also func(core.Finding) []string
	// Keep reports that this run cannot tell whether an unseen finding is fixed. seen is when a run of its kind
	// saw it last, or zero when none did yet.
	Keep func(f core.Finding, seen time.Time) bool
	// Dropped reports that this run did not look for an unseen finding any more, so that nobody fixed it. It can be nil.
	Dropped func(core.Finding) bool
	// Recalled reports that the findings come with what an AI said about the same facts. What it said about others goes.
	Recalled bool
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

// LastRead says when KYUU last read each server. The time of a fact is another one: that of its last change.
func (s *Store) LastRead(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT target_id, updated_at FROM facts WHERE kind = 'host.meta' AND json_extract(data_json, '$.' || ?) IS NULL`, core.HostMetaUnreached)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if at, err := parseTime(raw); err == nil && at.After(out[id]) {
			out[id] = at
		}
	}
	return out, rows.Err()
}

// FactTargets lists the targets that have stored facts.
func (s *Store) FactTargets(ctx context.Context) ([]string, error) {
	return s.targets(ctx, `SELECT DISTINCT target_id FROM facts ORDER BY target_id`)
}

func (s *Store) targets(ctx context.Context, query string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, query)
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

// KnownTargets lists the targets that anything in the store is about, also those that kyuu.yaml no longer names.
func (s *Store) KnownTargets(ctx context.Context) ([]string, error) {
	return s.targets(ctx, `
SELECT target_id FROM facts
UNION SELECT asset_host FROM findings
UNION SELECT target_id FROM login_history
UNION SELECT target_id FROM traps
UNION SELECT host FROM trap_events
UNION SELECT target_id FROM enforcement_actions
UNION SELECT substr(key, 7) FROM enforcement_state WHERE substr(key, 1, 6) = 'check:'
UNION SELECT server FROM honeypots
UNION SELECT target_id FROM unread_parts
UNION SELECT target_id FROM uncovered_targets
UNION SELECT target_id FROM stale_targets
UNION SELECT id FROM failed_sources
UNION SELECT asset FROM asset_labels WHERE kind = 'server'`)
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

// sighting is when a kind of run saw a finding last, and the version of KYUU that did.
type sighting struct {
	at      time.Time
	version string
}

// loadSeenByTx returns the last sighting of each finding by each kind of run. A finding of version 0.7 is not in it.
func loadSeenByTx(ctx context.Context, tx *sql.Tx) (map[string]map[string]sighting, error) {
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint, run, seen_at, version FROM finding_runs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]map[string]sighting)
	for rows.Next() {
		var fp, kind, at string
		var seen sighting
		if err := rows.Scan(&fp, &kind, &at, &seen.version); err != nil {
			return nil, err
		}
		if seen.at, err = parseTime(at); err != nil {
			return nil, err
		}
		if out[fp] == nil {
			out[fp] = make(map[string]sighting)
		}
		out[fp][kind] = seen
	}
	return out, rows.Err()
}

func recordSeenTx(ctx context.Context, tx *sql.Tx, f core.Finding, run Run) error {
	if run.Kind == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO finding_runs (fingerprint, run, seen_at, version) VALUES (?, ?, ?, ?)`, f.Fingerprint, run.Kind, formatTime(run.Time), run.Version); err != nil {
		return err
	}
	if run.Also == nil {
		return nil
	}
	for _, kind := range run.Also(f) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_runs (fingerprint, run, seen_at, version) VALUES (?, ?, '', ?)
	ON CONFLICT(fingerprint, run) DO UPDATE SET version = excluded.version`, f.Fingerprint, kind, run.Version); err != nil {
			return err
		}
	}
	return nil
}

// decides reports whether run looked for the finding prev, which it did not see.
func (run Run) decides(prev core.Finding, seenBy map[string]sighting) bool {
	seen := prev.LastSeenAt
	if run.Kind != "" {
		last, ok := seenBy[run.Kind]
		switch {
		case ok:
			seen = last.at
		case len(seenBy) > 0 || run.Kind != RunAudit: // a finding without a record is left to the audits
			return false
		}
	}
	return run.Keep == nil || !run.Keep(prev, seen)
}

// outdated reports whether only other versions of KYUU saw a finding.
func (run Run) outdated(seenBy map[string]sighting) bool {
	for _, last := range seenBy {
		if last.version == run.Version {
			return false
		}
	}
	return run.Version != ""
}

// subject is what a finding is about, whatever its fingerprint.
type subject struct{ rule, asset string }

func subjectOf(f core.Finding) subject { return subject{f.RuleID, f.Asset.ID} }

// predecessors returns the outdated findings that run looked for and did not see. A finding that is new in this
// version takes the place of those with the same subject.
func (run Run) predecessors(stored map[string]core.Finding, seen map[string]bool, seenBy map[string]map[string]sighting) map[subject][]core.Finding {
	out := make(map[subject][]core.Finding)
	for fp, f := range stored {
		if !seen[fp] && f.Status != core.StatusFixed && run.outdated(seenBy[fp]) && run.decides(f, seenBy[fp]) {
			out[subjectOf(f)] = append(out[subjectOf(f)], f)
		}
	}
	return out
}

// mergeOrder has the status that wins last: a finding is only accepted when all of its predecessors were.
var mergeOrder = []core.FindingStatus{core.StatusAllowlisted, core.StatusAccepted, core.StatusNew, core.StatusRegressed, core.StatusNotified, core.StatusTicketed}

// merged returns what their successor takes over from old: status, ticket, dates, and how bad it was.
func merged(old []core.Finding) core.Finding {
	f := slices.MaxFunc(old, func(a, b core.Finding) int {
		return cmp.Or(slices.Index(mergeOrder, a.Status)-slices.Index(mergeOrder, b.Status), strings.Compare(a.Fingerprint, b.Fingerprint))
	})
	f.AIExplanation = "" // of what the other version saw
	for _, o := range old {
		if o.FirstSeenAt.Before(f.FirstSeenAt) {
			f.FirstSeenAt = o.FirstSeenAt
		}
		if o.ExpiresAt != nil && (f.ExpiresAt == nil || o.ExpiresAt.Before(*f.ExpiresAt)) {
			f.ExpiresAt = o.ExpiresAt
		}
		if o.Severity.Weight() > f.Severity.Weight() {
			f.Severity = o.Severity
		}
		if o.IsKEV() {
			f.Vuln = o.Vuln
		}
	}
	return f
}

// worse reports whether a finding got worse since it was accepted as was.
func worse(f, was core.Finding) bool {
	return f.Severity.Weight() > was.Severity.Weight() || f.IsKEV() && !was.IsKEV()
}

// anotherHole reports whether something new is known about the holes in a program, which stay one finding until its update.
// A finding that only changes with what the audit could read is not news.
func anotherHole(f, was core.Finding) bool {
	return f.Vuln != nil && was.Vuln != nil && (f.Vuln.ID != was.Vuln.ID || f.Vuln.CVE != was.Vuln.CVE || f.Vuln.KEV != was.Vuln.KEV || f.Vuln.CVSS != was.Vuln.CVSS)
}

// fixCame reports whether there is an update now for a hole that had none.
func fixCame(f, was core.Finding) bool {
	holes, open := texts(f.Evidence["holes"]), texts(f.Evidence["open_holes"])
	return slices.ContainsFunc(texts(was.Evidence["open_holes"]), func(id string) bool { return slices.Contains(holes, id) && !slices.Contains(open, id) })
}

// texts reads a list from evidence, which can come from the database.
func texts(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		var out []string
		for _, x := range list {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Uncovered returns the targets of the last SetUncovered: their facts are of servers that no source reads any more.
func (s *Store) Uncovered(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT target_id FROM uncovered_targets`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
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
