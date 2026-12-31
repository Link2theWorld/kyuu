package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// cloudflareEdgeMigrationVersion is outside the sequential range, like recordMigrationVersion.
const cloudflareEdgeMigrationVersion = 1050

const (
	maxEdgeKeysPerHour = 64
	edgeSeenRetain     = 48 * time.Hour // KYUU asks for the last 24 hours at most
)

func init() {
	migrations = append(migrations, migration{
		version: cloudflareEdgeMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS cloudflare_zones (
	zone_id      TEXT PRIMARY KEY,
	zone_name    TEXT NOT NULL DEFAULT '',
	plan         TEXT NOT NULL DEFAULT '',
	last_read_at TEXT NOT NULL DEFAULT '',
	last_error   TEXT NOT NULL DEFAULT '',
	last_why     TEXT NOT NULL DEFAULT '',
	updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloudflare_edge_hours (
	zone_id         TEXT NOT NULL,
	hour_utc        TEXT NOT NULL,
	stopped         INTEGER NOT NULL DEFAULT 0,
	blocked         INTEGER NOT NULL DEFAULT 0,
	challenged      INTEGER NOT NULL DEFAULT 0,
	logged          INTEGER NOT NULL DEFAULT 0,
	capped          INTEGER NOT NULL DEFAULT 0,
	actions_json    TEXT NOT NULL DEFAULT '{}',
	countries_json  TEXT NOT NULL DEFAULT '{}',
	paths_json      TEXT NOT NULL DEFAULT '{}',
	sources_json    TEXT NOT NULL DEFAULT '{}',
	rules_json      TEXT NOT NULL DEFAULT '{}',
	cf_sources_json TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (zone_id, hour_utc)
);
CREATE INDEX IF NOT EXISTS idx_cf_edge_hours_hour ON cloudflare_edge_hours(hour_utc);

CREATE TABLE IF NOT EXISTS cloudflare_edge_seen (
	zone_id   TEXT NOT NULL,
	event_key TEXT NOT NULL,
	event_at  TEXT NOT NULL,
	PRIMARY KEY (zone_id, event_key)
);
CREATE INDEX IF NOT EXISTS idx_cf_edge_seen_at ON cloudflare_edge_seen(event_at);
`,
	})
}

// CloudflareZoneStatus records the latest metadata and read state of one Cloudflare zone.
type CloudflareZoneStatus struct {
	ZoneID     string
	ZoneName   string
	Plan       string
	LastReadAt time.Time
	LastError  string
	LastWhy    string
	Since      time.Time // start of the records that are still kept; of a batch, the start of the time it covers
	UpdatedAt  time.Time
}

// CloudflareEdgeEvent is one sanitized security event to fold into hourly aggregates.
type CloudflareEdgeEvent struct {
	RayID    string
	ClientIP string
	Country  string
	At       time.Time
	Action   string
	Bucket   string // "blocked", "challenged", "logged", or ""
	Source   string
	Path     string
	RuleID   string
}

// CloudflareCount is one key/count pair in an aggregate ranking.
type CloudflareCount struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// CloudflareEdgeSummary holds aggregated Cloudflare security events for a zone over a window.
// Sources holds client IP addresses for redacted agent tools only; never expose them directly on console pages.
type CloudflareEdgeSummary struct {
	Stopped    int
	Blocked    int
	Challenged int
	Logged     int
	Capped     bool
	Hours      []int // 24 hourly stopped counts ending at until's hour
	Days       []int // 7 daily stopped counts ending at until's UTC day
	Countries  []CloudflareCount
	Paths      []CloudflareCount
	Sources    []CloudflareCount
	Actions    map[string]int
	Rules      []CloudflareCount
	CFSources  map[string]int
}

type edgeHourDelta struct {
	stopped    int
	blocked    int
	challenged int
	logged     int
	capped     bool
	actions    map[string]int
	countries  map[string]int
	paths      map[string]int
	sources    map[string]int
	rules      map[string]int
	cfSources  map[string]int
}

func newEdgeHourDelta() *edgeHourDelta {
	return &edgeHourDelta{
		actions:   make(map[string]int),
		countries: make(map[string]int),
		paths:     make(map[string]int),
		sources:   make(map[string]int),
		rules:     make(map[string]int),
		cfSources: make(map[string]int),
	}
}

// RecordCloudflareEdgeBatch deduplicates events against cloudflare_edge_seen, folds new events into
// hourly aggregates in cloudflare_edge_hours, and records a successful read on cloudflare_zones.
func (s *Store) RecordCloudflareEdgeBatch(ctx context.Context, zone CloudflareZoneStatus, events []CloudflareEdgeEvent, capped bool, readAt time.Time) error {
	zoneID := strings.TrimSpace(zone.ZoneID)
	if zoneID == "" {
		return errors.New("store: cloudflare zone_id is required")
	}
	if readAt.IsZero() {
		readAt = time.Now().UTC()
	} else {
		readAt = readAt.UTC()
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	deltas := make(map[string]*edgeHourDelta)
	getDelta := func(hour time.Time) *edgeHourDelta {
		key := formatTime(hour.UTC().Truncate(time.Hour))
		d := deltas[key]
		if d == nil {
			d = newEdgeHourDelta()
			deltas[key] = d
		}
		return d
	}

	// An hour that was read without events is not one that nobody read.
	getDelta(readAt)
	if !zone.Since.IsZero() {
		getDelta(zone.Since)
	}
	for _, ev := range events {
		if ev.At.IsZero() {
			continue
		}
		at := ev.At.UTC()
		eventKey := core.ComputeFingerprint(zoneID, ev.ClientIP, strings.Join([]string{
			at.Format(time.RFC3339Nano), ev.RayID, ev.Action, ev.Source, ev.RuleID, ev.Path,
		}, "/"))[:24]
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO cloudflare_edge_seen (zone_id, event_key, event_at) VALUES (?, ?, ?)`,
			zoneID, eventKey, formatTime(at))
		if err != nil {
			return fmt.Errorf("store: record cloudflare seen: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		d := getDelta(at)
		switch ev.Bucket {
		case "blocked":
			d.blocked++
			d.stopped++
		case "challenged":
			d.challenged++
			d.stopped++
		case "logged":
			d.logged++
		}
		if a := core.SanitizeUntrustedText(strings.TrimSpace(ev.Action), 40); a != "" {
			d.actions[a]++
		}
		if ev.Bucket == "" { // let through, so neither the visitor nor the page is under attack
			continue
		}
		if cc := strings.ToUpper(strings.TrimSpace(ev.Country)); len(cc) == 2 {
			d.countries[cc]++
		}
		if p := core.SanitizeUntrustedText(strings.TrimSpace(ev.Path), 160); p != "" {
			d.paths[p]++
		}
		if ip := strings.TrimSpace(ev.ClientIP); ip != "" {
			d.sources[ip]++
		}
		if r := core.SanitizeUntrustedText(strings.TrimSpace(ev.RuleID), 64); r != "" {
			d.rules[r]++
		}
		if src := core.SanitizeUntrustedText(strings.TrimSpace(ev.Source), 40); src != "" {
			d.cfSources[src]++
		}
	}

	if capped {
		getDelta(readAt).capped = true
		for _, d := range deltas {
			d.capped = true
		}
	}

	for hourKey, delta := range deltas {
		if err := mergeEdgeHourTx(ctx, tx, zoneID, hourKey, delta); err != nil {
			return err
		}
	}

	nowStr := formatTime(readAt)
	name := core.SanitizeUntrustedText(strings.TrimSpace(zone.ZoneName), 128)
	plan := core.SanitizeUntrustedText(strings.TrimSpace(zone.Plan), 48)
	_, err = tx.ExecContext(ctx, `
INSERT INTO cloudflare_zones (zone_id, zone_name, plan, last_read_at, last_error, last_why, updated_at)
VALUES (?, ?, ?, ?, '', '', ?)
ON CONFLICT(zone_id) DO UPDATE SET
	zone_name    = CASE WHEN excluded.zone_name != '' THEN excluded.zone_name ELSE cloudflare_zones.zone_name END,
	plan         = CASE WHEN excluded.plan != '' THEN excluded.plan ELSE cloudflare_zones.plan END,
	last_read_at = excluded.last_read_at,
	last_error   = '',
	last_why     = '',
	updated_at   = excluded.updated_at
`, zoneID, name, plan, nowStr, nowStr)
	if err != nil {
		return fmt.Errorf("store: upsert cloudflare zone: %w", err)
	}

	seenCutoff := formatTime(readAt.Add(-edgeSeenRetain))
	if _, err := tx.ExecContext(ctx, `DELETE FROM cloudflare_edge_seen WHERE event_at < ?`, seenCutoff); err != nil {
		return fmt.Errorf("store: prune cloudflare seen: %w", err)
	}
	return tx.Commit()
}

// RecordCloudflareZoneError records why a zone could not be read while preserving prior aggregates and last_read_at.
func (s *Store) RecordCloudflareZoneError(ctx context.Context, zone CloudflareZoneStatus, why, errText string, at time.Time) error {
	zoneID := strings.TrimSpace(zone.ZoneID)
	if zoneID == "" {
		return errors.New("store: cloudflare zone_id is required")
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	nowStr := formatTime(at)
	name := core.SanitizeUntrustedText(strings.TrimSpace(zone.ZoneName), 128)
	plan := core.SanitizeUntrustedText(strings.TrimSpace(zone.Plan), 48)
	why = core.SanitizeUntrustedText(strings.TrimSpace(why), 32)
	errText = core.SanitizeUntrustedText(strings.TrimSpace(errText), 200)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO cloudflare_zones (zone_id, zone_name, plan, last_read_at, last_error, last_why, updated_at)
VALUES (?, ?, ?, '', ?, ?, ?)
ON CONFLICT(zone_id) DO UPDATE SET
	zone_name  = CASE WHEN excluded.zone_name != '' THEN excluded.zone_name ELSE cloudflare_zones.zone_name END,
	plan       = CASE WHEN excluded.plan != '' THEN excluded.plan ELSE cloudflare_zones.plan END,
	last_error = excluded.last_error,
	last_why   = excluded.last_why,
	updated_at = excluded.updated_at
`, zoneID, name, plan, errText, why, nowStr)
	if err != nil {
		return fmt.Errorf("store: record cloudflare zone error: %w", err)
	}
	return nil
}

// ListCloudflareZones returns all stored Cloudflare zones sorted by name then zone ID.
func (s *Store) ListCloudflareZones(ctx context.Context) ([]CloudflareZoneStatus, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT zone_id, zone_name, plan, last_read_at, last_error, last_why, updated_at,
       COALESCE((SELECT MIN(hour_utc) FROM cloudflare_edge_hours h WHERE h.zone_id = z.zone_id), '')
FROM cloudflare_zones z
ORDER BY zone_name ASC, zone_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CloudflareZoneStatus
	for rows.Next() {
		var (
			z                             CloudflareZoneStatus
			lastReadRaw, updRaw, sinceRaw string
		)
		if err := rows.Scan(&z.ZoneID, &z.ZoneName, &z.Plan, &lastReadRaw, &z.LastError, &z.LastWhy, &updRaw, &sinceRaw); err != nil {
			return nil, err
		}
		z.LastReadAt, _ = parseTime(lastReadRaw)
		z.UpdatedAt, _ = parseTime(updRaw)
		z.Since, _ = parseTime(sinceRaw)
		out = append(out, z)
	}
	return out, rows.Err()
}

// CloudflareEdgeSummary aggregates stored hourly buckets for zoneID over [since, until].
func (s *Store) CloudflareEdgeSummary(ctx context.Context, zoneID string, since, until time.Time) (CloudflareEdgeSummary, error) {
	if until.IsZero() {
		until = time.Now().UTC()
	} else {
		until = until.UTC()
	}
	if since.IsZero() {
		since = until.Add(-24 * time.Hour)
	} else {
		since = since.UTC()
	}
	sinceHour := since.Truncate(time.Hour)
	untilHour := until.Truncate(time.Hour)

	sum := CloudflareEdgeSummary{
		Hours:     make([]int, 24),
		Days:      make([]int, 7),
		Actions:   make(map[string]int),
		CFSources: make(map[string]int),
	}
	countries := make(map[string]int)
	paths := make(map[string]int)
	sources := make(map[string]int)
	rules := make(map[string]int)

	rows, err := s.db.QueryContext(ctx, `
SELECT hour_utc, stopped, blocked, challenged, logged, capped,
       actions_json, countries_json, paths_json, sources_json, rules_json, cf_sources_json
FROM cloudflare_edge_hours
WHERE zone_id = ? AND hour_utc >= ? AND hour_utc <= ?
ORDER BY hour_utc ASC`, strings.TrimSpace(zoneID), formatTime(sinceHour), formatTime(untilHour))
	if err != nil {
		return sum, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			hourRaw                                                         string
			stopped, blocked, challenged, logged, cappedInt                 int
			actionsRaw, countriesRaw, pathsRaw, sourcesRaw, rulesRaw, cfRaw string
		)
		if err := rows.Scan(&hourRaw, &stopped, &blocked, &challenged, &logged, &cappedInt,
			&actionsRaw, &countriesRaw, &pathsRaw, &sourcesRaw, &rulesRaw, &cfRaw); err != nil {
			return sum, err
		}
		hour, err := parseTime(hourRaw)
		if err != nil {
			continue
		}
		sum.Stopped += stopped
		sum.Blocked += blocked
		sum.Challenged += challenged
		sum.Logged += logged
		if cappedInt != 0 {
			sum.Capped = true
		}
		ageHours := int(untilHour.Sub(hour) / time.Hour)
		if ageHours >= 0 && ageHours < 24 {
			sum.Hours[23-ageHours] += stopped
		}
		ageDays := ageHours / 24
		if ageHours >= 0 && ageDays < 7 {
			sum.Days[6-ageDays] += stopped
		}
		addCountMap(sum.Actions, decodeCountMap(actionsRaw))
		addCountMap(countries, decodeCountMap(countriesRaw))
		addCountMap(paths, decodeCountMap(pathsRaw))
		addCountMap(sources, decodeCountMap(sourcesRaw))
		addCountMap(rules, decodeCountMap(rulesRaw))
		addCountMap(sum.CFSources, decodeCountMap(cfRaw))
	}
	if err := rows.Err(); err != nil {
		return sum, err
	}

	sum.Countries = rankCounts(countries, 16)
	sum.Paths = rankCounts(paths, 16)
	sum.Sources = rankCounts(sources, 16)
	sum.Rules = rankCounts(rules, 16)
	return sum, nil
}

// ClearCloudflareEdge deletes all stored Cloudflare zone status and aggregate rows.
func (s *Store) ClearCloudflareEdge(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM cloudflare_zones`,
		`DELETE FROM cloudflare_edge_hours`,
		`DELETE FROM cloudflare_edge_seen`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func mergeEdgeHourTx(ctx context.Context, tx *sql.Tx, zoneID, hourKey string, delta *edgeHourDelta) error {
	var (
		stopped, blocked, challenged, logged, cappedInt                 int
		actionsRaw, countriesRaw, pathsRaw, sourcesRaw, rulesRaw, cfRaw string
	)
	err := tx.QueryRowContext(ctx, `
SELECT stopped, blocked, challenged, logged, capped,
       actions_json, countries_json, paths_json, sources_json, rules_json, cf_sources_json
FROM cloudflare_edge_hours
WHERE zone_id = ? AND hour_utc = ?`, zoneID, hourKey).Scan(
		&stopped, &blocked, &challenged, &logged, &cappedInt,
		&actionsRaw, &countriesRaw, &pathsRaw, &sourcesRaw, &rulesRaw, &cfRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: load cloudflare hour: %w", err)
	}
	actions := decodeCountMap(actionsRaw)
	countries := decodeCountMap(countriesRaw)
	paths := decodeCountMap(pathsRaw)
	sources := decodeCountMap(sourcesRaw)
	rules := decodeCountMap(rulesRaw)
	cfSources := decodeCountMap(cfRaw)

	stopped += delta.stopped
	blocked += delta.blocked
	challenged += delta.challenged
	logged += delta.logged
	if delta.capped {
		cappedInt = 1
	}
	addCountMap(actions, delta.actions)
	addCountMap(countries, delta.countries)
	addCountMap(paths, delta.paths)
	addCountMap(sources, delta.sources)
	addCountMap(rules, delta.rules)
	addCountMap(cfSources, delta.cfSources)

	_, err = tx.ExecContext(ctx, `
INSERT INTO cloudflare_edge_hours (
	zone_id, hour_utc, stopped, blocked, challenged, logged, capped,
	actions_json, countries_json, paths_json, sources_json, rules_json, cf_sources_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(zone_id, hour_utc) DO UPDATE SET
	stopped         = excluded.stopped,
	blocked         = excluded.blocked,
	challenged      = excluded.challenged,
	logged          = excluded.logged,
	capped          = excluded.capped,
	actions_json    = excluded.actions_json,
	countries_json  = excluded.countries_json,
	paths_json      = excluded.paths_json,
	sources_json    = excluded.sources_json,
	rules_json      = excluded.rules_json,
	cf_sources_json = excluded.cf_sources_json
`, zoneID, hourKey, stopped, blocked, challenged, logged, cappedInt,
		encodeCountMap(actions, maxEdgeKeysPerHour),
		encodeCountMap(countries, maxEdgeKeysPerHour),
		encodeCountMap(paths, maxEdgeKeysPerHour),
		encodeCountMap(sources, maxEdgeKeysPerHour),
		encodeCountMap(rules, maxEdgeKeysPerHour),
		encodeCountMap(cfSources, maxEdgeKeysPerHour))
	if err != nil {
		return fmt.Errorf("store: upsert cloudflare hour: %w", err)
	}
	return nil
}

func decodeCountMap(raw string) map[string]int {
	out := make(map[string]int)
	if raw == "" || raw == "{}" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func addCountMap(dst, src map[string]int) {
	for k, v := range src {
		if k != "" && v > 0 {
			dst[k] += v
		}
	}
}

func encodeCountMap(m map[string]int, capKeys int) string {
	if len(m) == 0 {
		return "{}"
	}
	if len(m) > capKeys {
		ranked := rankCounts(m, capKeys)
		trimmed := make(map[string]int, len(ranked))
		for _, item := range ranked {
			trimmed[item.Key] = item.Count
		}
		m = trimmed
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func rankCounts(m map[string]int, limit int) []CloudflareCount {
	if len(m) == 0 {
		return nil
	}
	out := make([]CloudflareCount, 0, len(m))
	for k, v := range m {
		if k != "" && v > 0 {
			out = append(out, CloudflareCount{Key: k, Count: v})
		}
	}
	slices.SortFunc(out, func(a, b CloudflareCount) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		return cmp.Compare(a.Key, b.Key)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
