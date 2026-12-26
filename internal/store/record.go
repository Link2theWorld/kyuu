package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// recordMigrationVersion is outside the sequential range, like abuseMigrationVersion.
const recordMigrationVersion = 1040

func init() {
	migrations = append(migrations, migration{
		version: recordMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS record_history (
	id      INTEGER PRIMARY KEY CHECK (id = 1),
	since   TEXT NOT NULL DEFAULT '',
	audited INTEGER NOT NULL DEFAULT 0,
	fixed   INTEGER NOT NULL DEFAULT 0,
	caught  INTEGER NOT NULL DEFAULT 0
);
`,
	})
}

// RecordHistory keeps aggregate record counts and the earliest day for rows removed by retention pruning.
// It stores no hosts or addresses.
type RecordHistory struct {
	Since   time.Time
	Audited bool
	Fixed   int
	Caught  int
}

// RecordHistory returns the totals preserved across retention cleanups.
func (s *Store) RecordHistory(ctx context.Context) (RecordHistory, error) {
	return loadRecordHistory(ctx, s.db)
}

func loadRecordHistory(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (RecordHistory, error) {
	var (
		h       RecordHistory
		since   string
		audited int
	)
	err := q.QueryRowContext(ctx, `SELECT since, audited, fixed, caught FROM record_history WHERE id = 1`).
		Scan(&since, &audited, &h.Fixed, &h.Caught)
	if errors.Is(err, sql.ErrNoRows) {
		return RecordHistory{}, nil
	}
	if err != nil {
		return RecordHistory{}, fmt.Errorf("store: read record history: %w", err)
	}
	h.Audited = audited != 0
	if since != "" {
		if h.Since, err = parseTime(since); err != nil {
			return RecordHistory{}, fmt.Errorf("store: parse record history since: %w", err)
		}
	}
	return h, nil
}

// preserveRecordHistoryTx folds expiring facts, fixed findings and decoy events into record_history
// before PruneRetention deletes them, so record counts and earliest day do not fall on cleanup.
func preserveRecordHistoryTx(ctx context.Context, tx *sql.Tx, cutoffStr string) error {
	h, err := loadRecordHistory(ctx, tx)
	if err != nil {
		return err
	}
	before := h
	earlier := func(t time.Time) {
		if !t.IsZero() && (h.Since.IsZero() || t.Before(h.Since)) {
			h.Since = t.UTC()
		}
	}

	// Facts: keep whether an audit read a host and the earliest time.
	factRows, err := tx.QueryContext(ctx, `SELECT collected_at, data_json FROM facts WHERE updated_at < ? AND kind = 'host.meta'`, cutoffStr)
	if err != nil {
		return err
	}
	for factRows.Next() {
		var collectedRaw, dataJSON string
		if err := factRows.Scan(&collectedRaw, &dataJSON); err != nil {
			_ = factRows.Close()
			return err
		}
		var data map[string]any
		if dataJSON != "" && json.Unmarshal([]byte(dataJSON), &data) == nil {
			if core.HostUnreached(core.Fact{Kind: "host.meta", Data: data}) != "" {
				continue
			}
		}
		h.Audited = true
		if t, err := parseTime(collectedRaw); err == nil {
			earlier(t)
		}
	}
	if err := factRows.Err(); err != nil {
		_ = factRows.Close()
		return err
	}
	if err := factRows.Close(); err != nil {
		return err
	}

	// Fixed findings: exclude live log notices and unconfirmed fixes, matching HomeResponse.Fixed.
	var (
		prunedFixed int
		minFixedRaw string
	)
	err = tx.QueryRowContext(ctx, `
SELECT COUNT(1), COALESCE(MIN(first_seen_at), '')
FROM findings
WHERE status = ? AND last_seen_at < ?
  AND asset_host NOT IN (SELECT target_id FROM uncovered_targets)
  AND rule_id NOT LIKE 'live.%'
  AND rule_id != 'fix.unconfirmed'`, string(core.StatusFixed), cutoffStr).Scan(&prunedFixed, &minFixedRaw)
	if err != nil {
		return err
	}
	if prunedFixed > 0 {
		h.Fixed += prunedFixed
		if t, err := parseTime(minFixedRaw); err == nil {
			earlier(t)
		}
	}

	// Expiring decoy events: count distinct non-owner attackers not also present in kept events.
	if err := preserveCaughtTx(ctx, tx, cutoffStr, &h, earlier); err != nil {
		return err
	}

	if h == before {
		return nil
	}
	auditedInt := 0
	if h.Audited {
		auditedInt = 1
	}
	sinceStr := ""
	if !h.Since.IsZero() {
		sinceStr = formatTime(h.Since)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO record_history (id, since, audited, fixed, caught) VALUES (1, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	since   = excluded.since,
	audited = excluded.audited,
	fixed   = excluded.fixed,
	caught  = excluded.caught`, sinceStr, auditedInt, h.Fixed, h.Caught)
	return err
}

const qualifyingTrapEventsFilter = `
self_test = 0 AND public_scanner = 0
AND ((tier = 'internal' AND kind = 'intrusion') OR (tier = 'external' AND kind = 'recon'))`

func preserveCaughtTx(ctx context.Context, tx *sql.Tx, cutoffStr string, h *RecordHistory, earlier func(time.Time)) error {
	// Load expiring events first so cleanups with no expiring decoy hits skip extra queries.
	oldRows, err := tx.QueryContext(ctx, `SELECT source_ip, triggered_at FROM trap_events WHERE triggered_at < ? AND `+qualifyingTrapEventsFilter, cutoffStr)
	if err != nil {
		return err
	}
	type expiringEvent struct {
		source string
		at     time.Time
	}
	var expiring []expiringEvent
	for oldRows.Next() {
		var src, tsRaw string
		if err := oldRows.Scan(&src, &tsRaw); err != nil {
			_ = oldRows.Close()
			return err
		}
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		at, _ := parseTime(tsRaw)
		expiring = append(expiring, expiringEvent{source: src, at: at})
	}
	if err := oldRows.Err(); err != nil {
		_ = oldRows.Close()
		return err
	}
	if err := oldRows.Close(); err != nil {
		return err
	}
	if len(expiring) == 0 {
		return nil
	}

	var owners []netip.Prefix
	ownerRows, err := tx.QueryContext(ctx, `SELECT address FROM enforcement_owners WHERE removed = 0 AND how <> ?`, core.SeenVisitors)
	if err != nil {
		return err
	}
	for ownerRows.Next() {
		var addr string
		if err := ownerRows.Scan(&addr); err != nil {
			_ = ownerRows.Close()
			return err
		}
		if p, err := core.ParseAddrOrPrefix(addr); err == nil {
			owners = append(owners, p)
		}
	}
	if err := ownerRows.Err(); err != nil {
		_ = ownerRows.Close()
		return err
	}
	if err := ownerRows.Close(); err != nil {
		return err
	}

	kept := make(map[string]bool)
	keptRows, err := tx.QueryContext(ctx, `SELECT DISTINCT source_ip FROM trap_events WHERE triggered_at >= ? AND `+qualifyingTrapEventsFilter, cutoffStr)
	if err != nil {
		return err
	}
	for keptRows.Next() {
		var src string
		if err := keptRows.Scan(&src); err != nil {
			_ = keptRows.Close()
			return err
		}
		if src = strings.TrimSpace(src); src != "" {
			kept[core.ClientKey(src)] = true
		}
	}
	if err := keptRows.Err(); err != nil {
		_ = keptRows.Close()
		return err
	}
	if err := keptRows.Close(); err != nil {
		return err
	}

	pruned := make(map[string]bool)
	for _, ev := range expiring {
		if p, err := core.ParseAddrOrPrefix(ev.source); err == nil && slices.ContainsFunc(owners, p.Overlaps) {
			continue
		}
		earlier(ev.at)
		key := core.ClientKey(ev.source)
		if !kept[key] {
			pruned[key] = true
		}
	}
	h.Caught += len(pruned)
	return nil
}
