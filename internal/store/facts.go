package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func normalizeFact(f core.Fact) core.Fact {
	f.Data = core.SanitizeEvidence(f.Data)
	if f.ContentHash == "" {
		f.ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
	}
	if f.ID == "" {
		f.ID = core.ComputeFingerprint(f.Collector+":"+f.TargetID, f.Kind, f.Key)
	}
	if f.CollectedAt.IsZero() {
		f.CollectedAt = time.Now().UTC()
	} else {
		f.CollectedAt = f.CollectedAt.UTC()
	}
	return f
}

// UpsertFact stores a Fact and reports changed=false if an identical content_hash already existed for this fact ID.
func (s *Store) UpsertFact(ctx context.Context, fact core.Fact) (bool, error) {
	changed, err := s.UpsertFacts(ctx, []core.Fact{fact})
	if err != nil {
		return false, err
	}
	return len(changed) > 0, nil
}

// UpsertFacts persists a batch of facts transactionally and returns ONLY the facts that are new or whose content_hash changed.
// Unchanged facts have their updated_at timestamp refreshed so retention pruning knows they remain live, while skipping redundant LLM deltas.
func (s *Store) UpsertFacts(ctx context.Context, facts []core.Fact) ([]core.Fact, error) {
	if len(facts) == 0 {
		return nil, nil
	}
	return s.ReplaceTargetsFacts(ctx, nil, facts)
}

// ReplaceTargetsFacts transactionally upserts facts and prunes obsolete stored facts for every targetID
// listed in replacedTargets that is no longer present in this batch. Targets not in replacedTargets
// (such as failed or uncollected sources in a partial audit) are left untouched. Manual pre-assessed
// Zero Trust law override facts ("zerotrust_law", "zt_law_assessment") and append-only historical
// security event/correlation facts ("cloudflare.security_event", "cloudflare.security_event_correlation")
// are preserved until retention pruning removes them.
func (s *Store) ReplaceTargetsFacts(ctx context.Context, replacedTargets []string, facts []core.Fact) ([]core.Fact, error) {
	if len(facts) == 0 && len(replacedTargets) == 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	liveByTarget := make(map[string]map[string]bool)
	var changed []core.Fact
	for _, rawFact := range facts {
		f := normalizeFact(rawFact)
		if f.TargetID != "" {
			if liveByTarget[f.TargetID] == nil {
				liveByTarget[f.TargetID] = make(map[string]bool)
			}
			liveByTarget[f.TargetID][f.ID] = true
		}
		nowStr := formatTime(f.CollectedAt)

		var existingHash string
		err := tx.QueryRowContext(ctx, `SELECT content_hash FROM facts WHERE id = ?`, f.ID).Scan(&existingHash)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}

		if err == nil && existingHash == f.ContentHash {
			if _, err := tx.ExecContext(ctx, `UPDATE facts SET updated_at = ? WHERE id = ?`, nowStr, f.ID); err != nil {
				return nil, err
			}
			continue
		}

		dataBytes, err := json.Marshal(f.Data)
		if err != nil {
			return nil, err
		}
		if len(dataBytes) == 0 || string(dataBytes) == "null" {
			dataBytes = []byte("{}")
		}

		_, err = tx.ExecContext(ctx, `
INSERT INTO facts (id, collector, target_id, kind, fact_key, data_json, content_hash, collected_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	collector    = excluded.collector,
	target_id    = excluded.target_id,
	kind         = excluded.kind,
	fact_key     = excluded.fact_key,
	data_json    = excluded.data_json,
	content_hash = excluded.content_hash,
	collected_at = excluded.collected_at,
	updated_at   = excluded.updated_at
`, f.ID, f.Collector, f.TargetID, f.Kind, f.Key, string(dataBytes), f.ContentHash, nowStr, nowStr)
		if err != nil {
			return nil, err
		}
		changed = append(changed, f)
	}

	seenTargets := make(map[string]bool, len(replacedTargets))
	for _, targetID := range replacedTargets {
		if targetID == "" || seenTargets[targetID] {
			continue
		}
		seenTargets[targetID] = true

		live := liveByTarget[targetID]
		rows, err := tx.QueryContext(ctx, `SELECT id, kind FROM facts WHERE target_id = ?`, targetID)
		if err != nil {
			return nil, err
		}
		var staleIDs []string
		for rows.Next() {
			var id, kind string
			if err := rows.Scan(&id, &kind); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if isPreservedOnTargetReplace(kind) {
				continue
			}
			if !live[id] {
				staleIDs = append(staleIDs, id)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		for _, staleID := range staleIDs {
			if _, err := tx.ExecContext(ctx, `DELETE FROM facts WHERE id = ?`, staleID); err != nil {
				return nil, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changed, nil
}

// isPreservedOnTargetReplace identifies fact kinds that are append-only historical telemetry or
// manual law overrides and must be governed by retention pruning rather than target snapshot replacement.
func isPreservedOnTargetReplace(kind string) bool {
	switch kind {
	case "zerotrust_law",
		"zt_law_assessment",
		"cloudflare.security_event",
		"cloudflare.security_event_correlation":
		return true
	default:
		return false
	}
}

// HasFactContentHash checks whether a fact with the given content_hash is already stored (for unchanged-fact deduplication).
func (s *Store) HasFactContentHash(ctx context.Context, contentHash string) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM facts WHERE content_hash = ?`, contentHash).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// GetFactByContentHash retrieves the most recently updated fact matching contentHash.
func (s *Store) GetFactByContentHash(ctx context.Context, contentHash string) (*core.Fact, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, collector, target_id, kind, fact_key, data_json, content_hash, collected_at
FROM facts WHERE content_hash = ? ORDER BY updated_at DESC LIMIT 1`, contentHash)
	return scanFactRow(row)
}

// GetFact retrieves a single fact by ID.
func (s *Store) GetFact(ctx context.Context, id string) (*core.Fact, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, collector, target_id, kind, fact_key, data_json, content_hash, collected_at
FROM facts WHERE id = ?`, id)
	return scanFactRow(row)
}

// ListFacts queries facts filtered optionally by targetID and/or kind.
func (s *Store) ListFacts(ctx context.Context, targetID, kind string) ([]core.Fact, error) {
	query := `SELECT id, collector, target_id, kind, fact_key, data_json, content_hash, collected_at FROM facts WHERE 1=1`
	var args []any
	if targetID != "" {
		query += ` AND target_id = ?`
		args = append(args, targetID)
	}
	if kind != "" {
		query += ` AND kind = ?`
		args = append(args, kind)
	}
	query += ` ORDER BY target_id ASC, kind ASC, fact_key ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Fact
	for rows.Next() {
		f, err := scanFactRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func decodeFact(sc rowScanner) (*core.Fact, error) {
	var (
		f            core.Fact
		dataJSON     string
		collectedRaw string
	)
	if err := sc.Scan(&f.ID, &f.Collector, &f.TargetID, &f.Kind, &f.Key, &dataJSON, &f.ContentHash, &collectedRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if dataJSON != "" {
		if err := json.Unmarshal([]byte(dataJSON), &f.Data); err != nil {
			return nil, err
		}
	}
	t, err := parseTime(collectedRaw)
	if err != nil {
		return nil, err
	}
	f.CollectedAt = t
	return &f, nil
}

func scanFactRow(row *sql.Row) (*core.Fact, error)    { return decodeFact(row) }
func scanFactRows(rows *sql.Rows) (*core.Fact, error) { return decodeFact(rows) }
