package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const edgeEventsBatch = 500

// DropEdgeEvents deletes the single events of Cloudflare that versions before 0.15 kept and that nothing reads. There can be
// a great many, so it deletes a few at a time: a disk that is nearly full has no room for more, and other work goes on.
func (s *Store) DropEdgeEvents(ctx context.Context) error {
	for dropped := false; ; dropped = true {
		res, err := s.db.ExecContext(ctx, `DELETE FROM facts WHERE id IN (SELECT id FROM facts WHERE kind = 'cloudflare.security_event' LIMIT ?)`, edgeEventsBatch)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n < edgeEventsBatch {
			if dropped || n > 0 {
				s.shrink(ctx)
			}
			return err
		}
	}
}

// pruneEnforcementTx deletes what ended before cutoff. The last action of each key stays, and so does what counts against a
// source that comes back.
func pruneEnforcementTx(ctx context.Context, tx *sql.Tx, cutoff, now time.Time) (int64, error) {
	if counts := now.Add(-core.RememberBlocks); counts.Before(cutoff) {
		cutoff = counts
	}
	res, err := tx.ExecContext(ctx, `
DELETE FROM enforcement_actions
WHERE updated_at < ?1 AND (expires_at IS NULL OR expires_at < ?1) AND status IN (?2, ?3, ?4, ?5, ?6, ?7)
AND EXISTS (SELECT 1 FROM enforcement_actions AS newer WHERE newer.action_key = enforcement_actions.action_key
	AND (newer.created_at > enforcement_actions.created_at OR newer.created_at = enforcement_actions.created_at AND newer.id > enforcement_actions.id))`,
		formatTime(cutoff), string(core.EnforcementSimulated), string(core.EnforcementRefused), string(core.EnforcementRejected),
		string(core.EnforcementApprovalExpired), string(core.EnforcementExpired), string(core.EnforcementRolledBack))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
