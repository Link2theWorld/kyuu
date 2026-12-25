package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// SwapEnforcementRecord stores rec only while the stored action still has the status and update time of prev, and
// reports whether it did. Two processes that act on the same state therefore cannot both succeed.
func (s *Store) SwapEnforcementRecord(ctx context.Context, rec, prev core.EnforcementRecord) (bool, error) {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Key) == "" || rec.ID != prev.ID {
		return false, errors.New("store: enforcement record needs id and key")
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	var expires any
	if rec.ExpiresAt != nil {
		expires = formatTime(*rec.ExpiresAt)
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE enforcement_actions
SET action_key = ?, kind = ?, target_id = ?, status = ?, created_at = ?, updated_at = ?, expires_at = ?, data = ?
WHERE id = ? AND status = ? AND updated_at = ?`,
		rec.Key, rec.Kind, rec.TargetID, string(rec.Status), formatTime(rec.CreatedAt), formatTime(rec.UpdatedAt), expires, string(data),
		rec.ID, string(prev.Status), formatTime(prev.UpdatedAt))
	if err != nil {
		return false, fmt.Errorf("store: swap enforcement record: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
