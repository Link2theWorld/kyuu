package store

import (
	"context"
	"database/sql"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// securityEventsMigrationVersion is outside the sequential range, like recordMigrationVersion.
const securityEventsMigrationVersion = 1081

func init() {
	migrations = append(migrations, migration{
		version: securityEventsMigrationVersion,
		// Every event of Cloudflare used to stay for the whole retention, and nothing read them again.
		sql: `DELETE FROM facts WHERE kind = 'cloudflare.security_event';`,
	})
}

// pruneEnforcementTx deletes what ended before cutoff. The last action of each key stays: it says that the address was
// blocked before.
func pruneEnforcementTx(ctx context.Context, tx *sql.Tx, cutoff string) error {
	_, err := tx.ExecContext(ctx, `
DELETE FROM enforcement_actions
WHERE updated_at < ?1 AND status IN (?2, ?3, ?4, ?5, ?6, ?7)
AND EXISTS (SELECT 1 FROM enforcement_actions AS newer WHERE newer.action_key = enforcement_actions.action_key
	AND (newer.created_at > enforcement_actions.created_at OR newer.created_at = enforcement_actions.created_at AND newer.id > enforcement_actions.id))`,
		cutoff, string(core.EnforcementSimulated), string(core.EnforcementRefused), string(core.EnforcementRejected),
		string(core.EnforcementApprovalExpired), string(core.EnforcementExpired), string(core.EnforcementRolledBack))
	return err
}
