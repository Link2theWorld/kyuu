package containment

import "github.com/Link2theWorld/kyuu/internal/security"

// writeLedger appends an entry. With a broken chain nothing new is put into effect, since that takes an entry in it. What
// ends something is recorded beside it then, see security.Ledger.AppendRemoval.
func writeLedger(l AuditLedger, action, actor, target string, details map[string]string) (security.LedgerEntry, error) {
	if ends(action, details) {
		return l.AppendRemoval(action, actor, target, details)
	}
	return l.Append(action, actor, target, details)
}

// ends reports whether an entry is about an action that ends or never began, or about KYUU doing less.
func ends(action string, details map[string]string) bool {
	switch action {
	case LedgerEnforcementRolledBack, LedgerEnforcementExpired, LedgerEnforcementRejected, LedgerEnforcementApprovalExpired,
		LedgerEnforcementRefused, LedgerEnforcementFailed, LedgerAttackRejected, LedgerHotDeployRollback, LedgerOwnerAdded, LedgerEnforcementReleased, LedgerFail2banStarted:
		return true
	case LedgerEnforcementDispatched:
		return details["op"] == "rollback" || details["op"] == "off"
	case LedgerEnforcementCorrected:
		return details["op"] == "removed"
	case LedgerEnforcementModeChanged:
		return details["via"] == "off"
	}
	return false
}
