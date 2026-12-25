package chatops

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

// ChatOps mutation names for enforcement approvals, recorded in security.Ledger.
const (
	MutationApproveEnforcement = "approve_enforcement"
	MutationRejectEnforcement  = "reject_enforcement"
)

// EnforcementDecisionRequest is an approver's decision on a pending enforcement action or an attack.
type EnforcementDecisionRequest struct {
	ActionID   string
	ApproverID string
	ChannelID  string
}

// EnforcementDecisionResult summarizes the action after the decision.
type EnforcementDecisionResult struct {
	ActionID  string
	Status    string
	Kind      string
	Subject   string
	ExpiresAt *time.Time
}

// handleEnforcementAction authorizes the Slack user, records the decision in the ledger, and runs the callback.
func (s *SlackApp) handleEnforcementAction(ctx context.Context, actionID, value, userID, channelID string) (string, error) {
	id := strings.TrimSpace(value)
	if !core.IsEnforcementID(id) {
		return "Invalid action ID", errors.New("chatops(slack): invalid enforcement action ID")
	}
	mutation, cb, verb := MutationApproveEnforcement, s.Callbacks.ApproveEnforcement, "Approved"
	if actionID == notifiers.SlackActionEnforceDeny {
		mutation, cb, verb = MutationRejectEnforcement, s.Callbacks.RejectEnforcement, "Denied"
	}
	if err := s.Authorizer.AuthorizeMutation("slack", userID, mutation, id, map[string]string{"action_id": actionID}); err != nil {
		return "Action rejected · user not in approver allowlist", err
	}
	if cb == nil {
		return "Enforcement handler not configured", errors.New("chatops(slack): enforcement callback nil")
	}
	res, err := cb(ctx, EnforcementDecisionRequest{ActionID: id, ApproverID: userID, ChannelID: channelID})
	if err != nil {
		return verb + " · not applied · " + id, err
	}
	msg := fmt.Sprintf("%s · %s · %s", verb, firstNonEmpty(res.ActionID, id), firstNonEmpty(res.Status, "done"))
	switch {
	case res.ExpiresAt == nil:
	case core.IsAttackID(id):
		msg += " · holds for new ones that do the same until " + res.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	case res.Status == string(core.EnforcementActive):
		msg += " · expires " + res.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	return msg, nil
}
