package chatops

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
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
	// Done and Left count the requests of an attack that the decision settled, and those that still wait.
	Done, Left int
}

// handleEnforcementAction authorizes the Slack user, records the decision in the ledger, and runs the callback.
func (s *SlackApp) handleEnforcementAction(ctx context.Context, actionID, value, userID, channelID string) (string, error) {
	l := wording.Of(s.Language)
	id := strings.TrimSpace(value)
	if !core.IsEnforcementID(id) {
		return l.Say("badAction", nil), errors.New("chatops(slack): invalid enforcement action ID")
	}
	mutation, cb, verb := MutationApproveEnforcement, s.Callbacks.ApproveEnforcement, "approved"
	if actionID == notifiers.SlackActionEnforceDeny {
		mutation, cb, verb = MutationRejectEnforcement, s.Callbacks.RejectEnforcement, "denied"
	}
	if err := s.Authorizer.AuthorizeMutation("slack", userID, mutation, id, map[string]string{"action_id": actionID}); err != nil {
		return l.Say("notApprover", nil), err
	}
	if cb == nil {
		return l.Say("noDecisions", nil), errors.New("chatops(slack): enforcement callback nil")
	}
	res, err := cb(ctx, EnforcementDecisionRequest{ActionID: id, ApproverID: userID, ChannelID: channelID})
	if err != nil {
		return wording.Join(l.Say(verb, nil), l.Say("notApplied", nil), id), err
	}
	return wording.Join(l.Say(verb, nil), firstNonEmpty(res.ActionID, id), decisionOutcome(l, id, res)), nil
}

// decisionOutcome says what came of a decision.
func decisionOutcome(l wording.Lang, id string, res EnforcementDecisionResult) string {
	if core.IsAttackID(id) {
		n, until := "nDenied", ""
		if res.Status == string(core.EnforcementActive) {
			n = "nBlocked"
		}
		parts := []string{l.Say(n, wording.Vars{"n": res.Done})}
		if res.Left > 0 {
			parts = append(parts, l.Say("nWaiting", wording.Vars{"n": res.Left}))
		}
		if res.ExpiresAt != nil {
			until = l.Say("holdsUntil", wording.Vars{"time": decisionTime(*res.ExpiresAt)})
		}
		return wording.Join(l.List(parts), until)
	}
	status := l.Say("st:"+firstNonEmpty(res.Status, "done"), nil)
	if status == "" {
		status = res.Status
	}
	if res.ExpiresAt != nil && res.Status == string(core.EnforcementActive) {
		return wording.Join(status, l.Say("endsAt", wording.Vars{"time": decisionTime(*res.ExpiresAt)}))
	}
	return status
}

func decisionTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
