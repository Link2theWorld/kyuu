package chatops

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

// Slack Block Kit action IDs for enforcement approvals.
const (
	SlackActionEnforceApprove = "kyuu_enforce_approve"
	SlackActionEnforceDeny    = "kyuu_enforce_deny"
)

// ChatOps mutation names for enforcement approvals, recorded in security.Ledger.
const (
	MutationApproveEnforcement = "approve_enforcement"
	MutationRejectEnforcement  = "reject_enforcement"
)

var enforcementActionIDPattern = regexp.MustCompile(`^enf_[0-9a-f]{12}$`)

// EnforcementDecisionRequest is an approver's decision on a pending enforcement action.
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

// BuildInteractiveEnforcementCard renders a pending enforcement notice with Approve and Deny buttons.
// Executed notices carry no buttons.
func BuildInteractiveEnforcementCard(n core.EnforcementNotice, minimal bool) map[string]any {
	ev := core.NotificationEvent{Kind: core.NotifyEnforcement, MinimalDetail: minimal, Enforcement: &n}
	rendered := notifiers.FormatNotification(ev, minimal, notifiers.PlainRiskLabel)
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": notifiers.TruncateRunes(rendered.Title, 150)}},
	}
	if len(rendered.SummaryLines) > 0 {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": strings.Join(rendered.SummaryLines, "\n")},
		})
	}
	for _, f := range rendered.Fields {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*%s*\n%s", f.Name, f.Value)},
		})
	}
	if n.Event == notifiers.EnforcementEventPending && enforcementActionIDPattern.MatchString(n.ActionID) {
		blocks = append(blocks, map[string]any{"type": "actions", "elements": []map[string]any{
			slackButton("Approve", SlackActionEnforceApprove, n.ActionID),
			slackButton("Deny", SlackActionEnforceDeny, n.ActionID),
		}})
	}
	payload := map[string]any{"text": rendered.PlainText}
	if rendered.SlackColor != "" {
		payload["attachments"] = []map[string]any{{"color": rendered.SlackColor, "blocks": blocks}}
	} else {
		payload["blocks"] = blocks
	}
	return payload
}

// handleEnforcementAction authorizes the Slack user, records the decision in the ledger, and runs the callback.
func (s *SlackApp) handleEnforcementAction(ctx context.Context, actionID, value, userID, channelID string) (string, error) {
	id := strings.TrimSpace(value)
	if !enforcementActionIDPattern.MatchString(id) {
		return "Invalid action ID", errors.New("chatops(slack): invalid enforcement action ID")
	}
	mutation, cb, verb := MutationApproveEnforcement, s.Callbacks.ApproveEnforcement, "Approved"
	if actionID == SlackActionEnforceDeny {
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
	if res.ExpiresAt != nil && res.Status == string(core.EnforcementActive) {
		msg += " · expires " + res.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	return msg, nil
}
