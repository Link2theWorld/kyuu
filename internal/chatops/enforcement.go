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
	Platform   string // "slack" or "discord"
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
	Why        string // with an error, one of the reasons under "why:" in the texts of messages, or empty
}

// EnforcementDecision is what became of a request.
type EnforcementDecision struct {
	Over      bool   // nothing waits for an answer any more
	Status    string // empty where nobody answered an attack
	Actor     string
	ExpiresAt *time.Time
}

// ErrAlreadyHandled means that a button belongs to a request that waits for no answer any more.
var ErrAlreadyHandled = errors.New("chatops: the request is handled already")

// decide authorizes the user, records the decision in the ledger, and runs the callback.
func (a actions) decide(ctx context.Context, p press) (string, error) {
	l := a.lang
	id := strings.TrimSpace(p.value)
	if !core.IsEnforcementID(id) {
		return l.Say("badAction", nil), a.err("invalid enforcement action ID")
	}
	mutation, cb, verb := MutationApproveEnforcement, a.callbacks.ApproveEnforcement, "approved"
	if p.actionID == notifiers.ActionEnforceDeny {
		mutation, cb, verb = MutationRejectEnforcement, a.callbacks.RejectEnforcement, "denied"
	}
	if err := a.authorizer.AuthorizeMutation(a.platform, p.userID, mutation, id, map[string]string{"action_id": p.actionID}); err != nil {
		return l.Say("notApprover", nil), err
	}
	if cb == nil {
		return l.Say("noDecisions", nil), a.err("enforcement callback nil")
	}
	// In Slack the buttons stay, and Deny ends the answer to an attack.
	if !core.IsAttackID(id) || a.platform != "slack" {
		if d, err := a.decision(ctx, id); err == nil && d.Over {
			return handledText(l, id, d), ErrAlreadyHandled
		}
	}
	res, err := cb(ctx, EnforcementDecisionRequest{Platform: a.platform, ActionID: id, ApproverID: p.userID, ChannelID: p.channelID})
	if err != nil {
		return wording.Join(l.Say(verb, nil), l.Say("notApplied", nil), id, l.Say("why:"+res.Why, nil)), err
	}
	return wording.Join(l.Say(verb, nil), firstNonEmpty(res.ActionID, id), decisionOutcome(l, id, res)), nil
}

func (a actions) decision(ctx context.Context, id string) (EnforcementDecision, error) {
	if a.callbacks.EnforcementDecision == nil {
		return EnforcementDecision{}, nil
	}
	return a.callbacks.EnforcementDecision(ctx, id)
}

// handledText says what became of a request before somebody pressed its button.
func handledText(l wording.Lang, id string, d EnforcementDecision) string {
	if d.Status == "" {
		return wording.Join(l.Say("tooOld", nil), id)
	}
	what := decisionStatus(l, d.Status, d.ExpiresAt)
	if core.IsAttackID(id) {
		what = l.Say("denied", nil)
		if d.Status == string(core.EnforcementActive) {
			what = l.Say("approved", nil)
		}
	}
	by := ""
	if d.Actor != "" {
		by = l.Say("by", wording.Vars{"who": d.Actor})
	}
	return wording.Join(l.Say("handled", nil), id, what, by)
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
	return decisionStatus(l, firstNonEmpty(res.Status, "done"), res.ExpiresAt)
}

func decisionStatus(l wording.Lang, status string, expires *time.Time) string {
	text := firstNonEmpty(l.Say("st:"+status, nil), status)
	if expires != nil && status == string(core.EnforcementActive) {
		return wording.Join(text, l.Say("endsAt", wording.Vars{"time": decisionTime(*expires)}))
	}
	return text
}

func decisionTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
