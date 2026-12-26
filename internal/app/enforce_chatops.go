package app

import (
	"context"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// attachEnforcementCallbacks binds the Slack Approve and Deny buttons of pending enforcement actions.
// shared is the serve runtime; when nil, each decision opens its own runtime.
func attachEnforcementCallbacks(rt *chatopsRuntime, g GlobalOptions, cfg *core.Config, vault *security.Vault, ledger *security.Ledger, shared *enforcementRuntime) {
	if rt == nil || rt.slack == nil || cfg == nil {
		return
	}
	decide := func(ctx context.Context, req chatops.EnforcementDecisionRequest, approve bool) (chatops.EnforcementDecisionResult, error) {
		er := shared
		if er == nil {
			var err error
			if er, err = newEnforcementRuntime(g, cfg, enforcementOptions{Vault: vault, Ledger: ledger}); err != nil {
				return chatops.EnforcementDecisionResult{}, err
			}
			defer er.Close()
		}
		actor := "slack:" + core.SanitizeUntrustedText(req.ApproverID, 80)
		if core.IsAttackID(req.ActionID) {
			a, finish, err := er.enforcer.AnswerAttack(ctx, req.ActionID, approve, actor, "slack")
			if err != nil {
				return chatops.EnforcementDecisionResult{}, err
			}
			out := finish(ctx)
			res := chatops.EnforcementDecisionResult{
				ActionID: a.ID, Status: string(core.EnforcementRejected), ExpiresAt: &a.Until,
				Done: len(core.SubjectsOf(out.Done)), Left: len(core.SubjectsOf(out.Left)),
			}
			if a.Block {
				res.Status = string(core.EnforcementActive)
			}
			return res, nil
		}
		var rec core.EnforcementRecord
		var err error
		if approve {
			rec, err = er.enforcer.Approve(ctx, req.ActionID, actor, "slack")
		} else {
			rec, err = er.enforcer.Reject(ctx, req.ActionID, actor, "slack")
		}
		return chatops.EnforcementDecisionResult{
			ActionID:  rec.ID,
			Status:    string(rec.Status),
			Kind:      rec.Kind,
			Subject:   rec.Subject,
			ExpiresAt: rec.ExpiresAt,
		}, err
	}
	rt.slack.Callbacks.ApproveEnforcement = func(ctx context.Context, req chatops.EnforcementDecisionRequest) (chatops.EnforcementDecisionResult, error) {
		return decide(ctx, req, true)
	}
	rt.slack.Callbacks.RejectEnforcement = func(ctx context.Context, req chatops.EnforcementDecisionRequest) (chatops.EnforcementDecisionResult, error) {
		return decide(ctx, req, false)
	}
}
