package app

import (
	"context"
	"errors"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// attachEnforcementCallbacks binds the Approve and Deny buttons of pending enforcement actions in Slack and Discord.
// shared is the serve runtime; when nil, each decision opens its own runtime.
func attachEnforcementCallbacks(rt *chatopsRuntime, g GlobalOptions, cfg *core.Config, vault *security.Vault, ledger *security.Ledger, shared *enforcementRuntime) {
	if rt == nil || cfg == nil {
		return
	}
	with := func(do func(*containment.Enforcer) error) error {
		er := shared
		if er == nil {
			var err error
			if er, err = newEnforcementRuntime(g, cfg, enforcementOptions{Vault: vault, Ledger: ledger}); err != nil {
				return err
			}
			defer er.Close()
		}
		return do(er.enforcer)
	}
	decide := func(ctx context.Context, req chatops.EnforcementDecisionRequest, approve bool) (res chatops.EnforcementDecisionResult, err error) {
		actor := req.Platform + ":" + core.SanitizeUntrustedText(req.ApproverID, 80)
		err = with(func(e *containment.Enforcer) error {
			if core.IsAttackID(req.ActionID) {
				a, finish, err := e.AnswerAttack(ctx, req.ActionID, approve, actor, req.Platform)
				if err != nil {
					return err
				}
				out := finish(ctx)
				res = chatops.EnforcementDecisionResult{
					ActionID: a.ID, Status: string(core.EnforcementRejected), ExpiresAt: &a.Until,
					Done: len(core.SubjectsOf(out.Done)), Left: len(core.SubjectsOf(out.Left)),
				}
				if a.Block {
					res.Status = string(core.EnforcementActive)
				}
				return nil
			}
			answer := e.Reject
			if approve {
				answer = e.Approve
			}
			rec, err := answer(ctx, req.ActionID, actor, req.Platform)
			res = chatops.EnforcementDecisionResult{
				ActionID:  rec.ID,
				Status:    string(rec.Status),
				Kind:      rec.Kind,
				Subject:   rec.Subject,
				ExpiresAt: rec.ExpiresAt,
			}
			return err
		})
		res.Why = notAppliedWhy(err)
		return res, err
	}
	var calls []*chatops.ActionCallbacks
	if rt.slack != nil {
		calls = append(calls, &rt.slack.Callbacks)
	}
	if rt.discord != nil {
		calls = append(calls, &rt.discord.Callbacks)
	}
	for _, c := range calls {
		c.ApproveEnforcement = func(ctx context.Context, req chatops.EnforcementDecisionRequest) (chatops.EnforcementDecisionResult, error) {
			return decide(ctx, req, true)
		}
		c.RejectEnforcement = func(ctx context.Context, req chatops.EnforcementDecisionRequest) (chatops.EnforcementDecisionResult, error) {
			return decide(ctx, req, false)
		}
		c.EnforcementDecision = func(ctx context.Context, id string) (d chatops.EnforcementDecision, err error) {
			err = with(func(e *containment.Enforcer) error {
				found, err := e.StateOf(ctx, id)
				d = chatops.EnforcementDecision{Over: found.Over, Status: string(found.Status), Actor: found.Actor, ExpiresAt: found.ExpiresAt}
				return err
			})
			if errors.Is(err, store.ErrNotFound) {
				return chatops.EnforcementDecision{Over: true}, nil
			}
			return d, err
		}
	}
}

// notAppliedWhy names the reasons that the texts of messages explain.
func notAppliedWhy(err error) string {
	switch {
	case errors.Is(err, containment.ErrEnforcementPaused):
		return "paused"
	case errors.Is(err, containment.ErrEnforcementRefused):
		return "refused"
	case errors.Is(err, containment.ErrEnforcementNoChannel):
		return "channel"
	case errors.Is(err, containment.ErrWAFApproverNotAllowed):
		return "approver"
	}
	return ""
}
