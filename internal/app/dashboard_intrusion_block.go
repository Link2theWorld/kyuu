package app

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// addressBlocker returns the check behind DefenseRuntimeSnapshot.BlockOf.
func (c *dashboardConsoleController) addressBlocker(ctx context.Context, mode containment.Mode, owners []core.Owner) func(core.IntrusionAlert) dashboard.AddressBlock {
	rt := c.cfg.EnforceRT
	facts := sync.OnceValue(func() containment.CandidateContext {
		if rt == nil {
			return containment.CandidateContext{}
		}
		return rt.candidateContext(ctx)
	})
	return func(alert core.IntrusionAlert) dashboard.AddressBlock {
		if alert.Event.Headers[core.LoginFromServerHeader] != "" { // the address of a server that the owner has
			return dashboard.AddressBlock{Code: dashboard.CodeRefused, Keep: dashboard.KeepOwner}
		}
		cand, ok := containment.CandidateFromIntrusion(alert, facts())
		if !ok || c.cfg.Enforcer == nil {
			return dashboard.AddressBlock{Code: dashboard.CodeNoChannel, Keep: dashboard.KeepProtected}
		}
		out := dashboard.AddressBlock{Keep: keepsAddress(c.cfg.Enforcer, cand, owners)}
		switch {
		case out.Keep == dashboard.KeepProtected:
			out.Code = dashboard.CodeRefused
		case rt == nil || rt.enforcer == nil:
			out.Code = dashboard.CodeNoRuntime
		default:
			out.Code = missingChannelOf(ctx, rt, cand, func() map[string]bool { return facts().NoHostFirewall })
			if out.Code == "" && mode != containment.ModeAuto && mode != containment.ModeApproveOnly {
				out.Code = dashboard.CodePaused
			}
		}
		return out
	}
}

// keepsAddress says why a block of the source of cand would keep out more than an attacker, or returns "".
func keepsAddress(e *containment.Enforcer, cand containment.Candidate, owners []core.Owner) string {
	if d := e.Classify(cand); d.Verdict == containment.VerdictDeny {
		return dashboard.KeepProtected
	} else if d.Reason == string(core.AskSharedRange) {
		return dashboard.KeepShared
	}
	src, _ := cand.SourcePrefix()
	keep := ""
	for _, o := range owners {
		if at, err := core.ParseAddrOrPrefix(o.Address); err != nil || o.Removed || o.Guess() || !at.Overlaps(src) {
			continue
		}
		if o.How != core.SeenVisitors {
			return dashboard.KeepOwner
		}
		keep = dashboard.KeepShared
	}
	return keep
}

// BlockIntrusion makes a request to block the address of an intrusion. It waits for a yes in every mode: the card of the
// request is where the page says whose address it is.
func (c *dashboardChat) BlockIntrusion(ctx context.Context, id, actor string) error {
	home, err := c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	x, ok := intrusionByID(home, id)
	if !ok {
		return fmt.Errorf("%w: unknown intrusion", dashboard.ErrChatNotFound)
	}
	rt := c.cfg.EnforceRT
	switch {
	case x.NoBlock != "":
		return &dashboard.CodedError{Code: x.NoBlock, Err: errors.New("KYUU cannot block this address")}
	case rt == nil || rt.enforcer == nil || c.cfg.Ledger == nil:
		return errNoEnforcementRuntime
	}
	alerts, _, err := c.decoyUses(ctx, []dashboard.HomeIntrusion{x})
	if err != nil {
		return err
	}
	if len(alerts) == 0 {
		return fmt.Errorf("%w: unknown intrusion", dashboard.ErrChatNotFound)
	}
	verified, err := c.cfg.Store.VerifiedTrapEvents(ctx)
	if err != nil {
		return err
	}
	// The store leaves this out, and the request would call the address unverified.
	alerts[0].Event.SourceVerified = verified[alerts[0].Event.ID]
	cand, ok := containment.CandidateFromIntrusion(alerts[0], rt.candidateContext(ctx)) // the latest use
	if !ok {
		return &dashboard.CodedError{Code: dashboard.CodeNoChannel, Err: errors.New("nothing can block this address")}
	}
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	open, err := rt.enforcer.List(ctx, core.EnforcementFilter{
		Key: cand.Key, Statuses: []core.EnforcementStatus{core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive}, Limit: 1,
	})
	if err != nil || len(open) > 0 {
		return err
	}
	ctrl, err := containment.NewHotDeployController(containment.HotDeployConfig{
		Mode: containment.ModeApproveOnly, Enforcer: rt.enforcer, Ledger: c.cfg.Ledger, Actor: actor,
		Clock: c.cfg.Global.nowUTC, DefaultTTL: rt.defaultTTL,
		AllowFirewallHotDeploy: true, // auto_defense.allow_firewall_hot_deploy is about KYUU waking up by itself
	})
	if err != nil {
		return err
	}
	res, err := ctrl.HotDeployFirewallRule(ctx, containment.FirewallHotDeployRequest{
		TargetID: cand.TargetID, Kind: cand.Kind, Source: cand.Block.Source, Edge: cand.Block.Edge,
		Confirmed: cand.Confirmed, Severity: cand.Severity, Deed: cand.Deed, Reason: cand.Summary, Actor: actor,
		ModeOverride: containment.ModeApproveOnly,
	})
	switch {
	case err != nil:
		return codedEnforcementError(err)
	case res.Status == "refused":
		return &dashboard.CodedError{Code: dashboard.CodeRefused, Err: errors.New(res.RefusalReason)}
	case res.Status != "queued_approval":
		return &dashboard.CodedError{Code: dashboard.CodePaused, Err: errors.New(res.Summary)}
	}
	return nil
}
