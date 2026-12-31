package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
		cands := containment.CandidatesFromIntrusion(alert, facts())
		if len(cands) == 0 || c.cfg.Enforcer == nil {
			return dashboard.AddressBlock{Code: dashboard.CodeNoChannel, Keep: dashboard.KeepProtected}
		}
		out := dashboard.AddressBlock{Keep: keepsAddress(c.cfg.Enforcer, cands[0], owners)}
		switch {
		case out.Keep == dashboard.KeepProtected:
			out.Code = dashboard.CodeRefused
		case rt == nil || rt.enforcer == nil:
			out.Code = dashboard.CodeNoRuntime
		default:
			for _, cand := range cands {
				why := missingChannelOf(ctx, rt, cand, func() map[string]bool { return facts().NoHostFirewall })
				if why == "" {
					out.Code, out.On = "", append(out.On, cand.TargetID)
				} else if len(out.On) == 0 {
					out.Code = why
				}
			}
			if out.Code == "" && mode != containment.ModeAuto && mode != containment.ModeApproveOnly {
				out.Code, out.On = dashboard.CodePaused, nil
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

// blocksFor derives the blocks that stored uses of decoys call for. A person decides about them, since they are over.
func (c *dashboardChat) blocksFor(ctx context.Context, alerts []core.IntrusionAlert) ([]containment.Candidate, error) {
	verified, err := c.cfg.Store.VerifiedTrapEvents(ctx)
	if err != nil {
		return nil, err
	}
	alerts = slices.Clone(alerts)
	for i := range alerts { // The store leaves this out, and the request would call the address unverified.
		alerts[i].Event.SourceVerified = verified[alerts[i].Event.ID]
	}
	cands := c.cfg.EnforceRT.without(ctx, containment.CandidatesFromUses(alerts, c.cfg.EnforceRT.candidateContext(ctx)))
	for i := range cands {
		cands[i].Past = true
	}
	return cands, nil
}

// BlockIntrusion makes a request to block the address of an intrusion, on every server that it is about. It waits for a yes in
// every mode: the card of the request is where the page says whose address it is.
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
	cands, err := c.blocksFor(ctx, alerts)
	if err != nil {
		return err
	}
	if len(cands) == 0 {
		return &dashboard.CodedError{Code: dashboard.CodeNoChannel, Err: errors.New("nothing can block this address")}
	}
	c.blockMu.Lock()
	defer c.blockMu.Unlock()
	ctrl, err := containment.NewHotDeployController(containment.HotDeployConfig{
		Mode: containment.ModeApproveOnly, Enforcer: rt.enforcer, Ledger: c.cfg.Ledger, Actor: actor,
		Clock: c.cfg.Global.nowUTC, DefaultTTL: rt.defaultTTL,
		AllowFirewallHotDeploy: true, // auto_defense.allow_firewall_hot_deploy is about KYUU waking up by itself
	})
	if err != nil {
		return err
	}
	var (
		first error
		asked bool
	)
	for _, cand := range cands {
		if there, err := rt.enforcer.Tie(ctx, cand); err != nil {
			return err
		} else if there {
			continue
		}
		res, err := ctrl.HotDeployFirewallRule(ctx, containment.FirewallHotDeployRequest{
			TargetID: cand.TargetID, Kind: cand.Kind, Source: cand.Block.Source, Edge: cand.Block.Edge,
			Confirmed: cand.Confirmed, Severity: cand.Severity, Deed: cand.Deed, Reason: cand.Summary, Actor: actor,
			ModeOverride: containment.ModeApproveOnly, AnomalyID: cand.SourceRef, Began: cand.Began,
		})
		switch {
		case err != nil:
			err = codedEnforcementError(err)
		case res.Status == "refused":
			err = &dashboard.CodedError{Code: dashboard.CodeRefused, Err: errors.New(res.RefusalReason)}
		case res.Status != "queued_approval":
			err = &dashboard.CodedError{Code: dashboard.CodePaused, Err: errors.New(res.Summary)}
		}
		if err != nil && first == nil {
			first = err
		} else if err == nil {
			asked = true
		}
	}
	if asked {
		return nil // what keeps another server from it stands in the request
	}
	return first
}
