package containment

import (
	"context"
	"slices"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// attacksSite reports whether a source only tried something on a website. Whoever signed in, has the secrets or guesses
// passwords can go on elsewhere on the server, and is blocked there.
func attacksSite(d core.Deed) bool {
	return d == core.DeedExploit || d == core.DeedSecrets || d == core.DeedProbes || d == core.DeedTurns
}

// decoyBackend returns the proxy that can send a client to the decoy site, or "". Behind Cloudflare, that proxy does not see
// the addresses of the clients, and KYUU blocks there.
func (c *HotDeployController) decoyBackend() string {
	if c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled() || !c.cfg.LocalWAF.HasDecoy() || !c.cfg.AllowWAFModify {
		return ""
	}
	return c.cfg.LocalWAF.Backend()
}

// withDecoy makes a rule of KYUU that turns a sure attacker away one that sends it to the decoy site.
func (c *HotDeployController) withDecoy(spec cloudflare.WAFRuleSpec, req WAFRuleDeployRequest) cloudflare.WAFRuleSpec {
	sources := wafSources(spec)
	if spec.Action != cloudflare.WAFActionBlock || spec.RateLimit != nil || spec.Backend != c.decoyBackend() || !req.Confirmed || req.Ask != "" ||
		!attacksSite(req.Deed) || spec.TargetID != "" && !slices.Contains(c.cfg.DecoyTargets, spec.TargetID) || len(sources) == 0 || slices.ContainsFunc(sources, func(s string) bool {
		at, err := core.ParseAddrOrPrefix(s)
		return err != nil || !core.OneClient(at)
	}) {
		return spec
	}
	spec.Action, spec.Name, spec.Predicate = cloudflare.WAFActionDecoy, "", cloudflare.WAFRulePredicate{SourceCIDRs: sources}
	return spec
}

// sendToDecoy takes the place of a block on the firewall, which would keep the client from the decoy site as well. ok is
// false when the block has to be made.
func (c *HotDeployController) sendToDecoy(ctx context.Context, cand Candidate, req FirewallHotDeployRequest, mode Mode, actor string) (FirewallHotDeployResult, bool) {
	backend := c.decoyBackend()
	if backend == "" || cand.Kind != ActionBlockSource || !isKYUUIdentity(actor) || !slices.Contains(c.cfg.DecoyTargets, cand.TargetID) {
		return FirewallHotDeployResult{}, false
	}
	ask := WAFRuleDeployRequest{ModeOverride: mode, Confirmed: cand.Confirmed, Deed: cand.Deed, Ask: cand.Ask, Spec: cloudflare.WAFRuleSpec{
		Backend: backend, TargetID: cand.TargetID, Action: cloudflare.WAFActionBlock, TTL: req.TTL, Reason: req.Reason, AnomalyID: req.AnomalyID, Actor: actor,
		Predicate: cloudflare.WAFRulePredicate{SourceCIDRs: []string{cand.Block.Source}},
	}}
	if c.withDecoy(ask.Spec, ask).Action != cloudflare.WAFActionDecoy {
		return FirewallHotDeployResult{}, false
	}
	res, err := c.DeployWAFRule(ctx, ask)
	if err != nil || res.RefusalReason != "" {
		return FirewallHotDeployResult{}, false
	}
	return FirewallHotDeployResult{
		ActionID: res.ActionID, TargetID: res.TargetID, Kind: string(ActionWAFRule), Subject: cand.Subject(), Backend: res.Backend, Status: res.Status,
		Reused: res.Reused, Validated: res.Validated, RollbackToken: res.RollbackToken, ExpiresAt: res.ExpiresAt, LedgerHash: res.LedgerHash,
		RefusalReason: res.RefusalReason, Summary: res.Summary, Error: res.Error,
	}, true
}
