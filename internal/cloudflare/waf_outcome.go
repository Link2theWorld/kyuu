package cloudflare

import (
	"context"
	"errors"
	"net"
	"strings"
)

// WAFWriteError marks a rule write that the API did not confirm. The rule can exist although the call failed, so
// the caller has to look it up before it records an outcome.
type WAFWriteError struct {
	Err error
	// Answered is true when the API sent a complete answer, so a lookup made now is conclusive. After a transport
	// error or a 5xx answer the write can still be in progress.
	Answered bool
}

func (e *WAFWriteError) Error() string { return e.Err.Error() }
func (e *WAFWriteError) Unwrap() error { return e.Err }

func unconfirmedWrite(err error, answered bool) error {
	var op *net.OpError
	if !answered && errors.As(err, &op) && op.Op == "dial" {
		return err // no connection, so the request was not sent
	}
	return &WAFWriteError{Err: err, Answered: answered}
}

// writeStatusError keeps a 4xx answer as a plain error, because the API then applied nothing.
func writeStatusError(err error, status int) error {
	if status >= 500 {
		return unconfirmedWrite(err, false)
	}
	return err
}

// ZoneID returns cloudflare.waf.zone_id, the zone used for a rule that names none.
func (g *WAFApprovalGate) ZoneID() string {
	if g == nil {
		return ""
	}
	return strings.TrimSpace(g.cfg.ZoneID)
}

// FindRule returns the first rule of one phase that match accepts. It is a read-only call with the WAF token, the
// same token that wrote the rule.
func (g *WAFApprovalGate) FindRule(ctx context.Context, zoneID, phase string, match func(WAFLiveRule) bool) (WAFLiveRule, bool, error) {
	if err := g.validateEnabledInvariants(); err != nil {
		return WAFLiveRule{}, false, err
	}
	zid := firstCFString(strings.TrimSpace(zoneID), g.ZoneID())
	if zid == "" || phase == "" {
		return WAFLiveRule{}, false, errors.New("cloudflare: zone_id and phase are required to look up a WAF rule")
	}
	token, err := g.resolveMinimalPrivilegeToken()
	if err != nil {
		return WAFLiveRule{}, false, err
	}
	rs, found, err := g.fetchRulesetByPhase(ctx, token, zid, phase)
	if err != nil || !found {
		return WAFLiveRule{}, false, err
	}
	for _, r := range rs.Rules {
		managed, reqID, exp := ParseKYUUWAFDescription(r.Description)
		live := WAFLiveRule{
			RuleID: r.ID, RulesetID: rs.ID, ZoneID: zid, Phase: phase, Backend: WAFBackendCloudflare,
			Action: WAFAction(r.Action), Expression: r.Expression, Description: r.Description,
			Enabled: r.Enabled == nil || *r.Enabled, KYUUManaged: managed, RequestID: reqID, ExpiresAt: exp,
			RateLimit: fromCFRateLimitPayload(r.RateLimit),
		}
		if match(live) {
			return live, true, nil
		}
	}
	return WAFLiveRule{}, false, nil
}
