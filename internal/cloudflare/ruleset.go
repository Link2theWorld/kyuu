package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The rules of a zone belong to its owner. KYUU adds rules one by one under the ID of the ruleset and never sends a PUT:
// that call removes every rule which the request does not repeat.
// https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/
// https://developers.cloudflare.com/ruleset-engine/rulesets-api/update/

// addedByKYUU ends the description of each rule that KYUU added. Earlier versions also changed rules of the user and
// put the same description on them, without this mark.
const addedByKYUU = " origin=kyuu"

// forgottenAfter leaves the regular expiry time to remove a rule before RemoveForgotten does.
const forgottenAfter = 10 * time.Minute

type cfNewRuleset struct {
	Name  string                `json:"name"`
	Kind  string                `json:"kind"`
	Phase string                `json:"phase"`
	Rules []cfCustomRulePayload `json:"rules"`
}

func rulesetsPath(zoneID string, elems ...string) string {
	path := "/zones/" + url.PathEscape(zoneID) + "/rulesets"
	for _, e := range elems {
		path += "/" + url.PathEscape(e)
	}
	return path
}

func (g *WAFApprovalGate) fetchRulesetByPhase(ctx context.Context, token, zoneID, phase string) (cfDetailedRuleset, bool, error) {
	var rs cfDetailedRuleset
	err := g.edgeAPI(ctx, token, http.MethodGet, rulesetsPath(zoneID, "phases", phase, "entrypoint"), nil, &rs)
	if isNotFound(err) {
		return cfDetailedRuleset{}, false, nil
	}
	return rs, err == nil, err
}

func isNotFound(err error) bool {
	var api *edgeAPIError
	return errors.As(err, &api) && api.status == http.StatusNotFound
}

// changeRuleset sends a write. An error that leaves open whether the change was made is a WAFWriteError.
func (g *WAFApprovalGate) changeRuleset(ctx context.Context, token, verb, path string, body, result any) error {
	err := g.edgeAPI(ctx, token, verb, path, body, result)
	var api *edgeAPIError
	var transport *url.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &api) && api.status >= 300:
		return writeStatusError(err, api.status)
	case errors.As(err, &transport):
		return unconfirmedWrite(err, false)
	default:
		return unconfirmedWrite(err, true)
	}
}

// addRule adds a rule at the end of the ruleset of a phase and creates the ruleset if the zone has none. The description
// of the rule has to be unique.
func (g *WAFApprovalGate) addRule(ctx context.Context, token, zoneID, phase string, rule cfCustomRulePayload) (rulesetID, ruleID string, err error) {
	rs, found, err := g.fetchRulesetByPhase(ctx, token, zoneID, phase)
	if err != nil {
		return "", "", err
	}
	path, body := rulesetsPath(zoneID), any(cfNewRuleset{Name: "default", Kind: "zone", Phase: phase, Rules: []cfCustomRulePayload{rule}})
	if found {
		path, body = rulesetsPath(zoneID, rs.ID, "rules"), rule
	}
	return g.writeRule(ctx, token, http.MethodPost, path, zoneID, phase, body, rule.Description)
}

// writeRule sends a write that leaves a rule with this description in the phase, and returns the IDs of that rule. When
// the answer is lost, the rules of the zone tell whether the write arrived.
func (g *WAFApprovalGate) writeRule(ctx context.Context, token, verb, path, zoneID, phase string, body any, description string) (rulesetID, ruleID string, err error) {
	var after cfDetailedRuleset
	err = g.changeRuleset(ctx, token, verb, path, body, &after)
	var unconfirmed *WAFWriteError
	if errors.As(err, &unconfirmed) {
		look, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		var lookErr error
		if after, _, lookErr = g.fetchRulesetByPhase(look, token, zoneID, phase); lookErr == nil && unconfirmed.Answered {
			err = unconfirmed.Err
		}
	} else if err != nil {
		return "", "", err
	}
	if i := slices.IndexFunc(after.Rules, func(r cfDetailedRule) bool { return r.Description == description }); i >= 0 {
		return after.ID, after.Rules[i].ID, nil
	}
	if err == nil {
		err = unconfirmedWrite(errors.New("cloudflare: the answer does not contain the rule"), true)
	}
	return "", "", err
}

// locateRule returns the path of an applied rule, or "" when the zone no longer has it. The ID of a rule changes when
// someone replaces the whole list, the request ID in its description does not. A rule without the description of KYUU
// belongs to the user, who may have taken it over.
func (g *WAFApprovalGate) locateRule(ctx context.Context, token string, rule WAFAppliedRule) (string, error) {
	rs, _, err := g.fetchRulesetByPhase(ctx, token, rule.ZoneID, firstCFString(rule.Phase, WAFPhaseCustom))
	if err != nil {
		return "", err
	}
	id := ""
	for _, r := range rs.Rules {
		managed, req, _ := ParseKYUUWAFDescription(r.Description)
		if managed && r.ID == rule.RuleID {
			id = r.ID
			break
		}
		if managed && req == rule.RequestID {
			id = r.ID
		}
	}
	if id == "" {
		return "", nil
	}
	return rulesetsPath(rule.ZoneID, rs.ID, "rules", id), nil
}

// removeRule deletes an applied rule, or gives it back the content it had before KYUU changed it.
func (g *WAFApprovalGate) removeRule(ctx context.Context, token string, rule WAFAppliedRule) error {
	path, err := g.locateRule(ctx, token, rule)
	if err != nil || path == "" {
		return err
	}
	if rule.WasUpdated && strings.TrimSpace(rule.PreviousExpression) != "" {
		err = g.changeRuleset(ctx, token, http.MethodPatch, path, cfCustomRulePayload{
			Action:      firstCFString(string(rule.PreviousAction), string(WAFActionManagedChallenge)),
			Expression:  rule.PreviousExpression,
			Description: rule.PreviousDescription,
			Enabled:     rule.PreviousEnabled == nil || *rule.PreviousEnabled,
			RateLimit:   toCFRateLimitPayload(rule.PreviousRateLimit),
		}, nil)
	} else {
		err = g.changeRuleset(ctx, token, http.MethodDelete, path, nil, nil)
	}
	if isNotFound(err) {
		return nil
	}
	return err
}

// RemoveForgotten deletes the rules that KYUU added to its zone, that are past the expiry in their description and that
// nothing tracks any more, because the answer to the write or the record of it was lost. It returns their IDs.
func (g *WAFApprovalGate) RemoveForgotten(ctx context.Context, now time.Time) ([]string, error) {
	if err := g.validateEnabledInvariants(); err != nil {
		return nil, err
	}
	token, err := g.resolveMinimalPrivilegeToken()
	if err != nil {
		return nil, err
	}
	tracked := map[string]bool{}
	for _, r := range g.AppliedRules() {
		tracked[r.RuleID], tracked[r.RequestID] = true, true
	}
	var removed []string
	var failures []error
	for _, phase := range []string{WAFPhaseCustom, WAFPhaseRateLimit} {
		rs, _, err := g.fetchRulesetByPhase(ctx, token, g.ZoneID(), phase)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, r := range rs.Rules {
			_, req, expires := ParseKYUUWAFDescription(r.Description)
			if !isAddedByKYUU(r.Description) || expires == nil || now.Before(expires.Add(forgottenAfter)) || tracked[r.ID] || tracked[req] {
				continue
			}
			rule := WAFAppliedRule{RequestID: req, ZoneID: g.ZoneID(), RulesetID: rs.ID, RuleID: r.ID, Phase: phase,
				Action: WAFAction(r.Action), Expression: r.Expression, ExpiresAt: *expires}
			if err := g.revoke(ctx, rule, "system", "cloudflare.waf.expire_revoke"); err != nil {
				failures = append(failures, err)
				continue
			}
			removed = append(removed, r.ID)
		}
	}
	return removed, errors.Join(failures...)
}

func isAddedByKYUU(description string) bool {
	return strings.HasPrefix(description, "KYUU ") &&
		(strings.HasSuffix(description, addedByKYUU) || strings.HasPrefix(description, "KYUU approved mitigation "))
}
