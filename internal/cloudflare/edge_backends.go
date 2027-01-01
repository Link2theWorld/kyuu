package cloudflare

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type IPListConfig struct {
	Enabled                            bool
	AccountID, ID, Name, TokenVaultRef string
}

type UnderAttackConfig struct {
	Enabled       bool
	TokenVaultRef string
}

var listNamePattern = regexp.MustCompile(`^[a-z0-9_]{1,50}$`)

func (g *WAFApprovalGate) validateBackends() error {
	refs := []string{g.cfg.WAFTokenVaultRef, g.cfg.ReadOnlyTokenVaultRef}
	if c := g.cfg.IPList; c.Enabled {
		if c.AccountID == "" || c.ID == "" || !listNamePattern.MatchString(c.Name) {
			return errors.New("cloudflare: IP List mode requires account_id, list_id and a valid list_name")
		}
		refs = append(refs, c.TokenVaultRef)
	}
	if g.cfg.UnderAttack.Enabled {
		refs = append(refs, g.cfg.UnderAttack.TokenVaultRef)
	}
	seen := make(map[string]bool)
	for i, ref := range refs {
		ref = strings.TrimSpace(ref)
		if i == 1 && ref == "" {
			continue
		}
		if _, err := validateVaultRef(ref); err != nil {
			return err
		}
		if seen[ref] {
			return errors.New("cloudflare: each write backend requires a distinct token vault reference")
		}
		seen[ref] = true
	}
	return nil
}

func (g *WAFApprovalGate) tokenForAction(action WAFAction) (string, error) {
	ref, enabled := "", false
	switch {
	case action == WAFActionUnderAttack:
		ref, enabled = g.cfg.UnderAttack.TokenVaultRef, g.cfg.UnderAttack.Enabled
	case action == WAFActionBlock && g.cfg.IPList.Enabled:
		ref, enabled = g.cfg.IPList.TokenVaultRef, true
	default:
		return g.resolveMinimalPrivilegeToken()
	}
	if !enabled {
		return "", ErrWAFActionDisabled
	}
	return g.edgeToken(ref)
}

// tokenForRemoval returns the token that wrote rule. The switch of its backend can be off by now.
func (g *WAFApprovalGate) tokenForRemoval(rule WAFAppliedRule) (string, error) {
	switch {
	case rule.Action == WAFActionUnderAttack:
		return g.edgeToken(g.cfg.UnderAttack.TokenVaultRef)
	case rule.ListID != "":
		return g.edgeToken(g.cfg.IPList.TokenVaultRef)
	default:
		return g.resolveMinimalPrivilegeToken()
	}
}

func (g *WAFApprovalGate) edgeToken(ref string) (string, error) {
	token, err := g.vault.Get(strings.TrimSpace(ref))
	if err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("cloudflare: empty edge write token in vault")
	}
	for _, other := range []string{g.cfg.WAFTokenVaultRef, g.cfg.ReadOnlyTokenVaultRef, g.cfg.IPList.TokenVaultRef, g.cfg.UnderAttack.TokenVaultRef} {
		other = strings.TrimSpace(other)
		if other == "" || other == strings.TrimSpace(ref) {
			continue
		}
		if value, err := g.vault.Get(other); err == nil && subtle.ConstantTimeCompare([]byte(token), []byte(strings.TrimSpace(value))) == 1 {
			return "", errors.New("cloudflare: each write backend requires distinct token credentials")
		}
	}
	return token, nil
}

func (r WAFAppliedRule) SeparatelyPersisted() bool {
	return r.Action == WAFActionUnderAttack || r.ListID != ""
}

func (g *WAFApprovalGate) rememberPending(rule WAFAppliedRule) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.appliedRules {
		if r.SeparatelyPersisted() && r.ZoneID == rule.ZoneID && r.ListID == rule.ListID && r.SourceIP == rule.SourceIP {
			return errors.New("cloudflare: mitigation already tracked; revoke it before applying another")
		}
	}
	if g.cfg.SavePending != nil {
		if err := g.cfg.SavePending(rule); err != nil {
			return err
		}
	}
	g.appliedRules = append(g.appliedRules, rule)
	return nil
}

// settleAfter is how long a change without an answer can still take effect.
const settleAfter = 10 * time.Minute

var errUnsettled = errors.New("cloudflare: the change was not confirmed and can still take effect; KYUU looks for it again")

// unsettled reports whether a change that is not there can still come: no answer named the operation of the list, or the
// record was left to the next cleanup.
func (r WAFAppliedRule) unsettled() bool {
	unconfirmed := r.ListOperationID == "" && (r.ListID != "" || !r.ExpiresAt.After(r.AppliedAt))
	return unconfirmed && time.Since(r.AppliedAt) < settleAfter
}

// takeBackLater leaves a change that was not confirmed to the next cleanup, also when this approval context has expired.
func (g *WAFApprovalGate) takeBackLater(rule WAFAppliedRule, err error) error {
	rule.ExpiresAt = rule.AppliedAt
	return &WAFWriteError{Err: errors.Join(err, g.updatePending(rule))}
}

// forgetRejected drops the record of a change that was not made. When nobody knows that, it returns a WAFWriteError.
func (g *WAFApprovalGate) forgetRejected(rule WAFAppliedRule, err error) error {
	if err == nil {
		return nil
	}
	var api *edgeAPIError
	if !errors.As(err, &api) || api.status >= 500 {
		if errors.As(unconfirmedWrite(err, false), new(*WAFWriteError)) {
			return g.takeBackLater(rule, err)
		}
	}
	if g.cfg.DeletePending != nil {
		if deleteErr := g.cfg.DeletePending(rule); deleteErr != nil {
			return errors.Join(err, deleteErr)
		}
	}
	g.untrack(rule.RuleID)
	return err
}

type edgeAPIError struct {
	status  int
	code    int
	message string
}

func (e *edgeAPIError) Error() string {
	if strings.Contains(strings.ToLower(e.message), "maximum number of rules") {
		return "cloudflare: the site has as many rules as its plan allows"
	}
	return fmt.Sprintf("cloudflare: edge API rejected request (HTTP %d, API code %d)", e.status, e.code)
}

func (g *WAFApprovalGate) edgeAPI(ctx context.Context, token, verb, path string, body, result any) error {
	return g.edgeAPIWithResultInfo(ctx, token, verb, path, body, result, nil)
}

func (g *WAFApprovalGate) edgeAPIWithResultInfo(ctx context.Context, token, verb, path string, body, result any, resultInfo **cfResultInfo) error {
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, verb, strings.TrimRight(g.cfg.BaseURL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env cfEnvelope[json.RawMessage]
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&env)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || decodeErr == nil && !env.Success {
		e := &edgeAPIError{status: resp.StatusCode}
		if len(env.Errors) > 0 {
			e.code, e.message = env.Errors[0].Code, env.Errors[0].Message
		}
		return e
	}
	if decodeErr != nil {
		return decodeErr
	}
	if resultInfo != nil {
		*resultInfo = env.ResultInfo
	}
	if result != nil {
		return json.Unmarshal(env.Result, result)
	}
	return nil
}

func listRoot(account string) string {
	return "/accounts/" + url.PathEscape(account) + "/rules/lists"
}

type edgeListItem struct {
	ID      string `json:"id,omitempty"`
	IP      string `json:"ip"`
	Comment string `json:"comment,omitempty"`
}

func (g *WAFApprovalGate) listItems(ctx context.Context, token, path, ip string) ([]edgeListItem, error) {
	query := url.Values{"per_page": {"100"}, "search": {ip}}
	seen := map[string]bool{}
	var exact []edgeListItem
	for {
		var items []edgeListItem
		var info *cfResultInfo
		if err := g.edgeAPIWithResultInfo(ctx, token, http.MethodGet, path+"?"+query.Encode(), nil, &items, &info); err != nil {
			return nil, err
		}
		for _, item := range items {
			if item.IP == ip {
				exact = append(exact, item)
			}
		}
		if info == nil || info.Cursors.After == "" {
			return exact, nil
		}
		cursor := info.Cursors.After
		if seen[cursor] {
			return nil, errors.New("cloudflare: IP List search repeated its pagination cursor")
		}
		seen[cursor] = true
		query.Set("cursor", cursor)
	}
}

type listOperation struct {
	ID string `json:"operation_id"`
}

func (g *WAFApprovalGate) waitListOperation(ctx context.Context, token, account string, op listOperation) error {
	if op.ID == "" {
		return errors.New("cloudflare: IP List response did not include a bulk operation ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	path := listRoot(account) + "/bulk_operations/" + url.PathEscape(op.ID)
	for {
		var result struct {
			Status string `json:"status"`
			Error  string `json:"error"`
		}
		if err := g.edgeAPI(ctx, token, http.MethodGet, path, nil, &result); err != nil {
			return err
		}
		switch result.Status {
		case "completed":
			return nil
		case "failed":
			return listWriteError(&edgeAPIError{status: http.StatusBadRequest, message: result.Error})
		case "pending", "running":
		default:
			return errors.New("cloudflare: unrecognized IP List bulk operation status")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// ErrSourceListed means that the address is in the list already, and so is blocked. KYUU does not take over that entry.
var ErrSourceListed = errors.New("cloudflare: source IP is already present in the list; refusing to take ownership")

var ErrIPListFull = errors.New("cloudflare: IP List capacity exhausted; review the account plan and available list-item capacity")

func listWriteError(err error) error {
	var api *edgeAPIError
	if errors.As(err, &api) {
		msg := strings.ToLower(api.message)
		if api.status == http.StatusTooManyRequests {
			return fmt.Errorf("cloudflare: IP List busy or rate limited; retry later: %w", err)
		}
		if strings.Contains(msg, "full") || strings.Contains(msg, "capacity") ||
			strings.Contains(msg, "maximum") || strings.Contains(msg, "limit") {
			return fmt.Errorf("%w: %w", ErrIPListFull, err)
		}
	}
	return err
}

func (g *WAFApprovalGate) addListIP(ctx context.Context, token string, rule *WAFAppliedRule) error {
	cfg := g.cfg.IPList
	root := listRoot(cfg.AccountID) + "/" + url.PathEscape(cfg.ID)
	var list struct{ Name, Kind string }
	if err := g.edgeAPI(ctx, token, http.MethodGet, root, nil, &list); err != nil {
		return err
	}
	if list.Name != cfg.Name || list.Kind != "ip" {
		return errors.New("cloudflare: configured IP List does not match list_name and IP type")
	}
	rulesPath := "/zones/" + url.PathEscape(rule.ZoneID) + "/rulesets/phases/http_request_firewall_custom/entrypoint"
	var rules cfRuleset
	if err := g.edgeAPI(ctx, token, http.MethodGet, rulesPath, nil, &rules); err != nil {
		return err
	}
	n := 0
	for _, r := range rules.Rules {
		if r.Action == string(WAFActionBlock) && (r.Enabled == nil || *r.Enabled) && strings.TrimSpace(r.Expression) == rule.Expression {
			n++
		}
	}
	if n != 1 {
		return errors.New("cloudflare: IP List requires exactly one enabled block rule with expression " + rule.Expression)
	}
	path := root + "/items"
	items, err := g.listItems(ctx, token, path, rule.SourceIP)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.IP == rule.SourceIP {
			return ErrSourceListed
		}
	}
	rule.ListAccountID, rule.ListID, rule.RuleID = cfg.AccountID, cfg.ID, rule.RequestID
	if err := g.rememberPending(*rule); err != nil {
		return err
	}
	var op listOperation
	if err := g.edgeAPI(ctx, token, http.MethodPost, path, []edgeListItem{{IP: rule.SourceIP, Comment: rule.RequestID}}, &op); err != nil {
		return g.forgetRejected(*rule, listWriteError(err))
	}
	rule.ListOperationID = op.ID
	if err := g.updatePending(*rule); err != nil {
		return &WAFWriteError{Err: err}
	}
	if err := g.waitListOperation(ctx, token, rule.ListAccountID, op); err != nil {
		return g.takeBackLater(*rule, err)
	}
	return nil
}

func (g *WAFApprovalGate) updatePending(rule WAFAppliedRule) error {
	if g.cfg.UpdatePending != nil {
		if err := g.cfg.UpdatePending(rule); err != nil {
			return err
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.appliedRules {
		if g.appliedRules[i].RuleID == rule.RuleID {
			g.appliedRules[i] = rule
			break
		}
	}
	return nil
}

func (g *WAFApprovalGate) removeListIP(ctx context.Context, token string, rule WAFAppliedRule) error {
	if rule.ListID != g.cfg.IPList.ID || rule.ListAccountID != g.cfg.IPList.AccountID {
		return errors.New("cloudflare: restore the original IP List configuration before revoking items")
	}
	if rule.ListOperationID != "" {
		if err := g.waitListOperation(ctx, token, rule.ListAccountID, listOperation{ID: rule.ListOperationID}); err != nil {
			var api *edgeAPIError
			if !errors.As(err, &api) || api.status != http.StatusNotFound && api.status != http.StatusBadRequest {
				return err
			}
		}
	}
	path := listRoot(rule.ListAccountID) + "/" + url.PathEscape(rule.ListID) + "/items"
	items, err := g.listItems(ctx, token, path, rule.SourceIP)
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Comment != rule.RequestID || item.IP != rule.SourceIP {
			continue
		}
		if item.ID == "" {
			return errors.New("cloudflare: cannot remove IP List item without ID")
		}
		var op listOperation
		if err := g.edgeAPI(ctx, token, http.MethodDelete, path, map[string]any{
			"items": []map[string]string{{"id": item.ID}},
		}, &op); err != nil {
			return listWriteError(err)
		}
		return g.waitListOperation(ctx, token, rule.ListAccountID, op)
	}
	if rule.unsettled() {
		return errUnsettled
	}
	return nil
}

func securityLevelPath(zone string) string {
	return "/zones/" + url.PathEscape(zone) + "/settings/security_level"
}

func (g *WAFApprovalGate) securityLevel(ctx context.Context, token, zone string) (string, error) {
	var setting struct {
		Value string `json:"value"`
	}
	if err := g.edgeAPI(ctx, token, http.MethodGet, securityLevelPath(zone), nil, &setting); err != nil {
		return "", err
	}
	switch setting.Value {
	case "off", "essentially_off", "low", "medium", "high", "under_attack":
		return setting.Value, nil
	default:
		return "", errors.New("cloudflare: unrecognized prior security level; refusing to change it")
	}
}

func (g *WAFApprovalGate) setSecurityLevel(ctx context.Context, token, zone, level string) error {
	return g.edgeAPI(ctx, token, http.MethodPatch, securityLevelPath(zone), map[string]string{"value": level}, nil)
}

func (g *WAFApprovalGate) enableUnderAttack(ctx context.Context, token string, rule *WAFAppliedRule) error {
	level, err := g.securityLevel(ctx, token, rule.ZoneID)
	if err != nil {
		return err
	}
	if level == "under_attack" {
		return errors.New("cloudflare: zone already in Under Attack mode; refusing to take ownership")
	}
	rule.PreviousSecurityLevel, rule.RuleID = level, rule.RequestID
	if err := g.rememberPending(*rule); err != nil {
		return err
	}
	return g.forgetRejected(*rule, g.setSecurityLevel(ctx, token, rule.ZoneID, string(WAFActionUnderAttack)))
}

func (g *WAFApprovalGate) restoreSecurityLevel(ctx context.Context, token string, rule WAFAppliedRule) error {
	switch rule.PreviousSecurityLevel {
	case "off", "essentially_off", "low", "medium", "high":
	default:
		return errors.New("cloudflare: missing or invalid rollback security level")
	}
	if rule.ZoneID != g.cfg.ZoneID {
		return errors.New("cloudflare: restore the original zone configuration before rolling back Under Attack")
	}
	level, err := g.securityLevel(ctx, token, rule.ZoneID)
	switch {
	case err != nil:
		return err
	case level == string(WAFActionUnderAttack):
		return g.setSecurityLevel(ctx, token, rule.ZoneID, rule.PreviousSecurityLevel)
	case rule.unsettled():
		return errUnsettled
	default:
		return nil
	}
}
