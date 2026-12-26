package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// wafSettleAfter is how long an unconfirmed rule write is left alone before its outcome is looked up. It is
	// longer than the time that one approval can spend in Cloudflare API calls.
	wafSettleAfter = 2 * time.Minute
	// wafLookupTimeout bounds the lookup that follows an unconfirmed write.
	wafLookupTimeout = 15 * time.Second

	// Receipt keys of a queued rule. receiptWAFRequest holds the request before exclusions were merged into it.
	receiptWAFRequest = "waf.request"
	receiptWAFWrite   = "waf.write"
	receiptWAFOwners  = "waf.owners"
	receiptWAFAsks    = "waf.asks" // the code of why a person decides about the rule
	wafWriteSent      = "sent"
)

// wafShownKeys are the receipts that describe a queued rule to the person who approves it.
var wafShownKeys = []string{"waf.backend", "waf.zone_id", "waf.phase", "waf.action", "waf.expression", "waf.ttl", "waf.rate_limit"}

var (
	// ErrWAFApproverNotAllowed leaves the action pending.
	ErrWAFApproverNotAllowed = errors.New("containment: approver is not listed in cloudflare.waf.allowed_approvers")
	// ErrWAFModifyDisabled leaves the action pending.
	ErrWAFModifyDisabled = errors.New("containment: auto_defense.allow_waf_modify is false in the current configuration")
	// ErrWAFApprovalInProgress means that another approval of the same action has not finished.
	ErrWAFApprovalInProgress = errors.New("containment: an approval of this action is in progress")
	// ErrWAFRuleRefused means that the current configuration does not permit the rule. The action is closed.
	ErrWAFRuleRefused = errors.New("containment: rule refused under the current configuration")
	// ErrWAFRuleRequeued means that the current configuration compiles to another rule, which now waits for approval.
	ErrWAFRuleRequeued = errors.New("containment: rule not applied: it changed under the current configuration")
	// ErrWAFRuleUnconfirmed means that the rule can exist although the write failed. The action stays in applying.
	ErrWAFRuleUnconfirmed = errors.New("containment: rule write not confirmed")
)

// EnforcementSwapper replaces a record only while it still has the status and update time of prev. Approving a WAF
// rule needs it, because `kyuu serve` and the CLI can act on the same record at the same time.
type EnforcementSwapper interface {
	SwapEnforcementRecord(ctx context.Context, rec, prev core.EnforcementRecord) (bool, error)
}

// swapRecord stores rec if the stored record is still prev. Stores without that check are written directly.
func swapRecord(ctx context.Context, st EnforcementStore, rec, prev core.EnforcementRecord) (bool, error) {
	if s, ok := st.(EnforcementSwapper); ok {
		return s.SwapEnforcementRecord(ctx, rec, prev)
	}
	return true, st.PutEnforcementRecord(ctx, rec)
}

// RecheckWAFFunc returns a queued request under the current configuration. An error that wraps ErrWAFRuleRefused
// closes the action; any other error leaves it pending.
type RecheckWAFFunc func(ctx context.Context, rec core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error)

// WAFApprovalResult is the outcome of ApproveWAFRule.
type WAFApprovalResult struct {
	Record core.EnforcementRecord
	// Requeued is the new pending action when the rule changed under the current configuration.
	Requeued *core.EnforcementRecord
}

// wafShownReceipts describes the compiled rule. An approval compares it with the current compilation.
func wafShownReceipts(norm cloudflare.WAFRuleSpec, expr, zoneID string) map[string]string {
	out := map[string]string{
		"waf.backend":    norm.Backend,
		"waf.zone_id":    zoneID,
		"waf.phase":      norm.EffectiveCloudflarePhase(),
		"waf.action":     string(norm.EffectiveCloudflareAction()),
		"waf.expression": expr,
		"waf.ttl":        norm.TTL.String(),
		"waf.rate_limit": "",
	}
	limit := norm.RateLimit
	if norm.Backend == cloudflare.WAFBackendCloudflare {
		limit = norm.EffectiveCloudflareRateLimit()
	}
	if norm.Predicate.Crowd != nil {
		out["waf.action"] = string(norm.Action)
	}
	if limit != nil {
		if raw, err := json.Marshal(limit); err == nil {
			out["waf.rate_limit"] = string(raw)
		}
	}
	return out
}

// queuedWAFReceipts returns the receipts of a pending rule: its description and the request it was compiled from.
func (c *HotDeployController) queuedWAFReceipts(norm cloudflare.WAFRuleSpec, expr string, request cloudflare.WAFRuleSpec) (map[string]string, error) {
	request.Backend, request.DryRun = norm.Backend, false
	if request.TTL <= 0 {
		request.TTL = norm.TTL
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	out := wafShownReceipts(norm, expr, c.wafZone(norm))
	out[receiptWAFRequest] = string(raw)
	return out, nil
}

func (c *HotDeployController) wafZone(norm cloudflare.WAFRuleSpec) string {
	if norm.Backend != cloudflare.WAFBackendCloudflare {
		return ""
	}
	return firstNonEmpty(norm.ZoneID, c.cfg.CloudflareGate.ZoneID())
}

// ApproveWAFRule applies one queued WAF rule for a person.
//
// The request is validated and compiled again under the current configuration. If the result differs from the rule
// that was queued, nothing is applied and the new rule is queued instead. The action is moved to applying before the
// API call, so a second approval finds it taken and a rule is never live without a record.
func (c *HotDeployController) ApproveWAFRule(ctx context.Context, idOrPrefix, actor, channel string) (WAFApprovalResult, error) {
	if err := ctx.Err(); err != nil {
		return WAFApprovalResult{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Only the runtime that serves the approval commands sets the recheck. Controllers that agents use cannot approve.
	if c.cfg.RecheckWAF == nil {
		return WAFApprovalResult{}, errors.New("containment: this controller does not approve WAF rules")
	}
	if _, ok := c.cfg.Store.(EnforcementSwapper); !ok {
		return WAFApprovalResult{}, errors.New("containment: the enforcement store does not support WAF rule approvals")
	}
	rec, err := c.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return WAFApprovalResult{}, err
	}
	if rec.Kind != string(ActionWAFRule) {
		return WAFApprovalResult{Record: rec}, fmt.Errorf("%w: %s is not a waf_rule action", ErrEnforcementInvalid, rec.ID)
	}
	actor = strings.TrimSpace(actor)
	channel = firstNonEmpty(strings.TrimSpace(channel), "cli")
	now := c.cfg.Clock().UTC()

	approver, err := c.wafApprover(rec, actor)
	if err != nil {
		if _, lerr := writeLedger(c.cfg.Ledger, "cloudflare.waf.approval_rejected", firstNonEmpty(actor, "unknown"), rec.ID, map[string]string{
			"action_id": rec.ID, "channel": channel, "reason": "approver_not_in_allowlist",
		}); lerr != nil {
			return WAFApprovalResult{Record: rec}, errors.Join(err, lerr)
		}
		return WAFApprovalResult{Record: rec}, err
	}
	if rec.Status == core.EnforcementApplying {
		if rec, err = c.settleWAFRecord(ctx, rec, now); err != nil || rec.Status == core.EnforcementActive {
			return WAFApprovalResult{Record: rec}, err
		}
	}
	if rec.Status != core.EnforcementPending {
		return WAFApprovalResult{Record: rec}, fmt.Errorf("%w: %s is %s", ErrEnforcementNotPending, rec.ID, rec.Status)
	}
	if !before(rec.ExpiresAt, now) {
		if rec, err = c.expirePendingWAF(ctx, rec, now); err != nil {
			return WAFApprovalResult{Record: rec}, err
		}
		return WAFApprovalResult{Record: rec}, ErrEnforcementApprovalExpired
	}
	if !c.cfg.AllowWAFModify {
		return WAFApprovalResult{Record: rec}, ErrWAFModifyDisabled
	}

	// From here on the record is taken. An interrupted command must still store what happened.
	db := context.WithoutCancel(ctx)
	claim := rec
	claim.Status, claim.UpdatedAt, claim.Error = core.EnforcementApplying, now, ""
	if err := c.swapWAF(db, &claim, rec); err != nil {
		current, gerr := c.cfg.Store.GetEnforcementRecord(ctx, rec.ID)
		if gerr != nil {
			return WAFApprovalResult{Record: rec}, errors.Join(err, gerr)
		}
		if current.Status == core.EnforcementApplying {
			return WAFApprovalResult{Record: current}, ErrWAFApprovalInProgress
		}
		return WAFApprovalResult{Record: current}, err
	}

	request, norm, expr, shown, err := c.recheckWAF(ctx, rec)
	if err != nil {
		if errors.Is(err, ErrWAFRuleRefused) {
			return c.closeWAFClaim(db, claim, core.EnforcementRefused, LedgerEnforcementRefused, actor, err)
		}
		return c.releaseWAFClaim(db, claim, rec, err)
	}
	if changed := changedReceipts(rec.Receipts, shown); len(changed) > 0 {
		return c.requeueWAF(db, claim, rec, request, norm, expr, changed, actor, now)
	}
	if isKYUUIdentity(rec.Actor) {
		owners, err := c.owners(ctx)
		if err != nil {
			return c.releaseWAFClaim(db, claim, rec, err)
		}
		var spared []string
		if norm, expr, spared = spareOwners(norm, expr, c.cfg.WAFGuard, owners); len(spared) > 0 {
			shown = wafShownReceipts(norm, expr, c.wafZone(norm))
			shown[receiptWAFOwners] = strings.Join(spared, " ")
		}
	}
	return c.applyApprovedWAF(ctx, claim, rec, norm, shown, approver, actor, channel, now)
}

// recheckWAF validates and compiles the queued request under the current configuration.
func (c *HotDeployController) recheckWAF(ctx context.Context, rec core.EnforcementRecord) (request, norm cloudflare.WAFRuleSpec, expr string, shown map[string]string, err error) {
	// A record that an earlier version queued has no request. Its compiled spec stands in, and since such a record
	// does not state what was shown either, the comparison queues it again.
	raw := firstNonEmpty(rec.Receipts[receiptWAFRequest], rec.Candidate)
	if err = json.Unmarshal([]byte(raw), &request); err != nil {
		return request, norm, "", nil, fmt.Errorf("%w: stored request is not readable: %v", ErrWAFRuleRefused, err)
	}
	if rule, denied := c.wafDenyRule(rec, request); denied {
		return request, norm, "", nil, fmt.Errorf("%w: enforcement.rules.deny %s", ErrWAFRuleRefused, rule)
	}
	switch request.Backend {
	case cloudflare.WAFBackendCloudflare:
		if !c.cfg.CloudflareGate.Enabled() {
			return request, norm, "", nil, cloudflare.ErrWAFActionDisabled
		}
		if zone := c.cfg.CloudflareGate.ZoneID(); request.ZoneID != "" && request.ZoneID != zone {
			return request, norm, "", nil, fmt.Errorf("%w: the rule is for zone %s, cloudflare.waf.zone_id is %s", ErrWAFRuleRefused, request.ZoneID, zone)
		}
	case cloudflare.WAFBackendLocalNginx, cloudflare.WAFBackendLocalCaddy:
		if c.cfg.LocalWAF == nil || !c.cfg.LocalWAF.Enabled() {
			return request, norm, "", nil, cloudflare.ErrLocalWAFDisabled
		}
		if have := c.cfg.LocalWAF.Backend(); have != request.Backend {
			return request, norm, "", nil, fmt.Errorf("%w: the rule is for %s, enforcement.local_waf runs %s", ErrWAFRuleRefused, request.Backend, have)
		}
	default:
		return request, norm, "", nil, fmt.Errorf("%w: unknown WAF backend %q", ErrWAFRuleRefused, request.Backend)
	}
	if request, err = c.cfg.RecheckWAF(ctx, rec, request); err != nil {
		return request, norm, "", nil, err
	}
	if max := c.cfg.WAFGuard.MaxTTL; request.TTL > max {
		request.TTL = max
	}
	if norm, _, err = cloudflare.ValidateWAFRuleSpec(request, c.cfg.WAFGuard); err != nil {
		return request, norm, "", nil, fmt.Errorf("%w: %w", ErrWAFRuleRefused, err)
	}
	if expr, err = cloudflare.CompileCloudflareExpression(norm); err != nil {
		return request, norm, "", nil, fmt.Errorf("%w: %w", ErrWAFRuleRefused, err)
	}
	return request, norm, expr, wafShownReceipts(norm, expr, c.wafZone(norm)), nil
}

// wafDenyRule reports the enforcement.rules.deny entry that names the rule by its source, subject or zone.
func (c *HotDeployController) wafDenyRule(rec core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (string, bool) {
	if c.cfg.Enforcer == nil {
		return "", false
	}
	target := strings.ToLower(firstNonEmpty(spec.TargetID, spec.ZoneID))
	sources := append(append([]string(nil), spec.Predicate.SourceIPs...), spec.Predicate.SourceCIDRs...)
	for _, r := range c.cfg.Enforcer.ClassifierConfig().Rules.Deny {
		if !matchWildcard(r.Kind, string(ActionWAFRule)) || (r.Target != "" && !matchWildcard(r.Target, target)) {
			continue
		}
		if !r.HasArg || r.Arg == "*" || matchWildcard(r.Arg, strings.ToLower(rec.Subject)) {
			return r.Raw, true
		}
		for _, raw := range sources {
			p, err := core.ParseAddrOrPrefix(raw)
			if err != nil {
				continue
			}
			if matchWildcard(r.Arg, p.String()) || matchWildcard(r.Arg, strings.ToLower(raw)) ||
				(r.prefix.IsValid() && p.Bits() >= r.prefix.Bits() && r.prefix.Contains(p.Addr())) {
				return r.Raw, true
			}
		}
	}
	return "", false
}

func changedReceipts(queued, current map[string]string) []string {
	var out []string
	for _, k := range wafShownKeys {
		if old, ok := queued[k]; !ok || old != current[k] {
			out = append(out, strings.TrimPrefix(k, "waf."))
		}
	}
	return out
}

// wafApprover returns the allowlist entry that names actor. The list is the configured one: the identities under
// which KYUU applies its own rules never count as a person.
func (c *HotDeployController) wafApprover(rec core.EnforcementRecord, actor string) (string, error) {
	if LocalWAFRule(rec) {
		if actor == "" || isKYUUIdentity(actor) {
			return "", fmt.Errorf("%w: %q", ErrWAFApproverNotAllowed, actor)
		}
		return actor, nil
	}
	if entry, ok := MatchWAFApprover(c.cfg.WAFApprovers, actor); ok {
		return entry, nil
	}
	return "", fmt.Errorf("%w: %q", ErrWAFApproverNotAllowed, core.SanitizeUntrustedText(actor, 80))
}

// LocalWAFRule reports whether a waf_rule action is for the local proxy. cloudflare.waf.allowed_approvers governs the
// Cloudflare zone only. Rules on the local proxy follow the host firewall actions, which the entry point authorizes.
func LocalWAFRule(rec core.EnforcementRecord) bool {
	backend := firstNonEmpty(rec.Receipts["waf.backend"], firstChannel(rec))
	return backend == cloudflare.WAFBackendLocalNginx || backend == cloudflare.WAFBackendLocalCaddy
}

// MatchWAFApprover reports the entry of allowed that names actor, either in full ("slack:U1") or, for channels that
// carry a user name, without the channel ("U1"). The web console has no user names, so its actors match only in full.
func MatchWAFApprover(allowed []string, actor string) (string, bool) {
	actor = strings.TrimSpace(actor)
	if actor == "" || isKYUUIdentity(actor) {
		return "", false
	}
	user := ""
	if channel, name, ok := strings.Cut(actor, ":"); ok && (channel == "cli" || channel == "tui" || channel == "slack" || channel == "discord") {
		user = strings.TrimSpace(name)
	}
	for _, raw := range allowed {
		entry := strings.TrimSpace(raw)
		if entry == "" || isKYUUIdentity(entry) {
			continue
		}
		// An entry that names a channel never matches a user name of another channel.
		if entry == actor || (user != "" && entry == user && !strings.Contains(entry, ":")) {
			return entry, true
		}
	}
	return "", false
}

func isKYUUIdentity(id string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(id)), "kyuu:")
}

func firstChannel(rec core.EnforcementRecord) string {
	if len(rec.Channels) == 0 {
		return ""
	}
	return rec.Channels[0]
}

// swapWAF stores next if the stored record is still prev.
func (c *HotDeployController) swapWAF(ctx context.Context, next *core.EnforcementRecord, prev core.EnforcementRecord) error {
	if !next.Open() {
		next.Undo = nil
	}
	ok, err := swapRecord(ctx, c.cfg.Store, *next, prev)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s changed meanwhile", ErrEnforcementNotPending, prev.ID)
	}
	return nil
}

// releaseWAFClaim returns the action to pending. It is used only while no write was sent.
func (c *HotDeployController) releaseWAFClaim(ctx context.Context, claim, pending core.EnforcementRecord, cause error) (WAFApprovalResult, error) {
	pending.UpdatedAt = claim.UpdatedAt
	pending.Error = core.SanitizeUntrustedText("not approved: "+cause.Error(), 240)
	if err := c.swapWAF(ctx, &pending, claim); err != nil {
		return WAFApprovalResult{Record: claim}, errors.Join(cause, err)
	}
	return WAFApprovalResult{Record: pending}, cause
}

// closeWAFClaim ends the action with status and writes one ledger entry.
func (c *HotDeployController) closeWAFClaim(ctx context.Context, claim core.EnforcementRecord, status core.EnforcementStatus, ledgerAction, actor string, cause error) (WAFApprovalResult, error) {
	now := c.cfg.Clock().UTC()
	next := claim
	next.Receipts = copyReceipts(claim.Receipts)
	delete(next.Receipts, receiptWAFRequest)
	delete(next.Receipts, receiptWAFWrite)
	next.Status, next.UpdatedAt, next.Actor = status, now, firstNonEmpty(actor, claim.Actor)
	next.ExpiresAt = timePtr(now.Add(c.cfg.DefaultTTL))
	next.Error = core.SanitizeUntrustedText(cause.Error(), 240)
	if err := c.swapWAF(ctx, &next, claim); err != nil {
		return WAFApprovalResult{Record: claim}, errors.Join(cause, err)
	}
	if _, err := writeLedger(c.cfg.Ledger, ledgerAction, next.Actor, next.ID, map[string]string{
		"id": next.ID, "kind": next.Kind, "on": "approval", "status": string(status), "error": next.Error,
	}); err != nil {
		return WAFApprovalResult{Record: next}, errors.Join(cause, err)
	}
	return WAFApprovalResult{Record: next}, cause
}

// requeueWAF queues the current compilation for approval and closes the old action.
func (c *HotDeployController) requeueWAF(
	ctx context.Context, claim, pending core.EnforcementRecord, request, norm cloudflare.WAFRuleSpec, expr string,
	changed []string, actor string, now time.Time,
) (WAFApprovalResult, error) {
	receipts, err := c.queuedWAFReceipts(norm, expr, request)
	if err != nil {
		return c.releaseWAFClaim(ctx, claim, pending, err)
	}
	for k, v := range pending.Receipts {
		if strings.HasPrefix(k, "behavior.") || k == receiptWAFAsks {
			receipts[k] = v
		}
	}
	if receipts["behavior.expression"] != "" {
		receipts["behavior.expression"], receipts["behavior.action"], receipts["behavior.ttl"] = expr, receipts["waf.action"], receipts["waf.ttl"]
	}
	receipts["waf.replaces"] = pending.ID
	id := c.cfg.NewID()
	exp := now.Add(c.cfg.ApprovalTTL)
	proposer := firstNonEmpty(norm.Actor, c.cfg.Actor)
	if _, err := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFQueued, proposer, firstNonEmpty(norm.ZoneID, norm.TargetID, norm.Backend), map[string]string{
		"action_id": id, "backend": norm.Backend, "action": receipts["waf.action"], "expression": expr,
		"expires_at": exp.Format(time.RFC3339), "replaces": pending.ID, "changed": strings.Join(changed, ","),
	}); err != nil {
		return c.releaseWAFClaim(ctx, claim, pending, err)
	}
	if _, err := c.persistWAFRecord(ctx, id, wafRecordKey(norm, expr), norm, pending.Deed, core.EnforcementPending, proposer, now, &exp, receipts); err != nil {
		return c.releaseWAFClaim(ctx, claim, pending, err)
	}
	why := strings.Join(changed, ", ")
	if pending.Receipts["waf.expression"] == "" {
		why = "the action does not state the rule that was queued"
	}
	cause := fmt.Errorf("%w (%s); %s waits for approval instead", ErrWAFRuleRequeued, why, id)
	claim.Receipts = copyReceipts(claim.Receipts)
	claim.Receipts["waf.replaced_by"] = id
	res, err := c.closeWAFClaim(ctx, claim, core.EnforcementRefused, LedgerEnforcementRefused, actor, cause)
	if queued, gerr := c.cfg.Store.GetEnforcementRecord(ctx, id); gerr == nil {
		res.Requeued = &queued
	}
	return res, err
}

// applyApprovedWAF writes the rule and records the outcome.
func (c *HotDeployController) applyApprovedWAF(
	ctx context.Context, claim, pending core.EnforcementRecord, norm cloudflare.WAFRuleSpec, shown map[string]string,
	approver, actor, channel string, now time.Time,
) (WAFApprovalResult, error) {
	db := context.WithoutCancel(ctx)
	expires := now.Add(norm.TTL)

	sent := claim
	sent.Receipts = copyReceipts(claim.Receipts)
	for k, v := range shown {
		sent.Receipts[k] = v
	}
	sent.Receipts["waf.request_id"] = claim.ID
	sent.Receipts["approval.approver"], sent.Receipts["approval.channel"] = approver, channel
	sent.Receipts["approval.approved_at"] = now.Format(time.RFC3339)
	sent.Receipts[receiptWAFWrite] = wafWriteSent
	sent.Actor, sent.ExpiresAt, sent.UpdatedAt = actor, &expires, c.cfg.Clock().UTC()
	if raw, err := json.Marshal(norm); err == nil {
		sent.Candidate = string(raw)
	}
	if norm.RuleID == "" && norm.Backend != cloudflare.WAFBackendCloudflare {
		norm.RuleID = localWAFRuleID(norm, claim.ID)
	}
	if err := c.notePreviousRule(ctx, norm, sent.Receipts); errors.Is(err, ErrWAFRuleRefused) {
		return c.closeWAFClaim(db, claim, core.EnforcementRefused, LedgerEnforcementRefused, actor, err)
	} else if err != nil {
		return c.releaseWAFClaim(db, claim, pending, err)
	}
	if norm.RuleID != "" {
		sent.Receipts["waf.rule_id"] = norm.RuleID
	}

	if _, err := writeLedger(c.cfg.Ledger, LedgerEnforcementApproved, actor, firstNonEmpty(claim.TargetID, "edge")+" "+claim.Subject, map[string]string{
		"id": claim.ID, "kind": claim.Kind, "channel": channel, "approver": approver, "backend": norm.Backend,
		"action": shown["waf.action"], "expression": shown["waf.expression"], "expires_at": expires.Format(time.RFC3339),
	}); err != nil {
		return c.releaseWAFClaim(db, claim, pending, err)
	}
	if err := c.swapWAF(db, &sent, claim); err != nil {
		return c.releaseWAFClaim(db, claim, pending, err)
	}

	applied, err := c.writeWAFRule(ctx, norm, approver, channel, claim.ID, now)
	if err != nil {
		var res WAFApprovalResult
		if applied, res, err = c.settleFailedWrite(db, sent, actor, err); err != nil {
			return res, err
		}
	}
	rec, err := c.recordAppliedWAF(db, sent, applied)
	return WAFApprovalResult{Record: rec}, err
}

// localWAFRuleID is the ID of the snippet of an action. A later lookup finds the snippet by it.
func localWAFRuleID(norm cloudflare.WAFRuleSpec, actionID string) string {
	id := "lwaf_" + core.ComputeFingerprint("local.waf.rule", norm.Backend, actionID)[:12]
	if norm.Predicate.Crowd != nil {
		return cloudflare.LocalCrowdRuleID(id)
	}
	return id
}

// notePreviousRule adds the rule that norm changes to the receipts of the write. A rollback restores it.
func (c *HotDeployController) notePreviousRule(ctx context.Context, norm cloudflare.WAFRuleSpec, receipts map[string]string) error {
	if norm.RuleID == "" || norm.Backend != cloudflare.WAFBackendCloudflare || norm.Predicate.Behavior != nil {
		return nil
	}
	live, found, err := c.cfg.CloudflareGate.FindRule(ctx, norm.ZoneID, receipts["waf.phase"], func(r cloudflare.WAFLiveRule) bool { return r.RuleID == norm.RuleID })
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: rule %s no longer exists", ErrWAFRuleRefused, norm.RuleID)
	}
	addPreviousReceipts(receipts, live.Expression, live.Action, live.Description, &live.Enabled, live.RateLimit)
	return nil
}

func (c *HotDeployController) writeWAFRule(ctx context.Context, norm cloudflare.WAFRuleSpec, approver, channel, actionID string, now time.Time) (cloudflare.WAFAppliedRule, error) {
	if norm.Backend != cloudflare.WAFBackendCloudflare {
		return c.cfg.LocalWAF.UpsertRule(ctx, norm, c.cfg.WAFGuard, approver)
	}
	return c.cfg.CloudflareGate.UpsertCustomRule(ctx, norm, c.cfg.WAFGuard, cloudflare.HumanApproval{
		RequestID: actionID, ApproverID: approver, ApprovedAt: now, Channel: channel, Note: norm.Reason,
	})
}

// settleFailedWrite returns the rule of a failed write if it exists after all. Otherwise it closes the action, or
// leaves it in applying while the rule can still appear.
func (c *HotDeployController) settleFailedWrite(ctx context.Context, sent core.EnforcementRecord, actor string, cause error) (cloudflare.WAFAppliedRule, WAFApprovalResult, error) {
	var unconfirmed *cloudflare.WAFWriteError
	if errors.As(cause, &unconfirmed) {
		live, found, lerr := c.lookupWAFRule(ctx, sent)
		if lerr == nil && found {
			return live, WAFApprovalResult{}, nil
		}
		if lerr != nil || !unconfirmed.Answered {
			res, err := c.keepUnconfirmed(ctx, sent, errors.Join(cause, lerr))
			return cloudflare.WAFAppliedRule{}, res, err
		}
	}
	res, err := c.closeWAFClaim(ctx, sent, core.EnforcementFailed, LedgerEnforcementFailed, actor, cause)
	return cloudflare.WAFAppliedRule{}, res, err
}

// keepUnconfirmed leaves the action in applying. ExpireDue, a second approval or a rollback looks the rule up again.
func (c *HotDeployController) keepUnconfirmed(ctx context.Context, sent core.EnforcementRecord, cause error) (WAFApprovalResult, error) {
	next := sent
	next.Error = core.SanitizeUntrustedText("rule write not confirmed: "+cause.Error(), 240)
	next.UpdatedAt = c.cfg.Clock().UTC()
	err := fmt.Errorf("%w: %w; %s stays in applying and is checked again after %s", ErrWAFRuleUnconfirmed, cause, sent.ID, wafSettleAfter)
	if serr := c.swapWAF(ctx, &next, sent); serr != nil {
		return WAFApprovalResult{Record: sent}, errors.Join(err, serr)
	}
	_, lerr := writeLedger(c.cfg.Ledger, LedgerEnforcementFailed, next.Actor, next.ID, map[string]string{
		"id": next.ID, "kind": next.Kind, "status": string(next.Status), "error": next.Error,
	})
	return WAFApprovalResult{Record: next}, errors.Join(err, lerr)
}

// recordAppliedWAF moves the action to active. A rule that cannot be recorded is removed again.
func (c *HotDeployController) recordAppliedWAF(ctx context.Context, sent core.EnforcementRecord, applied cloudflare.WAFAppliedRule) (core.EnforcementRecord, error) {
	next := sent
	next.Receipts = copyReceipts(sent.Receipts)
	delete(next.Receipts, receiptWAFRequest)
	delete(next.Receipts, receiptWAFWrite)
	for k, v := range appliedWAFReceipts(sent.Receipts["waf.backend"], applied) {
		next.Receipts[k] = v
	}
	expires := applied.ExpiresAt.UTC()
	next.Status, next.ExpiresAt, next.UpdatedAt, next.Error = core.EnforcementActive, &expires, c.cfg.Clock().UTC(), ""
	if err := c.swapWAF(ctx, &next, sent); err != nil {
		// A sweep that looked the rule up meanwhile has recorded it already.
		if cur, gerr := c.cfg.Store.GetEnforcementRecord(ctx, sent.ID); gerr == nil && cur.Status == core.EnforcementActive && sameWAFRule(cur, next) {
			return cur, nil
		}
		err = fmt.Errorf("containment: rule %s was written but could not be recorded: %w", applied.RuleID, err)
		rerr := c.removeWAFRule(ctx, next, firstNonEmpty(next.Actor, "system"))
		if rerr != nil {
			return sent, errors.Join(err, fmt.Errorf("containment: rule %s is still in place: %w", applied.RuleID, rerr))
		}
		if !restoresPrevious(next) {
			_ = c.closeSharedWAFRecords(ctx, next, core.EnforcementFailed, next.UpdatedAt)
		}
		res, _ := c.closeWAFClaim(ctx, sent, core.EnforcementFailed, LedgerEnforcementFailed, "", err)
		return res.Record, fmt.Errorf("%w; the rule was removed", err)
	}
	if next.Receipts["waf.backend"] == cloudflare.WAFBackendCloudflare && c.cfg.OnWAFApplied != nil {
		c.cfg.OnWAFApplied(applied)
	}
	_, err := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFApplied, next.Actor, firstNonEmpty(applied.ZoneID, next.TargetID, next.Receipts["waf.backend"]), map[string]string{
		"action_id": next.ID, "rule_id": applied.RuleID, "ruleset_id": applied.RulesetID, "backend": next.Receipts["waf.backend"],
		"updated": strconv.FormatBool(applied.WasUpdated), "action": string(applied.Action), "expires_at": expires.Format(time.RFC3339),
		"approver": next.Receipts["approval.approver"],
	})
	if spec, ok := wafSpecOf(next); ok && spec.Predicate.Behavior != nil && spec.RuleID != "" {
		err = errors.Join(err, c.supersedeRefreshed(ctx, next))
	}
	return next, err
}

// supersedeRefreshed closes the earlier records of a refreshed behavior rule. Their expiry would delete the rule.
func (c *HotDeployController) supersedeRefreshed(ctx context.Context, rec core.EnforcementRecord) error {
	recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
	if err != nil {
		return err
	}
	var errs []error
	for _, old := range recs {
		if old.ID != rec.ID && sameWAFRule(old, rec) {
			errs = append(errs, c.SupersedeWAFRecord(ctx, old, rec.ID))
		}
	}
	return errors.Join(errs...)
}

// SupersedeWAFRecord closes the record of a refreshed behavior rule in favor of the action newID.
func (c *HotDeployController) SupersedeWAFRecord(ctx context.Context, old core.EnforcementRecord, newID string) error {
	if c.cfg.Store == nil {
		return nil
	}
	if _, err := writeLedger(c.cfg.Ledger, "auto_defense.behavior_rule_refreshed", cloudflare.AutoDefenseApproverID, old.ID, map[string]string{
		"rule_id": old.Receipts["waf.rule_id"], "action_id": newID,
	}); err != nil {
		return err
	}
	next := old
	next.Receipts = copyReceipts(old.Receipts)
	next.Receipts["behavior.refreshed_by"] = newID
	next.Status, next.UpdatedAt = core.EnforcementExpired, c.cfg.Clock().UTC()
	return c.swapWAF(ctx, &next, old)
}

// SettleWAFRule looks up the rule of an action whose write was not confirmed and records the outcome.
func (c *HotDeployController) SettleWAFRule(ctx context.Context, idOrPrefix string) (core.EnforcementRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, err := c.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil || rec.Kind != string(ActionWAFRule) || rec.Status != core.EnforcementApplying {
		return rec, err
	}
	return c.settleWAFRecord(ctx, rec, c.cfg.Clock().UTC())
}

// settleWAFRecord ends the applying state of a record. The approval that owns it gets wafSettleAfter to finish.
func (c *HotDeployController) settleWAFRecord(ctx context.Context, rec core.EnforcementRecord, now time.Time) (core.EnforcementRecord, error) {
	if now.Sub(rec.UpdatedAt) < wafSettleAfter {
		return rec, ErrWAFApprovalInProgress
	}
	if rec.Receipts[receiptWAFWrite] != wafWriteSent && rec.Undo != nil {
		return c.closeUnwrittenWAF(ctx, rec, core.EnforcementRejected, LedgerEnforcementRejected)
	}
	if rec.Receipts[receiptWAFWrite] != wafWriteSent {
		// The approval stopped before the write. The deadline of the queued action is unchanged.
		next := rec
		next.Status, next.UpdatedAt, next.Error = core.EnforcementPending, now, "the last approval stopped before the rule was written"
		if err := c.swapWAF(ctx, &next, rec); err != nil {
			return rec, err
		}
		return next, nil
	}
	applied, found, err := c.lookupWAFRule(ctx, rec)
	if err != nil {
		return rec, fmt.Errorf("%w: %w", ErrWAFRuleUnconfirmed, err)
	}
	if !found {
		return c.closeUnwrittenWAF(ctx, rec, core.EnforcementFailed, LedgerEnforcementFailed)
	}
	return c.recordAppliedWAF(ctx, rec, applied)
}

func (c *HotDeployController) closeUnwrittenWAF(ctx context.Context, rec core.EnforcementRecord, status core.EnforcementStatus, ledgerAction string) (core.EnforcementRecord, error) {
	res, err := c.closeWAFClaim(ctx, rec, status, ledgerAction, "", errors.New("the rule was not written"))
	if res.Record.Status == status {
		err = nil
	}
	return res.Record, err
}

// keepWAFRule stores why a rule could not be removed. The action stays in effect and is tried again every minute. undo
// is what a person asked for; an expiry needs no such note.
func (c *HotDeployController) keepWAFRule(ctx context.Context, rec core.EnforcementRecord, undo *core.EnforcementUndo, cause error) error {
	next := rec
	if undo != nil {
		next.Undo = undo
	}
	next.Error = core.SanitizeUntrustedText("remove: "+cause.Error(), 240)
	if c.cfg.Store == nil || next.Error == rec.Error && (undo == nil || rec.Undo != nil) {
		return nil
	}
	next.UpdatedAt = c.cfg.Clock().UTC()
	return c.swapWAF(context.WithoutCancel(ctx), &next, rec)
}

// lookupWAFRule finds the rule that belongs to an applying record.
func (c *HotDeployController) lookupWAFRule(ctx context.Context, rec core.EnforcementRecord) (cloudflare.WAFAppliedRule, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, wafLookupTimeout)
	defer cancel()
	applied := wafAppliedRuleFromRecord(rec)
	var live cloudflare.WAFLiveRule
	found := false
	if applied.Backend == cloudflare.WAFBackendCloudflare {
		var err error
		live, found, err = c.cfg.CloudflareGate.FindRule(ctx, applied.ZoneID, applied.Phase, func(r cloudflare.WAFLiveRule) bool {
			return r.KYUUManaged && r.RequestID == rec.ID
		})
		if err != nil {
			return applied, false, err
		}
	} else {
		if !c.cfg.LocalWAF.CanRemove() {
			return applied, false, cloudflare.ErrLocalWAFDisabled
		}
		rules, err := c.cfg.LocalWAF.Inspect(ctx)
		if err != nil {
			return applied, false, err
		}
		for _, r := range rules {
			if r.RuleID == applied.RuleID && r.Expression == applied.Expression {
				live, found = r, true
			}
		}
	}
	if !found {
		return applied, false, nil
	}
	applied.RuleID, applied.RulesetID, applied.Description = live.RuleID, live.RulesetID, live.Description
	applied.Action, applied.Expression = live.Action, live.Expression
	applied.ApproverID = rec.Receipts["approval.approver"]
	if at, err := time.Parse(time.RFC3339, rec.Receipts["approval.approved_at"]); err == nil {
		applied.AppliedAt = at
	}
	if spec, ok := wafSpecOf(rec); ok && len(spec.Predicate.SourceCIDRs) > 0 {
		applied.SourceIP = spec.Predicate.SourceCIDRs[0]
	}
	if applied.Backend == cloudflare.WAFBackendCloudflare {
		c.cfg.CloudflareGate.TrackAppliedRules([]cloudflare.WAFAppliedRule{applied})
	}
	return applied, true, nil
}

// expirePendingWAF closes a queued rule whose approval window has passed.
func (c *HotDeployController) expirePendingWAF(ctx context.Context, rec core.EnforcementRecord, now time.Time) (core.EnforcementRecord, error) {
	next := rec
	next.Status, next.UpdatedAt = core.EnforcementApprovalExpired, now
	if err := c.swapWAF(ctx, &next, rec); err != nil {
		return rec, err
	}
	_, err := writeLedger(c.cfg.Ledger, LedgerEnforcementApprovalExpired, "system", rec.ID, map[string]string{
		"layer": "waf", "expired_at": formatPtr(rec.ExpiresAt),
	})
	return next, err
}

// removeWAFRule deletes the rule of rec, or restores the rule that it replaced.
func (c *HotDeployController) removeWAFRule(ctx context.Context, rec core.EnforcementRecord, actor string) error {
	switch backend := rec.Receipts["waf.backend"]; backend {
	case cloudflare.WAFBackendCloudflare:
		return c.cfg.CloudflareGate.Revoke(ctx, wafAppliedRuleFromRecord(rec), actor)
	case cloudflare.WAFBackendLocalNginx, cloudflare.WAFBackendLocalCaddy:
		_, err := c.cfg.LocalWAF.RollbackRule(ctx, rec.Receipts["waf.rule_id"], actor)
		return err
	default:
		return fmt.Errorf("containment: unknown WAF backend %q", backend)
	}
}

// closeSharedWAFRecords closes other active records of a rule that was just deleted, so that none of them reports a
// rule that is gone.
func (c *HotDeployController) closeSharedWAFRecords(ctx context.Context, deleted core.EnforcementRecord, status core.EnforcementStatus, now time.Time) error {
	if deleted.Receipts["waf.rule_id"] == "" {
		return nil
	}
	recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
	if err != nil {
		return err
	}
	var errs []error
	for _, old := range recs {
		if old.ID == deleted.ID || !sameWAFRule(old, deleted) {
			continue
		}
		next := old
		next.Status, next.UpdatedAt = status, now
		next.Error = "the rule was deleted with " + deleted.ID
		errs = append(errs, c.swapWAF(ctx, &next, old))
	}
	return errors.Join(errs...)
}

func sameWAFRule(a, b core.EnforcementRecord) bool {
	return a.Kind == string(ActionWAFRule) && b.Kind == string(ActionWAFRule) && a.Receipts["waf.rule_id"] != "" &&
		a.Receipts["waf.rule_id"] == b.Receipts["waf.rule_id"] && a.Receipts["waf.backend"] == b.Receipts["waf.backend"]
}

func wafSpecOf(rec core.EnforcementRecord) (cloudflare.WAFRuleSpec, bool) {
	var spec cloudflare.WAFRuleSpec
	err := json.Unmarshal([]byte(rec.Candidate), &spec)
	return spec, err == nil
}

func copyReceipts(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+8)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// appliedWAFReceipts are the receipts from which an applied rule is expired, rolled back or restored.
func appliedWAFReceipts(backend string, applied cloudflare.WAFAppliedRule) map[string]string {
	out := map[string]string{
		"waf.backend":     backend,
		"waf.rule_id":     applied.RuleID,
		"waf.ruleset_id":  applied.RulesetID,
		"waf.request_id":  applied.RequestID,
		"waf.zone_id":     applied.ZoneID,
		"waf.phase":       applied.Phase,
		"waf.action":      string(applied.Action),
		"waf.expression":  applied.Expression,
		"waf.was_updated": strconv.FormatBool(applied.WasUpdated),
	}
	addPreviousReceipts(out, applied.PreviousExpression, applied.PreviousAction, applied.PreviousDescription, applied.PreviousEnabled, applied.PreviousRateLimit)
	out["waf.was_updated"] = strconv.FormatBool(applied.WasUpdated)
	return out
}

// addPreviousReceipts stores the state that a rollback of an updated rule restores.
func addPreviousReceipts(out map[string]string, expr string, action cloudflare.WAFAction, desc string, enabled *bool, rl *cloudflare.WAFRateLimitSpec) {
	out["waf.was_updated"] = "true"
	out["waf.prev_expression"], out["waf.prev_action"], out["waf.prev_description"] = expr, string(action), desc
	if enabled != nil {
		out["waf.prev_enabled"] = strconv.FormatBool(*enabled)
	}
	if rl != nil {
		if raw, err := json.Marshal(rl); err == nil {
			out["waf.prev_rate_limit"] = string(raw)
		}
	}
}

// ExpireWAFRules closes overdue WAF records and settles unconfirmed ones. Host firewall actions are left alone.
func (c *HotDeployController) ExpireWAFRules(ctx context.Context) (EnforcementReport, error) {
	now := c.cfg.Clock().UTC()
	due, err := c.wafRecordsDue(ctx, now)
	if err != nil || len(due) == 0 {
		return EnforcementReport{}, err
	}
	var exp ExpiryReport
	c.expireWAFRecords(ctx, now, &exp, nil, nil)
	rep := EnforcementReport{Errors: exp.Errors}
	for _, old := range due {
		if rec, gerr := c.cfg.Store.GetEnforcementRecord(ctx, old.ID); gerr == nil && rec.Status != old.Status {
			rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(rec.Status), Record: rec})
		}
	}
	return rep, nil
}

// wafRecordsDue returns the WAF records that expiry has to handle, oldest first.
func (c *HotDeployController) wafRecordsDue(ctx context.Context, now time.Time) ([]core.EnforcementRecord, error) {
	recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementPending, core.EnforcementApplying},
	})
	if err != nil {
		return nil, err
	}
	var out []core.EnforcementRecord
	for _, rec := range recs {
		if WAFRecordDue(rec, now) {
			out = append(out, rec)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

// WAFRecordDue reports whether rec is a WAF rule that expired or whose write has to be looked up.
func WAFRecordDue(rec core.EnforcementRecord, now time.Time) bool {
	if rec.Kind != string(ActionWAFRule) {
		return false
	}
	switch rec.Status {
	case core.EnforcementApplying:
		return now.Sub(rec.UpdatedAt) >= wafSettleAfter
	case core.EnforcementActive, core.EnforcementPending:
		return rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt)
	default:
		return false
	}
}

// expireWAFRecords handles the records that are due. Rules in revokedCF and revokedLocal were already removed.
func (c *HotDeployController) expireWAFRecords(ctx context.Context, now time.Time, rep *ExpiryReport, revokedCF, revokedLocal map[string]bool) {
	recs, err := c.wafRecordsDue(ctx, now)
	if err != nil {
		rep.Errors = append(rep.Errors, "store list: "+err.Error())
		return
	}
	fail := func(rec core.EnforcementRecord, err error) {
		rep.Errors = append(rep.Errors, rec.ID+": "+err.Error())
	}
	for _, rec := range recs {
		if rec.Status == core.EnforcementApplying {
			settled, err := c.settleWAFRecord(ctx, rec, now)
			if err != nil {
				fail(rec, err)
				continue
			}
			if rec = settled; !WAFRecordDue(rec, now) {
				continue
			}
		}
		if rec.Status == core.EnforcementPending {
			if _, err := c.expirePendingWAF(ctx, rec, now); err != nil && !errors.Is(err, ErrEnforcementNotPending) {
				fail(rec, err)
			}
			continue
		}
		// An earlier record in this loop can have closed this one together with their common rule.
		if current, err := c.cfg.Store.GetEnforcementRecord(ctx, rec.ID); err != nil || current.Status != core.EnforcementActive {
			continue
		}
		backend, ruleID := rec.Receipts["waf.backend"], rec.Receipts["waf.rule_id"]
		revoked := (backend == cloudflare.WAFBackendCloudflare && revokedCF[ruleID]) ||
			(backend != cloudflare.WAFBackendCloudflare && revokedLocal[ruleID])
		if !revoked {
			if err := c.expireUnrevokedWAFRecord(ctx, rec, rep); err != nil {
				fail(rec, errors.Join(err, c.keepWAFRule(ctx, rec, nil, err)))
				continue
			}
		}
		next := rec
		next.Status, next.UpdatedAt = core.EnforcementExpired, now
		if err := c.swapWAF(ctx, &next, rec); err != nil {
			fail(rec, err)
		}
		if !restoresPrevious(rec) {
			if err := c.closeSharedWAFRecords(ctx, rec, core.EnforcementExpired, now); err != nil {
				fail(rec, err)
			}
		}
	}
}

func restoresPrevious(rec core.EnforcementRecord) bool {
	return rec.Receipts["waf.was_updated"] == "true" && rec.Receipts["waf.prev_expression"] != ""
}
