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
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// WAFAction enumerates permitted Cloudflare custom WAF rule actions for approved mitigations.
type WAFAction string

const (
	// WAFActionManagedChallenge is the mandatory default action.
	WAFActionManagedChallenge WAFAction = "managed_challenge"
	// WAFActionBlock is permitted only when explicitly chosen by an authorized human approver.
	WAFActionBlock       WAFAction = "block"
	WAFActionUnderAttack WAFAction = "under_attack"

	// DefaultWAFAction defaults to Managed Challenge rather than hard block.
	DefaultWAFAction = WAFActionManagedChallenge
	// DefaultWAFTTL enforces a 7-day automatic expiration on IP mitigations.
	DefaultWAFTTL = 7 * 24 * time.Hour
)

var (
	// ErrWAFActionDisabled is returned when Cloudflare WAF write mitigation is not explicitly enabled.
	ErrWAFActionDisabled = errors.New("cloudflare: approved WAF action is disabled by default")
	// ErrSeparateWAFTokenRequired enforces Red Line 3: WAF write token must be separate from read-only collector token.
	ErrSeparateWAFTokenRequired = errors.New("cloudflare: separate minimal-privilege WAF token vault ref is required")
	// ErrLedgerRequired enforces tamper-evident Audit Ledger logging before any Cloudflare WAF write call.
	ErrLedgerRequired = errors.New("cloudflare: audit ledger is required before executing approved WAF action")
	// ErrApprovalRequired indicates a missing or mismatched human approval record.
	ErrApprovalRequired = errors.New("cloudflare: explicit human approval record is required")
	// ErrUnauthorizedApprover indicates an approver ID outside the configured AllowedApprovers allowlist.
	ErrUnauthorizedApprover = errors.New("cloudflare: approver ID is not in configured approver allowlist")
	// ErrInvalidAttackerIP rejects non-public, private, loopback, or malformed source IPs.
	ErrInvalidAttackerIP = errors.New("cloudflare: target IP must be a valid globally routable public IP")
)

// WAFApprovalConfig configures the opt-in human-approved Cloudflare WAF mitigation gate (Red Line 3 sole exception).
type WAFApprovalConfig struct {
	Enabled               bool // Strictly false by default
	BaseURL               string
	ZoneID                string
	WAFTokenVaultRef      string
	ReadOnlyTokenVaultRef string // Optional cross-check to guarantee token separation
	AllowedApprovers      []string
	DefaultAction         WAFAction
	DefaultTTL            time.Duration
	HTTPClient            *http.Client
	IPList                IPListConfig
	UnderAttack           UnderAttackConfig
	SavePending           func(WAFAppliedRule) error
	UpdatePending         func(WAFAppliedRule) error
	CurrentPending        func(WAFAppliedRule) (WAFAppliedRule, error)
	DeletePending         func(WAFAppliedRule) error
	WithPendingMutation   func(context.Context, func() error) error
}

// DefaultWAFApprovalConfig returns the safe baseline: strictly disabled, managed_challenge, 7-day expiry.
func DefaultWAFApprovalConfig() WAFApprovalConfig {
	return WAFApprovalConfig{
		Enabled:       false,
		BaseURL:       DefaultAPIBaseURL,
		DefaultAction: DefaultWAFAction,
		DefaultTTL:    DefaultWAFTTL,
	}
}

// WAFMitigationRequest represents a proposed Cloudflare WAF IP challenge/mitigation awaiting human approval.
type WAFMitigationRequest struct {
	RequestID   string    `json:"request_id"`
	ZoneID      string    `json:"zone_id"`
	SourceIP    string    `json:"source_ip"`
	Action      WAFAction `json:"action"`
	Reason      string    `json:"reason"`
	TrapEventID string    `json:"trap_event_id,omitempty"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// HumanApproval captures explicit human authorization from an allowlisted operator.
type HumanApproval struct {
	RequestID  string    `json:"request_id"`
	ApproverID string    `json:"approver_id"`
	ApprovedAt time.Time `json:"approved_at"`
	Channel    string    `json:"channel,omitempty"` // e.g. "slack", "cli", "dashboard"
	Note       string    `json:"note,omitempty"`
}

// WAFAppliedRule records an active time-bounded rule applied to Cloudflare's custom firewall ruleset.
type WAFAppliedRule struct {
	RequestID             string            `json:"request_id"`
	ZoneID                string            `json:"zone_id"`
	RulesetID             string            `json:"ruleset_id"`
	RuleID                string            `json:"rule_id"`
	SourceIP              string            `json:"source_ip"`
	Action                WAFAction         `json:"action"`
	Expression            string            `json:"expression"`
	ApproverID            string            `json:"approver_id"`
	AppliedAt             time.Time         `json:"applied_at"`
	ExpiresAt             time.Time         `json:"expires_at"`
	ListAccountID         string            `json:"list_account_id,omitempty"`
	ListID                string            `json:"list_id,omitempty"`
	ListOperationID       string            `json:"list_operation_id,omitempty"`
	PreviousSecurityLevel string            `json:"previous_security_level,omitempty"`
	Phase                 string            `json:"phase,omitempty"`
	Backend               string            `json:"backend,omitempty"`
	Description           string            `json:"description,omitempty"`
	WasUpdated            bool              `json:"was_updated,omitempty"`
	PreviousExpression    string            `json:"previous_expression,omitempty"`
	PreviousAction        WAFAction         `json:"previous_action,omitempty"`
	PreviousDescription   string            `json:"previous_description,omitempty"`
	PreviousEnabled       *bool             `json:"previous_enabled,omitempty"`
	PreviousRateLimit     *WAFRateLimitSpec `json:"previous_ratelimit,omitempty"`
}

// WAFApprovalGate enforces default-off opt-in, separate minimal-privilege Vault token resolution,
// managed_challenge + 7d expiration defaults, approver allowlist verification, and pre-execution Audit Ledger writes.
type WAFApprovalGate struct {
	mu               sync.Mutex
	mutationMu       sync.Mutex
	cfg              WAFApprovalConfig
	vault            *security.Vault
	ledger           *security.Ledger
	loggedRequestIDs map[string]bool
	appliedRules     []WAFAppliedRule
}

// NewWAFApprovalGate constructs a WAFApprovalGate.
// When cfg.Enabled is false (the default), construction succeeds so callers can hold a disabled gate safely,
// and every operation returns ErrWAFActionDisabled without touching Vault or network.
func NewWAFApprovalGate(cfg WAFApprovalConfig, vault *security.Vault, ledger *security.Ledger) (*WAFApprovalGate, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = DefaultAPIBaseURL
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = DefaultWAFAction
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultWAFTTL
	}

	g := &WAFApprovalGate{
		cfg:              cfg,
		vault:            vault,
		ledger:           ledger,
		loggedRequestIDs: make(map[string]bool),
	}
	if !cfg.Enabled {
		return g, nil
	}
	if err := g.validateEnabledInvariants(); err != nil {
		return nil, err
	}
	return g, nil
}

// Enabled reports whether human-approved Cloudflare WAF actions are explicitly enabled.
func (g *WAFApprovalGate) Enabled() bool {
	return g != nil && g.cfg.Enabled
}

func (g *WAFApprovalGate) validateEnabledInvariants() error {
	if g == nil || !g.cfg.Enabled {
		return ErrWAFActionDisabled
	}
	if g.vault == nil {
		return ErrVaultRequired
	}
	if g.ledger == nil {
		return ErrLedgerRequired
	}
	if strings.TrimSpace(g.cfg.ZoneID) == "" {
		return errors.New("cloudflare: zone_id is required when WAF action is enabled")
	}
	wafRef, err := validateVaultRef(g.cfg.WAFTokenVaultRef)
	if err != nil {
		if errors.Is(err, ErrTokenRefRequired) {
			return ErrSeparateWAFTokenRequired
		}
		return err
	}
	roRef := strings.TrimSpace(g.cfg.ReadOnlyTokenVaultRef)
	if roRef != "" && wafRef == roRef {
		return ErrSeparateWAFTokenRequired
	}
	if len(g.cfg.AllowedApprovers) == 0 {
		return errors.New("cloudflare: at least one allowed approver ID must be configured")
	}
	return g.validateBackends()
}

func (g *WAFApprovalGate) resolveMinimalPrivilegeToken() (string, error) {
	wafToken, err := g.vault.Get(g.cfg.WAFTokenVaultRef)
	if err != nil {
		return "", fmt.Errorf("cloudflare: resolve minimal-privilege WAF token %q: %w", g.cfg.WAFTokenVaultRef, err)
	}
	wafToken = strings.TrimSpace(wafToken)
	if wafToken == "" {
		return "", ErrSeparateWAFTokenRequired
	}
	if roRef := strings.TrimSpace(g.cfg.ReadOnlyTokenVaultRef); roRef != "" && g.vault.Has(roRef) {
		if roToken, err := g.vault.Get(roRef); err == nil {
			if subtle.ConstantTimeCompare([]byte(wafToken), []byte(strings.TrimSpace(roToken))) == 1 {
				return "", ErrSeparateWAFTokenRequired
			}
		}
	}
	return wafToken, nil
}

func normalizeAndValidateRequest(cfg WAFApprovalConfig, req WAFMitigationRequest, now time.Time) (WAFMitigationRequest, error) {
	if now.IsZero() {
		if !req.RequestedAt.IsZero() {
			now = req.RequestedAt.UTC()
		} else {
			now = time.Now().UTC()
		}
	} else {
		now = now.UTC()
	}

	if strings.TrimSpace(req.ZoneID) == "" {
		req.ZoneID = strings.TrimSpace(cfg.ZoneID)
	}
	if req.Action == "" {
		if cfg.DefaultAction != "" {
			req.Action = cfg.DefaultAction
		} else {
			req.Action = DefaultWAFAction
		}
	}
	switch req.Action {
	case WAFActionManagedChallenge, WAFActionBlock:
		ip, err := validatePublicAttackerIP(req.SourceIP)
		if err != nil {
			return WAFMitigationRequest{}, err
		}
		req.SourceIP = ip
	case WAFActionUnderAttack:
		if !cfg.UnderAttack.Enabled || strings.TrimSpace(req.SourceIP) != "" || req.ExpiresAt.IsZero() {
			return WAFMitigationRequest{}, errors.New("cloudflare: Under Attack requires explicit opt-in and expiry, without a source IP")
		}
	default:
		return WAFMitigationRequest{}, fmt.Errorf("cloudflare: unsupported WAF action %q", req.Action)
	}
	if (req.Action == WAFActionUnderAttack || req.Action == WAFActionBlock && cfg.IPList.Enabled) && req.ZoneID != strings.TrimSpace(cfg.ZoneID) {
		return WAFMitigationRequest{}, errors.New("cloudflare: mitigation must target the configured zone")
	}

	if req.RequestedAt.IsZero() {
		req.RequestedAt = now
	} else {
		req.RequestedAt = req.RequestedAt.UTC()
	}

	ttl := cfg.DefaultTTL
	if ttl <= 0 {
		ttl = DefaultWAFTTL
	}
	if req.ExpiresAt.IsZero() {
		req.ExpiresAt = req.RequestedAt.Add(ttl)
	} else {
		req.ExpiresAt = req.ExpiresAt.UTC()
		if !req.ExpiresAt.After(req.RequestedAt) {
			return WAFMitigationRequest{}, errors.New("cloudflare: expires_at must be after requested_at")
		}
	}

	if strings.TrimSpace(req.RequestedBy) == "" {
		req.RequestedBy = "kyuu"
	}
	if req.Action == WAFActionUnderAttack && req.ExpiresAt.Sub(req.RequestedAt) > DefaultWAFTTL {
		return WAFMitigationRequest{}, errors.New("cloudflare: Under Attack expiry cannot exceed 168h")
	}
	req.Reason = core.SanitizeUntrustedText(strings.TrimSpace(req.Reason), 120)

	if strings.TrimSpace(req.RequestID) == "" {
		seed := fmt.Sprintf("%s:%s:%s:%s", req.ZoneID, req.SourceIP, req.Action, req.RequestedAt.Format(time.RFC3339Nano))
		req.RequestID = "wafreq_" + core.ComputeFingerprint("cloudflare.waf.request", req.ZoneID, seed)[:16]
	}
	return req, nil
}

// CreateRequest validates a proposed WAF action, applies `managed_challenge` and 7-day expiry defaults,
// and logs a tamper-evident `cloudflare.waf.request` entry to `security.Ledger`.
func (g *WAFApprovalGate) CreateRequest(req WAFMitigationRequest) (WAFMitigationRequest, error) {
	if err := g.validateEnabledInvariants(); err != nil {
		return WAFMitigationRequest{}, err
	}
	norm, err := normalizeAndValidateRequest(g.cfg, req, req.RequestedAt)
	if err != nil {
		return WAFMitigationRequest{}, err
	}
	if _, err := g.tokenForAction(norm.Action); err != nil {
		return WAFMitigationRequest{}, err
	}

	details := map[string]string{
		"request_id":    norm.RequestID,
		"zone_id":       norm.ZoneID,
		"source_ip":     norm.SourceIP,
		"action":        string(norm.Action),
		"expires_at":    norm.ExpiresAt.Format(time.RFC3339),
		"trap_event_id": sanitizeCleanLabel(norm.TrapEventID, ""),
		"reason":        norm.Reason,
	}
	if _, err := g.ledger.Append("cloudflare.waf.request", norm.RequestedBy, norm.SourceIP, details); err != nil {
		return WAFMitigationRequest{}, fmt.Errorf("cloudflare: append WAF request to ledger: %w", err)
	}

	g.mu.Lock()
	g.loggedRequestIDs[norm.RequestID] = true
	g.mu.Unlock()
	return norm, nil
}

// ApproveAndExecute verifies the human approval record against AllowedApprovers, records request (if not yet logged),
// approval, and execution entries in `security.Ledger` BEFORE calling the Cloudflare Rulesets API,
// and applies the time-bounded rule.
func (g *WAFApprovalGate) ApproveAndExecute(ctx context.Context, req WAFMitigationRequest, approval HumanApproval) (WAFAppliedRule, error) {
	if err := ctx.Err(); err != nil {
		return WAFAppliedRule{}, err
	}
	if err := g.validateEnabledInvariants(); err != nil {
		return WAFAppliedRule{}, err
	}
	now := approval.ApprovedAt.UTC()
	if approval.ApprovedAt.IsZero() {
		now = time.Now().UTC()
	}

	normReq, err := normalizeAndValidateRequest(g.cfg, req, req.RequestedAt)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	if !now.Before(normReq.ExpiresAt) {
		return WAFAppliedRule{}, errors.New("cloudflare: approval has already expired")
	}
	token, err := g.tokenForAction(normReq.Action)
	if err != nil {
		return WAFAppliedRule{}, err
	}

	approverID := strings.TrimSpace(approval.ApproverID)
	if approverID == "" {
		return WAFAppliedRule{}, ErrApprovalRequired
	}
	if strings.TrimSpace(approval.RequestID) == "" || strings.TrimSpace(approval.RequestID) != normReq.RequestID {
		return WAFAppliedRule{}, ErrApprovalRequired
	}

	if !g.isApproverAllowed(approverID) {
		_, _ = g.ledger.Append("cloudflare.waf.approval_rejected", approverID, normReq.SourceIP, map[string]string{
			"request_id": normReq.RequestID,
			"zone_id":    normReq.ZoneID,
			"source_ip":  normReq.SourceIP,
			"reason":     "approver_not_in_allowlist",
		})
		return WAFAppliedRule{}, ErrUnauthorizedApprover
	}

	// Ensure `cloudflare.waf.request` exists in the Audit Ledger before `approval` and `execution`.
	g.mu.Lock()
	alreadyLogged := g.loggedRequestIDs[normReq.RequestID]
	g.mu.Unlock()

	if !alreadyLogged {
		reqDetails := map[string]string{
			"request_id":    normReq.RequestID,
			"zone_id":       normReq.ZoneID,
			"source_ip":     normReq.SourceIP,
			"action":        string(normReq.Action),
			"expires_at":    normReq.ExpiresAt.Format(time.RFC3339),
			"trap_event_id": sanitizeCleanLabel(normReq.TrapEventID, ""),
			"reason":        normReq.Reason,
		}
		if _, err := g.ledger.Append("cloudflare.waf.request", normReq.RequestedBy, normReq.SourceIP, reqDetails); err != nil {
			return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF request to ledger: %w", err)
		}
		g.mu.Lock()
		g.loggedRequestIDs[normReq.RequestID] = true
		g.mu.Unlock()
	}

	// Write explicit human approval entry to Audit Ledger BEFORE calling Cloudflare.
	approvalDetails := map[string]string{
		"request_id":  normReq.RequestID,
		"approver_id": approverID,
		"approved_at": now.Format(time.RFC3339),
		"channel":     sanitizeCleanLabel(approval.Channel, "direct"),
		"action":      string(normReq.Action),
		"expires_at":  normReq.ExpiresAt.Format(time.RFC3339),
		"note":        core.SanitizeUntrustedText(strings.TrimSpace(approval.Note), 120),
	}
	if _, err := g.ledger.Append("cloudflare.waf.approval", approverID, normReq.SourceIP, approvalDetails); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF approval to ledger: %w", err)
	}

	expr := fmt.Sprintf("(ip.src eq %s)", normReq.SourceIP)
	if normReq.Action == WAFActionUnderAttack {
		expr = ""
	} else if normReq.Action == WAFActionBlock && g.cfg.IPList.Enabled {
		expr = "ip.src in $" + g.cfg.IPList.Name
	}

	// Write execution entry to Audit Ledger BEFORE calling Cloudflare Rulesets API.
	execDetails := map[string]string{
		"request_id":  normReq.RequestID,
		"approver_id": approverID,
		"zone_id":     normReq.ZoneID,
		"source_ip":   normReq.SourceIP,
		"action":      string(normReq.Action),
		"expression":  expr,
		"expires_at":  normReq.ExpiresAt.Format(time.RFC3339),
	}
	if _, err := g.ledger.Append("cloudflare.waf.execution", approverID, normReq.SourceIP, execDetails); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF execution to ledger: %w", err)
	}

	applied := WAFAppliedRule{
		RequestID:  normReq.RequestID,
		ZoneID:     normReq.ZoneID,
		SourceIP:   normReq.SourceIP,
		Action:     normReq.Action,
		Expression: expr,
		ApproverID: approverID,
		AppliedAt:  now,
		ExpiresAt:  normReq.ExpiresAt,
	}
	g.mutationMu.Lock()
	defer g.mutationMu.Unlock()
	switch {
	case normReq.Action == WAFActionUnderAttack:
		err = g.withPendingMutation(ctx, func() error { return g.enableUnderAttack(ctx, token, &applied) })
	case normReq.Action == WAFActionBlock && g.cfg.IPList.Enabled:
		err = g.withPendingMutation(ctx, func() error { return g.addListIP(ctx, token, &applied) })
	default:
		applied.RulesetID, applied.RuleID, err = g.pushCustomFirewallRule(ctx, token, normReq, expr)
	}
	if err != nil {
		return WAFAppliedRule{}, err
	}

	if !applied.SeparatelyPersisted() {
		g.mu.Lock()
		g.appliedRules = append(g.appliedRules, applied)
		g.mu.Unlock()
	}

	return applied, nil
}

// TrackAppliedRules imports previously persisted WAFAppliedRule entries (deduplicated by RuleID)
// so a long-running `kyuu serve` process can enforce 7-day automatic expiry on rules applied
// earlier by one-shot `kyuu approve` or ChatOps invocations.
func (g *WAFApprovalGate) TrackAppliedRules(rules []WAFAppliedRule) {
	if g == nil || len(rules) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	seen := make(map[string]int, len(g.appliedRules))
	for i, existing := range g.appliedRules {
		if id := strings.TrimSpace(existing.RuleID); id != "" {
			seen[id] = i
		}
	}
	for _, r := range rules {
		id := strings.TrimSpace(r.RuleID)
		if i, ok := seen[id]; ok {
			// A second record without a previous state is a refreshed behavior rule; its later expiry applies.
			refreshed := !r.WasUpdated && !g.appliedRules[i].WasUpdated && r.ExpiresAt.After(g.appliedRules[i].ExpiresAt)
			if r.SeparatelyPersisted() || refreshed {
				g.appliedRules[i] = r
			}
			continue
		}
		if id != "" {
			seen[id] = len(g.appliedRules)
		}
		g.appliedRules = append(g.appliedRules, r)
	}
}

// AppliedRules returns a defensive copy of currently tracked active WAF rules.
func (g *WAFApprovalGate) AppliedRules() []WAFAppliedRule {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]WAFAppliedRule(nil), g.appliedRules...)
}

// RevokeExpired deletes any tracked rules whose 7-day (or configured) ExpiresAt has passed,
// recording each revocation in `security.Ledger` before calling Cloudflare.
func (g *WAFApprovalGate) RevokeExpired(ctx context.Context, now time.Time) ([]string, error) {
	if err := g.validateEnabledInvariants(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	g.mu.Lock()
	snapshot := append([]WAFAppliedRule(nil), g.appliedRules...)
	g.mu.Unlock()

	var revokedIDs []string
	var failures []error

	for _, r := range snapshot {
		if now.Before(r.ExpiresAt) {
			continue
		}
		if err := g.revoke(ctx, r, "system", "cloudflare.waf.expire_revoke"); err != nil {
			failures = append(failures, err)
			continue
		}
		revokedIDs = append(revokedIDs, r.RuleID)
	}

	return revokedIDs, errors.Join(failures...)
}

// Revoke deletes one applied rule now, recording `cloudflare.waf.revoke` in security.Ledger before the API call.
func (g *WAFApprovalGate) Revoke(ctx context.Context, rule WAFAppliedRule, actor string) error {
	return g.revoke(ctx, rule, actor, "cloudflare.waf.revoke")
}

func (g *WAFApprovalGate) Rollback(ctx context.Context, rule WAFAppliedRule, approver string) error {
	if err := g.validateEnabledInvariants(); err != nil {
		return err
	}
	if !g.isApproverAllowed(approver) {
		return ErrUnauthorizedApprover
	}
	return g.Revoke(ctx, rule, approver)
}

func (g *WAFApprovalGate) revoke(ctx context.Context, rule WAFAppliedRule, actor, ledgerAction string) error {
	if err := g.validateEnabledInvariants(); err != nil {
		return err
	}
	if strings.TrimSpace(rule.RuleID) == "" || (!rule.SeparatelyPersisted() && strings.TrimSpace(rule.RulesetID) == "") {
		return errors.New("cloudflare: rule_id and ruleset_id are required to revoke a rule")
	}
	if strings.TrimSpace(rule.ZoneID) == "" {
		rule.ZoneID = g.cfg.ZoneID
	}
	action := rule.Action
	if rule.ListID == "" && action != WAFActionUnderAttack {
		action = WAFActionManagedChallenge
	}
	token, err := g.tokenForAction(action)
	if err != nil {
		return err
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	g.mutationMu.Lock()
	defer g.mutationMu.Unlock()
	if rule.SeparatelyPersisted() {
		return g.withPendingMutation(ctx, func() error { return g.revokeLocked(ctx, token, rule, actor, ledgerAction) })
	}
	return g.revokeLocked(ctx, token, rule, actor, ledgerAction)
}

func (g *WAFApprovalGate) withPendingMutation(ctx context.Context, fn func() error) error {
	if g.cfg.WithPendingMutation == nil {
		return fn()
	}
	return g.cfg.WithPendingMutation(ctx, fn)
}

func (g *WAFApprovalGate) revokeLocked(ctx context.Context, token string, rule WAFAppliedRule, actor, ledgerAction string) error {
	if rule.SeparatelyPersisted() && g.cfg.CurrentPending != nil {
		current, err := g.cfg.CurrentPending(rule)
		if err != nil {
			return err
		}
		if current.RequestID == "" {
			g.untrack(rule.RuleID)
			return nil
		}
		rule = current
	}
	if _, err := g.ledger.Append(ledgerAction, core.SanitizeUntrustedText(actor, 80), firstCFString(rule.SourceIP, rule.ZoneID, rule.RuleID), map[string]string{
		"request_id": rule.RequestID,
		"zone_id":    rule.ZoneID,
		"ruleset_id": rule.RulesetID,
		"rule_id":    rule.RuleID,
		"expired_at": rule.ExpiresAt.Format(time.RFC3339),
	}); err != nil {
		return err
	}
	var err error
	switch {
	case rule.Action == WAFActionUnderAttack:
		err = g.restoreSecurityLevel(ctx, token, rule)
	case rule.ListID != "":
		err = g.removeListIP(ctx, token, rule)
	case rule.WasUpdated && strings.TrimSpace(rule.PreviousExpression) != "":
		prevEnabled := true
		if rule.PreviousEnabled != nil {
			prevEnabled = *rule.PreviousEnabled
		}
		prevAction := rule.PreviousAction
		if prevAction == "" {
			prevAction = WAFActionManagedChallenge
		}
		err = g.patchCustomFirewallRule(ctx, token, rule.ZoneID, rule.RulesetID, rule.RuleID, cfCustomRulePayload{
			Action:      string(prevAction),
			Expression:  rule.PreviousExpression,
			Description: rule.PreviousDescription,
			Enabled:     prevEnabled,
			RateLimit:   toCFRateLimitPayload(rule.PreviousRateLimit),
		})
	default:
		err = g.deleteCustomFirewallRule(ctx, token, rule.ZoneID, rule.RulesetID, rule.RuleID)
	}
	if err != nil {
		return err
	}
	if rule.SeparatelyPersisted() && g.cfg.DeletePending != nil {
		if err := g.cfg.DeletePending(rule); err != nil {
			return err
		}
	}
	g.untrack(rule.RuleID)
	return nil
}

func (g *WAFApprovalGate) untrack(ruleID string) {
	g.mu.Lock()
	kept := g.appliedRules[:0]
	for _, r := range g.appliedRules {
		if r.RuleID != ruleID {
			kept = append(kept, r)
		}
	}
	g.appliedRules = kept
	g.mu.Unlock()
}

func (g *WAFApprovalGate) isApproverAllowed(approverID string) bool {
	for _, allowed := range g.cfg.AllowedApprovers {
		a := strings.TrimSpace(allowed)
		if a != "" && subtle.ConstantTimeCompare([]byte(approverID), []byte(a)) == 1 {
			return true
		}
	}
	return false
}

func (g *WAFApprovalGate) httpClient() *http.Client {
	if g.cfg.HTTPClient != nil {
		return g.cfg.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

type cfRateLimitPayload struct {
	Characteristics   []string `json:"characteristics"`
	Period            int      `json:"period"`
	RequestsPerPeriod int      `json:"requests_per_period"`
	MitigationTimeout int      `json:"mitigation_timeout"`
}

type cfCustomRulePayload struct {
	Action      string              `json:"action"`
	Expression  string              `json:"expression"`
	Description string              `json:"description"`
	Enabled     bool                `json:"enabled"`
	RateLimit   *cfRateLimitPayload `json:"ratelimit,omitempty"`
}

type cfDetailedRule struct {
	ID          string              `json:"id"`
	Action      string              `json:"action"`
	Expression  string              `json:"expression"`
	Description string              `json:"description"`
	Enabled     *bool               `json:"enabled"`
	RateLimit   *cfRateLimitPayload `json:"ratelimit,omitempty"`
}

type cfDetailedRuleset struct {
	ID    string           `json:"id"`
	Phase string           `json:"phase"`
	Rules []cfDetailedRule `json:"rules"`
}

type cfEntrypointCreatePayload struct {
	Rules []cfCustomRulePayload `json:"rules"`
}

func toCFRateLimitPayload(rl *WAFRateLimitSpec) *cfRateLimitPayload {
	if rl == nil {
		return nil
	}
	chars := rl.Characteristics
	if len(chars) == 0 {
		chars = []string{"ip.src"}
	}
	return &cfRateLimitPayload{
		Characteristics:   append([]string(nil), chars...),
		Period:            rl.PeriodSeconds,
		RequestsPerPeriod: rl.RequestsPerPeriod,
		MitigationTimeout: rl.MitigationTimeoutSeconds,
	}
}

func fromCFRateLimitPayload(rl *cfRateLimitPayload) *WAFRateLimitSpec {
	if rl == nil {
		return nil
	}
	return &WAFRateLimitSpec{
		RequestsPerPeriod:        rl.RequestsPerPeriod,
		PeriodSeconds:            rl.Period,
		MitigationTimeoutSeconds: rl.MitigationTimeout,
		Characteristics:          append([]string(nil), rl.Characteristics...),
	}
}

// InspectCustomRules lists live Cloudflare custom firewall and rate-limit rules for zoneID.
func (g *WAFApprovalGate) InspectCustomRules(ctx context.Context, zoneID string) ([]WAFLiveRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g == nil || !g.cfg.Enabled {
		return nil, ErrWAFActionDisabled
	}
	if g.vault == nil {
		return nil, ErrVaultRequired
	}
	zid := strings.TrimSpace(zoneID)
	if zid == "" {
		zid = strings.TrimSpace(g.cfg.ZoneID)
	}
	if zid == "" {
		return nil, errors.New("cloudflare: zone_id is required to inspect WAF rules")
	}

	// Prefer read-only token when configured; fall back to WAF write token.
	var token string
	if roRef := strings.TrimSpace(g.cfg.ReadOnlyTokenVaultRef); roRef != "" && g.vault.Has(roRef) {
		if t, err := g.vault.Get(roRef); err == nil && strings.TrimSpace(t) != "" {
			token = strings.TrimSpace(t)
		}
	}
	if token == "" {
		var err error
		token, err = g.resolveMinimalPrivilegeToken()
		if err != nil {
			return nil, err
		}
	}

	var out []WAFLiveRule
	for _, phase := range []string{WAFPhaseCustom, WAFPhaseRateLimit} {
		rs, found, err := g.fetchRulesetByPhase(ctx, token, zid, phase)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		for _, r := range rs.Rules {
			enabled := true
			if r.Enabled != nil {
				enabled = *r.Enabled
			}
			managed, reqID, exp := ParseKYUUWAFDescription(r.Description)
			out = append(out, WAFLiveRule{
				RuleID:      r.ID,
				RulesetID:   rs.ID,
				ZoneID:      zid,
				Phase:       phase,
				Backend:     WAFBackendCloudflare,
				Action:      WAFAction(r.Action),
				Expression:  r.Expression,
				Description: r.Description,
				Enabled:     enabled,
				KYUUManaged: managed,
				RequestID:   reqID,
				ExpiresAt:   exp,
				RateLimit:   fromCFRateLimitPayload(r.RateLimit),
			})
		}
	}
	return out, nil
}

// UpsertCustomRule validates a structured WAFRuleSpec, writes mandatory pre-execution Audit Ledger entries,
// and creates (POST/PUT) or modifies in-place (PATCH, saving previous expression for rollback) a Cloudflare WAF rule.
func (g *WAFApprovalGate) UpsertCustomRule(
	ctx context.Context,
	spec WAFRuleSpec,
	guard WAFRuleGuard,
	approval HumanApproval,
) (WAFAppliedRule, error) {
	if err := ctx.Err(); err != nil {
		return WAFAppliedRule{}, err
	}
	if err := g.validateEnabledInvariants(); err != nil {
		return WAFAppliedRule{}, err
	}

	spec.Backend = WAFBackendCloudflare
	norm, _, err := ValidateWAFRuleSpec(spec, guard)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	expr, err := CompileCloudflareExpression(norm)
	if err != nil {
		return WAFAppliedRule{}, err
	}

	zid := strings.TrimSpace(norm.ZoneID)
	if zid == "" {
		zid = strings.TrimSpace(g.cfg.ZoneID)
	}
	if zid == "" {
		return WAFAppliedRule{}, errors.New("cloudflare: zone_id is required")
	}

	now := approval.ApprovedAt.UTC()
	if approval.ApprovedAt.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := now.Add(norm.TTL)
	phase := norm.EffectiveCloudflarePhase()
	action := norm.EffectiveCloudflareAction()

	reqID := strings.TrimSpace(approval.RequestID)
	if reqID == "" {
		seed := fmt.Sprintf("%s:%s:%s:%s:%s", zid, phase, action, expr, now.Format(time.RFC3339Nano))
		reqID = "wafreq_" + core.ComputeFingerprint("cloudflare.waf.custom", zid, seed)[:16]
	}

	actor := firstCFString(norm.Actor, approval.ApproverID, "kyuu")
	targetLabel := zid
	if len(norm.Predicate.SourceCIDRs) > 0 {
		targetLabel = norm.Predicate.SourceCIDRs[0]
	} else if len(norm.Predicate.Hostnames) > 0 {
		targetLabel = norm.Predicate.Hostnames[0]
	}

	if norm.DryRun {
		if _, err := g.ledger.Append("cloudflare.waf.dry_run", actor, targetLabel, map[string]string{
			"request_id": reqID,
			"zone_id":    zid,
			"phase":      phase,
			"action":     string(action),
			"expression": expr,
			"rule_id":    norm.RuleID,
			"expires_at": expiresAt.Format(time.RFC3339),
			"reason":     norm.Reason,
		}); err != nil {
			return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF dry_run to ledger: %w", err)
		}
		return WAFAppliedRule{
			RequestID:  reqID,
			ZoneID:     zid,
			RuleID:     norm.RuleID,
			SourceIP:   firstSliceElem(norm.Predicate.SourceCIDRs),
			Action:     action,
			Expression: expr,
			ApproverID: strings.TrimSpace(approval.ApproverID),
			AppliedAt:  now,
			ExpiresAt:  expiresAt,
			Phase:      phase,
			Backend:    WAFBackendCloudflare,
		}, nil
	}

	approverID := strings.TrimSpace(approval.ApproverID)
	if approverID == "" {
		return WAFAppliedRule{}, ErrApprovalRequired
	}
	if !g.isApproverAllowed(approverID) {
		_, _ = g.ledger.Append("cloudflare.waf.approval_rejected", approverID, targetLabel, map[string]string{
			"request_id": reqID,
			"zone_id":    zid,
			"reason":     "approver_not_in_allowlist",
		})
		return WAFAppliedRule{}, ErrUnauthorizedApprover
	}

	token, err := g.resolveMinimalPrivilegeToken()
	if err != nil {
		return WAFAppliedRule{}, err
	}

	op := "create"
	if norm.RuleID != "" {
		op = "update"
	}

	g.mutationMu.Lock()
	defer g.mutationMu.Unlock()

	// For in-place PATCH updates, fetch & verify the existing rule (read-only GET) BEFORE
	// logging execution so non-existent rule lookups never write false execution entries.
	var existingRulesetID string
	var prev *cfDetailedRule
	if norm.RuleID != "" {
		rs, found, ferr := g.fetchRulesetByPhase(ctx, token, zid, phase)
		if ferr != nil {
			return WAFAppliedRule{}, ferr
		}
		if !found || rs.ID == "" {
			return WAFAppliedRule{}, fmt.Errorf("cloudflare: ruleset for phase %s not found; cannot update rule %s", phase, norm.RuleID)
		}
		for i := range rs.Rules {
			if rs.Rules[i].ID == norm.RuleID {
				prev = &rs.Rules[i]
				break
			}
		}
		if prev == nil {
			return WAFAppliedRule{}, fmt.Errorf("cloudflare: rule %s not found in ruleset %s", norm.RuleID, rs.ID)
		}
		if norm.Predicate.Behavior != nil {
			if managed, _, _ := ParseKYUUWAFDescription(prev.Description); !managed {
				return WAFAppliedRule{}, fmt.Errorf("cloudflare: rule %s was not created by KYUU; behavior rules never modify it", norm.RuleID)
			}
		}
		existingRulesetID = rs.ID
	}

	// Mandatory Ledger sequence BEFORE calling Cloudflare Rulesets API write endpoint: request -> approval -> execution.
	if _, err := g.ledger.Append("cloudflare.waf.request", actor, targetLabel, map[string]string{
		"request_id": reqID,
		"zone_id":    zid,
		"phase":      phase,
		"op":         op,
		"rule_id":    norm.RuleID,
		"action":     string(action),
		"expression": expr,
		"expires_at": expiresAt.Format(time.RFC3339),
		"anomaly_id": norm.AnomalyID,
		"reason":     norm.Reason,
	}); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF request to ledger: %w", err)
	}
	if _, err := g.ledger.Append("cloudflare.waf.approval", approverID, targetLabel, map[string]string{
		"request_id":  reqID,
		"approver_id": approverID,
		"approved_at": now.Format(time.RFC3339),
		"channel":     sanitizeCleanLabel(approval.Channel, "auto_defense"),
		"action":      string(action),
		"expires_at":  expiresAt.Format(time.RFC3339),
		"note":        core.SanitizeUntrustedText(firstCFString(approval.Note, norm.Reason), 120),
	}); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF approval to ledger: %w", err)
	}
	execAction := "cloudflare.waf.execution"
	if op == "update" {
		execAction = "cloudflare.waf.update"
	}
	if _, err := g.ledger.Append(execAction, approverID, targetLabel, map[string]string{
		"request_id":  reqID,
		"approver_id": approverID,
		"zone_id":     zid,
		"phase":       phase,
		"op":          op,
		"rule_id":     norm.RuleID,
		"action":      string(action),
		"expression":  expr,
		"expires_at":  expiresAt.Format(time.RFC3339),
	}); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append WAF execution to ledger: %w", err)
	}

	desc := fmt.Sprintf("KYUU auto-defense req=%s expires=%s", reqID, expiresAt.Format(time.RFC3339))
	if norm.Name != "" {
		desc = fmt.Sprintf("KYUU %s req=%s expires=%s", norm.Name, reqID, expiresAt.Format(time.RFC3339))
	}
	payload := cfCustomRulePayload{
		Action:      string(action),
		Expression:  expr,
		Description: desc,
		Enabled:     true,
		RateLimit:   toCFRateLimitPayload(norm.EffectiveCloudflareRateLimit()),
	}

	applied := WAFAppliedRule{
		RequestID:   reqID,
		ZoneID:      zid,
		SourceIP:    firstSliceElem(norm.Predicate.SourceCIDRs),
		Action:      action,
		Expression:  expr,
		ApproverID:  approverID,
		AppliedAt:   now,
		ExpiresAt:   expiresAt,
		Phase:       phase,
		Backend:     WAFBackendCloudflare,
		Description: desc,
	}

	if norm.RuleID != "" {
		if err := g.patchCustomFirewallRule(ctx, token, zid, existingRulesetID, norm.RuleID, payload); err != nil {
			return WAFAppliedRule{}, err
		}
		applied.RulesetID = existingRulesetID
		applied.RuleID = norm.RuleID
		// Refreshing a behavior rule extends the same KYUU rule. No previous state is kept, so expiry and
		// rollback delete the rule instead of restoring its earlier copy.
		if norm.Predicate.Behavior == nil {
			applied.WasUpdated = true
			applied.PreviousExpression = prev.Expression
			applied.PreviousAction = WAFAction(prev.Action)
			applied.PreviousDescription = prev.Description
			applied.PreviousEnabled = prev.Enabled
			applied.PreviousRateLimit = fromCFRateLimitPayload(prev.RateLimit)
		}
	} else {
		rsID, rID, perr := g.pushRulePayloadToPhase(ctx, token, zid, phase, reqID, payload)
		if perr != nil {
			return WAFAppliedRule{}, perr
		}
		applied.RulesetID = rsID
		applied.RuleID = rID
	}

	g.mu.Lock()
	replaced := false
	for i := range g.appliedRules {
		if g.appliedRules[i].RuleID == applied.RuleID && applied.RuleID != "" {
			g.appliedRules[i] = applied
			replaced = true
			break
		}
	}
	if !replaced {
		g.appliedRules = append(g.appliedRules, applied)
	}
	g.mu.Unlock()

	return applied, nil
}

func (g *WAFApprovalGate) fetchRulesetByPhase(ctx context.Context, token, zoneID, phase string) (cfDetailedRuleset, bool, error) {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.BaseURL), "/")
	getURL := fmt.Sprintf("%s/zones/%s/rulesets/phases/%s/entrypoint", base, url.PathEscape(zoneID), url.PathEscape(phase))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
	if err != nil {
		return cfDetailedRuleset{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return cfDetailedRuleset{}, false, fmt.Errorf("cloudflare: GET ruleset phase %s failed: %w", phase, err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return cfDetailedRuleset{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return cfDetailedRuleset{}, false, fmt.Errorf("cloudflare: GET ruleset phase %s returned HTTP %d", phase, resp.StatusCode)
	}
	var env cfEnvelope[cfDetailedRuleset]
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return cfDetailedRuleset{}, false, fmt.Errorf("cloudflare: decode ruleset phase %s: %w", phase, err)
	}
	if !env.Success {
		return cfDetailedRuleset{}, false, fmt.Errorf("cloudflare: GET ruleset phase %s returned success=false", phase)
	}
	return env.Result, true, nil
}

func (g *WAFApprovalGate) pushRulePayloadToPhase(ctx context.Context, token, zoneID, phase, fallbackID string, ruleBody cfCustomRulePayload) (rulesetID, ruleID string, err error) {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.BaseURL), "/")
	rawRule, err := json.Marshal(ruleBody)
	if err != nil {
		return "", "", err
	}
	postURL := fmt.Sprintf("%s/zones/%s/rulesets/phases/%s/entrypoint/rules",
		base, url.PathEscape(zoneID), url.PathEscape(phase))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, bytes.NewReader(rawRule))
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := g.httpClient().Do(httpReq)
	if err != nil {
		return "", "", unconfirmedWrite(fmt.Errorf("cloudflare: POST %s rule failed: %w", phase, err), false)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		putBody, _ := json.Marshal(cfEntrypointCreatePayload{Rules: []cfCustomRulePayload{ruleBody}})
		putURL := fmt.Sprintf("%s/zones/%s/rulesets/phases/%s/entrypoint",
			base, url.PathEscape(zoneID), url.PathEscape(phase))
		putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(putBody))
		if err != nil {
			return "", "", err
		}
		putReq.Header.Set("Authorization", "Bearer "+token)
		putReq.Header.Set("Content-Type", "application/json")

		putResp, err := g.httpClient().Do(putReq)
		if err != nil {
			return "", "", unconfirmedWrite(fmt.Errorf("cloudflare: PUT %s entrypoint failed: %w", phase, err), false)
		}
		respBytes, _ = io.ReadAll(io.LimitReader(putResp.Body, 2*1024*1024))
		_ = putResp.Body.Close()
		resp = putResp
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", writeStatusError(fmt.Errorf("cloudflare: rulesets API rejected rule with HTTP %d", resp.StatusCode), resp.StatusCode)
	}

	var env cfEnvelope[cfRuleset]
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return "", "", unconfirmedWrite(fmt.Errorf("cloudflare: decode ruleset response: %w", err), true)
	}
	if !env.Success {
		return "", "", unconfirmedWrite(errors.New("cloudflare: rulesets API returned success=false"), true)
	}
	rulesetID = env.Result.ID
	if len(env.Result.Rules) > 0 {
		ruleID = env.Result.Rules[len(env.Result.Rules)-1].ID
	}
	if ruleID == "" {
		ruleID = fallbackID
	}
	return rulesetID, ruleID, nil
}

func (g *WAFApprovalGate) patchCustomFirewallRule(ctx context.Context, token, zoneID, rulesetID, ruleID string, ruleBody cfCustomRulePayload) error {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.BaseURL), "/")
	rawRule, err := json.Marshal(ruleBody)
	if err != nil {
		return err
	}
	patchURL := fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s",
		base, url.PathEscape(zoneID), url.PathEscape(rulesetID), url.PathEscape(ruleID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(rawRule))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return unconfirmedWrite(fmt.Errorf("cloudflare: PATCH WAF rule %s failed: %w", ruleID, err), false)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return writeStatusError(fmt.Errorf("cloudflare: PATCH WAF rule %s returned HTTP %d", ruleID, resp.StatusCode), resp.StatusCode)
	}
	var env cfEnvelope[json.RawMessage]
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return unconfirmedWrite(fmt.Errorf("cloudflare: decode PATCH WAF rule response: %w", err), true)
	}
	if !env.Success {
		return unconfirmedWrite(errors.New("cloudflare: PATCH WAF rule returned success=false"), true)
	}
	return nil
}

func firstSliceElem(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func (g *WAFApprovalGate) pushCustomFirewallRule(ctx context.Context, token string, req WAFMitigationRequest, expr string) (rulesetID, ruleID string, err error) {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.BaseURL), "/")
	desc := fmt.Sprintf("KYUU approved mitigation req=%s expires=%s", req.RequestID, req.ExpiresAt.Format(time.RFC3339))
	ruleBody := cfCustomRulePayload{
		Action:      string(req.Action),
		Expression:  expr,
		Description: desc,
		Enabled:     true,
	}

	rawRule, err := json.Marshal(ruleBody)
	if err != nil {
		return "", "", err
	}

	postURL := fmt.Sprintf("%s/zones/%s/rulesets/phases/http_request_firewall_custom/entrypoint/rules",
		base, url.PathEscape(req.ZoneID))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, bytes.NewReader(rawRule))
	if err != nil {
		return "", "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := g.httpClient().Do(httpReq)
	if err != nil {
		return "", "", fmt.Errorf("cloudflare: POST custom firewall rule failed: %w", err)
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()

	// If zone has no custom firewall entrypoint ruleset yet, initialize entrypoint via PUT.
	if resp.StatusCode == http.StatusNotFound {
		putBody, _ := json.Marshal(cfEntrypointCreatePayload{Rules: []cfCustomRulePayload{ruleBody}})
		putURL := fmt.Sprintf("%s/zones/%s/rulesets/phases/http_request_firewall_custom/entrypoint",
			base, url.PathEscape(req.ZoneID))
		putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(putBody))
		if err != nil {
			return "", "", err
		}
		putReq.Header.Set("Authorization", "Bearer "+token)
		putReq.Header.Set("Content-Type", "application/json")

		putResp, err := g.httpClient().Do(putReq)
		if err != nil {
			return "", "", fmt.Errorf("cloudflare: PUT custom firewall entrypoint failed: %w", err)
		}
		respBytes, _ = io.ReadAll(io.LimitReader(putResp.Body, 2*1024*1024))
		_ = putResp.Body.Close()
		resp = putResp
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("cloudflare: rulesets API rejected rule with HTTP %d", resp.StatusCode)
	}

	var env cfEnvelope[cfRuleset]
	if err := json.Unmarshal(respBytes, &env); err != nil {
		return "", "", fmt.Errorf("cloudflare: decode ruleset response: %w", err)
	}
	if !env.Success {
		return "", "", errors.New("cloudflare: rulesets API returned success=false")
	}

	rulesetID = env.Result.ID
	if len(env.Result.Rules) > 0 {
		ruleID = env.Result.Rules[len(env.Result.Rules)-1].ID
	}
	if ruleID == "" {
		ruleID = req.RequestID
	}
	return rulesetID, ruleID, nil
}

func (g *WAFApprovalGate) deleteCustomFirewallRule(ctx context.Context, token, zoneID, rulesetID, ruleID string) error {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.BaseURL), "/")
	delURL := fmt.Sprintf("%s/zones/%s/rulesets/%s/rules/%s",
		base, url.PathEscape(zoneID), url.PathEscape(rulesetID), url.PathEscape(ruleID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, delURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := g.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: DELETE expired WAF rule failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		return fmt.Errorf("cloudflare: DELETE expired WAF rule returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func validatePublicAttackerIP(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrInvalidAttackerIP
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", ErrInvalidAttackerIP
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return "", ErrInvalidAttackerIP
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return "", ErrInvalidAttackerIP
		}
		if b[0] == 0 || b[0] >= 224 {
			return "", ErrInvalidAttackerIP
		}
	}
	return addr.String(), nil
}
