package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// ActionWAFRule is the persisted enforcement kind for autonomous WAF create/modify actions.
const ActionWAFRule ActionKind = "waf_rule"

// ModeApproveOnly queues validated WAF/firewall actions as pending human approval instead of executing immediately.
const ModeApproveOnly Mode = "approve_only"

const (
	LedgerHotDeployWAFRefused = "hotdeploy.waf_refused"
	LedgerHotDeployWAFQueued  = "hotdeploy.waf_queued"
	LedgerHotDeployWAFDrafted = "hotdeploy.waf_drafted"
	LedgerHotDeployWAFApplied = "hotdeploy.waf_applied"
	LedgerHotDeployFWRefused  = "hotdeploy.firewall_refused"
	LedgerHotDeployRollback   = "hotdeploy.rollback"
)

// HotDeployConfig configures the unified WAF modification & atomic firewall hot-deployment controller.
type HotDeployConfig struct {
	Mode                   Mode // observe, dry_run, approve_only, auto
	AllowWAFModify         bool
	AllowFirewallHotDeploy bool
	Enforcer               *Enforcer
	CloudflareGate         *cloudflare.WAFApprovalGate
	LocalWAF               *cloudflare.LocalWAFDriver
	DecoyTargets           []string // the servers with the websites behind LocalWAF, see sendToDecoy
	WAFGuard               cloudflare.WAFRuleGuard
	WAFApproverID          string // defaults to cloudflare.AutoDefenseApproverID
	Store                  EnforcementStore
	Ledger                 AuditLedger
	DefaultTTL             time.Duration
	MaxTTL                 time.Duration
	ApprovalTTL            time.Duration
	Actor                  string
	Clock                  func() time.Time
	NewID                  func() string
	OnWAFApplied           func(rule cloudflare.WAFAppliedRule)
	OnWAFRevoked           func(ruleID string)
	// WAFApprovers is cloudflare.waf.allowed_approvers: the people who may approve a queued Cloudflare rule.
	WAFApprovers []string
	// RecheckWAF applies the current configuration to a queued request before ApproveWAFRule compiles it.
	RecheckWAF RecheckWAFFunc
}

// HotDeployController is the single policy-gated facade invoked by auto-awakened KYUU agents,
// deterministic playbooks, and CLI/daemon handlers to inspect, author/modify WAF rules,
// atomically hot-deploy firewall rules, expire TTLs, and roll back any change.
type HotDeployController struct {
	mu  sync.Mutex
	cfg HotDeployConfig
}

// FirewallRuleView is a redaction-safe summary of one active host/SSH firewall rule.
type FirewallRuleView struct {
	ActionID      string     `json:"action_id"`
	TargetID      string     `json:"target_id"`
	Kind          string     `json:"kind"`
	Subject       string     `json:"subject"`
	Backend       string     `json:"backend,omitempty"`
	Chain         string     `json:"chain,omitempty"`
	Status        string     `json:"status"`
	Summary       string     `json:"summary"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	RollbackToken string     `json:"rollback_token,omitempty"`
}

// DefenseSnapshot captures live WAF and firewall posture for agent inspection before making changes.
type DefenseSnapshot struct {
	Mode                   string                   `json:"mode"`
	AllowWAFModify         bool                     `json:"allow_waf_modify"`
	AllowFirewallHotDeploy bool                     `json:"allow_firewall_hot_deploy"`
	CloudflareEnabled      bool                     `json:"cloudflare_enabled"`
	LocalWAFBackend        string                   `json:"local_waf_backend,omitempty"`
	CloudflareRules        []cloudflare.WAFLiveRule `json:"cloudflare_rules,omitempty"`
	LocalWAFRules          []cloudflare.WAFLiveRule `json:"local_waf_rules,omitempty"`
	FirewallRules          []FirewallRuleView       `json:"firewall_rules,omitempty"`
	ActiveActions          []core.EnforcementRecord `json:"active_actions,omitempty"`
	ProtectedCIDRs         []string                 `json:"protected_cidrs,omitempty"`
	Warnings               []string                 `json:"warnings,omitempty"`
}

// WAFRuleDeployRequest requests creating or updating (when Spec.RuleID is set) a WAF rule.
type WAFRuleDeployRequest struct {
	Spec         cloudflare.WAFRuleSpec `json:"spec"`
	ModeOverride Mode                   `json:"mode_override,omitempty"`
	ForceDryRun  bool                   `json:"force_dry_run,omitempty"`
	// Confirmed, Deed and Ask are those of a Candidate, for a rule that KYUU makes by itself.
	Confirmed bool           `json:"confirmed,omitempty"`
	Deed      core.Deed      `json:"deed,omitempty"`
	Ask       core.AskReason `json:"ask,omitempty"`
}

// WAFRuleDeployResult reports the structured outcome of DeployWAFRule.
type WAFRuleDeployResult struct {
	ActionID      string               `json:"action_id"`
	RuleID        string               `json:"rule_id,omitempty"`
	RulesetID     string               `json:"ruleset_id,omitempty"`
	Backend       string               `json:"backend"`
	Phase         string               `json:"phase,omitempty"`
	ZoneID        string               `json:"zone_id,omitempty"`
	TargetID      string               `json:"target_id,omitempty"`
	Status        string               `json:"status"` // applied|simulated|queued_approval|drafted|refused|failed
	Action        cloudflare.WAFAction `json:"action"`
	Expression    string               `json:"expression,omitempty"`
	Updated       bool                 `json:"updated,omitempty"`
	Reused        bool                 `json:"reused,omitempty"` // the action already existed; nothing was queued or applied
	Validated     bool                 `json:"validated"`
	Reloaded      bool                 `json:"reloaded"`
	RollbackToken string               `json:"rollback_token,omitempty"`
	ExpiresAt     *time.Time           `json:"expires_at,omitempty"`
	LedgerHash    string               `json:"ledger_hash,omitempty"`
	RefusalReason string               `json:"refusal_reason,omitempty"`
	GuardNotes    []string             `json:"guard_notes,omitempty"`
	Summary       string               `json:"summary"`
	Error         string               `json:"error,omitempty"`
}

// FirewallHotDeployRequest specifies one firewall rule to hot-deploy atomically on a local or SSH target.
type FirewallHotDeployRequest struct {
	TargetID     string         `json:"target_id"`
	Kind         ActionKind     `json:"kind"` // block_source|restrict_service_port|rate_limit_port|block_oob_egress
	Source       string         `json:"source,omitempty"`
	Port         int            `json:"port,omitempty"`
	Proto        string         `json:"proto,omitempty"`
	Service      string         `json:"service,omitempty"`
	RatePerSec   int            `json:"rate_per_sec,omitempty"`
	Burst        int            `json:"burst,omitempty"`
	Domains      []string       `json:"domains,omitempty"`
	Suffixes     []string       `json:"suffixes,omitempty"`
	Except       []string       `json:"except,omitempty"`
	AllowCIDRs   []string       `json:"allow_cidrs,omitempty"`
	Edge         bool           `json:"edge,omitempty"`
	Backend      string         `json:"backend,omitempty"` // "", "nftables", "iptables", "pf"
	TTL          time.Duration  `json:"ttl,omitempty"`
	DryRun       bool           `json:"dry_run,omitempty"`
	Confirmed    bool           `json:"confirmed,omitempty"`
	Severity     core.RiskLevel `json:"severity,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	AnomalyID    string         `json:"anomaly_id,omitempty"`
	Actor        string         `json:"actor,omitempty"`
	ModeOverride Mode           `json:"mode_override,omitempty"`
	// Deed, Ask and Began are those of a Candidate.
	Deed  core.Deed      `json:"deed,omitempty"`
	Ask   core.AskReason `json:"ask,omitempty"`
	Began string         `json:"began,omitempty"`
}

// FirewallHotDeployResult reports the structured outcome of HotDeployFirewallRule.
type FirewallHotDeployResult struct {
	ActionID      string     `json:"action_id"`
	TargetID      string     `json:"target_id"`
	Kind          string     `json:"kind"`
	Subject       string     `json:"subject"`
	Backend       string     `json:"backend,omitempty"`
	Status        string     `json:"status"` // applied|simulated|queued_approval|drafted|refused|failed
	RulesApplied  int        `json:"rules_applied"`
	Reused        bool       `json:"reused,omitempty"` // the action already existed; nothing was queued or applied
	Validated     bool       `json:"validated"`
	Atomic        bool       `json:"atomic"`
	RollbackToken string     `json:"rollback_token,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	LedgerHash    string     `json:"ledger_hash,omitempty"`
	RefusalReason string     `json:"refusal_reason,omitempty"`
	Summary       string     `json:"summary"`
	Error         string     `json:"error,omitempty"`
}

// RollbackResult reports the outcome of RollbackAction for either a WAF or firewall action.
type RollbackResult struct {
	ActionID         string `json:"action_id"`
	RuleID           string `json:"rule_id,omitempty"`
	Layer            string `json:"layer"` // "waf" or "firewall"
	Backend          string `json:"backend,omitempty"`
	Status           string `json:"status"`
	RestoredPrevious bool   `json:"restored_previous,omitempty"`
	LedgerHash       string `json:"ledger_hash,omitempty"`
	Summary          string `json:"summary"`
	Error            string `json:"error,omitempty"`
}

// ExpiryReport summarizes the WAF rules that ExpireWAF removed.
type ExpiryReport struct {
	ExpiredCloudflareWAF []string `json:"expired_cloudflare_waf,omitempty"`
	ExpiredLocalWAF      []string `json:"expired_local_waf,omitempty"`
	Errors               []string `json:"errors,omitempty"`
}

// NewHotDeployController validates cfg and builds a ready HotDeployController.
func NewHotDeployController(cfg HotDeployConfig) (*HotDeployController, error) {
	if cfg.Ledger == nil {
		return nil, errors.New("containment: audit ledger is required for HotDeployController")
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeObserve
	}
	switch cfg.Mode {
	case ModeObserve, ModeDryRun, ModeApproveOnly, ModeAuto:
	default:
		return nil, fmt.Errorf("containment: unsupported hot-deploy mode %q (want observe, dry_run, approve_only, or auto)", cfg.Mode)
	}
	if cfg.MaxTTL <= 0 || cfg.MaxTTL > MaxBlockTTL {
		cfg.MaxTTL = MaxBlockTTL
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultBlockTTL
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		cfg.DefaultTTL = cfg.MaxTTL
	}
	if cfg.ApprovalTTL <= 0 {
		cfg.ApprovalTTL = core.DefaultEnforcementApprovalTTL
	}
	if cfg.WAFGuard.MaxTTL <= 0 || cfg.WAFGuard.MaxTTL > cfg.MaxTTL {
		cfg.WAFGuard.MaxTTL = cfg.MaxTTL
	}
	if strings.TrimSpace(cfg.WAFApproverID) == "" {
		cfg.WAFApproverID = cloudflare.AutoDefenseApproverID
	}
	if strings.TrimSpace(cfg.Actor) == "" {
		cfg.Actor = cloudflare.AutoDefenseApproverID
	}
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.NewID == nil {
		cfg.NewID = newEnforceID
	}
	return &HotDeployController{cfg: cfg}, nil
}

// InspectDefenseState inspects live Cloudflare WAF rules, local Nginx/Caddy WAF rules,
// host/SSH firewall rules, and active enforcement records.
func (c *HotDeployController) InspectDefenseState(ctx context.Context, targetID, zoneID string) (DefenseSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return DefenseSnapshot{}, err
	}
	snap := DefenseSnapshot{
		Mode:                   string(c.cfg.Mode),
		AllowWAFModify:         c.cfg.AllowWAFModify,
		AllowFirewallHotDeploy: c.cfg.AllowFirewallHotDeploy,
		CloudflareEnabled:      c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled(),
	}
	for _, p := range c.cfg.WAFGuard.ProtectedCIDRs {
		if p.IsValid() {
			snap.ProtectedCIDRs = append(snap.ProtectedCIDRs, p.String())
		}
	}

	if c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled() {
		rules, err := c.cfg.CloudflareGate.InspectCustomRules(ctx, zoneID)
		if err != nil {
			snap.Warnings = append(snap.Warnings, "cloudflare inspect: "+core.SanitizeUntrustedText(err.Error(), 160))
		} else {
			snap.CloudflareRules = rules
		}
	}
	if c.cfg.LocalWAF != nil && c.cfg.LocalWAF.Enabled() {
		snap.LocalWAFBackend = c.cfg.LocalWAF.Backend()
		rules, err := c.cfg.LocalWAF.Inspect(ctx)
		if err != nil {
			snap.Warnings = append(snap.Warnings, "local_waf inspect: "+core.SanitizeUntrustedText(err.Error(), 160))
		} else {
			snap.LocalWAFRules = rules
		}
	}

	if c.cfg.Store != nil {
		recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{
			Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying, core.EnforcementPending},
			Limit:    100,
		})
		if err != nil {
			snap.Warnings = append(snap.Warnings, "store list: "+core.SanitizeUntrustedText(err.Error(), 160))
		} else {
			snap.ActiveActions = recs
			for _, rec := range recs {
				if rec.Kind == string(ActionWAFRule) {
					continue
				}
				if targetID != "" && rec.TargetID != "" && rec.TargetID != targetID {
					continue
				}
				snap.FirewallRules = append(snap.FirewallRules, FirewallRuleView{
					ActionID:      rec.ID,
					TargetID:      rec.TargetID,
					Kind:          rec.Kind,
					Subject:       rec.Subject,
					Backend:       firstNonEmpty(rec.Receipts["host.backend"], rec.Receipts["host.channel"]),
					Status:        string(rec.Status),
					Summary:       rec.Summary,
					ExpiresAt:     rec.ExpiresAt,
					RollbackToken: rec.ID,
				})
			}
		}
	}

	if c.cfg.Enforcer != nil && strings.TrimSpace(targetID) != "" {
		rc, err := c.cfg.Enforcer.InspectHost(ctx, strings.TrimSpace(targetID))
		if err != nil {
			if !errors.Is(err, ErrEnforcementNoChannel) {
				snap.Warnings = append(snap.Warnings, "host inspect "+targetID+": "+core.SanitizeUntrustedText(err.Error(), 160))
			}
		} else if rc.OK() {
			seenIDs := make(map[string]bool, len(snap.FirewallRules))
			for _, fr := range snap.FirewallRules {
				seenIDs[fr.ActionID] = true
			}
			for _, ir := range rc.InspectRules {
				if seenIDs[ir.ID] {
					continue
				}
				var exp *time.Time
				if ir.Expires != "" {
					if t, perr := time.Parse(time.RFC3339, ir.Expires); perr == nil {
						u := t.UTC()
						exp = &u
					}
				}
				snap.FirewallRules = append(snap.FirewallRules, FirewallRuleView{
					ActionID:      ir.ID,
					TargetID:      targetID,
					Kind:          firstNonEmpty(ir.Kind, "host_firewall"),
					Subject:       ir.Summary,
					Backend:       rc.Backend,
					Chain:         ir.Chain,
					Status:        string(core.EnforcementActive),
					Summary:       ir.Summary,
					ExpiresAt:     exp,
					RollbackToken: ir.ID,
				})
			}
		}
	}
	return snap, nil
}

// PreviewWAFRule validates and compiles spec against anti-lockout guards without mutating any backend.
func (c *HotDeployController) PreviewWAFRule(spec cloudflare.WAFRuleSpec) (cloudflare.WAFRulePreview, error) {
	return cloudflare.PreviewWAFRule(spec, c.cfg.WAFGuard)
}

// SameWAFRule reports whether spec still gives the rule of an action. The addresses of the owner that the rule leaves
// alone are not compared: it gets the current ones when it is written again.
func (c *HotDeployController) SameWAFRule(spec cloudflare.WAFRuleSpec, rec core.EnforcementRecord) bool {
	now, err := cloudflare.PreviewWAFRule(spec, guardFor(c.cfg.WAFGuard, strings.Fields(rec.Receipts[receiptWAFOwners])))
	return err == nil && now.Expression == rec.Receipts["waf.expression"] && string(now.Action) == rec.Receipts["waf.action"]
}

// DeployWAFRule validates and creates/modifies a WAF rule across Cloudflare or local Nginx/Caddy,
// respecting mode, AllowWAFModify policy, anti-lockout guards, pre-write Audit Ledger, and rollback metadata.
func (c *HotDeployController) DeployWAFRule(ctx context.Context, req WAFRuleDeployRequest) (WAFRuleDeployResult, error) {
	if err := ctx.Err(); err != nil {
		return WAFRuleDeployResult{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	mode, err := c.effectiveMode(ctx, req.ModeOverride)
	if err != nil {
		actor := firstNonEmpty(req.Spec.Actor, c.cfg.Actor)
		entry, _ := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFRefused, actor, firstNonEmpty(req.Spec.ZoneID, req.Spec.TargetID, req.Spec.Backend, "waf"), map[string]string{
			"mode_override": string(req.ModeOverride),
			"reason":        core.SanitizeUntrustedText(err.Error(), 200),
		})
		return WAFRuleDeployResult{
			Status:        "refused",
			RefusalReason: err.Error(),
			LedgerHash:    entry.Hash,
			Summary:       "WAF rule rejected: no valid mode",
			Error:         err.Error(),
		}, err
	}
	if (req.ForceDryRun || req.Spec.DryRun) && (mode == ModeAuto || mode == ModeApproveOnly) {
		mode = ModeDryRun
	}

	resolvedBackend, err := c.resolveWAFBackend(req.Spec.Backend)
	if err != nil {
		return WAFRuleDeployResult{Status: "refused", RefusalReason: err.Error(), Error: err.Error()}, err
	}

	spec := req.Spec
	spec.Backend = resolvedBackend
	if isKYUUIdentity(firstNonEmpty(spec.Actor, c.cfg.Actor)) {
		spec = c.withDecoy(spec, req)
	}
	guard := c.cfg.WAFGuard
	norm, guardNotes, err := cloudflare.ValidateWAFRuleSpec(spec, guard)
	if err != nil {
		actor := firstNonEmpty(req.Spec.Actor, c.cfg.Actor)
		entry, _ := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFRefused, actor, firstNonEmpty(req.Spec.ZoneID, req.Spec.TargetID, resolvedBackend), map[string]string{
			"backend": resolvedBackend,
			"reason":  core.SanitizeUntrustedText(err.Error(), 200),
		})
		return WAFRuleDeployResult{
			Backend:       resolvedBackend,
			ZoneID:        req.Spec.ZoneID,
			TargetID:      req.Spec.TargetID,
			Status:        "refused",
			RefusalReason: err.Error(),
			LedgerHash:    entry.Hash,
			Summary:       "WAF rule rejected by validation or anti-lockout guard",
			Error:         err.Error(),
		}, err
	}

	expr, err := cloudflare.CompileCloudflareExpression(norm)
	if err != nil {
		return WAFRuleDeployResult{Backend: resolvedBackend, Status: "refused", RefusalReason: err.Error(), Error: err.Error()}, err
	}

	now := c.cfg.Clock().UTC()
	exp := now.Add(norm.TTL)
	actionID, key := c.cfg.NewID(), wafRecordKey(norm, expr)
	actor := firstNonEmpty(norm.Actor, c.cfg.Actor)
	phase := norm.EffectiveCloudflarePhase()
	effAction := norm.EffectiveCloudflareAction()

	baseRes := WAFRuleDeployResult{
		ActionID:   actionID,
		RuleID:     norm.RuleID,
		Backend:    resolvedBackend,
		Phase:      phase,
		ZoneID:     norm.ZoneID,
		TargetID:   norm.TargetID,
		Action:     effAction,
		Expression: expr,
		Validated:  true,
		ExpiresAt:  &exp,
		GuardNotes: guardNotes,
	}

	if len(wafSources(norm)) == 0 {
		req.Deed = "" // no part of an attack
	}

	// Policy gate: refuse live execution if WAF modification is disabled.
	if !c.cfg.AllowWAFModify && mode != ModeObserve && mode != ModeDryRun {
		entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFRefused, actor, firstNonEmpty(norm.ZoneID, norm.TargetID, resolvedBackend), map[string]string{
			"action_id":  actionID,
			"backend":    resolvedBackend,
			"expression": expr,
			"reason":     "waf_modify_disabled",
		})
		if lerr != nil {
			return baseRes, lerr
		}
		baseRes.Status = "refused"
		baseRes.RefusalReason = "waf_modify_disabled"
		baseRes.LedgerHash = entry.Hash
		baseRes.Summary = "WAF modification blocked: allow_waf_modify is disabled by policy"
		return baseRes, nil
	}

	// Observe / dry-run modes never touch external WAF or reload proxies.
	if mode == ModeObserve || mode == ModeDryRun {
		status := "drafted"
		stEnum := core.EnforcementDrafted
		ledgerAct := LedgerHotDeployWAFDrafted
		if mode == ModeDryRun {
			status = "simulated"
			stEnum = core.EnforcementSimulated
		}
		entry, lerr := writeLedger(c.cfg.Ledger, ledgerAct, actor, firstNonEmpty(norm.ZoneID, norm.TargetID, resolvedBackend), map[string]string{
			"action_id":  actionID,
			"mode":       string(mode),
			"backend":    resolvedBackend,
			"action":     string(effAction),
			"expression": expr,
			"expires_at": exp.Format(time.RFC3339),
			"reason":     norm.Reason,
		})
		if lerr != nil {
			return baseRes, lerr
		}
		if _, err := c.persistWAFRecord(ctx, actionID, key, norm, req.Deed, stEnum, actor, now, &exp, nil); err != nil {
			baseRes.Status = "failed"
			baseRes.Error = err.Error()
			return baseRes, err
		}
		baseRes.Status = status
		baseRes.LedgerHash = entry.Hash
		baseRes.Summary = fmt.Sprintf("WAF rule %s (%s on %s)", status, effAction, resolvedBackend)
		return baseRes, nil
	}

	var owners []core.Owner
	approver, asks := c.cfg.WAFApproverID, "" // asks is why a person decides, whatever the mode is
	if isKYUUIdentity(actor) {
		if owners, err = c.owners(ctx); err != nil {
			baseRes.Status, baseRes.Error = "failed", err.Error()
			return baseRes, err
		}
		word, werr := c.lastWord(ctx, key, now)
		if werr != nil {
			baseRes.Status, baseRes.Error = "failed", werr.Error()
			return baseRes, werr
		}
		if word != nil && word.Status == core.EnforcementRejected && !req.Deed.Worse(word.Deed) {
			baseRes.Status, baseRes.RefusalReason, baseRes.Summary = "refused", refusedBefore(*word), "WAF rule not asked for again"
			return baseRes, nil
		}
		if c.cfg.Enforcer != nil {
			if req.Ask, err = c.cfg.Enforcer.stillAsks(ctx, firstNonEmpty(norm.TargetID, norm.ZoneID), req.Deed, req.Ask); err != nil {
				baseRes.Status, baseRes.Error = "failed", err.Error()
				return baseRes, err
			}
		}
		d := c.judgeWAF(norm, req)
		if d.Verdict == VerdictDeny {
			entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFRefused, actor, firstNonEmpty(norm.ZoneID, norm.TargetID, resolvedBackend), map[string]string{
				"action_id": actionID, "backend": resolvedBackend, "expression": expr, "reason": d.Reason, "detail": d.Detail,
			})
			baseRes.Status, baseRes.RefusalReason, baseRes.LedgerHash = "refused", d.Reason+": "+d.Detail, entry.Hash
			baseRes.Summary = fmt.Sprintf("WAF rule refused (%s)", d.Reason)
			return baseRes, lerr
		}
		if d.Verdict == VerdictAsk {
			asks = d.Reason
		}
		if word != nil {
			asks = string(core.AskUndoneBefore)
		}
		if o := ownerIn(owners, wafSources(norm)...); o != nil {
			asks = askAbout(o)
		}
		if asks != "" && mode == ModeAuto {
			mode = ModeApproveOnly
		} else if asks == "" && mode == ModeApproveOnly {
			if mode, approver, err = c.allowedWAF(ctx, norm, req.Deed); err != nil {
				baseRes.Status, baseRes.Error = "failed", err.Error()
				return baseRes, err
			}
		}
	}

	if norm.Predicate.Crowd != nil && mode == ModeAuto {
		mode = ModeApproveOnly // it turns visitors away
		asks = firstNonEmpty(asks, string(core.AskAllVisitors))
	}

	var waiting *core.EnforcementRecord
	if reusesOpenAction(mode, actor) {
		open, ok, oerr := c.openAction(ctx, key, now, func(rec core.EnforcementRecord) bool {
			if norm.RuleID == "" {
				return true
			}
			// An update names the rule it changes, so it is an action of its own. It only takes the place of the same one.
			was, read := wafSpecOf(rec)
			return mode == ModeAuto && rec.Status == core.EnforcementPending && read && was.RuleID == norm.RuleID
		})
		if oerr != nil {
			baseRes.Status = "failed"
			baseRes.Error = oerr.Error()
			return baseRes, oerr
		}
		switch {
		case ok && open.Status == core.EnforcementPending && isKYUUIdentity(actor) && !forAPerson(open):
			waiting, actionID, baseRes.ActionID = &open, open.ID, open.ID
		case ok:
			return reusedWAFRule(baseRes, open), nil
		}
	}

	// Approve-only mode persists pending record for human approval without applying.
	if mode == ModeApproveOnly {
		approvalExp := now.Add(c.cfg.ApprovalTTL)
		receipts, rerr := c.queuedWAFReceipts(norm, expr, spec)
		if rerr != nil {
			return baseRes, rerr
		}
		if asks != "" {
			receipts[receiptWAFAsks] = asks
		}
		rec, rerr := c.wafRecord(ctx, actionID, key, norm, req.Deed, core.EnforcementPending, actor, now, &approvalExp, receipts)
		if rerr != nil {
			baseRes.Status, baseRes.Error = "failed", rerr.Error()
			return baseRes, rerr
		}
		tell := true
		if waiting != nil {
			if !supersedes(rec, *waiting) {
				return reusedWAFRule(baseRes, *waiting), nil
			}
			tell = rec.Deed.Worse(waiting.Deed)
			succeed(&rec, *waiting)
		}
		entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFQueued, actor, firstNonEmpty(norm.ZoneID, norm.TargetID, resolvedBackend), map[string]string{
			"action_id":  actionID,
			"backend":    resolvedBackend,
			"action":     string(effAction),
			"expression": expr,
			"expires_at": approvalExp.Format(time.RFC3339),
		})
		if lerr != nil {
			return baseRes, lerr
		}
		if err := c.storeRequest(ctx, rec, waiting); err != nil {
			baseRes.Status, baseRes.Error = "failed", err.Error()
			return baseRes, err
		}
		if c.cfg.Enforcer != nil {
			if asks == "" && isKYUUIdentity(actor) {
				_ = c.cfg.Enforcer.holdSources(ctx, &rec, norm) // its own record says what became of it
			}
			if tell && rec.Status == core.EnforcementPending {
				c.cfg.Enforcer.notify(ctx, rec, core.NoticePending)
			}
		}
		baseRes.Status = "queued_approval"
		baseRes.ExpiresAt = &approvalExp
		baseRes.LedgerHash = entry.Hash
		baseRes.Summary = fmt.Sprintf("WAF rule queued for operator approval (%s on %s)", effAction, resolvedBackend)
		return baseRes, nil
	}

	// Defense-in-depth: never fall through to live execution unless explicitly in ModeAuto.
	if mode != ModeAuto {
		baseRes.Status = "refused"
		baseRes.RefusalReason = fmt.Sprintf("mode %q does not permit live execution", mode)
		baseRes.Summary = "WAF rule refused: non-auto mode cannot execute live changes"
		return baseRes, fmt.Errorf("%w: mode %q cannot execute live WAF changes", ErrEnforcementInvalid, mode)
	}

	// Live execution (ModeAuto + AllowWAFModify == true).
	norm, expr, spared := spareOwners(norm, expr, guard, owners)
	baseRes.Expression = expr
	failed := "Cloudflare WAF rule deployment failed"
	switch resolvedBackend {
	case cloudflare.WAFBackendCloudflare:
		if c.cfg.CloudflareGate == nil || !c.cfg.CloudflareGate.Enabled() {
			baseRes.Status = "drafted"
			baseRes.RefusalReason = "cloudflare_waf_not_enabled"
			baseRes.Summary = "Cloudflare WAF gate is disabled; rule drafted only"
			return baseRes, cloudflare.ErrWAFActionDisabled
		}
	case cloudflare.WAFBackendLocalNginx, cloudflare.WAFBackendLocalCaddy:
		if c.cfg.LocalWAF == nil || !c.cfg.LocalWAF.Enabled() {
			baseRes.Status = "drafted"
			baseRes.RefusalReason = "local_waf_not_enabled"
			baseRes.Summary = "Local reverse-proxy WAF driver is disabled; rule drafted only"
			return baseRes, cloudflare.ErrLocalWAFDisabled
		}
		failed = "Local reverse-proxy WAF rule deployment failed and rolled back"
	default:
		baseRes.Status = "drafted"
		baseRes.RefusalReason = "no_waf_backend_configured"
		baseRes.Summary = "No WAF backend configured; rule drafted only"
		return baseRes, nil
	}
	applied, err := c.writeOwnWAFRule(ctx, actionID, key, norm, req.Deed, expr, spared, actor, approver, now, exp, waiting)
	if err != nil {
		if waiting != nil && errors.Is(err, ErrEnforcementNotPending) {
			// A person decided on the request at this moment.
			if decided, gerr := c.cfg.Store.GetEnforcementRecord(context.WithoutCancel(ctx), waiting.ID); gerr == nil {
				return reusedWAFRule(baseRes, decided), nil
			}
		}
		baseRes.Status, baseRes.Error, baseRes.Summary = "failed", err.Error(), failed
		if errors.Is(err, ErrWAFRuleUnconfirmed) {
			baseRes.RollbackToken = actionID
			baseRes.Summary = "Cloudflare did not confirm the WAF rule; it is looked up again"
		}
		return baseRes, err
	}
	if resolvedBackend == cloudflare.WAFBackendCloudflare && c.cfg.OnWAFApplied != nil {
		c.cfg.OnWAFApplied(applied)
	}

	receipts := appliedWAFReceipts(resolvedBackend, applied)
	if len(spared) > 0 {
		receipts[receiptWAFOwners] = strings.Join(spared, " ")
	}
	details := map[string]string{
		"action_id":  actionID,
		"rule_id":    applied.RuleID,
		"ruleset_id": applied.RulesetID,
		"backend":    resolvedBackend,
		"updated":    strconv.FormatBool(applied.WasUpdated),
		"action":     string(applied.Action),
		"expires_at": applied.ExpiresAt.UTC().Format(time.RFC3339),
	}
	if waiting != nil {
		details["waited_since"] = formatPtr(&waiting.CreatedAt)
	}
	entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployWAFApplied, actor, firstNonEmpty(applied.ZoneID, norm.TargetID, resolvedBackend), details)
	if lerr != nil {
		return baseRes, lerr
	}

	appliedExp := applied.ExpiresAt.UTC()
	rec, storeErr := c.persistWAFRecord(ctx, actionID, key, norm, req.Deed, core.EnforcementActive, actor, now, &appliedExp, receipts)
	if c.cfg.Enforcer != nil && isKYUUIdentity(actor) {
		c.cfg.Enforcer.notify(ctx, rec, core.NoticeExecuted)
	}

	baseRes.RuleID = applied.RuleID
	baseRes.RulesetID = applied.RulesetID
	baseRes.ZoneID = applied.ZoneID
	baseRes.Status = "applied"
	baseRes.Updated = applied.WasUpdated
	baseRes.Reloaded = true
	baseRes.RollbackToken = actionID
	baseRes.ExpiresAt = &appliedExp
	baseRes.LedgerHash = entry.Hash
	verb := "deployed"
	if applied.WasUpdated {
		verb = "updated"
	}
	baseRes.Summary = fmt.Sprintf("WAF rule %s (%s on %s, rule=%s, expires=%s)", verb, applied.Action, resolvedBackend, applied.RuleID, appliedExp.Format(time.RFC3339))
	if storeErr != nil {
		baseRes.Error = storeErr.Error()
		return baseRes, storeErr
	}
	return baseRes, nil
}

// reusedWAFRule answers a request with the action that stands in for it.
func reusedWAFRule(res WAFRuleDeployResult, open core.EnforcementRecord) WAFRuleDeployResult {
	res.ActionID, res.RuleID, res.ExpiresAt, res.Reused = open.ID, open.Receipts["waf.rule_id"], open.ExpiresAt, true
	res.Action = cloudflare.WAFAction(firstNonEmpty(open.Receipts["waf.action"], string(res.Action)))
	res.Status, res.RollbackToken, res.Summary = describeReused(open)
	return res
}

// writeOwnWAFRule writes a rule of the automatic mode. The record comes first: when the answer is lost, or KYUU dies, the
// rule can be live, and the record is what finds and removes it. waiting is the request that the rule carries out.
func (c *HotDeployController) writeOwnWAFRule(
	ctx context.Context, id, key string, norm cloudflare.WAFRuleSpec, deed core.Deed, expr string, spared []string, actor, approver string,
	now, expires time.Time, waiting *core.EnforcementRecord,
) (cloudflare.WAFAppliedRule, error) {
	if norm.Backend != cloudflare.WAFBackendCloudflare {
		approver, norm.RuleID = actor, firstNonEmpty(norm.RuleID, localWAFRuleID(norm, id))
	}
	receipts := wafShownReceipts(norm, expr, c.wafZone(norm))
	receipts["waf.request_id"], receipts["waf.rule_id"], receipts[receiptWAFWrite] = id, norm.RuleID, wafWriteSent
	if len(spared) > 0 {
		receipts[receiptWAFOwners] = strings.Join(spared, " ")
	}
	receipts["approval.approver"], receipts["approval.approved_at"] = approver, now.Format(time.RFC3339)
	if err := c.notePreviousRule(ctx, norm, receipts); err != nil {
		return cloudflare.WAFAppliedRule{}, err
	}
	if waiting != nil {
		// An approval of the same moment finds the request taken, or is first.
		taken := *waiting
		taken.Status, taken.UpdatedAt = core.EnforcementApplying, now
		if err := c.swapWAF(ctx, &taken, *waiting); err != nil {
			return cloudflare.WAFAppliedRule{}, err
		}
	}
	if _, err := c.persistWAFRecord(ctx, id, key, norm, deed, core.EnforcementApplying, actor, now, &expires, receipts); err != nil {
		return cloudflare.WAFAppliedRule{}, err
	}
	mode, err := c.effectiveMode(ctx, "")
	if err == nil && !adds(mode) {
		err = ErrEnforcementPaused // see carryOut
	}
	var applied cloudflare.WAFAppliedRule
	if err == nil {
		applied, err = c.writeWAFRule(ctx, norm, approver, "auto_defense", id, now)
	}
	if err == nil || c.cfg.Store == nil {
		return applied, err
	}
	db := context.WithoutCancel(ctx)
	sent, gerr := c.cfg.Store.GetEnforcementRecord(db, id)
	if gerr != nil {
		return applied, errors.Join(err, gerr)
	}
	applied, _, err = c.settleFailedWrite(db, sent, actor, err)
	return applied, err
}

// DeployAntiARTEXReconTrapWAF deploys the Anti-ARTEX credential-bridge / OpenAPI recon trap WAF preset.
func (c *HotDeployController) DeployAntiARTEXReconTrapWAF(ctx context.Context, opts cloudflare.AntiARTEXWAFOptions, modeOverride Mode) (WAFRuleDeployResult, error) {
	return c.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec:         cloudflare.BuildAntiARTEXReconTrapWAFRule(opts),
		ModeOverride: modeOverride,
		ForceDryRun:  opts.DryRun,
	})
}

// DeployAntiARTEXProxyBypassWAF deploys the Anti-ARTEX proxy-bypass header (HeaderExists) WAF preset.
func (c *HotDeployController) DeployAntiARTEXProxyBypassWAF(ctx context.Context, opts cloudflare.AntiARTEXWAFOptions, modeOverride Mode) (WAFRuleDeployResult, error) {
	return c.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec:         cloudflare.BuildAntiARTEXProxyBypassWAFRule(opts),
		ModeOverride: modeOverride,
		ForceDryRun:  opts.DryRun,
	})
}

// DeployAntiOCRCaptchaWAF deploys the Anti-OCR CAPTCHA/auth challenge or rate-limit WAF preset.
func (c *HotDeployController) DeployAntiOCRCaptchaWAF(ctx context.Context, opts cloudflare.AntiOCRWAFOptions, modeOverride Mode) (WAFRuleDeployResult, error) {
	return c.DeployWAFRule(ctx, WAFRuleDeployRequest{
		Spec:         cloudflare.BuildAntiOCRCaptchaChallengeWAFRule(opts),
		ModeOverride: modeOverride,
		ForceDryRun:  opts.DryRun,
	})
}

// HotDeployFirewallRule validates and atomically hot-deploys a firewall rule via Enforcer + HostChannel
// (local nftables/iptables/pf or remote SSH kyuu-enforce), with immutable anti-lockout guards and rollback.
func (c *HotDeployController) HotDeployFirewallRule(ctx context.Context, req FirewallHotDeployRequest) (FirewallHotDeployResult, error) {
	if err := ctx.Err(); err != nil {
		return FirewallHotDeployResult{}, err
	}
	if c.cfg.Enforcer == nil {
		return FirewallHotDeployResult{Status: "failed", Error: ErrEnforcementNoChannel.Error()}, ErrEnforcementNoChannel
	}

	actor := firstNonEmpty(strings.TrimSpace(req.Actor), c.cfg.Actor)
	mode, err := c.effectiveMode(ctx, req.ModeOverride)
	if err != nil {
		entry, _ := writeLedger(c.cfg.Ledger, LedgerHotDeployFWRefused, actor, firstNonEmpty(req.TargetID, "edge"), map[string]string{
			"kind":          string(req.Kind),
			"mode_override": string(req.ModeOverride),
			"reason":        core.SanitizeUntrustedText(err.Error(), 200),
		})
		return FirewallHotDeployResult{
			TargetID:      req.TargetID,
			Kind:          string(req.Kind),
			Status:        "refused",
			RefusalReason: err.Error(),
			LedgerHash:    entry.Hash,
			Summary:       "Firewall rule rejected: no valid mode",
			Error:         err.Error(),
		}, err
	}
	if req.DryRun && (mode == ModeAuto || mode == ModeApproveOnly) {
		mode = ModeDryRun
	}

	cand, err := buildFirewallCandidate(req)
	cand.Deed, cand.Ask, cand.Began = req.Deed, req.Ask, req.Began
	if err != nil {
		return FirewallHotDeployResult{
			TargetID:      req.TargetID,
			Kind:          string(req.Kind),
			Status:        "refused",
			RefusalReason: err.Error(),
			Error:         err.Error(),
		}, err
	}

	if isKYUUIdentity(actor) {
		cand = c.cfg.Enforcer.wholeClient(cand)
	}

	// Always run immutable anti-lockout classifier check before policy gate so guard violations surface clearly.
	decision := c.cfg.Enforcer.Classify(cand)
	if decision.Verdict == VerdictDeny {
		entry, _ := writeLedger(c.cfg.Ledger, LedgerHotDeployFWRefused, actor, firstNonEmpty(cand.TargetID, "edge")+" "+cand.Subject(), map[string]string{
			"kind":   string(cand.Kind),
			"reason": decision.Reason,
			"detail": decision.Detail,
		})
		return FirewallHotDeployResult{
			TargetID:      cand.TargetID,
			Kind:          string(cand.Kind),
			Subject:       cand.Subject(),
			Status:        "refused",
			RefusalReason: decision.Reason + ": " + decision.Detail,
			LedgerHash:    entry.Hash,
			Summary:       fmt.Sprintf("Firewall rule refused by anti-lockout guard (%s)", decision.Reason),
		}, nil
	}

	if res, ok := c.sendToDecoy(ctx, cand, req, mode, actor); ok {
		return res, nil
	}

	if !c.cfg.AllowFirewallHotDeploy && mode != ModeObserve && mode != ModeDryRun {
		entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployFWRefused, actor, firstNonEmpty(cand.TargetID, "edge")+" "+cand.Subject(), map[string]string{
			"kind":   string(cand.Kind),
			"reason": "firewall_hot_deploy_disabled",
		})
		if lerr != nil {
			return FirewallHotDeployResult{}, lerr
		}
		return FirewallHotDeployResult{
			TargetID:      cand.TargetID,
			Kind:          string(cand.Kind),
			Subject:       cand.Subject(),
			Status:        "refused",
			RefusalReason: "firewall_hot_deploy_disabled",
			LedgerHash:    entry.Hash,
			Summary:       "Firewall hot-deploy blocked: allow_firewall_hot_deploy is disabled by policy",
		}, nil
	}

	ttl := req.TTL
	if ttl <= 0 {
		ttl = c.cfg.DefaultTTL
	}
	if ttl > c.cfg.MaxTTL {
		return FirewallHotDeployResult{
			TargetID:      cand.TargetID,
			Kind:          string(cand.Kind),
			Subject:       cand.Subject(),
			Status:        "refused",
			RefusalReason: fmt.Sprintf("ttl %s exceeds ceiling %s", ttl, c.cfg.MaxTTL),
		}, fmt.Errorf("%w: ttl %s exceeds max %s", ErrEnforcementInvalid, ttl, c.cfg.MaxTTL)
	}

	if isKYUUIdentity(actor) && adds(mode) {
		word, werr := c.cfg.Enforcer.lastWord(ctx, cand)
		res := FirewallHotDeployResult{TargetID: cand.TargetID, Kind: string(cand.Kind), Subject: cand.Subject()}
		if werr != nil {
			res.Status, res.Error = "failed", werr.Error()
			return res, werr
		}
		if word != nil && word.Status == core.EnforcementRejected && !cand.Deed.Worse(word.Deed) {
			res.Status, res.RefusalReason, res.Summary = "refused", refusedBefore(*word), "Firewall rule not asked for again"
			return res, nil
		}
	}

	now := c.cfg.Clock().UTC()
	stored := func() {}
	reused := func(open core.EnforcementRecord) FirewallHotDeployResult {
		res := FirewallHotDeployResult{
			ActionID:  open.ID,
			TargetID:  open.TargetID,
			Kind:      open.Kind,
			Subject:   open.Subject,
			Backend:   firstNonEmpty(open.Receipts["host.backend"], open.Receipts["host.channel"]),
			Reused:    true,
			Validated: true,
			ExpiresAt: open.ExpiresAt,
		}
		res.Status, res.RollbackToken, res.Summary = describeReused(open)
		return res
	}
	var waiting *core.EnforcementRecord
	if reusesOpenAction(mode, actor) {
		c.mu.Lock()
		stored = sync.OnceFunc(c.mu.Unlock)
		defer stored()
		open, ok, oerr := c.openAction(ctx, cand.Key, now, func(rec core.EnforcementRecord) bool {
			if mode == ModeAuto && rec.Status == core.EnforcementPending {
				_, same := c.cfg.Enforcer.join(rec, cand)
				return same
			}
			// In auto mode a port or egress restriction keeps its own lifetime: this path does not renew the open one.
			return (mode == ModeApproveOnly || !cand.Renewable()) && c.cfg.Enforcer.covers(rec, cand)
		})
		if oerr != nil {
			return FirewallHotDeployResult{
				TargetID: cand.TargetID, Kind: string(cand.Kind), Subject: cand.Subject(), Status: "failed", Error: oerr.Error(),
			}, oerr
		}
		if ok && open.Status != core.EnforcementPending {
			return reused(open), nil
		}
		if ok {
			waiting = &open
		}
	}

	st, execErr := c.cfg.Enforcer.direct(ctx, cand, wish{ttl: ttl, actor: actor, backend: req.Backend, waiting: waiting, list: true}, mode)
	stored() // nobody waits for the answer of a server
	if st == nil && execErr == nil {
		open, gerr := c.cfg.Store.GetEnforcementRecord(ctx, waiting.ID)
		return reused(open), gerr
	}
	out, execErr := c.cfg.Enforcer.carryOutStep(ctx, st, execErr)
	rec := out.Record
	if st == nil {
		rec.TargetID, rec.Kind, rec.Subject = cand.TargetID, string(cand.Kind), cand.Subject()
	}
	backend := firstNonEmpty(rec.Receipts["host.backend"], rec.Receipts["host.channel"], req.Backend)
	rulesApplied, _ := strconv.Atoi(rec.Receipts["host.rules"])

	res := FirewallHotDeployResult{
		ActionID:      rec.ID,
		TargetID:      rec.TargetID,
		Kind:          rec.Kind,
		Subject:       rec.Subject,
		Backend:       backend,
		RulesApplied:  rulesApplied,
		Validated:     true,
		Atomic:        backend == "nftables" || backend == "pf",
		ExpiresAt:     rec.ExpiresAt,
		RollbackToken: rec.ID,
	}

	switch out.Event {
	case EventUnconfirmed:
		res.Status, res.RollbackToken, res.Summary = describeReused(rec)
		res.Error = rec.Error
	case EventExecuted:
		res.Status = "applied"
		res.Summary = fmt.Sprintf("Firewall rule hot-deployed (%s %s on %s, rules=%d)", rec.Kind, rec.Subject, firstNonEmpty(rec.TargetID, "edge"), rulesApplied)
	case EventSimulated:
		res.Status = "simulated"
		res.Summary = fmt.Sprintf("Firewall rule simulated (%s %s)", rec.Kind, rec.Subject)
	case EventDrafted:
		res.Status = "drafted"
		res.Summary = fmt.Sprintf("Firewall rule drafted (%s %s)", rec.Kind, rec.Subject)
	case EventQueued:
		res.Status, res.RollbackToken = "queued_approval", ""
		why := rec.Reason
		if rec.Owner != nil {
			why = rec.Owner.Whose()
		}
		res.Summary = fmt.Sprintf("Firewall rule queued for approval (%s %s: %s)", rec.Kind, rec.Subject, why)
	case EventRefused:
		res.Status = "refused"
		res.RefusalReason = out.Decision.Reason + ": " + out.Decision.Detail
		res.Summary = fmt.Sprintf("Firewall rule refused (%s)", out.Decision.Reason)
	default:
		res.Status = "failed"
		if execErr != nil {
			res.Error = execErr.Error()
		} else {
			res.Error = rec.Error
		}
		res.Summary = fmt.Sprintf("Firewall rule hot-deploy failed (%s %s)", rec.Kind, rec.Subject)
	}
	if entries, lerr := c.cfg.Ledger.List(); lerr == nil && len(entries) > 0 {
		res.LedgerHash = entries[len(entries)-1].Hash
	}
	return res, execErr
}

// RollbackAction rolls back any active firewall or WAF action by ActionID, RollbackToken, or WAF RuleID.
func (c *HotDeployController) RollbackAction(ctx context.Context, idOrToken, actor, reason string) (RollbackResult, error) {
	if err := ctx.Err(); err != nil {
		return RollbackResult{}, err
	}
	key := strings.TrimSpace(idOrToken)
	if key == "" {
		return RollbackResult{Status: "failed", Error: "action_id is required"}, ErrActionNotFound
	}
	cleanActor := firstNonEmpty(strings.TrimSpace(actor), c.cfg.Actor)

	if c.cfg.Store != nil {
		rec, err := c.lookupActionRecord(ctx, key)
		if err == nil {
			if rec.Kind == string(ActionWAFRule) {
				return c.rollbackWAFRecord(ctx, rec, cleanActor, reason)
			}
			if c.cfg.Enforcer != nil {
				rolled, rerr := c.cfg.Enforcer.Rollback(ctx, rec.ID, cleanActor, reason)
				res := RollbackResult{
					ActionID: rolled.ID,
					Layer:    "firewall",
					Backend:  firstNonEmpty(rolled.Receipts["host.backend"], rolled.Receipts["host.channel"]),
					Status:   string(rolled.Status),
					Summary:  fmt.Sprintf("Rolled back firewall action %s (%s %s)", rolled.ID, rolled.Kind, rolled.Subject),
				}
				if rerr != nil {
					res.Status = "failed"
					res.Error = rerr.Error()
					return res, rerr
				}
				if entries, lerr := c.cfg.Ledger.List(); lerr == nil && len(entries) > 0 {
					res.LedgerHash = entries[len(entries)-1].Hash
				}
				return res, nil
			}
		}
	}

	// Fallback: allow rolling back a local WAF rule directly by rule_id even without store persistence.
	if c.cfg.LocalWAF.CanRemove() && strings.HasPrefix(key, "lwaf_") {
		restored, err := c.cfg.LocalWAF.RollbackRule(ctx, key, cleanActor)
		if err != nil {
			return RollbackResult{RuleID: key, Layer: "waf", Backend: c.cfg.LocalWAF.Backend(), Status: "failed", Error: err.Error()}, err
		}
		return RollbackResult{
			RuleID:           key,
			Layer:            "waf",
			Backend:          c.cfg.LocalWAF.Backend(),
			Status:           "rolled_back",
			RestoredPrevious: restored,
			Summary:          fmt.Sprintf("Rolled back local WAF rule %s", key),
		}, nil
	}

	return RollbackResult{ActionID: key, Status: "failed", Error: ErrActionNotFound.Error()}, ErrActionNotFound
}

// ListActiveActions returns persisted WAF and firewall enforcement records filtered by status ("active"|"pending"|"all").
func (c *HotDeployController) ListActiveActions(ctx context.Context, statusFilter string, limit int) ([]core.EnforcementRecord, error) {
	if c.cfg.Store == nil {
		return nil, nil
	}
	var f core.EnforcementFilter
	f.Limit = limit
	switch strings.ToLower(strings.TrimSpace(statusFilter)) {
	case "", "active":
		f.Statuses = []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying}
	case "pending":
		f.Statuses = []core.EnforcementStatus{core.EnforcementPending}
	case "all":
	default:
		f.Statuses = []core.EnforcementStatus{core.EnforcementStatus(strings.ToLower(strings.TrimSpace(statusFilter)))}
	}
	return c.cfg.Store.ListEnforcementRecords(ctx, f)
}

// ExpireWAF removes the rules at Cloudflare and on the local proxy that are over. The Enforcer has its own ExpireDue for
// the rules on the servers.
func (c *HotDeployController) ExpireWAF(ctx context.Context, now time.Time) ExpiryReport {
	now = now.UTC()
	var rep ExpiryReport

	revokedCF := make(map[string]bool)
	revoked, err := c.cfg.CloudflareGate.RevokeExpired(ctx, now)
	rep.ExpiredCloudflareWAF = append(rep.ExpiredCloudflareWAF, revoked...)
	if err != nil {
		rep.Errors = append(rep.Errors, "cloudflare_waf: "+err.Error())
	}
	for _, rid := range revoked {
		revokedCF[rid] = true
		if c.cfg.OnWAFRevoked != nil {
			c.cfg.OnWAFRevoked(rid)
		}
	}

	revokedLocal := make(map[string]bool)
	revoked, err = c.cfg.LocalWAF.RevokeExpired(ctx, now)
	rep.ExpiredLocalWAF = append(rep.ExpiredLocalWAF, revoked...)
	if err != nil {
		rep.Errors = append(rep.Errors, "local_waf: "+err.Error())
	}
	for _, rid := range revoked {
		revokedLocal[rid] = true
	}

	if c.cfg.Store != nil {
		c.expireWAFRecords(ctx, now, &rep, revokedCF, revokedLocal)
	}
	return rep
}

func modeRestrictiveness(m Mode) (int, bool) {
	switch m {
	case ModeAuto:
		return 0, true
	case ModeApproveOnly:
		return 1, true
	case ModeDryRun:
		return 2, true
	case ModeObserve:
		return 3, true
	default:
		return 0, false
	}
}

// Stricter returns the mode of the two that lets KYUU do less.
func Stricter(a, b Mode) Mode {
	ra, _ := modeRestrictiveness(a)
	if rb, _ := modeRestrictiveness(b); rb > ra {
		return b
	}
	return a
}

// effectiveMode is the strictest of the configured mode, the one of the request and the runtime mode, which can have
// changed since the controller was made.
func (c *HotDeployController) effectiveMode(ctx context.Context, override Mode) (Mode, error) {
	mode, err := c.resolveEffectiveMode(override)
	if err != nil || c.cfg.Store == nil {
		return mode, err
	}
	return RuntimeMode(ctx, c.cfg.Store, mode)
}

func (c *HotDeployController) resolveEffectiveMode(override Mode) (Mode, error) {
	base := c.cfg.Mode
	baseRank, ok := modeRestrictiveness(base)
	if !ok {
		return ModeObserve, fmt.Errorf("%w: unsupported controller mode %q", ErrEnforcementInvalid, base)
	}
	ov := Mode(strings.ToLower(strings.TrimSpace(string(override))))
	if ov == "" {
		return base, nil
	}
	ovRank, ok := modeRestrictiveness(ov)
	if !ok {
		return ModeObserve, fmt.Errorf("%w: unsupported mode_override %q (want observe, dry_run, approve_only, or auto)", ErrEnforcementInvalid, override)
	}
	if ovRank < baseRank {
		return ModeObserve, fmt.Errorf("%w: mode_override %q cannot escalate beyond configured mode %q", ErrEnforcementInvalid, ov, base)
	}
	return ov, nil
}

func (c *HotDeployController) resolveWAFBackend(raw string) (string, error) {
	norm, err := cloudflare.NormalizeWAFBackend(raw)
	if err != nil {
		return "", err
	}
	if norm != cloudflare.WAFBackendAuto {
		return norm, nil
	}
	if c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled() {
		return cloudflare.WAFBackendCloudflare, nil
	}
	if c.cfg.LocalWAF != nil && c.cfg.LocalWAF.Enabled() {
		return c.cfg.LocalWAF.Backend(), nil
	}
	return cloudflare.WAFBackendCloudflare, nil
}

// PageRuleBackend returns where a rule for one page of a site goes: Cloudflare if that is in front of the site, else the
// nginx or Caddy beside KYUU. It is empty when neither is set up.
func (c *HotDeployController) PageRuleBackend(atCloudflare bool) string {
	edge := c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled()
	local := c.cfg.LocalWAF != nil && c.cfg.LocalWAF.Enabled()
	switch {
	case edge && (atCloudflare || !local):
		return cloudflare.WAFBackendCloudflare
	case local:
		return c.cfg.LocalWAF.Backend()
	}
	return ""
}

// CheckPageRule reports what keeps the nginx or Caddy beside KYUU from a rule about a page. It changes nothing.
func (c *HotDeployController) CheckPageRule(ctx context.Context, backend string) error {
	if backend == cloudflare.WAFBackendCloudflare || c.cfg.LocalWAF == nil {
		return nil
	}
	return c.cfg.LocalWAF.CheckCrowdRule(ctx)
}

// CanStopVisitors reports whether a rule of the website has somewhere to go: Cloudflare, or the nginx or Caddy beside KYUU.
func (c *HotDeployController) CanStopVisitors() bool {
	return c.cfg.CloudflareGate != nil && c.cfg.CloudflareGate.Enabled() || c.cfg.LocalWAF != nil && c.cfg.LocalWAF.Enabled()
}

// reusesOpenAction reports whether an action that is already open stands in for the same request. In auto mode this
// holds for automatic defense only: a person who applies a rule again wants the new lifetime.
func reusesOpenAction(mode Mode, actor string) bool {
	return mode == ModeApproveOnly || (mode == ModeAuto && isKYUUIdentity(actor))
}

// lastWord returns the last rule under key that a person undid or refused, as long as KYUU keeps to that.
func (c *HotDeployController) lastWord(ctx context.Context, key string, now time.Time) (*core.EnforcementRecord, error) {
	if c.cfg.Store == nil {
		return nil, nil
	}
	recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: key})
	return lastWord(recs, now), err
}

func refusedBefore(rec core.EnforcementRecord) string {
	return fmt.Sprintf("%s refused the same action %s, KYUU does not ask again before %s", rec.Actor, rec.ID, formatPtr(rec.ExpiresAt))
}

// openAction returns the action under key that is in effect or else waits for approval, if same accepts it. As in
// Enforcer.Process, the caller leaves it as it is, severity, reason and expiry stay those of the first signal, unless KYUU
// now carries out by itself what waits.
// The caller holds c.mu until its own action is stored, so that two wakes cannot both find none.
func (c *HotDeployController) openAction(ctx context.Context, key string, now time.Time, same func(core.EnforcementRecord) bool) (core.EnforcementRecord, bool, error) {
	if c.cfg.Store == nil {
		return core.EnforcementRecord{}, false, nil
	}
	recs, err := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Key:      key,
		Statuses: []core.EnforcementStatus{core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive},
	})
	if err != nil {
		return core.EnforcementRecord{}, false, err
	}
	var waiting *core.EnforcementRecord
	for _, rec := range recs {
		// The write of an approved WAF rule is unconfirmed whatever its approval window was.
		over := ended(rec, now) && (rec.Status != core.EnforcementApplying || rec.Kind != string(ActionWAFRule))
		switch {
		case over || rec.Undo != nil || !same(rec):
		case rec.Status != core.EnforcementPending:
			return rec, true, nil
		case waiting == nil:
			waiting = &rec
		}
	}
	if waiting == nil {
		return core.EnforcementRecord{}, false, nil
	}
	return *waiting, true, nil
}

// describeReused is the outcome of a request that an open action already covers.
func describeReused(rec core.EnforcementRecord) (status, rollbackToken, summary string) {
	what := rec.Kind + " " + rec.Subject
	switch rec.Status {
	case core.EnforcementPending:
		return "queued_approval", "", fmt.Sprintf("Already waiting for approval as %s (%s)", rec.ID, what)
	case core.EnforcementApplying:
		return "failed", rec.ID, fmt.Sprintf("Not confirmed yet as %s (%s); it is looked up again", rec.ID, what)
	case core.EnforcementActive:
	default:
		return "refused", "", fmt.Sprintf("%s decided on %s (%s) meanwhile: %s", firstNonEmpty(rec.Actor, "a person"), rec.ID, what, rec.Status)
	}
	summary = fmt.Sprintf("Already in effect as %s (%s)", rec.ID, what)
	if rec.ExpiresAt != nil {
		summary += " until " + rec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return "applied", rec.ID, summary
}

// wafRecordKey names a rule by its expression without the exceptions for the owner. With them, an address that KYUU sees
// for the first time would put the same rule at Cloudflare once more.
func wafRecordKey(spec cloudflare.WAFRuleSpec, expr string) string {
	return candidateKey(ActionWAFRule, firstNonEmpty(spec.ZoneID, spec.TargetID, spec.Backend), core.ComputeFingerprint("waf", spec.Backend, expr)[:12])
}

func (c *HotDeployController) persistWAFRecord(
	ctx context.Context,
	actionID, key string,
	spec cloudflare.WAFRuleSpec,
	deed core.Deed,
	status core.EnforcementStatus,
	actor string,
	now time.Time,
	expiresAt *time.Time,
	receipts map[string]string,
) (core.EnforcementRecord, error) {
	rec, err := c.wafRecord(ctx, actionID, key, spec, deed, status, actor, now, expiresAt, receipts)
	if err == nil {
		err = c.storeRequest(ctx, rec, nil)
	}
	return rec, err
}

// storeRequest stores a record, in the place of the request that waited if there is one.
func (c *HotDeployController) storeRequest(ctx context.Context, rec core.EnforcementRecord, waiting *core.EnforcementRecord) error {
	if c.cfg.Store == nil {
		return nil
	}
	if waiting != nil {
		return c.swapWAF(ctx, &rec, *waiting)
	}
	return c.cfg.Store.PutEnforcementRecord(ctx, rec)
}

func (c *HotDeployController) wafRecord(
	ctx context.Context,
	actionID, key string,
	spec cloudflare.WAFRuleSpec,
	deed core.Deed,
	status core.EnforcementStatus,
	actor string,
	now time.Time,
	expiresAt *time.Time,
	receipts map[string]string,
) (core.EnforcementRecord, error) {
	rawSpec, _ := json.Marshal(spec)
	verdict := VerdictExecute
	if receipts[receiptWAFAsks] != "" {
		verdict = VerdictAsk
	}
	rec := core.EnforcementRecord{
		ID:        actionID,
		Key:       key,
		Kind:      string(ActionWAFRule),
		TargetID:  firstNonEmpty(spec.TargetID, spec.ZoneID),
		Subject:   core.SanitizeUntrustedText(wafSubject(spec), 80),
		Summary:   wafSummary(spec),
		Status:    status,
		Verdict:   string(verdict),
		Reason:    firstNonEmpty(receipts[receiptWAFAsks], spec.Reason, "auto_defense_waf"),
		Deed:      deed,
		Severity:  core.RiskHigh,
		Source:    "auto_defense",
		SourceRef: spec.AnomalyID,
		Candidate: string(rawSpec),
		Channels:  []string{spec.Backend},
		Receipts:  receipts,
		Actor:     actor,
		Auto:      status != core.EnforcementPending && isKYUUIdentity(actor),
		CreatedAt: now,
		UpdatedAt: now,
		ExpiresAt: expiresAt,
	}
	var err error
	if status == core.EnforcementPending {
		err = c.noteOwner(ctx, &rec)
	}
	return rec, err
}

// wafSubject names a rule by what it is about.
func wafSubject(spec cloudflare.WAFRuleSpec) string {
	p := spec.Predicate
	switch {
	case spec.RuleID != "" || spec.Name != "":
		return firstNonEmpty(spec.RuleID, spec.Name)
	case len(p.SourceCIDRs) > 0:
		return p.SourceCIDRs[0]
	case len(p.PathPrefixes) > 0:
		return p.PathPrefixes[0]
	case p.Crowd != nil:
		return strings.Join(append(slices.Clone(p.Methods), p.Crowd.Path), " ")
	case len(p.UserAgentContains) > 0:
		return "ua:" + p.UserAgentContains[0]
	case len(p.HeaderExists) > 0:
		return "hdr:" + p.HeaderExists[0]
	}
	return string(spec.Action)
}

func wafSummary(spec cloudflare.WAFRuleSpec) string {
	return core.SanitizeUntrustedText(firstNonEmpty(spec.Reason, fmt.Sprintf("%s %s (%s)", spec.Backend, spec.Action, wafSubject(spec))), 120)
}

func wafSources(spec cloudflare.WAFRuleSpec) []string {
	return slices.Concat(spec.Predicate.SourceIPs, spec.Predicate.SourceCIDRs)
}

// judgeWAF judges a rule that KYUU makes by itself. One against sources is judged as their block on a server is.
func (c *HotDeployController) judgeWAF(norm cloudflare.WAFRuleSpec, req WAFRuleDeployRequest) Decision {
	if req.Ask != "" {
		return decide(VerdictAsk, string(req.Ask), req.Ask.String())
	}
	sources := wafSources(norm)
	if len(sources) == 0 && norm.Predicate.Behavior == nil { // the configuration turns on those about a behavior
		return ask(core.AskAllVisitors, "the rule is not about a source")
	}
	if c.cfg.Enforcer != nil {
		for _, source := range sources {
			d := c.cfg.Enforcer.Classify(Candidate{
				Kind: ActionBlockSource, Key: "waf", TargetID: norm.TargetID, Severity: core.RiskHigh, Source: "auto_defense", Confirmed: req.Confirmed,
				Block: &SourceBlockSpec{TargetID: norm.TargetID, Source: source, Edge: true},
			})
			if d.Verdict != VerdictExecute {
				return d
			}
		}
	}
	return decide(VerdictExecute, "attack_seen", "")
}

// allowedWAF returns the mode for a rule against an attack about which a person decided, and who approves the rule then.
func (c *HotDeployController) allowedWAF(ctx context.Context, norm cloudflare.WAFRuleSpec, deed core.Deed) (Mode, string, error) {
	if c.cfg.Enforcer == nil || len(wafSources(norm)) == 0 {
		return ModeApproveOnly, "", nil
	}
	a, err := c.cfg.Enforcer.allowed(ctx, firstNonEmpty(norm.TargetID, norm.ZoneID), deed)
	if a == nil {
		return ModeApproveOnly, "", err
	}
	if norm.Backend != cloudflare.WAFBackendCloudflare {
		return ModeAuto, a.Actor, err
	}
	approver, ok := MatchWAFApprover(c.cfg.WAFApprovers, a.Actor)
	if !ok {
		return ModeApproveOnly, "", err
	}
	return ModeAuto, approver, err
}

// noteOwner says in a request for approval whether it is against an address of the owner.
func (c *HotDeployController) noteOwner(ctx context.Context, rec *core.EnforcementRecord) error {
	owners, err := c.owners(ctx)
	rec.Owner = ownerIn(owners, blockedSources(*rec)...)
	return err
}

// owners lists the addresses of the owner.
func (c *HotDeployController) owners(ctx context.Context) ([]core.Owner, error) {
	if c.cfg.Enforcer == nil {
		return nil, nil
	}
	return c.cfg.Enforcer.Owners(ctx)
}

// spareOwners lets a rule without a source, which is against everybody who does something, leave the owner alone. It
// returns the rule, its expression and the addresses that were added. An address that the proxy cannot match, or that
// makes the expression too long, is not among them.
func spareOwners(norm cloudflare.WAFRuleSpec, expr string, guard cloudflare.WAFRuleGuard, owners []core.Owner) (cloudflare.WAFRuleSpec, string, []string) {
	var spared []string
	for _, o := range owners {
		if o.Removed || o.How == core.SeenVisitors || o.How == core.OwnerServer || o.Guess() || len(spared) == MaxEnforceAllows || len(norm.Predicate.SourceCIDRs) > 0 {
			continue
		}
		next, _, err := cloudflare.ValidateWAFRuleSpec(norm, guardFor(guard, []string{o.Address}))
		if err != nil {
			continue
		}
		if longer, err := cloudflare.CompileCloudflareExpression(next); err == nil && longer != expr {
			norm, expr, spared = next, longer, append(spared, o.Address)
		}
	}
	return norm, expr, spared
}

// guardFor adds addresses of the owner to those that a rule without a source leaves alone.
func guardFor(guard cloudflare.WAFRuleGuard, owners []string) cloudflare.WAFRuleGuard {
	guard.ProtectedCIDRs = slices.Clone(guard.ProtectedCIDRs)
	for _, o := range owners {
		if p, err := core.ParseAddrOrPrefix(o); err == nil {
			guard.ProtectedCIDRs = append(guard.ProtectedCIDRs, p)
		}
	}
	return guard
}

func (c *HotDeployController) lookupActionRecord(ctx context.Context, idOrRule string) (core.EnforcementRecord, error) {
	rec, err := c.cfg.Store.GetEnforcementRecord(ctx, idOrRule)
	if err == nil {
		return rec, nil
	}
	recs, lerr := c.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementPending, core.EnforcementApplying},
	})
	if lerr != nil {
		return core.EnforcementRecord{}, err
	}
	for _, r := range recs {
		if r.Receipts["waf.rule_id"] == idOrRule || r.Receipts["waf.request_id"] == idOrRule {
			return r, nil
		}
	}
	return core.EnforcementRecord{}, err
}

func wafAppliedRuleFromRecord(rec core.EnforcementRecord) cloudflare.WAFAppliedRule {
	wasUpdated := rec.Receipts["waf.was_updated"] == "true"
	var prevEnabled *bool
	if raw, ok := rec.Receipts["waf.prev_enabled"]; ok && raw != "" {
		v := raw == "true"
		prevEnabled = &v
	}
	var prevRL *cloudflare.WAFRateLimitSpec
	if raw, ok := rec.Receipts["waf.prev_rate_limit"]; ok && strings.TrimSpace(raw) != "" {
		var parsed cloudflare.WAFRateLimitSpec
		if uerr := json.Unmarshal([]byte(raw), &parsed); uerr == nil {
			prevRL = &parsed
		}
	}
	var exp time.Time
	if rec.ExpiresAt != nil {
		exp = rec.ExpiresAt.UTC()
	}
	return cloudflare.WAFAppliedRule{
		RequestID:           rec.Receipts["waf.request_id"],
		ZoneID:              rec.Receipts["waf.zone_id"],
		RulesetID:           rec.Receipts["waf.ruleset_id"],
		RuleID:              rec.Receipts["waf.rule_id"],
		Action:              cloudflare.WAFAction(rec.Receipts["waf.action"]),
		Expression:          rec.Receipts["waf.expression"],
		ExpiresAt:           exp,
		Phase:               rec.Receipts["waf.phase"],
		Backend:             rec.Receipts["waf.backend"],
		WasUpdated:          wasUpdated,
		PreviousExpression:  rec.Receipts["waf.prev_expression"],
		PreviousAction:      cloudflare.WAFAction(rec.Receipts["waf.prev_action"]),
		PreviousDescription: rec.Receipts["waf.prev_description"],
		PreviousEnabled:     prevEnabled,
		PreviousRateLimit:   prevRL,
	}
}

func (c *HotDeployController) expireUnrevokedWAFRecord(ctx context.Context, rec core.EnforcementRecord, rep *ExpiryReport) error {
	backend := rec.Receipts["waf.backend"]
	ruleID := rec.Receipts["waf.rule_id"]
	switch backend {
	case cloudflare.WAFBackendCloudflare:
		applied := wafAppliedRuleFromRecord(rec)
		if err := c.cfg.CloudflareGate.Revoke(ctx, applied, "system"); err != nil {
			return err
		}
		if ruleID != "" {
			rep.ExpiredCloudflareWAF = append(rep.ExpiredCloudflareWAF, ruleID)
			restoredPrev := applied.WasUpdated && applied.PreviousExpression != ""
			if c.cfg.OnWAFRevoked != nil && !restoredPrev {
				c.cfg.OnWAFRevoked(ruleID)
			}
		}
		return nil
	case cloudflare.WAFBackendLocalNginx, cloudflare.WAFBackendLocalCaddy:
		if _, err := c.cfg.LocalWAF.RollbackRule(ctx, ruleID, "system"); err != nil {
			return err
		}
		if ruleID != "" {
			rep.ExpiredLocalWAF = append(rep.ExpiredLocalWAF, ruleID)
		}
		return nil
	default:
		return fmt.Errorf("containment: unknown WAF backend %q", backend)
	}
}

func (c *HotDeployController) rollbackWAFRecord(ctx context.Context, rec core.EnforcementRecord, actor, reason string) (RollbackResult, error) {
	if rec.Status == core.EnforcementApplying {
		settled, err := c.settleWAFRecord(ctx, rec, c.cfg.Clock().UTC())
		if err != nil {
			// The rule may be on its way. The wish is stored, and carried out once that is known.
			err = errors.Join(err, c.keepWAFRule(ctx, settled, &core.EnforcementUndo{
				Status: core.EnforcementRolledBack, Actor: actor, Why: endedWhy(reason),
			}, err))
			return RollbackResult{ActionID: rec.ID, Layer: "waf", Backend: rec.Receipts["waf.backend"], Status: string(settled.Status), Error: err.Error()}, err
		}
		rec = settled
	}
	backend := rec.Receipts["waf.backend"]
	ruleID := rec.Receipts["waf.rule_id"]
	res := RollbackResult{
		ActionID: rec.ID,
		RuleID:   ruleID,
		Layer:    "waf",
		Backend:  backend,
	}
	if rec.Status != core.EnforcementActive {
		res.Status = string(rec.Status)
		return res, ErrEnforcementNotActive
	}

	applied := wafAppliedRuleFromRecord(rec)
	restoredPrev, err := applied.WasUpdated && applied.PreviousExpression != "", error(nil)
	switch backend {
	case cloudflare.WAFBackendCloudflare:
		if err = c.cfg.CloudflareGate.Revoke(ctx, applied, actor); err == nil && c.cfg.OnWAFRevoked != nil && ruleID != "" && !restoredPrev {
			c.cfg.OnWAFRevoked(ruleID)
		}
	case cloudflare.WAFBackendLocalNginx, cloudflare.WAFBackendLocalCaddy:
		restoredPrev, err = c.cfg.LocalWAF.RollbackRule(ctx, ruleID, actor)
	default:
		err = fmt.Errorf("containment: unknown WAF backend %q", backend)
	}
	if err != nil {
		err = errors.Join(err, c.keepWAFRule(ctx, rec, &core.EnforcementUndo{
			Status: core.EnforcementRolledBack, Actor: actor, Why: endedWhy(reason),
		}, err))
		res.Status, res.Error = "failed", err.Error()
		return res, err
	}

	// The rule is gone, so the record is closed before anything else can fail. The gate wrote its own ledger entry
	// before the API call.
	ctx = context.WithoutCancel(ctx)
	now := c.cfg.Clock().UTC()
	rec.Status = core.EnforcementRolledBack
	rec.Actor = actor
	rec.UpdatedAt = now
	rec.Error, rec.Undo, rec.Ended, rec.ExpiresAt = "", nil, endedWhy(reason), &now
	if !isKYUUIdentity(actor) && (rec.Ended == endedManual || rec.Ended == core.EndedMistake) {
		rec.ExpiresAt = timePtr(now.Add(c.cfg.MaxTTL)) // KYUU does not write it again by itself
	}
	var serr error
	if c.cfg.Store != nil {
		serr = c.cfg.Store.PutEnforcementRecord(ctx, rec)
		if !restoredPrev {
			serr = errors.Join(serr, c.closeSharedWAFRecords(ctx, rec, core.EnforcementRolledBack, now))
		}
	}
	entry, lerr := writeLedger(c.cfg.Ledger, LedgerHotDeployRollback, actor, rec.ID, map[string]string{
		"layer":             "waf",
		"backend":           backend,
		"rule_id":           ruleID,
		"restored_previous": strconv.FormatBool(restoredPrev),
		"reason":            core.SanitizeUntrustedText(firstNonEmpty(reason, "manual_rollback"), 120),
	})
	if err := errors.Join(serr, lerr); err != nil {
		res.Status = "failed"
		res.LedgerHash = entry.Hash
		res.Error = err.Error()
		return res, err
	}

	res.Status = "rolled_back"
	res.RestoredPrevious = restoredPrev
	res.LedgerHash = entry.Hash
	if restoredPrev {
		res.Summary = fmt.Sprintf("Restored previous WAF rule state for %s (rule=%s on %s)", rec.ID, ruleID, backend)
	} else {
		res.Summary = fmt.Sprintf("Revoked WAF rule %s (rule=%s on %s)", rec.ID, ruleID, backend)
	}
	return res, nil
}

func buildFirewallCandidate(req FirewallHotDeployRequest) (Candidate, error) {
	sev := req.Severity
	if sev == "" {
		sev = core.RiskHigh
	}
	target := strings.TrimSpace(req.TargetID)
	reason := core.SanitizeUntrustedText(strings.TrimSpace(req.Reason), 120)
	base := Candidate{
		Kind:      req.Kind,
		TargetID:  target,
		Severity:  sev,
		Source:    "auto_defense",
		SourceRef: sanitizeHeaderLabel(req.AnomalyID, ""),
		Summary:   firstNonEmpty(reason, string(req.Kind)),
		Confirmed: req.Confirmed,
	}

	switch req.Kind {
	case ActionBlockSource:
		src, err := CanonicalSource(req.Source)
		if err != nil {
			return Candidate{}, err
		}
		base.Key = candidateKey(ActionBlockSource, target, src)
		base.Block = &SourceBlockSpec{
			TargetID: target,
			Source:   src,
			Edge:     req.Edge,
		}
	case ActionRestrictServicePort:
		proto := strings.ToLower(strings.TrimSpace(req.Proto))
		if proto == "" {
			proto = "tcp"
		}
		svc := strings.ToLower(strings.TrimSpace(req.Service))
		if svc == "" {
			svc = "service"
		}
		base.Key = candidateKey(ActionRestrictServicePort, target, strconv.Itoa(req.Port))
		base.AuthOff = true
		base.Port = &ServicePortSpec{
			TargetID:   target,
			Service:    svc,
			Port:       req.Port,
			Proto:      proto,
			AllowCIDRs: slices.Clone(req.AllowCIDRs),
		}
	case ActionRateLimitPort:
		proto := strings.ToLower(strings.TrimSpace(req.Proto))
		if proto == "" {
			proto = "tcp"
		}
		rate := req.RatePerSec
		if rate <= 0 {
			rate = 20
		}
		burst := req.Burst
		if burst <= 0 {
			burst = rate * 2
		}
		base.Key = candidateKey(ActionRateLimitPort, target, proto, strconv.Itoa(req.Port))
		base.RateLimit = &RateLimitPortSpec{
			TargetID:   target,
			Service:    strings.ToLower(strings.TrimSpace(req.Service)),
			Port:       req.Port,
			Proto:      proto,
			RatePerSec: rate,
			Burst:      burst,
			AllowCIDRs: append([]string(nil), req.AllowCIDRs...),
		}
	case ActionBlockOOBEgress:
		svc := oobServiceSlug(firstNonEmpty(req.Service, "anomaly-egress"))
		base.Key = candidateKey(ActionBlockOOBEgress, target, svc)
		base.Egress = &OOBEgressSpec{
			TargetID: target,
			Service:  svc,
			Domains:  sortedUnique(req.Domains),
			Suffixes: sortedUnique(req.Suffixes),
			Except:   sortedUnique(req.Except),
		}
	default:
		return Candidate{}, invalidf("unsupported firewall hot-deploy kind %q", req.Kind)
	}

	if err := base.Validate(); err != nil {
		return Candidate{}, err
	}
	return base, nil
}

// BuildWAFGuardFromPolicy constructs a cloudflare.WAFRuleGuard from a containment.Policy,
// target addresses, and optional protected paths.
func BuildWAFGuardFromPolicy(pol Policy, targetAddrs []netip.Addr, protectedPaths []string) cloudflare.WAFRuleGuard {
	cidrs := append(MandatoryProtectedCIDRs(), pol.ProtectedCIDRs...)
	hostIPs := append([]netip.Addr(nil), pol.HostIPs...)
	hostIPs = append(hostIPs, targetAddrs...)
	return cloudflare.WAFRuleGuard{
		ProtectedCIDRs: cidrs,
		HostIPs:        hostIPs,
		ProtectedPaths: append([]string(nil), protectedPaths...),
		MaxTTL:         pol.EffectiveMaxBlockTTL(),
	}
}
