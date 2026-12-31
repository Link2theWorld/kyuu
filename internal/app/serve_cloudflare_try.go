package app

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// cloudflareTryIP is reserved for documentation (RFC 5737), so blocking it cuts nobody off.
	cloudflareTryIP = "192.0.2.1"
	// The sweep of every minute takes the rule away when the trial cannot. It must not do so while the trial runs.
	cloudflareTryTTL           = 5 * time.Minute
	cloudflareTryLookupTimeout = 15 * time.Second
	cloudflareTryRemoveTimeout = 45 * time.Second
)

// TryCloudflare implements dashboard.CloudflareDesk.
func (d *cloudflareDesk) TryCloudflare(ctx context.Context) (dashboard.CloudflareTryResult, error) {
	if !d.tryMu.TryLock() {
		return dashboard.CloudflareTryResult{}, &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: a Cloudflare trial is already running")}
	}
	defer d.tryMu.Unlock()

	cfg, err := d.trialConfig()
	if err != nil {
		return dashboard.CloudflareTryResult{}, err
	}
	waf := cfg.Cloudflare.WAF
	if !waf.Enabled {
		return dashboard.CloudflareTryResult{}, &dashboard.CodedError{Code: dashboard.CodeNoEdge, Err: cloudflare.ErrWAFActionDisabled}
	}
	if isSample(cfg) || d.cfg != nil && isSample(d.cfg) {
		return dashboard.CloudflareTryResult{}, &dashboard.CodedError{Code: dashboard.CodeNoEdge, Err: errors.New("app: no Cloudflare trial in the sample")}
	}
	if strings.TrimSpace(waf.ZoneID) == "" || strings.TrimSpace(waf.WAFTokenVaultRef) == "" || len(waf.AllowedApprovers) == 0 {
		return dashboard.CloudflareTryResult{}, &dashboard.CodedError{Code: dashboard.CodeNoEdge, Err: cloudflare.ErrWAFActionDisabled}
	}

	var vault *security.Vault
	if d.key != nil {
		vault, err = d.key.open(cfg, "", false)
	} else {
		vault, err = OpenVaultIfNeeded(d.g, cfg, false)
	}
	if err != nil {
		return dashboard.CloudflareTryResult{}, err
	}
	gate, err := newWAFGate(d.g, cfg, vault, security.OpenLedgerForRemoval(cfg.Storage.LedgerPath))
	if err != nil || !gate.Enabled() {
		if err == nil {
			err = cloudflare.ErrWAFActionDisabled
		}
		return dashboard.CloudflareTryResult{}, &dashboard.CodedError{Code: dashboard.CodeNoEdge, Err: err}
	}

	approver := strings.TrimSpace(dashboard.CloudflareApprover(ctx))
	if approver == "" { // a direct call from Go has no request identity; use one the gate allows
		for _, id := range consoleWAFApprovers {
			if slices.Contains(waf.AllowedApprovers, id) {
				approver = id
				break
			}
		}
		if approver == "" {
			approver = strings.TrimSpace(waf.AllowedApprovers[0])
		}
	}

	now := d.g.nowUTC()
	reason := "Cloudflare block trial from the web console"
	req, err := gate.CreateRequest(cloudflare.WAFMitigationRequest{
		SourceIP:    cloudflareTryIP,
		Action:      cloudflare.WAFActionBlock, // a real block uses the list when list mode is on, and a custom rule otherwise
		Reason:      reason,
		RequestedBy: approver,
		RequestedAt: now,
		ExpiresAt:   now.Add(cloudflareTryTTL),
	})
	if err != nil {
		return dashboard.CloudflareTryResult{}, codedCloudflareTryError(err)
	}

	applied, applyErr := gate.ApproveAndExecute(ctx, req, cloudflare.HumanApproval{
		RequestID:  req.RequestID,
		ApproverID: approver,
		ApprovedAt: now,
		Channel:    "dashboard",
		Note:       reason,
	})
	if applyErr != nil {
		return d.cleanFailedCloudflareTry(ctx, cfg, gate, req, approver, applyErr)
	}

	res := dashboard.CloudflareTryResult{Made: true}
	recordIDs := []string{applied.RuleID}
	if err := appendWAFRuleRecord(cfg, applied); err != nil {
		res.Removed = revokeCloudflareTrial(ctx, cfg, gate, applied, approver, recordIDs...)
		return res, err
	}

	lookCtx, cancelLook := context.WithTimeout(ctx, cloudflareTryLookupTimeout)
	live, found, lookErr := gate.FindRule(lookCtx, applied.ZoneID, firstNonEmpty(applied.Phase, cloudflare.WAFPhaseCustom), func(r cloudflare.WAFLiveRule) bool {
		if applied.ListID != "" {
			return r.Expression == applied.Expression
		}
		return r.RuleID == applied.RuleID || (applied.RequestID != "" && r.RequestID == applied.RequestID)
	})
	cancelLook()
	if lookErr == nil && found {
		res.Found = live.Enabled
		applied.RulesetID, applied.RuleID = firstNonEmpty(live.RulesetID, applied.RulesetID), firstNonEmpty(live.RuleID, applied.RuleID)
	}
	res.Removed = revokeCloudflareTrial(ctx, cfg, gate, applied, approver, recordIDs...)
	if lookErr != nil {
		return res, codedCloudflareTryError(lookErr)
	}
	return res, nil
}

func (d *cloudflareDesk) trialConfig() (*core.Config, error) {
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || d.cfg == nil {
			return nil, err
		}
		copied := *d.cfg
		cfg = &copied
	}
	if strings.TrimSpace(cfg.Cloudflare.APIBaseURL) == "" && d.cfg != nil {
		cfg.Cloudflare.APIBaseURL = d.apiBaseURL(cfg)
	}
	return cfg, nil
}

// cleanFailedCloudflareTry takes away a rule that may have reached the zone although ApproveAndExecute failed.
func (d *cloudflareDesk) cleanFailedCloudflareTry(ctx context.Context, cfg *core.Config, gate *cloudflare.WAFApprovalGate, req cloudflare.WAFMitigationRequest, approver string, cause error) (dashboard.CloudflareTryResult, error) {
	findCtx, cancelFind := context.WithTimeout(context.WithoutCancel(ctx), cloudflareTryLookupTimeout)
	live, found, findErr := gate.FindRule(findCtx, req.ZoneID, cloudflare.WAFPhaseCustom, func(r cloudflare.WAFLiveRule) bool {
		return r.RequestID == req.RequestID
	})
	cancelFind()

	rule := cloudflare.WAFAppliedRule{
		RequestID: req.RequestID, ZoneID: req.ZoneID, SourceIP: req.SourceIP, Action: req.Action,
		ApproverID: approver, AppliedAt: req.RequestedAt, ExpiresAt: req.ExpiresAt,
	}
	pendingFound := false
	if pending, _ := loadPendingWAFRules(cfg); len(pending) > 0 {
		for _, p := range pending {
			if p.RequestID == req.RequestID {
				rule, pendingFound = p, true
				break
			}
		}
	}
	if found {
		rule.RulesetID, rule.RuleID = live.RulesetID, live.RuleID
		rule.Expression = live.Expression
		rule.Action = live.Action
		if live.Phase != "" {
			rule.Phase = live.Phase
		}
	}

	res := dashboard.CloudflareTryResult{}
	switch {
	case found || pendingFound:
		res.Removed = revokeCloudflareTrial(ctx, cfg, gate, rule, approver, rule.RuleID)
	case findErr == nil:
		res.Removed = true // nothing of ours is there
	}
	return res, codedCloudflareTryError(cause)
}

// revokeCloudflareTrial removes the rule with a context that outlives the page and drops its record only then.
func revokeCloudflareTrial(ctx context.Context, cfg *core.Config, gate *cloudflare.WAFApprovalGate, rule cloudflare.WAFAppliedRule, actor string, recordIDs ...string) bool {
	if strings.TrimSpace(rule.RuleID) == "" || (!rule.SeparatelyPersisted() && strings.TrimSpace(rule.RulesetID) == "") {
		return false
	}
	removeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cloudflareTryRemoveTimeout)
	defer cancel()
	if err := gate.Revoke(removeCtx, rule, actor); err != nil && !errors.Is(err, cloudflare.ErrRemovalUnrecorded) {
		return false
	}
	return removeWAFRuleRecords(cfg, recordIDs...) == nil
}

func codedCloudflareTryError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, cloudflare.ErrWAFActionDisabled), errors.Is(err, cloudflare.ErrVaultRequired):
		return &dashboard.CodedError{Code: dashboard.CodeNoEdge, Err: err}
	case errors.Is(err, cloudflare.ErrUnauthorizedApprover), errors.Is(err, cloudflare.ErrApprovalRequired):
		return &dashboard.CodedError{Code: dashboard.CodeNoApprover, Err: err}
	case errors.Is(err, cloudflare.ErrWAFPermissionMissing),
		strings.Contains(err.Error(), "HTTP 401"), strings.Contains(err.Error(), "HTTP 403"):
		return &dashboard.CodedError{Code: dashboard.CodeCFWAFPerm, Err: err}
	default:
		return codedCloudflareCheckError(err)
	}
}
