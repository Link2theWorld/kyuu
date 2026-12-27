package app

import (
	"cmp"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	maxAnomalyWebhookBytes  = 64 * 1024
	maxAnomalyJSONFileBytes = 256 * 1024
	autoDefenseWebhookSkew  = 5 * time.Minute
	maxWebhookReplayEntries = 4096
)

// ParseAutoDefenseMode normalizes CLI/config auto-defense mode strings.
func ParseAutoDefenseMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", core.AutoDefenseModeObserve:
		return core.AutoDefenseModeObserve, nil
	case core.AutoDefenseModeDryRun, "dry-run", "dryrun":
		return core.AutoDefenseModeDryRun, nil
	case core.AutoDefenseModeApproveOnly, "approve-only", "approve":
		return core.AutoDefenseModeApproveOnly, nil
	case core.AutoDefenseModeAuto:
		return core.AutoDefenseModeAuto, nil
	default:
		return "", fmt.Errorf("app: unsupported auto-defense mode %q (want observe, dry_run, approve_only, or auto)", raw)
	}
}

func containmentModeFromAutoDefense(mode string) containment.Mode {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case core.AutoDefenseModeDryRun:
		return containment.ModeDryRun
	case core.AutoDefenseModeApproveOnly:
		return containment.ModeApproveOnly
	case core.AutoDefenseModeAuto:
		return containment.ModeAuto
	default:
		return containment.ModeObserve
	}
}

// ---------------------------------------------------------------------------
// HotDeployController -> agents.WAFProvider / agents.FirewallHotDeployProvider adapters
// ---------------------------------------------------------------------------

// HotDeployWAFAdapter bridges containment.HotDeployController to agents.WAFProvider.
type HotDeployWAFAdapter struct {
	ctrl *containment.HotDeployController
}

// NewHotDeployWAFProvider wraps ctrl as an agents.WAFProvider (returns nil if ctrl is nil).
func NewHotDeployWAFProvider(ctrl *containment.HotDeployController) agents.WAFProvider {
	if ctrl == nil {
		return nil
	}
	return &HotDeployWAFAdapter{ctrl: ctrl}
}

func (a *HotDeployWAFAdapter) InspectWAF(ctx context.Context, tgt agents.TargetSpec, zoneID string) ([]agents.WAFLiveRule, error) {
	snap, err := a.ctrl.InspectDefenseState(ctx, tgt.TargetID, zoneID)
	if err != nil {
		return nil, err
	}
	total := len(snap.CloudflareRules) + len(snap.LocalWAFRules)
	out := make([]agents.WAFLiveRule, 0, total)
	for _, r := range snap.CloudflareRules {
		out = append(out, convertCloudflareLiveRule(r))
	}
	for _, r := range snap.LocalWAFRules {
		out = append(out, convertCloudflareLiveRule(r))
	}
	return out, nil
}

func (a *HotDeployWAFAdapter) PreviewWAFRule(_ context.Context, spec agents.WAFRuleSpec) (agents.WAFRulePreview, error) {
	prev, err := a.ctrl.PreviewWAFRule(toCloudflareWAFSpec(spec))
	if err != nil {
		return agents.WAFRulePreview{
			Backend:     spec.Backend,
			Action:      spec.Action,
			Warnings:    []string{err.Error()},
			SafeToApply: false,
		}, err
	}
	summary := fmt.Sprintf("backend=%s phase=%s action=%s ttl=%s", prev.Backend, prev.Phase, prev.Action, prev.TTL)
	warnings := append([]string(nil), prev.Warnings...)
	warnings = append(warnings, prev.GuardNotes...)
	return agents.WAFRulePreview{
		Backend:            prev.Backend,
		Action:             string(prev.Action),
		Expression:         prev.Expression,
		RulePreviewSummary: summary,
		Warnings:           warnings,
		SafeToApply:        prev.Valid,
	}, nil
}

func (a *HotDeployWAFAdapter) UpsertWAFRule(ctx context.Context, spec agents.WAFRuleSpec) (agents.WAFRuleResult, error) {
	cfSpec := toCloudflareWAFSpec(spec)
	req := containment.WAFRuleDeployRequest{
		Spec:        cfSpec,
		ForceDryRun: spec.DryRun,
		Confirmed:   spec.Confirmed,
		Deed:        spec.Deed,
		Ask:         spec.Ask,
	}
	if spec.ApproveOnly && !spec.DryRun {
		req.ModeOverride = containment.ModeApproveOnly
	}
	res, err := a.ctrl.DeployWAFRule(ctx, req)
	out := agents.WAFRuleResult{
		ActionID:       res.ActionID,
		Backend:        firstNonEmpty(res.Backend, spec.Backend),
		ZoneID:         firstNonEmpty(res.ZoneID, spec.ZoneID),
		TargetID:       firstNonEmpty(res.TargetID, spec.TargetID),
		RuleID:         res.RuleID,
		Operation:      wafOperationLabel(res),
		Action:         firstNonEmpty(string(res.Action), spec.Action),
		Expression:     res.Expression,
		Status:         deployStatus(res.Status, res.Reused),
		DryRun:         spec.DryRun || res.Status == "simulated" || res.Status == "drafted",
		Reason:         firstNonEmpty(res.RefusalReason, res.Summary, spec.Reason),
		TTL:            spec.TTL.String(),
		ExpiresAt:      res.ExpiresAt,
		RollbackToken:  res.RollbackToken,
		LedgerHash:     res.LedgerHash,
		ReloadVerified: res.Reloaded || res.Validated,
		Warnings:       append([]string(nil), res.GuardNotes...),
	}
	return out, err
}

func (a *HotDeployWAFAdapter) RollbackWAFRule(ctx context.Context, actionID, reason string) (agents.RollbackResult, error) {
	res, err := a.ctrl.RollbackAction(ctx, actionID, cloudflare.AutoDefenseApproverID, reason)
	return convertHotDeployRollback(res), err
}

func (a *HotDeployWAFAdapter) ListWAFActions(ctx context.Context, status string, limit int) ([]agents.DefenseActionSummary, error) {
	recs, err := a.ctrl.ListActiveActions(ctx, status, limit)
	if err != nil {
		return nil, err
	}
	var out []agents.DefenseActionSummary
	for _, r := range recs {
		if r.Kind != string(containment.ActionWAFRule) {
			continue
		}
		out = append(out, convertEnforcementToSummary("waf", r))
	}
	return out, nil
}

// HotDeployFirewallAdapter bridges containment.HotDeployController to agents.FirewallHotDeployProvider.
type HotDeployFirewallAdapter struct {
	ctrl *containment.HotDeployController
}

// NewHotDeployFirewallProvider wraps ctrl as an agents.FirewallHotDeployProvider (returns nil if ctrl is nil).
func NewHotDeployFirewallProvider(ctrl *containment.HotDeployController) agents.FirewallHotDeployProvider {
	if ctrl == nil {
		return nil
	}
	return &HotDeployFirewallAdapter{ctrl: ctrl}
}

func (a *HotDeployFirewallAdapter) InspectFirewall(ctx context.Context, tgt agents.TargetSpec) (agents.FirewallLiveState, error) {
	snap, err := a.ctrl.InspectDefenseState(ctx, tgt.TargetID, "")
	if err != nil {
		return agents.FirewallLiveState{}, err
	}
	backend := "unknown"
	actions := make([]agents.DefenseActionSummary, 0, len(snap.FirewallRules))
	for _, r := range snap.FirewallRules {
		if backend == "unknown" && r.Backend != "" {
			backend = r.Backend
		}
		actions = append(actions, agents.DefenseActionSummary{
			ActionID:      r.ActionID,
			Plane:         "firewall",
			Backend:       r.Backend,
			Kind:          r.Kind,
			Target:        r.TargetID,
			Subject:       r.Subject,
			Status:        r.Status,
			Reason:        r.Summary,
			RollbackToken: r.RollbackToken,
			ExpiresAt:     r.ExpiresAt,
		})
	}
	return agents.FirewallLiveState{
		TargetID:    tgt.TargetID,
		Backend:     backend,
		ActiveRules: len(snap.FirewallRules),
		Summary:     fmt.Sprintf("mode=%s allow_firewall_hot_deploy=%t active_rules=%d", snap.Mode, snap.AllowFirewallHotDeploy, len(snap.FirewallRules)),
		Actions:     actions,
	}, nil
}

func (a *HotDeployFirewallAdapter) HotDeployFirewallRule(ctx context.Context, tgt agents.TargetSpec, spec agents.FirewallRuleSpec) (agents.FirewallDeployResult, error) {
	sev := spec.Severity
	if sev == "" {
		sev = core.RiskHigh
	}
	req := containment.FirewallHotDeployRequest{
		TargetID:   firstNonEmpty(spec.TargetID, tgt.TargetID, "local"),
		Kind:       containment.ActionKind(spec.Kind),
		Source:     spec.Source,
		Port:       spec.Port,
		Proto:      spec.Proto,
		RatePerSec: spec.RatePerSec,
		Burst:      spec.Burst,
		Domains:    append([]string(nil), spec.Domains...),
		AllowCIDRs: append([]string(nil), spec.AllowCIDRs...),
		TTL:        spec.TTL,
		DryRun:     spec.DryRun,
		Confirmed:  spec.Confirmed,
		Severity:   sev,
		Reason:     spec.Reason,
		AnomalyID:  spec.AnomalyID,
		Actor:      cloudflare.AutoDefenseApproverID,
		Deed:       spec.Deed,
		Ask:        spec.Ask,
	}
	if spec.ApproveOnly && !spec.DryRun {
		req.ModeOverride = containment.ModeApproveOnly
	}
	res, err := a.ctrl.HotDeployFirewallRule(ctx, req)
	out := agents.FirewallDeployResult{
		ActionID:       res.ActionID,
		TargetID:       firstNonEmpty(res.TargetID, req.TargetID),
		Backend:        res.Backend,
		Kind:           firstNonEmpty(res.Kind, spec.Kind),
		Subject:        firstNonEmpty(res.Subject, spec.Source),
		Status:         deployStatus(res.Status, res.Reused),
		DryRun:         spec.DryRun || res.Status == "simulated" || res.Status == "drafted",
		Reason:         firstNonEmpty(res.RefusalReason, res.Summary, spec.Reason),
		TTL:            spec.TTL.String(),
		ExpiresAt:      res.ExpiresAt,
		RollbackToken:  res.RollbackToken,
		LedgerHash:     res.LedgerHash,
		ReloadVerified: res.Validated || res.Atomic,
	}
	return out, err
}

func (a *HotDeployFirewallAdapter) RollbackFirewallRule(ctx context.Context, _ agents.TargetSpec, actionID, reason string) (agents.RollbackResult, error) {
	res, err := a.ctrl.RollbackAction(ctx, actionID, cloudflare.AutoDefenseApproverID, reason)
	return convertHotDeployRollback(res), err
}

func (a *HotDeployFirewallAdapter) ListFirewallActions(ctx context.Context, status string, limit int) ([]agents.DefenseActionSummary, error) {
	recs, err := a.ctrl.ListActiveActions(ctx, status, limit)
	if err != nil {
		return nil, err
	}
	var out []agents.DefenseActionSummary
	for _, r := range recs {
		if r.Kind == string(containment.ActionWAFRule) {
			continue
		}
		out = append(out, convertEnforcementToSummary("firewall", r))
	}
	return out, nil
}

func convertCloudflareLiveRule(r cloudflare.WAFLiveRule) agents.WAFLiveRule {
	return agents.WAFLiveRule{
		Backend:     r.Backend,
		ZoneID:      r.ZoneID,
		TargetID:    r.TargetID,
		RuleID:      r.RuleID,
		Action:      string(r.Action),
		Expression:  r.Expression,
		Description: r.Description,
		Enabled:     r.Enabled,
		KyuuManaged: r.KYUUManaged,
	}
}

func toCloudflareWAFSpec(spec agents.WAFRuleSpec) cloudflare.WAFRuleSpec {
	var rl *cloudflare.WAFRateLimitSpec
	if spec.RateLimit != nil {
		rl = &cloudflare.WAFRateLimitSpec{
			RequestsPerPeriod:        spec.RateLimit.RequestsPerPeriod,
			PeriodSeconds:            spec.RateLimit.PeriodSeconds,
			MitigationTimeoutSeconds: spec.RateLimit.MitigationSeconds,
		}
	}
	return cloudflare.WAFRuleSpec{
		Backend:  spec.Backend,
		ZoneID:   spec.ZoneID,
		TargetID: spec.TargetID,
		RuleID:   spec.RuleID,
		Name:     spec.Description,
		Action:   cloudflare.WAFAction(spec.Action),
		Predicate: cloudflare.WAFRulePredicate{
			SourceCIDRs:       append([]string(nil), spec.Predicate.SourceCIDRs...),
			Hostnames:         append([]string(nil), spec.Predicate.Hostnames...),
			PathPrefixes:      append([]string(nil), spec.Predicate.PathPrefixes...),
			PathContains:      append([]string(nil), spec.Predicate.PathContains...),
			Methods:           append([]string(nil), spec.Predicate.Methods...),
			UserAgentContains: append([]string(nil), spec.Predicate.UserAgentContains...),
			HeaderMatches:     spec.Predicate.HeaderMatches,
			HeaderExists:      append([]string(nil), spec.Predicate.HeaderExists...),
		},
		RateLimit: rl,
		TTL:       spec.TTL,
		DryRun:    spec.DryRun,
		Reason:    spec.Reason,
		AnomalyID: spec.AnomalyID,
		Actor:     cloudflare.AutoDefenseApproverID,
	}
}

func normalizeDefenseStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "applied", "active":
		return "applied"
	case "simulated", "drafted", "dry_run":
		return "dry_run"
	case "queued_approval", "pending", "pending_approval":
		return "pending_approval"
	case "refused", "rejected":
		return "rejected"
	case "rolled_back":
		return "rolled_back"
	default:
		if raw == "" {
			return "failed"
		}
		return raw
	}
}

// deployStatus is the status of one deployment. Nothing was applied when the rule had already been in effect.
func deployStatus(raw string, reused bool) string {
	status := normalizeDefenseStatus(raw)
	if reused && status == "applied" {
		return behaviorStatusAlreadyActive
	}
	return status
}

func wafOperationLabel(res containment.WAFRuleDeployResult) string {
	if res.Reused {
		return "existing"
	}
	switch res.Status {
	case "simulated", "drafted":
		return "preview"
	case "queued_approval":
		return "queued"
	}
	if res.Updated {
		return "update"
	}
	return "create"
}

func convertHotDeployRollback(res containment.RollbackResult) agents.RollbackResult {
	status := res.Status
	if status == "" {
		status = "failed"
	}
	return agents.RollbackResult{
		ActionID:   res.ActionID,
		Plane:      res.Layer,
		Backend:    res.Backend,
		Status:     status,
		Reason:     firstNonEmpty(res.Summary, res.Error),
		LedgerHash: res.LedgerHash,
	}
}

func convertEnforcementToSummary(plane string, r core.EnforcementRecord) agents.DefenseActionSummary {
	created := r.CreatedAt
	return agents.DefenseActionSummary{
		ActionID:      r.ID,
		Plane:         plane,
		Backend:       firstNonEmpty(r.Receipts["waf.backend"], r.Receipts["host.backend"], r.Receipts["host.channel"]),
		Kind:          r.Kind,
		Target:        r.TargetID,
		Subject:       r.Subject,
		Status:        normalizeDefenseStatus(string(r.Status)),
		Reason:        firstNonEmpty(r.Summary, r.Reason),
		RollbackToken: firstNonEmpty(r.Receipts["waf.rule_id"], r.ID),
		CreatedAt:     &created,
		ExpiresAt:     r.ExpiresAt,
	}
}

func anomalyBundleToAgentSummary(b anomaly.AnomalyEvidenceBundle) agents.AnomalySummary {
	return agents.AnomalySummary{
		BundleID:           b.BundleID,
		Signature:          b.Signature,
		Category:           string(b.Category),
		Severity:           b.Severity,
		Confidence:         b.Confidence,
		TargetID:           b.TargetID,
		ZoneID:             b.ZoneID,
		Hostname:           b.Hostname,
		SourceIPs:          append([]string(nil), b.SourceIPs...),
		SourceCIDRs:        append([]string(nil), b.SourceCIDRs...),
		SourceVerified:     b.SourceVerified,
		UserAgents:         append([]string(nil), b.UserAgents...),
		Paths:              append([]string(nil), b.Paths...),
		Methods:            append([]string(nil), b.Methods...),
		Signals:            append([]string(nil), b.Signals...),
		ProxyBypassHeaders: append([]string(nil), b.ProxyBypassHeaders...),
		MITRE:              append([]string(nil), b.MITRE...),
		SampleCount:        b.SampleCount,
		FirstSeen:          b.FirstSeen,
		LastSeen:           b.LastSeen,
		Summary:            b.Summary,
		Deed:               anomaly.DeedOf(b.Category, b.Signals),
		AskFirst:           b.AskFirst,
	}
}

// ---------------------------------------------------------------------------
// AutoDefenseService: real-time anomaly detection -> WakeController -> Kyuu Agent -> WAF/FW Hot-Deploy
// ---------------------------------------------------------------------------

// AutoDefenseServiceConfig configures AutoDefenseService inside `kyuu serve` or `kyuu wake`.
type AutoDefenseServiceConfig struct {
	Global              GlobalOptions
	Config              *core.Config
	Store               *store.Store
	Vault               *security.Vault
	Ledger              *security.Ledger
	Policy              anomaly.WakePolicy
	TarpitSnapshotPath  string
	TarpitPollInterval  time.Duration
	TarpitStartAfter    time.Time
	AccessLogPaths      []string
	SSHLogPaths         []string
	LogPollInterval     time.Duration
	LogStartAtEnd       bool
	WebhookEnabled      bool
	WebhookSecret       []byte
	HotDeployController *containment.HotDeployController
	HotDeployOptions    HotDeployOptions
	LLMClient           llm.Client
	DefaultTarget       string
	// BehaviorAccessLogs are read when behavior rules are on, in addition to AccessLogPaths, to count other matching requests.
	BehaviorAccessLogs []string
	Out                func(string)
	OnWakeCompleted    func(anomaly.WakeRecord)
	// Notify hears what auto-defense wants to do and has done.
	Notify func(context.Context, core.EnforcementNotice)
	// TellLive tells the owner about something that the logs show, see liveBoard. It returns errNobodyToTell without a
	// notification channel.
	TellLive func(context.Context, core.Finding) error
}

// AutoDefenseService orchestrates continuous anomaly ingestion (tarpit snapshots, canary events,
// forensics/audit findings, Cloudflare correlations, HMAC webhooks), WakeController gating,
// autonomous Kyuu agent missions, and policy-gated WAF/firewall hot-deployment.
type AutoDefenseService struct {
	g              GlobalOptions
	cfg            *core.Config
	st             *store.Store
	vault          *security.Vault
	ledger         *security.Ledger
	policy         anomaly.WakePolicy
	webhookEnabled bool
	webhookSecret  []byte
	defaultTarget  string
	out            func(string)

	hotDeployRT   *HotDeployRuntime
	hotDeployCtrl *containment.HotDeployController
	llmClient     llm.Client
	correlator    *anomaly.MultiStageCorrelator
	wakeCtrl      *anomaly.WakeController
	tarpitWatcher *anomaly.TarpitSnapshotWatcher
	logWatcher    *anomaly.LogTailWatcher
	live          *liveBoard // of the logs, nil without a store
	blocked       map[string]bool
	blockedAt     time.Time      // when that was read
	lists         *attackerLists // nil when KYUU blocks nothing on servers

	replayMu     sync.Mutex
	seenWebhooks map[string]time.Time

	mu            sync.Mutex
	started       bool
	stopped       bool
	watcherCancel context.CancelFunc
	watcherWG     sync.WaitGroup
	lastReports   map[string]*agents.MissionReport
	submittedOnce map[string]bool            // anomaly IDs of audit findings that wake once per process
	edge          map[string]map[string]bool // by server and site, see noteCloudflare
	pages         map[string]pageLook        // see tellOwner
	untold        []anomaly.Notice           // see tellBehindProxy

	behaviorMu      sync.Mutex
	behaviorLogs    []string
	behaviorReports []*BehaviorRuleReport
}

// NewAutoDefenseService initializes an AutoDefenseService ready to ingest anomalies and wake Kyuu.
func NewAutoDefenseService(opts AutoDefenseServiceConfig) (*AutoDefenseService, error) {
	if opts.Config == nil {
		return nil, errors.New("app: nil config for AutoDefenseService")
	}
	cfg := opts.Config
	if limit := strings.TrimSpace(cfg.Enforcement.Mode); limit != "" {
		mode, err := containment.ParseEnforcementMode(limit)
		if err != nil {
			return nil, err
		}
		opts.Policy.Mode = string(containment.Stricter(containmentModeFromAutoDefense(opts.Policy.Mode), mode))
	}
	ledger := opts.Ledger
	if ledger == nil {
		var err error
		ledger, err = security.OpenLedger(cfg.Storage.LedgerPath)
		if err != nil {
			return nil, err
		}
	}

	ctrl := opts.HotDeployController
	var ownedRT *HotDeployRuntime
	if ctrl == nil {
		hdOpts := opts.HotDeployOptions
		hdOpts.Mode = containmentModeFromAutoDefense(opts.Policy.Mode)
		hdOpts.AllowWAFModify = opts.Policy.AllowWAFModify
		hdOpts.AllowFirewallHotDeploy = opts.Policy.AllowFirewallHotDeploy
		hdOpts.Vault = opts.Vault
		hdOpts.Store = opts.Store
		hdOpts.Ledger = ledger
		hdOpts.DefaultTTL = opts.Policy.DefaultTTL
		hdOpts.MaxTTL = opts.Policy.MaxTTL
		hdOpts.Actor = cloudflare.AutoDefenseApproverID
		hdOpts.Notify = opts.Notify
		hdOpts.WAFApprovers = cfg.Cloudflare.WAF.AllowedApprovers
		rt, err := NewHotDeployRuntime(opts.Global, cfg, hdOpts)
		if err != nil {
			return nil, err
		}
		ownedRT = rt
		ctrl = rt.Controller
	}

	llmClient := opts.LLMClient
	if llmClient == nil && !opts.Global.NoLLM && cfg.LLM.Enabled() {
		if c, err := llm.NewClient(cfg.LLM, opts.Vault, opts.Global.HTTPClient); err == nil {
			llmClient = c
		}
	}

	correlator := anomaly.NewMultiStageCorrelator(anomaly.CorrelatorConfig{})

	svc := &AutoDefenseService{
		g:              opts.Global,
		cfg:            cfg,
		st:             opts.Store,
		vault:          opts.Vault,
		ledger:         ledger,
		policy:         opts.Policy,
		webhookEnabled: opts.WebhookEnabled,
		webhookSecret:  append([]byte(nil), opts.WebhookSecret...),
		defaultTarget:  strings.TrimSpace(opts.DefaultTarget),
		out:            opts.Out,
		hotDeployRT:    ownedRT,
		hotDeployCtrl:  ctrl,
		llmClient:      llmClient,
		correlator:     correlator,
		seenWebhooks:   make(map[string]time.Time),
		lastReports:    make(map[string]*agents.MissionReport),
		submittedOnce:  make(map[string]bool),
		behaviorLogs:   mergeNonEmptyPaths(opts.AccessLogPaths, opts.BehaviorAccessLogs, cfg.AutoDefense.AccessLogPaths),
	}

	var onLimit func(anomaly.AnomalyEvent)
	if _, acts := svc.acts(); acts && ctrl != nil && opts.Policy.AllowFirewallHotDeploy {
		svc.lists = newAttackerLists(ctrl.BlockAttackers, func(err error) {
			if svc.out != nil {
				svc.out(" KYUU auto-defense · error · sources of an attack are not blocked: " + core.SanitizeUntrustedText(err.Error(), 240))
			}
		})
		onLimit = svc.noteOverLimit
	}
	wc, err := anomaly.NewWakeController(anomaly.WakeControllerConfig{
		OnLimit:    onLimit,
		Policy:     opts.Policy,
		Correlator: correlator,
		Ledger:     ledger,
		Clock:      opts.Global.nowUTC,
		Handler:    svc.handleWakeBundle,
		OnComplete: func(rec anomaly.WakeRecord) {
			if svc.out != nil {
				wafN, fwN := 0, 0
				if rec.Result != nil {
					wafN = rec.Result.WAFActionsCount
					fwN = rec.Result.FWActionsCount
				}
				svc.out(fmt.Sprintf(" KYUU auto-defense · wake %s · %s (%s) · status=%s · waf=%d · firewall=%d",
					rec.WakeID, rec.Bundle.Category, rec.Bundle.Severity, rec.Outcome(), wafN, fwN))
			}
			if opts.OnWakeCompleted != nil {
				opts.OnWakeCompleted(rec)
			}
		},
	})
	if err != nil {
		if ownedRT != nil {
			_ = ownedRT.Close()
		}
		return nil, err
	}
	svc.wakeCtrl = wc

	if snapPath := strings.TrimSpace(opts.TarpitSnapshotPath); snapPath != "" {
		w, err := anomaly.NewTarpitSnapshotWatcher(anomaly.TarpitWatcherConfig{
			DBPath:       snapPath,
			PollInterval: opts.TarpitPollInterval,
			StartAfter:   opts.TarpitStartAfter,
			OnAnomaly: func(wCtx context.Context, ev anomaly.AnomalyEvent) {
				_ = svc.SubmitAnomaly(wCtx, ev)
			},
			OnUnread: func(err error) { svc.reportUnread(core.SourceKindTarpit, snapPath, err) },
		})
		if err != nil {
			if ownedRT != nil {
				_ = ownedRT.Close()
			}
			return nil, err
		}
		svc.tarpitWatcher = w
	}

	if len(opts.AccessLogPaths) > 0 || len(opts.SSHLogPaths) > 0 {
		var (
			onNotice func(context.Context, anomaly.Notice)
			onFlood  func(context.Context, anomaly.Flooder)
			decoys   func(context.Context) ([]string, error)
			blocked  func(context.Context) (map[string]bool, error)
		)
		if opts.Store != nil {
			if svc.live, err = svc.newLiveBoard(opts.TellLive); err != nil {
				if ownedRT != nil {
					_ = ownedRT.Close()
				}
				return nil, err
			}
			onNotice = svc.tellOwner
			decoys = func(ctx context.Context) ([]string, error) { return decoyPaths(ctx, opts.Store) }
			blocked = svc.blockedBefore
		}
		if svc.lists != nil {
			onFlood = svc.noteFlooder
		}
		lw, err := anomaly.NewLogTailWatcher(anomaly.LogTailWatcherConfig{
			AccessLogPaths: opts.AccessLogPaths,
			SSHLogPaths:    opts.SSHLogPaths,
			PollInterval:   opts.LogPollInterval,
			StartAtEnd:     opts.LogStartAtEnd,
			TargetID:       svc.defaultTarget,
			Correlator:     correlator,
			Clock:          opts.Global.nowUTC,
			OnAnomaly: func(wCtx context.Context, ev anomaly.AnomalyEvent) {
				_ = svc.SubmitAnomaly(wCtx, ev)
				if n, ok := fromOwnServer(opts.Config.Targets, ev); ok && onNotice != nil {
					onNotice(wCtx, n)
				}
			},
			OnKeyLogin:    svc.noteKeyLogin,
			OnVisitors:    svc.noteVisitors,
			OnNotice:      onNotice,
			OnFlooder:     onFlood,
			OnOwnVisit:    svc.noteOwnVisit,
			DecoyPaths:    decoys,
			BlockedBefore: blocked,
			OnUnread:      func(e anomaly.LogError) { svc.reportUnread(core.SourceKindLog, e.Path, e.Err) },
		})
		if err != nil {
			if ownedRT != nil {
				_ = ownedRT.Close()
			}
			return nil, err
		}
		svc.logWatcher = lw
	}

	return svc, nil
}

// acts returns whether auto-defense blocks, or asks to, and the mode for that.
func (s *AutoDefenseService) acts() (string, bool) {
	mode := s.policy.Mode
	return mode, s.policy.Enabled && (s.policy.AllowWAFModify || s.policy.AllowFirewallHotDeploy) &&
		(mode == core.AutoDefenseModeAuto || mode == core.AutoDefenseModeApproveOnly)
}

// coverage is cov with the logs that the watcher cannot read now.
func (s *AutoDefenseService) coverage(of func(context.Context) (core.Coverage, error)) func(context.Context) (core.Coverage, error) {
	return func(ctx context.Context) (core.Coverage, error) {
		cov, err := of(ctx)
		if err == nil && s != nil && s.logWatcher != nil {
			for _, e := range s.logWatcher.Unread() {
				cov.FailedSources = append(cov.FailedSources, core.NewSourceFailure(core.SourceKindLog, e.Path, "", e.Err))
			}
		}
		return cov, err
	}
}

// reportUnread logs an anomaly source that a watcher cannot read.
func (s *AutoDefenseService) reportUnread(kind, id string, err error) {
	if s.out != nil {
		s.out(serveSourceFailedLine(core.NewSourceFailure(kind, id, "", err)))
	}
}

// Start launches the wake worker pool and optional tarpit/production-log watchers.
// When auto_defense policy is disabled, background watchers are not started so they never
// advance watermarks or tail logs while silently dropping events.
func (s *AutoDefenseService) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started || s.stopped {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.wakeCtrl.Start(ctx)
	if s.policy.Enabled && (s.tarpitWatcher != nil || s.logWatcher != nil) {
		wCtx, cancel := context.WithCancel(ctx)
		s.watcherCancel = cancel
		if s.tarpitWatcher != nil {
			s.watcherWG.Add(1)
			go func() {
				defer s.watcherWG.Done()
				_ = s.tarpitWatcher.Run(wCtx)
			}()
		}
		if s.logWatcher != nil {
			if s.live != nil {
				s.live.start(ctx)
			}
			s.watcherWG.Add(1)
			go func() {
				defer s.watcherWG.Done()
				_ = s.logWatcher.Run(wCtx)
			}()
			if s.lists != nil && s.st != nil {
				s.watcherWG.Go(func() { s.visitSites(wCtx) })
			}
		}
	}
	s.mu.Unlock()
}

// Stop cleanly shuts down background watchers, workers, and any owned HotDeployRuntime.
func (s *AutoDefenseService) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	cancel := s.watcherCancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	s.watcherWG.Wait()
	if s.live != nil {
		s.live.close(ctx)
	}

	var firstErr error
	if s.wakeCtrl != nil {
		if err := s.wakeCtrl.Stop(ctx); err != nil {
			firstErr = err
		}
	}
	if s.lists != nil {
		s.lists.close()
	}
	if s.hotDeployRT != nil {
		if err := s.hotDeployRT.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// SubmitAnomaly submits one normalized AnomalyEvent to the WakeController asynchronously.
func (s *AutoDefenseService) SubmitAnomaly(ctx context.Context, ev anomaly.AnomalyEvent) anomaly.WakeDecision {
	return s.wakeCtrl.Submit(ctx, ev)
}

// SubmitAndWait synchronously evaluates and executes an autonomous Kyuu wake for events.
func (s *AutoDefenseService) SubmitAndWait(ctx context.Context, events ...anomaly.AnomalyEvent) (anomaly.WakeRecord, error) {
	return s.wakeCtrl.SubmitAndWait(ctx, events...)
}

// SubmitTrapEvent evaluates a canary TrapTriggerEvent (and optional IntrusionAlert) and submits if anomalous.
func (s *AutoDefenseService) SubmitTrapEvent(ctx context.Context, ev core.TrapTriggerEvent, alert *core.IntrusionAlert) {
	if anom, ok := anomaly.FromTrapEvent(ev, alert); ok {
		_ = s.wakeCtrl.Submit(ctx, anom)
	}
}

// maxSubmittedOnce bounds the anomaly IDs remembered by SubmitFindings.
const maxSubmittedOnce = 1024

// SubmitFindings extracts active compromise / OOB anomalies from findings and submits them.
func (s *AutoDefenseService) SubmitFindings(ctx context.Context, findings []core.Finding) {
	for _, ev := range anomaly.FromFindings(findings) {
		once := ev.Metadata["rule_id"] == anomaly.RuleIdPSignInAfterSpray
		if once {
			s.mu.Lock()
			done := s.submittedOnce[ev.ID]
			s.mu.Unlock()
			if done {
				continue
			}
		}
		// A suppressed submission is not remembered, so it is tried again after the next audit.
		if d := s.wakeCtrl.Submit(ctx, ev); once && (d.WakeScheduled || d.Status == anomaly.DecisionCoalesced) {
			s.mu.Lock()
			if len(s.submittedOnce) >= maxSubmittedOnce {
				s.submittedOnce = make(map[string]bool)
			}
			s.submittedOnce[ev.ID] = true
			s.mu.Unlock()
		}
	}
}

// SubmitFacts extracts Cloudflare security event correlations from facts and submits them.
func (s *AutoDefenseService) SubmitFacts(ctx context.Context, facts []core.Fact) {
	for _, ev := range anomaly.FromCloudflareCorrelations(facts) {
		_ = s.wakeCtrl.Submit(ctx, ev)
	}
}

// ExpireWAF ends the WAF rules that are over. The rules on the servers belong to the enforcement runtime of kyuu serve:
// two parts of KYUU with different modes must not both decide about them.
func (s *AutoDefenseService) ExpireWAF(ctx context.Context) error {
	if s.hotDeployCtrl == nil {
		return nil
	}
	if rep := s.hotDeployCtrl.ExpireWAF(ctx, s.g.nowUTC()); len(rep.Errors) > 0 {
		return errors.New(strings.Join(rep.Errors, "; "))
	}
	return nil
}

// Stats returns a thread-safe snapshot of WakeController telemetry.
func (s *AutoDefenseService) Stats() anomaly.ControllerStats {
	return s.wakeCtrl.Stats()
}

// RecentRecords returns up to limit recent WakeRecords newest-first.
func (s *AutoDefenseService) RecentRecords(limit int) []anomaly.WakeRecord {
	return s.wakeCtrl.RecentRecords(limit)
}

// Controller returns the underlying HotDeployController.
func (s *AutoDefenseService) Controller() *containment.HotDeployController {
	return s.hotDeployCtrl
}

// MissionReportForBundle returns the full agents.MissionReport recorded for bundleID, if retained.
func (s *AutoDefenseService) MissionReportForBundle(bundleID string) (*agents.MissionReport, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.lastReports[bundleID]
	return r, ok
}

// resolveWakeTarget returns the server that a bundle is about. A log names the site of a request or the computer that wrote
// the line. Neither has to be the ID of a server, and a block for any other name has nowhere to go.
func (s *AutoDefenseService) resolveWakeTarget(ctx context.Context, bundle anomaly.AnomalyEvidenceBundle) string {
	server, _ := s.wakeTarget(ctx, bundle)
	return server
}

// wakeTarget is resolveWakeTarget. It also reports whether that is the server for sure, and not the first of several.
func (s *AutoDefenseService) wakeTarget(ctx context.Context, bundle anomaly.AnomalyEvidenceBundle) (server string, sure bool) {
	servers := make(map[string]string) // by name
	worst := 0
	for _, ev := range append(slices.Clip(bundle.Events), anomaly.AnomalyEvent{TargetID: bundle.TargetID, Hostname: bundle.Hostname}) {
		name := firstNonEmpty(ev.TargetID, ev.Metadata[anomaly.MetaLogHost], ev.Hostname)
		if _, looked := servers[name]; !looked {
			servers[name] = s.serverNamed(ctx, name)
		}
		if weight := ev.Severity.Weight(); servers[name] != "" && (server == "" || weight >= worst) {
			server, worst = servers[name], weight
		}
	}
	if server != "" {
		return server, true
	}
	if id := firstNonEmpty(bundle.TargetID, s.defaultTarget); id != "" {
		return id, true
	}
	if len(s.policy.TargetIDs) > 0 && strings.TrimSpace(s.policy.TargetIDs[0]) != "" {
		return strings.TrimSpace(s.policy.TargetIDs[0]), len(s.policy.TargetIDs) == 1
	}
	// The logs are files on this computer.
	for _, t := range s.cfg.Targets {
		if t.Type == core.TargetTypeLocal {
			return t.ID, true
		}
	}
	if len(s.cfg.Targets) > 0 {
		return firstNonEmpty(s.cfg.Targets[0].ID, s.cfg.Targets[0].Host, "local"), len(s.cfg.Targets) == 1
	}
	return firstNonEmpty(bundle.Hostname, "local"), true
}

// newLiveBoard returns a board for the notices of the logs that the service reads.
func (s *AutoDefenseService) newLiveBoard(tell func(context.Context, core.Finding) error) (*liveBoard, error) {
	own, err := ownAddressesOf(s.cfg, s.policy)
	if err != nil {
		return nil, err
	}
	if tell == nil {
		tell = func(context.Context, core.Finding) error { return errNobodyToTell }
	}
	return &liveBoard{
		st: s.st, now: s.g.nowUTC, own: own, tell: tell,
		server: s.serverOfNotice,
		failed: func(err error) {
			if s.out != nil {
				s.out(" KYUU serve · error · " + core.SanitizeUntrustedText(err.Error(), 240))
			}
		},
	}, nil
}

// serverOfNotice returns the server that a notice is about.
func (s *AutoDefenseService) serverOfNotice(ctx context.Context, n anomaly.Notice) string {
	return s.resolveWakeTarget(ctx, anomaly.AnomalyEvidenceBundle{Events: []anomaly.AnomalyEvent{{
		TargetID: n.TargetID, Hostname: n.Hostname, Metadata: map[string]string{anomaly.MetaLogHost: n.LogHost},
	}}})
}

// serverNamed returns the registered server with this ID or address, or else the only one that the last audit saw go by
// this name or answer for this site.
func (s *AutoDefenseService) serverNamed(ctx context.Context, name string) string {
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	known := configuredTargetFor(s.cfg.Targets, name, name)
	if name == "" || known != "" || s.st == nil {
		return known
	}
	for _, by := range []struct{ kind, field string }{{collectors.FactHostMeta, "hostname"}, {collectors.FactHostProxyRoute, "host"}} {
		facts, _ := s.st.ListFacts(ctx, "", by.kind)
		var servers []string
		for _, f := range facts {
			names, _ := f.Data[by.field].(string)
			id := configuredTargetFor(s.cfg.Targets, f.TargetID, "")
			if id != "" && !slices.Contains(servers, id) && slices.ContainsFunc(strings.Fields(names), func(n string) bool { return sameName(n, name) }) {
				servers = append(servers, id)
			}
		}
		if len(servers) == 1 {
			return servers[0]
		}
	}
	return ""
}

// sameName reports whether a host is meant by name: in full, by its first label as syslog writes it, or by a wildcard.
func sameName(host, name string) bool {
	host, name = strings.ToLower(host), strings.ToLower(name)
	label, _, _ := strings.Cut(host, ".")
	domain, wildcard := strings.CutPrefix(host, "*")
	return host == name || label == name || wildcard && domain != "" && strings.HasSuffix(name, domain)
}

func (s *AutoDefenseService) handleWakeBundle(ctx context.Context, bundle anomaly.AnomalyEvidenceBundle) (anomaly.WakeExecutionResult, error) {
	targetRef, sure := s.wakeTarget(ctx, bundle)
	bundle = s.leaveProxiesOut(bundle, targetRef)
	evidence := anomalyBundleToAgentSummary(bundle)
	evidence.AskFirst = cmp.Or(evidence.AskFirst, askWhere(sure))
	if evidence.TargetID != "" {
		evidence.TargetID = targetRef
	}
	initMode := agents.ModeIntrusionHunt
	if bundle.Severity == core.RiskIntrusion || bundle.Category == anomaly.CategoryCanaryIntrusion || bundle.Category == anomaly.CategoryHostCompromise {
		initMode = agents.ModeEmergencyIR
	}

	adPolicy := agents.AutoDefensePolicy{
		Enabled:                s.policy.Enabled,
		Mode:                   s.policy.Mode,
		AllowWAFModify:         s.policy.AllowWAFModify,
		AllowFirewallHotDeploy: s.policy.AllowFirewallHotDeploy,
		DefaultWAFAction:       s.policy.DefaultWAFAction,
		WAFBackend:             s.policy.WAFBackend,
		DefaultTTL:             s.policy.DefaultTTL,
		MaxTTL:                 s.policy.MaxTTL,
	}

	llmCfg := s.cfg.LLM
	if s.g.NoLLM || bundle.FollowUp { // the rules do for the next source what they did for the first one
		llmCfg.NoLLM = true
	}

	providers := agents.Providers{WAF: NewHotDeployWAFProvider(s.hotDeployCtrl), Firewall: NewHotDeployFirewallProvider(s.hotDeployCtrl)}
	if way := s.wayOf(ctx, targetRef, bundle.Events); way != "" {
		providers.Firewall = nil
		if way == anomaly.ThroughHidden || !s.policy.AllowWAFModify || s.hotDeployCtrl == nil || !s.hotDeployCtrl.CanStopVisitors() {
			providers.WAF = nil // a rule against the proxy would turn everybody away, or there is nowhere to put one
			s.tellBehindProxy(bundle, targetRef, way)
		}
	}

	orch := agents.NewOrchestrator(agents.OrchestratorConfig{
		LLM:       llmCfg,
		Client:    s.llmClient,
		Providers: providers,
		Store:     s.st,
		Vault:     s.vault,
		Ledger:    s.ledger,
		Clock:     s.g.nowUTC,
	})

	report, err := orch.RunMission(ctx, agents.MissionRequest{
		MissionID:          "wake-" + bundle.BundleID,
		Target:             targetRef,
		Goal:               fmt.Sprintf("Autonomous anomaly response for %s (%s): %s", bundle.Category, bundle.Severity, bundle.Summary),
		InitialMode:        initMode,
		Anomalies:          []agents.AnomalySummary{evidence},
		FastTriage:         true,
		AutoDefense:        adPolicy,
		CallbackURL:        s.cfg.Serve.CanaryCallbackURL,
		MissionTokenBudget: s.policy.MissionTokenBudget,
		Now:                s.g.nowUTC(),
	})
	if err != nil {
		return anomaly.WakeExecutionResult{}, err
	}
	signInSteps := signInHardeningSteps(bundle)
	prependHardeningSteps(&report.Hardening, signInSteps)
	s.applyBehaviorRules(ctx, bundle, report)

	s.mu.Lock()
	if len(s.lastReports) > 64 {
		// Evict map cleanly to stay bounded.
		s.lastReports = make(map[string]*agents.MissionReport)
	}
	s.lastReports[bundle.BundleID] = report
	s.mu.Unlock()

	var appliedIDs, rollbackTokens []string
	statuses := make(map[string]int)
	for _, wa := range report.WAFActions {
		statuses[wa.Status]++
		if wa.RuleID != "" {
			appliedIDs = append(appliedIDs, "waf:"+wa.RuleID)
		} else if wa.ActionID != "" {
			appliedIDs = append(appliedIDs, "waf:"+wa.ActionID)
		}
		if wa.RollbackToken != "" {
			rollbackTokens = append(rollbackTokens, wa.RollbackToken)
		}
	}
	for _, fa := range report.FirewallActions {
		statuses[fa.Status]++
		if fa.ActionID != "" {
			appliedIDs = append(appliedIDs, "fw:"+fa.ActionID)
		}
		if fa.RollbackToken != "" {
			rollbackTokens = append(rollbackTokens, fa.RollbackToken)
		}
	}
	fbID := ""
	if report.ForensicBundle != nil {
		fbID = report.ForensicBundle.BundleID
	}

	summary := report.AgentSummaries[agents.RoleResponse]
	if len(signInSteps) > 0 {
		summary = strings.TrimSpace(summary + " Sign-in after repeated failures: revoke the account's sessions and rotate its credential.")
	}

	return anomaly.WakeExecutionResult{
		MissionID:        report.MissionID,
		FinalMode:        string(report.FinalMode),
		LLMUsed:          report.LLMUsed,
		WAFActionsCount:  len(report.WAFActions),
		FWActionsCount:   len(report.FirewallActions),
		ActionStatuses:   statuses,
		AppliedRuleIDs:   appliedIDs,
		RollbackTokens:   rollbackTokens,
		Summary:          summary,
		ForensicBundleID: fbID,
	}, nil
}

// HTTPHandler serves HMAC-authenticated POST /_kyuu/anomalies and authenticated GET /_kyuu/auto-defense/status.
func (s *AutoDefenseService) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_kyuu/anomalies":
			s.handleAnomalyWebhook(w, r)
		case "/_kyuu/auto-defense/status":
			s.handleStatus(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (s *AutoDefenseService) handleAnomalyWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.webhookEnabled {
		writeJSONError(w, http.StatusNotFound, "anomaly webhook endpoint is disabled")
		return
	}
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(s.webhookSecret) == 0 {
		writeJSONError(w, http.StatusServiceUnavailable, "anomaly webhook secret is not configured")
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxAnomalyWebhookBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if len(rawBody) > maxAnomalyWebhookBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "anomaly payload exceeds 64 KiB limit")
		return
	}

	now := s.g.nowUTC()
	tsHeader := r.Header.Get("X-Kyuu-Timestamp")
	sigHeader := r.Header.Get("X-Kyuu-Signature")
	if err := traps.VerifyWorkerSignature(s.webhookSecret, tsHeader, rawBody, sigHeader, now, autoDefenseWebhookSkew); err != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid or expired HMAC signature")
		return
	}
	if code, msg := s.recordWebhookReplay(tsHeader, sigHeader, now); code != 0 {
		writeJSONError(w, code, msg)
		return
	}

	var payload anomaly.WebhookAnomalyPayload
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid anomaly JSON payload")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "unexpected trailing data in anomaly payload")
		return
	}

	ev, err := anomalyEventFromPayload(payload, true, now)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	decRes := s.SubmitAnomaly(r.Context(), ev)
	code := http.StatusOK
	if decRes.WakeScheduled {
		code = http.StatusAccepted
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(decRes)
}

func (s *AutoDefenseService) recordWebhookReplay(tsHeader, sigHeader string, now time.Time) (int, string) {
	key := strings.TrimSpace(tsHeader) + "|" + strings.ToLower(strings.TrimSpace(sigHeader))
	s.replayMu.Lock()
	defer s.replayMu.Unlock()

	for k, exp := range s.seenWebhooks {
		if !now.Before(exp) {
			delete(s.seenWebhooks, k)
		}
	}
	if exp, seen := s.seenWebhooks[key]; seen && now.Before(exp) {
		return http.StatusUnauthorized, "replayed webhook signature"
	}
	if len(s.seenWebhooks) >= maxWebhookReplayEntries {
		return http.StatusTooManyRequests, "webhook replay cache capacity reached"
	}
	s.seenWebhooks[key] = now.Add(autoDefenseWebhookSkew)
	return 0, ""
}

func (s *AutoDefenseService) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if len(s.webhookSecret) > 0 {
		tok := strings.TrimSpace(r.Header.Get("X-Kyuu-Token"))
		if tok == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				tok = strings.TrimSpace(auth[7:])
			}
		}
		if subtle.ConstantTimeCompare([]byte(tok), s.webhookSecret) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	} else if !isLoopbackRemoteAddr(r.RemoteAddr) || hasForwardingProxyHeader(r) {
		writeJSONError(w, http.StatusForbidden, "status endpoint restricted to direct loopback when no webhook secret is configured")
		return
	}

	status := map[string]any{
		"stats":  s.Stats(),
		"recent": s.RecentRecords(20),
	}
	if s.cfg.Cloudflare.WAF.BehaviorRules.Enabled {
		status["behavior_rules"] = s.recentBehaviorReports(20)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func hasForwardingProxyHeader(r *http.Request) bool {
	for _, hdr := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return true
		}
	}
	return false
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ---------------------------------------------------------------------------
// `kyuu wake`: one-shot autonomous anomaly wakeup command
// ---------------------------------------------------------------------------

// WakeOptions configures `kyuu wake` for one-shot anomaly ingestion, triage, WAF modification, and firewall hot-deployment.
type WakeOptions struct {
	Target                 string
	Mode                   string // observe | dry_run | approve_only | auto
	AllowWAFModify         bool
	AllowFirewallHotDeploy bool
	WAFBackend             string
	DefaultWAFAction       string
	TTL                    string
	FromTarpitDB           string
	FromAccessLogs         []string
	FromSSHLogs            []string
	AnomalyJSONPath        string
	SourceIP               string
	SourceCIDR             string
	UserAgent              string
	Path                   string
	Method                 string
	Category               string
	Severity               string
	Confidence             int
	ZoneID                 string
	Signals                []string
	PayloadSample          string
	Summary                string
	StateDir               string
	ExplicitConfig         bool
	LLMProvider            string
	LLMAPIKey              string
	LLMURL                 string
	LLMModel               string
	Trace                  bool
	JSON                   bool
	StreamJSONL            bool
	Quiet                  bool

	// Injectable hooks for deterministic offline tests.
	LLMClient           llm.Client
	HotDeployController *containment.HotDeployController
	HotDeployOptions    HotDeployOptions
}

// WakeCommandResult packages the WakeRecord and full MissionReport from `kyuu wake`.
type WakeCommandResult struct {
	Record *anomaly.WakeRecord   `json:"record"` // null when only Notices were found
	Report *agents.MissionReport `json:"report,omitempty"`

	BehaviorRules *BehaviorRuleReport `json:"behavior_rules,omitempty"`

	// Notices are what else the logs show that the owner should know. They did not wake the defense.
	Notices []core.Finding `json:"notices,omitempty"`

	// FailedSources lists the anomaly sources that could not be read, Unread the rest of those that are too long.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
	Unread        []core.UnreadPart    `json:"unread,omitempty"`
}

// maxWakeTarpitRows is the number of rows that a wake reads from a tarpit snapshot.
const maxWakeTarpitRows = 256

// wakeInput is what a wake read from its anomaly sources.
type wakeInput struct {
	events    []anomaly.AnomalyEvent
	keyLogins map[string]anomaly.KeyLogin // the last one from each address
	visitors  map[string]anomaly.Visitors // the same
	notices   []anomaly.Notice
	failed    []core.SourceFailure
	unread    []core.UnreadPart
}

// RunWake evaluates incoming anomalies from a tarpit SQLite snapshot, JSON payload, or CLI flags,
// wakes Kyuu autonomously, and executes policy-gated WAF modification & firewall hot-deployment.
// When a source could not be read, it acts on the others and returns the result with a *PartialAuditError.
func RunWake(ctx context.Context, g GlobalOptions, opts WakeOptions) (*WakeCommandResult, error) {
	mode, err := ParseAutoDefenseMode(opts.Mode)
	if err != nil {
		return nil, err
	}

	var stream *JSONLStream
	if !opts.Quiet && (opts.StreamJSONL || g.StreamJSONL) {
		stream = NewJSONLStream(g.stdout(), "wake", g.nowUTC)
		_ = stream.Emit("start", "ingest_events", "Ingesting anomaly sources for autonomous wakeup", map[string]any{
			"mode": mode,
		})
	}

	shared, err := sharedConfig(g, opts.StateDir, opts.ExplicitConfig)
	if err != nil {
		return nil, err
	}
	decoys, err := storedDecoyPaths(ctx, shared)
	if err != nil {
		return nil, err
	}
	in, err := loadWakeEvents(ctx, g, opts, decoys)
	if err != nil {
		return nil, err
	}
	events := in.events
	if shared != nil {
		for _, ev := range events {
			if n, ok := fromOwnServer(shared.Targets, ev); ok {
				in.notices = append(in.notices, n)
			}
		}
	}
	var incomplete error
	if len(in.failed) > 0 {
		incomplete = &PartialAuditError{Task: "wake", Failed: in.failed}
	}
	nothing := func() error {
		const none = "app: no actionable anomaly events found"
		switch {
		case incomplete != nil:
			return fmt.Errorf("%s: %w", none, incomplete)
		case len(in.unread) > 0:
			return fmt.Errorf("%s in what was read; %s: %s", none, in.unread[0].TargetID, in.unread[0].Part)
		}
		return errors.New(none + " (provide --from-tarpit, --from-access-log, --from-ssh-log, --anomaly-json, or --source-ip/--user-agent/--path/--signal)")
	}
	if len(events)+len(in.notices) == 0 {
		return nil, nothing()
	}
	_ = stream.Emit("phase", "correlate_and_gate", "Correlating anomaly evidence and preparing defense mission", map[string]any{
		"events_ingested": len(events),
	})

	rawTarget := strings.TrimSpace(opts.Target)
	if rawTarget == "" && shared != nil && len(shared.Targets) > 0 {
		rawTarget = shared.Targets[0].ID // resolveWakeTarget looks for the right one of them.
	}
	for _, ev := range events {
		rawTarget = firstNonEmpty(rawTarget, ev.TargetID, ev.Hostname)
	}
	for _, n := range in.notices {
		rawTarget = firstNonEmpty(rawTarget, noticeSite(n))
	}
	if rawTarget == "" {
		rawTarget = "local"
	}

	var resolvedSpec target.Spec
	if rawTarget != "local" {
		if sp, rErr := target.Resolve(rawTarget); rErr == nil {
			resolvedSpec = sp
		}
	}
	if resolvedSpec.TargetID == "" {
		resolvedSpec = target.Spec{
			Raw:      rawTarget,
			TargetID: rawTarget,
			Kind:     target.KindLocal,
			Host:     rawTarget,
		}
	}

	effCfg, stateDir, err := missionConfig(shared, resolvedSpec, opts.StateDir, "wake")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("app: create state dir %q: %w", stateDir, err)
	}

	if g.NoLLM {
		effCfg.LLM.NoLLM = true
	}
	if strings.TrimSpace(opts.LLMProvider) != "" {
		useProvider(&effCfg.LLM, opts.LLMProvider, g.NoLLM)
	}
	if strings.TrimSpace(opts.LLMURL) != "" {
		effCfg.LLM.BaseURL = strings.TrimSpace(opts.LLMURL)
	}
	if strings.TrimSpace(opts.LLMModel) != "" {
		effCfg.LLM.Model = strings.TrimSpace(opts.LLMModel)
	}

	forceCreateVault := strings.TrimSpace(opts.LLMAPIKey) != "" && !g.NoLLM
	vault, _ := OpenVaultIfNeeded(g, effCfg, forceCreateVault)
	if strings.TrimSpace(opts.LLMAPIKey) != "" && !g.NoLLM && vault != nil {
		if err := vault.Set(ephemeralDefendLLMKeyRef, strings.TrimSpace(opts.LLMAPIKey)); err != nil {
			return nil, err
		}
		effCfg.LLM.APIKeyVaultRef = ephemeralDefendLLMKeyRef
		if effCfg.LLM.Provider == "" || effCfg.LLM.Provider == "none" {
			provider, defaultURL, defaultModel := inferEphemeralLLMDefaults(opts.LLMAPIKey)
			effCfg.LLM.Provider = provider
			if effCfg.LLM.BaseURL == "" {
				effCfg.LLM.BaseURL = defaultURL
			}
			if effCfg.LLM.Model == "" {
				effCfg.LLM.Model = defaultModel
			}
		}
		effCfg.LLM.NoLLM = false
	}

	st, err := store.Open(effCfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()

	ledger, err := security.OpenLedger(effCfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}

	policy, err := anomaly.PolicyFromConfig(effCfg.AutoDefense)
	if err != nil {
		return nil, err
	}
	policy.Enabled = true
	if strings.TrimSpace(opts.Mode) != "" {
		policy.Mode = mode
	} else if policy.Mode == "" {
		policy.Mode = core.AutoDefenseModeObserve
	}
	if opts.AllowWAFModify {
		policy.AllowWAFModify = true
	}
	if opts.AllowFirewallHotDeploy {
		policy.AllowFirewallHotDeploy = true
	}
	if strings.TrimSpace(opts.WAFBackend) != "" {
		policy.WAFBackend = strings.TrimSpace(opts.WAFBackend)
	}
	if strings.TrimSpace(opts.DefaultWAFAction) != "" {
		policy.DefaultWAFAction = strings.TrimSpace(opts.DefaultWAFAction)
	}
	if strings.TrimSpace(opts.TTL) != "" {
		parsedTTL, err := time.ParseDuration(strings.TrimSpace(opts.TTL))
		if err != nil || parsedTTL <= 0 || parsedTTL > core.MaxAutoDefenseTTL {
			return nil, fmt.Errorf("app: invalid --ttl %q (must be >0 and <=168h)", opts.TTL)
		}
		policy.DefaultTTL = parsedTTL
	}
	// One-shot CLI wakes skip multi-second coalesce delay and cross-run cooldown suppression.
	policy.CoalesceWindow = 0
	policy.Cooldown = 0
	policy.MinSeverity = core.RiskLow
	policy.MinConfidence = 1

	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:              g,
		Config:              effCfg,
		Store:               st,
		Vault:               vault,
		Ledger:              ledger,
		Policy:              policy,
		HotDeployController: opts.HotDeployController,
		HotDeployOptions:    opts.HotDeployOptions,
		LLMClient:           opts.LLMClient,
		DefaultTarget:       strings.TrimSpace(opts.Target),
		BehaviorAccessLogs:  opts.FromAccessLogs,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = svc.Stop(context.Background()) }()
	for _, l := range in.keyLogins {
		svc.noteKeyLogin(ctx, l)
	}
	for _, v := range in.visitors {
		svc.noteVisitors(ctx, v)
	}

	own, err := ownAddressesOf(effCfg, policy)
	if err != nil {
		return nil, err
	}
	asked, noPageRule := svc.askForPageRules(ctx, in.notices)
	for _, id := range asked {
		_ = stream.Emit("phase", "page_rule", "KYUU asks about a rule for one page: kyuu enforce list --pending", map[string]any{"action_id": id})
	}
	notices := noticeFindings(slices.DeleteFunc(in.notices, own.cause), func(n anomaly.Notice) string { return svc.serverOfNotice(ctx, n) })
	if len(events) == 0 {
		if len(notices) == 0 {
			return nil, nothing()
		}
		res := &WakeCommandResult{Notices: notices, FailedSources: in.failed, Unread: in.unread}
		return res, errors.Join(showWake(g, opts, stream, res), incomplete, noPageRule)
	}

	_ = stream.Emit("phase", "mission_execute", "Executing autonomous defense mission", map[string]any{
		"target":                    svc.resolveWakeTarget(ctx, anomaly.AnomalyEvidenceBundle{Events: events}),
		"mode":                      policy.Mode,
		"allow_waf_modify":          policy.AllowWAFModify,
		"allow_firewall_hot_deploy": policy.AllowFirewallHotDeploy,
	})
	rec, err := svc.SubmitAndWait(ctx, events...)
	report, _ := svc.MissionReportForBundle(rec.Bundle.BundleID)
	notices = append(notices, noticeFindings(svc.untold, func(n anomaly.Notice) string { return n.TargetID })...)
	res := &WakeCommandResult{
		Record: &rec,
		Report: report,

		BehaviorRules: svc.behaviorReportForBundle(rec.Bundle.BundleID),
		Notices:       notices,
		FailedSources: in.failed,
		Unread:        in.unread,
	}
	return res, errors.Join(err, showWake(g, opts, stream, res), incomplete, noPageRule)
}

// showWake prints the result of a wake in the format that was asked for.
func showWake(g GlobalOptions, opts WakeOptions, stream *JSONLStream, res *WakeCommandResult) error {
	switch {
	case opts.Quiet:
	case stream != nil:
		outcome := streamOutcome("Wake", len(res.FailedSources))
		if rec := res.Record; rec != nil {
			outcome += fmt.Sprintf(" · status=%s · severity=%s", rec.Outcome(), rec.Bundle.Severity)
		}
		if res.Report != nil {
			for _, wa := range res.Report.WAFActions {
				_ = stream.Emit("action", "waf", fmt.Sprintf("WAF %s (%s)", wa.Action, wa.Status), wa)
			}
			for _, fa := range res.Report.FirewallActions {
				_ = stream.Emit("action", "firewall", fmt.Sprintf("Firewall %s (%s)", fa.Kind, fa.Status), fa)
			}
		}
		for _, f := range res.Notices {
			_ = stream.Emit("notice", f.RuleID, f.Title, f)
		}
		_ = stream.Emit("result", "complete", outcome, res)
	case opts.JSON || g.JSON:
		return writeIndentedJSON(g.stdout(), res)
	default:
		_, _ = fmt.Fprint(g.stdout(), RenderWakeSummary(g, res, opts.Trace))
	}
	return nil
}

// readTarpitSnapshot reads up to limit rows of a tarpit snapshot, oldest first, and lists the rest as unread.
func readTarpitSnapshot(ctx context.Context, path string, limit int) ([]tarpit.TelemetryRecord, []core.UnreadPart, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, nil, err
	}
	recs, err := tarpit.ReadTelemetrySince(ctx, path, time.Time{}, "", limit+1)
	if err != nil || len(recs) <= limit {
		return recs, nil, err
	}
	return recs[:limit], []core.UnreadPart{{TargetID: path, Part: fmt.Sprintf("rows after the first %d", limit)}}, nil
}

func loadWakeEvents(ctx context.Context, g GlobalOptions, opts WakeOptions, decoys []string) (wakeInput, error) {
	now := g.nowUTC()
	in := wakeInput{keyLogins: make(map[string]anomaly.KeyLogin), visitors: make(map[string]anomaly.Visitors)}

	if dbPath := strings.TrimSpace(opts.FromTarpitDB); dbPath != "" {
		recs, unread, err := readTarpitSnapshot(ctx, dbPath, maxWakeTarpitRows)
		if err != nil {
			in.failed = append(in.failed, core.NewSourceFailure(core.SourceKindTarpit, dbPath, "", err))
		}
		in.unread = unread
		for _, r := range recs {
			if ev, ok := anomaly.FromTarpitObservation(r, nil); ok {
				if opts.Target != "" && ev.TargetID == "" {
					ev.TargetID = strings.TrimSpace(opts.Target)
				}
				if opts.ZoneID != "" && ev.ZoneID == "" {
					ev.ZoneID = strings.TrimSpace(opts.ZoneID)
				}
				in.events = append(in.events, ev)
			}
		}
	}

	if len(opts.FromAccessLogs) > 0 || len(opts.FromSSHLogs) > 0 {
		lw, err := anomaly.NewLogTailWatcher(anomaly.LogTailWatcherConfig{
			AccessLogPaths: opts.FromAccessLogs,
			SSHLogPaths:    opts.FromSSHLogs,
			StartAtEnd:     false,
			TargetID:       strings.TrimSpace(opts.Target),
			Clock:          g.nowUTC,
			OnAnomaly: func(_ context.Context, ev anomaly.AnomalyEvent) {
				if opts.Target != "" && ev.TargetID == "" {
					ev.TargetID = strings.TrimSpace(opts.Target)
				}
				if opts.ZoneID != "" && ev.ZoneID == "" {
					ev.ZoneID = strings.TrimSpace(opts.ZoneID)
				}
				in.events = append(in.events, ev)
			},
			OnKeyLogin: func(_ context.Context, l anomaly.KeyLogin) { in.keyLogins[l.IP] = l },
			OnVisitors: func(_ context.Context, v anomaly.Visitors) { in.visitors[v.IP] = v },
			OnNotice:   func(_ context.Context, n anomaly.Notice) { in.notices = append(in.notices, n) },
			DecoyPaths: func(context.Context) ([]string, error) { return decoys, nil },
		})
		if err != nil {
			return in, fmt.Errorf("app: initialize log replay watcher: %w", err)
		}
		var unread anomaly.LogErrors
		if _, err := lw.Drain(ctx); err != nil && !errors.As(err, &unread) {
			return in, fmt.Errorf("app: drain production logs: %w", err)
		}
		for _, e := range unread {
			if errors.Is(e.Err, anomaly.ErrLogTooLong) {
				in.unread = append(in.unread, core.UnreadPart{TargetID: e.Path, Part: strings.TrimPrefix(e.Err.Error(), "anomaly: ")})
			} else {
				in.failed = append(in.failed, core.NewSourceFailure(core.SourceKindLog, e.Path, "", e.Err))
			}
		}
	}

	if jsonPath := strings.TrimSpace(opts.AnomalyJSONPath); jsonPath != "" {
		var raw []byte
		var err error
		if jsonPath == "-" {
			in := g.Stdin
			if in == nil {
				in = os.Stdin
			}
			raw, err = io.ReadAll(io.LimitReader(in, maxAnomalyJSONFileBytes+1))
		} else {
			f, oErr := os.Open(filepath.Clean(jsonPath))
			if oErr != nil {
				return in, fmt.Errorf("app: open anomaly json %q: %w", jsonPath, oErr)
			}
			raw, err = io.ReadAll(io.LimitReader(f, maxAnomalyJSONFileBytes+1))
			_ = f.Close()
		}
		if err != nil {
			return in, fmt.Errorf("app: read anomaly json %q: %w", jsonPath, err)
		}
		if len(raw) > maxAnomalyJSONFileBytes {
			return in, fmt.Errorf("app: anomaly json %q exceeds %d byte limit", jsonPath, maxAnomalyJSONFileBytes)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var payloads []anomaly.WebhookAnomalyPayload
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payloads); err != nil {
				return in, fmt.Errorf("app: decode anomaly json array: %w", err)
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				return in, errors.New("app: unexpected trailing data in anomaly json array")
			}
			for _, p := range payloads {
				ev, err := anomalyEventFromPayload(p, true, now)
				if err != nil {
					return in, err
				}
				ev.Source = anomaly.SourceManual
				in.events = append(in.events, ev)
			}
		} else {
			var p anomaly.WebhookAnomalyPayload
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return in, fmt.Errorf("app: decode anomaly json: %w", err)
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				return in, errors.New("app: unexpected trailing data in anomaly json")
			}
			ev, err := anomalyEventFromPayload(p, true, now)
			if err != nil {
				return in, err
			}
			ev.Source = anomaly.SourceManual
			in.events = append(in.events, ev)
		}
	}

	hasInline := strings.TrimSpace(opts.SourceIP) != "" ||
		strings.TrimSpace(opts.SourceCIDR) != "" ||
		strings.TrimSpace(opts.UserAgent) != "" ||
		strings.TrimSpace(opts.Path) != "" ||
		len(opts.Signals) > 0 ||
		strings.TrimSpace(opts.PayloadSample) != "" ||
		strings.TrimSpace(opts.Summary) != ""

	if hasInline {
		verifiedTrue := true
		p := anomaly.WebhookAnomalyPayload{
			Category:       opts.Category,
			Severity:       opts.Severity,
			Confidence:     opts.Confidence,
			SourceIP:       opts.SourceIP,
			SourceCIDR:     opts.SourceCIDR,
			SourceVerified: &verifiedTrue,
			TargetID:       opts.Target,
			ZoneID:         opts.ZoneID,
			Method:         opts.Method,
			Path:           opts.Path,
			UserAgent:      opts.UserAgent,
			PayloadSample:  opts.PayloadSample,
			Signals:        opts.Signals,
			Summary:        opts.Summary,
		}
		ev, err := anomalyEventFromPayload(p, true, now)
		if err != nil {
			return in, err
		}
		ev.Source = anomaly.SourceManual
		in.events = append(in.events, ev)
	}

	return in, nil
}

// RenderWakeSummary renders a restrained, scannable terminal report for `kyuu wake`.
func RenderWakeSummary(g GlobalOptions, res *WakeCommandResult, showTrace bool) string {
	if res == nil {
		return ""
	}
	rec := res.Record
	var b strings.Builder
	coverage := func() {
		if len(res.FailedSources)+len(res.Unread) > 0 {
			r := NewRenderer(g, false)
			b.WriteString("\n" + r.RenderSourceFailures(res.FailedSources) + r.RenderUnread(res.Unread))
		}
	}
	if rec == nil {
		b.WriteString(" KYUU wake · nothing to block\n")
		coverage()
		b.WriteString(renderNotices(res.Notices))
		return b.String()
	}

	fmt.Fprintf(&b, " KYUU wake · %s · %s (%s · confidence %d)\n",
		rec.WakeID, rec.Bundle.Category, rec.Bundle.Severity, rec.Bundle.Confidence)
	fmt.Fprintf(&b, "   Status        %s\n", rec.Outcome())
	if len(rec.Bundle.SourceIPs) > 0 {
		fmt.Fprintf(&b, "   Sources       %s\n", strings.Join(rec.Bundle.SourceIPs, ", "))
	} else if len(rec.Bundle.SourceCIDRs) > 0 {
		fmt.Fprintf(&b, "   Source CIDRs  %s\n", strings.Join(rec.Bundle.SourceCIDRs, ", "))
	}
	if ask := rec.Bundle.AskFirst; ask != "" {
		fmt.Fprintf(&b, "   Asks first    %s\n", ask)
	}
	if len(rec.Bundle.Signals) > 0 {
		fmt.Fprintf(&b, "   Signals       %s\n", strings.Join(rec.Bundle.Signals, ", "))
	}
	if len(rec.Bundle.ProxyBypassHeaders) > 0 {
		fmt.Fprintf(&b, "   Proxy Headers %s\n", strings.Join(rec.Bundle.ProxyBypassHeaders, ", "))
	}
	if rec.Reason != "" {
		fmt.Fprintf(&b, "   Reason        %s\n", ui.SanitizeCopy(rec.Reason))
	}
	if rec.Error != "" {
		fmt.Fprintf(&b, "   Error         %s\n", ui.SanitizeCopy(rec.Error))
	}
	coverage()
	b.WriteString(renderNotices(res.Notices))

	if res.Report != nil {
		b.WriteString("\n")
		b.WriteString(RenderDefendSummary(g, res.Report, showTrace))
	}
	b.WriteString(renderBehaviorReport(res.BehaviorRules))
	return b.String()
}

func resolveAutoDefenseWebhookSecret(cfg *core.Config, vault *security.Vault, explicit []byte) []byte {
	if len(explicit) > 0 {
		return append([]byte(nil), explicit...)
	}
	if ref := strings.TrimSpace(cfg.AutoDefense.WebhookSecretVaultRef); ref != "" && vault != nil {
		if val, err := vault.Get(ref); err == nil && strings.TrimSpace(val) != "" {
			return []byte(strings.TrimSpace(val))
		}
	}
	if env := strings.TrimSpace(os.Getenv("KYUU_AUTO_DEFENSE_WEBHOOK_SECRET")); env != "" {
		return []byte(env)
	}
	return nil
}

func mergeNonEmptyPaths(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, g := range groups {
		for _, raw := range g {
			p := strings.TrimSpace(raw)
			if p == "" || seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}
