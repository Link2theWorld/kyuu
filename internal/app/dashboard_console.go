package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	maxConsoleMissionJobs    = 24
	defaultConsoleJobTimeout = 10 * time.Minute
)

type dashboardConsoleConfig struct {
	ParentCtx context.Context
	Global    GlobalOptions
	Config    *core.Config
	Store     *store.Store
	Ledger    *security.Ledger
	EnforceRT *enforcementRuntime // nil where KYUU only looks
	// Enforcer compares the servers with the records and ends actions. kyuu serve has it without EnforceRT too. The
	// default is that of EnforceRT.
	Enforcer    *containment.Enforcer
	AutoDefSvc  *AutoDefenseService
	Interactive bool
	Publish     func(dashboard.StreamEvent)
	Explain     func() // has the AI explain what an audit found
	JobTimeout  time.Duration

	// Injectable hooks for offline deterministic testing.
	RunAuditFn  func(context.Context, dashboard.MissionAuditRequest) (string, error)
	RunDefendFn func(context.Context, dashboard.MissionDefendRequest) (string, error)
	RunWakeFn   func(context.Context, dashboard.MissionWakeRequest) (string, error)
}

// dashboardConsoleController bridges the Web Console (internal/dashboard) to live kyuu serve
// enforcement, auto-defense, and bounded background mission execution.
type dashboardConsoleController struct {
	cfg     dashboardConsoleConfig
	jobSeq  atomic.Uint64
	mu      sync.Mutex
	running map[string]bool
	jobs    []dashboard.MissionJobView
	wg      sync.WaitGroup
}

func newDashboardConsoleController(cfg dashboardConsoleConfig) *dashboardConsoleController {
	if cfg.ParentCtx == nil {
		cfg.ParentCtx = context.Background()
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = defaultConsoleJobTimeout
	}
	if cfg.Enforcer == nil && cfg.EnforceRT != nil {
		cfg.Enforcer = cfg.EnforceRT.enforcer
	}
	return &dashboardConsoleController{
		cfg:     cfg,
		running: make(map[string]bool),
		jobs:    make([]dashboard.MissionJobView, 0, maxConsoleMissionJobs),
	}
}

func (c *dashboardConsoleController) Close() {
	if c == nil {
		return
	}
	c.wg.Wait()
}

func (c *dashboardConsoleController) now() time.Time {
	return c.cfg.Global.nowUTC()
}

func (c *dashboardConsoleController) publish(ev dashboard.StreamEvent) {
	if c != nil && c.cfg.Publish != nil {
		c.cfg.Publish(ev)
	}
}

// DefenseSnapshot aggregates live enforcement status, auto-defense telemetry, recent wakes, and mission jobs.
func (c *dashboardConsoleController) DefenseSnapshot(ctx context.Context) (dashboard.DefenseRuntimeSnapshot, error) {
	snap := dashboard.DefenseRuntimeSnapshot{
		ConfiguredMode:  "observe",
		EffectiveMode:   "observe",
		MissionsEnabled: c.cfg.Interactive,
	}
	snap.PFSetup, snap.PFUndo = containment.PFSetup()

	var rep containment.EnforcementStatusReport
	if c.cfg.Enforcer != nil {
		var err error
		if rep, err = c.cfg.Enforcer.Status(ctx); err != nil {
			return snap, err
		}
		if snap.Owners, err = c.cfg.Enforcer.Owners(ctx); err != nil {
			return snap, err
		}
		snap.Checks, snap.Auto, snap.AutoWrong = rep.Checks, rep.Auto, rep.AutoWrong
	}
	if c.cfg.EnforceRT != nil && c.cfg.EnforceRT.enforcer != nil {
		if e := c.cfg.EnforceRT.enforcer; e != c.cfg.Enforcer {
			var err error
			if rep, err = e.Status(ctx); err != nil { // auto-defense may do more than what follows the audits
				return snap, err
			}
		}
		snap.EnforcementEnabled = true
		snap.ConfiguredMode, snap.LimitMode = string(rep.ConfiguredMode), string(rep.LimitMode)
		snap.EffectiveMode = string(rep.EffectiveMode)
		snap.Stopped = rep.Stopped
		snap.Hold, snap.HoldChoice = rep.Hold, rep.HoldChoice
		if rep.EffectiveMode == containment.ModeApproveOnly { // no other mode needs an answer
			snap.Answers = rep.Answers
		}
		snap.Channels = dashboard.DefenseChannelsView{
			Host:   len(rep.ChannelTargets),
			Edge:   c.cfg.EnforceRT.edge,
			AIApps: c.cfg.EnforceRT.aiApps,
		}
		snap.Hosts = rep.ChannelTargets
	} else if c.cfg.Enforcer != nil { // nothing can be blocked yet. The mode is about the agents
		snap.ConfiguredMode, snap.LimitMode = string(rep.ConfiguredMode), string(rep.LimitMode)
		snap.EffectiveMode, snap.Stopped = string(rep.EffectiveMode), rep.Stopped
		snap.Channels.Edge = c.cfg.Config != nil && c.cfg.Config.Cloudflare.WAF.Enabled
	} else if c.cfg.Config != nil {
		snap.EnforcementEnabled = c.cfg.Config.EnforcementEnabled()
		snap.ConfiguredMode = c.cfg.Config.EnforcementMode()
		snap.EffectiveMode = snap.ConfiguredMode
		if c.cfg.Store != nil {
			if ov, err := c.cfg.Store.EnforcementState(ctx, containment.EnforcementStateModeOverride); err == nil {
				if norm := strings.ToLower(strings.TrimSpace(ov)); norm != "" {
					snap.EffectiveMode = norm
					snap.Stopped = norm == core.EnforcementModeObserve
				}
			}
		}
		snap.Channels.Edge = c.cfg.Config.Cloudflare.WAF.Enabled
		snap.Channels.AIApps = len(c.cfg.Config.Enforcement.AIApps) > 0
		for _, t := range c.cfg.Config.Targets {
			if t.EnforceChannelConfigured() {
				snap.Channels.Host++
				snap.Hosts = append(snap.Hosts, t.ID)
			}
		}
	}

	if c.cfg.AutoDefSvc != nil {
		st := c.cfg.AutoDefSvc.Stats()
		snap.AutoDefenseEnabled = st.Enabled
		lastWake := ""
		if st.LastWakeAt != nil && !st.LastWakeAt.IsZero() {
			lastWake = st.LastWakeAt.UTC().Format(time.RFC3339)
		}
		snap.AutoDefense = dashboard.AutoDefenseStatusView{
			Enabled:                st.Enabled,
			Mode:                   firstNonEmpty(st.Mode, core.AutoDefenseModeObserve),
			AllowWAFModify:         st.AllowWAFModify,
			AllowFirewallHotDeploy: st.AllowFirewallDeploy,
			TotalAnomalies:         st.EventsReceived,
			TotalWakes:             st.WakesTriggered,
			ActiveWakes:            st.ActiveMissions,
			LastWakeAt:             lastWake,
		}
		recs := c.cfg.AutoDefSvc.RecentRecords(20)
		wakes := make([]dashboard.WakeSummaryView, 0, len(recs))
		anoms := make([]anomaly.AnomalyEvent, 0, len(recs)*2)
		for _, r := range recs {
			srcIP := ""
			if len(r.Bundle.SourceIPs) > 0 {
				srcIP = r.Bundle.SourceIPs[0]
			}
			wafCount := 0
			fwCount := 0
			summary := r.Bundle.Summary
			if r.Result != nil {
				wafCount = r.Result.WAFActionsCount
				fwCount = r.Result.FWActionsCount
				if strings.TrimSpace(r.Result.Summary) != "" {
					summary = r.Result.Summary
				}
			}
			if summary == "" {
				summary = firstNonEmpty(r.Reason, string(r.Bundle.Category))
			}
			wakes = append(wakes, dashboard.WakeSummaryView{
				ID:            r.WakeID,
				Category:      string(r.Bundle.Category),
				Severity:      string(r.Bundle.Severity),
				TargetID:      firstNonEmpty(r.Bundle.TargetID, r.Bundle.Hostname, "local"),
				SourceIP:      srcIP,
				Status:        string(r.Status),
				Summary:       summary,
				WAFActions:    wafCount,
				FirewallCount: fwCount,
				Timestamp:     r.TriggeredAt.UTC().Format(time.RFC3339),
			})
			anoms = append(anoms, r.Bundle.Events...)
		}
		snap.RecentWakes = wakes
		snap.RecentAnomalies = anoms
	} else if c.cfg.Config != nil {
		snap.AutoDefense = dashboard.AutoDefenseStatusView{
			Enabled:                c.cfg.Config.AutoDefense.Enabled,
			Mode:                   firstNonEmpty(strings.ToLower(strings.TrimSpace(c.cfg.Config.AutoDefense.Mode)), core.AutoDefenseModeObserve),
			AllowWAFModify:         c.cfg.Config.AutoDefense.AllowWAFModify,
			AllowFirewallHotDeploy: c.cfg.Config.AutoDefense.AllowFirewallHotDeploy,
		}
		snap.AutoDefenseEnabled = c.cfg.Config.AutoDefense.Enabled
	}

	snap.ApproveBlocked = c.approvalBlocker(ctx, containment.Mode(snap.EffectiveMode))
	snap.BlockOf = c.addressBlocker(ctx, containment.Mode(snap.EffectiveMode), snap.Owners)

	c.mu.Lock()
	jobsCopy := make([]dashboard.MissionJobView, len(c.jobs))
	copy(jobsCopy, c.jobs)
	c.mu.Unlock()
	snap.Missions = jobsCopy

	return snap, nil
}

// ApproveEnforcement approves a pending enforcement action through the live Enforcer.
func (c *dashboardConsoleController) ApproveEnforcement(ctx context.Context, id, actor string) (core.EnforcementRecord, error) {
	if c.cfg.EnforceRT == nil || c.cfg.EnforceRT.enforcer == nil {
		return core.EnforcementRecord{}, errNoEnforcementRuntime
	}
	rec, err := c.cfg.EnforceRT.enforcer.Approve(ctx, id, actor, "web")
	if errors.Is(err, containment.ErrEnforcementNoChannel) {
		windows := func() map[string]bool { return c.cfg.EnforceRT.windowsTargets(ctx) }
		return rec, &dashboard.CodedError{Code: c.missingChannel(ctx, rec, windows), Err: err}
	}
	return rec, codedEnforcementError(err)
}

// DenyEnforcement rejects a pending enforcement action. Automatic defense queues actions without `enforcement:` in
// kyuu.yaml as well.
func (c *dashboardConsoleController) DenyEnforcement(ctx context.Context, id, actor string) (core.EnforcementRecord, error) {
	if c.cfg.Enforcer == nil {
		return core.EnforcementRecord{}, errNoEnforcementRuntime
	}
	rec, err := c.cfg.Enforcer.Reject(ctx, id, actor, "web")
	return rec, codedEnforcementError(err)
}

// AnswerAttack decides about an attack. The rules follow in the background: there can be hundreds, and a server can be slow.
func (c *dashboardConsoleController) AnswerAttack(ctx context.Context, id string, block bool, actor string) error {
	if c.cfg.EnforceRT == nil || c.cfg.EnforceRT.enforcer == nil {
		return errNoEnforcementRuntime
	}
	a, finish, err := c.cfg.EnforceRT.enforcer.AnswerAttack(ctx, id, block, actor, "web")
	if err != nil {
		return codedEnforcementError(err)
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		out := finish(c.cfg.ParentCtx)
		c.publish(dashboard.StreamEvent{Kind: "enforcement_update", Target: a.Server, Severity: string(core.RiskMedium), Summary: "Attack " + a.ID + " · " + attackResult(a, out)})
	}()
	return nil
}

// ChangeOwner puts an address on the list of the owner's, or takes it off.
func (c *dashboardConsoleController) ChangeOwner(ctx context.Context, address string, add bool, actor string) error {
	if c.cfg.Enforcer == nil {
		return errNoEnforcementRuntime
	}
	change := c.cfg.Enforcer.RemoveOwner
	if add {
		change = c.cfg.Enforcer.AddOwner
	}
	_, err := change(ctx, address, actor)
	switch {
	case errors.Is(err, containment.ErrOwnerNotListed):
		return &dashboard.CodedError{Code: dashboard.CodeHandled, Err: err}
	case errors.Is(err, containment.ErrEnforcementInvalid):
		return &dashboard.CodedError{Code: dashboard.CodeNotAddress, Err: err}
	}
	return err
}

// approvalBlocker returns the check behind DefenseRuntimeSnapshot.ApproveBlocked. It reads the configuration that this
// process started with: a new channel needs a restart.
func (c *dashboardConsoleController) approvalBlocker(ctx context.Context, mode containment.Mode) func(core.EnforcementRecord, string) string {
	windows := sync.OnceValue(func() map[string]bool { return c.cfg.EnforceRT.windowsTargets(ctx) })
	return func(rec core.EnforcementRecord, actor string) string {
		if c.cfg.EnforceRT == nil || c.cfg.EnforceRT.enforcer == nil {
			return dashboard.CodeNoRuntime
		}
		if code := c.missingChannel(ctx, rec, windows); code != "" {
			return code
		}
		if mode != containment.ModeAuto && mode != containment.ModeApproveOnly {
			return dashboard.CodePaused
		}
		if rec.Kind == string(containment.ActionWAFRule) {
			cfg := c.cfg.EnforceRT.cfg
			if !cfg.AutoDefense.AllowWAFModify {
				return dashboard.CodeNoWAFModify
			}
			if _, ok := containment.MatchWAFApprover(cfg.Cloudflare.WAF.AllowedApprovers, actor); !ok && !containment.LocalWAFRule(rec) {
				return dashboard.CodeNoApprover
			}
		}
		return ""
	}
}

// missingChannel names the channel that rec needs and that is not set up, or returns "".
func (c *dashboardConsoleController) missingChannel(ctx context.Context, rec core.EnforcementRecord, windows func() map[string]bool) string {
	rt := c.cfg.EnforceRT
	if rec.Kind == string(containment.ActionWAFRule) {
		local := containment.LocalWAFRule(rec)
		switch {
		case local && !rt.cfg.Enforcement.LocalWAF.Enabled:
			return dashboard.CodeNoLocalWAF
		case !local && !rt.cfg.Cloudflare.WAF.Enabled:
			return dashboard.CodeNoEdge
		}
		return ""
	}
	cand, err := containment.DecodeCandidate(rec)
	if err != nil {
		return ""
	}
	return missingChannelOf(ctx, rt, cand, windows)
}

func missingChannelOf(ctx context.Context, rt *enforcementRuntime, cand containment.Candidate, windows func() map[string]bool) string {
	if rt.enforcer.HostOnly(cand) && rt.enforcer.NoFirewall(ctx, cand.TargetID) {
		return dashboard.CodeNoTool
	}
	if rt.enforcer.HasChannel(cand) {
		return ""
	}
	for _, t := range rt.cfg.Targets {
		if t.ID == cand.TargetID && t.Type == core.TargetTypeSSH && !windows()[t.ID] {
			return dashboard.CodeNoHostChannel
		}
	}
	if cand.Block != nil && cand.Block.Edge {
		return dashboard.CodeNoEdge
	}
	return dashboard.CodeNoChannel
}

var errNoEnforcementRuntime = &dashboard.CodedError{Code: dashboard.CodeNoRuntime, Err: errors.New("enforcement runtime is not enabled")}

// codedEnforcementError adds the code that the page translates.
func codedEnforcementError(err error) error {
	for _, known := range []struct {
		err  error
		code string
	}{
		{containment.ErrEnforcementNotPending, dashboard.CodeHandled},
		{containment.ErrNoSuchAttack, dashboard.CodeHandled},
		{containment.ErrEnforcementNotActive, dashboard.CodeHandled},
		{containment.ErrEnforcementApprovalExpired, dashboard.CodeLate},
		{containment.ErrEnforcementPaused, dashboard.CodePaused},
		{containment.ErrEnforcementRefused, dashboard.CodeRefused},
		{containment.ErrEnforceScriptOld, dashboard.CodeOldScript},
		{containment.ErrPFNotInUse, dashboard.CodePF},
		{containment.ErrNoFirewall, dashboard.CodeNoTool},
		{containment.ErrWAFRuleRefused, dashboard.CodeRefused},
		{containment.ErrWAFRuleRequeued, dashboard.CodeRuleChanged},
		{containment.ErrWAFRuleUnconfirmed, dashboard.CodeUnconfirmed},
		{containment.ErrWAFApprovalInProgress, dashboard.CodeUnconfirmed},
		{containment.ErrWAFModifyDisabled, dashboard.CodeNoWAFModify},
		{containment.ErrWAFApproverNotAllowed, dashboard.CodeNoApprover},
		{cloudflare.ErrWAFActionDisabled, dashboard.CodeNoEdge},
		{cloudflare.ErrLocalWAFDisabled, dashboard.CodeNoLocalWAF},
	} {
		if errors.Is(err, known.err) {
			return &dashboard.CodedError{Code: known.code, Err: err}
		}
	}
	return err
}

// RollbackEnforcement reverts an active WAF or host firewall enforcement record.
func (c *dashboardConsoleController) RollbackEnforcement(ctx context.Context, id, actor, reason string) (core.EnforcementRecord, error) {
	if reason == "" {
		reason = "Rolled back from web console"
	}
	if c.cfg.AutoDefSvc != nil && c.cfg.AutoDefSvc.Controller() != nil {
		useHotDeploy := c.cfg.EnforceRT == nil
		if !useHotDeploy && c.cfg.Store != nil {
			if existing, err := c.cfg.Store.GetEnforcementRecord(ctx, id); err == nil {
				if existing.Kind == string(containment.ActionWAFRule) || (existing.Receipts != nil && existing.Receipts["rollback_token"] != "") {
					useHotDeploy = true
				}
			}
		}
		if useHotDeploy {
			res, err := c.cfg.AutoDefSvc.Controller().RollbackAction(ctx, id, actor, reason)
			if err != nil {
				return core.EnforcementRecord{}, codedEnforcementError(err)
			}
			lookupID := firstNonEmpty(res.ActionID, id)
			if c.cfg.Store != nil {
				if updated, gErr := c.cfg.Store.GetEnforcementRecord(ctx, lookupID); gErr == nil {
					return updated, nil
				}
			}
			return core.EnforcementRecord{
				ID:        lookupID,
				Kind:      firstNonEmpty(res.Layer, string(containment.ActionWAFRule)),
				TargetID:  res.Backend,
				Subject:   firstNonEmpty(res.RuleID, lookupID),
				Status:    core.EnforcementRolledBack,
				Reason:    res.Summary,
				UpdatedAt: c.now(),
			}, nil
		}
	}
	if c.cfg.Enforcer == nil {
		return core.EnforcementRecord{}, errNoEnforcementRuntime
	}
	rec, err := c.cfg.Enforcer.Rollback(ctx, id, actor, reason)
	return rec, codedEnforcementError(err)
}

// EnforcementOff activates the emergency kill-switch, rolling back active actions and entering observe mode.
func (c *dashboardConsoleController) EnforcementOff(ctx context.Context, actor string) (dashboard.EnforcementToggleResult, error) {
	enforcer := c.cfg.Enforcer // it also ends what `kyuu enforce apply` began
	if c.cfg.EnforceRT != nil && c.cfg.EnforceRT.enforcer != nil {
		enforcer = c.cfg.EnforceRT.enforcer
	}
	if enforcer == nil {
		return dashboard.EnforcementToggleResult{}, errNoEnforcementRuntime
	}
	// What could not be stored is among the errors of the report. This process goes by the stop all the same.
	rep, _ := enforcer.Off(ctx, actor)
	return dashboard.EnforcementToggleResult{
		Stopped:        true,
		EffectiveMode:  "observe",
		RolledBack:     len(rep.RolledBack),
		Cancelled:      len(rep.Cancelled),
		ClearedTargets: len(rep.Cleared),
		Warnings:       append([]string(nil), rep.Errors...),
	}, nil
}

// EnforcementOn clears the emergency kill-switch so configured enforcement policy resumes.
func (c *dashboardConsoleController) EnforcementOn(ctx context.Context, actor string) (dashboard.EnforcementToggleResult, error) {
	if c.cfg.EnforceRT == nil || c.cfg.EnforceRT.enforcer == nil {
		return dashboard.EnforcementToggleResult{}, errNoEnforcementRuntime
	}
	if err := c.cfg.EnforceRT.enforcer.On(ctx, actor); err != nil {
		return dashboard.EnforcementToggleResult{}, err
	}
	mode := "observe"
	if st, err := c.cfg.EnforceRT.enforcer.Status(ctx); err == nil && st.EffectiveMode != "" {
		mode = string(st.EffectiveMode)
	}
	return dashboard.EnforcementToggleResult{
		Stopped:       false,
		EffectiveMode: mode,
	}, nil
}

func (c *dashboardConsoleController) startJob(kind, target, mode, actor string, runner func(context.Context) (string, error)) (dashboard.MissionJobView, error) {
	c.mu.Lock()
	if c.running[kind] {
		c.mu.Unlock()
		return dashboard.MissionJobView{}, fmt.Errorf("a %s mission is already running", kind)
	}
	c.running[kind] = true
	seq := c.jobSeq.Add(1)
	job := dashboard.MissionJobView{
		ID:        fmt.Sprintf("job-%s-%d", kind, seq),
		Kind:      kind,
		Target:    target,
		Mode:      mode,
		Status:    "running",
		StartedAt: c.now().UTC().Format(time.RFC3339),
		Actor:     actor,
	}
	c.jobs = append([]dashboard.MissionJobView{job}, c.jobs...)
	if len(c.jobs) > maxConsoleMissionJobs {
		c.jobs = c.jobs[:maxConsoleMissionJobs]
	}
	c.mu.Unlock()

	c.wg.Add(1)
	go func(jobID string) {
		defer c.wg.Done()
		jobCtx, cancel := context.WithTimeout(c.cfg.ParentCtx, c.cfg.JobTimeout)
		defer cancel()

		summary, err := runner(jobCtx)

		completedAt := c.now().UTC().Format(time.RFC3339)
		finalStatus := "completed"
		errText := ""
		if err != nil {
			finalStatus = "failed"
			errText = core.SanitizeUntrustedText(err.Error(), 240)
		}

		c.mu.Lock()
		c.running[kind] = false
		for i := range c.jobs {
			if c.jobs[i].ID == jobID {
				c.jobs[i].Status = finalStatus
				c.jobs[i].Summary = summary
				c.jobs[i].Error = errText
				c.jobs[i].CompletedAt = completedAt
				break
			}
		}
		c.mu.Unlock()

		evKind := "mission_progress"
		if kind == "audit" && err == nil {
			evKind = "audit_complete"
		}
		sev := string(core.RiskPass)
		msg := summary
		if err != nil {
			sev = string(core.RiskHigh)
			msg = fmt.Sprintf("%s mission failed: %s", kind, errText)
		} else if strings.TrimSpace(msg) == "" {
			msg = fmt.Sprintf("%s mission completed", kind)
		}
		c.publish(dashboard.StreamEvent{
			Kind:     evKind,
			Target:   target,
			Severity: sev,
			Summary:  msg,
			Data: map[string]any{
				"job_id": jobID,
				"kind":   kind,
				"status": finalStatus,
			},
		})
	}(job.ID)

	return job, nil
}

// StartAuditMission launches a bounded async read-only audit scan across configured sources.
func (c *dashboardConsoleController) StartAuditMission(_ context.Context, req dashboard.MissionAuditRequest, actor string) (dashboard.MissionJobView, error) {
	mode := "full"
	if req.OnlyNew {
		mode = "delta"
	}
	return c.startJob("audit", "all", mode, actor, func(jobCtx context.Context) (string, error) {
		if c.cfg.RunAuditFn != nil {
			return c.cfg.RunAuditFn(jobCtx, req)
		}
		if c.cfg.Config == nil || !hasAuditSources(c.cfg.Config) {
			return "", errors.New("no audit sources configured")
		}
		gCopy := c.cfg.Global
		gCopy.Stdout = io.Discard
		gCopy.Stderr = io.Discard
		gCopy.NonInteractive = true
		rep, err := RunAuditWithConfig(jobCtx, gCopy, c.cfg.Config, AuditOptions{
			OnlyNew:     req.OnlyNew,
			NoNotify:    true,
			Quiet:       true,
			Unexplained: true,
		})
		if c.cfg.Explain != nil {
			c.cfg.Explain()
		}
		if rep == nil {
			return "", err
		}
		return fmt.Sprintf("Audit finished with %d findings across %d host(s)", len(rep.Findings), rep.TargetsScanned), err
	})
}

func isLiveAutoDefenseMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case core.AutoDefenseModeApproveOnly, core.AutoDefenseModeAuto:
		return true
	default:
		return false
	}
}

func (c *dashboardConsoleController) currentEnforcementEffectiveMode(ctx context.Context) (mode string, stopped bool) {
	if c.cfg.EnforceRT != nil && c.cfg.EnforceRT.enforcer != nil {
		if st, err := c.cfg.EnforceRT.enforcer.Status(ctx); err == nil {
			return strings.ToLower(strings.TrimSpace(string(st.EffectiveMode))), st.Stopped
		}
	}
	if c.cfg.Store != nil {
		if ov, err := c.cfg.Store.EnforcementState(ctx, containment.EnforcementStateModeOverride); err == nil {
			if norm := strings.ToLower(strings.TrimSpace(ov)); norm != "" {
				return norm, norm == core.EnforcementModeObserve
			}
		}
	}
	return c.cfg.Config.EnforcementMode(), false
}

// StartDefendMission launches a bounded async multi-agent defense mission.
// Safe-by-default: defaults strictly to dry_run / observe mode unless server policy explicitly permits live actions,
// and never permits req.AutoContain to escalate above the configured server policy ceiling.
func (c *dashboardConsoleController) StartDefendMission(ctx context.Context, req dashboard.MissionDefendRequest, actor string) (dashboard.MissionJobView, error) {
	targetRef := strings.TrimSpace(req.Target)
	if targetRef == "" {
		return dashboard.MissionJobView{}, errors.New("target is required")
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "posture"
	}
	switch mode {
	case "posture", "hunt", "ir":
	default:
		return dashboard.MissionJobView{}, fmt.Errorf("unsupported mission mode %q (want posture, hunt, or ir)", mode)
	}

	reqContainMode, err := ParseContainmentMode(req.AutoContain)
	if err != nil {
		return dashboard.MissionJobView{}, err
	}

	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	autoContain := "observe"
	adMode := core.AutoDefenseModeDryRun
	allowWAF := false
	allowFW := false
	if dryRun {
		if reqContainMode == containment.ModeAutoContain {
			return dashboard.MissionJobView{}, errors.New("dry-run defend mission does not permit auto containment")
		}
		if reqContainMode == containment.ModeDryRun {
			autoContain = "dry-run"
		}
	} else {
		// Fail closed unless auto_defense policy explicitly enables a live mode (approve_only or auto).
		if c.cfg.AutoDefSvc == nil {
			return dashboard.MissionJobView{}, errors.New("live defense actions require auto_defense policy enabled")
		}
		st := c.cfg.AutoDefSvc.Stats()
		if !st.Enabled || !isLiveAutoDefenseMode(st.Mode) {
			return dashboard.MissionJobView{}, errors.New("live defense actions require auto_defense enabled in approve_only or auto mode")
		}
		enfMode, stopped := c.currentEnforcementEffectiveMode(ctx)
		if stopped {
			return dashboard.MissionJobView{}, errors.New("live defense actions are blocked while enforcement emergency stop is active")
		}
		if reqContainMode == containment.ModeAutoContain {
			if st.Mode != core.AutoDefenseModeAuto || enfMode != core.EnforcementModeAuto || (!st.AllowWAFModify && !st.AllowFirewallDeploy) {
				return dashboard.MissionJobView{}, errors.New("requested auto_contain mode exceeds configured server defense policy")
			}
		}
		adMode = st.Mode
		allowWAF = st.AllowWAFModify
		allowFW = st.AllowFirewallDeploy
		autoContain = string(reqContainMode)
	}

	return c.startJob("defend", targetRef, mode+" · "+adMode, actor, func(jobCtx context.Context) (string, error) {
		if c.cfg.RunDefendFn != nil {
			return c.cfg.RunDefendFn(jobCtx, req)
		}
		gCopy := c.cfg.Global
		gCopy.Stdout = io.Discard
		gCopy.Stderr = io.Discard
		gCopy.NonInteractive = true
		res, err := RunDefend(jobCtx, gCopy, DefendOptions{
			Target:                 targetRef,
			Mode:                   mode,
			AutoContain:            autoContain,
			AutoDefenseMode:        adMode,
			AllowWAFModify:         allowWAF,
			AllowFirewallHotDeploy: allowFW,
			Quiet:                  true,
			FastTriage:             true,
		})
		if err != nil {
			return "", err
		}
		if res == nil || res.Report == nil {
			return "Defend mission completed", nil
		}
		return fmt.Sprintf("Defend mission completed · %d findings · %d WAF actions · %d firewall actions",
			len(res.Report.Findings), len(res.Report.WAFActions), len(res.Report.FirewallActions)), nil
	})
}

// StartWakeMission runs a policy-bounded anomaly triage/wake.
// When req.DryRun is true (default), it always executes strictly in isolated dry_run mode without invoking live actions.
// When req.DryRun is false, it fails closed unless AutoDefSvc is enabled in a live mode and enforcement is not stopped.
func (c *dashboardConsoleController) StartWakeMission(ctx context.Context, req dashboard.MissionWakeRequest, actor string) (dashboard.MissionJobView, error) {
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	if !dryRun {
		if c.cfg.AutoDefSvc == nil {
			return dashboard.MissionJobView{}, errors.New("live anomaly wake requires auto-defense service enabled")
		}
		st := c.cfg.AutoDefSvc.Stats()
		if !st.Enabled || !isLiveAutoDefenseMode(st.Mode) {
			return dashboard.MissionJobView{}, errors.New("live anomaly wake requires auto_defense enabled in approve_only or auto mode")
		}
		if _, stopped := c.currentEnforcementEffectiveMode(ctx); stopped {
			return dashboard.MissionJobView{}, errors.New("live anomaly wake is blocked while enforcement emergency stop is active")
		}
	}

	targetID := firstNonEmpty(strings.TrimSpace(req.TargetID), "local")
	cat := anomaly.ThreatCategory(strings.ToLower(strings.TrimSpace(req.Category)))
	if !cat.Valid() {
		cat = anomaly.CategoryArtexAgent
	}
	summary := firstNonEmpty(strings.TrimSpace(req.Summary), "Operator-initiated anomaly triage from web console")
	jobMode := string(cat) + " · dry_run"
	if !dryRun && c.cfg.AutoDefSvc != nil {
		jobMode = string(cat) + " · " + c.cfg.AutoDefSvc.Stats().Mode
	}

	return c.startJob("wake", targetID, jobMode, actor, func(jobCtx context.Context) (string, error) {
		if c.cfg.RunWakeFn != nil {
			return c.cfg.RunWakeFn(jobCtx, req)
		}
		if dryRun {
			gCopy := c.cfg.Global
			gCopy.Stdout = io.Discard
			gCopy.Stderr = io.Discard
			gCopy.NoLLM = true
			gCopy.NonInteractive = true
			stateDir := ""
			if c.cfg.Config != nil && strings.TrimSpace(c.cfg.Config.Storage.DBPath) != "" {
				stateDir = filepath.Dir(c.cfg.Config.Storage.DBPath)
			}
			res, err := RunWake(jobCtx, gCopy, WakeOptions{
				Target:                 targetID,
				Mode:                   core.AutoDefenseModeDryRun,
				AllowWAFModify:         false,
				AllowFirewallHotDeploy: false,
				SourceIP:               strings.TrimSpace(req.SourceIP),
				Category:               string(cat),
				Severity:               string(core.RiskHigh),
				Confidence:             85,
				Signals:                []string{"operator_console_triage"},
				Summary:                core.SanitizeUntrustedText(summary, 240),
				StateDir:               stateDir,
				Quiet:                  true,
			})
			if err != nil {
				return "", err
			}
			if res != nil && res.Record != nil {
				if res.Record.Result != nil {
					return fmt.Sprintf("Dry-run wake %s · %d simulated WAF · %d simulated firewall actions",
						res.Record.Status, res.Record.Result.WAFActionsCount, res.Record.Result.FWActionsCount), nil
				}
				return fmt.Sprintf("Dry-run wake %s · %s", res.Record.Status, firstNonEmpty(res.Record.Reason, string(cat))), nil
			}
			return "Dry-run wake completed", nil
		}

		ev := anomaly.AnomalyEvent{
			ID:         fmt.Sprintf("console-wake-%d", c.now().UnixNano()),
			ObservedAt: c.now(),
			Source:     anomaly.SourceManual,
			Category:   cat,
			Severity:   core.RiskHigh,
			Confidence: 85,
			SourceIP:   strings.TrimSpace(req.SourceIP),
			TargetID:   targetID,
			Summary:    core.SanitizeUntrustedText(summary, 240),
			Signals:    []string{"operator_console_triage"},
		}
		rec, err := c.cfg.AutoDefSvc.SubmitAndWait(jobCtx, ev)
		if err != nil {
			return "", err
		}
		if rec.Result != nil {
			return fmt.Sprintf("Wake %s · %d WAF · %d firewall actions", rec.Outcome(), rec.Result.WAFActionsCount, rec.Result.FWActionsCount), nil
		}
		return fmt.Sprintf("Wake %s · %s", rec.Status, firstNonEmpty(rec.Reason, string(cat))), nil
	})
}
