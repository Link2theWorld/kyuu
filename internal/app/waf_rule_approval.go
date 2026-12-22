package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// wafRuleActions approves, settles, rolls back and expires waf_rule actions for the CLI, the TUI, the web console and
// Slack. Each call builds the WAF controller from the configuration file as it is now: `kyuu serve` can run for weeks,
// and a rule must not go live with the trusted list that was read at its start.
type wafRuleActions struct {
	g        GlobalOptions
	cfg      *core.Config
	fromFile bool
	vault    *security.Vault
	ledger   *security.Ledger
	store    *store.Store
	host     containment.HostChannel
}

func newWAFRuleActions(g GlobalOptions, cfg *core.Config, opts enforcementOptions, st *store.Store, ledger *security.Ledger, host containment.HostChannel) *wafRuleActions {
	_, err := os.Stat(g.configFile())
	return &wafRuleActions{g: g, cfg: cfg, fromFile: err == nil, vault: opts.Vault, ledger: ledger, store: st, host: host}
}

// currentConfig reads the configuration file again. Without a file, the configuration that the process was given stands.
func (a *wafRuleActions) currentConfig() (*core.Config, error) {
	if !a.fromFile {
		return a.cfg, nil
	}
	cfg, err := LoadEffectiveConfig(a.g)
	if err != nil {
		return nil, fmt.Errorf("app: read the current configuration: %w", err)
	}
	if cfg.Storage.DBPath != a.cfg.Storage.DBPath || cfg.Storage.LedgerPath != a.cfg.Storage.LedgerPath {
		return nil, errors.New("app: storage paths changed in the configuration; restart KYUU before changing WAF rules")
	}
	return cfg, nil
}

// with runs fn on a controller for cfg.
func (a *wafRuleActions) with(cfg *core.Config, fn func(*containment.HotDeployController) error) error {
	policy, err := anomaly.PolicyFromConfig(cfg.AutoDefense)
	if err != nil {
		return err
	}
	_, enforceMax, _, err := cfg.Enforcement.EffectiveTTLs()
	if err != nil {
		return err
	}
	rt, err := NewHotDeployRuntime(a.g, cfg, HotDeployOptions{
		Mode:           containment.ModeApproveOnly,
		AllowWAFModify: policy.AllowWAFModify,
		Vault:          a.vault,
		Store:          a.store,
		Ledger:         a.ledger,
		Host:           a.host,
		NoNotify:       true,
		MaxTTL:         max(enforceMax, policy.MaxTTL),
		WAFApprovers:   cfg.Cloudflare.WAF.AllowedApprovers,
		RecheckWAF: func(ctx context.Context, rec core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
			// auto_defense.max_ttl bounds the rules that a wake proposed, enforcement.max_ttl all others.
			limit := enforceMax
			if spec.Actor == cloudflare.AutoDefenseApproverID && policy.MaxTTL > 0 {
				limit = policy.MaxTTL
			}
			if spec.TTL > limit {
				spec.TTL = limit
			}
			return recheckQueuedWAF(ctx, a.store, cfg, policy, rec, spec)
		},
	})
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()
	return fn(rt.Controller)
}

func (a *wafRuleActions) ApproveWAFRule(ctx context.Context, id, actor, channel string) (res containment.WAFApprovalResult, err error) {
	cfg, err := a.currentConfig()
	if err != nil {
		return res, err
	}
	err = a.with(cfg, func(c *containment.HotDeployController) (err error) {
		res, err = c.ApproveWAFRule(ctx, id, actor, channel)
		return err
	})
	return res, err
}

// revertConfig is the configuration for lookups and removals. An unreadable file must not keep an expired rule alive,
// so the configuration of the running process stands in.
func (a *wafRuleActions) revertConfig() *core.Config {
	if cfg, err := a.currentConfig(); err == nil {
		return cfg
	}
	return a.cfg
}

func (a *wafRuleActions) SettleWAFRule(ctx context.Context, id string) (rec core.EnforcementRecord, err error) {
	err = a.with(a.revertConfig(), func(c *containment.HotDeployController) (err error) {
		rec, err = c.SettleWAFRule(ctx, id)
		return err
	})
	return rec, err
}

func (a *wafRuleActions) RollbackWAFRule(ctx context.Context, id, actor, reason string) (core.EnforcementRecord, error) {
	err := a.with(a.revertConfig(), func(c *containment.HotDeployController) error {
		_, err := c.RollbackAction(ctx, id, actor, reason)
		return err
	})
	rec, gerr := a.store.GetEnforcementRecord(context.WithoutCancel(ctx), id)
	return rec, errors.Join(err, gerr)
}

// ExpireWAFRules builds the controller only when a record is due, so a sweep without WAF rules reads no secret.
func (a *wafRuleActions) ExpireWAFRules(ctx context.Context) (rep containment.EnforcementReport, err error) {
	recs, err := a.store.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementPending, core.EnforcementApplying},
	})
	if err != nil {
		return rep, err
	}
	now, due := a.g.nowUTC(), false
	for _, r := range recs {
		due = due || containment.WAFRecordDue(r, now)
	}
	if !due {
		return rep, nil
	}
	err = a.with(a.revertConfig(), func(c *containment.HotDeployController) (err error) {
		rep, err = c.ExpireWAFRules(ctx)
		return err
	})
	return rep, err
}

// recheckQueuedWAF applies the current configuration to a queued WAF rule before it is compiled again.
func recheckQueuedWAF(ctx context.Context, st *store.Store, cfg *core.Config, policy anomaly.WakePolicy, rec core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
	mode, err := containment.ParseEnforcementMode(cfg.Enforcement.Mode)
	if err != nil {
		return spec, err
	}
	stopped, err := st.EnforcementState(ctx, containment.EnforcementStateModeOverride)
	if err != nil {
		return spec, err
	}
	if mode != containment.ModeAuto || strings.TrimSpace(stopped) != "" {
		return spec, containment.ErrEnforcementPaused
	}
	// allow_cidrs reach the controller through its guard. ignore_cidrs is a trusted list as well, and the wake
	// that queued the rule read it only then.
	for _, raw := range append(append([]string(nil), spec.Predicate.SourceIPs...), spec.Predicate.SourceCIDRs...) {
		p, perr := core.ParseAddrOrPrefix(raw)
		if perr != nil {
			continue
		}
		for _, trusted := range policy.IgnoreCIDRs {
			if trusted.Overlaps(p) {
				return spec, fmt.Errorf("%w: source %s overlaps %s in auto_defense.ignore_cidrs", containment.ErrWAFRuleRefused, p, trusted)
			}
		}
	}
	if spec.Predicate.Behavior == nil {
		return spec, nil
	}
	return recheckQueuedBehavior(ctx, st, cfg, policy, rec, spec)
}

func recheckQueuedBehavior(ctx context.Context, st *store.Store, cfg *core.Config, policy anomaly.WakePolicy, rec core.EnforcementRecord, spec cloudflare.WAFRuleSpec) (cloudflare.WAFRuleSpec, error) {
	if !cfg.Cloudflare.WAF.BehaviorRules.Enabled {
		return spec, errors.New("app: cloudflare.waf.behavior_rules.enabled is false in the current configuration")
	}
	opts, maxActive, err := behaviorRuleOptions(cfg, policy)
	if err != nil {
		return spec, err
	}
	if spec, err = cloudflare.RecheckBehaviorSpec(spec, opts); err != nil {
		return spec, fmt.Errorf("%w: %w", containment.ErrWAFRuleRefused, err)
	}
	recs, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying},
	})
	if err != nil {
		return spec, err
	}
	others, refreshes := 0, false
	for _, r := range recs {
		other, ok := behaviorSpecOf(r)
		if !ok || r.ID == rec.ID {
			continue
		}
		if spec.RuleID != "" && r.Status == core.EnforcementActive && r.Receipts["waf.rule_id"] == spec.RuleID {
			refreshes = true
			continue
		}
		others++
		if r.Status == core.EnforcementActive && cloudflare.CoversBehavior(other, spec) {
			return spec, fmt.Errorf("%w: the active rule %s already covers it", containment.ErrWAFRuleRefused, r.ID)
		}
	}
	if !refreshes {
		// The rule that this one would have extended is gone, so approving it creates a rule.
		spec.RuleID = ""
	}
	if others >= maxActive {
		return spec, fmt.Errorf("app: %d other behavior rule(s) active; cloudflare.waf.behavior_rules.max_active is %d", others, maxActive)
	}
	return spec, nil
}

// closeRevokedWAFRecords closes the actions whose rules revokeExpiredWAFRules deleted. `kyuu serve` can run that
// sweep without the enforcement or auto-defense sweeps, which would otherwise leave them listed as active.
func closeRevokedWAFRecords(ctx context.Context, cfg *core.Config, ruleIDs []string, now time.Time) error {
	if len(ruleIDs) == 0 {
		return nil
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	revoked := make(map[string]bool, len(ruleIDs))
	for _, id := range ruleIDs {
		revoked[id] = true
	}
	recs, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
	if err != nil {
		return err
	}
	var errs []error
	for _, rec := range recs {
		id := rec.Receipts["waf.rule_id"]
		if id == "" || !revoked[id] || rec.Receipts["waf.backend"] != cloudflare.WAFBackendCloudflare || !containment.WAFRecordDue(rec, now) {
			continue
		}
		next := rec
		next.Status, next.UpdatedAt = core.EnforcementExpired, now
		_, serr := st.SwapEnforcementRecord(ctx, next, rec)
		errs = append(errs, serr)
	}
	return errors.Join(errs...)
}

// renderQueuedWAFRules prints what each pending WAF rule matches, for the person who approves it.
func renderQueuedWAFRules(recs []core.EnforcementRecord) string {
	var b strings.Builder
	for _, r := range recs {
		if r.Kind != string(containment.ActionWAFRule) || r.Status != core.EnforcementPending || r.Receipts["waf.expression"] == "" {
			continue
		}
		fmt.Fprintf(&b, " %s · %s on %s for %s\n   %s\n", r.ID, r.Receipts["waf.action"],
			firstNonEmpty(r.Receipts["waf.zone_id"], r.Receipts["waf.backend"]), r.Receipts["waf.ttl"],
			core.SanitizeUntrustedText(r.Receipts["waf.expression"], 4096))
	}
	return b.String()
}
