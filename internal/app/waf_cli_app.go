package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// WAFInspectOptions configures `kyuu waf inspect`.
type WAFInspectOptions struct {
	TargetID         string
	ZoneID           string
	JSON             bool
	HotDeployOptions HotDeployOptions
}

// WAFUpsertOptions configures `kyuu waf preview` and `kyuu waf upsert`.
type WAFUpsertOptions struct {
	Backend           string
	ZoneID            string
	TargetID          string
	RuleID            string
	Name              string
	Action            string
	Preset            string // anti-artex-recon | anti-artex-proxy-bypass | anti-ocr-auth
	SourceIPs         []string
	SourceCIDRs       []string
	Hostnames         []string
	PathPrefixes      []string
	PathContains      []string
	Methods           []string
	UserAgentContains []string
	HeaderExists      []string
	HeaderMatches     []string // "Name=Value" entries
	ExcludeCIDRs      []string
	ExcludePaths      []string
	RateLimit         string // "<req>/<period_s>[:<mitigation_s>]"
	TTL               string
	Reason            string
	AnomalyID         string
	Mode              string // observe | dry_run | approve_only | auto
	AllowWAFModify    bool
	DryRun            bool
	Actor             string
	JSON              bool
	HotDeployOptions  HotDeployOptions
}

// WAFRollbackOptions configures `kyuu waf rollback <action-id>`.
type WAFRollbackOptions struct {
	Reason           string
	Actor            string
	JSON             bool
	HotDeployOptions HotDeployOptions
}

// ParseWAFRateLimitFlag parses "<requests>/<period_seconds>[:<mitigation_seconds>]".
func ParseWAFRateLimitFlag(raw string) (*cloudflare.WAFRateLimitSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	mitigation := 600
	if colon := strings.IndexByte(s, ':'); colon >= 0 {
		mVal, err := strconv.Atoi(strings.TrimSpace(s[colon+1:]))
		if err != nil || mVal < 10 || mVal > 86400 {
			return nil, fmt.Errorf("app: invalid --rate-limit mitigation seconds in %q (want 10..86400)", raw)
		}
		mitigation = mVal
		s = strings.TrimSpace(s[:colon])
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return nil, fmt.Errorf("app: invalid --rate-limit %q (want <requests>/<period_seconds>[:<mitigation_seconds>], e.g. 15/60:600)", raw)
	}
	reqN, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || reqN < 1 || reqN > 100000 {
		return nil, fmt.Errorf("app: invalid --rate-limit request count in %q (want 1..100000)", raw)
	}
	periodN, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || periodN <= 0 {
		return nil, fmt.Errorf("app: invalid --rate-limit period seconds in %q", raw)
	}
	return &cloudflare.WAFRateLimitSpec{
		RequestsPerPeriod:        reqN,
		PeriodSeconds:            periodN,
		MitigationTimeoutSeconds: mitigation,
	}, nil
}

// ParseHeaderMatchFlags parses repeatable "Name=Value" strings into a header match map.
func ParseHeaderMatchFlags(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, raw := range items {
		eq := strings.IndexByte(raw, '=')
		if eq <= 0 || eq == len(raw)-1 {
			return nil, fmt.Errorf("app: invalid --header-match %q (want Header-Name=value)", raw)
		}
		k := strings.TrimSpace(raw[:eq])
		v := strings.TrimSpace(raw[eq+1:])
		if k == "" || v == "" {
			return nil, fmt.Errorf("app: invalid --header-match %q (want non-empty Header-Name=value)", raw)
		}
		out[k] = v
	}
	return out, nil
}

func wafActor(explicit string) string {
	if a := strings.TrimSpace(explicit); a != "" {
		return core.SanitizeUntrustedText(a, 80)
	}
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if u := strings.TrimSpace(os.Getenv(k)); u != "" {
			return "cli:" + core.SanitizeUntrustedText(u, 64)
		}
	}
	return "cli"
}

func openHotDeployForCLI(
	g GlobalOptions,
	modeOverride string,
	allowWAF, allowFW, mutate bool,
	actor string,
	baseOpts HotDeployOptions,
) (*HotDeployRuntime, *core.Config, error) {
	cfg, err := loadOptionalConfig(g)
	if err != nil {
		return nil, nil, err
	}

	hdOpts := baseOpts
	if strings.TrimSpace(modeOverride) != "" {
		parsedMode, perr := ParseAutoDefenseMode(modeOverride)
		if perr != nil {
			return nil, nil, perr
		}
		hdOpts.Mode = containmentModeFromAutoDefense(parsedMode)
	} else if hdOpts.Mode == "" {
		if strings.TrimSpace(cfg.AutoDefense.Mode) != "" {
			hdOpts.Mode = containmentModeFromAutoDefense(cfg.AutoDefense.Mode)
		} else if strings.TrimSpace(cfg.Enforcement.Mode) == "" {
			hdOpts.Mode = containment.ModeAuto // whoever types the command has approved it
		} else if parsed, perr := containment.ParseEnforcementMode(cfg.Enforcement.Mode); perr == nil {
			hdOpts.Mode = parsed
		} else {
			hdOpts.Mode = containment.ModeObserve
		}
	}

	hdOpts.AllowWAFModify = hdOpts.AllowWAFModify || allowWAF || cfg.AutoDefense.AllowWAFModify
	hdOpts.AllowFirewallHotDeploy = hdOpts.AllowFirewallHotDeploy || allowFW || cfg.AutoDefense.AllowFirewallHotDeploy
	if hdOpts.Actor == "" {
		hdOpts.Actor = wafActor(actor)
	}
	hdOpts.NoNotify = true

	if hdOpts.Vault == nil && (mutate || cfg.Cloudflare.WAF.Enabled) {
		v, verr := OpenVaultIfNeeded(g, cfg, false)
		if verr != nil && cfg.Cloudflare.WAF.Enabled {
			return nil, nil, verr
		}
		hdOpts.Vault = v
	}

	rt, err := NewHotDeployRuntime(g, cfg, hdOpts)
	if err != nil {
		return nil, nil, err
	}
	return rt, cfg, nil
}

func buildCLIIntentWAFRuleSpec(opts WAFUpsertOptions, actor string) (cloudflare.WAFRuleSpec, error) {
	var ttl time.Duration
	if rawTTL := strings.TrimSpace(opts.TTL); rawTTL != "" {
		parsed, err := parseFlexibleDuration(rawTTL)
		if err != nil || parsed <= 0 || parsed > cloudflare.DefaultWAFTTL {
			return cloudflare.WAFRuleSpec{}, fmt.Errorf("app: invalid --ttl %q (must be >0 and <=168h)", rawTTL)
		}
		ttl = parsed
	}
	rl, err := ParseWAFRateLimitFlag(opts.RateLimit)
	if err != nil {
		return cloudflare.WAFRuleSpec{}, err
	}
	hdrMatches, err := ParseHeaderMatchFlags(opts.HeaderMatches)
	if err != nil {
		return cloudflare.WAFRuleSpec{}, err
	}

	action := cloudflare.WAFAction(strings.ToLower(strings.TrimSpace(opts.Action)))
	preset := strings.ToLower(strings.TrimSpace(opts.Preset))

	var spec cloudflare.WAFRuleSpec
	switch preset {
	case "":
		spec = cloudflare.WAFRuleSpec{
			Backend:  strings.TrimSpace(opts.Backend),
			ZoneID:   strings.TrimSpace(opts.ZoneID),
			TargetID: strings.TrimSpace(opts.TargetID),
			RuleID:   strings.TrimSpace(opts.RuleID),
			Name:     strings.TrimSpace(opts.Name),
			Action:   action,
			Predicate: cloudflare.WAFRulePredicate{
				SourceIPs:         append([]string(nil), opts.SourceIPs...),
				SourceCIDRs:       append([]string(nil), opts.SourceCIDRs...),
				Hostnames:         append([]string(nil), opts.Hostnames...),
				PathPrefixes:      append([]string(nil), opts.PathPrefixes...),
				PathContains:      append([]string(nil), opts.PathContains...),
				Methods:           append([]string(nil), opts.Methods...),
				UserAgentContains: append([]string(nil), opts.UserAgentContains...),
				HeaderExists:      append([]string(nil), opts.HeaderExists...),
				HeaderMatches:     hdrMatches,
				ExcludeCIDRs:      append([]string(nil), opts.ExcludeCIDRs...),
				ExcludePaths:      append([]string(nil), opts.ExcludePaths...),
			},
			RateLimit: rl,
			TTL:       ttl,
			DryRun:    opts.DryRun,
			Reason:    strings.TrimSpace(opts.Reason),
			AnomalyID: strings.TrimSpace(opts.AnomalyID),
			Actor:     actor,
		}
	case "anti-artex-recon", "anti_artex_recon":
		spec = cloudflare.BuildAntiARTEXReconTrapWAFRule(cloudflare.AntiARTEXWAFOptions{
			Backend:      strings.TrimSpace(opts.Backend),
			ZoneID:       strings.TrimSpace(opts.ZoneID),
			TargetID:     strings.TrimSpace(opts.TargetID),
			Action:       action,
			SourceIPs:    opts.SourceIPs,
			SourceCIDRs:  opts.SourceCIDRs,
			Hostnames:    opts.Hostnames,
			PathPrefixes: opts.PathPrefixes,
			HeaderExists: opts.HeaderExists,
			TTL:          ttl,
			DryRun:       opts.DryRun,
			Reason:       strings.TrimSpace(opts.Reason),
			AnomalyID:    strings.TrimSpace(opts.AnomalyID),
			Actor:        actor,
		})
	case "anti-artex-proxy-bypass", "anti_artex_proxy_bypass":
		spec = cloudflare.BuildAntiARTEXProxyBypassWAFRule(cloudflare.AntiARTEXWAFOptions{
			Backend:      strings.TrimSpace(opts.Backend),
			ZoneID:       strings.TrimSpace(opts.ZoneID),
			TargetID:     strings.TrimSpace(opts.TargetID),
			Action:       action,
			SourceIPs:    opts.SourceIPs,
			SourceCIDRs:  opts.SourceCIDRs,
			Hostnames:    opts.Hostnames,
			HeaderExists: opts.HeaderExists,
			TTL:          ttl,
			DryRun:       opts.DryRun,
			Reason:       strings.TrimSpace(opts.Reason),
			AnomalyID:    strings.TrimSpace(opts.AnomalyID),
			Actor:        actor,
		})
	case "anti-ocr-auth", "anti_ocr_auth":
		spec = cloudflare.BuildAntiOCRCaptchaChallengeWAFRule(cloudflare.AntiOCRWAFOptions{
			Backend:      strings.TrimSpace(opts.Backend),
			ZoneID:       strings.TrimSpace(opts.ZoneID),
			TargetID:     strings.TrimSpace(opts.TargetID),
			Action:       action,
			SourceIPs:    opts.SourceIPs,
			SourceCIDRs:  opts.SourceCIDRs,
			Hostnames:    opts.Hostnames,
			PathPrefixes: opts.PathPrefixes,
			Methods:      opts.Methods,
			RateLimit:    rl,
			UseRateLimit: rl != nil || action == cloudflare.WAFActionRateLimit,
			TTL:          ttl,
			DryRun:       opts.DryRun,
			Reason:       strings.TrimSpace(opts.Reason),
			AnomalyID:    strings.TrimSpace(opts.AnomalyID),
			Actor:        actor,
		})
	default:
		return cloudflare.WAFRuleSpec{}, fmt.Errorf("app: unknown --preset %q (want anti-artex-recon, anti-artex-proxy-bypass, or anti-ocr-auth)", opts.Preset)
	}

	// Overlay optional common fields when a preset was selected.
	if preset != "" {
		if strings.TrimSpace(opts.RuleID) != "" {
			spec.RuleID = strings.TrimSpace(opts.RuleID)
		}
		if strings.TrimSpace(opts.Name) != "" {
			spec.Name = strings.TrimSpace(opts.Name)
		}
		if len(opts.ExcludeCIDRs) > 0 {
			spec.Predicate.ExcludeCIDRs = append(spec.Predicate.ExcludeCIDRs, opts.ExcludeCIDRs...)
		}
		if len(opts.ExcludePaths) > 0 {
			spec.Predicate.ExcludePaths = append(spec.Predicate.ExcludePaths, opts.ExcludePaths...)
		}
		if len(hdrMatches) > 0 {
			spec.Predicate.HeaderMatches = hdrMatches
		}
	}
	return spec, nil
}

// RunWAFInspect inspects active Cloudflare and local Nginx/Caddy WAF rules plus guard posture.
func RunWAFInspect(ctx context.Context, g GlobalOptions, opts WAFInspectOptions) (*containment.DefenseSnapshot, error) {
	rt, _, err := openHotDeployForCLI(g, "", false, false, false, "", opts.HotDeployOptions)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	snap, err := rt.Controller.InspectDefenseState(ctx, strings.TrimSpace(opts.TargetID), strings.TrimSpace(opts.ZoneID))
	if err != nil {
		return nil, err
	}
	if g.JSON || opts.JSON {
		return &snap, writeIndentedJSON(g.stdout(), snap)
	}
	_, err = fmt.Fprint(g.stdout(), renderWAFInspect(snap))
	return &snap, err
}

// RunWAFPreview compiles and anti-lockout validates a structured WAF rule without mutating any backend.
func RunWAFPreview(_ context.Context, g GlobalOptions, opts WAFUpsertOptions) (*cloudflare.WAFRulePreview, error) {
	rt, _, err := openHotDeployForCLI(g, opts.Mode, false, false, false, opts.Actor, opts.HotDeployOptions)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	spec, err := buildCLIIntentWAFRuleSpec(opts, wafActor(opts.Actor))
	if err != nil {
		return nil, err
	}
	prev, err := rt.Controller.PreviewWAFRule(spec)
	if err != nil {
		return nil, err
	}
	if g.JSON || opts.JSON {
		return &prev, writeIndentedJSON(g.stdout(), prev)
	}
	_, err = fmt.Fprint(g.stdout(), renderWAFPreview(prev))
	return &prev, err
}

// RunWAFUpsert creates or updates (when RuleID is set) a policy-gated, TTL-bounded WAF rule via HotDeployController.
func RunWAFUpsert(ctx context.Context, g GlobalOptions, opts WAFUpsertOptions) (*containment.WAFRuleDeployResult, error) {
	actor := wafActor(opts.Actor)
	rt, _, err := openHotDeployForCLI(g, opts.Mode, opts.AllowWAFModify, false, !opts.DryRun, actor, opts.HotDeployOptions)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	spec, err := buildCLIIntentWAFRuleSpec(opts, actor)
	if err != nil {
		return nil, err
	}
	req := containment.WAFRuleDeployRequest{
		Spec:        spec,
		ForceDryRun: opts.DryRun,
	}
	if strings.TrimSpace(opts.Mode) != "" {
		parsedMode, perr := ParseAutoDefenseMode(opts.Mode)
		if perr != nil {
			return nil, perr
		}
		req.ModeOverride = containmentModeFromAutoDefense(parsedMode)
	}

	res, deployErr := rt.Controller.DeployWAFRule(ctx, req)
	if g.JSON || opts.JSON {
		if jErr := writeIndentedJSON(g.stdout(), res); jErr != nil {
			return &res, errors.Join(deployErr, jErr)
		}
		return &res, deployErr
	}
	if res.ActionID != "" || res.Status != "" {
		_, _ = fmt.Fprint(g.stdout(), renderWAFDeployResult(res))
	}
	return &res, deployErr
}

// RunWAFRollback rolls back a previously deployed Kyuu-managed WAF rule by action ID or rollback token.
func RunWAFRollback(ctx context.Context, g GlobalOptions, actionID string, opts WAFRollbackOptions) (*containment.RollbackResult, error) {
	id := strings.TrimSpace(actionID)
	if id == "" {
		return nil, errors.New("app: action_id or rollback_token is required")
	}
	actor := wafActor(opts.Actor)
	rt, _, err := openHotDeployForCLI(g, "", true, false, true, actor, opts.HotDeployOptions)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	res, rbErr := rt.Controller.RollbackAction(ctx, id, actor, firstNonEmpty(strings.TrimSpace(opts.Reason), "cli waf rollback"))
	if g.JSON || opts.JSON {
		if jErr := writeIndentedJSON(g.stdout(), res); jErr != nil {
			return &res, errors.Join(rbErr, jErr)
		}
		return &res, rbErr
	}
	if res.ActionID != "" || res.Status != "" {
		_, _ = fmt.Fprintf(g.stdout(), " KYUU waf rollback · %s · status=%s · %s\n",
			res.ActionID, res.Status, ui.SanitizeCopy(firstNonEmpty(res.Summary, res.Error)))
	}
	return &res, rbErr
}

func renderWAFInspect(s containment.DefenseSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU waf inspect · mode %s · allow_waf_modify=%t · cloudflare=%t · local_waf=%s\n",
		s.Mode, s.AllowWAFModify, s.CloudflareEnabled, firstNonEmpty(s.LocalWAFBackend, "off"))
	total := len(s.CloudflareRules) + len(s.LocalWAFRules)
	if total == 0 {
		b.WriteString(" No active WAF rules observed\n")
		return b.String()
	}
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, " BACKEND\tRULE_ID\tACTION\tMANAGED\tEXPRESSION")
	for _, r := range append(append([]cloudflare.WAFLiveRule(nil), s.CloudflareRules...), s.LocalWAFRules...) {
		_, _ = fmt.Fprintf(tw, " %s\t%s\t%s\t%t\t%s\n",
			r.Backend, r.RuleID, r.Action, r.KYUUManaged, core.SanitizeUntrustedText(r.Expression, 80))
	}
	_ = tw.Flush()
	return b.String()
}

func renderWAFPreview(p cloudflare.WAFRulePreview) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU waf preview · backend=%s · phase=%s · action=%s · ttl=%s · valid=%t\n",
		p.Backend, p.Phase, p.Action, p.TTL, p.Valid)
	if p.Expression != "" {
		fmt.Fprintf(&b, "   Expression  %s\n", p.Expression)
	}
	for _, note := range p.GuardNotes {
		fmt.Fprintf(&b, "   Guard       %s\n", ui.SanitizeCopy(note))
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(&b, "   Warning     %s\n", ui.SanitizeCopy(w))
	}
	return b.String()
}

func renderWAFDeployResult(r containment.WAFRuleDeployResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU waf upsert · %s · backend=%s · action=%s · status=%s\n",
		firstNonEmpty(r.ActionID, "preview"), r.Backend, r.Action, r.Status)
	if r.RuleID != "" {
		fmt.Fprintf(&b, "   Rule ID     %s\n", r.RuleID)
	}
	if r.Expression != "" {
		fmt.Fprintf(&b, "   Expression  %s\n", core.SanitizeUntrustedText(r.Expression, 160))
	}
	if r.RollbackToken != "" {
		fmt.Fprintf(&b, "   Rollback    %s\n", r.RollbackToken)
	}
	if r.RefusalReason != "" {
		fmt.Fprintf(&b, "   Refused     %s\n", ui.SanitizeCopy(r.RefusalReason))
	} else if r.Summary != "" {
		fmt.Fprintf(&b, "   Summary     %s\n", ui.SanitizeCopy(r.Summary))
	}
	return b.String()
}
