package app

import (
	"context"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// EnforceOptions configures `kyuu enforce`.
type EnforceOptions struct {
	JSON    bool
	Pending bool
	Active  bool
	Limit   int
	// Actor is recorded in the audit ledger; it defaults to cli:<login user>.
	Actor string
	// Host overrides the kyuu-enforce SSH channel (tests).
	Host containment.HostChannel
}

// EnforceOffReport is the `kyuu enforce off` result.
type EnforceOffReport = containment.OffReport

// EnforceStatus is the `kyuu enforce status` result.
type EnforceStatus struct {
	containment.EnforcementStatusReport
	Rules core.EnforcementRules `json:"rules"`
}

func (o EnforceOptions) actor() string {
	if a := strings.TrimSpace(o.Actor); a != "" {
		return core.SanitizeUntrustedText(a, 80)
	}
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if u := strings.TrimSpace(os.Getenv(k)); u != "" {
			return "cli:" + core.SanitizeUntrustedText(u, 64)
		}
	}
	return "cli"
}

// openEnforcement loads the configuration and builds the runtime. Commands that change state open the vault
// so the write channel, Cloudflare and notifications can resolve their secrets.
func openEnforcement(g GlobalOptions, opts EnforceOptions, mutate bool) (*enforcementRuntime, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	ro := enforcementOptions{Host: opts.Host, ReadOnly: !mutate, NoNotify: !mutate}
	if mutate {
		vault, err := OpenVaultIfNeeded(g, cfg, false)
		if err != nil {
			return nil, err
		}
		ro.Vault = vault
	}
	return newEnforcementRuntime(g, cfg, ro)
}

// RunEnforceStatus reports the configured and effective mode, channels and record counts.
func RunEnforceStatus(ctx context.Context, g GlobalOptions, opts EnforceOptions) (*EnforceStatus, error) {
	rt, err := openEnforcement(g, opts, false)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	rep, err := rt.enforcer.Status(ctx)
	if err != nil {
		return nil, err
	}
	rep.Edge = rt.edge
	rep.AIApps = rt.aiApps
	res := &EnforceStatus{EnforcementStatusReport: rep, Rules: rt.cfg.Enforcement.Rules}
	if opts.JSON {
		return res, writeIndentedJSON(g.stdout(), res)
	}
	_, err = fmt.Fprint(g.stdout(), renderEnforceStatus(res))
	return res, err
}

// RunEnforceList lists enforcement actions, newest first.
func RunEnforceList(ctx context.Context, g GlobalOptions, opts EnforceOptions) ([]core.EnforcementRecord, error) {
	rt, err := openEnforcement(g, opts, false)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	var f core.EnforcementFilter
	if opts.Pending {
		f.Statuses = append(f.Statuses, core.EnforcementPending)
	}
	if opts.Active {
		f.Statuses = append(f.Statuses, core.EnforcementActive)
	}
	f.Limit = opts.Limit
	recs, err := rt.enforcer.List(ctx, f)
	if err != nil {
		return nil, err
	}
	if recs == nil {
		recs = []core.EnforcementRecord{}
	}
	if opts.JSON {
		return recs, writeIndentedJSON(g.stdout(), recs)
	}
	_, err = fmt.Fprint(g.stdout(), renderEnforceList(recs))
	return recs, err
}

// RunEnforceApprove executes a pending action.
func RunEnforceApprove(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	return runEnforceRecordOp(ctx, g, opts, "Approved", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Approve(ctx, id, opts.actor(), "cli")
	})
}

// RunEnforceDeny rejects a pending action.
func RunEnforceDeny(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	return runEnforceRecordOp(ctx, g, opts, "Denied", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Reject(ctx, id, opts.actor(), "cli")
	})
}

// RunEnforceRollback reverts an active action.
func RunEnforceRollback(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	return runEnforceRecordOp(ctx, g, opts, "Rolled back", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Rollback(ctx, id, opts.actor())
	})
}

func runEnforceRecordOp(ctx context.Context, g GlobalOptions, opts EnforceOptions, verb string, op func(*enforcementRuntime) (core.EnforcementRecord, error)) (*core.EnforcementRecord, error) {
	rt, err := openEnforcement(g, opts, true)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	rec, opErr := op(rt)
	if rec.ID == "" {
		return nil, opErr
	}
	if opts.JSON {
		if err := writeIndentedJSON(g.stdout(), rec); err != nil {
			return &rec, err
		}
	} else if opErr == nil {
		_, _ = fmt.Fprintf(g.stdout(), " %s %s · %s %s · %s\n", verb, rec.ID, rec.Kind, rec.Subject, renderEnforceState(rec))
	}
	return &rec, opErr
}

// RunEnforceOff is the emergency stop: observe mode, every active action rolled back, pending approvals
// cancelled, and the KYUU chains removed from every target with the write channel.
func RunEnforceOff(ctx context.Context, g GlobalOptions, opts EnforceOptions) (*EnforceOffReport, error) {
	rt, err := openEnforcement(g, opts, true)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	rep, err := rt.enforcer.Off(ctx, opts.actor())
	if err != nil {
		return &rep, err
	}
	if opts.JSON {
		return &rep, writeIndentedJSON(g.stdout(), rep)
	}
	var b strings.Builder
	fmt.Fprintf(&b, " Enforcement off · mode observe · %d rolled back · %d cancelled · %d target(s) cleared\n",
		len(rep.RolledBack), len(rep.Cancelled), len(rep.Cleared))
	for _, e := range rep.Errors {
		fmt.Fprintf(&b, " Not completed · %s\n", core.SanitizeUntrustedText(e, 240))
	}
	if len(rep.Errors) == 0 {
		b.WriteString(" Resume with kyuu enforce on\n")
	}
	_, err = fmt.Fprint(g.stdout(), b.String())
	return &rep, err
}

// RunEnforceOn clears the stop set by `kyuu enforce off`.
func RunEnforceOn(ctx context.Context, g GlobalOptions, opts EnforceOptions) (*EnforceStatus, error) {
	rt, err := openEnforcement(g, opts, true)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	if err := rt.enforcer.On(ctx, opts.actor()); err != nil {
		return nil, err
	}
	rep, err := rt.enforcer.Status(ctx)
	if err != nil {
		return nil, err
	}
	rep.Edge = rt.edge
	rep.AIApps = rt.aiApps
	res := &EnforceStatus{EnforcementStatusReport: rep, Rules: rt.cfg.Enforcement.Rules}
	if opts.JSON {
		return res, writeIndentedJSON(g.stdout(), res)
	}
	_, err = fmt.Fprintf(g.stdout(), " Enforcement on · mode %s\n", rep.EffectiveMode)
	return res, err
}

func renderEnforceStatus(s *EnforceStatus) string {
	var b strings.Builder
	if s.Stopped {
		fmt.Fprintf(&b, " KYUU enforce · stopped · mode observe · configured %s · resume with kyuu enforce on\n", s.ConfiguredMode)
	} else {
		fmt.Fprintf(&b, " KYUU enforce · mode %s\n", s.EffectiveMode)
	}
	fmt.Fprintf(&b, " Pending %d · Active %d\n", s.Pending, s.Active)
	channel := "none"
	if len(s.ChannelTargets) > 0 {
		channel = strings.Join(s.ChannelTargets, ", ")
	}
	fmt.Fprintf(&b, " Write channel · %s\n", channel)
	fmt.Fprintf(&b, " Cloudflare edge · %s\n", onOff(s.Edge))
	fmt.Fprintf(&b, " AI apps · %s\n", onOff(s.AIApps))
	if n := len(s.Rules.Allow) + len(s.Rules.Ask) + len(s.Rules.Deny); n > 0 {
		fmt.Fprintf(&b, " Rules · allow %d · ask %d · deny %d\n", len(s.Rules.Allow), len(s.Rules.Ask), len(s.Rules.Deny))
	}
	return b.String()
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

func renderEnforceList(recs []core.EnforcementRecord) string {
	if len(recs) == 0 {
		return " No enforcement actions\n"
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, " ID\tSTATUS\tKIND\tTARGET\tSUBJECT\tREASON\tEXPIRES")
	for _, r := range recs {
		_, _ = fmt.Fprintf(tw, " %s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Status, r.Kind, firstNonEmpty(r.TargetID, "edge"),
			core.SanitizeUntrustedText(r.Subject, 48), r.Reason, formatEnforceTime(r.ExpiresAt))
	}
	_ = tw.Flush()
	return b.String()
}

func renderEnforceState(r core.EnforcementRecord) string {
	s := string(r.Status)
	if r.ExpiresAt != nil && (r.Status == core.EnforcementActive || r.Status == core.EnforcementPending) {
		s += " · expires " + formatEnforceTime(r.ExpiresAt)
	}
	if r.Error != "" {
		s += " · " + core.SanitizeUntrustedText(r.Error, 160)
	}
	return s
}

func formatEnforceTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
