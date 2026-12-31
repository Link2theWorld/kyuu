package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// EnforceOptions configures `kyuu enforce`.
type EnforceOptions struct {
	JSON    bool
	Pending bool
	Active  bool
	Limit   int
	// Mistake marks the action that is rolled back as one that was wrong.
	Mistake bool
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

// openEnforcement loads the configuration, or the defaults with which `kyuu enforce apply` works without one, and builds
// the runtime. Commands that put something into effect open the vault so the write channel, Cloudflare and notifications
// can resolve their secrets. Those that take something away use openToRemove.
func openEnforcement(g GlobalOptions, opts EnforceOptions, mutate bool) (*enforcementRuntime, error) {
	cfg, err := loadOptionalConfig(g)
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
	_, err = fmt.Fprint(g.stdout(), renderEnforceStatus(res)+brokenLedger(security.OpenLedgerForRemoval(rt.cfg.Storage.LedgerPath)))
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
		f.Statuses = append(f.Statuses, core.EnforcementActive, core.EnforcementApplying)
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
	_, err = fmt.Fprint(g.stdout(), renderEnforceList(recs)+renderQueuedWAFRules(recs)+renderAgainstOwner(recs)+renderWaitingAttacks(recs)+
		brokenLedger(security.OpenLedgerForRemoval(rt.cfg.Storage.LedgerPath)))
	return recs, err
}

// RunEnforceApprove executes a pending action.
func RunEnforceApprove(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	rt, err := openEnforcement(g, opts, true)
	if err != nil {
		return nil, err
	}
	return runEnforceRecordOp(g, rt, opts, "Approved", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Approve(ctx, id, opts.actor(), "cli")
	})
}

// RunEnforceDeny rejects a pending action.
func RunEnforceDeny(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	rt, err := openForRecord(g, opts)
	if err != nil {
		return nil, err
	}
	return runEnforceRecordOp(g, rt, opts, "Denied", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Reject(ctx, id, opts.actor(), "cli")
	})
}

// RunEnforceRollback reverts an active action.
func RunEnforceRollback(ctx context.Context, g GlobalOptions, id string, opts EnforceOptions) (*core.EnforcementRecord, error) {
	reason := ""
	if opts.Mistake {
		reason = core.EndedMistake
	}
	rt, err := openForRecord(g, opts)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(id); err == nil {
		return nil, releaseAddress(ctx, g, rt, id, reason, opts)
	}
	return runEnforceRecordOp(g, rt, opts, "Rolled back", func(rt *enforcementRuntime) (core.EnforcementRecord, error) {
		return rt.enforcer.Rollback(ctx, id, opts.actor(), reason)
	})
}

// releaseAddress lets go of an address on every server that blocks it, also when it is one of a list.
func releaseAddress(ctx context.Context, g GlobalOptions, rt *enforcementRuntime, address, reason string, opts EnforceOptions) error {
	defer rt.Close()
	recs, err := rt.enforcer.Release(ctx, address, opts.actor(), reason)
	if opts.JSON {
		return errors.Join(err, writeIndentedJSON(g.stdout(), append([]core.EnforcementRecord{}, recs...)))
	}
	if err == nil && len(recs) == 0 {
		return fmt.Errorf("%w: no block of %s", containment.ErrEnforcementNotActive, address)
	}
	for _, r := range recs {
		_, _ = fmt.Fprintf(g.stdout(), " Released %s · %s · %s %s\n", address, r.TargetID, r.ID, r.Kind)
	}
	return err
}

// openForRecord opens what it takes to end one action.
func openForRecord(g GlobalOptions, opts EnforceOptions) (*enforcementRuntime, error) {
	rt, _, trouble := openToRemove(g, opts)
	if rt == nil {
		return nil, errors.New("app: " + strings.Join(trouble, "; "))
	}
	if !opts.JSON {
		for _, t := range trouble {
			_, _ = fmt.Fprintf(g.stdout(), " %s\n", t)
		}
	}
	return rt, nil
}

func runEnforceRecordOp(g GlobalOptions, rt *enforcementRuntime, opts EnforceOptions, verb string, op func(*enforcementRuntime) (core.EnforcementRecord, error)) (*core.EnforcementRecord, error) {
	defer rt.Close()
	rec, opErr := op(rt)
	if rec.ID == "" {
		return nil, opErr
	}
	if opts.JSON {
		if err := writeIndentedJSON(g.stdout(), rec); err != nil {
			return &rec, err
		}
	} else {
		if opErr == nil {
			_, _ = fmt.Fprintf(g.stdout(), " %s %s · %s %s · %s\n", verb, rec.ID, rec.Kind, rec.Subject, renderEnforceState(rec))
		} else {
			_, _ = fmt.Fprint(g.stdout(), pfHelp(opErr.Error()))
		}
		if rec.Joint != "" {
			printServers(g, rt, rec)
		}
	}
	return &rec, opErr
}

// printServers says what became of an answer on each of the servers that it is about.
func printServers(g GlobalOptions, rt *enforcementRuntime, rec core.EnforcementRecord) {
	recs, err := rt.store.ListEnforcementRecords(context.Background(), core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject})
	if err != nil {
		return
	}
	seen := make(map[string]bool)
	for _, r := range recs {
		if r.Question() == rec.Question() && r.Hold == "" && !seen[r.TargetID] {
			seen[r.TargetID] = true
			_, _ = fmt.Fprintf(g.stdout(), "   %s · %s · %s\n", r.TargetID, r.ID, renderEnforceState(r))
		}
	}
}

// pfHelp lists what to run in the terminal of a Mac when that is why KYUU does not block there.
func pfHelp(why string) string {
	if !strings.Contains(why, containment.ErrPFNotInUse.Error()) {
		return ""
	}
	do, undo := containment.PFSetup()
	return " To make pf read the rules of KYUU, run in the terminal of this Mac:\n   " + strings.Join(do, "\n   ") +
		"\n The second command loads /etc/pf.conf again. Rules that other programs added since are lost until they add them again." +
		"\n After a restart of the Mac, run the last one again.\n To undo it:\n   " + strings.Join(undo, "\n   ") + "\n"
}

// RunEnforceOwners lists the addresses that KYUU does not block without a person, those that a person removed marked.
func RunEnforceOwners(ctx context.Context, g GlobalOptions, opts EnforceOptions) ([]core.Owner, error) {
	rt, err := openEnforcement(g, opts, false)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	owners, err := rt.enforcer.Owners(ctx)
	if err != nil {
		return nil, err
	}
	if opts.JSON {
		return owners, writeIndentedJSON(g.stdout(), append([]core.Owner{}, owners...))
	}
	checks, err := rt.enforcer.Checks(ctx)
	if err != nil {
		return owners, err
	}
	_, err = fmt.Fprint(g.stdout(), renderEnforceOwners(owners, checks))
	return owners, err
}

// RunEnforceOwnerChange adds an address of the owner, or removes one that is not theirs. No server is asked, so neither
// needs the vault.
func RunEnforceOwnerChange(ctx context.Context, g GlobalOptions, address string, add bool, opts EnforceOptions) (*core.Owner, error) {
	rt, err := openEnforcement(g, opts, false)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	change, verb := rt.enforcer.RemoveOwner, "Removed"
	if add {
		change, verb = rt.enforcer.AddOwner, "Added"
	}
	o, err := change(ctx, address, opts.actor())
	if err != nil {
		return nil, err
	}
	if opts.JSON {
		return &o, writeIndentedJSON(g.stdout(), o)
	}
	_, err = fmt.Fprintf(g.stdout(), " %s %s\n", verb, o.Address)
	return &o, err
}

func renderEnforceOwners(owners []core.Owner, checks []core.ServerCheck) string {
	var b strings.Builder
	var removed []string
	for _, o := range owners {
		if o.Removed {
			removed = append(removed, o.Address)
			continue
		}
		fmt.Fprintf(&b, " %s · %s\n", o.Address, core.SanitizeUntrustedText(o.Sign(), 160))
	}
	if b.Len() == 0 {
		b.WriteString(" KYUU knows no address of the owner or of visitors\n")
	}
	if len(removed) > 0 {
		fmt.Fprintf(&b, " Removed · %s\n", strings.Join(removed, ", "))
	}
	for _, c := range checks {
		if why := loginsUnread(c); why != "" {
			fmt.Fprintf(&b, " Logins not read · %s · %s\n", c.Server, why)
		}
	}
	return b.String()
}

// loginsUnread says why it is not known who logged in to a server.
func loginsUnread(c core.ServerCheck) string {
	why := c.LoginsError
	switch {
	case why != "":
	case c.Error != "":
		why = c.Error
	case c.LoginsAt.IsZero():
		why = "not read yet"
	}
	return core.SanitizeUntrustedText(why, 160)
}

// RunEnforceOff is the emergency stop: observe mode, every active action rolled back, pending approvals
// cancelled, and the KYUU chains removed from every target with the write channel. What cannot be opened is said and
// stops nothing else.
func RunEnforceOff(ctx context.Context, g GlobalOptions, opts EnforceOptions) (*EnforceOffReport, error) {
	rt, cfg, trouble := openToRemove(g, opts)
	var rep EnforceOffReport
	var err error
	if rt != nil {
		defer rt.Close()
		rep, err = rt.enforcer.Off(ctx, opts.actor())
	} else {
		host := opts.Host
		if host == nil {
			vault, _ := OpenVaultIfNeeded(g, cfg, false)
			host = buildDefaultHostChannel(cfg, vault, g.nowUTC)
		}
		servers := []string{thisMachine()}
		for _, t := range cfg.Targets {
			servers = append(servers, t.ID)
		}
		rep = clearServers(ctx, host, servers)
		err = errors.New("the stop is not stored")
	}
	rep.Errors = append(trouble, rep.Errors...)
	if opts.JSON {
		return &rep, errors.Join(err, writeIndentedJSON(g.stdout(), rep))
	}
	var b strings.Builder
	state := "off · mode observe"
	if err != nil {
		state = "not off"
	}
	fmt.Fprintf(&b, " Enforcement %s · %d rolled back · %d cancelled · %d target(s) cleared\n",
		state, len(rep.RolledBack), len(rep.Cancelled), len(rep.Cleared))
	for _, e := range rep.Errors {
		fmt.Fprintf(&b, " Not completed · %s\n", core.SanitizeUntrustedText(e, 240))
	}
	switch {
	case err != nil:
		b.WriteString(" Stop kyuu serve as well. It puts the blocks back once it can read its records\n")
	case len(rep.Errors) == 0:
		b.WriteString(" Resume with kyuu enforce on\n")
	default:
		b.WriteString(" kyuu serve goes on with it every minute\n")
	}
	if len(rep.Errors) > 0 {
		b.WriteString(stopByHand(cfg, rep.Cleared))
	}
	_, werr := fmt.Fprint(g.stdout(), b.String())
	return &rep, errors.Join(err, werr)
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

// RunEnforceHold switches the short block on or off that KYUU makes while it asks.
func RunEnforceHold(ctx context.Context, g GlobalOptions, on bool, opts EnforceOptions) (*EnforceStatus, error) {
	rt, err := openEnforcement(g, opts, true)
	if err != nil {
		return nil, err
	}
	defer rt.Close()
	if err := rt.enforcer.SetHold(ctx, on, opts.actor()); err != nil {
		return nil, err
	}
	rep, err := rt.enforcer.Status(ctx)
	if err != nil {
		return nil, err
	}
	rep.Edge, rep.AIApps = rt.edge, rt.aiApps
	res := &EnforceStatus{EnforcementStatusReport: rep, Rules: rt.cfg.Enforcement.Rules}
	if opts.JSON {
		return res, writeIndentedJSON(g.stdout(), res)
	}
	line := " Hold off · KYUU only asks\n"
	if rep.Hold != "" {
		line = fmt.Sprintf(" Hold on · an attacker is blocked for %s while KYUU asks. A visitor taken for one stays outside until then\n", rep.Hold)
	}
	_, err = fmt.Fprint(g.stdout(), line)
	return res, err
}

// enforceModeLine says at the start of kyuu serve who decides about a block.
func enforceModeLine(ctx context.Context, cfg *core.Config, rt *enforcementRuntime) string {
	mode, err := rt.enforcer.EffectiveMode(ctx)
	if err != nil {
		return " KYUU enforce · error · " + core.SanitizeUntrustedText(err.Error(), 240)
	}
	line := " KYUU enforce · mode " + string(mode)
	if strings.TrimSpace(cfg.Enforcement.Mode) == "" {
		line += ", enforcement.mode is not set"
	}
	if mode == containment.ModeApproveOnly {
		if life, err := rt.enforcer.Hold(ctx); err == nil && life > 0 {
			return line + " · an attacker is blocked for " + containment.HoldText(life) + " while a person decides"
		}
		line += " · every block waits for approval"
	}
	return line
}

func renderEnforceStatus(s *EnforceStatus) string {
	var b strings.Builder
	if s.Stopped {
		fmt.Fprintf(&b, " KYUU enforce · stopped · mode observe · configured %s · resume with kyuu enforce on\n", s.ConfiguredMode)
	} else {
		fmt.Fprintf(&b, " KYUU enforce · mode %s\n", s.EffectiveMode)
	}
	if s.Hold != "" && s.EffectiveMode == containment.ModeApproveOnly {
		fmt.Fprintf(&b, " Hold · an attacker is blocked for %s while a person decides\n", s.Hold)
	}
	fmt.Fprintf(&b, " Pending %d · Active %d", s.Pending, s.Active)
	if s.Unconfirmed > 0 {
		fmt.Fprintf(&b, " · Unconfirmed %d", s.Unconfirmed)
	}
	b.WriteByte('\n')
	if s.Auto > 0 {
		fmt.Fprintf(&b, " Without a person, last 30 days · %d, wrong %d\n", s.Auto, s.AutoWrong)
	}
	b.WriteString(renderAnswers(s.Answers))
	channel := "none"
	if len(s.ChannelTargets) > 0 {
		channel = strings.Join(s.ChannelTargets, ", ")
	}
	fmt.Fprintf(&b, " Write channel · %s\n", channel)
	for _, c := range s.Checks {
		fmt.Fprintf(&b, " Check · %s · %s\n%s", c.Server, renderServerCheck(c), pfHelp(c.Error))
	}
	fmt.Fprintf(&b, " Cloudflare edge · %s\n", onOff(s.Edge))
	fmt.Fprintf(&b, " AI apps · %s\n", onOff(s.AIApps))
	if n := len(s.Rules.Allow) + len(s.Rules.Ask) + len(s.Rules.Deny); n > 0 {
		fmt.Fprintf(&b, " Rules · allow %d · ask %d · deny %d\n", len(s.Rules.Allow), len(s.Rules.Ask), len(s.Rules.Deny))
	}
	return b.String()
}

// renderServerCheck says what the last comparison of the records with a server found. Numbers that were not read are not
// shown as equal.
func renderServerCheck(c core.ServerCheck) string {
	s := "not read yet"
	if !c.At.IsZero() {
		s = fmt.Sprintf("records %d · rules %d · differ %d · %s", c.Ledger, c.Rules, c.Differ, formatEnforceTime(&c.At))
	}
	switch {
	case c.Error != "":
		s = fmt.Sprintf("unknown since %s · %s", formatEnforceTime(&c.Tried), core.SanitizeUntrustedText(c.Error, 160))
	case c.LoginsError != "":
		s += " · logins not read: " + core.SanitizeUntrustedText(c.LoginsError, 160)
	}
	return s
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
		status := string(r.Status)
		if r.OnTrial() {
			status += " (trial)"
		}
		_, _ = fmt.Fprintf(tw, " %s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, status, r.Kind, firstNonEmpty(r.TargetID, "edge"),
			core.SanitizeUntrustedText(r.Subject, 48), r.Reason, formatEnforceTime(r.ExpiresAt))
	}
	_ = tw.Flush()
	return b.String()
}

// renderAgainstOwner says whom a pending action would hit, for the person who decides on it.
func renderAgainstOwner(recs []core.EnforcementRecord) string {
	var b strings.Builder
	for _, r := range recs {
		if r.Owner != nil && r.Status == core.EnforcementPending {
			fmt.Fprintf(&b, " %s · %s · %s\n", r.ID, r.Owner.Address, core.SanitizeUntrustedText(r.Owner.Whose(), 160))
		}
	}
	return b.String()
}

func renderEnforceState(r core.EnforcementRecord) string {
	s := string(r.Status)
	if r.ExpiresAt != nil && (r.Open() || r.Status == core.EnforcementPending) {
		s += " · expires " + formatEnforceTime(r.ExpiresAt)
	}
	if r.Error != "" {
		s += " · " + core.SanitizeUntrustedText(r.Error, 160)
	}
	return s
}

// EnforceInspectOptions configures `kyuu enforce inspect`.
type EnforceInspectOptions struct {
	TargetID         string
	ZoneID           string
	JSON             bool
	HotDeployOptions HotDeployOptions
}

// EnforceApplyOptions configures `kyuu enforce apply` via HotDeployController.
type EnforceApplyOptions struct {
	TargetID               string
	Kind                   string // block_source | restrict_service_port | rate_limit_port | block_oob_egress
	Source                 string
	Port                   int
	Proto                  string
	Service                string
	RatePerSec             int
	Burst                  int
	Domains                []string
	Suffixes               []string
	Except                 []string
	AllowCIDRs             []string
	Edge                   bool
	Backend                string // nftables | iptables | pf
	TTL                    string
	DryRun                 bool
	Confirmed              bool
	Severity               string
	Reason                 string
	AnomalyID              string
	Mode                   string // observe | dry_run | approve_only | auto
	AllowFirewallHotDeploy bool
	Actor                  string
	JSON                   bool
	HotDeployOptions       HotDeployOptions
}

// RunEnforceInspect inspects active host firewall rules, active enforcement records, WAF rules, and protected CIDRs.
func RunEnforceInspect(ctx context.Context, g GlobalOptions, opts EnforceInspectOptions) (*containment.DefenseSnapshot, error) {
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
	_, err = fmt.Fprint(g.stdout(), renderEnforceInspect(snap))
	return &snap, err
}

// RunEnforceApply atomically hot-deploys a policy-gated, TTL-bounded, anti-lockout-verified host firewall rule.
func RunEnforceApply(ctx context.Context, g GlobalOptions, opts EnforceApplyOptions) (*containment.FirewallHotDeployResult, error) {
	kind := containment.ActionKind(strings.ToLower(strings.TrimSpace(opts.Kind)))
	switch kind {
	case containment.ActionBlockSource, containment.ActionRestrictServicePort, containment.ActionRateLimitPort, containment.ActionBlockOOBEgress:
	default:
		return nil, fmt.Errorf("app: invalid --kind %q (want block_source, restrict_service_port, rate_limit_port, or block_oob_egress)", opts.Kind)
	}

	var ttl time.Duration
	if rawTTL := strings.TrimSpace(opts.TTL); rawTTL != "" {
		parsed, err := parseFlexibleDuration(rawTTL)
		if err != nil || parsed <= 0 || parsed > containment.MaxBlockTTL {
			return nil, fmt.Errorf("app: invalid --ttl %q (must be >0 and <=168h)", rawTTL)
		}
		ttl = parsed
	}

	sev := core.RiskHigh
	if rawSev := strings.TrimSpace(opts.Severity); rawSev != "" {
		parsedSev, err := ParseFailOnLevel(rawSev)
		if err != nil {
			return nil, fmt.Errorf("app: invalid --severity %q (want INTRUSION, CRITICAL, HIGH, MEDIUM, or LOW)", rawSev)
		}
		sev = parsedSev
	}

	actor := wafActor(opts.Actor)
	rt, cfg, err := openHotDeployForCLI(g, opts.Mode, false, opts.AllowFirewallHotDeploy, !opts.DryRun, actor, opts.HotDeployOptions)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }()

	targetID := strings.TrimSpace(opts.TargetID)
	if targetID == "" {
		if len(cfg.Targets) == 1 && strings.TrimSpace(cfg.Targets[0].ID) != "" {
			targetID = strings.TrimSpace(cfg.Targets[0].ID)
		} else {
			targetID = "local"
		}
	}

	req := containment.FirewallHotDeployRequest{
		TargetID:   targetID,
		Kind:       kind,
		Source:     strings.TrimSpace(opts.Source),
		Port:       opts.Port,
		Proto:      strings.ToLower(strings.TrimSpace(opts.Proto)),
		Service:    strings.TrimSpace(opts.Service),
		RatePerSec: opts.RatePerSec,
		Burst:      opts.Burst,
		Domains:    append([]string(nil), opts.Domains...),
		Suffixes:   append([]string(nil), opts.Suffixes...),
		Except:     append([]string(nil), opts.Except...),
		AllowCIDRs: append([]string(nil), opts.AllowCIDRs...),
		Edge:       opts.Edge,
		Backend:    strings.ToLower(strings.TrimSpace(opts.Backend)),
		TTL:        ttl,
		DryRun:     opts.DryRun,
		Confirmed:  opts.Confirmed,
		Severity:   sev,
		Reason:     firstNonEmpty(strings.TrimSpace(opts.Reason), "cli firewall hot-deploy"),
		AnomalyID:  strings.TrimSpace(opts.AnomalyID),
		Actor:      actor,
	}
	if strings.TrimSpace(opts.Mode) != "" {
		parsedMode, perr := ParseAutoDefenseMode(opts.Mode)
		if perr != nil {
			return nil, perr
		}
		req.ModeOverride = containmentModeFromAutoDefense(parsedMode)
	}

	res, deployErr := rt.Controller.HotDeployFirewallRule(ctx, req)
	if g.JSON || opts.JSON {
		if jErr := writeIndentedJSON(g.stdout(), res); jErr != nil {
			return &res, errors.Join(deployErr, jErr)
		}
		return &res, deployErr
	}
	if res.ActionID != "" || res.Status != "" {
		_, _ = fmt.Fprint(g.stdout(), renderEnforceApplyResult(res))
	}
	if deployErr != nil {
		_, _ = fmt.Fprint(g.stdout(), pfHelp(deployErr.Error()))
	}
	return &res, deployErr
}

func renderEnforceInspect(s containment.DefenseSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU enforce inspect · mode %s · allow_waf=%t · allow_firewall=%t · active_fw=%d · active_waf=%d\n",
		s.Mode, s.AllowWAFModify, s.AllowFirewallHotDeploy, len(s.FirewallRules), len(s.CloudflareRules)+len(s.LocalWAFRules))
	if len(s.FirewallRules) == 0 {
		b.WriteString(" No active firewall hot-deploy rules\n")
	} else {
		tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, " ACTION_ID\tTARGET\tKIND\tSUBJECT\tBACKEND\tSTATUS")
		for _, r := range s.FirewallRules {
			_, _ = fmt.Fprintf(tw, " %s\t%s\t%s\t%s\t%s\t%s\n",
				r.ActionID, firstNonEmpty(r.TargetID, "local"), r.Kind,
				core.SanitizeUntrustedText(r.Subject, 48), firstNonEmpty(r.Backend, "auto"), r.Status)
		}
		_ = tw.Flush()
	}
	return b.String()
}

func renderEnforceApplyResult(r containment.FirewallHotDeployResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, " KYUU enforce apply · %s · target=%s · kind=%s · status=%s\n",
		firstNonEmpty(r.ActionID, "preview"), firstNonEmpty(r.TargetID, "local"), r.Kind, r.Status)
	if r.Subject != "" {
		fmt.Fprintf(&b, "   Subject     %s\n", core.SanitizeUntrustedText(r.Subject, 80))
	}
	if r.Backend != "" {
		fmt.Fprintf(&b, "   Backend     %s (atomic=%t validated=%t)\n", r.Backend, r.Atomic, r.Validated)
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

func formatEnforceTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
