package app

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

// EnforcementAIAppDriverFactory builds the Open WebUI / LiteLLM driver for enforcement.ai_apps. backupDir
// receives sealed Open WebUI backups. While it is nil, AI application actions are written as drafts.
var EnforcementAIAppDriverFactory func(apps []core.EnforcementAIApp, vault *security.Vault, client *http.Client, backupDir string) (containment.AIAppDriver, error) = newAIAppsEnforcementDriver

// EnforcementApproverID is the Cloudflare WAF approver under which enforcement applies edge rules.
const EnforcementApproverID = "kyuu:enforcement"

const (
	enforcementActor        = "kyuu-enforcement"
	maxEnforcementSweep     = time.Hour
	minEnforcementSweep     = time.Minute
	enforcementDraftDirName = "enforcement"
)

// enforcementOptions wires an enforcement runtime. Zero values build the production channels from config.
type enforcementOptions struct {
	// Mode counts where kyuu.yaml names none.
	Mode  string
	Vault *security.Vault
	// Ledger is reused when set, so one process appends through a single ledger handle.
	Ledger *security.Ledger
	// Notifiers receive pending and executed notices; nil builds them from notifiers.channels.
	Notifiers []core.Notifier
	NoNotify  bool
	// Notify receives the notices in place of the notifiers.
	Notify func(context.Context, core.EnforcementNotice)
	// ReadOnly skips channels that need secrets at construction (Cloudflare edge, AI apps).
	ReadOnly bool
	// Removing leaves out what cannot be opened. The runtime then takes away what it still can.
	Removing bool
	Host     containment.HostChannel
	Edge     containment.EdgeMitigationDriver
	AIApps   containment.AIAppDriver
}

// enforcementRuntime is the Enforcer plus the configuration used to derive candidates.
type enforcementRuntime struct {
	cfg        *core.Config
	enforcer   *containment.Enforcer
	store      *store.Store
	oob        *oobDirectory
	defaultTTL time.Duration
	edge       bool
	aiApps     bool
	missing    []error // what was left out with Removing
	crawlers   error   // why the operator's own list of crawlers is not in use
	now        func() time.Time
}

// enforcementGuard returns the limits of every action and the networks that keep access to a port KYUU closes or limits.
func enforcementGuard(cfg *core.Config, maxTTL time.Duration) (containment.Policy, []string, error) {
	trusted, err := cfg.TrustedCIDRs()
	if err != nil {
		return containment.Policy{}, nil, err
	}
	guard := containment.DefaultPolicy()
	guard.MaxBlockTTL = maxTTL
	guard.ProtectedCIDRs = append(guard.ProtectedCIDRs, trusted...)
	var allow []string
	for _, p := range trusted {
		// A request has room for so many. allow_cidrs has to fit, ignore_cidrs takes what is left.
		if len(allow) < max(containment.MaxAllowCIDRs, len(cfg.Enforcement.AllowCIDRs)) {
			allow = append(allow, p.String())
		}
	}
	return guard, allow, nil
}

// enforcementLimit returns the most permissive mode that a person may choose while KYUU runs: the one that kyuu.yaml
// names, or any when it names none.
func enforcementLimit(cfg *core.Config, mode containment.Mode) containment.Mode {
	if strings.TrimSpace(cfg.Enforcement.Mode) == "" {
		return containment.ModeAuto
	}
	return mode
}

// enforcementHold returns how long KYUU blocks an attacker while it asks, and whether a person can switch that on while KYUU
// runs. Whoever wrote a mode that asks into kyuu.yaml has to write the hold there too.
func enforcementHold(cfg *core.Config) (life time.Duration, choice bool, err error) {
	life, err = cfg.Enforcement.EffectiveHold()
	mode := strings.ToLower(strings.TrimSpace(cfg.Enforcement.Mode))
	return life, strings.TrimSpace(cfg.Enforcement.Hold) == "" && (mode == "" || mode == core.EnforcementModeAuto), err
}

func newEnforcementRuntime(g GlobalOptions, cfg *core.Config, opts enforcementOptions) (*enforcementRuntime, error) {
	if cfg == nil {
		return nil, fmt.Errorf("app: nil config")
	}
	mode, err := containment.ParseEnforcementMode(firstNonEmpty(strings.TrimSpace(cfg.Enforcement.Mode), opts.Mode))
	if err != nil {
		return nil, err
	}
	defTTL, maxTTL, approvalTTL, err := cfg.Enforcement.EffectiveTTLs()
	if err != nil {
		return nil, err
	}
	rules, err := containment.CompileEnforcementRules(cfg.Enforcement.Rules)
	if err != nil {
		return nil, err
	}
	guard, allow, err := enforcementGuard(cfg, maxTTL)
	if err != nil {
		return nil, err
	}

	hold, holdChoice, err := enforcementHold(cfg)
	if err != nil {
		return nil, err
	}
	matcherOpts := egressRuleOptions(cfg, nil)
	matcher, err := egress.NewOOBMatcher(matcherOpts.OOBServices, matcherOpts.OOBExempt)
	if err != nil {
		return nil, err
	}

	ledger := opts.Ledger
	if ledger == nil {
		ledger = security.OpenLedgerForRemoval(cfg.Storage.LedgerPath) // a broken one takes no new action
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	forEdge := cfg
	if !opts.ReadOnly {
		forEdge = rememberWAF(context.Background(), st, cfg)
	}
	rt := &enforcementRuntime{
		cfg:        cfg,
		store:      st,
		oob:        &oobDirectory{m: matcher},
		defaultTTL: defTTL,
		edge:       cfg.Cloudflare.WAF.Enabled,
		now:        g.nowUTC,
	}
	fail := func(err error) (*enforcementRuntime, error) {
		_ = st.Close()
		return nil, err
	}
	leaveOut := func(what string, err error) error {
		if err != nil && opts.Removing {
			rt.missing = append(rt.missing, fmt.Errorf("%s: %w", what, err))
			return nil
		}
		return err
	}

	host := opts.Host
	if host == nil {
		host = buildDefaultHostChannel(cfg, opts.Vault, g.nowUTC)
	}
	edge := opts.Edge
	if edge == nil && !opts.ReadOnly {
		if e, err := newEnforcementEdge(g, forEdge, opts.Vault, ledger, guard); err == nil {
			edge = e
		} else if err := leaveOut("Cloudflare", err); err != nil {
			return fail(err)
		}
	}
	aiApps := opts.AIApps
	if aiApps == nil && len(cfg.Enforcement.AIApps) > 0 && EnforcementAIAppDriverFactory != nil && !opts.ReadOnly {
		backupDir := filepath.Join(filepath.Dir(cfg.Storage.DBPath), enforcementDraftDirName, aiAppsBackupDirName)
		if a, err := EnforcementAIAppDriverFactory(cfg.Enforcement.AIApps, opts.Vault, g.HTTPClient, backupDir); err == nil {
			aiApps = a
		} else if err := leaveOut("AI apps", err); err != nil {
			return fail(err)
		}
	}
	rt.aiApps = aiApps != nil || (len(cfg.Enforcement.AIApps) > 0 && EnforcementAIAppDriverFactory != nil)

	notify := opts.Notify
	if notify == nil && !opts.NoNotify {
		disp := &notifiers.Dispatcher{MinimalDetail: cfg.Notifiers.MinimalDetail, Notifiers: opts.Notifiers}
		if opts.Notifiers == nil {
			if built, derr := notifiers.NewDispatcher(cfg.Notifiers, envFallbackSecretGetter{vault: opts.Vault}, g.HTTPClient); derr == nil {
				disp = built
			}
		}
		if len(disp.Notifiers) > 0 {
			notify = func(ctx context.Context, n core.EnforcementNotice) {
				_ = disp.Dispatch(ctx, core.NotificationEvent{
					Kind:          core.NotifyEnforcement,
					MinimalDetail: cfg.Notifiers.MinimalDetail,
					Enforcement:   &n,
				})
			}
		}
	}

	targetIDs := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		targetIDs = append(targetIDs, t.ID)
	}
	crawlers, err := crawlerNetworks()
	rt.crawlers = err
	var wafRules containment.WAFRuleActions
	if !opts.ReadOnly {
		wafRules = newWAFRuleActions(g, cfg, opts, st, ledger, opts.Host)
	}
	enf, err := containment.NewEnforcer(containment.EnforcerConfig{
		Mode: mode, Limit: enforcementLimit(cfg, mode),
		Classifier: containment.ClassifierConfig{
			Rules:       rules,
			Guard:       guard,
			TargetAddrs: enforcementTargetAddrs(cfg.Targets),
			SSHPorts:    enforcementSSHPorts(cfg.Targets),
			Shared:      crawlers,
		},
		AllowCIDRs:  allow,
		DefaultTTL:  defTTL,
		MaxTTL:      maxTTL,
		ApprovalTTL: approvalTTL,
		Store:       st,
		Ledger:      ledger,
		Host:        host,
		Edge:        edge,
		AIApps:      aiApps,
		Sites:       siteCheck{st, cfg.Targets, g.HTTPClient, nil}.request,
		Servers:     serverOwners(st, cfg.Targets),
		OffTargets:  targetIDs,
		DraftDir:    filepath.Join(filepath.Dir(cfg.Storage.DBPath), enforcementDraftDirName),
		Actor:       enforcementActor,
		Clock:       g.nowUTC,
		Notify:      notify,
		WAFRules:    wafRules,
		Hold:        hold,
		HoldChoice:  holdChoice,
	})
	if err != nil {
		return fail(err)
	}
	rt.enforcer = enf
	return rt, nil
}

// enforcementNeedsVault reports whether enforcement reads secrets: write identity keys or AI app admin keys.
func enforcementNeedsVault(cfg *core.Config) bool {
	for _, t := range cfg.Targets {
		if strings.TrimSpace(t.EnforceKeyVaultRef) != "" {
			return true
		}
	}
	for _, a := range cfg.Enforcement.AIApps {
		if strings.TrimSpace(a.APIKeyVaultRef) != "" {
			return true
		}
	}
	return false
}

// Close releases the runtime's store connection.
func (r *enforcementRuntime) Close() error {
	if r == nil || r.store == nil {
		return nil
	}
	return r.store.Close()
}

// candidateContext reads the configuration and active decoy callbacks used to derive candidates.
func (r *enforcementRuntime) candidateContext(ctx context.Context) containment.CandidateContext {
	opts := egressRuleOptions(r.cfg, nil)
	approved := append([]string(nil), opts.ApprovedEndpoints...)
	// Decoys report to these hosts; blocking them on a target would silence its decoys.
	approved = append(approved, r.cfg.Serve.CanaryCallbackURL, r.cfg.Traps.ProtocolListener.PublicHost)
	if traps, err := r.store.ListTraps(ctx, "", true); err == nil {
		for _, t := range traps {
			if t.CallbackURL != "" { // a fake login reports to nobody
				approved = append(approved, t.CallbackURL)
			}
		}
	}
	return containment.CandidateContext{
		OOB:               r.oob,
		OOBExempt:         append([]string(nil), opts.OOBExempt...),
		ApprovedEndpoints: approved,
		AIApps:            append([]core.EnforcementAIApp(nil), r.cfg.Enforcement.AIApps...),
		EdgeEnabled:       r.edge,
		NoHostFirewall:    r.windowsTargets(ctx),
	}
}

// windowsTargets lists the targets configured as Windows or collected as Windows. kyuu-enforce changes
// iptables only, so these targets get no host-level actions.
func (r *enforcementRuntime) windowsTargets(ctx context.Context) map[string]bool {
	out := make(map[string]bool)
	for _, t := range r.cfg.Targets {
		if p, err := core.NormalizePlatform(t.Platform); err == nil && p == core.PlatformWindows {
			out[t.ID] = true
		}
	}
	if facts, err := r.store.ListFacts(ctx, "", collectors.FactHostMeta); err == nil {
		for _, f := range facts {
			if p, _ := f.Data["platform"].(string); p == core.PlatformWindows {
				out[f.TargetID] = true
			}
		}
	}
	return out
}

// processFindings classifies the candidates derived from findings and executes, queues or drafts them.
func (r *enforcementRuntime) processFindings(ctx context.Context, findings []core.Finding) (containment.EnforcementReport, error) {
	return r.enforcer.Process(ctx, containment.CandidatesFromFindings(findings, r.candidateContext(ctx)))
}

// without marks the blocks on servers that said that they have no firewall tool: nobody is asked about those.
func (r *enforcementRuntime) without(ctx context.Context, cands []containment.Candidate) []containment.Candidate {
	for i, c := range cands {
		if c.Began != "" && c.TargetID != "" && r.enforcer.NoFirewall(ctx, c.TargetID) {
			cands[i].NoFirewall = true
		}
	}
	return cands
}

// processIntrusion handles one decoy event.
func (r *enforcementRuntime) processIntrusion(ctx context.Context, alert core.IntrusionAlert) (containment.EnforcementReport, error) {
	cands := r.without(ctx, containment.CandidatesFromIntrusion(alert, r.candidateContext(ctx)))
	if len(cands) > 0 && alert.Trap.PluginID != traps.PluginIDLogin {
		at := alert.Event.TriggeredAt
		before, err := r.store.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: alert.Trap.ID, Since: at.Add(-containment.OneUse), Until: at, Brief: true})
		if err == nil && slices.ContainsFunc(before, func(ev core.TrapTriggerEvent) bool {
			return ev.SourceIP == alert.Event.SourceIP && ev.ID != alert.Event.ID
		}) {
			for i := range cands {
				cands[i].Used = time.Time{}
			}
		}
	}
	return r.enforcer.Process(ctx, cands)
}

// sweep expires due actions, then processes the active findings of the latest audit. Port and egress
// actions whose finding is still active are renewed; the others lapse at their expiry.
func (r *enforcementRuntime) sweep(ctx context.Context) (containment.EnforcementReport, error) {
	expired, err := r.enforcer.ExpireDue(ctx)
	if err != nil {
		return expired, err
	}
	findings, err := r.store.ListFindings(ctx, store.FindingFilter{ActiveOnly: true, SeenByRun: store.RunAudit})
	if err != nil {
		return expired, err
	}
	atEdge, err := r.edgeCandidates(ctx)
	if err != nil {
		return expired, err
	}
	rep, err := r.enforcer.Process(ctx, append(containment.CandidatesFromFindings(findings, r.candidateContext(ctx)), atEdge...))
	rep.Outcomes = append(expired.Outcomes, rep.Outcomes...)
	rep.Errors = append(expired.Errors, rep.Errors...)
	return rep, err
}

// edgeEventCounts is how long after an attack that Cloudflare saw its source can still be blocked there.
const edgeEventCounts = 24 * time.Hour

// edgeCandidates turns what the last audit read from Cloudflare into blocks there: the addresses that Cloudflare saw at the
// site it blocks for, and that used an internal decoy of KYUU within minutes of it. An address of KYUU, of a server, of
// Cloudflare, of a private network or of a search engine is left out, and one that was decided on does not come back.
func (r *enforcementRuntime) edgeCandidates(ctx context.Context) ([]containment.Candidate, error) {
	if !r.edge {
		return nil, nil
	}
	facts, err := r.store.ListFacts(ctx, "", cloudflareCorrelationKind)
	if err != nil || len(facts) == 0 {
		return nil, err
	}
	before, err := r.store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(containment.ActionBlockSource)})
	if err != nil {
		return nil, err
	}
	var out []containment.Candidate
	for _, f := range facts {
		at := edgeFactTime(f)
		if attack, _ := f.Data[cloudflareCorrelationAttack].(bool); !attack {
			continue
		}
		if at.Before(r.now().Add(-edgeEventCounts)) || edgeFactString(f, "zone_id") != strings.TrimSpace(r.cfg.Cloudflare.WAF.ZoneID) {
			continue
		}
		c, ok := containment.CandidateFromEdge(edgeFactString(f, "source_ip"), f.ID)
		if !ok {
			continue
		}
		if d := r.enforcer.Classify(c); d.Verdict == containment.VerdictDeny || d.Reason == string(core.AskSharedRange) {
			continue
		}
		if source, _ := c.SourcePrefix(); !r.enforcer.DecidedAtEdge(before, source, at) {
			out = append(out, c)
		}
	}
	return out, nil
}

// sweepInterval is how often serve renews and expires actions: a quarter of default_ttl, 1m to 1h.
func (r *enforcementRuntime) sweepInterval() time.Duration {
	d := r.defaultTTL / 4
	if d > maxEnforcementSweep {
		d = maxEnforcementSweep
	}
	if d < minEnforcementSweep {
		d = minEnforcementSweep
	}
	return d
}

// oobDirectory adapts egress.OOBMatcher to containment.OOBDirectory.
type oobDirectory struct {
	m *egress.OOBMatcher
}

func (d *oobDirectory) LookupHost(host string) (containment.OOBServiceInfo, bool) {
	svc, ok := d.m.Lookup(host)
	if !ok {
		return containment.OOBServiceInfo{}, false
	}
	return d.Service(svc.Name)
}

func (d *oobDirectory) Service(name string) (containment.OOBServiceInfo, bool) {
	name = strings.TrimSpace(name)
	for _, svc := range d.m.Services() {
		if strings.EqualFold(svc.Name, name) {
			return containment.OOBServiceInfo{Name: svc.Name, Domains: append([]string(nil), svc.Domains...)}, true
		}
	}
	return containment.OOBServiceInfo{}, false
}

func enforcementTargetAddrs(targets []core.TargetConfig) []netip.Addr {
	var out []netip.Addr
	for _, t := range targets {
		for _, raw := range []string{t.Host, t.PublicIP} {
			if a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(raw), "[]")); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

func enforcementSSHPorts(targets []core.TargetConfig) map[string]int {
	out := make(map[string]int, len(targets))
	for _, t := range targets {
		port := t.SSHPort
		if port <= 0 {
			port = 22
		}
		out[t.ID] = port
	}
	return out
}

// crawlerNetworks finds the networks of crawlers, about which KYUU asks before it blocks: those of the large search
// engines, and those that KYUU_TARPIT_CRAWLER_RANGES names. With an error the first still count.
func crawlerNetworks() (containment.SharedRangeFunc, error) {
	known, err := []*tarpit.CrawlerRanges{tarpit.SearchCrawlerRanges()}, error(nil)
	if path := strings.TrimSpace(os.Getenv(tarpit.EnvTarpitCrawlerRanges)); path != "" {
		var more *tarpit.CrawlerRanges
		if more, err = tarpit.LoadCrawlerRanges(path); err == nil {
			known = append(known, more)
		}
	}
	return func(p netip.Prefix) (string, bool) {
		for _, r := range known {
			if name, ok := r.Overlapping(p); ok {
				return "crawler " + name, true
			}
		}
		return "", false
	}, err
}

// newEnforcementEdge builds the Cloudflare edge leg. Its gate accepts the enforcement approver in addition to
// cloudflare.waf.allowed_approvers, and applied rules are persisted so `kyuu serve` also expires them.
func newEnforcementEdge(g GlobalOptions, cfg *core.Config, vault *security.Vault, ledger *security.Ledger, guard containment.Policy) (containment.EdgeMitigationDriver, error) {
	gcfg := *cfg
	gcfg.Cloudflare.WAF.AllowedApprovers = append(append([]string(nil), cfg.Cloudflare.WAF.AllowedApprovers...), EnforcementApproverID)
	gate, err := newWAFGate(g, &gcfg, vault, ledger)
	if err != nil {
		return nil, err
	}
	return &enforcementEdge{
		CloudflareEdgeAdapter: &containment.CloudflareEdgeAdapter{
			Policy:         guard,
			Gate:           gate,
			PolicyApprover: EnforcementApproverID,
			OnApplied: func(rule cloudflare.WAFAppliedRule) {
				_ = appendWAFRuleRecord(cfg, rule)
			},
		},
		cfg: cfg,
	}, nil
}

// enforcementEdge removes a revoked rule from the persisted WAF rule records.
type enforcementEdge struct {
	*containment.CloudflareEdgeAdapter
	cfg *core.Config
}

func (e *enforcementEdge) RevokeIP(ctx context.Context, spec containment.BlockIPSpec, receipt containment.DriverReceipt) error {
	if receipt.Metadata["rule_id"] == "" {
		// The answer got lost, perhaps in another process. Entries of an IP List are on record from before the request.
		pending, err := loadPendingWAFRules(e.cfg)
		pending = slices.DeleteFunc(pending, func(r cloudflare.WAFAppliedRule) bool { return r.RequestID != spec.RequestID })
		if len(pending) == 0 && err != nil {
			return err
		}
		e.Gate.TrackAppliedRules(pending)
	}
	if err := e.CloudflareEdgeAdapter.RevokeIP(ctx, spec, receipt); err != nil {
		return err
	}
	if id := receipt.Metadata["rule_id"]; id != "" {
		_ = removeWAFRuleRecords(e.cfg, id)
	}
	return nil
}

// renderEnforcementOutcome is the one-line serve log for an outcome.
func renderEnforcementOutcome(o containment.EnforcementOutcome) string {
	r := o.Record
	where := firstNonEmpty(r.TargetID, "edge")
	switch o.Event {
	case containment.EventQueued:
		return fmt.Sprintf(" KYUU enforce · approval needed · %s %s · %s · %s · kyuu enforce approve %s", r.Kind, r.Subject, where, r.Reason, r.ID)
	case containment.EventFailed:
		return fmt.Sprintf(" KYUU enforce · failed · %s %s · %s · %s", r.Kind, r.Subject, where, r.ID)
	case containment.EventUndone:
		return fmt.Sprintf(" KYUU enforce · undone · %s %s · %s · %s · %s", r.Kind, r.Subject, where, core.SanitizeUntrustedText(r.Error, 160), r.ID)
	case containment.EventUnconfirmed:
		return fmt.Sprintf(" KYUU enforce · no answer · %s %s · %s · looked up again every minute · %s", r.Kind, r.Subject, where, r.ID)
	default:
		return fmt.Sprintf(" KYUU enforce · %s · %s · %s · %s", strings.ReplaceAll(o.Event, "_", " "), strings.TrimSpace(r.Kind+" "+r.Subject), where, r.ID)
	}
}

// enforceForensicFindings runs enforcement on the findings of one capture when enforcement is configured.
// A capture whose target matches one configured target by ID or address is attributed to that target.
func enforceForensicFindings(ctx context.Context, g GlobalOptions, cfg *core.Config, vault *security.Vault, ledger *security.Ledger, snapTarget, host string, findings []core.Finding) *containment.EnforcementReport {
	if cfg == nil || !cfg.EnforcementEnabled() || len(findings) == 0 {
		return nil
	}
	rt, err := newEnforcementRuntime(g, cfg, enforcementOptions{Vault: vault, Ledger: ledger})
	if err != nil {
		return &containment.EnforcementReport{Errors: []string{err.Error()}}
	}
	defer rt.Close()
	rep, err := rt.processFindings(ctx, attributeForensicFindings(cfg.Targets, snapTarget, host, findings))
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	return &rep
}

func attributeForensicFindings(targets []core.TargetConfig, snapTarget, host string, findings []core.Finding) []core.Finding {
	id := configuredTargetFor(targets, snapTarget, host)
	if id == "" || id == snapTarget {
		return findings
	}
	out := append([]core.Finding(nil), findings...)
	prefix := snapTarget + ":ai:"
	for i := range out {
		if strings.HasPrefix(out[i].Asset.ID, prefix) {
			out[i].Asset.ID = id + ":ai:" + strings.TrimPrefix(out[i].Asset.ID, prefix)
		}
	}
	return out
}

// configuredTargetFor returns the configured target with this ID, or the only one whose host or public_ip is host.
func configuredTargetFor(targets []core.TargetConfig, id, host string) string {
	for _, t := range targets {
		if t.ID == id {
			return t.ID
		}
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	match := ""
	for _, t := range targets {
		if strings.EqualFold(strings.TrimSpace(t.Host), host) || strings.EqualFold(strings.TrimSpace(t.PublicIP), host) {
			if match != "" && match != t.ID {
				return ""
			}
			match = t.ID
		}
	}
	return match
}

// HotDeployOptions configures NewHotDeployRuntime for autonomous WAF modification and firewall hot-deployment.
type HotDeployOptions struct {
	Mode                   containment.Mode
	AllowWAFModify         bool
	AllowFirewallHotDeploy bool
	Vault                  *security.Vault
	Store                  *store.Store
	Ledger                 *security.Ledger
	Host                   containment.HostChannel
	LocalWAFRunner         cloudflare.LocalWAFRunner
	DefaultTTL             time.Duration
	MaxTTL                 time.Duration
	ApprovalTTL            time.Duration
	Actor                  string
	Notify                 func(context.Context, core.EnforcementNotice)
	WAFApprovers           []string
	// RecheckWAF is set only where a person approves a queued WAF rule.
	RecheckWAF containment.RecheckWAFFunc
}

// HotDeployRuntime bundles a configured containment.HotDeployController and its underlying drivers.
type HotDeployRuntime struct {
	Controller     *containment.HotDeployController
	Enforcer       *containment.Enforcer
	CloudflareGate *cloudflare.WAFApprovalGate
	LocalWAF       *cloudflare.LocalWAFDriver
	ownedStore     *store.Store
}

// Close releases any SQLite store handle opened by NewHotDeployRuntime.
func (r *HotDeployRuntime) Close() error {
	if r == nil || r.ownedStore == nil {
		return nil
	}
	return r.ownedStore.Close()
}

// NewHotDeployRuntime constructs a policy-gated HotDeployController wired to Cloudflare WAF,
// local Nginx/Caddy WAF hot-reload (when enabled), and atomic local + SSH firewall channels.
func NewHotDeployRuntime(g GlobalOptions, cfg *core.Config, opts HotDeployOptions) (*HotDeployRuntime, error) {
	if cfg == nil {
		return nil, fmt.Errorf("app: nil config")
	}
	defTTL, maxTTL, approvalTTL, err := cfg.Enforcement.EffectiveTTLs()
	if err != nil {
		return nil, err
	}
	if opts.MaxTTL > 0 && opts.MaxTTL <= containment.MaxBlockTTL {
		maxTTL = opts.MaxTTL
	}
	if opts.DefaultTTL > 0 {
		defTTL = opts.DefaultTTL
	}
	if defTTL > maxTTL {
		defTTL = maxTTL
	}
	if opts.ApprovalTTL > 0 {
		approvalTTL = opts.ApprovalTTL
	}

	rules, err := containment.CompileEnforcementRules(cfg.Enforcement.Rules)
	if err != nil {
		return nil, err
	}
	guard, allow, err := enforcementGuard(cfg, maxTTL)
	if err != nil {
		return nil, err
	}

	ledger := opts.Ledger
	if ledger == nil {
		ledger = security.OpenLedgerForRemoval(cfg.Storage.LedgerPath) // a broken one takes no new rule
	}

	st := opts.Store
	var ownedStore *store.Store
	if st == nil {
		opened, serr := store.Open(cfg.Storage.DBPath)
		if serr != nil {
			return nil, serr
		}
		st = opened
		ownedStore = opened
	}
	fail := func(e error) (*HotDeployRuntime, error) {
		if ownedStore != nil {
			_ = ownedStore.Close()
		}
		return nil, e
	}

	// Without cloudflare.waf.enabled or local_waf.enabled, the rules that are there still end.
	cfg = rememberWAF(context.Background(), st, cfg)
	gcfg := *cfg
	gcfg.Cloudflare.WAF.AllowedApprovers = append(append([]string(nil), cfg.Cloudflare.WAF.AllowedApprovers...),
		EnforcementApproverID, cloudflare.AutoDefenseApproverID)
	cfGate, err := newWAFGate(g, &gcfg, opts.Vault, ledger)
	if err != nil {
		return fail(err)
	}
	edgeDriver := &enforcementEdge{
		CloudflareEdgeAdapter: &containment.CloudflareEdgeAdapter{
			Policy:         guard,
			Gate:           cfGate,
			PolicyApprover: cloudflare.AutoDefenseApproverID,
			OnApplied: func(rule cloudflare.WAFAppliedRule) {
				_ = appendWAFRuleRecord(cfg, rule)
			},
		},
		cfg: cfg,
	}
	localWAF, err := cloudflare.NewLocalWAFDriver(cloudflare.LocalWAFConfig{
		Enabled:    cfg.Enforcement.LocalWAF.Enabled,
		Engine:     cfg.Enforcement.LocalWAF.Engine,
		SnippetDir: cfg.Enforcement.LocalWAF.SnippetDir,
		ConfigPath: cfg.Enforcement.LocalWAF.ConfigPath,
		BinaryPath: cfg.Enforcement.LocalWAF.BinaryPath,
		Decoy:      cfg.Enforcement.LocalWAF.Decoy,
		Runner:     opts.LocalWAFRunner,
		Ledger:     ledger,
		Clock:      g.nowUTC,
	})
	if err != nil {
		if cfg.Enforcement.LocalWAF.Enabled {
			return fail(err)
		}
		localWAF = nil
	}

	host := opts.Host
	if host == nil {
		host = buildDefaultHostChannel(cfg, opts.Vault, g.nowUTC)
	}

	enfMode := opts.Mode
	switch enfMode {
	case "":
		parsed, perr := containment.ParseEnforcementMode(cfg.Enforcement.Mode)
		if perr != nil {
			return fail(perr)
		}
		enfMode = parsed
	case containment.ModeApproveOnly:
		enfMode = containment.ModeAuto
	}

	hold, holdChoice, err := enforcementHold(cfg)
	if err != nil {
		return fail(err)
	}
	targetIDs := make([]string, 0, len(cfg.Targets))
	var besideKYUU []string
	for _, t := range cfg.Targets {
		targetIDs = append(targetIDs, t.ID)
		if t.Type == core.TargetTypeLocal {
			besideKYUU = append(besideKYUU, t.ID)
		}
	}
	crawlers, _ := crawlerNetworks() // the runtime of kyuu serve says what is wrong with the file
	targetAddrs := enforcementTargetAddrs(cfg.Targets)

	enforcer, err := containment.NewEnforcer(containment.EnforcerConfig{
		Mode: enfMode,
		Classifier: containment.ClassifierConfig{
			Rules:       rules,
			Guard:       guard,
			TargetAddrs: targetAddrs,
			SSHPorts:    enforcementSSHPorts(cfg.Targets),
			Shared:      crawlers,
		},
		AllowCIDRs:  allow,
		DefaultTTL:  defTTL,
		MaxTTL:      maxTTL,
		ApprovalTTL: approvalTTL,
		Store:       st,
		Ledger:      ledger,
		Host:        host,
		Edge:        edgeDriver,
		Sites:       siteCheck{st, cfg.Targets, g.HTTPClient, nil}.request,
		Servers:     serverOwners(st, cfg.Targets),
		OffTargets:  targetIDs,
		DraftDir:    filepath.Join(filepath.Dir(cfg.Storage.DBPath), enforcementDraftDirName),
		Actor:       cloudflare.AutoDefenseApproverID, // KYUU itself. Whoever types a command is the actor of the request.
		Clock:       g.nowUTC,
		Notify:      opts.Notify,
		Hold:        hold,
		HoldChoice:  holdChoice,
	})
	if err != nil {
		return fail(err)
	}

	var protectedPaths []string
	if cb := strings.TrimSpace(cfg.Serve.CanaryCallbackURL); cb != "" {
		if idx := strings.Index(cb, "://"); idx >= 0 {
			if slash := strings.IndexByte(cb[idx+3:], '/'); slash >= 0 {
				protectedPaths = append(protectedPaths, cb[idx+3+slash:])
			}
		}
	}
	wafGuard := containment.BuildWAFGuardFromPolicy(guard, targetAddrs, protectedPaths)

	ctrlMode := opts.Mode
	if ctrlMode == "" {
		ctrlMode = enfMode
	}
	ctrl, err := containment.NewHotDeployController(containment.HotDeployConfig{
		Mode:                   ctrlMode,
		AllowWAFModify:         opts.AllowWAFModify,
		AllowFirewallHotDeploy: opts.AllowFirewallHotDeploy,
		Enforcer:               enforcer,
		CloudflareGate:         cfGate,
		LocalWAF:               localWAF,
		DecoyTargets:           besideKYUU,
		WAFGuard:               wafGuard,
		WAFApproverID:          cloudflare.AutoDefenseApproverID,
		Store:                  st,
		Ledger:                 ledger,
		DefaultTTL:             defTTL,
		MaxTTL:                 maxTTL,
		ApprovalTTL:            approvalTTL,
		Actor:                  firstNonEmpty(opts.Actor, cloudflare.AutoDefenseApproverID),
		Clock:                  g.nowUTC,
		OnWAFApplied: func(rule cloudflare.WAFAppliedRule) {
			_ = appendWAFRuleRecord(cfg, rule)
		},
		OnWAFRevoked: func(ruleID string) {
			_ = removeWAFRuleRecords(cfg, ruleID)
		},
		WAFApprovers: opts.WAFApprovers,
		RecheckWAF:   opts.RecheckWAF,
	})
	if err != nil {
		return fail(err)
	}

	return &HotDeployRuntime{
		Controller:     ctrl,
		Enforcer:       enforcer,
		CloudflareGate: cfGate,
		LocalWAF:       localWAF,
		ownedStore:     ownedStore,
	}, nil
}

func buildDefaultHostChannel(cfg *core.Config, vault *security.Vault, clock func() time.Time) containment.HostChannel {
	sshCh := target.NewEnforceSSHChannel(cfg.Targets, vault)
	sshCh.Clock = clock
	// The name that `kyuu defend /` gives this machine, and those in kyuu.yaml. Another file system is not this machine.
	localIDs := []string{thisMachine()}
	for _, t := range cfg.Targets {
		if t.Type == core.TargetTypeLocal && isHere(t.LocalRoot) {
			localIDs = append(localIDs, t.ID)
		}
	}
	// Not loadEnforceScript: it also looks into the current directory, and this script runs as root.
	embedded, err := readEmbeddedFiles()
	if err != nil {
		return sshCh
	}
	localCh := containment.NewLocalHostChannel(containment.LocalHostChannelConfig{
		TargetIDs: localIDs, Script: string(embedded["scripts/"+enforceScriptName]), Clock: clock,
	})
	return &containment.MultiHostChannel{Channels: []containment.HostChannel{sshCh, localCh}}
}
