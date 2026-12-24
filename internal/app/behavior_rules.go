package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	// Access logs are read once per wake to count other requests that a rule would match. The byte and file limits
	// keep that read short, and one day covers a normal daily traffic cycle.
	behaviorLogTailBytes = 4 * 1024 * 1024
	behaviorLogMaxFiles  = 4
	behaviorLogWindow    = 24 * time.Hour
	// behaviorMaxOtherAddresses bounds the address set kept while counting.
	behaviorMaxOtherAddresses = 4096
	// behaviorMaxReports bounds the proposals kept for the status endpoint, like lastReports.
	behaviorMaxReports = 64
	// behaviorHeldLookback bounds the closed actions searched for a rolled back or denied rule.
	behaviorHeldLookback = 256

	behaviorNotAssessed = "Not assessed"
	behaviorAssessed    = "assessed"
)

// Proposal states in addition to those of agents.WAFRuleResult.
const (
	behaviorStatusAlreadyActive = "already_active"
	behaviorStatusLimitReached  = "limit_reached"
	behaviorStatusHeld          = "held"
)

// BehaviorOtherMatches counts logged requests that a rule matches and that did not come from the evidence addresses.
type BehaviorOtherMatches struct {
	Status       string    `json:"status"` // assessed | Not assessed
	Requests     int       `json:"requests"`
	Addresses    int       `json:"addresses"`
	RequestsRead int       `json:"requests_read"`
	Since        time.Time `json:"since,omitzero"`
}

// BehaviorRuleProposal is what a person sees before approving a behavior rule.
type BehaviorRuleProposal struct {
	Kind         string               `json:"kind"`
	Expression   string               `json:"expression,omitempty"`
	Action       string               `json:"action"`
	TTL          string               `json:"ttl"`
	Status       string               `json:"status"`
	Reason       string               `json:"reason,omitempty"`
	ActionID     string               `json:"action_id,omitempty"`
	RuleID       string               `json:"rule_id,omitempty"`
	ExpiresAt    *time.Time           `json:"expires_at,omitempty"`
	Refreshed    bool                 `json:"refreshed,omitempty"` // the lifetime of an active rule was extended
	Signals      []string             `json:"signals"`
	Events       int                  `json:"events"`
	EventIDs     []string             `json:"event_ids,omitempty"`
	Sources      int                  `json:"sources"`
	FirstSeen    time.Time            `json:"first_seen"`
	LastSeen     time.Time            `json:"last_seen"`
	OtherMatches BehaviorOtherMatches `json:"other_matches"`
	Notes        []string             `json:"notes,omitempty"`
}

// BehaviorRuleReport lists the behavior rules proposed for one evidence bundle.
type BehaviorRuleReport struct {
	BundleID string                 `json:"bundle_id"`
	Rules    []BehaviorRuleProposal `json:"rules"`
	Skipped  []string               `json:"skipped,omitempty"`
}

// anomalyEventFromPayload converts a webhook payload and copies the optional JA4 and ASN after strict validation.
func anomalyEventFromPayload(p anomaly.WebhookAnomalyPayload, hmacVerified bool, now time.Time) (anomaly.AnomalyEvent, error) {
	ev, err := anomaly.FromWebhookPayload(p, hmacVerified, now)
	if err != nil {
		return ev, err
	}
	if p.JA4 != "" {
		if !cloudflare.ValidJA4(p.JA4) {
			return anomaly.AnomalyEvent{}, fmt.Errorf("anomaly: invalid ja4 %q", core.SanitizeUntrustedText(p.JA4, 40))
		}
		ev.JA4 = p.JA4
	}
	if p.ASN != 0 {
		if !cloudflare.ValidASN(p.ASN) {
			return anomaly.AnomalyEvent{}, fmt.Errorf("anomaly: invalid asn %d", p.ASN)
		}
		ev.ASN = p.ASN
	}
	return ev, nil
}

// bundleSignedIn reports whether the evidence includes a successful sign-in, and over which protocol.
func bundleSignedIn(b anomaly.AnomalyEvidenceBundle) (web, ssh bool) {
	check := func(signals []string) {
		for _, s := range signals {
			web = web || s == "auth_success_after_failures"
			ssh = ssh || s == "ssh_auth_success_after_failures"
		}
	}
	check(b.Signals)
	for _, ev := range b.Events {
		check(ev.Signals)
	}
	return web, ssh
}

// signInHardeningSteps lists what a person has to do after an attacker signed in. Blocking an address leaves the
// session valid. The steps carry no commands and nothing runs them.
func signInHardeningSteps(b anomaly.AnomalyEvidenceBundle) []agents.HardeningStep {
	web, ssh := bundleSignedIn(b)
	var steps []agents.HardeningStep
	add := func(template, title string) {
		steps = append(steps, agents.HardeningStep{TemplateID: template, Title: title, Severity: core.RiskCritical})
	}
	if web {
		add("revoke_sessions_after_sign_in", "Revoke all sessions of the account that signed in after repeated failures, including refresh tokens and remembered devices. Blocking the address does not end the session.")
		add("rotate_credential_after_sign_in", "Rotate the password and API keys of that account, then review its changes since the sign-in.")
	}
	if ssh {
		add("revoke_ssh_sessions_after_sign_in", "End the SSH sessions of the account that signed in after repeated failures. Blocking the address does not end an open session.")
		add("rotate_ssh_credential_after_sign_in", "Rotate the SSH password or key of that account, then review authorized_keys, cron jobs and new users since the sign-in.")
	}
	return steps
}

func prependHardeningSteps(plan *agents.HardeningPlan, steps []agents.HardeningStep) {
	if len(steps) == 0 {
		return
	}
	plan.Steps = append(steps, plan.Steps...)
	for i := range plan.Steps {
		plan.Steps[i].Order = i + 1
	}
}

// applyBehaviorRules proposes behavior rules for a bundle and passes them through the same controller, mode, ledger,
// TTL and rollback path as every other WAF rule. It returns nil when cloudflare.waf.behavior_rules is off.
func (s *AutoDefenseService) applyBehaviorRules(ctx context.Context, bundle anomaly.AnomalyEvidenceBundle, report *agents.MissionReport) *BehaviorRuleReport {
	cfg := s.cfg.Cloudflare.WAF.BehaviorRules
	if !cfg.Enabled {
		return nil
	}
	out := &BehaviorRuleReport{BundleID: bundle.BundleID, Rules: []BehaviorRuleProposal{}}
	defer s.storeBehaviorReport(out)

	opts, maxActive, err := s.behaviorRuleOptions()
	if err != nil {
		out.Skipped = append(out.Skipped, err.Error())
		return out
	}
	if bundle.ZoneID != "" && bundle.ZoneID != opts.ZoneID {
		out.Skipped = append(out.Skipped, "the evidence names a zone other than cloudflare.waf.zone_id")
		return out
	}

	rules, skipped := cloudflare.BuildBehaviorRules(behaviorEvents(bundle), opts)
	out.Skipped = append(out.Skipped, skipped...)
	if len(rules) == 0 {
		return out
	}
	others := s.countOtherBehaviorMatches(bundle, rules)

	// Two wakes can run at the same time. Listing and deploying under one lock keeps them from adding the same rule.
	s.behaviorMu.Lock()
	defer s.behaviorMu.Unlock()
	for i, rule := range rules {
		p := s.deployBehaviorRule(ctx, bundle, rule, others[i], maxActive, report)
		out.Rules = append(out.Rules, p)
		if s.out != nil {
			s.out(strings.TrimRight(renderBehaviorProposal(p), "\n"))
		}
	}
	return out
}

func (s *AutoDefenseService) behaviorRuleOptions() (cloudflare.BehaviorRuleOptions, int, error) {
	return behaviorRuleOptions(s.cfg, s.policy)
}

// behaviorRuleOptions reads the limits, the action and the trusted addresses of behavior rules from cfg.
func behaviorRuleOptions(cfg *core.Config, policy anomaly.WakePolicy) (cloudflare.BehaviorRuleOptions, int, error) {
	rules := cfg.Cloudflare.WAF.BehaviorRules
	matchOn, err := rules.EffectiveMatchOn()
	if err != nil {
		return cloudflare.BehaviorRuleOptions{}, 0, err
	}
	action, err := rules.EffectiveAction()
	if err != nil {
		return cloudflare.BehaviorRuleOptions{}, 0, err
	}
	maxActive, err := rules.EffectiveMaxActive()
	if err != nil {
		return cloudflare.BehaviorRuleOptions{}, 0, err
	}
	ttl := policy.DefaultTTL
	if strings.TrimSpace(rules.TTL) != "" {
		if ttl, err = rules.EffectiveTTL(cfg.AutoDefense); err != nil {
			return cloudflare.BehaviorRuleOptions{}, 0, err
		}
	}
	trusted, err := cfg.TrustedCIDRs()
	if err != nil {
		return cloudflare.BehaviorRuleOptions{}, 0, err
	}
	return cloudflare.BehaviorRuleOptions{
		MatchOn:      matchOn,
		Action:       cloudflare.WAFAction(action),
		TTL:          ttl,
		ZoneID:       strings.TrimSpace(cfg.Cloudflare.WAF.ZoneID),
		TrustedCIDRs: trusted,
	}, maxActive, nil
}

func behaviorEvents(bundle anomaly.AnomalyEvidenceBundle) []cloudflare.BehaviorEvent {
	out := make([]cloudflare.BehaviorEvent, 0, len(bundle.Events))
	for _, ev := range bundle.Events {
		names := append([]string(nil), ev.ProxyBypassHeaders...)
		for name := range ev.Headers {
			names = append(names, name)
		}
		out = append(out, cloudflare.BehaviorEvent{
			ID: ev.ID, ObservedAt: ev.ObservedAt, SourceIP: ev.SourceIP, SourceCIDR: ev.SourceCIDR,
			Hostname: ev.Hostname, Path: ev.Path, UserAgent: ev.UserAgent, HeaderNames: names,
			Signals: ev.Signals, JA4: ev.JA4, ASN: ev.ASN,
		})
	}
	return out
}

func (s *AutoDefenseService) deployBehaviorRule(
	ctx context.Context,
	bundle anomaly.AnomalyEvidenceBundle,
	rule cloudflare.BehaviorRule,
	others BehaviorOtherMatches,
	maxActive int,
	report *agents.MissionReport,
) BehaviorRuleProposal {
	p := BehaviorRuleProposal{
		Kind: rule.Kind, Action: string(rule.Spec.Action), TTL: rule.Spec.TTL.String(),
		Signals: rule.Signals, Events: rule.Events, EventIDs: rule.EventIDs, Sources: rule.Sources,
		FirstSeen: rule.FirstSeen, LastSeen: rule.LastSeen, OtherMatches: others, Notes: rule.Notes,
	}
	preview, err := s.hotDeployCtrl.PreviewWAFRule(rule.Spec)
	if err != nil {
		p.Status, p.Reason = "rejected", core.SanitizeUntrustedText(err.Error(), 240)
		return p
	}
	p.Expression, p.TTL = preview.Expression, preview.TTL

	now := s.g.nowUTC()
	spec := rule.Spec
	open, err := s.openBehaviorRules(ctx, now)
	if err != nil {
		p.Status, p.Reason = "failed", core.SanitizeUntrustedText(err.Error(), 240)
		return p
	}
	asks := ""
	if s.policy.Mode == core.AutoDefenseModeAuto {
		if web, ssh := bundleSignedIn(bundle); web || ssh {
			asks = "the evidence includes a successful sign-in"
		} else if bundle.AskFirst {
			asks = "the source only touched decoys on the outside"
		}
	}
	var refresh, waiting *openBehaviorRule
	for i := range open {
		o := &open[i]
		if !cloudflare.CoversBehavior(o.spec, spec) {
			continue
		}
		if o.rec.Status == core.EnforcementPending {
			if s.policy.Mode == core.AutoDefenseModeAuto && asks == "" {
				waiting = o // DeployWAFRule carries it out when it is the same rule
				continue
			}
			p.Status, p.ActionID, p.ExpiresAt = "pending_approval", o.rec.ID, o.rec.ExpiresAt
			p.Reason = "an equal rule already waits for approval"
			return p
		}
		if o.rec.Status == core.EnforcementApplying {
			p.Status, p.ActionID = "pending_approval", o.rec.ID
			p.Reason = "an equal rule was approved and its write is not confirmed yet"
			return p
		}
		if refresh == nil {
			refresh = o
		}
	}
	if refresh != nil {
		// Keep the active rule's conditions, which can be wider, and take the current exclusions and lifetime.
		if !cloudflare.CoversBehavior(spec, refresh.spec) {
			spec.Action = refresh.spec.Action
		}
		spec.Predicate.Behavior = refresh.spec.Predicate.Behavior
		spec.Predicate.Hostnames = refresh.spec.Predicate.Hostnames
		spec.RuleID = refresh.rec.Receipts["waf.rule_id"]
		if preview, err = s.hotDeployCtrl.PreviewWAFRule(spec); err != nil {
			p.Status, p.Reason = "rejected", core.SanitizeUntrustedText(err.Error(), 240)
			return p
		}
		p.Expression, p.Action, p.RuleID = preview.Expression, string(preview.Action), spec.RuleID
		unchanged := s.hotDeployCtrl.SameWAFRule(spec, refresh.rec)
		// Below half of the lifetime a refresh is due. Refreshing on every wake would only repeat the API write.
		if unchanged && refresh.rec.ExpiresAt != nil && refresh.rec.ExpiresAt.Sub(now)*2 > spec.TTL {
			p.Status, p.ActionID, p.ExpiresAt = behaviorStatusAlreadyActive, refresh.rec.ID, refresh.rec.ExpiresAt
			return p
		}
	} else if held, until := s.behaviorHeld(ctx, spec, now); held != "" {
		p.Status = behaviorStatusHeld
		p.Reason = fmt.Sprintf("%s was rolled back or denied; an overlapping rule is not deployed before %s", held, until.UTC().Format(time.RFC3339))
		return p
	} else if len(open) >= maxActive && (waiting == nil || !s.hotDeployCtrl.SameWAFRule(spec, waiting.rec)) {
		p.Status = behaviorStatusLimitReached
		p.Reason = fmt.Sprintf("%d behavior rule(s) active or pending; cloudflare.waf.behavior_rules.max_active is %d", len(open), maxActive)
		return p
	}

	spec.TargetID = s.resolveWakeTarget(ctx, bundle)
	spec.AnomalyID = bundle.BundleID
	spec.Actor = cloudflare.AutoDefenseApproverID
	req := containment.WAFRuleDeployRequest{Spec: spec}
	if asks != "" {
		req.ModeOverride = containment.ModeApproveOnly
		p.Notes = append(p.Notes, "waits for approval: "+asks)
	}
	res, err := s.hotDeployCtrl.DeployWAFRule(ctx, req)
	p.Status, p.ActionID, p.ExpiresAt = normalizeDefenseStatus(res.Status), res.ActionID, res.ExpiresAt
	p.RuleID, p.Expression = firstNonEmpty(res.RuleID, p.RuleID), firstNonEmpty(res.Expression, p.Expression)
	if err != nil || res.RefusalReason != "" {
		p.Reason = core.SanitizeUntrustedText(firstNonEmpty(res.RefusalReason, res.Error, errText(err)), 240)
	}
	if err == nil && res.Status == "applied" && refresh != nil {
		p.Refreshed = true
		// The earlier expiry of the old record would otherwise delete the refreshed rule.
		if serr := s.hotDeployCtrl.SupersedeWAFRecord(ctx, refresh.rec, res.ActionID); serr != nil {
			p.Notes = append(p.Notes, "the previous record was not closed: "+core.SanitizeUntrustedText(serr.Error(), 120))
		}
	}
	if serr := s.annotateBehaviorRecord(ctx, p); serr != nil {
		p.Notes = append(p.Notes, "evidence not stored with the action: "+core.SanitizeUntrustedText(serr.Error(), 120))
	}
	if report != nil {
		op := wafOperationLabel(res)
		if p.Refreshed {
			op = "update"
		}
		report.WAFActions = append(report.WAFActions, agents.WAFRuleResult{
			ActionID: res.ActionID, Backend: cloudflare.WAFBackendCloudflare, ZoneID: firstNonEmpty(res.ZoneID, spec.ZoneID),
			TargetID: spec.TargetID, RuleID: p.RuleID, Operation: op, Action: p.Action, Expression: p.Expression, Status: p.Status,
			DryRun: res.Status == "simulated" || res.Status == "drafted", Reason: firstNonEmpty(p.Reason, res.Summary),
			TTL: p.TTL, ExpiresAt: res.ExpiresAt, RollbackToken: res.RollbackToken, LedgerHash: res.LedgerHash,
			ReloadVerified: res.Reloaded || res.Validated, Warnings: append([]string(nil), res.GuardNotes...),
		})
	}
	return p
}

// behaviorHeld reports a rule that a person rolled back or denied and that overlaps spec. As with firewall actions,
// the same rule is not deployed again until max_ttl has passed.
func (s *AutoDefenseService) behaviorHeld(ctx context.Context, spec cloudflare.WAFRuleSpec, now time.Time) (id string, until time.Time) {
	for _, status := range []core.EnforcementStatus{core.EnforcementRolledBack, core.EnforcementRejected} {
		recs, err := s.hotDeployCtrl.ListActiveActions(ctx, string(status), behaviorHeldLookback)
		if err != nil {
			continue
		}
		for _, r := range recs {
			hold := r.UpdatedAt.Add(s.policy.MaxTTL)
			old, ok := behaviorSpecOf(r)
			if ok && now.Before(hold) && (cloudflare.CoversBehavior(old, spec) || cloudflare.CoversBehavior(spec, old)) {
				return r.ID, hold
			}
		}
	}
	return "", time.Time{}
}

func behaviorSpecOf(r core.EnforcementRecord) (cloudflare.WAFRuleSpec, bool) {
	var spec cloudflare.WAFRuleSpec
	if r.Kind != string(containment.ActionWAFRule) {
		return spec, false
	}
	if err := json.Unmarshal([]byte(r.Candidate), &spec); err != nil || spec.Predicate.Behavior == nil {
		return cloudflare.WAFRuleSpec{}, false
	}
	return spec, true
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

type openBehaviorRule struct {
	rec  core.EnforcementRecord
	spec cloudflare.WAFRuleSpec
}

// openBehaviorRules returns active, applying and unexpired pending behavior rules.
func (s *AutoDefenseService) openBehaviorRules(ctx context.Context, now time.Time) ([]openBehaviorRule, error) {
	var out []openBehaviorRule
	for _, status := range []string{"active", string(core.EnforcementApplying), "pending"} {
		recs, err := s.hotDeployCtrl.ListActiveActions(ctx, status, 0)
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if r.Status == core.EnforcementPending && r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
				continue
			}
			if spec, ok := behaviorSpecOf(r); ok {
				out = append(out, openBehaviorRule{rec: r, spec: spec})
			}
		}
	}
	return out, nil
}

// annotateBehaviorRecord stores the expression and evidence with the action, so that `kyuu enforce list --json`
// shows what a pending rule would match.
func (s *AutoDefenseService) annotateBehaviorRecord(ctx context.Context, p BehaviorRuleProposal) error {
	if s.st == nil || p.ActionID == "" || p.Status == "rejected" || p.Status == "failed" {
		return nil
	}
	rec, err := s.st.GetEnforcementRecord(ctx, p.ActionID)
	if err != nil {
		return err
	}
	prev := rec
	rec.Receipts = map[string]string{}
	for k, v := range prev.Receipts {
		rec.Receipts[k] = v
	}
	for k, v := range map[string]string{
		"behavior.kind":          p.Kind,
		"behavior.expression":    p.Expression,
		"behavior.action":        p.Action,
		"behavior.ttl":           p.TTL,
		"behavior.signals":       strings.Join(p.Signals, ","),
		"behavior.events":        strconv.Itoa(p.Events),
		"behavior.event_ids":     strings.Join(p.EventIDs, ","),
		"behavior.other_matches": renderOtherMatches(p.OtherMatches),
	} {
		rec.Receipts[k] = v
	}
	// A pending action can be approved or denied between the read and this write; that result has to stand.
	_, err = s.st.SwapEnforcementRecord(ctx, rec, prev)
	return err
}

// countOtherBehaviorMatches reads the configured access logs once and counts, per rule, matching requests from
// addresses outside the evidence.
func (s *AutoDefenseService) countOtherBehaviorMatches(bundle anomaly.AnomalyEvidenceBundle, rules []cloudflare.BehaviorRule) []BehaviorOtherMatches {
	out := make([]BehaviorOtherMatches, len(rules))
	addrs := make([]map[string]bool, len(rules))
	assessable := false
	for i, r := range rules {
		out[i].Status = behaviorNotAssessed
		addrs[i] = map[string]bool{}
		assessable = assessable || cloudflare.BehaviorAssessable(r.Spec)
	}
	if !assessable || len(s.behaviorLogs) == 0 {
		return out
	}

	evidence := map[string]bool{}
	var evidenceNets []netip.Prefix
	addEvidence := func(ip, cidr string) {
		if ip != "" {
			evidence[ip] = true
		}
		if p, err := core.ParseAddrOrPrefix(cidr); err == nil {
			evidenceNets = append(evidenceNets, p)
		}
	}
	for _, ip := range bundle.SourceIPs {
		addEvidence(ip, "")
	}
	for _, c := range bundle.SourceCIDRs {
		addEvidence("", c)
	}
	for _, ev := range bundle.Events {
		addEvidence(ev.SourceIP, ev.SourceCIDR)
	}
	inEvidence := func(ip string) bool {
		if evidence[ip] {
			return true
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		for _, p := range evidenceNets {
			if p.Contains(addr.Unmap()) {
				return true
			}
		}
		return false
	}

	now := s.g.nowUTC()
	since := now.Add(-behaviorLogWindow)
	read := 0
	requests := make([]int, len(rules))
	for i, path := range s.behaviorLogs {
		if i == behaviorLogMaxFiles {
			break
		}
		// An unreadable file leaves the count to the remaining files; without any request it stays Not assessed.
		_ = anomaly.ReadAccessLogTail(path, behaviorLogTailBytes, now, func(e anomaly.AccessLogSample) {
			if e.Timestamp.Before(since) {
				return
			}
			read++
			if inEvidence(e.SourceIP) {
				return
			}
			req := cloudflare.BehaviorRequest{SourceIP: e.SourceIP, Host: e.Host, Path: e.Path, UserAgent: e.UserAgent}
			for j, r := range rules {
				if cloudflare.MatchesBehaviorRequest(r.Spec, req) {
					requests[j]++
					if len(addrs[j]) < behaviorMaxOtherAddresses {
						addrs[j][e.SourceIP] = true
					}
				}
			}
		})
	}
	if read == 0 {
		return out
	}
	for i, r := range rules {
		if cloudflare.BehaviorAssessable(r.Spec) {
			out[i] = BehaviorOtherMatches{Status: behaviorAssessed, Requests: requests[i], Addresses: len(addrs[i]), RequestsRead: read, Since: since}
		}
	}
	return out
}

func (s *AutoDefenseService) storeBehaviorReport(r *BehaviorRuleReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.behaviorReports = append(s.behaviorReports, r)
	if n := len(s.behaviorReports) - behaviorMaxReports; n > 0 {
		s.behaviorReports = append([]*BehaviorRuleReport(nil), s.behaviorReports[n:]...)
	}
}

// recentBehaviorReports returns up to limit reports, newest first.
func (s *AutoDefenseService) recentBehaviorReports(limit int) []*BehaviorRuleReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*BehaviorRuleReport, 0, limit)
	for i := len(s.behaviorReports) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.behaviorReports[i])
	}
	return out
}

func (s *AutoDefenseService) behaviorReportForBundle(bundleID string) *BehaviorRuleReport {
	for _, r := range s.recentBehaviorReports(behaviorMaxReports) {
		if r.BundleID == bundleID {
			return r
		}
	}
	return nil
}

func renderOtherMatches(m BehaviorOtherMatches) string {
	if m.Status != behaviorAssessed {
		return behaviorNotAssessed
	}
	return fmt.Sprintf("%d request(s) from %d other address(es), in %d logged request(s) since %s",
		m.Requests, m.Addresses, m.RequestsRead, m.Since.UTC().Format(time.RFC3339))
}

func renderBehaviorProposal(p BehaviorRuleProposal) string {
	var b strings.Builder
	fmt.Fprintf(&b, " Behavior rule · %s · %s\n", p.Kind, p.Status)
	if p.Expression != "" {
		fmt.Fprintf(&b, "   Expression    %s\n", ui.SanitizeCopy(p.Expression))
	}
	fmt.Fprintf(&b, "   Action        %s\n", p.Action)
	fmt.Fprintf(&b, "   TTL           %s\n", p.TTL)
	fmt.Fprintf(&b, "   Evidence      %d event(s) from %d address(es), %s to %s\n", p.Events, p.Sources,
		p.FirstSeen.UTC().Format(time.RFC3339), p.LastSeen.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "   Signals       %s\n", strings.Join(p.Signals, ", "))
	if len(p.EventIDs) > 0 {
		fmt.Fprintf(&b, "   Event IDs     %s\n", strings.Join(p.EventIDs, ", "))
	}
	fmt.Fprintf(&b, "   Other matches %s\n", renderOtherMatches(p.OtherMatches))
	if p.ActionID != "" {
		line := p.ActionID
		if p.RuleID != "" {
			line += " · rule " + p.RuleID
		}
		if p.ExpiresAt != nil {
			line += " · expires " + p.ExpiresAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "   Action ID     %s\n", line)
	}
	if p.Reason != "" {
		fmt.Fprintf(&b, "   Reason        %s\n", ui.SanitizeCopy(p.Reason))
	}
	for _, n := range p.Notes {
		fmt.Fprintf(&b, "   Note          %s\n", ui.SanitizeCopy(n))
	}
	return b.String()
}

func renderBehaviorReport(r *BehaviorRuleReport) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range r.Rules {
		b.WriteString("\n")
		b.WriteString(renderBehaviorProposal(p))
	}
	if len(r.Rules) == 0 {
		b.WriteString("\n Behavior rule · none proposed\n")
	}
	for _, s := range r.Skipped {
		fmt.Fprintf(&b, "   Skipped       %s\n", ui.SanitizeCopy(s))
	}
	return b.String()
}
