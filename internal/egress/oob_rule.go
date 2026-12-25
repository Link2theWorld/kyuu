package egress

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// RuleOOBServiceEndpointID flags egress to out-of-band capture services: request bins, OAST domains,
// quick tunnels and DNS logs.
const RuleOOBServiceEndpointID = "egress.oob_service_endpoint"

const (
	maxOOBEvidenceItems = 10
	// Bounds per target and service; DNS callback traffic can produce many distinct hostnames.
	maxOOBTrackedHosts = 4096
	maxOOBShownHosts   = 64
	maxOOBWorkloads    = 64
)

// OOBServiceEndpointRule (`egress.oob_service_endpoint`) flags targets whose connection, DNS or proxy logs
// show traffic to the oob_capture_service list. Findings are grouped per target and service. Hostnames
// are reduced to the list domain plus at most one label, because DNS callback labels can carry data.
type OOBServiceEndpointRule struct {
	matcher *OOBMatcher
}

// NewOOBServiceEndpointRule creates the `egress.oob_service_endpoint` Rule plugin with the list extras
// and exemptions of opts.
func NewOOBServiceEndpointRule(opts RuleOptions) (*OOBServiceEndpointRule, error) {
	m, err := oobMatcherFor(opts)
	if err != nil {
		return nil, err
	}
	return &OOBServiceEndpointRule{matcher: m}, nil
}

func (r *OOBServiceEndpointRule) ID() string     { return RuleOOBServiceEndpointID }
func (r *OOBServiceEndpointRule) Module() string { return ModuleName }

type oobGroup struct {
	targetID    string
	service     OOBService
	matched     map[string]bool
	hosts       map[string]bool // distinct hosts, counted only
	hostsCapped bool
	multiLabel  map[string]bool // hosts with more than one label left of the list domain
	shown       map[string]bool // reduced hostnames safe to show
	workloads   map[string]bool
	sources     map[string]bool
	ports       map[int]bool
	connections int
	firstSeen   time.Time
	lastSeen    time.Time
}

func newOOBGroup(targetID string, svc OOBService) *oobGroup {
	return &oobGroup{
		targetID:   targetID,
		service:    svc,
		matched:    make(map[string]bool),
		hosts:      make(map[string]bool),
		multiLabel: make(map[string]bool),
		shown:      make(map[string]bool),
		workloads:  make(map[string]bool),
		sources:    make(map[string]bool),
		ports:      make(map[int]bool),
	}
}

func (g *oobGroup) addHost(host string, svc OOBService) {
	if host == "" {
		return
	}
	g.matched[svc.Matched] = true
	if !g.hosts[host] {
		if len(g.hosts) >= maxOOBTrackedHosts {
			g.hostsCapped = true
			return
		}
		g.hosts[host] = true
	}
	domain := strings.TrimPrefix(svc.Matched, "*.")
	if host == domain {
		g.addShown(host)
		return
	}
	labels := strings.Split(strings.TrimSuffix(host, "."+domain), ".")
	deeper := len(labels) > 1
	if deeper {
		g.multiLabel[host] = true
	}
	// Request bin and tunnel labels name the bin or tunnel. OAST and DNS log labels carry callback data.
	if svc.Kind == OOBKindRequestBin || svc.Kind == OOBKindQuickTunnel {
		shown := labels[len(labels)-1] + "." + domain
		if deeper {
			shown = "*." + shown
		}
		g.addShown(shown)
	}
}

func (g *oobGroup) addShown(host string) {
	if len(g.shown) < maxOOBShownHosts {
		g.shown[host] = true
	}
}

func (g *oobGroup) addWorkload(name string) {
	name = core.SanitizeUntrustedText(strings.TrimSpace(name), 64)
	if name != "" && len(g.workloads) < maxOOBWorkloads {
		g.workloads[name] = true
	}
}

func (g *oobGroup) seen(first, last time.Time) {
	if !first.IsZero() && (g.firstSeen.IsZero() || first.Before(g.firstSeen)) {
		g.firstSeen = first.UTC()
	}
	if last.IsZero() {
		last = first
	}
	if !last.IsZero() && last.After(g.lastSeen) {
		g.lastSeen = last.UTC()
	}
}

func (r *OOBServiceEndpointRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	connFacts := eval.FactsOfKind(FactEgressConnection)
	dnsFacts := eval.FactsOfKind(FactEgressDNS)
	if len(connFacts) == 0 && len(dnsFacts) == 0 {
		return nil, nil
	}

	groups := make(map[string]*oobGroup)
	group := func(targetID string, svc OOBService) *oobGroup {
		key := targetID + "\x00" + svc.Name
		g, ok := groups[key]
		if !ok {
			g = newOOBGroup(targetID, svc)
			groups[key] = g
		}
		return g
	}

	for _, rec := range RecordsFromFacts(connFacts) {
		candidates := []string{rec.Domain}
		for _, ep := range rec.ObservedEndpoints {
			if slash := strings.IndexByte(ep, '/'); slash >= 0 {
				ep = ep[:slash]
			}
			candidates = append(candidates, ep)
		}
		var touched []*oobGroup
		for _, cand := range candidates {
			svc, ok := r.matcher.Lookup(cand)
			if !ok {
				continue
			}
			g := group(rec.TargetID, svc)
			g.addHost(normalizeOOBHost(cand), svc)
			if !containsGroup(touched, g) {
				touched = append(touched, g)
			}
		}
		for _, g := range touched {
			g.connections += rec.ConnectionCount
			if rec.Port > 0 {
				g.ports[rec.Port] = true
			}
			g.addWorkload(firstNonEmptyString(rec.Container, rec.Process))
			for _, s := range rec.Sources {
				if s = core.SanitizeUntrustedText(strings.TrimSpace(s), 32); s != "" && len(g.sources) < maxOOBEvidenceItems {
					g.sources[s] = true
				}
			}
			if len(rec.Sources) == 0 {
				g.sources["connection"] = true
			}
			g.seen(rec.FirstSeen, rec.LastSeen)
		}
	}
	for _, f := range dnsFacts {
		dom := strVal(f.Data["domain"])
		svc, ok := r.matcher.Lookup(dom)
		if !ok {
			continue
		}
		g := group(f.TargetID, svc)
		g.addHost(normalizeOOBHost(dom), svc)
		g.sources["dns"] = true
		for _, c := range strSlice(f.Data["containers"]) {
			g.addWorkload(c)
		}
		first, _ := time.Parse(time.RFC3339, strVal(f.Data["first_seen"]))
		last, _ := time.Parse(time.RFC3339, strVal(f.Data["last_seen"]))
		g.seen(first, last)
	}
	if len(groups) == 0 {
		return nil, nil
	}

	nonCore := explicitNonCoreTargets(eval)
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	findings := make([]core.Finding, 0, len(keys))
	for _, key := range keys {
		findings = append(findings, r.buildFinding(groups[key], nonCore[groups[key].targetID], eval.Now))
	}
	return core.RankFindings(findings), nil
}

func (r *OOBServiceEndpointRule) buildFinding(g *oobGroup, nonCore bool, now time.Time) core.Finding {
	matched := sortedKeys(g.matched)
	plain := make([]string, 0, len(matched))
	for _, m := range matched {
		plain = append(plain, strings.TrimPrefix(m, "*."))
	}
	kindLabel := oobKindLabel(g.service.Kind)
	subject := plain[0]
	if len(plain) > 1 {
		subject = fmt.Sprintf("%s (%d domains)", g.service.Name, len(plain))
	}
	title := fmt.Sprintf("Outbound traffic to %s %s", kindLabel, subject)
	if len(title) > 72 {
		title = strings.TrimSpace(title[:72])
	}

	workloads := capStrings(sortedKeys(g.workloads), maxOOBEvidenceItems)
	workloadLabel := "Host " + g.targetID
	switch {
	case len(g.workloads) == 1:
		workloadLabel = workloads[0]
	case len(g.workloads) > 1:
		workloadLabel = fmt.Sprintf("%d workloads", len(g.workloads))
	}
	ports := make([]int, 0, len(g.ports))
	for p := range g.ports {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	if len(ports) > maxOOBEvidenceItems {
		ports = ports[:maxOOBEvidenceItems]
	}
	sources := sortedKeys(g.sources)
	reachSources := []string{"egress_connections"}
	if g.sources["dns"] {
		reachSources = append(reachSources, "egress_dns")
	}

	sev := core.RiskHigh
	if nonCore {
		sev = core.RiskMedium
	}

	ev := map[string]any{
		"host":              g.targetID,
		"category":          OOBCategory,
		"service":           g.service.Name,
		"kind":              g.service.Kind,
		"matched_domains":   matched,
		"host_count":        len(g.hosts),
		"multi_label_hosts": len(g.multiLabel),
		"workloads":         workloads,
		"sources":           sources,
		"connection_count":  g.connections,
		"list_version":      r.matcher.Version(),
	}
	if shown := capStrings(sortedKeys(g.shown), maxOOBEvidenceItems); len(shown) > 0 {
		ev["observed_hosts"] = shown
	}
	if g.hostsCapped {
		ev["host_count_capped"] = true
	}
	if nonCore {
		ev["non_core_host"] = true
	}
	if len(ports) > 0 {
		ev["ports"] = ports
	}
	if !g.firstSeen.IsZero() {
		ev["first_seen"] = g.firstSeen.Format(time.RFC3339)
		ev["last_seen"] = g.lastSeen.Format(time.RFC3339)
	}

	joined := strings.Join(plain, ", ")
	verb := "resolved"
	if g.connections > 0 {
		verb = "connected to"
	}
	f := core.Finding{
		RuleID:   RuleOOBServiceEndpointID,
		Module:   ModuleName,
		Title:    title,
		Severity: sev,
		Impact:   core.ImpactDataExposure,
		Asset: core.Asset{
			Type:  "host",
			ID:    fmt.Sprintf("%s:oob:%s", g.targetID, oobSlug(g.service.Name)),
			Name:  g.targetID,
			Host:  g.targetID,
			Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:   core.ReachInternalOnly,
			Sources: reachSources,
			Detail:  fmt.Sprintf("%s -> %s", workloadLabel, joined),
		},
		AttackPath: []string{
			fmt.Sprintf("%s %s %d host(s) under %s", workloadLabel, verb, len(g.hosts), joined),
			fmt.Sprintf("%s is listed in %s %s (%s)", g.service.Name, OOBCategory, r.matcher.Version(), kindLabel),
		},
		Remediation: core.RemediationPlan{TemplateID: remediation.TemplateBlockOutbound},
		Explanation: fmt.Sprintf("%s on %s %s %s (%s, %s).", workloadLabel, g.targetID, verb, joined, g.service.Name, kindLabel),
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(fmt.Sprintf("%s:%s", g.targetID, g.service.Name))
	return f
}

func oobKindLabel(kind string) string {
	switch kind {
	case OOBKindRequestBin:
		return "request bin"
	case OOBKindOAST:
		return "OAST domain"
	case OOBKindQuickTunnel:
		return "quick tunnel"
	case OOBKindDNSLog:
		return "DNS log service"
	default:
		return "capture service"
	}
}

func oobSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// explicitNonCoreTargets returns targets marked non-core, ephemeral or sandbox by host or policy facts.
func explicitNonCoreTargets(eval core.EvalContext) map[string]bool {
	out := make(map[string]bool)
	for _, kind := range []string{collectors.FactHostMeta, FactEgressPolicy} {
		for _, f := range eval.FactsOfKind(kind) {
			if isCore, ok := boolVal(f.Data["is_core_host"]); ok && !isCore {
				out[f.TargetID] = true
			}
			role := strings.ToLower(strings.TrimSpace(strVal(f.Data["role"])))
			if role == "ephemeral" || role == "sandbox" || role == "non_core" {
				out[f.TargetID] = true
			}
		}
	}
	return out
}

func containsGroup(list []*oobGroup, g *oobGroup) bool {
	for _, item := range list {
		if item == g {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func capStrings(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}
