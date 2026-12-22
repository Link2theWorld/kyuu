package egress

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Rule and template IDs for tunnel tools and model API traffic in the read-only audit.
const (
	RuleTunnelToolID         = "egress.tunnel_tool"
	RuleModelAPIConnectionID = "egress.model_api_connection"

	TemplateReviewTunnelToolID = "EGRESS-03/review-tunnel-or-remote-control-tool"
	TemplateReviewModelAPIID   = "EGRESS-04/review-model-api-connection"

	// factForensicProcess marks targets with a forensic process list. The forensics rules cover the same
	// tools there with process context, so the audit rules leave those targets to them.
	factForensicProcess = "forensics.process"
)

func forensicTargets(eval core.EvalContext) map[string]bool {
	out := make(map[string]bool)
	for _, f := range eval.FactsOfKind(factForensicProcess) {
		out[f.TargetID] = true
	}
	return out
}

func approvedProgram(name, path string, approved []string) bool {
	return isMatchedCI(name, approved) || isMatchedCI(ToolProgramName(name), approved) ||
		isMatchedCI(path, approved) || isMatchedCI(ToolProgramName(path), approved)
}

// ---------------------------------------------------------------------------
// egress.tunnel_tool
// ---------------------------------------------------------------------------

// TunnelToolRule (`egress.tunnel_tool`) flags tunnel and remote-control tools that audit facts show as a
// listening process, a connecting process, a Windows service or a Windows scheduled task.
type TunnelToolRule struct {
	approved []string
}

// NewTunnelToolRule creates the `egress.tunnel_tool` Rule plugin.
func NewTunnelToolRule(opts RuleOptions) *TunnelToolRule {
	return &TunnelToolRule{approved: normalizeRuleOptions(opts).ApprovedPersistentProcesses}
}

func (r *TunnelToolRule) ID() string     { return RuleTunnelToolID }
func (r *TunnelToolRule) Module() string { return ModuleName }

type toolGroup struct {
	targetID string
	tool     TunnelTool
	by       map[string]bool
	seen     map[string]bool // "listening on 7000/tcp", "service frps"
	context  map[string]bool
	location string
}

// windowsToolContext lists places that a Windows service or task does not normally run from.
func windowsToolContext(path string) []string {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	var out []string
	for _, c := range []struct{ part, label string }{
		{`\temp\`, "runs from a temporary directory"},
		{`\users\public\`, "runs from the public user directory"},
		{`\inetpub\`, "runs from a web root"},
		{`\appdata\`, "runs from a user profile"},
	} {
		if strings.Contains(p, c.part) {
			out = append(out, c.label)
		}
	}
	return out
}

func (r *TunnelToolRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	forensic := forensicTargets(eval)
	groups := make(map[string]*toolGroup)
	note := func(targetID string, obs ToolObservation, seen string, location string, contexts []string) {
		if forensic[targetID] {
			return
		}
		m, ok := MatchTunnelTool(obs)
		if !ok || (approvedProgram(obs.Process, obs.Path, r.approved) && len(contexts) == 0) {
			return
		}
		key := targetID + "\x00" + m.Tool.Name
		g := groups[key]
		if g == nil {
			g = &toolGroup{targetID: targetID, tool: m.Tool, by: map[string]bool{}, seen: map[string]bool{}, context: map[string]bool{}}
			groups[key] = g
		}
		for _, b := range m.By {
			g.by[b] = true
		}
		if m.Renamed {
			g.context["program renamed"] = true
		}
		for _, c := range contexts {
			g.context[c] = true
		}
		if len(g.seen) < maxOOBEvidenceItems {
			g.seen[core.SanitizeUntrustedText(seen, 160)] = true
		}
		if g.location == "" {
			g.location = core.SanitizeUntrustedText(location, 256)
		}
	}

	for _, f := range eval.FactsOfKind(collectors.FactHostSocket) {
		proc := strVal(f.Data["process"])
		note(f.TargetID, ToolObservation{Process: proc},
			fmt.Sprintf("%s listens on %s port %d", proc, strVal(f.Data["bind_address"]), intVal(f.Data["port"])), proc, nil)
	}
	for _, rec := range RecordsFromFacts(eval.FactsOfKind(FactEgressConnection)) {
		if rec.Process == "" {
			continue
		}
		note(rec.TargetID, ToolObservation{Process: rec.Process},
			fmt.Sprintf("%s connected to %s port %d", rec.Process, firstNonEmptyString(rec.Domain, rec.IP), rec.Port), rec.Process, nil)
	}
	for _, f := range eval.FactsOfKind(collectors.FactWindowsService) {
		bin := strVal(f.Data["binary_path"])
		note(f.TargetID, ToolObservation{Path: bin, Args: windowsArgs(strVal(f.Data["command_line"]))},
			"service "+strVal(f.Data["name"])+" ("+strVal(f.Data["state"])+")", bin, windowsToolContext(bin))
	}
	for _, f := range eval.FactsOfKind(collectors.FactWindowsScheduledTask) {
		for _, a := range sliceOfMaps(f.Data["actions"]) {
			bin := firstNonEmptyString(strVal(a["binary_path"]), strVal(a["execute"]))
			note(f.TargetID, ToolObservation{Path: bin, Args: windowsArgs(bin + " " + strVal(a["arguments"]))},
				"scheduled task "+strVal(f.Data["task_name"]), bin, windowsToolContext(bin))
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var findings []core.Finding
	for _, k := range keys {
		g := groups[k]
		sev := core.RiskMedium
		if !g.tool.DualUse || len(g.context) > 0 {
			sev = core.RiskHigh
		}
		mitre, kind := "T1572", "Tunnel tool"
		if g.tool.Class == ToolClassRemoteControl {
			mitre, kind = "T1219", "Remote-control tool"
		}
		seen, contexts := sortedKeys(g.seen), sortedKeys(g.context)
		explanation := fmt.Sprintf("%s (%s) on %s: %s. It is not in egress.approved_persistent_processes.",
			g.tool.Display, g.tool.Source, g.targetID, strings.Join(seen, "; "))
		if len(contexts) > 0 {
			explanation += " Context: " + strings.Join(contexts, "; ") + "."
		}
		findings = append(findings, hostToolFinding(eval.Now, hostToolSpec{
			ruleID: RuleTunnelToolID, title: fmt.Sprintf("%s not declared: %s", kind, g.tool.Display), severity: sev,
			impact: core.ImpactServiceCompromise, targetID: g.targetID, assetKey: "tool:" + g.tool.Name, location: g.location,
			reach: core.ReachUnknown, sources: []string{"audit_facts"}, attackPath: append(seen, contexts...), template: TemplateReviewTunnelToolID,
			params:      map[string]string{"target": g.targetID, "tool": g.tool.Name},
			notes:       "Ask the owner of the host whether the tool is in use. If it is, add the program to egress.approved_persistent_processes. If not, run kyuu forensics capture on a Linux target before removing it.",
			explanation: explanation,
			evidence: map[string]any{
				"host": g.targetID, "tool": g.tool.Name, "tool_class": g.tool.Class, "dual_use": g.tool.DualUse,
				"matched_by": sortedKeys(g.by), "observed": seen, "context": contexts,
				"list_version": TunnelToolListVersion(), "mitre_techniques": []string{mitre},
			},
			seed: g.targetID + ":" + g.tool.Name,
		}))
	}
	return findings, nil
}

// windowsArgs replaces a quoted program path, which can hold spaces, with its file name so that the
// argument patterns see one word.
func windowsArgs(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	program, rest := "", ""
	if strings.HasPrefix(cmd, `"`) {
		program, rest, _ = strings.Cut(cmd[1:], `"`)
	} else if i := strings.Index(strings.ToLower(cmd), ".exe"); i >= 0 {
		program, rest = cmd[:i+4], cmd[i+4:]
	} else {
		return cmd
	}
	if i := strings.LastIndexAny(program, `/\`); i >= 0 {
		program = program[i+1:]
	}
	return strings.ReplaceAll(program, " ", "_") + " " + strings.TrimSpace(rest)
}

// ---------------------------------------------------------------------------
// egress.model_api_connection
// ---------------------------------------------------------------------------

// ModelAPIConnectionRule (`egress.model_api_connection`) flags connections to hosted model APIs on
// targets with no known AI workload. It needs the destination name from DNS, proxy or connection
// logs, or an address in a range that the provider publishes.
type ModelAPIConnectionRule struct {
	matcher *ModelAPIMatcher
	opts    RuleOptions
}

// NewModelAPIConnectionRule creates the `egress.model_api_connection` Rule plugin.
func NewModelAPIConnectionRule(opts RuleOptions) (*ModelAPIConnectionRule, error) {
	m, err := DefaultModelAPIMatcher()
	if err != nil {
		return nil, err
	}
	return &ModelAPIConnectionRule{matcher: m, opts: normalizeRuleOptions(opts)}, nil
}

func (r *ModelAPIConnectionRule) ID() string     { return RuleModelAPIConnectionID }
func (r *ModelAPIConnectionRule) Module() string { return ModuleName }

// applicationRuntimes run web applications. A model API call from one of them is usually a feature of
// the application.
var applicationRuntimes = map[string]bool{
	"node": true, "python": true, "python3": true, "php-fpm": true, "php": true, "java": true, "ruby": true,
	"gunicorn": true, "uvicorn": true, "puma": true, "dotnet": true, "apache2": true, "httpd": true, "nginx": true,
}

type modelAPIGroup struct {
	targetID, who, host, basis string
	provider                   ModelAPI
	container                  bool
	tool                       string
	runtime                    bool
	count                      int
	ports                      map[int]bool
	first, last                time.Time
}

func (r *ModelAPIConnectionRule) Evaluate(ctx context.Context, eval core.EvalContext) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	facts := eval.FactsOfKind(FactEgressConnection)
	if len(facts) == 0 {
		return nil, nil
	}
	forensic, aiTargets := forensicTargets(eval), aiWorkloadTargets(eval)
	groups := make(map[string]*modelAPIGroup)
	for _, rec := range RecordsFromFacts(facts) {
		if forensic[rec.TargetID] {
			continue
		}
		api, host, basis, ok := r.destination(rec)
		if !ok || isApprovedIPOrEndpoint(rec.IP, host, rec.Port, r.opts.ApprovedEndpoints) || matchesDomainList(host, r.opts.ApprovedPersistentDomains) {
			continue
		}
		tool := ""
		if m, ok := MatchTunnelTool(ToolObservation{Process: rec.Process}); ok && rec.Process != "" {
			tool = m.Tool.Display
		}
		if tool == "" {
			if aiTargets[rec.TargetID] || approvedProgram(rec.Process, "", r.opts.ApprovedPersistentProcesses) ||
				(rec.Container != "" && isInfraContainer(rec.Container, r.opts.InfraContainers)) {
				continue
			}
			if _, known := core.AIServiceForProcess(rec.Process, 0); known && rec.Process != "" {
				continue
			}
		}
		who := core.SanitizeUntrustedText(firstNonEmptyString(rec.Container, rec.Process, "Unknown"), 64)
		key := rec.TargetID + "\x00" + who + "\x00" + host
		g := groups[key]
		if g == nil {
			g = &modelAPIGroup{targetID: rec.TargetID, who: who, host: host, basis: basis, provider: api,
				container: rec.Container != "", tool: tool, runtime: applicationRuntimes[ToolProgramName(rec.Process)], ports: map[int]bool{}}
			groups[key] = g
		}
		g.count += rec.ConnectionCount
		if rec.Port > 0 && len(g.ports) < maxOOBEvidenceItems {
			g.ports[rec.Port] = true
		}
		if !rec.FirstSeen.IsZero() && (g.first.IsZero() || rec.FirstSeen.Before(g.first)) {
			g.first = rec.FirstSeen.UTC()
		}
		if rec.LastSeen.After(g.last) {
			g.last = rec.LastSeen.UTC()
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var findings []core.Finding
	for _, k := range keys {
		g := groups[k]
		sev := core.RiskMedium
		switch {
		case g.tool != "":
			sev = core.RiskHigh
		case g.container, g.runtime:
			sev = core.RiskLow
		}
		ports := make([]int, 0, len(g.ports))
		for p := range g.ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		ev := map[string]any{
			"host": g.targetID, "category": ModelAPICategory, "workload": g.who, "destination_host": g.host,
			"provider": g.provider.Name, "name_source": g.basis, "connection_count": g.count, "ports": ports,
			"list_version": r.matcher.Version(), "mitre_techniques": []string{"T1071.001"},
		}
		if g.tool != "" {
			ev["tool"] = g.tool
		}
		if !g.first.IsZero() {
			ev["first_seen"], ev["last_seen"] = g.first.Format(time.RFC3339), g.last.Format(time.RFC3339)
		}
		findings = append(findings, hostToolFinding(eval.Now, hostToolSpec{
			ruleID: RuleModelAPIConnectionID, title: fmt.Sprintf("Model API connection by %s to %s", g.who, g.host), severity: sev,
			impact: core.ImpactDataExposure, targetID: g.targetID, assetKey: "model-api:" + g.who + ":" + g.host, location: g.who,
			reach: core.ReachInternalOnly, sources: []string{"egress_connections"},
			attackPath: []string{fmt.Sprintf("%s -> %s (%s)", g.who, g.host, g.provider.Name)},
			template:   TemplateReviewModelAPIID, params: map[string]string{"target": g.targetID, "destination": g.host},
			notes: "Ask the owner of the host which application uses this API. If it is expected, add the destination to egress.approved_endpoints.",
			explanation: fmt.Sprintf("%s on %s has %d connection(s) to %s (%s). The target has no known AI workload. Destination name from: %s.",
				g.who, g.targetID, g.count, g.host, g.provider.Name, g.basis),
			evidence: ev, seed: k,
		}))
	}
	return findings, nil
}

func (r *ModelAPIConnectionRule) destination(rec DestinationRecord) (ModelAPI, string, string, bool) {
	candidates := []string{rec.Domain}
	for _, ep := range rec.ObservedEndpoints {
		host, _, _ := strings.Cut(ep, "/")
		candidates = append(candidates, host)
	}
	for _, c := range candidates {
		if api, ok := r.matcher.Lookup(c); ok {
			return api, normalizeOOBHost(c), "connection_log", true
		}
	}
	if api, ok := r.matcher.LookupAddr(rec.IP); ok {
		host := api.Name
		if len(api.Domains) > 0 {
			host = api.Domains[0]
		}
		return api, host, "published_address_range", true
	}
	return ModelAPI{}, "", "", false
}

// aiWorkloadTargets returns the targets where a listening process or a container is a known AI service.
func aiWorkloadTargets(eval core.EvalContext) map[string]bool {
	out := make(map[string]bool)
	for _, f := range eval.FactsOfKind(collectors.FactHostSocket) {
		if _, ok := core.AIServiceForProcess(strVal(f.Data["process"]), intVal(f.Data["port"])); ok && strVal(f.Data["process"]) != "" {
			out[f.TargetID] = true
		}
	}
	for _, f := range eval.FactsOfKind(collectors.FactContainerRuntime) {
		if _, ok := core.AIServiceForImage(strVal(f.Data["image"])); ok {
			out[f.TargetID] = true
		}
	}
	return out
}

type hostToolSpec struct {
	ruleID, title, targetID, assetKey, location string
	severity                                    core.RiskLevel
	impact                                      core.ImpactLevel
	reach                                       core.ReachabilityLevel
	sources, attackPath                         []string
	template                                    string
	params                                      map[string]string
	notes, explanation, seed                    string
	evidence                                    map[string]any
}

func hostToolFinding(now time.Time, s hostToolSpec) core.Finding {
	if len(s.title) > 72 {
		s.title = strings.TrimSpace(strings.ToValidUTF8(s.title[:72], ""))
	}
	f := core.Finding{
		RuleID: s.ruleID, Module: ModuleName, Title: s.title, Severity: s.severity, Impact: s.impact,
		Asset: core.Asset{
			Type: "host", ID: s.targetID + ":" + s.assetKey, Name: s.targetID, Host: s.targetID,
			Location: s.location, Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: s.reach, Sources: s.sources},
		AttackPath:   s.attackPath,
		Remediation:  core.RemediationPlan{TemplateID: s.template, Params: s.params, Notes: s.notes},
		Explanation:  s.explanation,
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
	f.SetEvidence(s.evidence)
	f.EnsureFingerprint(s.seed)
	return f
}
