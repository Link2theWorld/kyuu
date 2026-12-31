package forensics

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// DFIR rule IDs for traces that agentic attack tools leave on a host.
const (
	RuleWebrootScriptID        = "forensics.webroot_script_suspicious"
	RulePaymentPageScriptID    = "forensics.payment_page_script"
	RuleAgentProbeArtifactID   = "forensics.agent_probe_artifact"
	RuleDatabaseLogInWebrootID = "forensics.database_log_in_webroot"
	RuleTunnelToolID           = "forensics.tunnel_tool"
	RuleKernelThreadNameID     = "forensics.kernel_thread_name_on_program"
	RuleModelAPIConnectionID   = "forensics.model_api_connection"
)

const (
	maxHostFindingFiles = 10
	maxHostFindings     = 25
	// A tool installed within two weeks counts as recent. Incident response usually looks back that far
	// when the entry time is unknown; it is a starting value.
	recentToolWindow = 14 * 24 * time.Hour
)

func hostArtifactRules() []core.Rule {
	return []core.Rule{
		NewWebrootScriptRule(),
		NewPaymentPageScriptRule(),
		NewAgentProbeArtifactRule(),
		NewDatabaseLogInWebrootRule(),
		NewTunnelToolRule(),
		NewKernelThreadNameRule(),
		NewModelAPIConnectionRule(),
	}
}

// NewWebrootScriptRule flags script files in web roots whose place, owner, age, name and content
// signals add up. The content is reduced to marker names on the host.
func NewWebrootScriptRule() core.Rule {
	return newHostRule(RuleWebrootScriptID, evalWebrootScripts)
}

// NewPaymentPageScriptRule flags templates and browser scripts that ask for card numbers and send data to an address that
// they hide in base64. A release changes many files at once: the collector and the parser leave those out.
func NewPaymentPageScriptRule() core.Rule {
	return newHostRule(RulePaymentPageScriptID, evalPaymentPages)
}

// NewAgentProbeArtifactRule flags files, accounts, programs and containers with a name that an automated attack
// framework uses.
func NewAgentProbeArtifactRule() core.Rule {
	return newHostRule(RuleAgentProbeArtifactID, evalAgentProbes)
}

// NewDatabaseLogInWebrootRule flags MySQL and MariaDB log files that end in a script extension or lie
// in a web root.
func NewDatabaseLogInWebrootRule() core.Rule {
	return newHostRule(RuleDatabaseLogInWebrootID, evalDatabaseLogs)
}

// NewTunnelToolRule flags tunnel and remote-control tools seen as a process, a service or a file.
func NewTunnelToolRule() core.Rule {
	return newHostRule(RuleTunnelToolID, evalTunnelTools)
}

// NewKernelThreadNameRule flags programs that present a kernel thread name.
func NewKernelThreadNameRule() core.Rule {
	return newHostRule(RuleKernelThreadNameID, evalKernelThreadNames)
}

// NewModelAPIConnectionRule flags connections to hosted model APIs from processes that are not a known
// AI workload.
func NewModelAPIConnectionRule() core.Rule {
	return newHostRule(RuleModelAPIConnectionID, evalModelAPIConnections)
}

// hostPolicy is what the operator declared in egress.approved_persistent_processes, egress.approved_endpoints and
// egress.malicious_ips.
type hostPolicy struct {
	processes    map[string]bool
	endpoints    AIServicePolicy
	maliciousIPs map[string]bool
}

func hostPolicyFromConfig(cfg *core.Config) hostPolicy {
	p := hostPolicy{processes: make(map[string]bool), endpoints: AIServicePolicyFromConfig(cfg)}
	if cfg != nil {
		p.maliciousIPs = stringSet(cfg.Egress.MaliciousIPs...)
		for _, name := range cfg.Egress.ApprovedPersistentProcesses {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				p.processes[name] = true
			}
		}
	}
	return p
}

// approvedProcess matches a program by name or by absolute path. A path entry approves only that path.
func (p hostPolicy) approvedProcess(name, exe string) bool {
	exe = strings.ToLower(strings.TrimSpace(exe))
	for _, n := range []string{name, exe, path.Base(exe)} {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && n != "." && p.processes[n] {
			return true
		}
	}
	return false
}

func (p hostPolicy) approvedEndpoint(host string, port int) bool {
	return host != "" && aiApprovedByPolicy(host, port, p.endpoints)
}

func newHostRule(id string, fn func(Snapshot, hostPolicy, time.Time) []core.Finding) core.Rule {
	return core.RuleFunc{
		RuleID:     id,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			policy := hostPolicyFromConfig(eval.Config)
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, fn(snap, policy, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

type hostFindingSpec struct {
	ruleID, title, assetType, assetKey, assetName, location string
	severity                                                core.RiskLevel
	impact                                                  core.ImpactLevel
	reach                                                   core.ReachabilityLevel
	sources                                                 []string
	attackPath                                              []string
	template                                                string
	notes, explanation, seed                                string
	evidence                                                map[string]any
	mitre                                                   []string
}

// newHostFinding builds a finding. Evidence keys such as remote_addr, user or container_id are not used:
// containment turns them into blocks and account locks, and these findings are for review.
func newHostFinding(snap Snapshot, now time.Time, s hostFindingSpec) core.Finding {
	f := core.Finding{
		RuleID:   s.ruleID,
		Module:   ModuleName,
		Title:    s.title,
		Severity: s.severity,
		Impact:   s.impact,
		Asset: core.Asset{
			Type: s.assetType, ID: snap.TargetID + ":" + s.assetKey, Name: s.assetName,
			Host: snap.TargetID, Location: s.location, Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{Level: s.reach, Verified: s.reach == core.ReachLocalOnly, Sources: s.sources},
		AttackPath:   s.attackPath,
		Remediation:  core.RemediationPlan{TemplateID: s.template, Notes: s.notes},
		Explanation:  s.explanation,
		Status:       core.StatusNew,
		FirstSeenAt:  now,
		LastSeenAt:   now,
	}
	s.evidence["mitre_techniques"] = s.mitre
	f.SetEvidence(s.evidence)
	f.EnsureFingerprint(s.seed)
	return f
}

func hostTimeText(t time.Time) string {
	if t.IsZero() {
		return "Unknown"
	}
	return t.UTC().Format(time.RFC3339)
}

// ---------------------------------------------------------------------------
// forensics.webroot_script_suspicious (T1505.003)
// ---------------------------------------------------------------------------

func webScriptSeverity(s WebScript) core.RiskLevel {
	switch {
	case s.CommandContent && s.Score >= webScriptCritical:
		return core.RiskCritical
	case s.Score >= webScriptHigh:
		return core.RiskHigh
	default:
		return core.RiskMedium
	}
}

func evalWebrootScripts(snap Snapshot, _ hostPolicy, now time.Time) []core.Finding {
	if snap.HostArtifacts == nil {
		return nil
	}
	groups := make(map[string][]WebScript)
	for _, s := range snap.HostArtifacts.Scripts {
		if s.Score >= webScriptMedium {
			d := path.Dir(s.Path)
			groups[d] = append(groups[d], s)
		}
	}
	type group struct {
		dir   string
		files []WebScript
	}
	list := make([]group, 0, len(groups))
	for d, files := range groups {
		sort.SliceStable(files, func(i, j int) bool {
			if files[i].Score != files[j].Score {
				return files[i].Score > files[j].Score
			}
			return files[i].Path < files[j].Path
		})
		list = append(list, group{d, files})
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if wa, wb := webScriptSeverity(a.files[0]).Weight(), webScriptSeverity(b.files[0]).Weight(); wa != wb {
			return wa > wb
		}
		return a.dir < b.dir
	})

	var out []core.Finding
	for _, g := range list {
		if len(out) >= maxHostFindings {
			break
		}
		top := g.files[0]
		sev := webScriptSeverity(top)
		for _, f := range g.files[1:] {
			if r := webScriptSeverity(f); r.Weight() > sev.Weight() {
				sev = r
			}
		}
		var signals, markers []string
		items := make([]map[string]any, 0, maxHostFindingFiles)
		unread := 0
		for _, f := range g.files {
			for _, s := range f.Signals {
				signals = appendUniqueStr(signals, s)
			}
			for _, m := range f.Markers {
				markers = appendUniqueStr(markers, m)
			}
			if !f.ContentRead {
				unread++
			}
			if len(items) >= maxHostFindingFiles {
				continue
			}
			items = append(items, map[string]any{
				"path": f.Path, "file_owner": f.Owner, "mode": f.Mode, "size_bytes": f.Size, "sha256": f.SHA256,
				"modified_at": hostTimeText(f.ModifiedAt), "changed_at": hostTimeText(f.ChangedAt),
				"markers": f.Markers, "signals": f.Signals, "content_read": f.ContentRead,
			})
		}
		sort.Strings(signals)
		sort.Strings(markers)

		title := "Unexpected script in web root: " + aiTitleText(top.Path)
		if top.CommandContent {
			title = "Script runs commands from request input: " + aiTitleText(top.Path)
			if marked(top.Markers, "database_log_header") {
				title = "Database log written as a script: " + aiTitleText(top.Path)
			}
		}
		explanation := fmt.Sprintf("%d script file(s) in %s have these signals: %s.", len(g.files), aiPathText(g.dir), strings.Join(signals, ", "))
		if unread > 0 {
			explanation += fmt.Sprintf(" Content of %d file(s): Not assessed.", unread)
		}
		ev := map[string]any{
			"web_root": top.Root, "directory": g.dir, "file_count": len(g.files), "files": items,
			"signals": signals, "markers": markers, "file_path": top.Path,
		}
		if top.SHA256 != "" {
			ev["file_sha256"] = top.SHA256
		}
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleWebrootScriptID, title: title, severity: sev, impact: core.ImpactServiceCompromise,
			assetType: "web_directory", assetKey: "webdir:" + g.dir, assetName: aiPathText(g.dir), location: g.dir,
			reach: core.ReachPublicInferred, sources: []string{"web_root_listing"},
			attackPath: []string{
				fmt.Sprintf("web root %s", aiPathText(top.Root)),
				fmt.Sprintf("%s (owner=%s, modified=%s)", aiPathText(top.Path), top.Owner, hostTimeText(top.ModifiedAt)),
				strings.Join(top.Signals, ", "),
			},
			template:    remediation.TemplateWebScript,
			explanation: explanation, evidence: ev, mitre: []string{"T1505.003"}, seed: g.dir,
		}))
	}
	return out
}

// ---------------------------------------------------------------------------
// forensics.payment_page_script (T1056.003)
// ---------------------------------------------------------------------------

func evalPaymentPages(snap Snapshot, _ hostPolicy, now time.Time) []core.Finding {
	if snap.HostArtifacts == nil {
		return nil
	}
	var out []core.Finding
	for _, p := range snap.HostArtifacts.Pages {
		if len(out) >= maxHostFindings {
			break
		}
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RulePaymentPageScriptID, title: "Page code sends data to a hidden address: " + aiTitleText(p.Path),
			severity: core.RiskHigh, impact: core.ImpactDataExposure,
			assetType: "file", assetKey: "page:" + p.Path, assetName: aiPathText(p.Path), location: p.Path,
			reach: core.ReachPublicInferred, sources: []string{"web_root_listing"},
			attackPath: []string{
				fmt.Sprintf("web root %s", aiPathText(p.Root)),
				fmt.Sprintf("%s (owner=%s, modified=%s)", aiPathText(p.Path), p.Owner, hostTimeText(p.ModifiedAt)),
			},
			template: remediation.TemplatePageScript,
			explanation: fmt.Sprintf("%s asks for card numbers and sends data to an address in base64. It changed on its own, at %s.",
				aiPathText(p.Path), hostTimeText(p.ChangedAt)),
			evidence: map[string]any{
				"web_root": p.Root, "file_path": p.Path, "file_sha256": p.SHA256, "file_owner": p.Owner, "mode": p.Mode,
				"size_bytes": p.Size, "modified_at": hostTimeText(p.ModifiedAt), "changed_at": hostTimeText(p.ChangedAt),
			},
			mitre: []string{"T1056.003"}, seed: "page:" + p.Path,
		}))
	}
	return out
}

func marked(list []string, name string) bool {
	for _, m := range list {
		if m == name {
			return true
		}
	}
	return false
}

func aiPathText(p string) string {
	return core.SanitizeUntrustedText(SanitizeRawForensicText(p), 200)
}

// ---------------------------------------------------------------------------
// forensics.agent_probe_artifact (T1105, T1136.001)
// ---------------------------------------------------------------------------

func evalAgentProbes(snap Snapshot, _ hostPolicy, now time.Time) []core.Finding {
	out := evalAgentWorkers(snap, now)
	if snap.HostArtifacts == nil {
		return out
	}
	var files, numbered []NamedArtifact
	for _, a := range snap.HostArtifacts.Named {
		switch a.Kind {
		case NamedProbeFile:
			files = append(files, a)
		case NamedNumberedFile:
			numbered = append(numbered, a)
		case NamedAgentContainer:
			name := aiTitleText(a.Path)
			out = append(out, newHostFinding(snap, now, hostFindingSpec{
				ruleID: RuleAgentProbeArtifactID, title: "Attack agent container: " + name,
				severity: core.RiskMedium, impact: core.ImpactServiceCompromise,
				assetType: "container", assetKey: "probe:container:" + a.Path, assetName: name, location: a.Path,
				reach: core.ReachLocalOnly, sources: []string{"container_settings"},
				attackPath:  []string{fmt.Sprintf("%s (image=%s)", name, aiPathText(a.Tool))},
				template:    remediation.TemplateProbe,
				explanation: fmt.Sprintf("The container %s runs %s. Cairn, an automated attack framework, uses the name cairn-worker.", name, aiPathText(a.Tool)),
				evidence:    map[string]any{"worker_container": a.Path, "image": a.Tool},
				mitre:       []string{"T1610"}, seed: "container:" + a.Path,
			}))
		case NamedProbeAccount:
			name := aiTitleText(a.Path)
			out = append(out, newHostFinding(snap, now, hostFindingSpec{
				ruleID: RuleAgentProbeArtifactID, title: "Attack agent probe account: " + name,
				severity: core.RiskHigh, impact: core.ImpactServiceCompromise,
				assetType: "local_account", assetKey: "probe:account:" + a.Path, assetName: name, location: "/etc/passwd",
				reach: core.ReachLocalOnly, sources: []string{"passwd"},
				attackPath:  []string{"/etc/passwd lists " + name},
				template:    remediation.TemplateProbe,
				explanation: fmt.Sprintf("The account name %s matches the artex-probe naming used by an automated attack framework.", name),
				evidence:    map[string]any{"account_name": a.Path, "file_path": "/etc/passwd"},
				mitre:       []string{"T1136.001"}, seed: "account:" + a.Path,
			}))
		}
	}
	// The numbered names are known from one report, and somebody else can have chosen one.
	return slices.Concat(out,
		probeFiles(snap, now, files, "files", core.RiskHigh, "match the artex-probe naming that an automated attack framework uses to test write access"),
		probeFiles(snap, now, numbered, "numbered", core.RiskMedium, "have a name of zz and a number, as reported for files that an automated attack framework leaves in web shops"))
}

// evalAgentWorkers flags programs of Cairn.
func evalAgentWorkers(snap Snapshot, now time.Time) []core.Finding {
	var out []core.Finding
	for _, p := range snap.Processes {
		exe := strings.TrimSpace(strings.TrimSuffix(p.ExePath, "(deleted)"))
		if !isAgentWorker(p.Comm, path.Base(exe), path.Base(startedProgram(p.Args))) || len(out) >= maxHostFindings {
			continue
		}
		shown := aiTitleText(defaultStr(p.Comm, p.Args))
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleAgentProbeArtifactID, title: fmt.Sprintf("Attack agent program: %s (PID %d)", shown, p.PID),
			severity: core.RiskMedium, impact: core.ImpactServiceCompromise,
			assetType: "process", assetKey: "probe:worker", assetName: shown, location: exe,
			reach: core.ReachLocalOnly, sources: []string{"process_names"},
			attackPath:  []string{fmt.Sprintf("%s (pid=%d, exe=%s)", shown, p.PID, aiPathText(exe))},
			template:    remediation.TemplateDisguisedProgram,
			explanation: fmt.Sprintf("PID %d runs %s. Cairn, an automated attack framework, uses the name cairn-worker.", p.PID, aiPathText(exe)),
			evidence: map[string]any{
				"pid": p.PID, "ppid": p.PPID, "comm": p.Comm, "args": p.Args, "process_exe": exe,
				"exe_sha256": p.SHA256, "process_user": p.User,
			},
			mitre: []string{"T1105"}, seed: fmt.Sprintf("worker:%d:%s", p.PID, exe),
		}))
	}
	return out
}

func probeFiles(snap Snapshot, now time.Time, files []NamedArtifact, key string, severity core.RiskLevel, what string) []core.Finding {
	if len(files) == 0 {
		return nil
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	items := make([]map[string]any, 0, maxHostFindingFiles)
	for _, a := range files {
		if len(items) < maxHostFindingFiles {
			items = append(items, namedEvidence(a))
		}
	}
	first := files[0]
	return []core.Finding{newHostFinding(snap, now, hostFindingSpec{
		ruleID: RuleAgentProbeArtifactID, title: "Attack agent probe file: " + aiTitleText(first.Path),
		severity: severity, impact: core.ImpactServiceCompromise,
		assetType: "file", assetKey: "probe:" + key, assetName: aiPathText(first.Path), location: first.Path,
		reach: core.ReachLocalOnly, sources: []string{"file_names"},
		attackPath:  []string{fmt.Sprintf("%s (owner=%s, modified=%s)", aiPathText(first.Path), first.Owner, hostTimeText(first.ModifiedAt))},
		template:    remediation.TemplateProbe,
		explanation: fmt.Sprintf("%d path(s) %s.", len(files), what),
		evidence:    map[string]any{"file_count": len(files), "files": items, "file_path": first.Path},
		mitre:       []string{"T1105"}, seed: key,
	})}
}

func namedEvidence(a NamedArtifact) map[string]any {
	return map[string]any{
		"path": a.Path, "file_owner": a.Owner, "mode": a.Mode, "size_bytes": a.Size, "sha256": a.SHA256,
		"modified_at": hostTimeText(a.ModifiedAt), "changed_at": hostTimeText(a.ChangedAt),
	}
}

// ---------------------------------------------------------------------------
// forensics.database_log_in_webroot (T1505.003)
// ---------------------------------------------------------------------------

func evalDatabaseLogs(snap Snapshot, _ hostPolicy, now time.Time) []core.Finding {
	h := snap.HostArtifacts
	if h == nil {
		return nil
	}
	enabled := make(map[string]string)
	for _, d := range h.Database {
		if d.Name == "general_log" || d.Name == "slow_query_log" {
			enabled[d.Name] = d.Value
		}
	}
	seen := make(map[string]bool)
	var out []core.Finding
	for _, d := range h.Database {
		if d.Name != "general_log_file" && d.Name != "slow_query_log_file" {
			continue
		}
		file := path.Clean(d.Value)
		root := ""
		for _, r := range h.Roots {
			if strings.HasPrefix(file, r.Path+"/") && len(r.Path) > len(root) {
				root = r.Path
			}
		}
		script := scriptFamily(file) != ""
		if (!script && root == "") || seen[file] || len(out) >= maxHostFindings {
			continue
		}
		seen[file] = true
		sev, what := core.RiskMedium, "lies in a web root"
		if script {
			sev, what = core.RiskHigh, "has a script extension"
		}
		state := defaultStr(enabled[strings.TrimSuffix(d.Name, "_file")], "Unknown")
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleDatabaseLogInWebrootID, title: "Database log file " + what + ": " + aiTitleText(file),
			severity: sev, impact: core.ImpactServiceCompromise,
			assetType: "database_setting", assetKey: "dblog:" + d.Name + ":" + file, assetName: d.Name, location: d.Source,
			reach: core.ReachLocalOnly, sources: []string{"database_config"},
			attackPath: []string{
				fmt.Sprintf("%s sets %s to %s", aiPathText(d.Source), d.Name, aiPathText(file)),
				"every logged statement is written into that file",
			},
			template:    remediation.TemplateDatabaseLog,
			explanation: fmt.Sprintf("%s in %s points to %s, which %s. Logged query text then becomes part of a file that the web server can run or serve.", d.Name, aiPathText(d.Source), aiPathText(file), what),
			evidence: map[string]any{
				"setting": d.Name, "log_path": file, "config_source": d.Source, "config_line": d.Line,
				"log_enabled": state, "web_root": root, "file_path": file,
			},
			mitre: []string{"T1505.003"}, seed: d.Name + ":" + file,
		}))
	}
	return out
}

// ---------------------------------------------------------------------------
// Process context
// ---------------------------------------------------------------------------

type hostProcessIndex struct {
	byPID    map[int]ProcessRecord
	webUsers map[string]bool
	roots    []WebRoot
}

func newHostProcessIndex(snap Snapshot) hostProcessIndex {
	idx := hostProcessIndex{byPID: make(map[int]ProcessRecord, len(snap.Processes))}
	for _, p := range snap.Processes {
		if p.PID > 0 {
			idx.byPID[p.PID] = p
		}
	}
	// The accounts of a container have numbers that belong to somebody else on the host.
	idx.webUsers = webServerUsers(slices.DeleteFunc(slices.Clone(snap.Processes), idx.inContainer))
	if snap.HostArtifacts != nil {
		idx.roots = snap.HostArtifacts.Roots
	}
	return idx
}

// webParents are the services whose child processes come from web requests.
var webParents = stringSet("nginx", "apache2", "caddy", "php-fpm", "php", "java", "tomcat", "node", "nodejs",
	"gunicorn", "uvicorn", "python", "ruby", "puma", "unicorn", "dotnet")

// webParent returns the web or application server above p. The process itself does not count.
func (x hostProcessIndex) webParent(p ProcessRecord) (ProcessRecord, bool) {
	seen, lines := map[int]bool{p.PID: true}, []string{p.Args}
	for pid, depth := p.PPID, 0; pid > 1 && depth < 6 && !seen[pid]; depth++ {
		seen[pid] = true
		parent, ok := x.byPID[pid]
		if !ok {
			break
		}
		if webParents[canonicalProcessName(parent)] && canonicalProcessName(parent) != canonicalProcessName(p) && !startedByPeople(parent, x.byPID) {
			return parent, !isBuildStep(lines, parent)
		}
		lines = append(lines, parent.Args)
		pid = parent.PPID
	}
	return ProcessRecord{}, false
}

func (x hostProcessIndex) inWebRoot(file string) bool {
	for _, r := range x.roots {
		if strings.HasPrefix(file, r.Path+"/") {
			return true
		}
	}
	return false
}

// strongContext lists conditions that do not fit an administrator's own installation.
func (x hostProcessIndex) strongContext(p ProcessRecord) []string {
	var out []string
	switch {
	case p.Memfd:
		out = append(out, "runs from memory")
	case p.Deleted:
		out = append(out, "program file deleted")
	case p.SuspiciousPath || isSuspiciousExePathString(p.ExePath):
		out = append(out, "runs from a temporary directory")
	case x.inWebRoot(p.ExePath):
		out = append(out, "runs from a web root")
	}
	if parent, ok := x.webParent(p); ok {
		out = append(out, "started by "+canonicalProcessName(parent))
	} else if x.asWebUser(p) {
		out = append(out, "runs as the web server user")
	}
	return out
}

// ---------------------------------------------------------------------------
// forensics.tunnel_tool (T1572, T1219)
// ---------------------------------------------------------------------------

type toolSighting struct {
	tool     egress.TunnelTool
	by       []string
	strong   []string
	weak     []string
	procs    []map[string]any
	units    []string
	files    []map[string]any
	peers    []string
	running  bool
	approved bool
	location string
	sha      string
}

func isUnusualToolPath(p string) bool {
	if p == "" || p == "unknown" {
		return false
	}
	if strings.Contains(p, "/.") {
		return true
	}
	return strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "/home/")
}

func evalTunnelTools(snap Snapshot, policy hostPolicy, now time.Time) []core.Finding {
	idx := newHostProcessIndex(snap)
	tools := make(map[string]*toolSighting)
	get := func(m egress.ToolMatch) *toolSighting {
		s, ok := tools[m.Tool.Name]
		if !ok {
			s = &toolSighting{tool: m.Tool, approved: true}
			tools[m.Tool.Name] = s
		}
		for _, b := range m.By {
			s.by = appendUniqueStr(s.by, b)
		}
		return s
	}
	recent := func(t time.Time) bool { return !t.IsZero() && now.Sub(t) >= 0 && now.Sub(t) <= recentToolWindow }

	pids := make(map[int]*toolSighting)
	for _, p := range snap.Processes {
		m, ok := egress.MatchTunnelTool(egress.ToolObservation{Process: p.Comm, Path: p.ExePath, Args: p.Args})
		// A shell or wrapper that names the tool in its arguments is not the tool.
		if !ok || (m.Renamed && suspiciousSpawnedTools[canonicalProcessName(p)]) {
			continue
		}
		s := get(m)
		strong := idx.strongContext(p)
		if m.Renamed {
			strong = append(strong, "program renamed")
		}
		if policy.approvedProcess(p.Comm, p.ExePath) && len(strong) == 0 {
			continue
		}
		s.approved, s.running = false, true
		pids[p.PID] = s
		for _, c := range strong {
			s.strong = appendUniqueStr(s.strong, c)
		}
		if isUnusualToolPath(p.ExePath) {
			s.weak = appendUniqueStr(s.weak, "unusual path")
		}
		if s.location == "" {
			s.location, s.sha = p.ExePath, p.SHA256
		}
		if len(s.procs) < maxHostFindingFiles {
			s.procs = append(s.procs, map[string]any{
				"pid": p.PID, "ppid": p.PPID, "name": p.Comm, "process_exe": p.ExePath, "args": p.Args,
				"process_user": p.User, "elapsed": p.Elapsed,
			})
		}
	}
	for _, sock := range snap.Sockets {
		s := pids[sock.PID]
		ip, ok := parseValidNonLocalIP(sock.RemoteAddr)
		if s == nil || !ok || !isActiveOutboundCandidateState(sock.State) || ip.IsPrivate() || isCarrierGradeNAT(ip) ||
			policy.approvedEndpoint(ip.String(), sock.RemotePort) {
			continue
		}
		s.weak = appendUniqueStr(s.weak, "connected to an undeclared public address")
		if len(s.peers) < maxHostFindingFiles {
			s.peers = appendUniqueStr(s.peers, fmt.Sprintf("%s port %d", ip, sock.RemotePort))
		}
	}
	for _, item := range snap.Persistence {
		if item.Kind != "systemd_unit" && item.Kind != "cron" {
			continue
		}
		obs := egress.ToolObservation{Args: persistedCommand(item)}
		if item.Kind == "systemd_unit" {
			obs.Unit = path.Base(item.Path)
		}
		m, ok := egress.MatchTunnelTool(obs)
		if !ok {
			continue
		}
		program, _, _ := strings.Cut(obs.Args, " ")
		s := get(m)
		if policy.approvedProcess(egress.ToolProgramName(defaultStr(program, m.Tool.Name)), program) {
			continue
		}
		s.approved, s.running = false, true
		if len(s.units) < maxHostFindingFiles {
			s.units = appendUniqueStr(s.units, item.Path)
		}
		if isSuspiciousExePathString(program) {
			s.strong = appendUniqueStr(s.strong, "started from a temporary directory")
		}
		if item.ModifiedAt != nil && recent(*item.ModifiedAt) {
			s.weak = appendUniqueStr(s.weak, "installed in the last 14 days")
		}
		if s.location == "" {
			s.location = item.Path
		}
	}
	if snap.HostArtifacts != nil {
		for _, a := range snap.HostArtifacts.Named {
			m, ok := egress.MatchTunnelTool(egress.ToolObservation{File: a.Path})
			if a.Kind != NamedToolFile || !ok {
				continue
			}
			s := get(m)
			if policy.approvedProcess(egress.ToolProgramName(a.Path), a.Path) && !isSuspiciousExePathString(a.Path) {
				continue
			}
			s.approved = false
			switch {
			case isSuspiciousExePathString(a.Path):
				s.strong = appendUniqueStr(s.strong, "file in a temporary directory")
			case idx.inWebRoot(a.Path):
				s.strong = appendUniqueStr(s.strong, "file in a web root")
			case isUnusualToolPath(a.Path):
				s.weak = appendUniqueStr(s.weak, "unusual path")
			}
			if idx.webUsers[a.Owner] {
				s.strong = appendUniqueStr(s.strong, "file owned by the web server user")
			}
			// Package files keep the build date as mtime; ctime is the time of installation.
			if recent(a.ChangedAt) {
				s.weak = appendUniqueStr(s.weak, "installed in the last 14 days")
			}
			if len(s.files) < maxHostFindingFiles {
				s.files = append(s.files, namedEvidence(a))
			}
			if s.location == "" {
				s.location, s.sha = a.Path, a.SHA256
			}
		}
	}

	names := make([]string, 0, len(tools))
	for n := range tools {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []core.Finding
	for _, n := range names {
		s := tools[n]
		if s.approved {
			continue
		}
		sev := tunnelToolSeverity(s)
		mitre := []string{"T1572"}
		kind := "Tunnel tool"
		if s.tool.Class == egress.ToolClassRemoteControl {
			mitre, kind = []string{"T1219"}, "Remote-control tool"
		}
		if marked(s.strong, "program renamed") {
			mitre = append(mitre, "T1036.005")
		}
		state := "found on disk"
		if s.running {
			state = "running or installed as a service"
		}
		context := append(append([]string{}, s.strong...), s.weak...)
		explanation := fmt.Sprintf("%s (%s) is %s and is not in egress.approved_persistent_processes.", s.tool.Display, s.tool.Source, state)
		if len(context) > 0 {
			explanation += " Context: " + aiPathText(strings.Join(context, "; ")) + "."
		}
		attackPath := []string{fmt.Sprintf("%s recognized by %s", s.tool.Display, strings.Join(s.by, ", "))}
		attackPath = append(attackPath, context...)
		ev := map[string]any{
			"tool": s.tool.Name, "tool_class": s.tool.Class, "dual_use": s.tool.DualUse, "matched_by": s.by,
			"context": context, "running": s.running, "list_version": egress.TunnelToolListVersion(),
		}
		if len(s.procs) > 0 {
			ev["processes"] = s.procs
			ev["pid"] = s.procs[0]["pid"]
		}
		if len(s.units) > 0 {
			ev["units"] = s.units
		}
		if len(s.files) > 0 {
			ev["files"] = s.files
		}
		if len(s.peers) > 0 {
			ev["peers"] = s.peers
		}
		if isHexSHA256(s.sha) {
			ev["file_sha256"] = s.sha
		}
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleTunnelToolID, title: fmt.Sprintf("%s not declared: %s", kind, s.tool.Display),
			severity: sev, impact: core.ImpactServiceCompromise,
			assetType: "tunnel_tool", assetKey: "tool:" + n, assetName: s.tool.Display, location: s.location,
			reach: core.ReachLocalOnly, sources: []string{"processes", "services", "file_names"},
			attackPath:  attackPath,
			template:    remediation.TemplateFoundTool,
			explanation: explanation, evidence: ev, mitre: mitre, seed: n,
		}))
	}
	return out
}

func tunnelToolSeverity(s *toolSighting) core.RiskLevel {
	if !s.running {
		switch {
		case len(s.strong) > 0 || !s.tool.DualUse:
			return core.RiskHigh
		case len(s.weak) > 0:
			return core.RiskMedium
		default:
			return core.RiskLow
		}
	}
	switch {
	case len(s.strong) >= 2, len(s.strong) == 1 && len(s.peers) > 0:
		return core.RiskCritical
	case len(s.strong) == 1, len(s.weak) >= 2, !s.tool.DualUse:
		return core.RiskHigh
	default:
		return core.RiskMedium
	}
}

var (
	unitExecRe  = regexp.MustCompile(`^\s*Exec[A-Za-z]*\s*=\s*[-@:+!]*`)
	cronFieldRe = regexp.MustCompile(`^\s*(?:@[a-z]+|(?:[0-9*/,A-Za-z-]+\s+){5})\s*`)
)

// persistedCommand reduces a unit directive or a cron line to its command. Lines of the system name an account before
// it, and the files in directories such as /etc/cron.daily are scripts.
func persistedCommand(item PersistenceItem) string {
	if item.Kind == "systemd_unit" {
		if loc := unitExecRe.FindStringIndex(item.Entry); loc != nil {
			return strings.TrimSpace(item.Entry[loc[1]:])
		}
		return ""
	}
	if strings.HasPrefix(item.Path, "/etc/cron.") && path.Dir(item.Path) != "/etc/cron.d" {
		return item.Entry
	}
	command := cronFieldRe.ReplaceAllString(item.Entry, "")
	if strings.HasPrefix(item.Path, "/etc/cron") {
		if _, rest, ok := strings.Cut(command, " "); ok {
			command = rest
		}
	}
	return strings.TrimSpace(command)
}

// ---------------------------------------------------------------------------
// forensics.kernel_thread_name_on_program (T1036.004)
// ---------------------------------------------------------------------------

var kernelThreadNameRe = regexp.MustCompile(`^\[?(?:kworker/|ksoftirqd/|kthreadd\b|migration/|rcu_[a-z]+\b|kswapd[0-9]|khugepaged\b|kdevtmpfs\b|kauditd\b|kblockd\b|watchdogd\b|jbd2/|scsi_eh_[0-9]|irq/[0-9])`)

// evalKernelThreadNames compares names with the program file: kernel threads have none.
func evalKernelThreadNames(snap Snapshot, _ hostPolicy, now time.Time) []core.Finding {
	var out []core.Finding
	for _, p := range snap.Processes {
		exe := strings.TrimSpace(p.ExePath)
		if !kernelThreadNameRe.MatchString(p.Args) && !kernelThreadNameRe.MatchString(p.Comm) {
			continue
		}
		if !strings.HasPrefix(exe, "/") && !strings.HasPrefix(exe, "memfd:") {
			continue
		}
		if len(out) >= maxHostFindings {
			break
		}
		shown := aiTitleText(defaultStr(p.Args, p.Comm))
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleKernelThreadNameID, title: fmt.Sprintf("Program presents a kernel thread name: %s (PID %d)", shown, p.PID),
			severity: core.RiskHigh, impact: core.ImpactRootOrEscape,
			assetType: "process", assetKey: fmt.Sprintf("kthread:%d", p.PID), assetName: shown, location: exe,
			reach: core.ReachLocalOnly, sources: []string{"procfs_exe"},
			attackPath:  []string{fmt.Sprintf("%s (pid=%d, exe=%s)", shown, p.PID, aiPathText(exe))},
			template:    remediation.TemplateDisguisedProgram,
			explanation: fmt.Sprintf("PID %d is named %s and runs the program %s. Kernel threads have no program file.", p.PID, shown, aiPathText(exe)),
			evidence: map[string]any{
				"pid": p.PID, "ppid": p.PPID, "comm": p.Comm, "args": p.Args, "process_exe": exe,
				"exe_sha256": p.SHA256, "process_user": p.User, "memfd": p.Memfd, "deleted": p.Deleted,
			},
			mitre: []string{"T1036.004"}, seed: fmt.Sprintf("%d:%s", p.PID, exe),
		}))
	}
	return out
}

// ---------------------------------------------------------------------------
// forensics.model_api_connection (T1071.001)
// ---------------------------------------------------------------------------

// How the name of a model API destination became known.
const (
	nameFromHosts      = "hosts_file"
	nameFromCache      = "resolver_cache"
	nameFromProcess    = "process_arguments"
	nameFromProviderIP = "published_address_range"
)

var hostInArgsRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}[a-z]{2,24}\b`)

type modelDestination struct {
	host, provider, basis string
	shared                bool
}

type modelCall struct {
	proc    ProcessRecord
	name    string
	dest    modelDestination
	peers   []string
	pids    []int
	count   int
	strong  []string
	tool    string
	runtime bool
}

func evalModelAPIConnections(snap Snapshot, policy hostPolicy, now time.Time) []core.Finding {
	models, err := egress.DefaultModelAPIMatcher()
	if err != nil {
		return nil
	}
	idx := newHostProcessIndex(snap)
	names := make(map[string]ResolvedName)
	if snap.HostArtifacts != nil {
		for _, n := range snap.HostArtifacts.Names {
			if _, dup := names[n.Address]; !dup {
				names[n.Address] = n
			}
		}
	}
	workloads, hostHasAI := aiWorkloadPIDs(snap)
	listeners := listeningPrograms(snap)

	calls := make(map[string]*modelCall)
	for _, sock := range snap.Sockets {
		ip, ok := parseValidNonLocalIP(sock.RemoteAddr)
		if !ok || !isActiveOutboundCandidateState(sock.State) || sock.RemotePort <= 0 || ip.IsPrivate() || isCarrierGradeNAT(ip) {
			continue
		}
		p, known := idx.byPID[sock.PID]
		if !known {
			p = ProcessRecord{PID: sock.PID, Comm: sock.ProcessName, ExePath: sock.ExePath, User: sock.User}
		}
		dest, ok := modelDestinationFor(models, names, ip.String(), p)
		if !ok || policy.approvedEndpoint(ip.String(), sock.RemotePort) || policy.approvedEndpoint(dest.host, sock.RemotePort) {
			continue
		}
		strong := idx.strongContext(p)
		// A web application that calls a model API runs as the web server user by design.
		runtime := webParents[canonicalProcessName(p)]
		strong = modelCallContext(strong, runtime)
		tool := ""
		if m, ok := egress.MatchTunnelTool(egress.ToolObservation{Process: p.Comm, Path: p.ExePath, Args: p.Args}); ok {
			tool = m.Tool.Display
			strong = append(strong, "is "+m.Tool.Display)
		}
		if len(strong) == 0 && (hostHasAI || workloads[p.PID] || isAIWorkloadProcess(p) || policy.approvedProcess(p.Comm, p.ExePath) ||
			egress.IsRelay(p.Comm, listeners[strings.ToLower(p.Comm)])) {
			continue
		}
		name := defaultStr(canonicalProcessName(p), "Unknown")
		key := name + "\x00" + dest.host
		c := calls[key]
		if c == nil {
			c = &modelCall{proc: p, name: name, dest: dest, tool: tool, runtime: runtime}
			calls[key] = c
		}
		c.count++
		c.runtime = c.runtime && runtime
		for _, s := range strong {
			c.strong = appendUniqueStr(c.strong, s)
		}
		if len(c.peers) < maxHostFindingFiles {
			c.peers = appendUniqueStr(c.peers, fmt.Sprintf("%s port %d", ip, sock.RemotePort))
		}
		if len(c.pids) < maxHostFindingFiles && !containsInt(c.pids, p.PID) {
			c.pids = append(c.pids, p.PID)
		}
	}

	keys := make([]string, 0, len(calls))
	for k := range calls {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []core.Finding
	for _, k := range keys {
		if len(out) >= maxHostFindings {
			break
		}
		c := calls[k]
		sev := core.RiskMedium
		switch {
		case len(c.strong) > 0:
			sev = core.RiskHigh
		case c.runtime, c.dest.shared:
			sev = core.RiskLow
		}
		who := aiTitleText(c.name)
		explanation := fmt.Sprintf("%s (PID %d, user %s) has %d connection(s) to %s (%s). No known AI workload owns the connection. Destination name from: %s.",
			who, c.proc.PID, defaultStr(c.proc.User, "Unknown"), c.count, c.dest.host, c.dest.provider, c.dest.basis)
		if len(c.strong) > 0 {
			explanation += " Context: " + strings.Join(c.strong, "; ") + "."
		}
		ev := map[string]any{
			"pid": c.proc.PID, "pids": c.pids, "process_name": c.name, "process_exe": c.proc.ExePath, "args": c.proc.Args,
			"process_user": c.proc.User, "destination_host": c.dest.host, "provider": c.dest.provider,
			"name_source": c.dest.basis, "address_shared": c.dest.shared, "peers": c.peers,
			"connection_count": c.count, "context": c.strong, "list_version": models.Version(),
		}
		if c.tool != "" {
			ev["tool"] = c.tool
		}
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleModelAPIConnectionID, title: fmt.Sprintf("Model API connection by %s to %s", who, c.dest.host),
			severity: sev, impact: core.ImpactDataExposure,
			assetType: "process", assetKey: "model-api:" + c.name + ":" + c.dest.host, assetName: who + " -> " + c.dest.host,
			location: c.proc.ExePath,
			reach:    core.ReachInternalOnly, sources: []string{"network_sockets", c.dest.basis},
			attackPath: []string{
				fmt.Sprintf("%s (pid=%d, exe=%s)", who, c.proc.PID, aiPathText(defaultStr(c.proc.ExePath, "Unknown"))),
				fmt.Sprintf("%s (%s)", c.dest.host, c.dest.provider),
			},
			template:    remediation.TemplateFoundModelAPI,
			explanation: explanation, evidence: ev, mitre: []string{"T1071.001"}, seed: k,
		}))
	}
	return out
}

// modelCallContext drops conditions that are ordinary for a process that calls a model API: the user of a
// web application, and a node or python parent, which editors and coding assistants have.
func modelCallContext(list []string, runtime bool) []string {
	var out []string
	for _, s := range list {
		parent, byParent := strings.CutPrefix(s, "started by ")
		switch {
		case runtime && (byParent || s == "runs as the web server user"),
			parent == "node" || parent == "python":
		default:
			out = append(out, s)
		}
	}
	return out
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

// modelDestinationFor names the destination. An address alone is enough only for providers that
// publish their own range; otherwise the name has to come from the hosts file, the resolver cache or
// the process arguments.
func modelDestinationFor(m *egress.ModelAPIMatcher, names map[string]ResolvedName, ip string, p ProcessRecord) (modelDestination, bool) {
	if n, ok := names[ip]; ok {
		if api, ok := m.Lookup(n.Host); ok {
			basis := nameFromCache
			if n.Source == "hosts" {
				basis = nameFromHosts
			}
			return modelDestination{host: n.Host, provider: api.Name, basis: basis, shared: n.Shared}, true
		}
	}
	for _, h := range hostInArgsRe.FindAllString(p.Args, 32) {
		if api, ok := m.Lookup(h); ok {
			return modelDestination{host: strings.ToLower(h), provider: api.Name, basis: nameFromProcess}, true
		}
	}
	if api, ok := m.LookupAddr(ip); ok {
		host := api.Name
		if len(api.Domains) > 0 {
			host = api.Domains[0]
		}
		return modelDestination{host: host, provider: api.Name, basis: nameFromProviderIP}, true
	}
	return modelDestination{}, false
}

// aiWorkloadPIDs returns the processes that belong to a known AI service, with their children, and
// whether the host runs any.
func aiWorkloadPIDs(snap Snapshot) (map[int]bool, bool) {
	pids := make(map[int]bool)
	found := false
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactProcess {
			continue
		}
		found = true
		if a.ItemType == "process" {
			for _, p := range snap.Processes {
				if fmt.Sprintf("%d", p.PID) == a.ItemID {
					pids[p.PID] = true
				}
			}
		}
	}
	for _, p := range snap.Processes {
		if isAIWorkloadProcess(p) {
			pids[p.PID], found = true, true
		}
	}
	// Workers of a known service keep its parent chain. Four passes cover the usual process managers.
	for i := 0; i < 4; i++ {
		grew := false
		for _, p := range snap.Processes {
			if !pids[p.PID] && pids[p.PPID] {
				pids[p.PID], grew = true, true
			}
		}
		if !grew {
			break
		}
	}
	return pids, found
}

var aiWorkloadArgsRe = regexp.MustCompile(`(?:^|[\s/])(?:open[-_]webui|litellm|vllm|ollama|llama-server)(?:[\s/.:]|$)`)

func isAIWorkloadProcess(p ProcessRecord) bool {
	if isSuspiciousExePathString(p.ExePath) || p.Deleted || p.Memfd {
		return false
	}
	if _, ok := core.AIServiceForProcess(p.Comm, 0); ok && p.Comm != "" {
		return true
	}
	switch canonicalProcessName(p) {
	case "python", "uvicorn", "gunicorn", "node", "docker-proxy":
		return aiWorkloadArgsRe.MatchString(p.Args)
	}
	return false
}
