package forensics

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Canonical DFIR Rule IDs.
const (
	RuleDeletedOrMemfdBinaryID   = "forensics.deleted_or_memfd_binary"
	RuleSuspiciousShellLineageID = "forensics.suspicious_shell_lineage"
	RuleLDPreloadHookID          = "forensics.ld_preload_hook"
	RuleSuspiciousPersistenceID  = "forensics.suspicious_persistence"
	RuleContainerLayerTamperID   = "forensics.container_layer_tamper"
	RuleOutboundC2ProcessID      = "forensics.outbound_c2_process"
	RuleOldVersionRunningID      = "forensics.old_version_running"
)

// AnalysisResult aggregates structured forensic facts, deterministic DFIR findings,
// sorted UTC incident timeline events, and deduplicated MITRE ATT&CK technique tags.
type AnalysisResult struct {
	TargetID   string          `json:"target_id"`
	Snapshot   Snapshot        `json:"snapshot"`
	Facts      []core.Fact     `json:"facts"`
	Findings   []core.Finding  `json:"findings"`
	Timeline   []TimelineEvent `json:"timeline"`
	MITRETags  []string        `json:"mitre_tags"`
	AnalyzedAt time.Time       `json:"analyzed_at"`
}

// AllRules returns all deterministic DFIR core.Rule implementations: the six host rules, the eight
// self-hosted AI service rules, and the six host trace rules.
func AllRules() []core.Rule {
	rules := []core.Rule{
		NewDeletedOrMemfdBinaryRule(),
		NewSuspiciousShellLineageRule(),
		NewLDPreloadHookRule(),
		NewSuspiciousPersistenceRule(),
		NewContainerLayerTamperRule(),
		NewOutboundC2ProcessRule(),
	}
	rules = append(rules, aiServiceRules()...)
	return append(rules, hostArtifactRules()...)
}

// RegisterRules registers all DFIR rules into reg.
func RegisterRules(reg *core.Registry) error {
	if reg == nil {
		return errors.New("forensics: nil registry")
	}
	for _, r := range AllRules() {
		if err := reg.RegisterRule(r); err != nil {
			return err
		}
	}
	return nil
}

// RegisterAll registers the ForensicCollector and all DFIR rules into reg.
func RegisterAll(reg *core.Registry, runner StreamRunner, httpClient *http.Client) error {
	if reg == nil {
		return errors.New("forensics: nil registry")
	}
	if err := reg.RegisterCollector(NewForensicCollector(runner, httpClient)); err != nil {
		return err
	}
	return RegisterRules(reg)
}

// AnalyzeSnapshot runs all deterministic DFIR rules against snap and builds the UTC incident timeline.
func AnalyzeSnapshot(snap Snapshot) AnalysisResult {
	return AnalyzeSnapshotWithTraps(snap, nil, nil)
}

// AnalyzeSnapshotWithTraps runs all deterministic DFIR rules against snap, merges any extra Findings
// and canary TrapTriggerEvents, and produces a unified UTC MITRE ATT&CK timeline. AI service rules
// use DefaultAIServicePolicy.
func AnalyzeSnapshotWithTraps(snap Snapshot, extraFindings []core.Finding, trapEvents []core.TrapTriggerEvent) AnalysisResult {
	return AnalyzeSnapshotWithConfig(snap, extraFindings, trapEvents, nil)
}

// AnalyzeSnapshotWithConfig is AnalyzeSnapshotWithTraps with cfg exposed to rules, so AI service
// rules include egress.approved_endpoints in their model and callback host allowlist and
// egress.oob_services in their out-of-band capture list.
func AnalyzeSnapshotWithConfig(snap Snapshot, extraFindings []core.Finding, trapEvents []core.TrapTriggerEvent, cfg *core.Config) AnalysisResult {
	tid := strings.TrimSpace(snap.TargetID)
	if tid == "" {
		tid = snap.Meta.Hostname
	}
	if tid == "" {
		tid = "unknown-target"
	}
	snap.TargetID = tid

	now := snap.Meta.CompletedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	facts := SnapshotToFacts(ModuleName, tid, snap)
	eval := core.NewEvalContext(facts, cfg, now)
	ctx := context.Background()

	var findings []core.Finding
	for _, rule := range AllRules() {
		fList, err := rule.Evaluate(ctx, eval)
		if err == nil && len(fList) > 0 {
			findings = append(findings, fList...)
		}
	}
	if len(extraFindings) > 0 {
		findings = append(findings, extraFindings...)
	}

	timeline := BuildIncidentTimeline(snap, findings, trapEvents)
	mitreSet := make(map[string]bool)
	for _, f := range findings {
		for _, tag := range ExtractFindingMITRE(f) {
			mitreSet[tag] = true
		}
	}
	for _, ev := range timeline {
		for _, tag := range ev.MITRETechniques {
			mitreSet[tag] = true
		}
	}
	mitreTags := make([]string, 0, len(mitreSet))
	for tag := range mitreSet {
		mitreTags = append(mitreTags, tag)
	}
	sort.Strings(mitreTags)

	return AnalysisResult{
		TargetID:   tid,
		Snapshot:   snap,
		Facts:      facts,
		Findings:   findings,
		Timeline:   timeline,
		MITRETags:  mitreTags,
		AnalyzedAt: now,
	}
}

// ExtractFindingMITRE extracts MITRE ATT&CK technique IDs attached to a Finding.
func ExtractFindingMITRE(f core.Finding) []string {
	var tags []string
	if f.Evidence != nil {
		for _, t := range mapStrSlice(f.Evidence, "mitre_techniques") {
			if trimmed := strings.TrimSpace(t); trimmed != "" {
				tags = appendUniqueStr(tags, trimmed)
			}
		}
	}
	if len(tags) > 0 {
		return tags
	}
	for _, fallback := range defaultMITREForRule(f.RuleID) {
		tags = appendUniqueStr(tags, fallback)
	}
	return tags
}

func defaultMITREForRule(ruleID string) []string {
	switch ruleID {
	case RuleDeletedOrMemfdBinaryID:
		return []string{"T1620", "T1055"}
	case RuleSuspiciousShellLineageID:
		return []string{"T1059.004", "T1190"}
	case RuleLDPreloadHookID:
		return []string{"T1574.006"}
	case RuleSuspiciousPersistenceID:
		return []string{"T1053.003", "T1543.002"}
	case RuleContainerLayerTamperID:
		return []string{"T1505.003"}
	case RuleOutboundC2ProcessID:
		return []string{"T1071"}
	case RuleChatUIMaliciousCodeID, RuleLLMGatewayCustomCodeID:
		return []string{"T1059.006", "T1505"}
	case RuleChatUIPipeCommandExecID:
		return []string{"T1505.003", "T1059.004", "T1059.006"}
	case RuleLLMGatewayMintedKeyID:
		return []string{"T1136", "T1078"}
	case RuleLLMGatewayUnapprovedRouteID:
		return []string{"T1567"}
	case RuleLLMGatewayCallbackExfilID:
		return []string{"T1552.001", "T1567"}
	case RuleLLMGatewayMCPStdioID:
		return []string{"T1059"}
	case RuleWebrootScriptID, RuleDatabaseLogInWebrootID, RuleWindowsWebScriptID:
		return []string{"T1505.003"}
	case RulePaymentPageScriptID:
		return []string{"T1056.003"}
	case RuleAgentProbeArtifactID, RuleWindowsProbeArtifactID:
		return []string{"T1105"}
	case RuleTunnelToolID:
		return []string{"T1572"}
	case RuleKernelThreadNameID:
		return []string{"T1036.004"}
	case RuleModelAPIConnectionID:
		return []string{"T1071.001"}
	default:
		return nil
	}
}

func snapshotsFromEvalContext(eval core.EvalContext) []Snapshot {
	targetSet := make(map[string]bool)
	for _, f := range eval.Facts {
		if strings.HasPrefix(f.Kind, "forensics.") {
			targetSet[f.TargetID] = true
		}
	}
	if len(targetSet) == 0 {
		return nil
	}
	tids := make([]string, 0, len(targetSet))
	for tid := range targetSet {
		tids = append(tids, tid)
	}
	sort.Strings(tids)

	out := make([]Snapshot, 0, len(tids))
	for _, tid := range tids {
		out = append(out, SnapshotFromFacts(tid, eval.Facts))
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 1: forensics.deleted_or_memfd_binary (CRITICAL, MITRE T1620 / T1055)
// ---------------------------------------------------------------------------

// NewDeletedOrMemfdBinaryRule detects running processes backed by unlinked `(deleted)` executables or anonymous `memfd:*` images.
func NewDeletedOrMemfdBinaryRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleDeletedOrMemfdBinaryID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalDeletedOrMemfd(snap, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalDeletedOrMemfd(snap Snapshot, now time.Time) []core.Finding {
	var out []core.Finding
	host := snap.TargetID
	idx := newHostProcessIndex(snap)
	for _, p := range snap.Processes {
		if !p.Deleted && !p.Memfd || idx.startsContainer(p) {
			continue
		}
		kindLabel := "deleted on-disk binary"
		if p.Memfd {
			kindLabel = "anonymous memfd reflective binary"
		}
		mitre := []string{"T1620", "T1055"}
		assetID := fmt.Sprintf("%s:pid:%d", snap.TargetID, p.PID)

		f := core.Finding{
			RuleID:   RuleDeletedOrMemfdBinaryID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("Fileless or unlinked process executing from %s (PID %d: %s)", kindLabel, p.PID, p.Comm),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "process",
				ID:       assetID,
				Name:     fmt.Sprintf("%s (pid=%d)", p.Comm, p.PID),
				Host:     host,
				Location: p.ExePath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachLocalOnly,
				Verified: true,
				Sources:  []string{"procfs_exe"},
			},
			AttackPath: []string{
				fmt.Sprintf("ppid=%d", p.PPID),
				fmt.Sprintf("%s (pid=%d, user=%s)", p.Comm, p.PID, p.User),
				fmt.Sprintf("exe=%s", p.ExePath),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateDeletedProgram},
			Explanation: fmt.Sprintf("Process %s (PID %d, user %s) is executing from %q, a hallmark of in-memory or self-deleting malware.", p.Comm, p.PID, p.User, p.ExePath),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"pid":              p.PID,
			"ppid":             p.PPID,
			"user":             p.User,
			"comm":             p.Comm,
			"args":             p.Args,
			"exe_path":         p.ExePath,
			"exe_sha256":       p.SHA256,
			"deleted":          p.Deleted,
			"memfd":            p.Memfd,
			"flags":            p.Flags,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(fmt.Sprintf("%d:%s:%s", p.PID, p.Comm, p.ExePath))
		out = append(out, f)
	}
	return append(out, evalOldVersions(snap, now)...)
}

// evalOldVersions reports each program that an update replaced while it was running. A service has many processes, so
// there is one finding for all that run the same file.
func evalOldVersions(snap Snapshot, now time.Time) []core.Finding {
	running := make(map[string][]ProcessRecord)
	for _, p := range snap.Processes {
		if p.Replaced {
			running[p.ExePath] = append(running[p.ExePath], p)
		}
	}
	var out []core.Finding
	for _, exe := range slices.Sorted(maps.Keys(running)) {
		first := running[exe][0]
		var pids []int
		for _, p := range running[exe] {
			pids = append(pids, p.PID)
		}
		out = append(out, newHostFinding(snap, now, hostFindingSpec{
			ruleID: RuleOldVersionRunningID, title: "Old version still running after an update: " + aiTitleText(first.Comm),
			severity: core.RiskLow, impact: core.ImpactLow,
			assetType: "process", assetKey: "exe:" + exe, assetName: first.Comm, location: exe,
			reach: core.ReachLocalOnly, sources: []string{"procfs_exe"},
			notes: fmt.Sprintf("Fixes in the new version take effect with the next restart of the service. "+
				"systemctl status %d names the service.", first.PID),
			explanation: fmt.Sprintf("An update replaced %s. PID %d still runs the version before it.", aiPathText(exe), first.PID),
			evidence:    map[string]any{"process": first.Comm, "pids": pids, "exe_path": exe, "process_user": first.User},
			seed:        exe,
		}))
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 2: forensics.suspicious_shell_lineage (CRITICAL, MITRE T1059.004 / T1190)
// ---------------------------------------------------------------------------

var (
	monitoredServiceParents = map[string]bool{
		"nginx":        true,
		"apache2":      true,
		"httpd":        true,
		"caddy":        true,
		"traefik":      true,
		"envoy":        true,
		"haproxy":      true,
		"java":         true,
		"tomcat":       true,
		"node":         true,
		"nodejs":       true,
		"deno":         true,
		"bun":          true,
		"python":       true,
		"gunicorn":     true,
		"uvicorn":      true,
		"celery":       true,
		"php":          true,
		"php-fpm":      true,
		"ruby":         true,
		"puma":         true,
		"unicorn":      true,
		"postgres":     true,
		"mysqld":       true,
		"mariadbd":     true,
		"redis-server": true,
		"mongod":       true,
		"beam.smp":     true,
		"dotnet":       true,
	}

	suspiciousSpawnedTools = map[string]bool{
		"sh":      true,
		"bash":    true,
		"dash":    true,
		"ash":     true,
		"zsh":     true,
		"ksh":     true,
		"nc":      true,
		"ncat":    true,
		"netcat":  true,
		"curl":    true,
		"wget":    true,
		"socat":   true,
		"perl":    true,
		"busybox": true,
	}
)

// NewSuspiciousShellLineageRule detects web, app, or database servers spawning shells or network transfer tools.
func NewSuspiciousShellLineageRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleSuspiciousShellLineageID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalSuspiciousShellLineage(snap, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalSuspiciousShellLineage(snap Snapshot, now time.Time) []core.Finding {
	procByPID := make(map[int]ProcessRecord, len(snap.Processes))
	for _, p := range snap.Processes {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
	}

	host := snap.TargetID
	var out []core.Finding

	for _, child := range snap.Processes {
		childBase := canonicalProcessName(child)
		if !isSuspiciousSpawnChild(childBase, child.Args) {
			continue
		}

		chain, serviceAnc, ok := findServiceAncestorChain(child, procByPID)
		if !ok {
			continue
		}

		mitre := []string{"T1059.004", "T1190"}
		assetID := fmt.Sprintf("%s:lineage:%d->%d", snap.TargetID, serviceAnc.PID, child.PID)

		f := core.Finding{
			RuleID:   RuleSuspiciousShellLineageID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("%s started %s (PID %d)", serviceAnc.Comm, child.Comm, child.PID),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "process_lineage",
				ID:       assetID,
				Name:     fmt.Sprintf("%s -> %s", serviceAnc.Comm, child.Comm),
				Host:     host,
				Location: child.ExePath,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"process_tree"},
				Detail:   "spawned beneath network-facing application or database service",
			},
			AttackPath:  chain,
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateShellBelowService},
			Explanation: fmt.Sprintf("%s (PID %d) takes requests from outside, and below it runs %s (PID %d): %s", serviceAnc.Comm, serviceAnc.PID, child.Comm, child.PID, child.Args),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"parent_pid":       serviceAnc.PID,
			"parent_comm":      serviceAnc.Comm,
			"parent_exe":       serviceAnc.ExePath,
			"parent_user":      serviceAnc.User,
			"child_pid":        child.PID,
			"child_ppid":       child.PPID,
			"child_comm":       child.Comm,
			"child_args":       child.Args,
			"child_exe":        child.ExePath,
			"child_user":       child.User,
			"lineage":          chain,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(fmt.Sprintf("%d:%s->%d:%s:%s", serviceAnc.PID, serviceAnc.Comm, child.PID, child.Comm, child.Args))
		out = append(out, f)
	}
	return out
}

func canonicalProcessName(p ProcessRecord) string {
	raw := strings.TrimSpace(p.Comm)
	if raw == "" || raw == "unknown" {
		cleanExe := strings.TrimSpace(strings.TrimSuffix(p.ExePath, "(deleted)"))
		raw = path.Base(cleanExe)
	}
	base := strings.ToLower(strings.TrimSuffix(path.Base(raw), ":"))
	switch {
	case strings.HasPrefix(base, "python"):
		return "python"
	case strings.HasPrefix(base, "php-fpm"):
		return "php-fpm"
	case strings.HasPrefix(base, "php"):
		return "php"
	case strings.HasPrefix(base, "postgres"):
		return "postgres"
	case strings.HasPrefix(base, "nginx"):
		return "nginx"
	case strings.HasPrefix(base, "apache2"), strings.HasPrefix(base, "httpd"):
		return "apache2"
	default:
		return base
	}
}

func isSuspiciousSpawnChild(base, args string) bool {
	if suspiciousSpawnedTools[base] {
		return true
	}
	lowerArgs := strings.ToLower(args)
	if (base == "python" || base == "php" || base == "ruby" || base == "node") &&
		(strings.Contains(lowerArgs, "socket.socket") ||
			strings.Contains(lowerArgs, "pty.spawn") ||
			strings.Contains(lowerArgs, "/dev/tcp/") ||
			strings.Contains(lowerArgs, "fsockopen")) {
		return true
	}
	return false
}

func findServiceAncestorChain(child ProcessRecord, procByPID map[int]ProcessRecord) ([]string, ProcessRecord, bool) {
	visited := map[int]bool{child.PID: true}
	revNodes := []ProcessRecord{child}
	curPPID := child.PPID

	for depth := 0; depth < 6 && curPPID > 1; depth++ {
		if visited[curPPID] {
			break
		}
		visited[curPPID] = true
		parent, exists := procByPID[curPPID]
		if !exists {
			break
		}
		revNodes = append(revNodes, parent)
		pBase := canonicalProcessName(parent)
		if monitoredServiceParents[pBase] && !startedByPeople(parent, procByPID) {
			// Ensure a worker process simply forking its own binary (e.g. python -> python without shell/reverse-shell) isn't misflagged.
			if pBase == canonicalProcessName(child) && !suspiciousSpawnedTools[pBase] && !isSuspiciousSpawnChild(pBase, child.Args) {
				return nil, ProcessRecord{}, false
			}
			chain := make([]string, 0, len(revNodes))
			for i := len(revNodes) - 1; i >= 0; i-- {
				n := revNodes[i]
				chain = append(chain, fmt.Sprintf("%s (pid=%d, args=%s)", n.Comm, n.PID, n.Args))
			}
			return chain, parent, !isServiceCommand(child, parent) && !isBuildStep(chain, parent)
		}
		curPPID = parent.PPID
	}
	return nil, ProcessRecord{}, false
}

var (
	// languages run websites, and also what people and schedules start.
	languages = stringSet("python", "node", "nodejs", "deno", "bun", "ruby", "php", "java", "dotnet")
	// devToolRe matches package managers and the servers of editors, which start shells for whoever works on the host.
	devToolRe = regexp.MustCompile(`/(?:npm|npx|yarn|pnpm|corepack)(?:[-./\s]|$)|/\.(?:vscode|vscodium|cursor|windsurf|positron)[a-z-]*-server|/code-server|/JetBrains/`)
	// commanderRe matches programs that are there to start commands, and take none from strangers: supervisors, the agents
	// of clouds and of configuration management, workers of CI, and coding agents.
	commanderRe = regexp.MustCompile(`(?:^|[\s/])(?:supervisord|supervisor\.supervisord|circusd|waagent|WALinuxAgent-\S+|salt-minion|salt-call|ansible[a-z-]*|` +
		`cloud-init|fail2ban-server|certbot|unattended-upgrades?|puppet|chef-client|airflow\s+(?:tasks?|scheduler|celery)|` +
		`bin/(?:claude|codex|gemini|opencode|openclaw|aider))(?:\s|$)|` +
		`/node_modules/(?:@anthropic-ai/claude-code|@openai/codex|@google/gemini-cli|opencode-ai|openclaw)/|/externals/node[0-9]+/bin/node`)
	starters = stringSet("sshd", "sshd-session", "login", "tmux: server", "screen", "cron", "crond", "atd")
)

// startedByPeople reports whether a program in one of languages belongs to a person or a schedule, not to a service.
func startedByPeople(p ProcessRecord, procByPID map[int]ProcessRecord) bool {
	if !languages[canonicalProcessName(p)] {
		return false
	}
	if line := p.ExePath + " " + p.Args; devToolRe.MatchString(line) || commanderRe.MatchString(line) {
		return true
	}
	seen := map[int]bool{}
	for pid := p.PPID; pid > 1 && !seen[pid]; pid = procByPID[pid].PPID {
		seen[pid] = true
		if starters[canonicalProcessName(procByPID[pid])] {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Rule 3: forensics.ld_preload_hook (CRITICAL, MITRE T1574.006)
// ---------------------------------------------------------------------------

// NewLDPreloadHookRule detects userland rootkit hooks registered via non-empty /etc/ld.so.preload.
func NewLDPreloadHookRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleLDPreloadHookID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalLDPreloadHook(snap, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalLDPreloadHook(snap Snapshot, now time.Time) []core.Finding {
	host := snap.TargetID
	var out []core.Finding

	for _, item := range snap.Persistence {
		// The library of a package is there on purpose.
		if item.Kind != "ld_so_preload" || strings.TrimSpace(item.Entry) == "" || !item.Suspicious || ofAgent(item.Entry, snap.Processes) {
			continue
		}
		mitre := []string{"T1574.006"}
		assetID := fmt.Sprintf("%s:ld_preload:%s", snap.TargetID, item.Entry)

		f := core.Finding{
			RuleID:   RuleLDPreloadHookID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("Every program loads a library that no package brought: %s", item.Entry),
			Severity: core.RiskCritical,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "host_file",
				ID:       assetID,
				Name:     "/etc/ld.so.preload",
				Host:     host,
				Location: item.Path,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachLocalOnly,
				Verified: true,
				Sources:  []string{"etc_ld_so_preload"},
			},
			AttackPath: []string{
				"/etc/ld.so.preload",
				item.Entry,
				"global shared-library injection into dynamically linked processes",
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplatePreloadedLibrary},
			Explanation: fmt.Sprintf("/etc/ld.so.preload loads %s into every program that starts. Such a library can hide processes, connections and files.", item.Entry),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"file_path":        item.Path,
			"file_line":        item.Line,
			"hook_library":     item.Entry,
			"shares_line":      item.SharesLine,
			"file_sha256":      item.SHA256,
			"file_attributes":  item.Attributes,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(item.Path + ":" + item.Entry)
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 4: forensics.suspicious_persistence (HIGH/CRITICAL, MITRE T1053.003 / T1543.002)
// ---------------------------------------------------------------------------

// NewSuspiciousPersistenceRule detects malicious cron jobs, systemd units, sshd AuthorizedKeysCommand hooks,
// backdoored shell profiles, and rogue SUID/SGID binaries.
func NewSuspiciousPersistenceRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleSuspiciousPersistenceID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalSuspiciousPersistence(snap, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalSuspiciousPersistence(snap Snapshot, now time.Time) []core.Finding {
	host := snap.TargetID
	var out []core.Finding
	services := make(map[string]int) // by file, the entry with the main program, for which the fix takes the whole file away
	for i, item := range snap.Persistence {
		if _, dup := services[item.Path]; item.Suspicious && startsService(item) && !dup {
			services[item.Path] = i
		}
	}

	for i, item := range snap.Persistence {
		if main, ok := services[item.Path]; item.Kind == "ld_so_preload" || !item.Suspicious || ok && main != i {
			continue
		}

		sev, mitre := persistenceSeverityAndMITRE(item)
		assetID := fmt.Sprintf("%s:persistence:%s:%s", snap.TargetID, item.Kind, item.Path)

		f := core.Finding{
			RuleID:   RuleSuspiciousPersistenceID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("%s %s: %s", persistenceNames[item.Kind], item.Reason, item.Path),
			Severity: sev,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "persistence",
				ID:       assetID,
				Name:     item.Path,
				Host:     host,
				Location: item.Path,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachLocalOnly,
				Verified: true,
				Sources:  []string{"host_persistence"},
			},
			AttackPath: []string{
				fmt.Sprintf("%s (%s)", item.Path, item.Kind),
				defaultStr(item.Entry, item.Reason),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateStartsByItself},
			Explanation: strings.TrimSpace(fmt.Sprintf("%s %s: %s %s", persistenceNames[item.Kind], item.Reason, item.Path, item.Entry)),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		ev := map[string]any{
			"persistence_kind": item.Kind,
			"file_path":        item.Path,
			"file_line":        item.Line,
			"entry":            item.Entry,
			"file_sha256":      item.SHA256,
			"mode":             item.Mode,
			"owner":            item.Owner,
			"home_of":          item.Account,
			"file_attributes":  item.Attributes,
			"reason":           item.Reason,
			"mitre_techniques": mitre,
		}
		if item.Kind == "systemd_unit" {
			ev["timer"], ev["enabled_units"] = unitState(snap, item.Path)
		}
		if item.Reason == signFakeSudo {
			ev["replaces_sudo"] = true
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s", item.Kind, item.Path, item.Entry))
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 5: forensics.container_layer_tamper (HIGH/CRITICAL, MITRE T1505.003, T1098, T1574.006)
// ---------------------------------------------------------------------------

// NewContainerLayerTamperRule reports the containers whose files differ from their image in a way that attackers
// leave behind, one finding for each.
func NewContainerLayerTamperRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleContainerLayerTamperID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalContainerLayerTamper(snap, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalContainerLayerTamper(snap Snapshot, now time.Time) []core.Finding {
	byName := make(map[string][]ContainerDiffItem)
	var names []string
	for _, diff := range snap.ContainerDiffs {
		if !diff.Suspicious {
			continue
		}
		name := defaultStr(diff.ContainerName, diff.ContainerID)
		if byName[name] == nil {
			names = append(names, name)
		}
		byName[name] = append(byName[name], diff)
	}
	var out []core.Finding
	for _, name := range names {
		diffs := byName[name]
		sort.SliceStable(diffs, func(i, j int) bool { return diffs[i].Severity.Weight() > diffs[j].Severity.Weight() })
		first := diffs[0]
		mitre := []string{"T1505.003"}
		impact := core.ImpactServiceCompromise
		var files, lines []string
		for _, diff := range diffs {
			switch diff.Category {
			case "ld_preload":
				mitre, impact = appendUniqueStr(mitre, "T1574.006"), core.ImpactRootOrEscape
			case "identity_tamper":
				mitre, impact = appendUniqueStr(mitre, "T1098"), core.ImpactRootOrEscape
			}
			if len(files) < maxHostFindingFiles {
				files = append(files, diff.Path)
				lines = append(lines, diff.ChangeType+" "+diff.Path)
			}
		}
		title := "Container " + name + " has a file that its image does not have: " + first.Path
		switch {
		case first.Kind == DockerChangeModified:
			title = "Container " + name + " changed a file of its image: " + first.Path
		case first.Kind == DockerChangeDeleted:
			title = "Container " + name + " deleted a file of its image: " + first.Path
		case len(diffs) > 1:
			title = fmt.Sprintf("Container %s has files that its image does not have: %s and %d more", name, first.Path, len(diffs)-1)
		}
		f := core.Finding{
			RuleID:   RuleContainerLayerTamperID,
			Module:   ModuleName,
			Title:    title,
			Severity: first.Severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "container",
				ID:       fmt.Sprintf("%s:container:%s", snap.TargetID, name),
				Name:     name,
				Host:     snap.TargetID,
				Location: first.Path,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"docker_container_changes"},
			},
			AttackPath:  append([]string{fmt.Sprintf("container=%s (image=%s)", name, defaultStr(first.Image, "Unknown"))}, lines...),
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateContainerFiles},
			Explanation: fmt.Sprintf("%s: %s", first.Path, first.Reason),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"container_id":     first.ContainerID,
			"container_name":   name,
			"image":            first.Image,
			"change_type":      first.ChangeType,
			"file_path":        first.Path,
			"files":            files,
			"file_count":       len(diffs),
			"category":         first.Category,
			"reason":           first.Reason,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(name)
		out = append(out, f)
	}
	return out
}

// ---------------------------------------------------------------------------
// Rule 6: forensics.outbound_c2_process (CRITICAL, MITRE T1071)
// ---------------------------------------------------------------------------

var (
	suspiciousC2Ports = map[int]bool{
		1337:  true,
		3333:  true,
		4444:  true,
		4445:  true,
		5555:  true,
		6666:  true,
		6667:  true,
		6697:  true,
		7777:  true,
		8444:  true,
		9001:  true,
		9050:  true,
		14433: true,
		14444: true,
		31337: true,
		45560: true,
	}

	approvedPersistentProcesses = map[string]bool{
		"cloudflared":       true,
		"tailscaled":        true,
		"wireguard":         true,
		"chronyd":           true,
		"ntpd":              true,
		"systemd-timesyncd": true,
	}
)

// NewOutboundC2ProcessRule correlates active bare-IP or anomalous outbound sockets with their owning process and binary path.
func NewOutboundC2ProcessRule() core.Rule {
	return core.RuleFunc{
		RuleID:     RuleOutboundC2ProcessID,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			var findings []core.Finding
			policy := hostPolicyFromConfig(eval.Config)
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, evalOutboundC2Process(snap, policy, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

func evalOutboundC2Process(snap Snapshot, policy hostPolicy, now time.Time) []core.Finding {
	procByPID := make(map[int]ProcessRecord, len(snap.Processes))
	for _, p := range snap.Processes {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
	}

	// Build local listening port index so inbound sessions to local listeners (e.g. sshd:22, nginx:443)
	// are never misclassified as outbound C2 connections.
	listenPorts := make(map[int]bool)
	logins := make(map[netip.Addr]bool)
	for _, s := range snap.Sockets {
		if s.State == "LISTEN" && s.LocalPort > 0 {
			listenPorts[s.LocalPort] = true
		}
		if ip, ok := parseValidNonLocalIP(s.RemoteAddr); ok && strings.HasPrefix(s.ProcessName, "sshd") {
			logins[ip] = true
		}
	}

	host := snap.TargetID
	idx := newHostProcessIndex(snap)
	listeners := listeningPrograms(snap)
	var out []core.Finding

	for _, sock := range snap.Sockets {
		if !isActiveOutboundCandidateState(sock.State) || sock.RemotePort <= 0 {
			continue
		}
		remoteIP, ok := parseValidNonLocalIP(sock.RemoteAddr)
		if !ok {
			continue
		}

		var proc ProcessRecord
		var hasProc bool
		if sock.PID > 0 {
			proc, hasProc = procByPID[sock.PID]
		}
		procName := sock.ProcessName
		exePath := sock.ExePath
		user := sock.User
		if hasProc {
			if procName == "" {
				procName = proc.Comm
			}
			if exePath == "" {
				exePath = proc.ExePath
			}
			if user == "" {
				user = proc.User
			}
		}

		if !hasProc {
			proc = ProcessRecord{PID: sock.PID, Comm: procName, ExePath: exePath, User: user}
		}
		baseName := strings.ToLower(path.Base(defaultStr(procName, exePath)))
		_, _, byService := findServiceAncestorChain(proc, procByPID)
		// These programs load files and open shells, for people as well as for attackers.
		tool := suspiciousSpawnedTools[baseName] && (byService || idx.asWebUser(proc))
		hidden := proc.Memfd || isSuspiciousExePathString(strings.TrimSuffix(exePath, " (deleted)"))
		context := modelCallContext(idx.strongContext(proc), webParents[canonicalProcessName(proc)])
		if isHelper(baseName, exePath) {
			context = slices.DeleteFunc(context, func(s string) bool { return strings.HasPrefix(s, "started by ") })
		}
		procSuspicious := proc.Deleted || hidden || tool || len(context) > 0
		inbound := listenPorts[sock.LocalPort] || (sock.LocalPort == 22 && baseName == "sshd")
		// Whoever connects to a service is its visitor, unless no service runs from such a place.
		if inbound && !hidden {
			continue
		}
		listed := !inbound && policy.maliciousIPs[remoteIP.String()]
		if !procSuspicious && !listed && (approvedPersistentProcesses[baseName] || policy.approvedProcess(baseName, exePath) ||
			policy.approvedEndpoint(remoteIP.String(), sock.RemotePort)) {
			continue
		}

		isPublicIP := !remoteIP.IsPrivate() && !isCarrierGradeNAT(remoteIP)
		// In private networks the same ports belong to MinIO, Portainer and others.
		isC2Port := isPublicIP && !inbound && suspiciousC2Ports[sock.RemotePort] &&
			!egress.UsesPort(baseName, sock.RemotePort) && !egress.IsRelay(baseName, listeners[baseName])
		// Every server has programs that call public services. A public peer alone is no sign.
		compromised := procSuspicious || listed
		if !compromised && !isC2Port {
			continue
		}
		who, peer := defaultStr(procName, "an unknown program"), net.JoinHostPort(remoteIP.String(), strconv.Itoa(sock.RemotePort))
		if len(context) > 0 {
			who += ", which " + programContext(context[0])
		}
		severity, impact := core.RiskCritical, core.ImpactRootOrEscape
		title := fmt.Sprintf("Connection to %s by %s (PID %d)", peer, who, sock.PID)
		switch {
		case inbound:
			title = fmt.Sprintf("Connection from %s to %s (PID %d)", remoteIP, who, sock.PID)
		case listed:
			title = fmt.Sprintf("Connection to %s, listed in egress.malicious_ips, by %s (PID %d)", peer, who, sock.PID)
		case !compromised:
			severity, impact = core.RiskHigh, core.ImpactServiceCompromise
			title = fmt.Sprintf("Connection to %s, a port that backdoors and miners use, by %s (PID %d)", peer, who, sock.PID)
		}

		var reasons []string
		mitre := []string{"T1071"}
		if isPublicIP {
			reasons = append(reasons, "public address")
		}
		if isC2Port {
			reasons = append(reasons, fmt.Sprintf("port %d", sock.RemotePort))
		}
		if listed {
			reasons = append(reasons, "listed in egress.malicious_ips")
		}
		if tool {
			mitre = appendUniqueStr(mitre, "T1059.004")
		}
		if proc.Deleted || proc.Memfd {
			mitre = appendUniqueStr(mitre, "T1055")
		}
		reasons = append(reasons, context...)

		reasonSummary := strings.Join(reasons, "; ")
		assetID := fmt.Sprintf("%s:c2:%d:%s:%d", snap.TargetID, sock.PID, remoteIP.String(), sock.RemotePort)

		f := core.Finding{
			RuleID:   RuleOutboundC2ProcessID,
			Module:   ModuleName,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "network_socket",
				ID:       assetID,
				Name:     fmt.Sprintf("%s (pid=%d) -> %s:%d", defaultStr(procName, "unknown"), sock.PID, remoteIP.String(), sock.RemotePort),
				Host:     host,
				Location: defaultStr(exePath, fmt.Sprintf("%s:%d", sock.LocalAddr, sock.LocalPort)),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicVerified,
				Verified: isPublicIP,
				Sources:  []string{"network_sockets", "procfs"},
			},
			AttackPath: []string{
				fmt.Sprintf("%s (pid=%d, exe=%s)", defaultStr(procName, "unknown"), sock.PID, defaultStr(exePath, "unknown")),
				fmt.Sprintf("%s %s:%d -> %s:%d (%s)", sock.Proto, sock.LocalAddr, sock.LocalPort, remoteIP.String(), sock.RemotePort, sock.State),
			},
			Remediation: core.RemediationPlan{TemplateID: remediation.TemplateConnection},
			Explanation: fmt.Sprintf("%s (PID %d, %s) has a %s connection between %s:%d and %s: %s.", defaultStr(procName, "Unknown"), sock.PID, defaultStr(exePath, "Unknown"), sock.Proto, sock.LocalAddr, sock.LocalPort, peer, reasonSummary),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		ev := map[string]any{
			"proto":            sock.Proto,
			"state":            sock.State,
			"local_addr":       sock.LocalAddr,
			"local_port":       sock.LocalPort,
			"remote_addr":      remoteIP.String(),
			"remote_port":      sock.RemotePort,
			"has_login":        logins[remoteIP],
			"listed":           listed,
			"port_sign":        isC2Port,
			"program_sign":     procSuspicious,
			"program_hidden":   hidden || proc.Deleted || idx.inWebRoot(exePath),
			"pid":              sock.PID,
			"ppid":             proc.PPID,
			"process_name":     procName,
			"exe_path":         exePath,
			"exe_sha256":       proc.SHA256,
			"args":             proc.Args,
			"user":             user,
			"public_remote_ip": isPublicIP,
			"reason":           reasonSummary,
			"mitre_techniques": mitre,
			// Containment and the mission mode read this.
			"active_compromise": compromised,
		}
		if inbound { // containment blocks remote_addr, and whoever connects can be the owner
			ev["peer"] = ev["remote_addr"]
			delete(ev, "remote_addr")
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(fmt.Sprintf("%d:%s:%s:%d", sock.PID, exePath, remoteIP.String(), sock.RemotePort))
		out = append(out, f)
	}
	return out
}

// programContext puts a condition of strongContext into a sentence.
func programContext(s string) string {
	switch s {
	case "program file deleted":
		return "has no file any more"
	case "runs from memory", "runs from a temporary directory", "runs from a web root", "runs as the web server user":
		return s
	}
	return "was " + s
}

func isActiveOutboundCandidateState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "ESTAB", "ESTABLISHED", "SYN-SENT", "SYN_SENT":
		return true
	default:
		return false
	}
}

func parseValidNonLocalIP(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" || trimmed == "0.0.0.0" || trimmed == "::" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return netip.Addr{}, false
	}
	return addr, true
}

func isCarrierGradeNAT(addr netip.Addr) bool {
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return cgnat.Contains(addr)
}

func isSuspiciousExePathString(exe string) bool {
	lower := strings.ToLower(strings.TrimSpace(exe))
	if lower == "" || lower == "unknown" {
		return false
	}
	return strings.Contains(lower, "(deleted)") ||
		strings.Contains(lower, "memfd:") ||
		strings.HasPrefix(lower, "/tmp/") ||
		strings.HasPrefix(lower, "/var/tmp/") ||
		strings.HasPrefix(lower, "/dev/shm/")
}
