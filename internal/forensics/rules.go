package forensics

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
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

// Deterministic Remediation Template IDs for DFIR findings.
const (
	TemplateIsolateProcessID        = "DFIR-01/capture-and-terminate-volatile-process"
	TemplateContainShellLineageID   = "DFIR-02/contain-service-shell-breakout"
	TemplateClearLDPreloadID        = "DFIR-03/remove-ld-preload-hook"
	TemplateRemovePersistenceID     = "DFIR-04/quarantine-persistence-artifact"
	TemplateRebuildContainerImageID = "DFIR-05/quarantine-and-rebuild-tampered-container"
	TemplateBlockOutboundC2ID       = "DFIR-06/sever-c2-egress-and-quarantine-binary"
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
	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	for _, p := range snap.Processes {
		if !p.Deleted && !p.Memfd {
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
			Remediation: core.RemediationPlan{
				TemplateID: TemplateIsolateProcessID,
				Params: map[string]string{
					"pid":      fmt.Sprintf("%d", p.PID),
					"exe_path": p.ExePath,
				},
				Commands: []string{
					fmt.Sprintf("cp /proc/%d/exe /var/backups/kyuu-quarantine-pid-%d.bin", p.PID, p.PID),
					fmt.Sprintf("kill -STOP %d", p.PID),
				},
				Notes: "Preserve /proc/<pid>/exe and memory map into an immutable forensic bundle before terminating the process.",
			},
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

	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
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
			Title:    fmt.Sprintf("Service process %s (PID %d) spawned suspicious utility %s (PID %d)", serviceAnc.Comm, serviceAnc.PID, child.Comm, child.PID),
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
			AttackPath: chain,
			Remediation: core.RemediationPlan{
				TemplateID: TemplateContainShellLineageID,
				Params: map[string]string{
					"parent_pid":  fmt.Sprintf("%d", serviceAnc.PID),
					"parent_comm": serviceAnc.Comm,
					"child_pid":   fmt.Sprintf("%d", child.PID),
					"child_comm":  child.Comm,
				},
				Commands: []string{
					fmt.Sprintf("kill -STOP %d", child.PID),
				},
				Notes: "Capture forensic bundle, inspect application RCE/command-injection logs on parent service, and isolate affected workload.",
			},
			Explanation: fmt.Sprintf("Application/database daemon %s (PID %d) spawned %s (PID %d, args: %q), indicating likely remote code execution or webshell command execution.", serviceAnc.Comm, serviceAnc.PID, child.Comm, child.PID, child.Args),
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
		if monitoredServiceParents[pBase] {
			// Ensure a worker process simply forking its own binary (e.g. python -> python without shell/reverse-shell) isn't misflagged.
			if pBase == canonicalProcessName(child) && !suspiciousSpawnedTools[pBase] && !isSuspiciousSpawnChild(pBase, child.Args) {
				return nil, ProcessRecord{}, false
			}
			chain := make([]string, 0, len(revNodes))
			for i := len(revNodes) - 1; i >= 0; i-- {
				n := revNodes[i]
				chain = append(chain, fmt.Sprintf("%s (pid=%d, args=%s)", n.Comm, n.PID, n.Args))
			}
			return chain, parent, true
		}
		curPPID = parent.PPID
	}
	return nil, ProcessRecord{}, false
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
	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	var out []core.Finding

	for _, item := range snap.Persistence {
		if item.Kind != "ld_so_preload" || strings.TrimSpace(item.Entry) == "" {
			continue
		}
		mitre := []string{"T1574.006"}
		assetID := fmt.Sprintf("%s:ld_preload:%s", snap.TargetID, item.Entry)

		f := core.Finding{
			RuleID:   RuleLDPreloadHookID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("Dynamic linker hijack detected in /etc/ld.so.preload (%s)", item.Entry),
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
			Remediation: core.RemediationPlan{
				TemplateID: TemplateClearLDPreloadID,
				Params: map[string]string{
					"preload_path": item.Path,
					"hook_library": item.Entry,
				},
				Commands: []string{
					"cp /etc/ld.so.preload /var/backups/kyuu-ld.so.preload.bak",
					": > /etc/ld.so.preload",
				},
				Notes: "Use statically linked busybox/utilities if dynamic binaries are subverted by the preloaded shared object, and rebuild host from clean image.",
			},
			Explanation: fmt.Sprintf("/etc/ld.so.preload loads %q into every dynamically linked process on host %s, commonly used by userland rootkits to hide processes, sockets, and files.", item.Entry, host),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"file_path":        item.Path,
			"hook_library":     item.Entry,
			"file_sha256":      item.SHA256,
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
	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	var out []core.Finding

	for _, item := range snap.Persistence {
		if item.Kind == "ld_so_preload" {
			continue
		}
		susp, reason := item.Suspicious, item.Reason
		if !susp {
			switch item.Kind {
			case "cron", "systemd_unit":
				susp, reason = classifyPersistenceCommand(item.Kind, item.Entry)
			case "sshd_config":
				susp, reason = classifySSHDirective(item.Entry)
			case "shell_profile":
				susp, reason = classifyShellProfileEntry(item.Entry)
			case "suid_sgid":
				susp, reason = classifySUIDPath(item.Path)
			}
		}
		if !susp {
			continue
		}

		sev, mitre := persistenceSeverityAndMITRE(item)
		assetID := fmt.Sprintf("%s:persistence:%s:%s", snap.TargetID, item.Kind, item.Path)

		f := core.Finding{
			RuleID:   RuleSuspiciousPersistenceID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("Suspicious %s persistence detected in %s", item.Kind, item.Path),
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
				defaultStr(item.Entry, reason),
			},
			Remediation: core.RemediationPlan{
				TemplateID: TemplateRemovePersistenceID,
				Params: map[string]string{
					"kind": item.Kind,
					"path": item.Path,
				},
				Commands: []string{
					fmt.Sprintf("cp %s /var/backups/kyuu-persistence-quarantine.bak", item.Path),
				},
				Notes: "Preserve the malicious persistence entry in the forensic bundle before disabling or removing it.",
			},
			Explanation: defaultStr(reason, fmt.Sprintf("Suspicious %s persistence artifact found at %s.", item.Kind, item.Path)),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"persistence_kind": item.Kind,
			"file_path":        item.Path,
			"entry":            item.Entry,
			"file_sha256":      item.SHA256,
			"mode":             item.Mode,
			"owner":            item.Owner,
			"reason":           reason,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(fmt.Sprintf("%s:%s:%s", item.Kind, item.Path, item.Entry))
		out = append(out, f)
	}
	return out
}

func persistenceSeverityAndMITRE(item PersistenceItem) (core.RiskLevel, []string) {
	lower := strings.ToLower(item.Entry + " " + item.Path)
	isHighConfidencePayload := strings.Contains(lower, "/tmp/") ||
		strings.Contains(lower, "/var/tmp/") ||
		strings.Contains(lower, "/dev/shm/") ||
		strings.Contains(lower, "| sh") ||
		strings.Contains(lower, "|sh") ||
		strings.Contains(lower, "| bash") ||
		strings.Contains(lower, "|bash") ||
		strings.Contains(lower, "base64 -d") ||
		strings.Contains(lower, "base64 --decode") ||
		strings.Contains(lower, "/dev/tcp/") ||
		strings.Contains(lower, "nc -e") ||
		strings.Contains(lower, "ncat -e")

	switch item.Kind {
	case "cron":
		sev := core.RiskHigh
		if isHighConfidencePayload {
			sev = core.RiskCritical
		}
		return sev, []string{"T1053.003"}
	case "systemd_unit":
		sev := core.RiskHigh
		if isHighConfidencePayload {
			sev = core.RiskCritical
		}
		return sev, []string{"T1543.002"}
	case "sshd_config":
		sev := core.RiskHigh
		if isHighConfidencePayload {
			sev = core.RiskCritical
		}
		return sev, []string{"T1098.004", "T1543.002"}
	case "suid_sgid":
		pLower := strings.ToLower(item.Path)
		if strings.HasPrefix(pLower, "/tmp/") || strings.HasPrefix(pLower, "/var/tmp/") || strings.HasPrefix(pLower, "/dev/shm/") {
			return core.RiskCritical, []string{"T1548.001"}
		}
		return core.RiskHigh, []string{"T1548.001"}
	default: // shell_profile
		sev := core.RiskHigh
		if isHighConfidencePayload || strings.Contains(lower, "ld_preload") {
			sev = core.RiskCritical
		}
		return sev, []string{"T1546.004", "T1053.003"}
	}
}

// ---------------------------------------------------------------------------
// Rule 5: forensics.container_layer_tamper (HIGH/CRITICAL, MITRE T1505.003)
// ---------------------------------------------------------------------------

// NewContainerLayerTamperRule detects webshells, dropped executables, or tampered identity/preload files
// inside running container writable upperdirs.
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
	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	var out []core.Finding

	for _, diff := range snap.ContainerDiffs {
		if !diff.Suspicious {
			continue
		}
		sev := diff.Severity
		if sev != core.RiskCritical && sev != core.RiskHigh {
			sev = core.RiskHigh
		}
		mitre := []string{"T1505.003"}
		switch diff.Category {
		case "ld_preload":
			mitre = []string{"T1574.006", "T1505.003"}
		case "identity_tamper":
			mitre = []string{"T1098", "T1505.003"}
		}

		cname := defaultStr(diff.ContainerName, diff.ContainerID)
		assetID := fmt.Sprintf("%s:container:%s:%s", snap.TargetID, cname, diff.Path)
		impact := core.ImpactServiceCompromise
		if diff.Category == "ld_preload" || diff.Category == "identity_tamper" {
			impact = core.ImpactRootOrEscape
		}

		f := core.Finding{
			RuleID:   RuleContainerLayerTamperID,
			Module:   ModuleName,
			Title:    fmt.Sprintf("Container upperdir tamper (%s) in %s: %s (%s)", diff.Category, cname, diff.Path, diff.ChangeType),
			Severity: sev,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "container",
				ID:       assetID,
				Name:     cname,
				Host:     host,
				Location: diff.Path,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachPublicInferred,
				Verified: false,
				Sources:  []string{"docker_container_changes"},
			},
			AttackPath: []string{
				fmt.Sprintf("container=%s (image=%s)", cname, defaultStr(diff.Image, "unknown")),
				fmt.Sprintf("%s %s (%s)", diff.ChangeType, diff.Path, diff.Category),
			},
			Remediation: core.RemediationPlan{
				TemplateID: TemplateRebuildContainerImageID,
				Params: map[string]string{
					"container": cname,
					"file_path": diff.Path,
				},
				Commands: []string{
					fmt.Sprintf("docker pause %s", cname),
				},
				Notes: "Pause (do not rm) the tampered container to preserve volatile memory and upperdir evidence, then redeploy from an immutable signed image.",
			},
			Explanation: defaultStr(diff.Reason, fmt.Sprintf("Container %s exhibits suspicious upperdir %s at %s.", cname, diff.ChangeType, diff.Path)),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"container_id":     diff.ContainerID,
			"container_name":   cname,
			"image":            diff.Image,
			"change_kind":      diff.Kind,
			"change_type":      diff.ChangeType,
			"file_path":        diff.Path,
			"category":         diff.Category,
			"reason":           diff.Reason,
			"mitre_techniques": mitre,
		})
		f.EnsureFingerprint(fmt.Sprintf("%s:%d:%s", cname, diff.Kind, diff.Path))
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
	for _, s := range snap.Sockets {
		if s.State == "LISTEN" && s.LocalPort > 0 {
			listenPorts[s.LocalPort] = true
		}
	}

	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	idx := newHostProcessIndex(snap)
	modelAPIs := modelAPIAddresses(snap)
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

		baseName := strings.ToLower(path.Base(defaultStr(procName, exePath)))
		procSuspicious := (hasProc && (proc.Deleted || proc.Memfd || proc.SuspiciousPath)) ||
			isSuspiciousExePathString(exePath) ||
			suspiciousSpawnedTools[baseName]

		// Exclude inbound connections accepted on a local listening port (unless owned by a deleted/memfd/shell process).
		if !procSuspicious {
			if listenPorts[sock.LocalPort] || (sock.LocalPort == 22 && baseName == "sshd") {
				continue
			}
			if approvedPersistentProcesses[baseName] || policy.approvedProcess(baseName, exePath) ||
				policy.approvedEndpoint(remoteIP.String(), sock.RemotePort) {
				continue
			}
		}

		isPublicIP := !remoteIP.IsPrivate() && !isCarrierGradeNAT(remoteIP)
		isC2Port := suspiciousC2Ports[sock.RemotePort]

		if !procSuspicious && !isC2Port && !isPublicIP {
			continue
		}

		// Every server has programs that call public services. A public peer alone is not a compromise.
		if !hasProc {
			proc = ProcessRecord{PID: sock.PID, Comm: procName, ExePath: exePath, User: user}
		}
		context := modelCallContext(idx.strongContext(proc), webParents[canonicalProcessName(proc)])
		compromised := procSuspicious || isC2Port || len(context) > 0
		if !compromised && modelAPIs[remoteIP.String()] {
			continue // reported by forensics.model_api_connection
		}
		severity, impact := core.RiskCritical, core.ImpactRootOrEscape
		title := fmt.Sprintf("Outbound C2 / anomalous bare-IP socket %s:%d owned by %s (PID %d)", remoteIP.String(), sock.RemotePort, defaultStr(procName, "unknown"), sock.PID)
		commands := []string{
			fmt.Sprintf("nft add rule inet filter output ip daddr %s drop", remoteIP.String()),
			fmt.Sprintf("kill -STOP %d", sock.PID),
		}
		notes := "Seal pre-containment forensic evidence first, block outbound C2 IP at host/edge firewall, and suspend owning process."
		if !compromised {
			severity, impact = core.RiskMedium, core.ImpactServiceCompromise
			title = fmt.Sprintf("Connection to public address %s:%d by %s (PID %d)", remoteIP.String(), sock.RemotePort, defaultStr(procName, "unknown"), sock.PID)
			commands = nil
			notes = "Ask the owner of the host which application uses this address. If it is expected, add the address to egress.approved_endpoints or the program to egress.approved_persistent_processes."
		}

		var reasons []string
		mitre := []string{"T1071"}
		if isPublicIP {
			reasons = append(reasons, fmt.Sprintf("active bare-IP session to %s:%d", remoteIP.String(), sock.RemotePort))
		}
		if isC2Port {
			reasons = append(reasons, fmt.Sprintf("high-risk C2/backdoor port %d", sock.RemotePort))
		}
		if procSuspicious {
			reasons = append(reasons, fmt.Sprintf("anomalous owning process %s (exe=%s)", defaultStr(procName, "unknown"), defaultStr(exePath, "unknown")))
			if suspiciousSpawnedTools[baseName] {
				mitre = appendUniqueStr(mitre, "T1059.004")
			}
			if hasProc && (proc.Deleted || proc.Memfd) {
				mitre = appendUniqueStr(mitre, "T1055")
			}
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
			Remediation: core.RemediationPlan{
				TemplateID: TemplateBlockOutboundC2ID,
				Params: map[string]string{
					"remote_ip":   remoteIP.String(),
					"remote_port": fmt.Sprintf("%d", sock.RemotePort),
					"pid":         fmt.Sprintf("%d", sock.PID),
				},
				Commands: commands,
				Notes:    notes,
			},
			Explanation: fmt.Sprintf("Active %s connection from %s:%d to %s:%d owned by PID %d (%s, binary %q): %s.", sock.Proto, sock.LocalAddr, sock.LocalPort, remoteIP.String(), sock.RemotePort, sock.PID, defaultStr(procName, "unknown"), defaultStr(exePath, "unknown"), reasonSummary),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(map[string]any{
			"proto":            sock.Proto,
			"state":            sock.State,
			"local_addr":       sock.LocalAddr,
			"local_port":       sock.LocalPort,
			"remote_addr":      remoteIP.String(),
			"remote_port":      sock.RemotePort,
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
		})
		f.EnsureFingerprint(fmt.Sprintf("%d:%s:%s:%d", sock.PID, exePath, remoteIP.String(), sock.RemotePort))
		out = append(out, f)
	}
	return out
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
