package forensics

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const stixTimestampLayout = "2006-01-02T15:04:05.000Z"

// TimelineEvent represents one chronological UTC event in a reconstructed DFIR incident timeline.
type TimelineEvent struct {
	ID              string         `json:"id"`
	Timestamp       time.Time      `json:"timestamp"`
	Source          string         `json:"source"` // "auth", "filesystem", "persistence", "process", "network", "container", "finding", "ai_service", "canary_trap"
	Kind            string         `json:"kind"`
	Severity        core.RiskLevel `json:"severity"`
	TargetID        string         `json:"target_id,omitempty"`
	Host            string         `json:"host,omitempty"`
	Actor           string         `json:"actor,omitempty"`
	Subject         string         `json:"subject,omitempty"`
	Summary         string         `json:"summary"`
	MITRETechniques []string       `json:"mitre_techniques,omitempty"`
	CausalChain     []string       `json:"causal_chain,omitempty"`
	ParentEventID   string         `json:"parent_event_id,omitempty"`
	RelatedIDs      []string       `json:"related_ids,omitempty"`
	Evidence        map[string]any `json:"evidence,omitempty"`
}

type mitreTechniqueMeta struct {
	Name   string
	Tactic string
	URL    string
}

var mitreCatalog = map[string]mitreTechniqueMeta{
	"T1055":     {Name: "Process Injection", Tactic: "defense-evasion", URL: "https://attack.mitre.org/techniques/T1055/"},
	"T1620":     {Name: "Reflective Code Loading", Tactic: "defense-evasion", URL: "https://attack.mitre.org/techniques/T1620/"},
	"T1059.004": {Name: "Command and Scripting Interpreter: Unix Shell", Tactic: "execution", URL: "https://attack.mitre.org/techniques/T1059/004/"},
	"T1190":     {Name: "Exploit Public-Facing Application", Tactic: "initial-access", URL: "https://attack.mitre.org/techniques/T1190/"},
	"T1574.006": {Name: "Hijack Execution Flow: Dynamic Linker Hijacking", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1574/006/"},
	"T1053.003": {Name: "Scheduled Task/Job: Cron", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1053/003/"},
	"T1543.002": {Name: "Create or Modify System Process: Systemd Service", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1543/002/"},
	"T1505.003": {Name: "Server Software Component: Web Shell", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1505/003/"},
	"T1056.003": {Name: "Input Capture: Web Portal Capture", Tactic: "credential-access", URL: "https://attack.mitre.org/techniques/T1056/003/"},
	"T1071":     {Name: "Application Layer Protocol", Tactic: "command-and-control", URL: "https://attack.mitre.org/techniques/T1071/"},
	"T1078":     {Name: "Valid Accounts", Tactic: "initial-access", URL: "https://attack.mitre.org/techniques/T1078/"},
	"T1021.004": {Name: "Remote Services: SSH", Tactic: "lateral-movement", URL: "https://attack.mitre.org/techniques/T1021/004/"},
	"T1110":     {Name: "Brute Force", Tactic: "credential-access", URL: "https://attack.mitre.org/techniques/T1110/"},
	"T1548.001": {Name: "Abuse Elevation Control Mechanism: Setuid and Setgid", Tactic: "privilege-escalation", URL: "https://attack.mitre.org/techniques/T1548/001/"},
	"T1548.003": {Name: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", Tactic: "privilege-escalation", URL: "https://attack.mitre.org/techniques/T1548/003/"},
	"T1136.001": {Name: "Create Account: Local Account", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1136/001/"},
	"T1098":     {Name: "Account Manipulation", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1098/"},
	"T1098.004": {Name: "Account Manipulation: SSH Authorized Keys", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1098/004/"},
	"T1546.004": {Name: "Event Triggered Execution: Unix Shell Configuration Modification", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1546/004/"},
	"T1552.001": {Name: "Unsecured Credentials: Credentials In Files", Tactic: "credential-access", URL: "https://attack.mitre.org/techniques/T1552/001/"},
	"T1595.002": {Name: "Active Scanning: Vulnerability Scanning", Tactic: "reconnaissance", URL: "https://attack.mitre.org/techniques/T1595/002/"},
	"T1070.002": {Name: "Indicator Removal: Clear Linux or Mac System Logs", Tactic: "defense-evasion", URL: "https://attack.mitre.org/techniques/T1070/002/"},
	"T1059":     {Name: "Command and Scripting Interpreter", Tactic: "execution", URL: "https://attack.mitre.org/techniques/T1059/"},
	"T1059.006": {Name: "Command and Scripting Interpreter: Python", Tactic: "execution", URL: "https://attack.mitre.org/techniques/T1059/006/"},
	"T1105":     {Name: "Ingress Tool Transfer", Tactic: "command-and-control", URL: "https://attack.mitre.org/techniques/T1105/"},
	"T1136":     {Name: "Create Account", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1136/"},
	"T1505":     {Name: "Server Software Component", Tactic: "persistence", URL: "https://attack.mitre.org/techniques/T1505/"},
	"T1552.005": {Name: "Unsecured Credentials: Cloud Instance Metadata API", Tactic: "credential-access", URL: "https://attack.mitre.org/techniques/T1552/005/"},
	"T1036.004": {Name: "Masquerading: Masquerade Task or Service", Tactic: "defense-evasion", URL: "https://attack.mitre.org/techniques/T1036/004/"},
	"T1036.005": {Name: "Masquerading: Match Legitimate Resource Name or Location", Tactic: "defense-evasion", URL: "https://attack.mitre.org/techniques/T1036/005/"},
	"T1071.001": {Name: "Application Layer Protocol: Web Protocols", Tactic: "command-and-control", URL: "https://attack.mitre.org/techniques/T1071/001/"},
	"T1219":     {Name: "Remote Access Tools", Tactic: "command-and-control", URL: "https://attack.mitre.org/techniques/T1219/"},
	"T1572":     {Name: "Protocol Tunneling", Tactic: "command-and-control", URL: "https://attack.mitre.org/techniques/T1572/"},
	"T1567":     {Name: "Exfiltration Over Web Service", Tactic: "exfiltration", URL: "https://attack.mitre.org/techniques/T1567/"},
}

func lookupMITREMeta(techID string) mitreTechniqueMeta {
	if m, ok := mitreCatalog[techID]; ok {
		return m
	}
	urlSuffix := strings.ReplaceAll(techID, ".", "/")
	return mitreTechniqueMeta{
		Name:   "MITRE ATT&CK Technique " + techID,
		Tactic: "execution",
		URL:    "https://attack.mitre.org/techniques/" + urlSuffix + "/",
	}
}

// BuildIncidentTimeline merges forensic snapshot events, deterministic core.Finding items,
// and canary core.TrapTriggerEvent callbacks into a chronologically sorted UTC timeline
// enriched with MITRE ATT&CK technique tags and cross-event causal chains.
func BuildIncidentTimeline(snap Snapshot, findings []core.Finding, traps []core.TrapTriggerEvent) []TimelineEvent {
	tid := defaultStr(snap.TargetID, snap.Meta.Hostname)
	host := defaultStr(snap.Meta.Hostname, tid)

	baseStart := snap.Meta.StartedAt.UTC()
	if baseStart.IsZero() {
		baseStart = time.Now().UTC()
	}
	baseEnd := snap.Meta.CompletedAt.UTC()
	if baseEnd.IsZero() {
		baseEnd = baseStart
	}

	var events []TimelineEvent

	// 1. Authentication & privilege log events
	for i, ae := range snap.AuthEvents {
		ts := ae.Timestamp.UTC()
		if ts.IsZero() {
			ts = baseStart
		}
		sev, mitre, summary := classifyAuthTimelineEvent(ae)
		evID := timelineHashID("auth", fmt.Sprintf("%d:%s:%s:%s", i, ae.EventType, ae.User, ts.Format(time.RFC3339Nano)))
		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "auth",
			Kind:            "auth." + ae.EventType,
			Severity:        sev,
			TargetID:        tid,
			Host:            host,
			Actor:           defaultStr(ae.SourceIP, ae.User),
			Subject:         defaultStr(ae.User, ae.Command),
			Summary:         summary,
			MITRETechniques: mitre,
			Evidence: core.SanitizeEvidence(map[string]any{
				"event_type": ae.EventType,
				"user":       ae.User,
				"target":     ae.Target,
				"source_ip":  ae.SourceIP,
				"command":    ae.Command,
				"success":    ae.Success,
			}),
		})
	}

	// 2. Critical MACB filesystem modification timestamps
	for _, ft := range snap.FileTimestamps {
		ts := ft.MTime.UTC()
		if ft.CTime.After(ft.MTime) {
			ts = ft.CTime.UTC()
		}
		if ts.IsZero() {
			continue
		}
		mitre, sev := classifyFileTimestampMITRE(ft.Path)
		evID := timelineHashID("fs", ft.Path+":"+ts.Format(time.RFC3339Nano))
		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "filesystem",
			Kind:            "filesystem.macb_timestamp",
			Severity:        sev,
			TargetID:        tid,
			Host:            host,
			Subject:         ft.Path,
			Summary:         fmt.Sprintf("Critical file %s modified/changed (mtime=%s, ctime=%s, mode=%s)", ft.Path, ft.MTime.UTC().Format(time.RFC3339), ft.CTime.UTC().Format(time.RFC3339), ft.Mode),
			MITRETechniques: mitre,
			Evidence: core.SanitizeEvidence(map[string]any{
				"file_path":  ft.Path,
				"mtime":      ft.MTime.UTC().Format(time.RFC3339),
				"ctime":      ft.CTime.UTC().Format(time.RFC3339),
				"mode":       ft.Mode,
				"uid":        ft.UID,
				"size_bytes": ft.Size,
			}),
		})
	}

	// 3. Suspicious persistence records
	for i, item := range snap.Persistence {
		if !item.Suspicious {
			continue
		}
		ts := baseStart
		if item.ModifiedAt != nil && !item.ModifiedAt.IsZero() {
			ts = item.ModifiedAt.UTC()
		}
		sev := core.RiskCritical
		var mitre []string
		if item.Kind == "ld_so_preload" {
			mitre = []string{"T1574.006"}
		} else {
			sev, mitre = persistenceSeverityAndMITRE(item)
		}
		evID := timelineHashID("persist", fmt.Sprintf("%d:%s:%s", i, item.Kind, item.Path))
		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "persistence",
			Kind:            "persistence." + item.Kind,
			Severity:        sev,
			TargetID:        tid,
			Host:            host,
			Subject:         item.Path,
			Summary:         fmt.Sprintf("Suspicious %s persistence at %s: %s", item.Kind, item.Path, defaultStr(item.Reason, item.Entry)),
			MITRETechniques: mitre,
			CausalChain:     []string{item.Path, defaultStr(item.Entry, item.Reason)},
			Evidence: core.SanitizeEvidence(map[string]any{
				"persistence_kind": item.Kind,
				"file_path":        item.Path,
				"entry":            item.Entry,
				"file_sha256":      item.SHA256,
			}),
		})
	}

	// 4. Suspicious running processes
	procEventIDByPID := make(map[int]string)
	procByPID := make(map[int]ProcessRecord, len(snap.Processes))
	for _, p := range snap.Processes {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
	}
	for _, p := range snap.Processes {
		if !p.Deleted && !p.Memfd && !p.SuspiciousPath {
			continue
		}
		ts := baseStart
		if parsedStart, ok := parseUTCOrFlexibleTime(p.StartTime, baseStart.Year()); ok {
			ts = parsedStart.UTC()
		}
		var mitre []string
		if p.Deleted || p.Memfd {
			mitre = []string{"T1620", "T1055"}
		} else {
			mitre = []string{"T1059.004"}
		}
		evID := timelineHashID("proc", fmt.Sprintf("%d:%s:%s", p.PID, p.Comm, p.ExePath))
		procEventIDByPID[p.PID] = evID

		var chain []string
		if parent, ok := procByPID[p.PPID]; ok {
			chain = append(chain, fmt.Sprintf("%s (pid=%d)", parent.Comm, parent.PID))
		}
		chain = append(chain, fmt.Sprintf("%s (pid=%d, exe=%s)", p.Comm, p.PID, p.ExePath))

		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "process",
			Kind:            "process.anomalous_binary",
			Severity:        core.RiskCritical,
			TargetID:        tid,
			Host:            host,
			Actor:           p.User,
			Subject:         fmt.Sprintf("%s (pid=%d)", p.Comm, p.PID),
			Summary:         fmt.Sprintf("Anomalous process %s (PID %d, PPID %d) executing %s", p.Comm, p.PID, p.PPID, p.ExePath),
			MITRETechniques: mitre,
			CausalChain:     chain,
			Evidence: core.SanitizeEvidence(map[string]any{
				"pid":        p.PID,
				"ppid":       p.PPID,
				"comm":       p.Comm,
				"args":       p.Args,
				"exe_path":   p.ExePath,
				"exe_sha256": p.SHA256,
				"flags":      p.Flags,
			}),
		})
	}

	// 5. Suspicious container upperdir diffs
	for i, diff := range snap.ContainerDiffs {
		if !diff.Suspicious {
			continue
		}
		mitre := []string{"T1505.003"}
		if diff.Category == "ld_preload" {
			mitre = []string{"T1574.006", "T1505.003"}
		}
		cname := defaultStr(diff.ContainerName, diff.ContainerID)
		evID := timelineHashID("container", fmt.Sprintf("%d:%s:%s", i, cname, diff.Path))
		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       baseStart,
			Source:          "container",
			Kind:            "container." + diff.Category,
			Severity:        diff.Severity,
			TargetID:        tid,
			Host:            host,
			Subject:         cname + ":" + diff.Path,
			Summary:         fmt.Sprintf("Container %s upperdir %s: %s (%s)", cname, diff.ChangeType, diff.Path, diff.Category),
			MITRETechniques: mitre,
			CausalChain:     []string{fmt.Sprintf("container:%s", cname), fmt.Sprintf("%s:%s", diff.ChangeType, diff.Path)},
			Evidence: core.SanitizeEvidence(map[string]any{
				"container_id":   diff.ContainerID,
				"container_name": cname,
				"file_path":      diff.Path,
				"category":       diff.Category,
				"change_type":    diff.ChangeType,
			}),
		})
	}

	// 6. Deterministic core.Finding items
	for i, f := range findings {
		ts := f.FirstSeenAt.UTC()
		if ts.IsZero() {
			ts = f.LastSeenAt.UTC()
		}
		if ts.IsZero() {
			ts = baseEnd
		}
		mitre := ExtractFindingMITRE(f)
		evID := timelineHashID("finding", fmt.Sprintf("%d:%s:%s", i, f.RuleID, f.ID))
		var actor string
		if f.Evidence != nil {
			actor = defaultStr(mapStr(f.Evidence, "remote_addr"), mapStr(f.Evidence, "user"))
		}
		var parentID string
		if f.Evidence != nil {
			if pid := mapInt(f.Evidence, "pid"); pid > 0 {
				parentID = procEventIDByPID[pid]
			} else if cpid := mapInt(f.Evidence, "child_pid"); cpid > 0 {
				parentID = procEventIDByPID[cpid]
			}
		}
		if aiEv, ok := aiServiceTimelineEvent(i, f, tid, host, mitre); ok {
			events = append(events, aiEv)
			if parentID == "" {
				parentID = aiEv.ID
			}
		}

		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "finding",
			Kind:            "finding." + f.RuleID,
			Severity:        f.Severity,
			TargetID:        defaultStr(tid, f.Asset.Host),
			Host:            defaultStr(f.Asset.Host, host),
			Actor:           actor,
			Subject:         defaultStr(f.Asset.Name, f.Asset.ID),
			Summary:         core.SanitizeUntrustedText(f.Title, 300),
			MITRETechniques: mitre,
			CausalChain:     append([]string(nil), f.AttackPath...),
			ParentEventID:   parentID,
			Evidence:        core.SanitizeEvidence(f.Evidence),
		})
	}

	// 7. Canary decoy core.TrapTriggerEvent items
	for i, tr := range traps {
		ts := tr.TriggeredAt.UTC()
		if ts.IsZero() {
			ts = baseEnd
		}
		sev := core.RiskRecon
		mitre := []string{"T1595.002"}
		if tr.Kind == core.TrapEventIntrusion || tr.Tier == core.TrapTierInternal {
			sev = core.RiskIntrusion
			mitre = []string{"T1552.001", "T1078"}
		}
		safeIP := core.SanitizeUntrustedText(tr.SourceIP, 64)
		safeRoute := core.SanitizeUntrustedText(tr.RoutePath, 128)
		safeSummary := core.SanitizeUntrustedText(tr.RequestSummary, 200)
		trapHost := defaultStr(core.SanitizeUntrustedText(tr.Host, 128), host)

		evID := timelineHashID("trap", fmt.Sprintf("%d:%s:%s:%s", i, tr.ID, tr.TrapID, ts.Format(time.RFC3339Nano)))
		chain := []string{
			fmt.Sprintf("source_ip=%s", defaultStr(safeIP, "unknown")),
			fmt.Sprintf("trap=%s (tier=%s, kind=%s)", defaultStr(tr.TrapID, tr.TokenID), tr.Tier, tr.Kind),
		}
		if safeRoute != "" {
			chain = append(chain, "route="+safeRoute)
		}

		events = append(events, TimelineEvent{
			ID:              evID,
			Timestamp:       ts,
			Source:          "canary_trap",
			Kind:            "trap." + string(defaultStr(string(tr.Kind), "trigger")),
			Severity:        sev,
			TargetID:        tid,
			Host:            trapHost,
			Actor:           safeIP,
			Subject:         defaultStr(tr.TrapID, tr.TokenID),
			Summary:         fmt.Sprintf("Canary trap %s (%s) triggered from %s %s", defaultStr(tr.TrapID, tr.TokenID), tr.Tier, defaultStr(safeIP, "unknown"), safeSummary),
			MITRETechniques: mitre,
			CausalChain:     chain,
			Evidence: core.SanitizeEvidence(map[string]any{
				"trap_id":         tr.TrapID,
				"token_id":        tr.TokenID,
				"tier":            string(tr.Tier),
				"event_kind":      string(tr.Kind),
				"source_ip":       safeIP,
				"asn":             core.SanitizeUntrustedText(tr.ASN, 64),
				"country":         core.SanitizeUntrustedText(tr.Country, 32),
				"user_agent":      core.SanitizeUntrustedText(tr.UserAgent, 160),
				"route_path":      safeRoute,
				"request_summary": safeSummary,
				"self_test":       tr.SelfTest,
				"public_scanner":  tr.PublicScanner,
			}),
		})
	}

	// Sort strictly chronologically in UTC.
	sort.Slice(events, func(i, j int) bool {
		ti := events[i].Timestamp.UTC()
		tj := events[j].Timestamp.UTC()
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		ri := timelineSourcePriority(events[i].Source)
		rj := timelineSourcePriority(events[j].Source)
		if ri != rj {
			return ri < rj
		}
		if events[i].Kind != events[j].Kind {
			return events[i].Kind < events[j].Kind
		}
		return events[i].ID < events[j].ID
	})

	// Cross-correlate causal chains across sorted events sharing the same non-empty external Actor IP.
	firstEventByIP := make(map[string]int)
	for i := range events {
		events[i].Timestamp = events[i].Timestamp.UTC()
		actor := strings.TrimSpace(events[i].Actor)
		if addr, err := netip.ParseAddr(actor); err == nil && !addr.IsLoopback() && !addr.IsUnspecified() {
			ipKey := addr.Unmap().String()
			if prevIdx, seen := firstEventByIP[ipKey]; seen && prevIdx != i {
				prev := events[prevIdx]
				if events[i].ParentEventID == "" {
					events[i].ParentEventID = prev.ID
				}
				events[i].RelatedIDs = appendUniqueStr(events[i].RelatedIDs, prev.ID)
				events[prevIdx].RelatedIDs = appendUniqueStr(events[prevIdx].RelatedIDs, events[i].ID)
				step := fmt.Sprintf("correlated_actor=%s (prior=%s@%s)", ipKey, prev.Kind, prev.Timestamp.Format(time.RFC3339))
				events[i].CausalChain = appendUniqueStr(events[i].CausalChain, step)
			} else if !seen {
				firstEventByIP[ipKey] = i
			}
		}
	}

	return events
}

func classifyAuthTimelineEvent(ae AuthEvent) (core.RiskLevel, []string, string) {
	switch ae.EventType {
	case "ssh_accepted":
		return core.RiskMedium, []string{"T1078", "T1021.004"},
			fmt.Sprintf("Accepted SSH login for %s from %s", defaultStr(ae.User, "unknown"), defaultStr(ae.SourceIP, "unknown"))
	case "ssh_failed":
		return core.RiskLow, []string{"T1110"},
			fmt.Sprintf("Failed SSH authentication for %s from %s", defaultStr(ae.User, "unknown"), defaultStr(ae.SourceIP, "unknown"))
	case "sudo_exec":
		sev := core.RiskMedium
		lowCmd := strings.ToLower(ae.Command)
		if strings.Contains(lowCmd, "/tmp/") || strings.Contains(lowCmd, "/dev/shm/") ||
			strings.Contains(lowCmd, "chmod +s") || strings.Contains(lowCmd, "ld.so.preload") ||
			strings.Contains(lowCmd, "/bin/bash") || strings.Contains(lowCmd, "/bin/sh") {
			sev = core.RiskHigh
		}
		return sev, []string{"T1548.003"},
			fmt.Sprintf("Sudo command executed by %s as %s: %s", defaultStr(ae.User, "unknown"), defaultStr(ae.Target, "root"), ae.Command)
	case "user_mgmt":
		return core.RiskHigh, []string{"T1136.001", "T1098"},
			fmt.Sprintf("Account management action (%s): %s", defaultStr(ae.Command, "usermod"), ae.Detail)
	default:
		return core.RiskLow, nil, defaultStr(ae.Detail, "Authentication event")
	}
}

func classifyFileTimestampMITRE(filePath string) ([]string, core.RiskLevel) {
	lower := strings.ToLower(filePath)
	switch {
	case lower == "/etc/ld.so.preload":
		return []string{"T1574.006"}, core.RiskHigh
	case strings.HasSuffix(lower, "/authorized_keys"):
		return []string{"T1098.004"}, core.RiskMedium
	case lower == "/etc/crontab":
		return []string{"T1053.003"}, core.RiskLow
	case lower == "/etc/passwd" || lower == "/etc/shadow" || lower == "/etc/sudoers":
		return []string{"T1098"}, core.RiskMedium
	default:
		return nil, core.RiskLow
	}
}

func timelineSourcePriority(source string) int {
	switch source {
	case "auth":
		return 1
	case "canary_trap":
		return 2
	case "filesystem":
		return 3
	case "process":
		return 4
	case "network":
		return 5
	case "persistence":
		return 6
	case "container":
		return 7
	case "finding":
		return 8
	case "ai_service":
		return 9
	default:
		return 10
	}
}

// aiServiceTimelineEvent places the creation of a flagged chat UI or gateway item on the timeline
// at its recorded creation time, so the finding event can point back to it.
func aiServiceTimelineEvent(i int, f core.Finding, tid, host string, mitre []string) (TimelineEvent, bool) {
	if f.Evidence == nil || !(strings.HasPrefix(f.RuleID, "forensics.chat_ui_") || strings.HasPrefix(f.RuleID, "forensics.llm_gateway_")) {
		return TimelineEvent{}, false
	}
	created, ok := parseUTCOrFlexibleTime(mapStr(f.Evidence, "artifact_created_at"), 0)
	if !ok {
		return TimelineEvent{}, false
	}
	kind := defaultStr(mapStr(f.Evidence, "artifact_kind"), "artifact")
	subject := defaultStr(f.Asset.Name, f.Asset.ID)
	return TimelineEvent{
		ID:              timelineHashID("ai", fmt.Sprintf("%d:%s:%s", i, f.RuleID, f.ID)),
		Timestamp:       created.UTC(),
		Source:          "ai_service",
		Kind:            "ai_service." + kind + "_created",
		Severity:        f.Severity,
		TargetID:        defaultStr(tid, f.Asset.Host),
		Host:            defaultStr(f.Asset.Host, host),
		Actor:           core.SanitizeUntrustedText(mapStr(f.Evidence, "creator_id"), 128),
		Subject:         subject,
		Summary:         core.SanitizeUntrustedText(fmt.Sprintf("%s created (%s)", subject, f.RuleID), 300),
		MITRETechniques: append([]string(nil), mitre...),
		CausalChain:     []string{defaultStr(mapStr(f.Evidence, "location_path"), "ai service"), subject},
		Evidence: core.SanitizeEvidence(map[string]any{
			"service":        mapStr(f.Evidence, "service"),
			"artifact_kind":  kind,
			"item_id":        mapStr(f.Evidence, "item_id"),
			"item_type":      mapStr(f.Evidence, "item_type"),
			"creator_id":     mapStr(f.Evidence, "creator_id"),
			"creator_status": mapStr(f.Evidence, "creator_status"),
			"content_sha256": mapStr(f.Evidence, "content_sha256"),
			"location_path":  mapStr(f.Evidence, "location_path"),
		}),
	}, true
}

func timelineHashID(prefix, seed string) string {
	sum := sha256.Sum256([]byte(prefix + ":" + seed))
	return prefix + "-" + hex.EncodeToString(sum[:8])
}

// ---------------------------------------------------------------------------
// STIX 2.1 Bundle Exporter
// ---------------------------------------------------------------------------

var uuidPatternRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type stixBundle struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Objects []any  `json:"objects"`
}

type stixExternalReference struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id,omitempty"`
	URL        string `json:"url,omitempty"`
}

type stixKillChainPhase struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

type stixAttackPattern struct {
	Type               string                  `json:"type"`
	SpecVersion        string                  `json:"spec_version"`
	ID                 string                  `json:"id"`
	Created            string                  `json:"created"`
	Modified           string                  `json:"modified"`
	Name               string                  `json:"name"`
	Description        string                  `json:"description,omitempty"`
	ExternalReferences []stixExternalReference `json:"external_references,omitempty"`
	KillChainPhases    []stixKillChainPhase    `json:"kill_chain_phases,omitempty"`
}

type stixIndicator struct {
	Type           string   `json:"type"`
	SpecVersion    string   `json:"spec_version"`
	ID             string   `json:"id"`
	Created        string   `json:"created"`
	Modified       string   `json:"modified"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	IndicatorTypes []string `json:"indicator_types"`
	Pattern        string   `json:"pattern"`
	PatternType    string   `json:"pattern_type"`
	PatternVersion string   `json:"pattern_version"`
	ValidFrom      string   `json:"valid_from"`
}

type stixObservedData struct {
	Type           string   `json:"type"`
	SpecVersion    string   `json:"spec_version"`
	ID             string   `json:"id"`
	Created        string   `json:"created"`
	Modified       string   `json:"modified"`
	FirstObserved  string   `json:"first_observed"`
	LastObserved   string   `json:"last_observed"`
	NumberObserved int      `json:"number_observed"`
	ObjectRefs     []string `json:"object_refs"`
}

type stixIncident struct {
	Type        string `json:"type"`
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Created     string `json:"created"`
	Modified    string `json:"modified"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type stixRelationship struct {
	Type             string `json:"type"`
	SpecVersion      string `json:"spec_version"`
	ID               string `json:"id"`
	Created          string `json:"created"`
	Modified         string `json:"modified"`
	RelationshipType string `json:"relationship_type"`
	SourceRef        string `json:"source_ref"`
	TargetRef        string `json:"target_ref"`
}

type stixSCOIPAddr struct {
	Type        string `json:"type"` // "ipv4-addr" or "ipv6-addr"
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Value       string `json:"value"`
}

type stixSCOFile struct {
	Type        string            `json:"type"` // "file"
	SpecVersion string            `json:"spec_version"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

type stixSCODomainName struct {
	Type        string `json:"type"` // "domain-name"
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	Value       string `json:"value"`
}

type stixSCOProcess struct {
	Type        string `json:"type"` // "process"
	SpecVersion string `json:"spec_version"`
	ID          string `json:"id"`
	PID         int    `json:"pid,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
}

// ExportSTIX21 serializes an AnalysisResult into a valid OASIS STIX 2.1 JSON bundle
// containing `incident`, `observed-data`, `indicator`, `attack-pattern`, and linking `relationship` objects.
func ExportSTIX21(bundleID string, result AnalysisResult) ([]byte, error) {
	now := result.AnalyzedAt.UTC()
	if now.IsZero() {
		now = result.Snapshot.Meta.CompletedAt.UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tsStr := now.Format(stixTimestampLayout)

	targetLabel := defaultStr(result.TargetID, defaultStr(result.Snapshot.TargetID, result.Snapshot.Meta.Hostname))
	if targetLabel == "" {
		targetLabel = "unknown-target"
	}

	stixBundleID := normalizeSTIXObjectID("bundle", bundleID, targetLabel+":"+tsStr)
	var objects []any

	// 1. Collect all MITRE ATT&CK techniques from result.MITRETags, Findings, and Timeline.
	techSet := make(map[string]bool)
	for _, t := range result.MITRETags {
		if strings.TrimSpace(t) != "" {
			techSet[strings.TrimSpace(t)] = true
		}
	}
	for _, f := range result.Findings {
		for _, t := range ExtractFindingMITRE(f) {
			techSet[t] = true
		}
	}
	for _, ev := range result.Timeline {
		for _, t := range ev.MITRETechniques {
			if strings.TrimSpace(t) != "" {
				techSet[strings.TrimSpace(t)] = true
			}
		}
	}
	techIDs := make([]string, 0, len(techSet))
	for t := range techSet {
		techIDs = append(techIDs, t)
	}
	sort.Strings(techIDs)

	attackPatternRefByTech := make(map[string]string, len(techIDs))
	for _, tech := range techIDs {
		meta := lookupMITREMeta(tech)
		apID := deterministicSTIXID("attack-pattern", tech)
		attackPatternRefByTech[tech] = apID
		objects = append(objects, stixAttackPattern{
			Type:        "attack-pattern",
			SpecVersion: "2.1",
			ID:          apID,
			Created:     tsStr,
			Modified:    tsStr,
			Name:        meta.Name,
			Description: fmt.Sprintf("MITRE ATT&CK technique %s observed during KYUU DFIR inspection of %s.", tech, targetLabel),
			ExternalReferences: []stixExternalReference{
				{
					SourceName: "mitre-attack",
					ExternalID: tech,
					URL:        meta.URL,
				},
			},
			KillChainPhases: []stixKillChainPhase{
				{
					KillChainName: "mitre-attack",
					PhaseName:     meta.Tactic,
				},
			},
		})
	}

	// 2. Build Cyber-Observable Objects (SCOs) & observed-data SDO.
	var scoRefs []string
	seenSCO := make(map[string]bool)
	addSCO := func(id string, obj any) {
		if seenSCO[id] {
			return
		}
		seenSCO[id] = true
		scoRefs = append(scoRefs, id)
		objects = append(objects, obj)
	}

	for _, p := range result.Snapshot.Processes {
		if !p.Deleted && !p.Memfd && !p.SuspiciousPath && len(result.Snapshot.Processes) > 16 {
			continue
		}
		pID := deterministicSTIXID("process", fmt.Sprintf("%s:%d:%s", targetLabel, p.PID, p.Args))
		addSCO(pID, stixSCOProcess{
			Type:        "process",
			SpecVersion: "2.1",
			ID:          pID,
			PID:         p.PID,
			CommandLine: SanitizeRawForensicText(p.Args),
		})
		if isHexSHA256(p.SHA256) {
			fID := deterministicSTIXID("file", p.SHA256)
			addSCO(fID, stixSCOFile{
				Type:        "file",
				SpecVersion: "2.1",
				ID:          fID,
				Name:        path.Base(strings.TrimSpace(strings.TrimSuffix(p.ExePath, "(deleted)"))),
				Hashes:      map[string]string{"SHA-256": strings.ToLower(p.SHA256)},
			})
		}
	}

	for _, s := range result.Snapshot.Sockets {
		if addr, ok := parseValidNonLocalIP(s.RemoteAddr); ok {
			scoType := "ipv4-addr"
			if addr.Is6() {
				scoType = "ipv6-addr"
			}
			ipID := deterministicSTIXID(scoType, addr.String())
			addSCO(ipID, stixSCOIPAddr{
				Type:        scoType,
				SpecVersion: "2.1",
				ID:          ipID,
				Value:       addr.String(),
			})
		}
	}

	for _, diff := range result.Snapshot.ContainerDiffs {
		if !diff.Suspicious {
			continue
		}
		fID := deterministicSTIXID("file", diff.ContainerID+":"+diff.Path)
		addSCO(fID, stixSCOFile{
			Type:        "file",
			SpecVersion: "2.1",
			ID:          fID,
			Name:        path.Base(diff.Path),
		})
	}

	for _, f := range result.Findings {
		ioc := strings.TrimSpace(mapStr(f.Evidence, "ioc_host"))
		if ioc == "" {
			continue
		}
		if addr, err := netip.ParseAddr(ioc); err == nil {
			scoType := "ipv4-addr"
			if addr.Is6() {
				scoType = "ipv6-addr"
			}
			ipID := deterministicSTIXID(scoType, addr.String())
			addSCO(ipID, stixSCOIPAddr{Type: scoType, SpecVersion: "2.1", ID: ipID, Value: addr.String()})
			continue
		}
		dom := strings.ToLower(ioc)
		dID := deterministicSTIXID("domain-name", dom)
		addSCO(dID, stixSCODomainName{Type: "domain-name", SpecVersion: "2.1", ID: dID, Value: dom})
	}

	if len(scoRefs) == 0 {
		// STIX 2.1 §4.12 requires non-empty object_refs on observed-data; anchor to host snapshot marker file SCO.
		fallbackFileID := deterministicSTIXID("file", targetLabel+":/etc/hostname")
		addSCO(fallbackFileID, stixSCOFile{
			Type:        "file",
			SpecVersion: "2.1",
			ID:          fallbackFileID,
			Name:        "hostname",
		})
	}

	firstObs := now
	lastObs := now
	if len(result.Timeline) > 0 {
		firstObs = result.Timeline[0].Timestamp.UTC()
		lastObs = result.Timeline[len(result.Timeline)-1].Timestamp.UTC()
	} else if !result.Snapshot.Meta.StartedAt.IsZero() {
		firstObs = result.Snapshot.Meta.StartedAt.UTC()
		if !result.Snapshot.Meta.CompletedAt.IsZero() {
			lastObs = result.Snapshot.Meta.CompletedAt.UTC()
		}
	}
	if lastObs.Before(firstObs) {
		lastObs = firstObs
	}

	obsCount := len(result.Timeline)
	if obsCount < 1 {
		obsCount = 1
	}
	obsDataID := deterministicSTIXID("observed-data", stixBundleID+":"+targetLabel)
	objects = append(objects, stixObservedData{
		Type:           "observed-data",
		SpecVersion:    "2.1",
		ID:             obsDataID,
		Created:        tsStr,
		Modified:       tsStr,
		FirstObserved:  firstObs.Format(stixTimestampLayout),
		LastObserved:   lastObs.Format(stixTimestampLayout),
		NumberObserved: obsCount,
		ObjectRefs:     scoRefs,
	})

	// 3. Build STIX 2.1 Indicator SDOs for every DFIR finding (plus suspicious timeline trap IPs).
	type indicatorLink struct {
		indID string
		techs []string
	}
	var indLinks []indicatorLink
	seenInd := make(map[string]bool)

	for _, f := range result.Findings {
		pat, indName := buildSTIXPatternForFinding(f)
		indID := deterministicSTIXID("indicator", f.RuleID+":"+f.ID+":"+pat)
		if seenInd[indID] {
			continue
		}
		seenInd[indID] = true
		fCreated := tsStr
		if !f.FirstSeenAt.IsZero() {
			fCreated = f.FirstSeenAt.UTC().Format(stixTimestampLayout)
		}
		objects = append(objects, stixIndicator{
			Type:           "indicator",
			SpecVersion:    "2.1",
			ID:             indID,
			Created:        fCreated,
			Modified:       tsStr,
			Name:           indName,
			Description:    SanitizeRawForensicText(f.Title),
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        pat,
			PatternType:    "stix",
			PatternVersion: "2.1",
			ValidFrom:      fCreated,
		})
		indLinks = append(indLinks, indicatorLink{
			indID: indID,
			techs: ExtractFindingMITRE(f),
		})
	}

	for _, ev := range result.Timeline {
		if ev.Source != "canary_trap" {
			continue
		}
		addr, ok := parseValidNonLocalIP(ev.Actor)
		if !ok {
			continue
		}
		patObj := "ipv4-addr"
		if addr.Is6() {
			patObj = "ipv6-addr"
		}
		pat := fmt.Sprintf("[%s:value = '%s']", patObj, escapeSTIXPatternLiteral(addr.String()))
		indID := deterministicSTIXID("indicator", "canary_trap:"+addr.String())
		if seenInd[indID] {
			continue
		}
		seenInd[indID] = true
		evTs := ev.Timestamp.UTC().Format(stixTimestampLayout)
		objects = append(objects, stixIndicator{
			Type:           "indicator",
			SpecVersion:    "2.1",
			ID:             indID,
			Created:        evTs,
			Modified:       tsStr,
			Name:           fmt.Sprintf("Canary trap trigger source IP %s", addr.String()),
			Description:    SanitizeRawForensicText(ev.Summary),
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        pat,
			PatternType:    "stix",
			PatternVersion: "2.1",
			ValidFrom:      evTs,
		})
		indLinks = append(indLinks, indicatorLink{
			indID: indID,
			techs: ev.MITRETechniques,
		})
	}

	// 4. Build STIX 2.1 Incident SDO summarizing the DFIR triage.
	incidentID := deterministicSTIXID("incident", stixBundleID+":incident:"+targetLabel)
	techSummary := "none"
	if len(techIDs) > 0 {
		techSummary = strings.Join(techIDs, ", ")
	}
	incDesc := fmt.Sprintf(
		"KYUU DFIR forensic triage for target %s (host=%s, boot_id=%s): %d findings, %d timeline events, MITRE ATT&CK techniques: %s.",
		targetLabel,
		defaultStr(result.Snapshot.Meta.Hostname, targetLabel),
		defaultStr(result.Snapshot.Meta.BootID, "unavailable"),
		len(result.Findings),
		len(result.Timeline),
		techSummary,
	)
	if in := result.Snapshot.EndedIn; in != "" {
		incDesc += " The collector output ended early, in " + in + "."
	}
	if unread := result.Snapshot.Unread; len(unread) > 0 {
		incDesc += " Not read: " + strings.Join(unread, "; ") + "."
	}
	objects = append(objects, stixIncident{
		Type:        "incident",
		SpecVersion: "2.1",
		ID:          incidentID,
		Created:     tsStr,
		Modified:    tsStr,
		Name:        fmt.Sprintf("KYUU DFIR Incident: %s", targetLabel),
		Description: SanitizeRawForensicText(incDesc),
	})

	// 5. Link indicators -> attack-patterns ("indicates") and incident -> observed-data / attack-patterns.
	relObsID := deterministicSTIXID("relationship", incidentID+":related-to:"+obsDataID)
	objects = append(objects, stixRelationship{
		Type:             "relationship",
		SpecVersion:      "2.1",
		ID:               relObsID,
		Created:          tsStr,
		Modified:         tsStr,
		RelationshipType: "related-to",
		SourceRef:        incidentID,
		TargetRef:        obsDataID,
	})

	for _, tech := range techIDs {
		apID := attackPatternRefByTech[tech]
		relIncID := deterministicSTIXID("relationship", incidentID+":uses:"+apID)
		objects = append(objects, stixRelationship{
			Type:             "relationship",
			SpecVersion:      "2.1",
			ID:               relIncID,
			Created:          tsStr,
			Modified:         tsStr,
			RelationshipType: "related-to",
			SourceRef:        incidentID,
			TargetRef:        apID,
		})
	}

	for _, link := range indLinks {
		for _, tech := range link.techs {
			apID, exists := attackPatternRefByTech[tech]
			if !exists {
				continue
			}
			relID := deterministicSTIXID("relationship", link.indID+":indicates:"+apID)
			objects = append(objects, stixRelationship{
				Type:             "relationship",
				SpecVersion:      "2.1",
				ID:               relID,
				Created:          tsStr,
				Modified:         tsStr,
				RelationshipType: "indicates",
				SourceRef:        link.indID,
				TargetRef:        apID,
			})
		}
	}

	bundle := stixBundle{
		Type:    "bundle",
		ID:      stixBundleID,
		Objects: objects,
	}
	return json.MarshalIndent(bundle, "", "  ")
}

func buildSTIXPatternForFinding(f core.Finding) (string, string) {
	ev := f.Evidence
	if ioc := strings.TrimSpace(mapStr(ev, "ioc_host")); ioc != "" {
		if addr, err := netip.ParseAddr(ioc); err == nil {
			scoType := "ipv4-addr"
			if addr.Is6() {
				scoType = "ipv6-addr"
			}
			return fmt.Sprintf("[%s:value = '%s']", scoType, escapeSTIXPatternLiteral(addr.String())),
				fmt.Sprintf("AI service endpoint %s (%s)", addr.String(), f.RuleID)
		}
		dom := strings.ToLower(ioc)
		return fmt.Sprintf("[domain-name:value = '%s']", escapeSTIXPatternLiteral(dom)),
			fmt.Sprintf("AI service endpoint host %s (%s)", strings.ReplaceAll(dom, ".", "[.]"), f.RuleID)
	}
	if sha := strings.ToLower(strings.TrimSpace(mapStr(ev, "content_sha256"))); isHexSHA256(sha) {
		return fmt.Sprintf("[artifact:hashes.'SHA-256' = '%s']", sha),
			fmt.Sprintf("AI service code SHA-256 (%s)", f.RuleID)
	}
	if strings.HasPrefix(f.RuleID, "forensics.llm_gateway_") || strings.HasPrefix(f.RuleID, "forensics.chat_ui_") {
		if cmd := strings.TrimSpace(mapStr(ev, "command")); cmd != "" {
			return fmt.Sprintf("[process:command_line = '%s']", escapeSTIXPatternLiteral(cmd)),
				fmt.Sprintf("AI service stdio command (%s)", f.RuleID)
		}
		if creator := strings.TrimSpace(mapStr(ev, "creator_id")); creator != "" && f.RuleID == RuleLLMGatewayMintedKeyID {
			return fmt.Sprintf("[user-account:user_id = '%s']", escapeSTIXPatternLiteral(creator)),
				fmt.Sprintf("Gateway key creator %s (%s)", core.SanitizeUntrustedText(creator, 64), f.RuleID)
		}
		if loc := strings.TrimPrefix(strings.TrimSpace(f.Asset.Location), "export:"); loc != "" {
			return fmt.Sprintf("[file:name = '%s']", escapeSTIXPatternLiteral(path.Base(loc))),
				fmt.Sprintf("AI service config %s (%s)", core.SanitizeUntrustedText(loc, 200), f.RuleID)
		}
	}
	if sha := strings.ToLower(strings.TrimSpace(mapStr(ev, "exe_sha256"))); isHexSHA256(sha) {
		return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", sha),
			fmt.Sprintf("Suspicious executable SHA-256 (%s)", f.RuleID)
	}
	if sha := strings.ToLower(strings.TrimSpace(mapStr(ev, "file_sha256"))); isHexSHA256(sha) {
		return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", sha),
			fmt.Sprintf("Suspicious artifact SHA-256 (%s)", f.RuleID)
	}
	if rip := strings.TrimSpace(mapStr(ev, "remote_addr")); rip != "" {
		if addr, err := netip.ParseAddr(rip); err == nil {
			scoType := "ipv4-addr"
			if addr.Is6() {
				scoType = "ipv6-addr"
			}
			if rport := mapInt(ev, "remote_port"); rport > 0 {
				return fmt.Sprintf("[%s:value = '%s' AND network-traffic:dst_port = %d]", scoType, escapeSTIXPatternLiteral(addr.String()), rport),
					fmt.Sprintf("Outbound C2 endpoint %s:%d", addr.String(), rport)
			}
			return fmt.Sprintf("[%s:value = '%s']", scoType, escapeSTIXPatternLiteral(addr.String())),
				fmt.Sprintf("Outbound C2 IP %s", addr.String())
		}
	}
	if dest := strings.TrimSpace(mapStr(ev, "destination_host")); dest != "" && f.RuleID == RuleModelAPIConnectionID {
		return fmt.Sprintf("[domain-name:value = '%s']", escapeSTIXPatternLiteral(dest)),
			fmt.Sprintf("Model API destination %s (%s)", dest, f.RuleID)
	}
	if childArgs := strings.TrimSpace(mapStr(ev, "child_args")); childArgs != "" {
		return fmt.Sprintf("[process:command_line = '%s']", escapeSTIXPatternLiteral(childArgs)),
			fmt.Sprintf("Suspicious spawned shell command (%s)", f.RuleID)
	}
	if exe := strings.TrimSpace(mapStr(ev, "exe_path")); exe != "" {
		return fmt.Sprintf("[process:command_line = '%s']", escapeSTIXPatternLiteral(exe)),
			fmt.Sprintf("Suspicious process binary path (%s)", f.RuleID)
	}
	if fp := strings.TrimSpace(defaultStr(mapStr(ev, "file_path"), f.Asset.Location)); fp != "" {
		base := path.Base(fp)
		if base == "" || base == "." || base == "/" {
			base = fp
		}
		return fmt.Sprintf("[file:name = '%s']", escapeSTIXPatternLiteral(base)),
			fmt.Sprintf("Tampered artifact %s (%s)", fp, f.RuleID)
	}
	return fmt.Sprintf("[process:name = '%s']", escapeSTIXPatternLiteral(defaultStr(f.Asset.Name, f.RuleID))),
		fmt.Sprintf("DFIR indicator (%s)", f.RuleID)
}

func escapeSTIXPatternLiteral(s string) string {
	clean := SanitizeRawForensicText(s)
	clean = strings.ReplaceAll(clean, `\`, `\\`)
	clean = strings.ReplaceAll(clean, `'`, `\'`)
	return clean
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func normalizeSTIXObjectID(objType, rawID, fallbackSeed string) string {
	trimmed := strings.TrimSpace(rawID)
	prefix := objType + "--"
	if strings.HasPrefix(strings.ToLower(trimmed), prefix) {
		uuidPart := trimmed[len(prefix):]
		if uuidPatternRe.MatchString(uuidPart) {
			return prefix + strings.ToLower(uuidPart)
		}
	}
	if uuidPatternRe.MatchString(trimmed) {
		return prefix + strings.ToLower(trimmed)
	}
	seed := trimmed
	if seed == "" {
		seed = fallbackSeed
	}
	return deterministicSTIXID(objType, seed)
}

func deterministicSTIXID(objType, seed string) string {
	return objType + "--" + deterministicUUID(objType+":"+seed)
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte("kyuu-stix21:" + seed))
	var b [16]byte
	copy(b[:], sum[:16])
	// Set RFC 4122 version 5 (0101xxxx) and variant 10xxxxxx.
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
