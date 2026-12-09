package zerotrust

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Windows host rules. Inputs are host.socket facts (service rdp, winrm, smb set by the
// Windows collector) and the windows.* facts of internal/collectors.
const (
	RuleZT02PublicRDP              = "zt02.public_rdp"
	RuleZT02PublicWinRM            = "zt02.public_winrm"
	RuleZT02PublicSMB              = "zt02.public_smb"
	RuleZT02WindowsFirewallOff     = "zt02.windows_firewall_disabled"
	RuleZT05WindowsRDPWithoutNLA   = "zt05.windows_rdp_without_nla"
	RuleZT05WindowsSMB1Enabled     = "zt05.windows_smb1_enabled"
	RuleZT06WindowsDefenderOff     = "zt06.windows_defender_realtime_off"
	RuleZT06WindowsWritableAutorun = "zt06.windows_user_writable_autostart"

	TemplateWinRestrictFirewallRule = "WIN-01/restrict-firewall-rule"
	TemplateWinEnableFirewall       = "WIN-02/enable-firewall-profile"
	TemplateWinStartFirewallService = "WIN-03/start-firewall-service"
	TemplateWinBlockInboundPort     = "WIN-04/block-inbound-port"
	TemplateWinRequireRDPNLA        = "WIN-05/require-rdp-nla"
	TemplateWinDisableSMB1          = "WIN-06/disable-smb1"
	TemplateWinDefenderRealtime     = "WIN-07/enable-defender-realtime"
	TemplateWinRestrictAutostartACL = "WIN-08/restrict-autostart-acl"

	// winTrustedRemote is the remote scope suggested for management ports: the Tailscale
	// address range, matching the Linux SSH remediation.
	winTrustedRemote = "100.64.0.0/10"

	factWinFirewallProfile = "windows.firewall_profile"
	factWinRDP             = "windows.rdp"
	factWinSMB             = "windows.smb"
	factWinWinRM           = "windows.winrm"
	factWinDefender        = "windows.defender"
	factWinService         = "windows.service"
	factWinScheduledTask   = "windows.scheduled_task"
	factWinCollection      = "windows.collection"
)

func windowsRules() []core.Rule {
	rule := func(id string, fn func(core.EvalContext) ([]core.Finding, error)) core.Rule {
		return core.RuleFunc{
			RuleID:     id,
			ModuleName: ModuleID,
			Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
				return fn(eval)
			},
		}
	}
	remote := func(kind winRemoteKind) func(core.EvalContext) ([]core.Finding, error) {
		return func(e core.EvalContext) ([]core.Finding, error) { return evaluateWindowsRemoteAccess(e, kind) }
	}
	return []core.Rule{
		rule(RuleZT02PublicRDP, remote(winRemoteRDP)),
		rule(RuleZT02PublicWinRM, remote(winRemoteWinRM)),
		rule(RuleZT02PublicSMB, remote(winRemoteSMB)),
		rule(RuleZT02WindowsFirewallOff, evaluateWindowsFirewallOff),
		rule(RuleZT05WindowsRDPWithoutNLA, evaluateWindowsRDPWithoutNLA),
		rule(RuleZT05WindowsSMB1Enabled, evaluateWindowsSMB1),
		rule(RuleZT06WindowsDefenderOff, evaluateWindowsDefenderOff),
		rule(RuleZT06WindowsWritableAutorun, evaluateWindowsWritableAutostart),
	}
}

// ---------------------------------------------------------------------------
// ZT-02: RDP, WinRM and SMB reachable from the internet
// ---------------------------------------------------------------------------

type winRemoteKind struct {
	ruleID  string
	service string
	display string
}

var (
	winRemoteRDP   = winRemoteKind{RuleZT02PublicRDP, "rdp", "RDP"}
	winRemoteWinRM = winRemoteKind{RuleZT02PublicWinRM, "winrm", "WinRM"}
	winRemoteSMB   = winRemoteKind{RuleZT02PublicSMB, "smb", "SMB"}
)

// isWindowsRemoteSocket reports RDP, WinRM and SMB sockets labelled by the Windows collector.
func isWindowsRemoteSocket(s socketCandidate) bool {
	switch strings.ToLower(s.service) {
	case winRemoteRDP.service, winRemoteWinRM.service, winRemoteSMB.service:
		return true
	}
	return false
}

// winSocketFirewall returns the Windows firewall decision recorded on the host.socket fact
// behind a classified socket.
func winSocketFirewall(eval core.EvalContext, s socketCandidate) map[string]any {
	for _, f := range eval.TargetFacts(s.targetID, "host.socket") {
		port, _ := intVal(f.Data, "port")
		proto := strings.ToLower(strVal(f.Data, "proto"))
		if port != s.port || proto != s.proto || strVal(f.Data, "bind_address") != s.bindAddress {
			continue
		}
		out := map[string]any{}
		for _, k := range []string{"firewall_basis", "firewall_rule"} {
			if v := strVal(f.Data, k); v != "" {
				out[k] = v
			}
		}
		for _, k := range []string{"firewall_profiles", "firewall_remote"} {
			if v := strSliceVal(f.Data, k); len(v) > 0 {
				out[k] = v
			}
		}
		return out
	}
	return map[string]any{}
}

// isWindowsTarget reports whether the target was collected by the Windows collector, whose
// remediation is PowerShell rather than shell.
func isWindowsTarget(eval core.EvalContext, targetID string) bool {
	f, ok := winTargetFact(eval, targetID, "host.meta")
	return ok && strVal(f.Data, "platform") == core.PlatformWindows
}

func winTargetFact(eval core.EvalContext, targetID, kind string) (core.Fact, bool) {
	facts := eval.TargetFacts(targetID, kind)
	if len(facts) == 0 {
		return core.Fact{}, false
	}
	return facts[0], true
}

// winPublicSockets groups public sockets of one Windows service by target.
func winPublicSockets(eval core.EvalContext, service string) map[string][]socketCandidate {
	out := make(map[string][]socketCandidate)
	for _, s := range collectClassifiedSockets(eval) {
		if strings.ToLower(s.service) != service || !s.reachability.IsPublic() {
			continue
		}
		out[s.targetID] = append(out[s.targetID], s)
	}
	return out
}

func sortedTargets[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func evaluateWindowsRemoteAccess(eval core.EvalContext, kind winRemoteKind) ([]core.Finding, error) {
	byTarget := winPublicSockets(eval, kind.service)
	now := evalNow(eval)
	var findings []core.Finding
	for _, targetID := range sortedTargets(byTarget) {
		socks := byTarget[targetID]
		// Prefer TCP, then the strongest reachability, then the lowest port.
		sort.SliceStable(socks, func(i, j int) bool {
			if (socks[i].proto == "tcp") != (socks[j].proto == "tcp") {
				return socks[i].proto == "tcp"
			}
			if wi, wj := socks[i].reachability.Level.RankWeight(), socks[j].reachability.Level.RankWeight(); wi != wj {
				return wi > wj
			}
			return socks[i].port < socks[j].port
		})
		primary := socks[0]
		var ports []int
		seenPort := make(map[int]bool)
		for _, s := range socks {
			if !seenPort[s.port] {
				seenPort[s.port] = true
				ports = append(ports, s.port)
			}
		}
		sort.Ints(ports)
		fw := winSocketFirewall(eval, primary)

		ev := map[string]any{
			"zt_law":       string(core.LawZT02),
			"service":      kind.service,
			"process":      primary.process,
			"bind_address": primary.bindAddress,
			"port":         primary.port,
			"proto":        primary.proto,
			"ports":        ports,
		}
		for k, v := range fw {
			ev[k] = v
		}

		severity := core.RiskHigh
		impact := core.ImpactRootOrEscape
		title := fmt.Sprintf("%s %d open to the internet · %s", kind.display, primary.port, targetID)
		switch kind.service {
		case "rdp":
			if f, ok := winTargetFact(eval, targetID, factWinRDP); ok {
				if nla, has := boolVal(f.Data, "nla_required"); has {
					ev["nla_required"] = nla
					if !nla {
						severity = core.RiskCritical
						title += " · no NLA"
					}
				}
			}
		case "winrm":
			if f, ok := winTargetFact(eval, targetID, factWinWinRM); ok {
				basic, hasBasic := boolVal(f.Data, "basic_auth")
				unenc, hasUnenc := boolVal(f.Data, "allow_unencrypted")
				if hasBasic {
					ev["basic_auth"] = basic
				}
				if hasUnenc {
					ev["allow_unencrypted"] = unenc
				}
				if basic || unenc {
					severity = core.RiskCritical
					title += " · cleartext auth allowed"
				}
			}
		case "smb":
			impact = core.ImpactDataExposure
			if f, ok := winTargetFact(eval, targetID, factWinSMB); ok {
				if smb1, has := boolVal(f.Data, "smb1_enabled"); has {
					ev["smb1_enabled"] = smb1
					if smb1 {
						severity = core.RiskCritical
						title += " · SMBv1 on"
					}
				}
			}
		}

		f := core.Finding{
			RuleID:   kind.ruleID,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "socket",
				ID:       fmt.Sprintf("%s:%s:%d", targetID, primary.proto, primary.port),
				Name:     kind.display,
				Host:     targetID,
				Location: fmt.Sprintf("%s:%d", primary.bindAddress, primary.port),
				Scope:    core.AssetScopeHost,
			},
			Reachability: primary.reachability,
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.Remediation = winExposureRemediation(fw, primary)
		f.SetEvidence(ev)
		f.EnsureFingerprint(kind.service + ":" + strconv.Itoa(primary.port))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

// winExposureRemediation picks the fix for an exposed port from how the firewall let it through.
func winExposureRemediation(fw map[string]any, s socketCandidate) core.RemediationPlan {
	params := map[string]string{
		"port":           strconv.Itoa(s.port),
		"proto":          strings.ToUpper(s.proto),
		"allowed_remote": winTrustedRemote,
	}
	basis, _ := fw["firewall_basis"].(string)
	profiles, _ := fw["firewall_profiles"].([]string)
	params["profiles"] = strings.Join(profiles, ",")
	tplID := TemplateWinBlockInboundPort
	switch basis {
	case "rule":
		if rule, _ := fw["firewall_rule"].(string); winSafeParam(rule) != "" {
			params["firewall_rule"] = rule
			tplID = TemplateWinRestrictFirewallRule
		}
	case "profile_disabled", "default_allow":
		tplID = TemplateWinEnableFirewall
	case "firewall_service_stopped":
		tplID = TemplateWinStartFirewallService
	}
	return renderWinTemplate(tplID, params)
}

// ---------------------------------------------------------------------------
// ZT-02: firewall profiles turned off
// ---------------------------------------------------------------------------

func evaluateWindowsFirewallOff(eval core.EvalContext) ([]core.Finding, error) {
	type state struct {
		off, activeOff []string
		stopped        bool
	}
	byTarget := make(map[string]*state)
	for _, f := range eval.FactsOfKind(factWinFirewallProfile) {
		if f.TargetID == "" {
			continue
		}
		enabled, ok := boolVal(f.Data, "enabled")
		if !ok || enabled {
			continue
		}
		st := byTarget[f.TargetID]
		if st == nil {
			st = &state{}
			byTarget[f.TargetID] = st
		}
		name := strVal(f.Data, "profile")
		st.off = append(st.off, name)
		if active, _ := boolVal(f.Data, "active"); active {
			st.activeOff = append(st.activeOff, name)
		}
		if running, ok := boolVal(f.Data, "service_running"); ok && !running {
			st.stopped = true
		}
	}
	now := evalNow(eval)
	var findings []core.Finding
	for _, targetID := range sortedTargets(byTarget) {
		st := byTarget[targetID]
		sort.Strings(st.off)
		sort.Strings(st.activeOff)
		severity := core.RiskMedium
		if len(st.activeOff) > 0 || st.stopped {
			severity = core.RiskHigh
		}
		title := fmt.Sprintf("Windows Firewall off · %s · %s", strings.Join(st.off, ", "), targetID)
		params := map[string]string{"profiles": strings.Join(st.off, ",")}
		tplID := TemplateWinEnableFirewall
		if st.stopped {
			title = fmt.Sprintf("Windows Firewall service stopped · %s", targetID)
			tplID = TemplateWinStartFirewallService
		}
		f := core.Finding{
			RuleID:   RuleZT02WindowsFirewallOff,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "host",
				ID:       targetID + ":firewall",
				Name:     "Windows Firewall",
				Host:     targetID,
				Location: "firewall",
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"firewall"}},
			Remediation:  renderWinTemplate(tplID, params),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":            string(core.LawZT02),
			"disabled_profiles": st.off,
			"active_disabled":   st.activeOff,
			"service_stopped":   st.stopped,
		})
		f.EnsureFingerprint("firewall:" + strings.Join(st.off, ","))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

// ---------------------------------------------------------------------------
// ZT-05: RDP without NLA, SMBv1
// ---------------------------------------------------------------------------

func winServicePublic(eval core.EvalContext, targetID, service string) bool {
	return len(winPublicSockets(eval, service)[targetID]) > 0
}

func evaluateWindowsRDPWithoutNLA(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, fact := range sortedFacts(eval.FactsOfKind(factWinRDP)) {
		nla, hasNLA := boolVal(fact.Data, "nla_required")
		enabled, hasEnabled := boolVal(fact.Data, "enabled")
		listening, _ := boolVal(fact.Data, "listening")
		if !hasNLA || nla || (hasEnabled && !enabled) || (!hasEnabled && !listening) {
			continue
		}
		public := winServicePublic(eval, fact.TargetID, "rdp")
		severity := core.RiskMedium
		reach := core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"rdp_config"}}
		if public {
			severity = core.RiskHigh
			reach = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"rdp_config", "socket"}}
		}
		port, _ := intVal(fact.Data, "port")
		layer, hasLayer := intVal(fact.Data, "security_layer")
		ev := map[string]any{
			"zt_law":       string(core.LawZT05),
			"nla_required": false,
			"port":         port,
			"listening":    listening,
			"public":       public,
		}
		if hasLayer {
			ev["security_layer"] = layer
		}
		if byPolicy, _ := boolVal(fact.Data, "nla_by_policy"); byPolicy {
			ev["nla_by_policy"] = true
		}
		params := map[string]string{"port": strconv.Itoa(port)}
		if hasLayer && layer == 0 {
			params["security_layer"] = "0"
		}
		f := core.Finding{
			RuleID:   RuleZT05WindowsRDPWithoutNLA,
			Module:   ModuleID,
			Title:    fmt.Sprintf("RDP accepts sessions without NLA · %s", fact.TargetID),
			Severity: severity,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "service",
				ID:       fact.TargetID + ":rdp",
				Name:     "RDP",
				Host:     fact.TargetID,
				Location: `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
				Scope:    core.AssetScopeHost,
			},
			Reachability: reach,
			Remediation:  renderWinTemplate(TemplateWinRequireRDPNLA, params),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint("rdp:nla")
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

func evaluateWindowsSMB1(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, fact := range sortedFacts(eval.FactsOfKind(factWinSMB)) {
		smb1, ok := boolVal(fact.Data, "smb1_enabled")
		if !ok || !smb1 {
			continue
		}
		public := winServicePublic(eval, fact.TargetID, "smb")
		serverState := strings.ToLower(strVal(fact.Data, "server_state"))
		severity := core.RiskHigh
		reach := core.Reachability{Level: core.ReachInternalOnly, Sources: []string{"smb_config"}}
		switch {
		case public:
			severity = core.RiskCritical
			reach = core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"smb_config", "socket"}}
		case serverState != "" && serverState != "running":
			severity = core.RiskMedium
			reach = core.Reachability{Level: core.ReachInstalledNotRunning, Sources: []string{"smb_config"}}
		}
		f := core.Finding{
			RuleID:   RuleZT05WindowsSMB1Enabled,
			Module:   ModuleID,
			Title:    fmt.Sprintf("SMBv1 server enabled · %s", fact.TargetID),
			Severity: severity,
			Impact:   core.ImpactRootOrEscape,
			Asset: core.Asset{
				Type:     "service",
				ID:       fact.TargetID + ":smb1",
				Name:     "SMBv1",
				Host:     fact.TargetID,
				Location: "LanmanServer",
				Scope:    core.AssetScopeHost,
			},
			Reachability: reach,
			Remediation:  renderWinTemplate(TemplateWinDisableSMB1, nil),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(map[string]any{
			"zt_law":       string(core.LawZT05),
			"smb1_enabled": true,
			"smb1_basis":   strVal(fact.Data, "smb1_basis"),
			"server_state": serverState,
			"public":       public,
		})
		f.EnsureFingerprint("smb1")
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

// ---------------------------------------------------------------------------
// ZT-06: Defender real-time protection off, user-writable autostart entries
// ---------------------------------------------------------------------------

func evaluateWindowsDefenderOff(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	for _, fact := range sortedFacts(eval.FactsOfKind(factWinDefender)) {
		available, _ := boolVal(fact.Data, "available")
		rt, hasRT := boolVal(fact.Data, "realtime_enabled")
		if !available || !hasRT || rt {
			continue
		}
		if winDefenderPassive(strVal(fact.Data, "running_mode")) || len(strSliceVal(fact.Data, "third_party_av")) > 0 {
			continue
		}
		// Other antivirus products could not be listed: one of them may protect the host.
		if known, ok := boolVal(fact.Data, "third_party_av_known"); ok && !known {
			continue
		}
		ev := map[string]any{
			"zt_law":           string(core.LawZT06),
			"realtime_enabled": false,
			"running_mode":     strVal(fact.Data, "running_mode"),
		}
		if v, ok := boolVal(fact.Data, "tamper_protected"); ok {
			ev["tamper_protected"] = v
		}
		if v, ok := boolVal(fact.Data, "realtime_disabled_by_preference"); ok {
			ev["realtime_disabled_by_preference"] = v
		}
		f := core.Finding{
			RuleID:   RuleZT06WindowsDefenderOff,
			Module:   ModuleID,
			Title:    fmt.Sprintf("Defender real-time protection off · %s", fact.TargetID),
			Severity: core.RiskHigh,
			Impact:   core.ImpactServiceCompromise,
			Asset: core.Asset{
				Type:     "service",
				ID:       fact.TargetID + ":defender",
				Name:     "Microsoft Defender Antivirus",
				Host:     fact.TargetID,
				Location: "WinDefend",
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"defender_status"}},
			Remediation:  renderWinTemplate(TemplateWinDefenderRealtime, nil),
			Status:       core.StatusNew,
			FirstSeenAt:  now,
			LastSeenAt:   now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint("defender:realtime")
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	return findings, nil
}

// winDefenderPassive reports Defender running modes (AMRunningMode) in which another antivirus
// is primary: "Passive Mode", "SxS Passive Mode", and "EDR Block Mode", where EDR blocks next to
// a passive Defender.
func winDefenderPassive(mode string) bool {
	m := strings.ToLower(mode)
	return strings.Contains(m, "passive") || strings.Contains(m, "edr block")
}

func evaluateWindowsWritableAutostart(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	emit := func(fact core.Fact, kind, name, location string) {
		writable, _ := boolVal(fact.Data, "user_writable")
		if !writable {
			return
		}
		privileged, _ := boolVal(fact.Data, "run_as_privileged")
		bases := strSliceVal(fact.Data, "writable_basis")
		paths := strSliceVal(fact.Data, "writable_paths")
		writers := strSliceVal(fact.Data, "writable_by")
		runAs := strVal(fact.Data, "run_as")
		severity, impact := core.RiskMedium, core.ImpactServiceCompromise
		if privileged {
			severity, impact = core.RiskHigh, core.ImpactRootOrEscape
		}
		heuristicOnly := len(bases) == 1 && bases[0] == "path_heuristic"
		if heuristicOnly {
			severity = lowerRisk(severity)
		}
		label := "Service"
		if kind == "task" {
			label = "Scheduled task"
		}
		title := fmt.Sprintf("%s %s runs user-writable code as %s · %s", label, name, firstNonEmptyStr(runAs, "unknown"), fact.TargetID)
		ev := map[string]any{
			"zt_law":            string(core.LawZT06),
			"autostart_type":    kind,
			"name":              name,
			"run_as":            runAs,
			"run_as_privileged": privileged,
			"writable_by":       writers,
			"writable_basis":    bases,
			"writable_paths":    paths,
			"acl_checked":       !heuristicOnly,
		}
		if v := strVal(fact.Data, "start_mode"); v != "" {
			ev["start_mode"] = v
		}
		params := map[string]string{}
		for _, p := range paths {
			if winSafeParam(p) != "" && !strings.HasSuffix(p, `\`) {
				params["path"] = p
				break
			}
		}
		f := core.Finding{
			RuleID:   RuleZT06WindowsWritableAutorun,
			Module:   ModuleID,
			Title:    title,
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "autostart",
				ID:       fmt.Sprintf("%s:%s:%s", fact.TargetID, kind, strings.ToLower(name)),
				Name:     name,
				Host:     fact.TargetID,
				Location: location,
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"windows_" + kind}},
			AttackPath: []string{
				fmt.Sprintf("%s can write %s", strings.Join(writers, ", "), strings.Join(paths, ", ")),
				fmt.Sprintf("%s runs it as %s", label, firstNonEmptyStr(runAs, "unknown")),
			},
			Remediation: renderWinTemplate(TemplateWinRestrictAutostartACL, params),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		f.SetEvidence(ev)
		f.EnsureFingerprint(kind + ":" + strings.ToLower(name))
		attachSingleRemediation(&f)
		findings = append(findings, f)
	}
	for _, fact := range sortedFacts(eval.FactsOfKind(factWinService)) {
		if strings.EqualFold(strVal(fact.Data, "start_mode"), "disabled") {
			continue
		}
		emit(fact, "service", strVal(fact.Data, "name"), strVal(fact.Data, "binary_path"))
	}
	for _, fact := range sortedFacts(eval.FactsOfKind(factWinScheduledTask)) {
		if strings.EqualFold(strVal(fact.Data, "state"), "disabled") {
			continue
		}
		emit(fact, "task", strVal(fact.Data, "task_path")+strVal(fact.Data, "task_name"), strVal(fact.Data, "task_path"))
	}
	return findings, nil
}

func lowerRisk(r core.RiskLevel) core.RiskLevel {
	switch r {
	case core.RiskCritical:
		return core.RiskHigh
	case core.RiskHigh:
		return core.RiskMedium
	}
	return core.RiskLow
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func sortedFacts(facts []core.Fact) []core.Fact {
	out := append([]core.Fact(nil), facts...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].TargetID != out[j].TargetID {
			return out[i].TargetID < out[j].TargetID
		}
		return out[i].Key < out[j].Key
	})
	var kept []core.Fact
	for _, f := range out {
		if f.TargetID != "" {
			kept = append(kept, f)
		}
	}
	return kept
}

// ---------------------------------------------------------------------------
// Remediation templates (PowerShell, run by the operator on the target)
// ---------------------------------------------------------------------------

// winSafeParamRe admits values that can sit inside a single-quoted PowerShell string:
// no quotes, "$", backtick, ";", "|", "&" or line breaks.
var winSafeParamRe = regexp.MustCompile(`^[A-Za-z0-9 _.,:\\/()+\-]{1,260}$`)

func winSafeParam(s string) string {
	s = strings.TrimSpace(s)
	if !winSafeParamRe.MatchString(s) {
		return ""
	}
	return s
}

var winProfileNames = map[string]bool{"Domain": true, "Private": true, "Public": true}

func winSafeProfiles(s string) string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); winProfileNames[p] {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

// winRemediationTemplate renders PowerShell commands from allow-listed parameters; a
// command whose parameter fails the allow-list is left out and the notes still apply.
type winRemediationTemplate struct {
	id     string
	render func(p map[string]string) ([]string, string)
}

func (t winRemediationTemplate) ID() string { return t.id }

func (t winRemediationTemplate) Render(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	clean := make(map[string]string, len(params))
	for k, v := range params {
		switch k {
		case "profiles":
			if s := winSafeProfiles(v); s != "" {
				clean[k] = s
			}
		case "port":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
				clean[k] = strconv.Itoa(n)
			}
		case "proto":
			if u := strings.ToUpper(strings.TrimSpace(v)); u == "TCP" || u == "UDP" {
				clean[k] = u
			}
		default:
			if s := winSafeParam(v); s != "" {
				clean[k] = s
			}
		}
	}
	cmds, notes := t.render(clean)
	if cmds == nil {
		cmds = []string{}
	}
	return core.RemediationPlan{TemplateID: t.id, Params: clean, Commands: cmds, Notes: notes}, nil
}

// WindowsTemplates returns the remediation templates of the Windows rules.
func WindowsTemplates() []core.RemediationTemplate {
	return []core.RemediationTemplate{
		winRemediationTemplate{id: TemplateWinRestrictFirewallRule, render: func(p map[string]string) ([]string, string) {
			remote := firstNonEmptyStr(p["allowed_remote"], winTrustedRemote)
			var cmds []string
			if p["firewall_rule"] != "" {
				cmds = append(cmds, fmt.Sprintf("Set-NetFirewallRule -DisplayName '%s' -RemoteAddress '%s'", p["firewall_rule"], remote))
			}
			return cmds, fmt.Sprintf("Limit inbound port %s to %s (VPN or tunnel) instead of any address.", firstNonEmptyStr(p["port"], "?"), remote)
		}},
		winRemediationTemplate{id: TemplateWinEnableFirewall, render: func(p map[string]string) ([]string, string) {
			profiles := firstNonEmptyStr(p["profiles"], "Domain,Private,Public")
			return []string{fmt.Sprintf("Set-NetFirewallProfile -Profile %s -Enabled True -DefaultInboundAction Block", profiles)},
				fmt.Sprintf("Turn the %s firewall profiles on with inbound blocked by default; allow management ports only from trusted ranges.", profiles)
		}},
		winRemediationTemplate{id: TemplateWinStartFirewallService, render: func(map[string]string) ([]string, string) {
			return []string{"Set-Service -Name mpssvc -StartupType Automatic", "Start-Service -Name mpssvc"},
				"Start the Windows Defender Firewall service (mpssvc) and keep it automatic."
		}},
		winRemediationTemplate{id: TemplateWinBlockInboundPort, render: func(p map[string]string) ([]string, string) {
			var cmds []string
			if p["port"] != "" && p["proto"] != "" {
				cmds = append(cmds, fmt.Sprintf("New-NetFirewallRule -DisplayName 'KYUU block inbound %s %s' -Direction Inbound -Protocol %s -LocalPort %s -RemoteAddress Internet -Action Block", p["proto"], p["port"], p["proto"], p["port"]))
			}
			return cmds, fmt.Sprintf("Block inbound port %s from the internet; allow it only from %s.", firstNonEmptyStr(p["port"], "?"), winTrustedRemote)
		}},
		winRemediationTemplate{id: TemplateWinRequireRDPNLA, render: func(p map[string]string) ([]string, string) {
			key := `HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
			cmds := []string{fmt.Sprintf("Set-ItemProperty -Path '%s' -Name UserAuthentication -Value 1", key)}
			notes := "Require Network Level Authentication for RDP (Group Policy: Require user authentication for remote connections by using NLA)."
			if p["security_layer"] == "0" {
				cmds = append(cmds, fmt.Sprintf("Set-ItemProperty -Path '%s' -Name SecurityLayer -Value 2", key))
				notes += " Security layer 0 (RDP security) disables NLA; use TLS (2)."
			}
			return cmds, notes
		}},
		winRemediationTemplate{id: TemplateWinDisableSMB1, render: func(map[string]string) ([]string, string) {
			return []string{
					"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
					"Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
				},
				"Turn off the SMBv1 server and remove the SMB1 feature (Windows Server: Uninstall-WindowsFeature FS-SMB1)."
		}},
		winRemediationTemplate{id: TemplateWinDefenderRealtime, render: func(map[string]string) ([]string, string) {
			return []string{"Set-MpPreference -DisableRealtimeMonitoring $false", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected"},
				"Turn Defender real-time protection back on and enable tamper protection; check Group Policy (Turn off real-time protection) if the setting returns."
		}},
		winRemediationTemplate{id: TemplateWinRestrictAutostartACL, render: func(p map[string]string) ([]string, string) {
			var cmds []string
			if p["path"] != "" {
				cmds = append(cmds,
					fmt.Sprintf("icacls '%s'", p["path"]),
					fmt.Sprintf("icacls '%s' /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)' '*S-1-5-32-545:(RX)'", p["path"]),
				)
			}
			return cmds, "Remove write, delete and permission-change rights of non-administrators on the program, its folder and any script it runs; quote service paths that contain spaces."
		}},
	}
}

var winTemplatesByID = func() map[string]core.RemediationTemplate {
	m := make(map[string]core.RemediationTemplate)
	for _, t := range WindowsTemplates() {
		m[t.ID()] = t
	}
	return m
}()

func renderWinTemplate(id string, params map[string]string) core.RemediationPlan {
	tpl, ok := winTemplatesByID[id]
	if !ok {
		return core.RemediationPlan{TemplateID: id}
	}
	plan, _ := tpl.Render(core.Finding{}, params)
	return plan
}
