package zerotrust

import (
	"fmt"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Windows collector sections (internal/collectors WindowsSections) read by the law rules.
const (
	winSectionListening   = "win_listening"
	winSectionUsers       = "win_users"
	winSectionServices    = "win_services"
	winSectionTasks       = "win_tasks"
	winSectionFirewall    = "win_firewall"
	winSectionRDP         = "win_rdp"
	winSectionSMB         = "win_smb"
	winSectionDefender    = "win_defender"
	winSectionCredentials = "win_credential_files"
	winSectionACL         = "win_acl"
)

// windowsLawSections lists, per law, the Windows collector sections whose gaps can hide a finding of
// that law. Left out: win_winrm, whose service settings only set the severity of zt02.public_winrm
// (its listener ports come from the registry, readable in Standard mode), and win_network, without
// which the firewall check considers every profile.
var windowsLawSections = map[core.ZeroTrustLawID][]string{
	// secret.credential_file
	core.LawZT01: {winSectionCredentials},
	// host.socket, its firewall verdict (which needs the mpssvc state) and windows.firewall_profile
	core.LawZT02: {winSectionListening, winSectionFirewall, winSectionServices},
	// windows.rdp, windows.smb
	core.LawZT05: {winSectionRDP, winSectionSMB},
	// windows.defender; windows.service and windows.scheduled_task with the ACLs of what they run and
	// the Administrators members they run as
	core.LawZT06: {winSectionServices, winSectionTasks, winSectionDefender, winSectionACL, winSectionUsers},
}

// CoverageFor returns the evidence a law may count as checked, and the number of hosts left out of it:
// Windows hosts where a section the law depends on was not collected in full, hosts whose listening sockets could not be
// read for ZT-02, and hosts that were not searched for .env and Compose files for ZT-01. Facts observed from outside a
// host stay. Without such hosts eval is returned unchanged.
func CoverageFor(eval core.EvalContext, law core.ZeroTrustLawID) (core.EvalContext, int) {
	sections := windowsLawSections[law]
	if len(sections) == 0 {
		return eval, 0
	}
	partial := partialWindowsTargets(eval, sections)
	for _, f := range eval.FactsOfKind("host.meta") {
		if law == core.LawZT02 && core.SocketsUncollected(f) || law == core.LawZT01 && core.FilesUncollected(f) {
			partial[f.TargetID] = true
		}
	}
	if len(partial) == 0 {
		return eval, 0
	}
	kept := make([]core.Fact, 0, len(eval.Facts))
	for _, f := range eval.Facts {
		if partial[f.TargetID] && !core.IsExternalVantage(f) {
			continue
		}
		kept = append(kept, f)
	}
	cov := core.NewEvalContext(kept, eval.Config, eval.Now)
	cov.LoginHistoryDays = eval.LoginHistoryDays
	return cov, len(partial)
}

// WithPartialHosts appends the number of partially collected hosts to the summary of an assessed law.
func WithPartialHosts(a core.ZeroTrustLawAssessment, hosts int) core.ZeroTrustLawAssessment {
	if hosts <= 0 || a.Status == core.ZTNotAssessed {
		return a
	}
	unit := "hosts"
	if hosts == 1 {
		unit = "host"
	}
	a.Summary = fmt.Sprintf("%s · %d %s partially collected", a.Summary, hosts, unit)
	return a
}

// HasWindowsZT05Evidence reports whether cov contains internal Windows RDP or SMB posture facts
// (from hosts whose ZT-05 sections were collected completely).
func HasWindowsZT05Evidence(cov core.EvalContext) bool {
	return core.HasInternalFacts(cov, factWinRDP, factWinSMB)
}

// HasWindowsZT06Evidence reports whether cov contains internal Windows Defender, service, or
// scheduled-task posture facts (from hosts whose ZT-06 sections were collected completely).
func HasWindowsZT06Evidence(cov core.EvalContext) bool {
	return core.HasInternalFacts(cov, factWinDefender, factWinService, factWinScheduledTask)
}

// partialWindowsTargets returns the Windows targets where one of sections is missing, not "ok", or
// truncated. A Windows host without a windows.collection record counts as partial.
func partialWindowsTargets(eval core.EvalContext, sections []string) map[string]bool {
	complete := make(map[string]bool)
	for _, f := range eval.FactsOfKind(factWinCollection) {
		if f.TargetID == "" || core.IsExternalVantage(f) {
			continue
		}
		ok := winSectionsComplete(f.Data, sections)
		if prev, seen := complete[f.TargetID]; seen {
			ok = ok && prev
		}
		complete[f.TargetID] = ok
	}
	out := make(map[string]bool)
	for id, ok := range complete {
		if !ok {
			out[id] = true
		}
	}
	for _, f := range eval.FactsOfKind("host.meta") {
		if f.TargetID == "" || core.IsExternalVantage(f) || strVal(f.Data, "platform") != core.PlatformWindows {
			continue
		}
		if _, seen := complete[f.TargetID]; !seen {
			out[f.TargetID] = true
		}
	}
	return out
}

func winSectionsComplete(data map[string]any, sections []string) bool {
	full := make(map[string]bool)
	for _, s := range mapSliceVal(data, "sections") {
		name := strVal(s, "name")
		if _, dup := full[name]; dup || name == "" {
			continue
		}
		truncated, _ := boolVal(s, "truncated")
		full[name] = strVal(s, "state") == "ok" && !truncated
	}
	for _, name := range sections {
		if !full[name] {
			return false
		}
	}
	return true
}

// mapSliceVal reads a list of objects as built by a collector or decoded from JSON.
func mapSliceVal(m map[string]any, key string) []map[string]any {
	switch v := m[key].(type) {
	case []map[string]any:
		return v
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			if mm, ok := item.(map[string]any); ok {
				out = append(out, mm)
			}
		}
		return out
	}
	return nil
}
