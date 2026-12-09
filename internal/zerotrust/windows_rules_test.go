package zerotrust_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func evaluateAll(t *testing.T, facts []core.Fact, now time.Time) []core.Finding {
	t.Helper()
	reg := core.NewRegistry()
	if err := zerotrust.RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	eval := core.NewEvalContext(facts, nil, now)
	var out []core.Finding
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("%s: %v", r.ID(), err)
		}
		out = append(out, fs...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Asset.ID < out[j].Asset.ID
	})
	return out
}

func findingsByRule(fs []core.Finding, rule string) []core.Finding {
	var out []core.Finding
	for _, f := range fs {
		if f.RuleID == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestWindowsFixtureFindings(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()
	tc := core.TargetConfig{ID: "win-01", Type: core.TargetTypeFixture, FixturePath: "../../demo/windows_fixtures/win-01"}
	cfg.Targets = []core.TargetConfig{tc}
	facts, err := collectors.NewFixtureCollector(&cfg).Collect(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	all := evaluateAll(t, facts, now)
	for _, f := range all {
		t.Logf("%s %s %s %s", f.RuleID, f.Severity, f.Asset.ID, f.Title)
	}

	type want struct {
		rule, asset string
		sev         core.RiskLevel
	}
	for _, w := range []want{
		{zerotrust.RuleZT02PublicRDP, "win-01:tcp:3389", core.RiskCritical},
		{zerotrust.RuleZT05WindowsRDPWithoutNLA, "win-01:rdp", core.RiskHigh},
		{zerotrust.RuleZT05WindowsSMB1Enabled, "win-01:smb1", core.RiskHigh},
		{zerotrust.RuleZT02WindowsFirewallOff, "win-01:firewall", core.RiskMedium},
		{zerotrust.RuleZT06WindowsDefenderOff, "win-01:defender", core.RiskHigh},
		{zerotrust.RuleZT06WindowsWritableAutorun, "win-01:service:acmesyncagent", core.RiskHigh},
		{zerotrust.RuleZT06WindowsWritableAutorun, "win-01:service:vendorupdater", core.RiskMedium},
		{zerotrust.RuleZT06WindowsWritableAutorun, `win-01:task:\acme\nightlyreport`, core.RiskHigh},
		{zerotrust.RuleZT06WindowsWritableAutorun, `win-01:task:\microsoft\windows\maintenance\winsat2`, core.RiskHigh},
	} {
		var got *core.Finding
		for i, f := range all {
			if f.RuleID == w.rule && f.Asset.ID == w.asset {
				got = &all[i]
			}
		}
		if got == nil {
			t.Errorf("missing %s on %s", w.rule, w.asset)
			continue
		}
		if got.Severity != w.sev {
			t.Errorf("%s %s severity = %s, want %s", w.rule, w.asset, got.Severity, w.sev)
		}
		if got.Remediation.TemplateID == "" {
			t.Errorf("%s %s has no remediation", w.rule, w.asset)
		}
	}
	if n := len(findingsByRule(all, zerotrust.RuleZT06WindowsWritableAutorun)); n != 4 {
		t.Errorf("writable autostart findings = %d, want 4 (disabled service and self-owned task skipped)", n)
	}
	for _, rule := range []string{zerotrust.RuleZT02PublicWinRM, zerotrust.RuleZT02PublicSMB} {
		if fs := findingsByRule(all, rule); len(fs) != 0 {
			t.Errorf("%s reported for a port limited to LocalSubnet: %v", rule, fs[0].Title)
		}
	}
	panels := findingsByRule(all, zerotrust.RuleZT02PublicManagementPanel)
	if len(panels) != 1 || panels[0].Asset.Name != "Ollama" {
		t.Errorf("management panels = %v", panels)
	}
	ssh := findingsByRule(all, zerotrust.RuleZT02PublicSSH)
	if len(ssh) != 1 {
		t.Fatal("public sshd not reported")
	}
	for _, f := range []core.Finding{panels[0], ssh[0]} {
		cmds := strings.Join(f.Remediation.Commands, "\n")
		if !strings.HasPrefix(f.Remediation.TemplateID, "WIN-") || !strings.Contains(cmds, "NetFirewall") ||
			strings.Contains(cmds, "ufw") || strings.Contains(cmds, "iptables") {
			t.Errorf("%s on a Windows host needs a Windows firewall fix: %+v", f.RuleID, f.Remediation)
		}
	}
	rdp := findingsByRule(all, zerotrust.RuleZT02PublicRDP)[0]
	if rdp.Remediation.TemplateID != zerotrust.TemplateWinRestrictFirewallRule || len(rdp.Remediation.Commands) != 1 ||
		!strings.Contains(rdp.Remediation.Commands[0], "-RemoteAddress '100.64.0.0/10'") {
		t.Errorf("rdp remediation = %+v", rdp.Remediation)
	}
	for _, f := range all {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("%s evidence: %v", f.RuleID, err)
		}
	}

	// Same facts, same findings: the result does not depend on evaluation order or time of day.
	again := evaluateAll(t, facts, now.Add(time.Hour))
	if fmt.Sprint(ruleAssets(all)) != fmt.Sprint(ruleAssets(again)) {
		t.Error("findings differ between runs")
	}
}

func ruleAssets(fs []core.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.RuleID+"|"+f.Asset.ID+"|"+string(f.Severity)+"|"+f.Fingerprint)
	}
	return out
}

func winSock(tid, bind string, port int, proc, service string, extra map[string]any) core.Fact {
	data := map[string]any{"proto": "tcp", "bind_address": bind, "port": port, "process": proc, "service": service}
	for k, v := range extra {
		data[k] = v
	}
	return core.NewFact("ssh", tid, "host.socket", fmt.Sprintf("tcp:%s:%d:%s", bind, port, proc), data)
}

func winMeta(tid string) core.Fact {
	return core.NewFact("ssh", tid, "host.meta", tid, map[string]any{"host_id": tid, "os_id": "windows", "public_ip": "203.0.113.50"})
}

func TestWindowsRemoteAccessRules(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	const tid = "win-b"
	facts := []core.Fact{
		winMeta(tid),
		winSock(tid, "0.0.0.0", 5985, "system", "winrm", map[string]any{"firewall_allowed": true, "firewall_basis": "default_allow"}),
		winSock(tid, "0.0.0.0", 445, "system", "smb", map[string]any{"firewall_allowed": true, "firewall_basis": "rule", "firewall_rule": "File and Printer Sharing (SMB-In)"}),
		winSock(tid, "0.0.0.0", 3389, "svchost", "rdp", map[string]any{"firewall_allowed": false, "firewall_basis": "default_block"}),
		core.NewFact("ssh", tid, collectors.FactWindowsWinRM, tid, map[string]any{"basic_auth": true, "allow_unencrypted": false}),
		core.NewFact("ssh", tid, collectors.FactWindowsSMB, tid, map[string]any{"smb1_enabled": false, "server_state": "running"}),
		core.NewFact("ssh", tid, collectors.FactWindowsRDP, tid, map[string]any{"enabled": true, "listening": true, "nla_required": true, "port": 3389}),
	}
	all := evaluateAll(t, facts, now)
	winrm := findingsByRule(all, zerotrust.RuleZT02PublicWinRM)
	if len(winrm) != 1 || winrm[0].Severity != core.RiskCritical || winrm[0].Remediation.TemplateID != zerotrust.TemplateWinEnableFirewall {
		t.Fatalf("winrm = %+v", winrm)
	}
	smb := findingsByRule(all, zerotrust.RuleZT02PublicSMB)
	if len(smb) != 1 || smb[0].Severity != core.RiskHigh || smb[0].Impact != core.ImpactDataExposure {
		t.Fatalf("smb = %+v", smb)
	}
	if !strings.Contains(strings.Join(smb[0].Remediation.Commands, "\n"), "Set-NetFirewallRule -DisplayName 'File and Printer Sharing (SMB-In)'") {
		t.Errorf("smb remediation = %+v", smb[0].Remediation)
	}
	if fs := findingsByRule(all, zerotrust.RuleZT02PublicRDP); len(fs) != 0 {
		t.Errorf("rdp blocked by firewall reported: %v", fs[0].Title)
	}
	if fs := findingsByRule(all, zerotrust.RuleZT05WindowsRDPWithoutNLA); len(fs) != 0 {
		t.Error("rdp with NLA reported")
	}
	if fs := findingsByRule(all, zerotrust.RuleZT05WindowsSMB1Enabled); len(fs) != 0 {
		t.Error("smb1 off reported")
	}
}

func TestWindowsHostRules(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	const tid = "win-c"
	profile := func(name string, enabled, active, running bool) core.Fact {
		return core.NewFact("ssh", tid, collectors.FactWindowsFirewallProfile, name, map[string]any{
			"profile": name, "enabled": enabled, "active": active, "service_running": running,
		})
	}
	svc := func(name, start string, data map[string]any) core.Fact {
		d := map[string]any{"name": name, "start_mode": start, "binary_path": `C:\Apps\` + name + `.exe`}
		for k, v := range data {
			d[k] = v
		}
		return core.NewFact("ssh", tid, collectors.FactWindowsService, name, d)
	}
	facts := []core.Fact{
		winMeta(tid),
		profile("Public", false, true, true),
		profile("Private", true, false, true),
		core.NewFact("ssh", tid, collectors.FactWindowsRDP, tid, map[string]any{"enabled": true, "listening": true, "nla_required": false, "port": 3389, "security_layer": 0}),
		core.NewFact("ssh", tid, collectors.FactWindowsSMB, tid, map[string]any{"smb1_enabled": true, "server_state": "stopped"}),
		core.NewFact("ssh", tid, collectors.FactWindowsDefender, tid, map[string]any{"available": true, "realtime_enabled": false, "running_mode": "Normal"}),
		svc("Writable", "Auto", map[string]any{"user_writable": true, "run_as": "LocalSystem", "run_as_privileged": true,
			"writable_by": []string{"Users"}, "writable_basis": []string{"binary_writable"}, "writable_paths": []string{`C:\Apps\Writable.exe`}}),
		svc("Guessed", "Auto", map[string]any{"user_writable": true, "run_as": "LocalSystem", "run_as_privileged": true,
			"writable_by": []string{"Users"}, "writable_basis": []string{"path_heuristic"}, "writable_paths": []string{`C:\Users\Public\x.exe`}}),
		svc("Off", "Disabled", map[string]any{"user_writable": true, "run_as_privileged": true, "writable_basis": []string{"binary_writable"}}),
		svc("Hostile", "Auto", map[string]any{"user_writable": true, "run_as": "alice", "writable_by": []string{"Users"},
			"writable_basis": []string{"binary_writable"}, "writable_paths": []string{`C:\x'; Remove-Item C:\ -Recurse; '.exe`}}),
		svc("Fine", "Auto", map[string]any{"user_writable": false}),
	}
	all := evaluateAll(t, facts, now)

	fw := findingsByRule(all, zerotrust.RuleZT02WindowsFirewallOff)
	if len(fw) != 1 || fw[0].Severity != core.RiskHigh || !strings.Contains(fw[0].Remediation.Commands[0], "-Profile Public ") {
		t.Fatalf("firewall = %+v", fw)
	}
	rdp := findingsByRule(all, zerotrust.RuleZT05WindowsRDPWithoutNLA)
	if len(rdp) != 1 || rdp[0].Severity != core.RiskMedium || len(rdp[0].Remediation.Commands) != 2 {
		t.Fatalf("rdp = %+v", rdp)
	}
	smb1 := findingsByRule(all, zerotrust.RuleZT05WindowsSMB1Enabled)
	if len(smb1) != 1 || smb1[0].Severity != core.RiskMedium {
		t.Fatalf("smb1 = %+v", smb1)
	}
	if d := findingsByRule(all, zerotrust.RuleZT06WindowsDefenderOff); len(d) != 1 || d[0].Severity != core.RiskHigh {
		t.Fatalf("defender = %+v", d)
	}
	auto := map[string]core.Finding{}
	for _, f := range findingsByRule(all, zerotrust.RuleZT06WindowsWritableAutorun) {
		auto[f.Asset.Name] = f
	}
	if len(auto) != 3 || auto["Writable"].Severity != core.RiskHigh || auto["Guessed"].Severity != core.RiskMedium || auto["Hostile"].Severity != core.RiskMedium {
		t.Fatalf("autostart = %v", keysOf(auto))
	}
	for _, c := range auto["Hostile"].Remediation.Commands {
		if strings.Contains(c, "Remove-Item") {
			t.Fatalf("unsafe path reached a command: %s", c)
		}
	}
	if !strings.Contains(strings.Join(auto["Writable"].Remediation.Commands, "\n"), `icacls 'C:\Apps\Writable.exe'`) {
		t.Errorf("writable remediation = %+v", auto["Writable"].Remediation)
	}

	// Passive mode, another antivirus, or Defender not installed: no Defender finding. In EDR block
	// mode Defender is passive next to another antivirus.
	for _, data := range []map[string]any{
		{"available": true, "realtime_enabled": false, "running_mode": "Passive Mode"},
		{"available": true, "realtime_enabled": false, "running_mode": "SxS Passive Mode"},
		{"available": true, "realtime_enabled": false, "running_mode": "EDR Block Mode"},
		{"available": true, "realtime_enabled": false, "third_party_av": []string{"Contoso AV"}},
		{"available": true},
		{"available": false, "realtime_enabled": false},
		{"installed": false, "available": false, "third_party_av": []string{}},
	} {
		fs := evaluateAll(t, []core.Fact{winMeta(tid), core.NewFact("ssh", tid, collectors.FactWindowsDefender, tid, data)}, now)
		if len(findingsByRule(fs, zerotrust.RuleZT06WindowsDefenderOff)) != 0 {
			t.Errorf("defender finding for %v", data)
		}
	}
}

// Real-time protection is reported off only when no other antivirus product may be protecting the
// host: none was listed, and the list was complete.
func TestWindowsDefenderOffNeedsKnownAntivirus(t *testing.T) {
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	const tid = "win-d"
	for _, tc := range []struct {
		known    any // third_party_av_known; nil leaves it out (older collector output)
		findings int
	}{
		{true, 1},
		{nil, 1},
		{false, 0},
	} {
		for _, mode := range []string{"Normal", "Not running"} {
			data := map[string]any{"installed": true, "available": true, "realtime_enabled": false, "running_mode": mode, "third_party_av": []string{}}
			if tc.known != nil {
				data["third_party_av_known"] = tc.known
			}
			fs := evaluateAll(t, []core.Fact{winMeta(tid), core.NewFact("ssh", tid, collectors.FactWindowsDefender, tid, data)}, now)
			if got := len(findingsByRule(fs, zerotrust.RuleZT06WindowsDefenderOff)); got != tc.findings {
				t.Errorf("%s, third_party_av_known %v: %d findings, want %d", mode, tc.known, got, tc.findings)
			}
		}
	}
}

func TestWindowsTemplatesRejectUnsafeParams(t *testing.T) {
	byID := map[string]core.RemediationTemplate{}
	for _, tpl := range zerotrust.WindowsTemplates() {
		byID[tpl.ID()] = tpl
	}
	if len(byID) != 8 {
		t.Fatalf("templates = %d", len(byID))
	}
	hostile := []string{"a'b", "x;y", "$(calc)", "a`b", "a|b", "a&b", "line\nbreak", strings.Repeat("a", 300), "\"q\""}
	for _, h := range hostile {
		plan, err := byID[zerotrust.TemplateWinRestrictFirewallRule].Render(core.Finding{}, map[string]string{
			"firewall_rule": h, "port": "3389", "allowed_remote": h,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(plan.Commands) != 0 || strings.Contains(plan.Notes, h) {
			t.Errorf("hostile value %q rendered: %+v", h, plan)
		}
		plan, _ = byID[zerotrust.TemplateWinRestrictAutostartACL].Render(core.Finding{}, map[string]string{"path": h})
		if len(plan.Commands) != 0 {
			t.Errorf("hostile path %q rendered: %v", h, plan.Commands)
		}
	}
	plan, _ := byID[zerotrust.TemplateWinBlockInboundPort].Render(core.Finding{}, map[string]string{"port": "70000", "proto": "icmp"})
	if len(plan.Commands) != 0 {
		t.Errorf("invalid port/proto rendered: %v", plan.Commands)
	}
	plan, _ = byID[zerotrust.TemplateWinEnableFirewall].Render(core.Finding{}, map[string]string{"profiles": "Public,Evil;x,Domain"})
	if plan.Commands[0] != "Set-NetFirewallProfile -Profile Public,Domain -Enabled True -DefaultInboundAction Block" {
		t.Errorf("profiles = %q", plan.Commands[0])
	}
}
