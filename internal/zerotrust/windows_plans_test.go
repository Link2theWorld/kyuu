package zerotrust_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// windowsServer is what the collector prints on a server with a public address. Lines are section names, and records of
// the section above them.
func windowsServer(t *testing.T, lines ...string) []core.Fact {
	t.Helper()
	raw := "===KYUU_META===\nformat=kyuu-windows/1\nos_id=windows\nos_name=Microsoft Windows Server 2022 Datacenter\nos_version=10.0.20348\n"
	for _, l := range lines {
		if !strings.Contains(l, "|") {
			l = "===KYUU_SECTION:" + l + "==="
		}
		raw += l + "\n"
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "win", Host: "203.0.113.7"}, raw+"===KYUU_END===\n")
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

const (
	winRDPSocket = "sock|tcp|0.0.0.0|3389|1000|svchost|C:\\Windows\\System32\\svchost.exe|||TermService"
	winSSHSocket = "sock|tcp|0.0.0.0|22|1100|sshd|C:\\Windows\\System32\\OpenSSH\\sshd.exe|||sshd"
	winRDPRule   = "rule|RemoteDesktop-UserMode-In-TCP|Remote Desktop|Allow|Any|TCP|3389|Any|Any|Any|Block"
	winSSHRule   = "rule|OpenSSH-Server-In-TCP|OpenSSH|Allow|Any|TCP|22|Any|Any|Any|Block"
	winEthernet  = "iface|6|Ethernet0|Public|Internet|NoTraffic\naddr|6|203.0.113.7|24"
	winTailscale = "adapter|9|Tailscale|Tailscale Tunnel|Up\naddr|9|100.101.102.103|32"
	winOn        = "profile|Domain|True|Block|Allow|True|True\nprofile|Private|True|Block|Allow|True|True\nprofile|Public|True|Block|Allow|True|True"
	winOff       = "profile|Domain|True|Block|Allow|True|True\nprofile|Private|True|Block|Allow|True|True\nprofile|Public|False|Block|Allow|True|True"
)

// windowsPlan evaluates the rules and returns the finding of one of them, with its plan.
func windowsPlan(t *testing.T, facts []core.Fact, rule string) core.Finding {
	t.Helper()
	found := findingsByRule(remediation.AttachRemediations(nil, evaluateAll(t, facts, time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)), facts), rule)
	if len(found) != 1 {
		t.Fatalf("%s: %d findings", rule, len(found))
	}
	for _, c := range slices.Concat(found[0].Remediation.Commands, found[0].Remediation.Confirm, found[0].Remediation.Undo) {
		if strings.Contains(c, "!") || strings.Contains(c, "#") {
			t.Errorf("%s: %q", rule, c)
		}
	}
	return found[0]
}

func noteList(notes []core.PlanNote) string {
	var codes []string
	for _, n := range notes {
		codes = append(codes, n.Code)
	}
	return strings.Join(codes, " ")
}

func argOf(notes []core.PlanNote, code, arg string) string {
	for _, n := range notes {
		if n.Code == code {
			return n.Args[arg]
		}
	}
	return ""
}

// Whoever closes the port of a login first needs another way in, and gets the old one back when he does not confirm.
func TestWindowsPortsOfTheLogin(t *testing.T) {
	for name, tc := range map[string]struct {
		rule    string
		lines   []string
		before  string
		address string // the new way in, "" when there is none
	}{
		"remote desktop alone": {zerotrust.RuleZT02PublicRDP, []string{"win_listening", winRDPSocket, "win_network", winEthernet, "win_firewall", winOn, winRDPRule}, "need_tunnel", ""},
		"remote desktop with Tailscale": {zerotrust.RuleZT02PublicRDP, []string{"win_listening", winRDPSocket, "conn|203.0.113.7|3389|198.51.100.9", "conn|100.101.102.103|3389|100.64.0.9",
			"win_network", winEthernet, winTailscale, "win_firewall", winOn, winRDPRule}, "new_address clients_cut_off win_admin", "100.101.102.103"},
		"remote desktop with SSH": {zerotrust.RuleZT02PublicRDP, []string{"win_listening", winRDPSocket, winSSHSocket, "win_network", winEthernet, "win_firewall", winOn, winRDPRule, winSSHRule},
			"only_over_ssh new_address win_admin", "127.0.0.1:13389"},
		"SSH alone":          {zerotrust.RuleZT02PublicSSH, []string{"win_listening", winSSHSocket, "win_network", winEthernet, "win_firewall", winOn, winSSHRule}, "need_tunnel", ""},
		"SSH with Tailscale": {zerotrust.RuleZT02PublicSSH, []string{"win_listening", winSSHSocket, "win_network", winEthernet, winTailscale, "kv|login|203.0.113.7", "win_firewall", winOn, winSSHRule}, "new_address win_admin", "100.101.102.103"},
		"remote management alone": {zerotrust.RuleZT02PublicWinRM, []string{"win_listening", "sock|tcp|0.0.0.0|5985|4|System", "win_network", winEthernet,
			"win_firewall", winOn, "rule|WINRM-HTTP-In-TCP|WinRM|Allow|Any|TCP|5985|Any|System|Any|Block", "win_winrm", "listener|*|HTTP|5985|1||registry"}, "need_tunnel", ""},
		"the firewall is off": {zerotrust.RuleZT02PublicRDP, []string{"win_listening", winRDPSocket, "win_network", winEthernet, winTailscale, "win_firewall", winOff, winRDPRule}, "win_firewall_first", ""},
		"rules of a domain": {zerotrust.RuleZT02PublicRDP, []string{"win_listening", winRDPSocket, "win_network", winEthernet, winTailscale,
			"win_firewall", "profile|Public|True|Block|Allow|True|False", winRDPRule}, "win_policy_rules", ""},
	} {
		plan := windowsPlan(t, windowsServer(t, tc.lines...), tc.rule).Remediation
		if got := noteList(plan.Before); got != tc.before || argOf(plan.Before, "new_address", "address") != tc.address {
			t.Errorf("%s: before %s, new address %q", name, got, argOf(plan.Before, "new_address", "address"))
		}
		if tc.address == "" {
			if len(plan.Commands) > 0 {
				t.Errorf("%s: %q", name, plan.Commands)
			}
			continue
		}
		change := strings.Join(plan.Commands, "\n")
		guard, block := strings.Index(change, "Register-ScheduledTask"), strings.Index(change, "New-NetFirewallRule")
		if len(plan.Commands) != 1 || guard < 0 || guard > block || !strings.Contains(change, "-Action Block") || strings.Contains(change, "Set-NetFirewallRule") ||
			!strings.Contains(change, "-RemoteAddress '1.0.0.0-9.255.255.255','11.0.0.0-100.63.255.255','100.128.0.0-126.255.255.255',") ||
			len(plan.Confirm) != 1 || !strings.HasPrefix(plan.Confirm[0], "Unregister-ScheduledTask ") ||
			len(plan.Undo) != 1 || !strings.HasPrefix(plan.Undo[0], "Remove-NetFirewallRule ") || strings.Contains(plan.Undo[0], `"`) {
			t.Errorf("%s: %+v", name, plan)
		}
		if noteList(plan.Tried) != "not_tried" || plan.Tried[0].Args["system"] != "Windows Server 2022" {
			t.Errorf("%s: tried %+v", name, plan.Tried)
		}
	}
	rdp := windowsPlan(t, windowsServer(t, "win_listening", winRDPSocket, "conn|203.0.113.7|3389|198.51.100.9", "conn|100.101.102.103|3389|100.64.0.9", "win_network", winEthernet, winTailscale, "win_firewall", winOn, winRDPRule),
		zerotrust.RuleZT02PublicRDP).Remediation
	if got := argOf(rdp.Before, "clients_cut_off", "clients"); got != "198.51.100.9" {
		t.Errorf("cut off: %q", got)
	}
	ssh := windowsPlan(t, windowsServer(t, "win_listening", winSSHSocket, "win_network", winEthernet, winTailscale, "kv|login|203.0.113.7", "win_firewall", winOn, winSSHRule), zerotrust.RuleZT02PublicSSH).Remediation
	if noteList(ssh.After) != "kyuu_over_tunnel" {
		t.Errorf("after closing SSH: %+v", ssh.After)
	}
}

func TestWindowsPortsOfOtherServices(t *testing.T) {
	facts := windowsServer(t, "win_listening", "sock|tcp|0.0.0.0|445|4|System", winRDPSocket, "sock|tcp|0.0.0.0|5985|4|System", "win_network", winEthernet, "win_firewall", winOn,
		"rule|smb|SMB|Allow|Any|TCP|445|Any|System|Any|Block", winRDPRule, "rule|winrm|WinRM|Allow|Any|TCP|5985|Any|System|Any|Block", "win_winrm", "listener|*|HTTP|5985|1||registry")
	for _, rule := range []string{zerotrust.RuleZT02PublicSMB, zerotrust.RuleZT02PublicWinRM} {
		plan := windowsPlan(t, facts, rule).Remediation
		if len(plan.Commands) != 1 || strings.Contains(plan.Commands[0], "ScheduledTask") || len(plan.Confirm) > 0 || len(plan.Undo) != 1 || noteList(plan.Before) != "win_admin" {
			t.Errorf("%s: %+v", rule, plan)
		}
	}
}

func TestWindowsFirewallIsSwitchedOn(t *testing.T) {
	sockets := []string{"win_listening", winRDPSocket, winSSHSocket, "sock|tcp|0.0.0.0|443|2000|nginx", "sock|tcp|0.0.0.0|8080|2000|nginx", "sock|tcp|127.0.0.1|6379|2100|redis-server",
		"sock|tcp|0.0.0.0|135|900|svchost", "sock|tcp|0.0.0.0|445|4|System", "win_network", winEthernet, "win_firewall"}
	finding := windowsPlan(t, windowsServer(t, append(slices.Clone(sockets), winOff, winRDPRule)...), zerotrust.RuleZT02WindowsFirewallOff)
	plan := finding.Remediation
	change := strings.Join(plan.Commands, "\n")
	if finding.Severity != core.RiskHigh || noteList(plan.Before) != "win_firewall_closes win_firewall_keep win_admin" || argOf(plan.Before, "win_firewall_closes", "programs") != "smb (445/tcp), nginx (8080/tcp)" {
		t.Errorf("%s: before %+v", finding.Severity, plan.Before)
	}
	// The rule for remote desktop is there. SSH and the web site have none.
	on := strings.LastIndex(change, "Set-NetFirewallProfile -Profile Public -Enabled True")
	for _, rule := range []string{"'kyuu-keep-22-tcp'", "'kyuu-keep-443-tcp'"} {
		if at := strings.LastIndex(change, rule); at < 0 || at > on {
			t.Errorf("%s is not there before the firewall goes on: %s", rule, change)
		}
	}
	if strings.Contains(change, "3389") || !strings.Contains(change, "Register-ScheduledTask") || len(plan.Confirm) != 1 ||
		!strings.Contains(strings.Join(plan.Undo, "\n"), "Set-NetFirewallProfile -Profile Public -Enabled False") {
		t.Errorf("plan = %+v", plan)
	}

	open := windowsPlan(t, windowsServer(t, append(slices.Clone(sockets), "profile|Public|True|Allow|Allow|True|True", winRDPRule)...), zerotrust.RuleZT02WindowsFirewallOff)
	if open.Severity != core.RiskHigh || !strings.Contains(open.Remediation.Commands[0], "Set-NetFirewallProfile -Profile Public -DefaultInboundAction Block") ||
		!strings.Contains(open.Remediation.Undo[0], "-DefaultInboundAction Allow") {
		t.Errorf("a firewall that lets everybody in: %s %+v", open.Severity, open.Remediation)
	}

	unused := windowsPlan(t, windowsServer(t, append(slices.Clone(sockets), "profile|Domain|False|Block|Allow|True|True\nprofile|Public|True|Block|Allow|True|True", winRDPRule)...), zerotrust.RuleZT02WindowsFirewallOff)
	if unused.Severity != core.RiskLow || noteList(unused.Remediation.Before) != "win_admin" || unused.Remediation.Commands[0] != "Set-NetFirewallProfile -Profile Domain -Enabled True -ErrorAction Stop" {
		t.Errorf("a profile that no network uses: %s %+v", unused.Severity, unused.Remediation)
	}

	for want, lines := range map[string][]string{
		"win_firewall_policy":                       {winOff, "policy|Public|False|NotConfigured"},
		"win_firewall_console win_firewall_service": {"status|error|", "win_services", "svc|MpsSvc|Windows Defender Firewall|Disabled|stopped"},
	} {
		if plan := windowsPlan(t, windowsServer(t, append(slices.Clone(sockets), lines...)...), zerotrust.RuleZT02WindowsFirewallOff).Remediation; len(plan.Commands) > 0 || noteList(plan.Before) != want {
			t.Errorf("%s: %+v", want, plan)
		}
	}
}

func TestWindowsSettingsAreTakenBack(t *testing.T) {
	const key = `HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	for name, tc := range map[string]struct {
		rule                   string
		lines                  []string
		before, after          string
		commands, undo, absent []string
	}{
		"login check of remote desktop": {zerotrust.RuleZT05WindowsRDPWithoutNLA, []string{"win_listening", winRDPSocket, "win_rdp", "kv|deny_connections|0", "kv|nla|0", "kv|security_layer|2", "kv|port|3389"},
			"win_nla_clients win_admin", "second_login", []string{"Register-ScheduledTask", "'" + key + "' -Name UserAuthentication -Type DWord -Value 1"}, []string{"UserAuthentication -Type DWord -Value 0"}, []string{"-Name SecurityLayer"}},
		"old encryption of remote desktop": {zerotrust.RuleZT05WindowsRDPWithoutNLA, []string{"win_listening", winRDPSocket, "win_rdp", "kv|deny_connections|0", "kv|nla|1", "kv|security_layer|0", "kv|port|3389"},
			"win_nla_clients win_admin", "second_login", []string{"SecurityLayer -Type DWord -Value 2"}, []string{"SecurityLayer -Type DWord -Value 0"}, []string{"-Name UserAuthentication"}},
		"old encryption by policy": {zerotrust.RuleZT05WindowsRDPWithoutNLA, []string{"win_listening", winRDPSocket, "win_rdp", "kv|deny_connections|0", "kv|policy_nla|1", "kv|policy_security_layer|0", "kv|port|3389"}, "win_policy_off", "", nil, nil, nil},
		"remote desktop by policy": {zerotrust.RuleZT05WindowsRDPWithoutNLA, []string{"win_listening", winRDPSocket, "win_rdp", "kv|deny_connections|0", "kv|policy_nla|0", "kv|security_layer|2", "kv|port|3389"}, "win_policy_on", "", nil, nil, nil},
		"old file sharing": {zerotrust.RuleZT05WindowsSMB1Enabled, []string{"win_smb", "kv|smb1_server_cfg|True"}, "win_smb1_clients win_admin", "",
			[]string{"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"}, []string{"-EnableSMB1Protocol $true"}, []string{"Disable-WindowsOptionalFeature"}},
		"virus scanner": {zerotrust.RuleZT06WindowsDefenderOff, []string{"win_defender", "kv|installed|True", "kv|available|True", "kv|realtime_enabled|False", "kv|pref_realtime_disabled|True", "kv|av_state|unavailable"}, "win_admin", "",
			[]string{"Set-MpPreference -DisableRealtimeMonitoring $false"}, []string{"-DisableRealtimeMonitoring $true"}, []string{"Get-MpComputerStatus"}},
		"virus scanner off by policy": {zerotrust.RuleZT06WindowsDefenderOff, []string{"win_defender", "kv|installed|True", "kv|available|True", "kv|realtime_enabled|False", "kv|pref_realtime_disabled|False", "kv|av_state|unavailable"}, "win_policy_off", "", nil, nil, nil},
	} {
		plan := windowsPlan(t, windowsServer(t, tc.lines...), tc.rule).Remediation
		if noteList(plan.Before) != tc.before || noteList(plan.After) != tc.after || (len(plan.Commands) > 0) != (tc.commands != nil) {
			t.Errorf("%s: %+v", name, plan)
			continue
		}
		commands, undo := strings.Join(plan.Commands, "\n"), strings.Join(plan.Undo, "\n")
		for _, want := range tc.commands {
			if !strings.Contains(commands, want) {
				t.Errorf("%s: no %q in %s", name, want, commands)
			}
		}
		for _, want := range tc.undo {
			if !strings.Contains(undo, want) {
				t.Errorf("%s: no %q in %s", name, want, undo)
			}
		}
		for _, not := range tc.absent {
			if strings.Contains(commands, not) {
				t.Errorf("%s: %q in %s", name, not, commands)
			}
		}
	}
}

// An ordinary account that can write into the folder replaces a program whose own permissions are right.
func TestWindowsProgramsThatOthersCanChange(t *testing.T) {
	const (
		closed = "A,S-1-5-18,001F01FF;A,S-1-5-32-544,001F01FF;A,S-1-5-32-545,001200A9"
		open   = closed + ";A,S-1-5-11,001301BF"
		theirs = closed + ";A,S-1-5-11,001F01FF"
	)
	service := func(mode, account, exe, exists string, plant string) []string {
		return []string{"win_services", "svc|Agent|Agent|" + mode + "|Running|False|" + account + "|0|" + exe + "|" + exe + "|False|" + exists + "||" + plant, "win_acl"}
	}
	const system, local = "LocalSystem|S-1-5-18", "NT AUTHORITY\\LocalService|S-1-5-19"
	for name, tc := range map[string]struct {
		lines          []string
		before         string
		commands, undo []string // parts, in their order
	}{
		"folder": {append(service("Auto", system, `C:\Tools\agent\agent.exe`, "True", ""), `acl|C:\Tools\agent\agent.exe|file|ok|S-1-5-32-544|`+closed, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|`+theirs),
			"win_folder_writers win_admin",
			[]string{`icacls 'C:\Tools\agent' /save "$env:windir\kyuu-acl-c-tools-agent.txt" /T /Q`, `icacls 'C:\Tools\agent' /inheritance:d /Q`, `icacls 'C:\Tools\agent' /remove:g '*S-1-5-11' /T /Q`, `icacls 'C:\Tools\agent' /grant '*S-1-5-32-545:(OI)(CI)(RX)' /Q`},
			[]string{`icacls 'C:\Tools\' /restore "$env:windir\kyuu-acl-c-tools-agent.txt" /Q`, `Remove-Item -LiteralPath "$env:windir\kyuu-acl-c-tools-agent.txt"`}},
		"folder with spaces": {append(service("Auto", system, `C:\Program Files\Acme Sync\agent\agent.exe`, "True", ""), `acl|C:\Program Files\Acme Sync\agent\agent.exe|file|ok|S-1-5-32-544|`+closed, `acl|C:\Program Files\Acme Sync\agent|dir|ok|S-1-5-32-544|`+theirs),
			"win_folder_writers win_admin", []string{`icacls 'C:\Program Files\Acme Sync\agent' /inheritance:d /Q`}, []string{`icacls 'C:\Program Files\Acme Sync\\' /restore "$env:windir\kyuu-acl-c-program-files-acme-sync-agent.txt" /Q`}},
		"a service that is no administrator keeps its folder": {append(service("Auto", local, `C:\Tools\agent\agent.exe`, "True", ""), `acl|C:\Tools\agent\agent.exe|file|ok|S-1-5-32-544|`+open, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|`+open),
			"win_folder_writers win_admin", []string{`'*S-1-5-32-545:(OI)(CI)(RX)' '*S-1-5-19:(OI)(CI)(M)' /Q`}, []string{"/restore"}},
		"program that is gone": {append(service("Manual", system, `C:\Tools\agent\agent.exe`, "False", ""), `acl|C:\Tools\agent\agent.exe|missing|ok`, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|`+open),
			"win_program_gone win_admin", []string{"Set-Service -Name 'Agent' -StartupType Disabled"}, []string{"Set-Service -Name 'Agent' -StartupType Manual"}},
		"program of an account": {append(service("Auto", system, `C:\Users\alice\agent\agent.exe`, "True", ""), `acl|C:\Users\alice\agent\agent.exe|file|ok|S-1-5-32-544|`+open, `acl|C:\Users\alice\agent|dir|ok|S-1-5-32-544|`+open),
			"win_move_program", nil, nil},
		"program in a folder that all share": {append(service("Auto", system, `C:\agent.exe`, "True", ""), `acl|C:\agent.exe|file|ok|S-1-5-32-544|`+open, `acl|C:\|dir|ok|S-1-5-32-544|`+closed),
			"win_move_program", nil, nil},
		"path without quotation marks": {append(service("Auto", system, `C:\My Tools\agent\agent.exe`, "True", `C:\`), `acl|C:\|dir|ok|S-1-5-32-544|`+open),
			"win_admin", []string{"GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')", `-Type ExpandString -Value ($path -replace '^([^"]+?\.exe)', '"$1"')`}, []string{`-replace '^"([^"]+)"', '$1'`}},
		"folder with a command in its name": {append(service("Auto", system, `C:\x'; Remove-Item C:\y; '\agent.exe`, "True", ""), `acl|C:\x'; Remove-Item C:\y; '\agent.exe|file|ok|S-1-5-32-544|`+open, `acl|C:\x'; Remove-Item C:\y; '|dir|ok|S-1-5-32-544|`+open),
			"win_move_program", nil, nil},
		"service with a command in its name": {[]string{"win_services", `svc|a'; Remove-Item C:\y; '|Agent|Auto|Running|False|` + system + `|0|C:\Tools\agent\agent.exe|C:\Tools\agent\agent.exe|False|False||`, "win_acl",
			`acl|C:\Tools\agent\agent.exe|missing|ok`, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|` + open},
			"win_program_gone", nil, nil},
		"task that is gone": {[]string{"win_tasks", `task|\Acme\|Nightly|Ready|x|SYSTEM|S-1-5-18|||Highest|ServiceAccount|Daily`, `action|\Acme\|Nightly|0|exec|C:\Tools\job\job.exe|||C:\Tools\job\job.exe|False`, "win_acl",
			`acl|C:\Tools\job\job.exe|missing|ok`, `acl|C:\Tools\job|dir|ok|S-1-5-32-544|` + open},
			"win_program_gone win_admin", []string{`Disable-ScheduledTask -TaskPath '\Acme\' -TaskName 'Nightly'`}, []string{`Enable-ScheduledTask -TaskPath '\Acme\' -TaskName 'Nightly'`}},
	} {
		plan := windowsPlan(t, windowsServer(t, tc.lines...), zerotrust.RuleZT06WindowsWritableAutorun).Remediation
		if noteList(plan.Before) != tc.before || (len(plan.Commands) > 0) != (tc.commands != nil) {
			t.Errorf("%s: %+v", name, plan)
			continue
		}
		for text, parts := range map[string][]string{strings.Join(plan.Commands, "\n"): tc.commands, strings.Join(plan.Undo, "\n"): tc.undo} {
			rest := text
			for _, p := range parts {
				_, after, found := strings.Cut(rest, p)
				if !found {
					t.Errorf("%s: no %q in\n%s", name, p, text)
				}
				rest = after
			}
		}
	}
}
