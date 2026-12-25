package remediation

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// powerShell joins lines into one command, which stops at the first line that fails. The error preference of a block
// does not reach the cmdlets of a module, so each of them is told.
func powerShell(lines ...string) string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.HasPrefix(l, "icacls ") {
			l += "; if ($LASTEXITCODE) { throw 'icacls' }"
		} else if !strings.HasPrefix(l, "$") && !strings.HasPrefix(l, "if ") {
			l += " -ErrorAction Stop"
		}
		out = append(out, l)
	}
	if len(out) == 1 {
		return out[0]
	}
	return "& {\n  " + strings.Join(out, "\n  ") + "\n}"
}

// psQuote returns s as one word for PowerShell.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func applyOnWindows(plan *core.RemediationPlan, change, undo []string) {
	plan.Variant = "windows"
	plan.Commands, plan.Undo = []string{powerShell(change...)}, []string{powerShell(undo...)}
}

// guardOnWindows is applyGuarded for Windows. The command first registers a task that runs undo after a while or when
// the computer starts, and changes nothing if that fails. Confirm removes the task. undo must not hold double quotes.
func guardOnWindows(plan *core.RemediationPlan, name string, change, undo []string) {
	task := psQuote("kyuu-undo-" + name)
	forget := fmt.Sprintf("Unregister-ScheduledTask -TaskName %s -Confirm:$false", task)
	back := fmt.Sprintf(`-NoProfile -NonInteractive -Command "%s; %s"`, strings.Join(undo, "; "), forget)
	guard := []string{
		"$undo = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument " + psQuote(back) + " -ErrorAction Stop",
		fmt.Sprintf("$when = @((New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(%d) -ErrorAction Stop), (New-ScheduledTaskTrigger -AtStartup -ErrorAction Stop))", core.UndoAfterMinutes),
		// Without these options a laptop that runs on its battery skips the task.
		"$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ErrorAction Stop",
		"$null = Register-ScheduledTask -TaskName " + task + " -Action $undo -Trigger $when -Settings $how -User 'S-1-5-18' -RunLevel Highest -Force -ErrorAction Stop",
	}
	applyOnWindows(plan, append(guard, change...), undo)
	plan.Confirm = []string{forget}
}

// firewallRule returns the steps that write a rule of the Windows firewall for incoming connections, and those that
// remove it. A rule of the same name makes way.
func firewallRule(name, what string, options string) (change []string, undo string) {
	remove := "Remove-NetFirewallRule -Name " + psQuote(name)
	return []string{
		"$null = " + remove + " -ErrorAction SilentlyContinue",
		fmt.Sprintf("$null = New-NetFirewallRule -Name %s -DisplayName %s -Direction Inbound %s -ErrorAction Stop", psQuote(name), psQuote("KYUU: "+what), options),
	}, remove
}

// closeOnWindows closes ports with rules that block. They go before every rule that allows, so the rules of the
// computer stay as they are.
func (h *Host) closeOnWindows(f core.Finding, ports []hostPort) core.RemediationPlan {
	var numbers []string
	var sockets []HostSocket
	for _, p := range ports {
		if at := strconv.Itoa(p.port); !slices.Contains(numbers, at) {
			numbers = append(numbers, at)
		}
		sockets = append(sockets, h.Listening(p.proto, p.port)...)
	}
	at := strings.Join(numbers, ", ")
	plan := core.RemediationPlan{Params: map[string]string{"port": numbers[0], "proto": ports[0].proto}}
	if slices.ContainsFunc(sockets, func(s HostSocket) bool { return s.FirewallOff }) {
		plan.Before = []core.PlanNote{note("win_firewall_first")}
		return plan
	}
	if h.OnlyPolicyRules {
		plan.Before = []core.PlanNote{note("win_policy_rules", "port", at)}
		return plan
	}
	service, _ := core.ServiceNamed(stringFromEvidence(f.Evidence, "service"))
	login := service.Shell || slices.ContainsFunc(sockets, func(s HostSocket) bool {
		return s.Service == "rdp" || h.isSSH(s) || s.Service == "winrm" && !h.answers(func(o HostSocket) bool { return o.Service == "rdp" || h.isSSH(o) })
	})
	from, keep := "-RemoteAddress '"+strings.Join(core.InternetRanges, "','")+"'", keepOpen{}
	if f.Reachability.Level == core.ReachInternalOnly {
		from, keep = "-RemoteAddress Any", keepOpen{hostOnly: true}
	}
	if login && !h.newWayIn(&plan, ports[0].port, slices.ContainsFunc(sockets, h.isSSH)) {
		plan.Before = []core.PlanNote{note("need_tunnel", "port", at)}
		return plan
	}
	if cut := h.cutOff(ports, keep); len(cut) > 0 {
		plan.Before = append(plan.Before, note("clients_cut_off", "clients", strings.Join(cut, ", "), "port", at))
	}
	var change, undo []string
	for _, p := range ports {
		write, remove := firewallRule(fmt.Sprintf("kyuu-close-%d-%s", p.port, p.proto), "close port "+p.String(),
			fmt.Sprintf("-Protocol %s -LocalPort %d %s -Action Block", strings.ToUpper(p.proto), p.port, from))
		change, undo = append(change, write...), append(undo, remove)
	}
	if login {
		guardOnWindows(&plan, "close-"+numbers[0], change, undo)
		return plan
	}
	applyOnWindows(&plan, change, undo)
	if ports[0].proto == "tcp" && h.answers(h.isSSH) {
		command, address := h.OverSSH(ports[0].port)
		plan.After = append(plan.After, note("over_ssh", "port", at, "address", address, "command", command))
	}
	return plan
}

// newWayIn puts into the plan how to log in once a port is closed to the internet: over a private network, or over SSH
// when that is not what closes. It reports whether there is a way.
func (h *Host) newWayIn(plan *core.RemediationPlan, port int, ssh bool) bool {
	if tunnel, addr, ok := h.loginTunnel(port); ok {
		at := addr.String()
		if port != 3389 && port != 22 {
			at = netip.AddrPortFrom(addr, uint16(port)).String()
		}
		plan.Before = append(plan.Before, note("new_address", "address", at))
		if via, err := netip.ParseAddr(h.Login); ssh && err == nil && !slices.ContainsFunc(tunnel.networks(), func(p netip.Prefix) bool { return p.Contains(via) }) {
			plan.After = append(plan.After, note("kyuu_over_tunnel", "old", cmp.Or(h.Address, h.Login), "new", addr.String()))
		}
		return true
	}
	if ssh || !h.answers(h.isSSH) {
		return false
	}
	// Remote Desktop refuses to connect to its own computer on the usual port.
	local := 10000 + port%50000
	plan.Before = append(plan.Before, note("only_over_ssh", "command", h.sshCommand(fmt.Sprintf("-L %d:127.0.0.1:%d", local, port))),
		note("new_address", "address", fmt.Sprintf("127.0.0.1:%d", local)))
	return true
}

func (h *Host) isSSH(s HostSocket) bool {
	return s.Proto == "tcp" && (s.Process == "sshd" || s.Service == "ssh")
}

// answers reports whether another computer can reach a socket like this.
func (h *Host) answers(like func(HostSocket) bool) bool {
	return slices.ContainsFunc(h.Sockets, func(s HostSocket) bool { return s.Open && like(s) })
}

// ownPorts are the ports that Windows listens on for its own services on the local network, and programs for finding
// each other there.
var ownPorts = []string{"137/udp", "138/udp", "139/tcp", "1900/udp", "3702/udp", "5353/udp", "5355/udp", "5357/tcp", "47001/tcp"}

// ownPrograms are the parts of Windows that open ports without a service that people know.
var ownPrograms = []string{"svchost", "lsass", "services", "wininit", "spoolsv"}

// renderWindowsFirewallOn switches the firewall on. It lets the login and the web site in, and names what it closes.
func renderWindowsFirewallOn(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	off, open := sliceFromEvidence(f.Evidence, "disabled_profiles"), sliceFromEvidence(f.Evidence, "allow_all_profiles")
	if stopped, _ := f.Evidence["service_stopped"].(bool); stopped {
		return core.RemediationPlan{Before: []core.PlanNote{note("win_firewall_console"), note("win_firewall_service", "key", `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mpssvc`)}}
	}
	if policy := sliceFromEvidence(f.Evidence, "policy_profiles"); len(policy) > 0 {
		return core.RemediationPlan{Before: []core.PlanNote{note("win_firewall_policy", "profiles", strings.Join(policy, ", "),
			"page", "Computer Configuration > Policies > Windows Settings > Security Settings > Windows Firewall with Advanced Security")}}
	}
	var change, undo, closed []string
	seen := map[string]bool{}
	for _, s := range h.Sockets {
		at := fmt.Sprintf("%d/%s", s.Port, s.Proto)
		if !s.Open || s.RulesLetIn || !s.FirewallOff && !s.LetsAllIn || seen[at] || slices.Contains(ownPorts, at) {
			continue
		}
		seen[at] = true
		switch {
		case s.Service == "rdp" || h.isSSH(s) || at == "80/tcp" || at == "443/tcp":
			write, remove := firewallRule(fmt.Sprintf("kyuu-keep-%d-%s", s.Port, s.Proto), "keep port "+at+" open",
				fmt.Sprintf("-Protocol %s -LocalPort %d -Action Allow", strings.ToUpper(s.Proto), s.Port))
			change, undo = append(change, write...), append(undo, remove)
		case s.Service == "" && (slices.Contains(ownPrograms, s.Process) || s.Proto == "udp" && s.Port >= 49152):
		default:
			closed = append(closed, fmt.Sprintf("%s (%s)", cmp.Or(s.Service, s.Process), at))
		}
	}
	profile := func(names []string, setting, on, back string) {
		if len(names) > 0 {
			set := "Set-NetFirewallProfile -Profile " + strings.Join(names, ",") + " " + setting + " "
			change, undo = append(change, set+on), append([]string{set + back}, undo...)
		}
	}
	profile(open, "-DefaultInboundAction", "Block", "Allow")
	profile(off, "-Enabled", "True", "False")
	var plan core.RemediationPlan
	if len(closed) > 0 {
		plan.Before = append(plan.Before, note("win_firewall_closes", "programs", strings.Join(closed, ", ")),
			note("win_firewall_keep", "command", "New-NetFirewallRule -DisplayName 'Port 8080' -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow"))
	}
	if used, _ := f.Evidence["in_use"].(bool); used {
		guardOnWindows(&plan, "firewall", change, undo)
	} else {
		applyOnWindows(&plan, change, undo)
	}
	return plan
}

func renderWindowsNLA(h *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	const (
		set  = `Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name %s -Type DWord -Value %d`
		page = "Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security"
	)
	var plan core.RemediationPlan
	var change, undo []string
	for _, s := range []struct {
		name, fact, byPolicy string
		safe                 int
		policy               core.PlanNote
	}{
		{"UserAuthentication", "user_authentication", "nla_by_policy", 1,
			note("win_policy_on", "setting", "Require user authentication for remote connections by using Network Level Authentication", "page", page)},
		{"SecurityLayer", "security_layer", "security_layer_by_policy", 2,
			note("win_policy_off", "setting", "Require use of specific security layer for remote (RDP) connections", "page", page)},
	} {
		if stringFromEvidence(f.Evidence, s.fact) != "0" {
			continue
		}
		if policy, _ := f.Evidence[s.byPolicy].(bool); policy {
			plan.Before = append(plan.Before, s.policy)
			continue
		}
		change, undo = append(change, fmt.Sprintf(set, s.name, s.safe)), append(undo, fmt.Sprintf(set, s.name, 0))
	}
	if len(change) == 0 {
		return plan
	}
	at := cmp.Or(h.Address, h.Login, "<server>")
	if port := parseSafePort(stringFromEvidence(f.Evidence, "port"), 3389); port != 3389 {
		at += ":" + strconv.Itoa(port)
	}
	plan.Before, plan.After = append(plan.Before, note("win_nla_clients")), []core.PlanNote{note("second_login", "login", "mstsc /v:"+at)}
	guardOnWindows(&plan, "rdp-nla", change, undo)
	return plan
}

func renderWindowsSMB1(_ *Host, _ core.Finding, _ map[string]string) core.RemediationPlan {
	plan := core.RemediationPlan{Before: []core.PlanNote{
		note("win_smb1_clients", "command", "Get-SmbSession | Where-Object Dialect -like '1.*' | Select-Object ClientComputerName, ClientUserName"),
	}}
	set := "Set-SmbServerConfiguration -EnableSMB1Protocol %s -Force"
	applyOnWindows(&plan, []string{fmt.Sprintf(set, "$false")}, []string{fmt.Sprintf(set, "$true")})
	return plan
}

func renderWindowsDefender(_ *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	if here, _ := f.Evidence["realtime_disabled_by_preference"].(bool); !here {
		return core.RemediationPlan{Before: []core.PlanNote{note("win_policy_off", "setting", "Turn off real-time protection",
			"page", "Computer Configuration > Administrative Templates > Windows Components > Microsoft Defender Antivirus > Real-time Protection")}}
	}
	var plan core.RemediationPlan
	applyOnWindows(&plan, []string{"Set-MpPreference -DisableRealtimeMonitoring $false"}, []string{"Set-MpPreference -DisableRealtimeMonitoring $true"})
	return plan
}

// weakness is one way in which an ordinary account can change what a service or a task runs.
type weakness struct {
	Basis string   `json:"basis"` // binary_writable, payload_replaceable, binary_missing, unquoted_path, path_heuristic
	Path  string   `json:"path"`
	SIDs  []string `json:"sids"`
}

var (
	// winPersonal matches the places that belong to one account or to everybody. Who owns a folder there gives the
	// rights back to himself.
	winPersonal = regexp.MustCompile(`(?i)^[a-z]:\\(?:users|temp|tmp|windows\\temp)\\|\\te?mp\\`)
	// winShared matches folders that Windows and all programs share.
	winShared = regexp.MustCompile(`(?i)^[a-z]:(?:\\(?:windows(?:\\system32)?|program files(?: \(x86\))?|programdata)?)?$`)
	winSID    = regexp.MustCompile(`^S-1-[0-9-]{1,180}$`)
	winTask   = regexp.MustCompile(`^(\\(?:[A-Za-z0-9 _.()-]+\\)*)([A-Za-z0-9 _.()-]+)$`)
	notName   = regexp.MustCompile(`[^a-z0-9]+`)
)

func renderWindowsAutostart(_ *Host, f core.Finding, _ map[string]string) core.RemediationPlan {
	name, service := stringFromEvidence(f.Evidence, "name"), stringFromEvidence(f.Evidence, "autostart_type") == "service"
	runAs, runAsSID := stringFromEvidence(f.Evidence, "run_as"), stringFromEvidence(f.Evidence, "run_as_sid")
	var weak []weakness
	if raw, err := json.Marshal(f.Evidence["weaknesses"]); err != nil || json.Unmarshal(raw, &weak) != nil || len(weak) == 0 {
		return core.RemediationPlan{}
	}
	move := func(w weakness) core.RemediationPlan {
		return core.RemediationPlan{Before: []core.PlanNote{note("win_move_program", "name", name, "file", w.Path, "account", runAs)}}
	}
	var plan core.RemediationPlan
	var change, undo []string
	folders := map[string][]string{} // to the accounts that can write there
	var order []string
	for _, w := range weak {
		folder := w.Path[:max(strings.LastIndexByte(w.Path, '\\'), 0)]
		if strings.HasSuffix(w.Basis, "_dir_takeover") {
			folder = w.Path
		}
		switch {
		case strings.HasSuffix(w.Basis, "_missing"):
			gone := core.RemediationPlan{Before: []core.PlanNote{note("win_program_gone", "name", name, "file", w.Path, "account", runAs)}}
			if off, on, ok := switchOff(name, service, stringFromEvidence(f.Evidence, "start_mode")); ok {
				applyOnWindows(&gone, []string{off}, []string{on})
			}
			return gone
		case w.Basis == "path_heuristic" || winPersonal.MatchString(w.Path):
			return move(w)
		case w.Basis == "unquoted_path":
			if !service || !winNameParam.MatchString(name) {
				return core.RemediationPlan{Before: []core.PlanNote{note("win_quote_path", "name", name)}}
			}
			key := psQuote(`HKLM:\SYSTEM\CurrentControlSet\Services\` + name)
			read := "$path = (Get-Item -LiteralPath " + key + " -ErrorAction Stop).GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')"
			write := "Set-ItemProperty -LiteralPath " + key + " -Name ImagePath -Type ExpandString -Value ($path -replace %s)"
			change = append(change, read, fmt.Sprintf(write, `'^([^"]+?\.exe)', '"$1"'`))
			undo = append(undo, read, fmt.Sprintf(write, `'^"([^"]+)"', '$1'`))
		case winShared.MatchString(folder) || !winPathParam.MatchString(folder):
			return move(w)
		default:
			if folders[folder] == nil {
				order = append(order, folder)
			}
			for _, sid := range w.SIDs {
				if winSID.MatchString(sid) && !slices.Contains(folders[folder], sid) {
					folders[folder] = append(folders[folder], sid)
				}
			}
		}
	}
	for _, folder := range order {
		cut := strings.LastIndexByte(folder, '\\')
		// An ordinary account cannot write into the folder of Windows, so nobody else can change what the undo gives back.
		saved := `"$env:windir\kyuu-acl-` + strings.Trim(notName.ReplaceAllString(strings.ToLower(folder), "-"), "-") + `.txt"`
		grant := "'*S-1-5-32-545:(OI)(CI)(RX)'"
		if winSID.MatchString(runAsSID) && runAsSID != "S-1-5-18" && runAsSID != "S-1-5-32-544" {
			grant += " '*" + runAsSID + ":(OI)(CI)(M)'"
		}
		var out []string
		for _, sid := range folders[folder] {
			out = append(out, "'*"+sid+"'")
		}
		change = append(change,
			fmt.Sprintf("if (-not (Test-Path -LiteralPath %s)) { icacls %s /save %s /T /Q; if ($LASTEXITCODE) { throw 'icacls' } }", saved, psQuote(folder), saved),
			fmt.Sprintf("icacls %s /inheritance:d /Q", psQuote(folder)),
			fmt.Sprintf("icacls %s /remove:g %s /T /Q", psQuote(folder), strings.Join(out, " ")),
			fmt.Sprintf("icacls %s /grant %s /Q", psQuote(folder), grant))
		parent := folder[:cut] + `\`
		if strings.Contains(parent, " ") {
			// Windows PowerShell puts it in double quotes, and one backslash before the last of them would take it for a letter.
			parent += `\`
		}
		undo = append(undo, fmt.Sprintf("icacls %s /restore %s /Q", psQuote(parent), saved), "Remove-Item -LiteralPath "+saved)
		plan.Before = append(plan.Before, note("win_folder_writers", "accounts", strings.Join(sliceFromEvidence(f.Evidence, "writable_by"), ", "), "folder", folder))
	}
	applyOnWindows(&plan, change, undo)
	return plan
}

// switchOff returns the commands that keep a service or a task from starting, and that let it start again.
func switchOff(name string, service bool, startMode string) (off, on string, ok bool) {
	if service {
		mode, known := map[string]string{"auto": "Automatic", "manual": "Manual"}[strings.ToLower(startMode)]
		set := "Set-Service -Name " + psQuote(name) + " -StartupType "
		return set + "Disabled", set + mode, known && winNameParam.MatchString(name)
	}
	m := winTask.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	task := "-ScheduledTask -TaskPath " + psQuote(m[1]) + " -TaskName " + psQuote(m[2])
	return "$null = Disable" + task + " -ErrorAction Stop", "$null = Enable" + task + " -ErrorAction Stop", true
}
