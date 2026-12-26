package zerotrust_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

// windowsStand is a computer on which PowerShell runs the commands of a plan. Everything they change is a stand-in of
// testdata/windows/windows.psm1.
type windowsStand struct {
	t     *testing.T
	pwsh  string
	state string
}

func newWindowsStand(t *testing.T) windowsStand {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	return windowsStand{t, pwsh, t.TempDir()}
}

// run types commands at the prompt of an administrator and returns what they print, and whether they went through.
func (w windowsStand) run(script string, env ...string) (string, bool) {
	w.t.Helper()
	file := filepath.Join(w.t.TempDir(), "typed.ps1")
	if err := os.WriteFile(file, []byte(w.standIns()+script+"\n'went through'\n"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return w.start(env, "-File", file)
}

func (w windowsStand) standIns() string {
	module, err := filepath.Abs("testdata/windows/windows.psm1")
	if err != nil {
		w.t.Fatal(err)
	}
	return "Import-Module -DisableNameChecking '" + module + "'\n"
}

func (w windowsStand) start(env []string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.pwsh, append([]string{"-NoProfile", "-NonInteractive"}, args...)...)
	cmd.Env = append(append(os.Environ(), "STATE="+w.state, "windir="+w.state), env...)
	raw, _ := cmd.CombinedOutput()
	out := strings.TrimSpace(string(raw))
	return out, strings.HasSuffix(out, "went through")
}

// has returns what the stand-ins keep under a name, or "".
func (w windowsStand) has(kind, name string) string {
	raw, _ := os.ReadFile(filepath.Join(w.state, kind, name))
	return string(raw)
}

func (w windowsStand) set(kind, name, value string) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Join(w.state, kind), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.state, kind, name), []byte(value), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// must runs commands that have to go through without a word.
func (w windowsStand) must(what string, commands []string) {
	w.t.Helper()
	for _, c := range commands {
		if out, ok := w.run(c); !ok || out != "went through" {
			w.t.Fatalf("%s: %s\n%s", what, out, c)
		}
	}
}

func TestWindowsPortIsClosedOnlyWithAWayBack(t *testing.T) {
	plan := windowsPlan(t, windowsServer(t, "win_listening", winRDPSocket, "win_network", winEthernet, winTailscale, "win_firewall", winOn, winRDPRule), zerotrust.RuleZT02PublicRDP).Remediation
	w := newWindowsStand(t)
	if out, ok := w.run(plan.Commands[0], "REFUSE=Register-ScheduledTask"); ok || w.has("rule", "kyuu-close-3389-tcp") != "" {
		t.Fatalf("the port was closed without a way back: %s", out)
	}
	w.must("change", plan.Commands)
	w.must("change again", plan.Commands)
	if got := w.has("rule", "kyuu-close-3389-tcp"); got != "Inbound Block TCP 3389 8" {
		t.Errorf("rule = %q", got)
	}
	task := w.has("task", "kyuu-undo-close-3389")
	head, arguments, _ := strings.Cut(task, "powershell.exe ")
	if head != "S-1-5-18|Highest|in 10,startup|" {
		t.Errorf("task = %q", task)
	}

	// Nobody confirms: Windows starts the program of the task with its arguments.
	if out, _ := w.start(nil, "-Command", w.standIns()+commandOf(t, arguments)); w.has("rule", "kyuu-close-3389-tcp") != "" || w.has("task", "kyuu-undo-close-3389") != "" {
		t.Errorf("the port stays closed when nobody confirms: %s", out)
	}

	w.must("change", plan.Commands)
	w.must("confirm", plan.Confirm)
	if w.has("rule", "kyuu-close-3389-tcp") == "" || w.has("task", "kyuu-undo-close-3389") != "" {
		t.Error("the confirmed change does not stay")
	}
	w.must("undo", plan.Undo)
	if w.has("rule", "kyuu-close-3389-tcp") != "" {
		t.Error("the undo leaves the rule")
	}
}

// commandOf returns what stands in the double quotes after -Command.
func commandOf(t *testing.T, arguments string) string {
	t.Helper()
	command, ok := strings.CutPrefix(arguments, `-NoProfile -NonInteractive -Command "`)
	if command, ok = strings.CutSuffix(command, `"`); !ok || strings.Contains(command, `"`) {
		t.Fatalf("arguments of the task: %s", arguments)
	}
	return command
}

func TestWindowsFirewallGoesOnAndOff(t *testing.T) {
	plan := windowsPlan(t, windowsServer(t, "win_listening", winSSHSocket, "win_network", winEthernet, "win_firewall", "profile|Private|True|Allow|Allow|True|True", winOff[strings.LastIndex(winOff, "profile"):]),
		zerotrust.RuleZT02WindowsFirewallOff).Remediation
	w := newWindowsStand(t)
	if out, ok := w.run(plan.Commands[0], "REFUSE=New-NetFirewallRule"); ok || w.has("profile", "Public") != "" {
		t.Fatalf("the firewall went on without a rule for the login: %s", out)
	}
	w.must("change", plan.Commands)
	w.must("change again", plan.Commands)
	if w.has("profile", "Public") != "True" || w.has("inbound", "Private") != "Block" || w.has("rule", "kyuu-keep-22-tcp") != "Inbound Allow TCP 22 0" {
		t.Errorf("profile %q, inbound %q, rule %q", w.has("profile", "Public"), w.has("inbound", "Private"), w.has("rule", "kyuu-keep-22-tcp"))
	}
	w.must("undo", plan.Undo)
	if w.has("profile", "Public") != "False" || w.has("inbound", "Private") != "Allow" || w.has("rule", "kyuu-keep-22-tcp") != "" {
		t.Errorf("after the undo: profile %q, inbound %q, rule %q", w.has("profile", "Public"), w.has("inbound", "Private"), w.has("rule", "kyuu-keep-22-tcp"))
	}
}

func TestWindowsSettingsGoThere(t *testing.T) {
	const rdp = "registryHKLM__SYSTEM_CurrentControlSet_Control_Terminal_Server_WinStations_RDP_Tcp"
	const agent = "registryHKLM__SYSTEM_CurrentControlSet_Services_Agent"
	for name, tc := range map[string]struct {
		facts              []core.Fact
		rule, kind, key    string
		before, after, now string // now is the value after the undo, "" when it is before
	}{
		"login check":   {windowsServer(t, "win_listening", winRDPSocket, "win_rdp", "kv|deny_connections|0", "kv|nla|0", "kv|security_layer|2", "kv|port|3389"), zerotrust.RuleZT05WindowsRDPWithoutNLA, rdp, "UserAuthentication", "0", "1", ""},
		"file sharing":  {windowsServer(t, "win_smb", "kv|smb1_server_cfg|True"), zerotrust.RuleZT05WindowsSMB1Enabled, "value", "smb1", "True", "False", ""},
		"virus scanner": {windowsServer(t, "win_defender", "kv|installed|True", "kv|available|True", "kv|realtime_enabled|False", "kv|pref_realtime_disabled|True"), zerotrust.RuleZT06WindowsDefenderOff, "value", "realtime", "False", "True", ""},
		"service that is gone": {windowsServer(t, "win_services", `svc|Agent|Agent|Manual|Stopped|False|LocalSystem|S-1-5-18|0|x|C:\Tools\agent\agent.exe|False|False||`, "win_acl",
			`acl|C:\Tools\agent\agent.exe|missing|ok`, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|A,S-1-5-11,001301BF`), zerotrust.RuleZT06WindowsWritableAutorun, "service", "Agent", "Manual", "Disabled", ""},
		"path of a service": {windowsServer(t, "win_services", `svc|Agent|Agent|Auto|Stopped|False|LocalSystem|S-1-5-18|0|x|C:\My Tools\agent.exe|False|True||C:\`, "win_acl", `acl|C:\|dir|ok|S-1-5-32-544|A,S-1-5-11,001301BF`),
			zerotrust.RuleZT06WindowsWritableAutorun, agent, "ImagePath", `%SystemDrive%\My Tools\agent.exe --run "a b.exe"`, `"%SystemDrive%\My Tools\agent.exe" --run "a b.exe"`, ""},
		"folder of a program": {windowsServer(t, "win_services", `svc|Agent|Agent|Auto|Running|False|LocalSystem|S-1-5-18|0|x|C:\Tools\agent\agent.exe|True|True||`, "win_acl",
			`acl|C:\Tools\agent\agent.exe|file|ok|S-1-5-32-544|A,S-1-5-11,001301BF`, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|A,S-1-5-11,001301BF`),
			zerotrust.RuleZT06WindowsWritableAutorun, "folder", "C__Tools_agent", "old", "old own /remove:g *S-1-5-11 /T /Q /grant *S-1-5-32-545:(OI)(CI)(RX) /Q", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plan := windowsPlan(t, tc.facts, tc.rule).Remediation
			w := newWindowsStand(t)
			w.set(tc.kind, tc.key, tc.before)
			w.must("change", plan.Commands)
			if got := w.has(tc.kind, tc.key); got != tc.after {
				t.Errorf("%s = %q, want %q", tc.key, got, tc.after)
			}
			w.must("undo", plan.Undo)
			if got := w.has(tc.kind, tc.key); got != tc.before {
				t.Errorf("after the undo %s = %q, want %q", tc.key, got, tc.before)
			}
			if left, _ := filepath.Glob(filepath.Join(w.state, "kyuu-*")); len(left) > 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
	folder := windowsPlan(t, windowsServer(t, "win_services", `svc|Agent|Agent|Auto|Running|False|LocalSystem|S-1-5-18|0|x|C:\Tools\agent\agent.exe|True|True||`, "win_acl",
		`acl|C:\Tools\agent\agent.exe|file|ok|S-1-5-32-544|A,S-1-5-11,001301BF`, `acl|C:\Tools\agent|dir|ok|S-1-5-32-544|A,S-1-5-11,001301BF`), zerotrust.RuleZT06WindowsWritableAutorun).Remediation
	w := newWindowsStand(t)
	w.set("folder", "C__Tools_agent", "old")
	if out, ok := w.run(folder.Commands[0], "REFUSE=icacls"); ok || w.has("folder", "C__Tools_agent") != "old" {
		t.Errorf("went on after icacls failed: %s", out)
	}
	w.must("change", folder.Commands)
	w.must("change again", folder.Commands)
	w.must("undo", folder.Undo)
	if got := w.has("folder", "C__Tools_agent"); got != "old" {
		t.Errorf("the undo after two changes gives %q", got)
	}
}
