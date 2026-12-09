package collectors

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// Section status tests: sections of the collector run under pwsh with the Windows cmdlets they
// call replaced by functions, so the failures a Windows host can produce are staged on any
// platform. Skipped when pwsh is not installed.

// runCollectorSection runs the collector's definitions (the script before Main), then setup, then
// the section's own Invoke-KyuuSection line from Main, and returns the parsed section.
func runCollectorSection(t *testing.T, name, setup string) *winSection {
	t.Helper()
	_, secs := runCollectorSections(t, setup, name)
	return secs[name]
}

// runCollectorSections runs the collector's definitions, then setup, then the Invoke-KyuuSection
// lines of the named sections in the order Main runs them. It returns the output and the parsed
// sections.
func runCollectorSections(t *testing.T, setup string, names ...string) (string, map[string]*winSection) {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	script := WindowsCollectScript()
	main := strings.Index(script, "\nWrite-KyuuMeta\n")
	if main < 0 {
		t.Fatal("Main block of the collector not found")
	}
	var calls []string
	for _, l := range strings.Split(script[main:], "\n") {
		for _, name := range names {
			if strings.HasPrefix(l, "Invoke-KyuuSection '"+name+"' ") {
				calls = append(calls, l)
			}
		}
	}
	if len(calls) != len(names) {
		t.Fatalf("Main does not run sections %v", names)
	}
	path := filepath.Join(t.TempDir(), "section.ps1")
	if err := os.WriteFile(path, []byte(script[:main+1]+setup+"\n"+strings.Join(calls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoProfile", "-NonInteractive", "-File", path)
	cmd.Dir = t.TempDir()
	cmd.Env = pwshCleanEnv(pwsh, t.TempDir())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || stderr.Len() != 0 {
		t.Fatalf("pwsh: %v\n%s", err, stderr.String())
	}
	text := strings.ReplaceAll(string(out), "\r\n", "\n")
	snap, err := parseWindowsOutput(winMarkerMeta + "\n" + text)
	if err != nil {
		t.Fatal(err)
	}
	secs := make(map[string]*winSection, len(names))
	for _, name := range names {
		sec := snap.section(name)
		if sec == nil || sec.state == "" {
			t.Fatalf("no status for %s:\n%s", name, text)
		}
		secs[name] = sec
	}
	return text, secs
}

// psGetACL replaces Get-Acl, which pwsh has only on Windows: every path is owned by
// Administrators and carries no ACEs, except $script:AclDenied, which may not be read.
const psGetACL = `$script:AclDenied = ''
function Get-Acl {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath -ceq $script:AclDenied) { throw (New-Object System.UnauthorizedAccessException 'Attempted to perform an unauthorized operation.') }
    $acl = New-Object psobject
    Add-Member -InputObject $acl -MemberType ScriptMethod -Name GetOwner -Value { param($Type) [pscustomobject]@{ Value = 'S-1-5-32-544' } }
    Add-Member -InputObject $acl -MemberType ScriptMethod -Name GetAccessRules -Value { param($Explicit, $Inherited, $Type) @() }
    $acl
}
`

// psQuote returns s as a single-quoted PowerShell string.
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func recordFields(recs []winRec) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, strings.Join(r.fields, "|"))
	}
	return out
}

// kvFields returns the kv records of a section as sorted "key=value" pairs joined by spaces.
func kvFields(sec *winSection) string {
	out := make([]string, 0, len(sec.kv()))
	for k, v := range sec.kv() {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// sortedFields sorts the space-separated fields of s, to compare with kvFields.
func sortedFields(s string) string {
	f := strings.Fields(s)
	sort.Strings(f)
	return strings.Join(f, " ")
}

// Errors as Windows reports them for registry keys: a key that does not exist, and one the
// collector may not read. Stubs end with return after either.
const (
	psKeyMissing = `Write-Error -Exception (New-Object System.Management.Automation.ItemNotFoundException 'Cannot find path because it does not exist.') -Category ObjectNotFound`
	psKeyDenied  = `Write-Error -Exception (New-Object System.Security.SecurityException 'Requested registry access is not allowed.') -Category PermissionDenied`
)

// writeFiles creates files, and their directories, under root.
func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// lockPath takes every permission away from path for the rest of the test. Skipped where that
// does not stop the test process (Windows, root).
func lockPath(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a path the test process cannot read")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
}

// Without administrator rights Get-ScheduledTask leaves out the tasks the collector may not
// read, so the section cannot vouch for every task.
func TestWindowsTasksSectionWithoutAdmin(t *testing.T) {
	const tasks = `function Get-ScheduledTask {
    [CmdletBinding()] param()
    [pscustomobject]@{ TaskPath = '\Acme\'; TaskName = 'NightlyReport'; State = 'Ready'; Author = 'alice'; Actions = @(); Triggers = @()
        Principal = [pscustomobject]@{ UserId = 'SYSTEM'; GroupId = ''; RunLevel = 'Highest'; LogonType = 'ServiceAccount' } }
}`
	for _, tc := range []struct {
		elevated      bool
		state, detail string
	}{
		{true, "ok", ""},
		{false, "partial", "requires_admin"},
	} {
		t.Run(fmt.Sprintf("elevated=%t", tc.elevated), func(t *testing.T) {
			t.Parallel()
			sec := runCollectorSection(t, WinSectionTasks, fmt.Sprintf("$script:Elevated = $%t\n%s", tc.elevated, tasks))
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := recordFields(sec.recs("task")); len(got) != 1 || !strings.HasPrefix(got[0], `\Acme\|NightlyReport|Ready|alice|SYSTEM|S-1-5-18|`) {
				t.Errorf("task records = %q", got)
			}
		})
	}
}

// An ACL that cannot be read makes the section partial; a missing file is a complete answer.
func TestWindowsACLSectionUnreadableACL(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"agent.exe", "locked.exe"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	agent, locked, gone := filepath.Join(dir, "agent.exe"), filepath.Join(dir, "locked.exe"), filepath.Join(dir, "gone.exe")
	getACL := func(fail string) string {
		return `function Get-Acl {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath.EndsWith('locked.exe')) { ` + fail + ` }
    $acl = New-Object psobject
    Add-Member -InputObject $acl -MemberType ScriptMethod -Name GetOwner -Value { param($Type) [pscustomobject]@{ Value = 'S-1-5-32-544' } }
    Add-Member -InputObject $acl -MemberType ScriptMethod -Name GetAccessRules -Value { param($Explicit, $Inherited, $Type) @() }
    $acl
}
`
	}
	for _, tc := range []struct {
		name, fail, lockedState, state, detail string
	}{
		{"readable", "", "ok", "ok", ""},
		{"denied", "throw (New-Object System.UnauthorizedAccessException 'Access to the path is denied.')", "denied", "partial", "denied"},
		{"error", "throw (New-Object System.InvalidOperationException 'The handle is invalid.')", "error", "partial", "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := getACL(tc.fail)
			for _, p := range []string{agent, locked, gone} {
				setup += "Add-KyuuAclPath " + psQuote(p) + "\n"
			}
			sec := runCollectorSection(t, WinSectionACL, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			want := []string{agent + "|file|ok|S-1-5-32-544|", locked + "|file|" + tc.lockedState, gone + "|missing|ok||"}
			if tc.lockedState == "ok" {
				want[1] += "|S-1-5-32-544|"
			} else {
				want[1] += "||"
			}
			if got := recordFields(sec.recs("acl")); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("acl records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// When the services cannot be read, listening sockets lose their service names and owners: the
// section says so instead of reporting a complete answer.
func TestWindowsListeningSectionWithoutServices(t *testing.T) {
	const sockets = `$script:Elevated = $false
function Get-Process { [CmdletBinding()] param([switch]$IncludeUserName) }
function Get-NetTCPConnection { [CmdletBinding()] param([string]$State) [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 8530; OwningProcess = 2900 } }
function Get-NetUDPEndpoint { [CmdletBinding()] param() }
`
	for _, tc := range []struct {
		name, services, sock, state, detail string
	}{
		{"services read", "[pscustomobject]@{ Name = 'AcmeSyncAgent'; ProcessId = 2900; StartName = 'LocalSystem' }",
			"tcp|0.0.0.0|8530|2900|||LocalSystem|S-1-5-18|AcmeSyncAgent", "ok", ""},
		{"services denied", "throw (New-Object System.UnauthorizedAccessException 'Access denied.')",
			"tcp|0.0.0.0|8530|2900|||||", "partial", "services"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := sockets + "function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Namespace) " + tc.services + " }\n"
			sec := runCollectorSection(t, WinSectionListening, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := recordFields(sec.recs("sock")); len(got) != 1 || got[0] != tc.sock {
				t.Errorf("sock records = %q, want %q", got, tc.sock)
			}
		})
	}
}

// Defender is reported as not installed only when its service is known not to exist; a status
// that cannot be read stays denied, unavailable or error.
func TestWindowsDefenderSectionNotInstalled(t *testing.T) {
	status := map[string]string{
		"read":    `[pscustomobject]@{ AMServiceEnabled = $true; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false; AMRunningMode = 'Normal'; AMProductVersion = '4.18.24090.11' }`,
		"missing": `throw (New-Object System.Management.Automation.CommandNotFoundException 'The term ''Get-MpComputerStatus'' is not recognized.')`,
		"denied":  `throw (New-Object System.UnauthorizedAccessException 'Access denied.')`,
		"error":   `throw (New-Object System.InvalidOperationException 'A general error occurred that is not covered by a more specific error code.')`,
	}
	service := map[string]string{
		"absent":     `throw (New-Object System.Management.Automation.ItemNotFoundException ('Cannot find path ' + $LiteralPath + ' because it does not exist.'))`,
		"present":    `[pscustomobject]@{ Name = 'WinDefend' }`,
		"unreadable": `throw (New-Object System.Security.SecurityException 'Requested registry access is not allowed.')`,
	}
	const common = `function Get-MpPreference {
    [CmdletBinding()] param()
    Write-KyuuRecord 'called' @('Get-MpPreference')
    if ($script:PrefFails) { throw (New-Object System.Management.Automation.CommandNotFoundException 'Get-MpPreference') }
    [pscustomobject]@{ DisableRealtimeMonitoring = $true; ExclusionPath = @('C:\ProgramData\Acme'); ExclusionProcess = $null; ExclusionExtension = $null }
}
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Namespace) [pscustomobject]@{ displayName = 'Contoso Endpoint'; productState = '266240' } }
`
	for _, tc := range []struct {
		status, service      string // service "" leaves Get-Item as it is (no HKLM drive outside Windows)
		state, detail        string
		installed, available string // installed "" when Defender's presence is unknown
		prefsRead            bool
	}{
		{"read", "absent", "ok", "", "True", "True", true},
		{"missing", "absent", "ok", "", "False", "False", false},
		{"error", "absent", "ok", "", "False", "False", false},
		{"missing", "present", "unavailable", "status;preferences", "", "False", true},
		{"missing", "unreadable", "unavailable", "status;preferences", "", "False", true},
		{"missing", "", "unavailable", "status;preferences", "", "False", true},
		{"error", "present", "error", "status;preferences", "", "False", true},
		{"denied", "absent", "denied", "status;preferences", "", "False", true},
	} {
		t.Run(tc.status+"/"+firstNonEmptyString(tc.service, "real"), func(t *testing.T) {
			if tc.service == "" && runtime.GOOS == "windows" {
				t.Skip("would read the test machine's registry")
			}
			t.Parallel()
			setup := common + fmt.Sprintf("$script:PrefFails = $%t\n", tc.status != "read")
			setup += "function Get-MpComputerStatus { [CmdletBinding()] param() " + status[tc.status] + " }\n"
			if tc.service != "" {
				setup += "function Get-Item { [CmdletBinding()] param([string]$LiteralPath) " + service[tc.service] + " }\n"
			}
			sec := runCollectorSection(t, WinSectionDefender, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			kv := sec.kv()
			if v, ok := kv["installed"]; ok != (tc.installed != "") || v != tc.installed {
				t.Errorf("installed = %q (present %v), want %q", v, ok, tc.installed)
			}
			if kv["available"] != tc.available {
				t.Errorf("available = %q, want %q", kv["available"], tc.available)
			}
			if got := len(sec.recs("called")) > 0; got != tc.prefsRead {
				t.Errorf("Get-MpPreference called = %v, want %v", got, tc.prefsRead)
			}
			if got := recordFields(sec.recs("av")); len(got) != 1 || got[0] != "Contoso Endpoint|266240" {
				t.Errorf("av records = %q", got)
			}
		})
	}
}

// Other antivirus products come from Security Center. Windows Server has none, a complete
// answer; a list that cannot be read leaves the products unknown and the section partial.
func TestWindowsDefenderSectionAntivirusProducts(t *testing.T) {
	const common = `function Get-MpComputerStatus { [CmdletBinding()] param() [pscustomobject]@{ AMServiceEnabled = $true; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false; AMRunningMode = 'Not running'; AMProductVersion = '4.18.24090.11' } }
function Get-MpPreference { [CmdletBinding()] param() [pscustomobject]@{ DisableRealtimeMonitoring = $true; ExclusionPath = $null; ExclusionProcess = $null; ExclusionExtension = $null } }
function New-KyuuTestCimError {
    param([string]$Code)
    $e = New-Object Microsoft.Management.Infrastructure.CimException ('CIM error ' + $Code)
    $f = $e.GetType().GetField('<NativeErrorCode>k__BackingField', [System.Reflection.BindingFlags]'NonPublic,Instance')
    if ($null -eq $f) { Write-KyuuRecord 'skip' @('CimException.NativeErrorCode cannot be set') } else { $f.SetValue($e, [Microsoft.Management.Infrastructure.NativeErrorCode]$Code) }
    return $e
}
`
	for _, tc := range []struct {
		name, products, state, detail, avState string
		av                                     []string
	}{
		{"listed", `[pscustomobject]@{ displayName = 'Contoso Endpoint'; productState = '266240' }`, "ok", "", "ok", []string{"Contoso Endpoint|266240"}},
		{"none listed", ``, "ok", "", "ok", nil},
		{"no security center", `Write-Error -Exception (New-KyuuTestCimError 'InvalidNamespace') -Category MetadataError; return`, "ok", "", "unavailable", nil},
		{"denied", `Write-Error -Exception (New-KyuuTestCimError 'AccessDenied') -Category PermissionDenied; return`, "partial", "antivirus_products", "denied", nil},
		{"error", `throw (New-Object System.InvalidOperationException 'Provider load failure.')`, "partial", "antivirus_products", "error", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := common + "function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Namespace) " + tc.products + " }\n"
			sec := runCollectorSection(t, WinSectionDefender, setup)
			if skip := sec.recs("skip"); len(skip) > 0 {
				t.Skip(skip[0].f(0))
			}
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := sec.kv()["av_state"]; got != tc.avState {
				t.Errorf("av_state = %q, want %q", got, tc.avState)
			}
			if got := recordFields(sec.recs("av")); strings.Join(got, "\n") != strings.Join(tc.av, "\n") {
				t.Errorf("av records = %q, want %q", got, tc.av)
			}
		})
	}
}

// Paths past the ACL cap are left out, and the section says it is truncated.
func TestWindowsACLSectionTruncated(t *testing.T) {
	dir := t.TempDir()
	setup := "$script:MaxAclPaths = 2\n"
	for _, f := range []string{"a.exe", "b.exe", "c.exe"} {
		setup += "Add-KyuuAclPath " + psQuote(filepath.Join(dir, f)) + "\n"
	}
	sec := runCollectorSection(t, WinSectionACL, setup)
	if sec.state != "partial" || sec.detail != "truncated" {
		t.Errorf("status = %s %q, want partial \"truncated\"", sec.state, sec.detail)
	}
	if got := recordFields(sec.recs("acl")); len(got) != 2 {
		t.Errorf("acl records = %q", got)
	}
}

// A path whose existence cannot be checked is not reported missing: its ACL record says why it is
// unknown, and the section is partial.
func TestWindowsACLSectionUncheckedPath(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"locked/agent.exe": ""})
	lockPath(t, filepath.Join(root, "locked"))
	exe, gone := filepath.Join(root, "locked", "agent.exe"), filepath.Join(root, "gone.exe")
	sec := runCollectorSection(t, WinSectionACL, "Add-KyuuAclPath "+psQuote(exe)+"\nAdd-KyuuAclPath "+psQuote(gone)+"\n")
	if sec.state != "partial" || sec.detail != "denied" {
		t.Errorf("status = %s %q, want partial \"denied\"", sec.state, sec.detail)
	}
	want := []string{exe + "||denied||", gone + "|missing|ok||"}
	if got := recordFields(sec.recs("acl")); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("acl records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Paths no file can have are missing, as File.Exists reported them, and leave the section
// complete: a name too long for the file system, and a quote in a path (ERROR_INVALID_NAME, as
// .NET on Windows reports it).
func TestWindowsACLSectionImpossiblePath(t *testing.T) {
	const stub = `function Get-KyuuFileAttributes {
    param([string]$Path)
    if ($Path.Contains('"')) { throw (New-Object System.IO.IOException -ArgumentList 'The filename, directory name, or volume label syntax is incorrect.', -2147024773) }
    return [System.IO.File]::GetAttributes($Path)
}
`
	dir := t.TempDir()
	for name, p := range map[string]string{
		"too long":     filepath.Join(dir, strings.Repeat("a", 300)+".exe"),
		"invalid name": filepath.Join(dir, `agent.exe --config="x"`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sec := runCollectorSection(t, WinSectionACL, stub+"Add-KyuuAclPath "+psQuote(p)+"\n")
			if sec.state != "ok" || sec.detail != "" {
				t.Errorf("status = %s %q, want ok", sec.state, sec.detail)
			}
			if got := recordFields(sec.recs("acl")); len(got) != 1 || got[0] != p+"|missing|ok||" {
				t.Errorf("acl records = %q", got)
			}
		})
	}
}

// A service binary whose presence cannot be checked is neither present nor missing. The services
// section stays complete; win_acl, which decides who may replace what a service runs, says what is
// unchecked. It does so also when the unreadable path is no ACL path of its own: a directory on
// PATH searched before the binary is found.
func TestWindowsServicesSectionUncheckedBinary(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"locked/agent.exe": "", "open/agent.exe": ""})
	locked, open := filepath.Join(root, "locked"), filepath.Join(root, "open")
	lockPath(t, locked)
	for _, tc := range []struct {
		name, pathName, exe, exists string
		aclState, aclDetail         string
	}{
		{"present", `"` + filepath.Join(open, "agent.exe") + `"`, filepath.Join(open, "agent.exe"), "True", "ok", ""},
		{"missing", `"` + filepath.Join(open, "gone.exe") + `"`, filepath.Join(open, "gone.exe"), "False", "ok", ""},
		{"unchecked", `"` + filepath.Join(locked, "agent.exe") + `"`, filepath.Join(locked, "agent.exe"), "", "partial", "unchecked;denied"},
		{"unchecked on PATH", "agent.exe", filepath.Join(open, "agent.exe"), "True", "partial", "unchecked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := psGetACL + "$env:Path = " + psQuote(locked+";"+open) + "\n" + `function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName, [string]$Namespace)
    [pscustomobject]@{ Name = 'AcmeAgent'; DisplayName = 'Acme Agent'; StartMode = 'Auto'; State = 'Running'; DelayedAutoStart = $false; StartName = 'LocalSystem'; ProcessId = 2900; PathName = ` + psQuote(tc.pathName) + ` }
}`
			_, secs := runCollectorSections(t, setup, WinSectionServices, WinSectionACL)
			if sec := secs[WinSectionServices]; sec.state != "ok" || sec.detail != "" {
				t.Errorf("services status = %s %q, want ok", sec.state, sec.detail)
			}
			if svc := secs[WinSectionServices].recs("svc"); len(svc) != 1 || svc[0].f(9) != tc.exe || svc[0].f(11) != tc.exists {
				t.Errorf("svc records = %q, want binary %s exists %q", recordFields(svc), tc.exe, tc.exists)
			}
			if sec := secs[WinSectionACL]; sec.state != tc.aclState || sec.detail != tc.aclDetail {
				t.Errorf("win_acl status = %s %q, want %s %q", sec.state, sec.detail, tc.aclState, tc.aclDetail)
			}
		})
	}
}

// The same holds for the programs scheduled tasks run.
func TestWindowsTasksSectionUncheckedBinary(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"locked/report.exe": "", "open/report.exe": ""})
	lockPath(t, filepath.Join(root, "locked"))
	for _, tc := range []struct {
		name, exe, exists   string
		aclState, aclDetail string
	}{
		{"present", filepath.Join(root, "open", "report.exe"), "True", "ok", ""},
		{"unchecked", filepath.Join(root, "locked", "report.exe"), "", "partial", "unchecked;denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := psGetACL + `$script:Elevated = $true
function Get-ScheduledTask {
    [CmdletBinding()] param()
    [pscustomobject]@{ TaskPath = '\Acme\'; TaskName = 'NightlyReport'; State = 'Ready'; Author = 'alice'; Triggers = @()
        Actions = @([pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskExecAction' }; Execute = ` + psQuote(`"`+tc.exe+`"`) + `; Arguments = ''; WorkingDirectory = '' })
        Principal = [pscustomobject]@{ UserId = 'SYSTEM'; GroupId = ''; RunLevel = 'Highest'; LogonType = 'ServiceAccount' } }
}`
			_, secs := runCollectorSections(t, setup, WinSectionTasks, WinSectionACL)
			if sec := secs[WinSectionTasks]; sec.state != "ok" || sec.detail != "" {
				t.Errorf("tasks status = %s %q, want ok", sec.state, sec.detail)
			}
			if act := secs[WinSectionTasks].recs("action"); len(act) != 1 || act[0].f(7) != tc.exe || act[0].f(8) != tc.exists {
				t.Errorf("action records = %q, want binary %s exists %q", recordFields(act), tc.exe, tc.exists)
			}
			if sec := secs[WinSectionACL]; sec.state != tc.aclState || sec.detail != tc.aclDetail {
				t.Errorf("win_acl status = %s %q, want %s %q", sec.state, sec.detail, tc.aclState, tc.aclDetail)
			}
		})
	}
}

// psProfiles replaces the registry profile list with the profiles of alice and bob, whose homes
// are $script:Homes.alice and $script:Homes.bob. $script:ListDenied makes the list unreadable,
// $script:DeniedProfile one profile.
const psProfiles = `$script:Elevated = $true
$script:ListDenied = $false
$script:DeniedProfile = ''
function Get-ChildItem {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($script:ListDenied) { ` + psKeyDenied + `; return }
    [pscustomobject]@{ PSChildName = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; PSPath = 'alice' }
    [pscustomobject]@{ PSChildName = 'S-1-5-21-1111111111-2222222222-3333333333-1002'; PSPath = 'bob' }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath, [string]$Name)
    if ($LiteralPath -ceq $script:DeniedProfile) { ` + psKeyDenied + `; return }
    [pscustomobject]@{ ProfileImagePath = $script:Homes[$LiteralPath] }
}
` + psGetACL

// credentialHomes returns the setup that makes alice's and bob's homes the given directories.
func credentialHomes(alice, bob string) string {
	return psProfiles + "$script:Homes = @{ alice = " + psQuote(alice) + "; bob = " + psQuote(bob) + " }\n"
}

// fileRecords returns the paths of the file records of a credential section.
func fileRecords(sec *winSection) []string {
	var out []string
	for _, r := range sec.recs("file") {
		out = append(out, r.f(0))
	}
	return out
}

// underRoot returns the given slash-separated paths under root, as file records show them.
func underRoot(root string, rels ...string) []string {
	var out []string
	for _, s := range rels {
		out = append(out, filepath.ToSlash(filepath.Join(root, filepath.FromSlash(s))))
	}
	return out
}

// The credential scan says what it could not look at: a profile list, profile, home, directory or
// gateway configuration that cannot be read makes the section partial.
func TestWindowsCredentialFilesSectionUnread(t *testing.T) {
	for _, tc := range []struct {
		name          string
		listDenied    bool
		deniedProfile string
		bobHome       string            // under the test root; "bob" when empty
		files         map[string]string // under the test root, besides alice/.claude.json and bob/.claude.json
		lock          string            // under the test root
		state, detail string
		scanned       []string // file records, under the test root
	}{
		{name: "complete", state: "ok", scanned: []string{"alice/.claude.json", "bob/.claude.json"}},
		{name: "profile list denied", listDenied: true, state: "partial", detail: "profiles"},
		{name: "profile denied", deniedProfile: "bob", state: "partial", detail: "profiles", scanned: []string{"alice/.claude.json"}},
		{name: "home unreadable", bobHome: "locked/bob", files: map[string]string{"locked/bob/.claude.json": "{}"}, lock: "locked",
			state: "partial", detail: "denied", scanned: []string{"alice/.claude.json"}},
		{name: "directory unreadable", files: map[string]string{"alice/.aws/credentials": "[default]\n"}, lock: "alice/.aws",
			state: "partial", detail: "denied", scanned: []string{"alice/.claude.json", "bob/.claude.json"}},
		{name: "ssh directory unreadable", files: map[string]string{"alice/.ssh/id_ed25519": "key\n"}, lock: "alice/.ssh",
			state: "partial", detail: "denied", scanned: []string{"alice/.claude.json", "bob/.claude.json"}},
		{name: "gateway configuration unreadable", files: map[string]string{"alice/litellm/config.yaml": "model_list:\n"}, lock: "alice/litellm/config.yaml",
			state: "partial", detail: "denied", scanned: []string{"alice/.claude.json", "bob/.claude.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, map[string]string{"alice/.claude.json": `{"theme":"dark"}`, "bob/.claude.json": `{"theme":"dark"}`})
			writeFiles(t, root, tc.files)
			if tc.lock != "" {
				lockPath(t, filepath.Join(root, filepath.FromSlash(tc.lock)))
			}
			bob := filepath.Join(root, "bob")
			if tc.bobHome != "" {
				bob = filepath.Join(root, filepath.FromSlash(tc.bobHome))
			}
			setup := credentialHomes(filepath.Join(root, "alice"), bob) + fmt.Sprintf("$script:ListDenied = $%t\n$script:DeniedProfile = %s\n",
				tc.listDenied, psQuote(tc.deniedProfile))
			sec := runCollectorSection(t, WinSectionCredentials, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			got, want := fileRecords(sec), underRoot(root, tc.scanned...)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("file records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// Files and homes past the scan's caps are left out, and the section says it is truncated; a scan
// that ends exactly at a cap is complete. The fixture scan applies the home cap too.
func TestWindowsCredentialFilesSectionTruncated(t *testing.T) {
	for _, tc := range []struct {
		name, caps    string
		fixture       bool
		state, detail string
		scanned       []string
	}{
		{"files at cap", "$script:MaxFiles = 2", false, "ok", "", []string{"alice/.claude.json", "bob/.claude.json"}},
		{"files past cap", "$script:MaxFiles = 1", false, "partial", "truncated", []string{"alice/.claude.json"}},
		{"homes at cap", "$script:MaxHomes = 2", false, "ok", "", []string{"alice/.claude.json", "bob/.claude.json"}},
		{"homes past cap", "$script:MaxHomes = 1", false, "partial", "truncated", []string{"alice/.claude.json"}},
		{"fixture homes at cap", "$script:MaxHomes = 2", true, "ok", "", []string{"C:/Users/alice/.claude.json", "C:/Users/bob/.claude.json"}},
		{"fixture homes past cap", "$script:MaxHomes = 1", true, "partial", "truncated", []string{"C:/Users/alice/.claude.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, map[string]string{"Users/alice/.claude.json": "{}", "Users/bob/.claude.json": "{}"})
			setup := credentialHomes(filepath.Join(root, "Users", "alice"), filepath.Join(root, "Users", "bob"))
			want := underRoot(filepath.Join(root, "Users"), tc.scanned...)
			if tc.fixture {
				setup = "$script:Fixture = $true\n$script:Root = " + psQuote(root) + "\n"
				want = tc.scanned
			}
			sec := runCollectorSection(t, WinSectionCredentials, setup+tc.caps+"\n")
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := fileRecords(sec); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("file records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// A credential file or home whose path cannot be shown (a control character in a name) is left
// out of the output, name included, and the section says something was left out. A profile whose
// home does not exist hides nothing, whatever its name.
func TestWindowsCredentialFilesSectionUnsafeName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows file names cannot hold control characters")
	}
	for _, tc := range []struct {
		name, bobHome string
		files         []string
		state, detail string
		scanned       []string
	}{
		{name: "file", bobHome: "bob", files: []string{"bob/.claude.json", "alice/.ssh/id_ed25519", "alice/.ssh/id_xyzzy\x01plugh", "alice/.ssh/id_xyzzy\x7fplugh"},
			state: "partial", detail: "unsafe_name", scanned: []string{"alice/.claude.json", "alice/.ssh/id_ed25519", "bob/.claude.json"}},
		{name: "home", bobHome: "bob\x1bxyzzy", files: []string{"bob\x1bxyzzy/.claude.json"},
			state: "partial", detail: "unsafe_name", scanned: []string{"alice/.claude.json"}},
		{name: "missing home", bobHome: "bob\x1bxyzzy", state: "ok", scanned: []string{"alice/.claude.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			files := map[string]string{"alice/.claude.json": "{}"}
			for _, f := range tc.files {
				files[f] = "{}"
			}
			writeFiles(t, root, files)
			out, secs := runCollectorSections(t, credentialHomes(filepath.Join(root, "alice"), filepath.Join(root, tc.bobHome)), WinSectionCredentials)
			sec := secs[WinSectionCredentials]
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got, want := fileRecords(sec), underRoot(root, tc.scanned...); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("file records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if strings.Contains(out, "xyzzy") {
				t.Errorf("output shows the left-out name:\n%s", out)
			}
		})
	}
}

// A credential file whose ACL cannot be read is still reported, without the ACL that would say
// who else may read it, and the section is partial.
func TestWindowsCredentialFilesSectionUnreadableACL(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"alice/.claude.json": "{}", "bob/.claude.json": "{}"})
	alice := filepath.Join(root, "alice", ".claude.json")
	setup := credentialHomes(filepath.Join(root, "alice"), filepath.Join(root, "bob")) + "$script:AclDenied = " + psQuote(alice) + "\n"
	sec := runCollectorSection(t, WinSectionCredentials, setup)
	if sec.state != "partial" || sec.detail != "denied" {
		t.Errorf("status = %s %q, want partial \"denied\"", sec.state, sec.detail)
	}
	if got, want := fileRecords(sec), underRoot(root, "alice/.claude.json", "bob/.claude.json"); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("file records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := recordFields(sec.recs("acl")); len(got) != 1 || got[0] != filepath.ToSlash(filepath.Join(root, "bob", ".claude.json"))+"|S-1-5-32-544|" {
		t.Errorf("acl records = %q, want bob's file only", got)
	}
}

// A directory on the way to a credential file whose attributes cannot be read may be a reparse
// point: the file is skipped and the section is partial. One that is gone by then skips the file
// without hiding anything.
func TestWindowsCredentialFilesSectionUnreadableReparse(t *testing.T) {
	for _, tc := range []struct {
		name, throw   string
		state, detail string
	}{
		{"denied", "New-Object System.UnauthorizedAccessException 'Access to the path is denied.'", "partial", "denied"},
		{"gone", "New-Object System.IO.DirectoryNotFoundException 'Could not find a part of the path.'", "ok", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, map[string]string{"alice/.claude.json": "{}", "alice/.aws/credentials": "[default]\n", "bob/.claude.json": "{}"})
			setup := credentialHomes(filepath.Join(root, "alice"), filepath.Join(root, "bob")) + `$script:AttrFails = ` + psQuote(filepath.Join(root, "alice", ".aws")) + `
function Get-KyuuFileAttributes {
    param([string]$Path)
    if ($Path -ceq $script:AttrFails) { throw (` + tc.throw + `) }
    return [System.IO.File]::GetAttributes($Path)
}
`
			sec := runCollectorSection(t, WinSectionCredentials, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got, want := fileRecords(sec), underRoot(root, "alice/.claude.json", "bob/.claude.json"); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("file records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// An RDP registry key that cannot be read leaves its values unknown and the section partial.
// Without either RDP key nothing is known about RDP.
func TestWindowsRDPSectionUnreadKeys(t *testing.T) {
	const (
		ts  = `return [pscustomobject]@{ fDenyTSConnections = 0 }`
		tcp = `return [pscustomobject]@{ UserAuthentication = 0; SecurityLayer = 2; PortNumber = 3389; MinEncryptionLevel = 2 }`
		pol = `return [pscustomobject]@{ UserAuthentication = 1 }`
	)
	for _, tc := range []struct {
		name, ts, tcp, pol, state, detail, kv string
	}{
		{"read", ts, tcp, psKeyMissing, "ok", "", "deny_connections=0 min_encryption=2 nla=0 port=3389 security_layer=2"},
		{"policy read", ts, tcp, pol, "ok", "", "deny_connections=0 min_encryption=2 nla=0 policy_nla=1 port=3389 security_layer=2"},
		{"rdp-tcp denied", ts, psKeyDenied, psKeyMissing, "partial", "rdp_tcp", "deny_connections=0 rdp_tcp_state=denied"},
		{"terminal server denied", psKeyDenied, tcp, psKeyMissing, "partial", "terminal_server",
			"min_encryption=2 nla=0 port=3389 security_layer=2 terminal_server_state=denied"},
		{"policy denied", ts, tcp, psKeyDenied, "partial", "policy", "deny_connections=0 min_encryption=2 nla=0 policy_state=denied port=3389 security_layer=2"},
		{"not installed", psKeyMissing, psKeyMissing, psKeyMissing, "unavailable", "", ""},
		{"keys denied", psKeyDenied, psKeyDenied, psKeyMissing, "denied", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := `function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath.EndsWith('\RDP-Tcp')) { ` + tc.tcp + `; return }
    if ($LiteralPath.EndsWith('\Terminal Services')) { ` + tc.pol + `; return }
    ` + tc.ts + `
}`
			sec := runCollectorSection(t, WinSectionRDP, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := kvFields(sec); got != sortedFields(tc.kv) {
				t.Errorf("kv = %s\nwant %s", got, sortedFields(tc.kv))
			}
		})
	}
}

// The srv driver key decides whether SMBv1 can run: only a key that does not exist says there is
// no driver. A key that cannot be read leaves that unknown and the section partial.
func TestWindowsSMBSectionUnreadKeys(t *testing.T) {
	const (
		cfg    = "cfg_state=ok encrypt_cfg=False signing_required_cfg=False smb1_server_cfg=False smb2_server_cfg=True"
		lanman = `return [pscustomobject]@{ SMB1 = 0 }`
		srv    = `return [pscustomobject]@{ Start = 3 }`
		mrx    = `return [pscustomobject]@{ Start = 4 }`
	)
	for _, tc := range []struct {
		name, lanman, srv, state, detail, kv string
	}{
		{"read", lanman, srv, "ok", "", cfg + " smb1_client_driver_start=4 smb1_driver_present=True smb1_driver_start=3 smb1_registry=0"},
		{"no driver", lanman, psKeyMissing, "ok", "", cfg + " smb1_client_driver_start=4 smb1_driver_present=False smb1_registry=0"},
		{"driver key denied", lanman, psKeyDenied, "partial", "srv", cfg + " smb1_client_driver_start=4 smb1_registry=0 srv_state=denied"},
		{"parameters denied", psKeyDenied, srv, "partial", "lanman_parameters", cfg + " lanman_parameters_state=denied smb1_client_driver_start=4 smb1_driver_present=True smb1_driver_start=3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := `function Get-SmbServerConfiguration { [CmdletBinding()] param() [pscustomobject]@{ EnableSMB1Protocol = $false; EnableSMB2Protocol = $true; RequireSecuritySignature = $false; EncryptData = $false } }
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath.EndsWith('\Parameters')) { ` + tc.lanman + `; return }
    if ($LiteralPath.EndsWith('\srv')) { ` + tc.srv + `; return }
    ` + mrx + `
}`
			sec := runCollectorSection(t, WinSectionSMB, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := kvFields(sec); got != sortedFields(tc.kv) {
				t.Errorf("kv = %s\nwant %s", got, sortedFields(tc.kv))
			}
		})
	}
}

// WinRM policy and listeners that cannot be read make the section partial.
func TestWindowsWinRMSectionUnreadKeys(t *testing.T) {
	const stubs = `$script:Elevated = $true
function Test-Path { [CmdletBinding()] param([string]$LiteralPath) $true }
function Get-Item { [CmdletBinding()] param([string]$LiteralPath) [pscustomobject]@{ Value = 'false' } }
function Get-ChildItem {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($script:ListDenied) { ` + psKeyDenied + `; return }
    [pscustomobject]@{ PSChildName = '*+HTTP'; PSPath = 'listener-http' }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath -ceq 'listener-http') {
        if ($script:ListenerDenied) { ` + psKeyDenied + `; return }
        return [pscustomobject]@{ Port = 5985; enabled = 1; hostname = '' }
    }
    if ($script:PolicyDenied) { ` + psKeyDenied + `; return }
    ` + psKeyMissing + `
}
`
	const service = "service_allow_unencrypted=false service_auth_basic=false"
	for _, tc := range []struct {
		name                                     string
		policyDenied, listDenied, listenerDenied bool
		state, detail, kv                        string
		listeners                                []string
	}{
		{"read", false, false, false, "ok", "", service, []string{"*|HTTP|5985|1||registry"}},
		{"policy denied", true, false, false, "partial", "policy", "policy_state=denied " + service, []string{"*|HTTP|5985|1||registry"}},
		{"listeners denied", false, true, false, "partial", "listeners", service, nil},
		{"listener denied", false, false, true, "partial", "listeners", service, []string{"*|HTTP||||registry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			setup := stubs + fmt.Sprintf("$script:PolicyDenied = $%t\n$script:ListDenied = $%t\n$script:ListenerDenied = $%t\n", tc.policyDenied, tc.listDenied, tc.listenerDenied)
			sec := runCollectorSection(t, WinSectionWinRM, setup)
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := kvFields(sec); got != sortedFields(tc.kv) {
				t.Errorf("kv = %s\nwant %s", got, sortedFields(tc.kv))
			}
			if got := recordFields(sec.recs("listener")); strings.Join(got, "\n") != strings.Join(tc.listeners, "\n") {
				t.Errorf("listener records = %q, want %q", got, tc.listeners)
			}
		})
	}
}

// Local accounts are told apart from all others by the machine SID in the metadata. Local users
// it does not cover make the section partial: their accounts would not be known as local.
func TestWindowsUsersSectionMachineSID(t *testing.T) {
	const users = `function Get-LocalUser {
    [CmdletBinding()] param()
    [pscustomobject]@{ Name = 'Administrator'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1111111111-2222222222-3333333333-500' }; Enabled = $false; LastLogon = $null; PasswordRequired = $true; PasswordLastSet = $null; PrincipalSource = 'Local' }
    [pscustomobject]@{ Name = 'alice'; SID = [pscustomobject]@{ Value = 'S-1-5-21-1111111111-2222222222-3333333333-1001' }; Enabled = $true; LastLogon = $null; PasswordRequired = $true; PasswordLastSet = $null; PrincipalSource = 'Local' }
}
function Get-LocalGroupMember { [CmdletBinding()] param([string]$SID) }
function Get-ChildItem { [CmdletBinding()] param([string]$LiteralPath) }
`
	for _, tc := range []struct {
		name, machineSID, state, detail string
	}{
		{"matching", "S-1-5-21-1111111111-2222222222-3333333333", "ok", ""},
		{"unknown", "", "partial", "machine_sid"},
		{"other domain", "S-1-5-21-4444444444-5555555555-6666666666", "partial", "machine_sid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sec := runCollectorSection(t, WinSectionUsers, users+"$script:MachineSid = "+psQuote(tc.machineSID)+"\n")
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := recordFields(sec.recs("user")); len(got) != 2 {
				t.Errorf("user records = %q", got)
			}
		})
	}
}

// Uninstall entries without a display name are skipped, and missing values are empty, also under
// Set-StrictMode, which makes reading a property an object does not have an error.
func TestWindowsSoftwareSectionMissingValues(t *testing.T) {
	const stubs = `Set-StrictMode -Version Latest
$script:Elevated = $true
function Get-ChildItem {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath -ceq 'Registry::HKEY_USERS') { return }
    if ($LiteralPath.Contains('WOW6432Node')) { ` + psKeyMissing + `; return }
    [pscustomobject]@{ PSChildName = 'AcmeAgent'; PSPath = 'pkg-acme' }
    [pscustomobject]@{ PSChildName = 'KB5000001'; PSPath = 'pkg-update' }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath -ceq 'pkg-update') { return [pscustomobject]@{ ParentKeyName = 'OperatingSystem' } }
    [pscustomobject]@{ DisplayName = 'Acme Agent'; DisplayVersion = '1.0' }
}
`
	sec := runCollectorSection(t, WinSectionSoftware, stubs)
	if sec.state != "ok" || sec.detail != "" {
		t.Errorf("status = %s %q, want ok", sec.state, sec.detail)
	}
	if got, want := recordFields(sec.recs("pkg")), []string{"machine64|Acme Agent|1.0|||AcmeAgent|0"}; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("pkg records = %q, want %q", got, want)
	}
}

// An uninstall key that cannot be listed makes the software section partial; one that does not
// exist (no 32-bit programs) does not.
func TestWindowsSoftwareSectionUnreadKey(t *testing.T) {
	const stubs = `$script:Elevated = $true
function Test-Path { [CmdletBinding()] param([string]$LiteralPath) $true }
function Get-ChildItem {
    [CmdletBinding()] param([string]$LiteralPath)
    if ($LiteralPath -ceq 'Registry::HKEY_USERS') { return }
    if ($LiteralPath.Contains('WOW6432Node')) { ` + psKeyMissing + `; return }
    if ($script:KeyDenied) { ` + psKeyDenied + `; return }
    [pscustomobject]@{ PSChildName = 'AcmeAgent'; PSPath = 'pkg-acme' }
}
function Get-ItemProperty {
    [CmdletBinding()] param([string]$LiteralPath)
    [pscustomobject]@{ DisplayName = 'Acme Agent'; DisplayVersion = '1.0'; Publisher = 'Acme'; InstallLocation = ''; SystemComponent = $null }
}
`
	for _, tc := range []struct {
		name          string
		denied        bool
		state, detail string
		pkgs          []string
	}{
		{"read", false, "ok", "", []string{"machine64|Acme Agent|1.0|Acme||AcmeAgent|0"}},
		{"denied", true, "partial", "key", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sec := runCollectorSection(t, WinSectionSoftware, stubs+fmt.Sprintf("$script:KeyDenied = $%t\n", tc.denied))
			if sec.state != tc.state || sec.detail != tc.detail {
				t.Errorf("status = %s %q, want %s %q", sec.state, sec.detail, tc.state, tc.detail)
			}
			if got := recordFields(sec.recs("pkg")); strings.Join(got, "\n") != strings.Join(tc.pkgs, "\n") {
				t.Errorf("pkg records = %q, want %q", got, tc.pkgs)
			}
		})
	}
}
