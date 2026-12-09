package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
)

func TestWriteTargetOnboardingScriptsIncludesWindows(t *testing.T) {
	t.Setenv("KYUU_SCRIPTS_DIR", t.TempDir()) // empty: falls through to the repo checkout
	dir := t.TempDir()
	if _, _, err := WriteTargetOnboardingScripts(dir); err != nil {
		t.Fatal(err)
	}
	repoInit, err := os.ReadFile(filepath.Join("..", "..", "scripts", windowsInitScriptName))
	if err != nil {
		t.Fatal(err)
	}
	gotInit, err := os.ReadFile(filepath.Join(dir, windowsInitScriptName))
	if err != nil || !bytes.Equal(gotInit, repoInit) {
		t.Fatalf("%s: %v", windowsInitScriptName, err)
	}
	gotCollect, err := os.ReadFile(filepath.Join(dir, windowsCollectScriptName))
	if err != nil || string(gotCollect) != collectors.WindowsCollectScript() {
		t.Fatalf("%s: %v", windowsCollectScriptName, err)
	}
	embedded, err := readEmbeddedFiles()
	if err != nil || !bytes.Equal(embedded["scripts/"+windowsInitScriptName], repoInit) {
		t.Fatalf("embedded %s differs from the repository: %v", windowsInitScriptName, err)
	}
}

// sshdConfigDriver loads Get-KyuuSshdConfig from kyuu-target-init.ps1 with the PowerShell parser
// and applies each job's steps in turn, each step to the previous step's output.
const sshdConfigDriver = `param([string]$ScriptPath, [string]$JobsPath, [string]$OutPath)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw ('parse errors: ' + ($errors -join '; ')) }
$defs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-KyuuSshdConfig' }, $true))
if ($defs.Count -ne 1) { throw ('Get-KyuuSshdConfig defined ' + $defs.Count + ' times') }
. ([scriptblock]::Create($defs[0].Extent.Text))
$jobs = [System.IO.File]::ReadAllText($JobsPath) | ConvertFrom-Json
$results = New-Object 'System.Collections.Generic.List[object]'
foreach ($job in $jobs) {
    $text = [string]$job.input
    $steps = New-Object 'System.Collections.Generic.List[object]'
    foreach ($step in $job.steps) {
        $out = @(Get-KyuuSshdConfig -Original $text -UserName 'kyuu-ro' -Transport $step.transport -CollectorDest $step.collector 3>&1)
        $texts = @($out | Where-Object { $_ -is [string] })
        if ($texts.Count -ne 1) { throw ($job.name + ': ' + $texts.Count + ' strings returned') }
        $warnings = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
        $text = $texts[0]
        $steps.Add(@{ text = $text; warnings = $warnings })
    }
    $results.Add(@{ name = $job.name; steps = $steps })
}
[System.IO.File]::WriteAllText($OutPath, (ConvertTo-Json -InputObject $results -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
`

// winDefaultSshdConfig is an excerpt of the sshd_config that OpenSSH Server creates on Windows.
const winDefaultSshdConfig = "# This is the sshd server system-wide configuration file.  See\n" +
	"# sshd_config(5) for more information.\n" +
	"\n" +
	"#Port 22\n" +
	"#PubkeyAuthentication yes\n" +
	"\n" +
	"AuthorizedKeysFile\t.ssh/authorized_keys\n" +
	"\n" +
	"#PasswordAuthentication yes\n" +
	"#PermitTTY yes\n" +
	"\n" +
	"# override default of no subsystems\n" +
	"Subsystem\tsftp\tsftp-server.exe\n" +
	"\n" +
	"# Example of overriding settings on a per-user basis\n" +
	"#Match User anoncvs\n" +
	"#\tAllowTcpForwarding no\n" +
	"#\tPermitTTY no\n" +
	"#\tForceCommand cvs server\n" +
	"\n" +
	"Match Group administrators\n" +
	"       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n"

func TestTargetInitSshdConfig(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not found")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", windowsInitScriptName))
	if err != nil {
		t.Fatal(err)
	}
	const collector = `C:\ProgramData\KYUU\kyuu-windows-collect.ps1`
	forceLine := `    ForceCommand powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ` + collector
	block := func(force bool) string {
		lines := []string{
			"# BEGIN KYUU kyuu-ro (kyuu-target-init.ps1)",
			"Match User kyuu-ro",
			"    AuthorizedKeysFile __PROGRAMDATA__/KYUU/authorized_keys",
			"    AuthenticationMethods publickey",
			"    PubkeyAuthentication yes",
			"    PasswordAuthentication no",
			"    AllowTcpForwarding no",
			"    AllowAgentForwarding no",
			"    X11Forwarding no",
			"    PermitTunnel no",
			"    PermitTTY no",
		}
		if force {
			lines = append(lines, forceLine)
		}
		return strings.Join(append(lines, "# END KYUU kyuu-ro"), "\n") + "\n"
	}
	beforeAdmins := func(b string) string {
		return strings.Replace(winDefaultSshdConfig, "\nMatch Group administrators\n", "\n"+b+"\nMatch Group administrators\n", 1)
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	const noMatch = "Port 22\nSubsystem\tsftp\tsftp-server.exe\n"
	const allowGroups = "AllowGroups sshusers\n\nMatch Group administrators\n    DenyUsers guest\n"

	type step struct {
		Transport string `json:"transport"`
		Collector string `json:"collector"`
	}
	force := step{Transport: "ForceCommand", Collector: collector}
	stream := step{Transport: "Stream", Collector: collector}
	type job struct {
		Name    string   `json:"name"`
		Input   string   `json:"input"`
		Steps   []step   `json:"steps"`
		Want    []string `json:"-"`
		Warning string   `json:"-"`
	}
	jobs := []job{
		{
			Name:  "windows default",
			Input: winDefaultSshdConfig,
			Steps: []step{force, force, stream, stream},
			Want:  []string{beforeAdmins(block(true)), beforeAdmins(block(true)), beforeAdmins(block(false)), beforeAdmins(block(false))},
		},
		{
			Name:  "no match block",
			Input: noMatch,
			Steps: []step{stream, stream},
			Want:  []string{noMatch + "\n" + block(false), noMatch + "\n" + block(false)},
		},
		{
			Name:  "crlf",
			Input: crlf(winDefaultSshdConfig),
			Steps: []step{force, stream},
			Want:  []string{crlf(beforeAdmins(block(true))), crlf(beforeAdmins(block(false)))},
		},
		{
			Name:    "allow groups",
			Input:   allowGroups,
			Steps:   []step{stream},
			Want:    []string{"AllowGroups sshusers\n\n" + block(false) + "\nMatch Group administrators\n    DenyUsers guest\n"},
			Warning: "sshd_config sets AllowGroups; it also applies to kyuu-ro.",
		},
	}

	dir := t.TempDir()
	jobsPath := filepath.Join(dir, "jobs.json")
	outPath := filepath.Join(dir, "out.json")
	driverPath := filepath.Join(dir, "driver.ps1")
	raw, err := json.Marshal(jobs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jobsPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(driverPath, []byte(sshdConfigDriver), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoProfile", "-NonInteractive", "-File", driverPath, script, jobsPath, outPath)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+dir, "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	rawOut, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var results []struct {
		Name  string
		Steps []struct {
			Text     string
			Warnings []string
		}
	}
	if err := json.Unmarshal(rawOut, &results); err != nil {
		t.Fatalf("driver output: %v\n%s", err, rawOut)
	}
	if len(results) != len(jobs) {
		t.Fatalf("%d results for %d jobs", len(results), len(jobs))
	}
	for i, j := range jobs {
		r := results[i]
		if r.Name != j.Name || len(r.Steps) != len(j.Want) {
			t.Fatalf("%s: got %q with %d steps", j.Name, r.Name, len(r.Steps))
		}
		for k, want := range j.Want {
			if got := r.Steps[k].Text; got != want {
				t.Errorf("%s step %d (%s):\n%s", j.Name, k+1, j.Steps[k].Transport, firstLineDiff(got, want))
			}
			if got := strings.Join(r.Steps[k].Warnings, "\n"); got != j.Warning {
				t.Errorf("%s step %d warnings = %q, want %q", j.Name, k+1, got, j.Warning)
			}
		}
	}
	// Force -> Stream drops exactly the ForceCommand line.
	if got := results[0].Steps[2].Text; got != strings.Replace(results[0].Steps[1].Text, forceLine+"\n", "", 1) {
		t.Errorf("Stream after ForceCommand changed more than the ForceCommand line:\n%s", firstLineDiff(got, results[0].Steps[1].Text))
	}
	for k, s := range results[2].Steps {
		if strings.Count(s.Text, "\n") != strings.Count(s.Text, "\r\n") {
			t.Errorf("crlf step %d has LF-only line endings", k+1)
		}
	}
}

// firstLineDiff reports the first line where got and want differ.
func firstLineDiff(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl string
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if gl != wl {
			return fmt.Sprintf("line %d:\n  got:  %q\n  want: %q", i+1, gl, wl)
		}
	}
	return "(no line differs)"
}
