package traps

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// pwshOrSkip returns the pwsh binary, skipping the test when pwsh is not installed.
func pwshOrSkip(t *testing.T) string {
	t.Helper()
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; PowerShell scripts not run")
	}
	return pwsh
}

// runPwsh runs command with pwsh in work and returns its combined output.
func runPwsh(t *testing.T, pwsh, work, command string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "PSModuleAnalysisCachePath="+filepath.Join(work, "analysis-cache"), "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off")
	out, err := cmd.CombinedOutput()
	return strings.ReplaceAll(string(out), "\r\n", "\n"), err
}

// windowsTestFiles returns the decoys of a planned Windows bundle and one file whose content tries every
// PowerShell quoting form.
func windowsTestFiles(t *testing.T) []core.TrapBundleFile {
	t.Helper()
	bundle, err := PlanBundle(context.Background(), PlanOptions{Specs: windowsSpecs(""), CallbackURL: "https://canary.example.com"})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	return append(bundle.Files, core.TrapBundleFile{
		Path:    `C:\ProgramData\App\notes (old).txt`,
		Mode:    "0600",
		Content: "A='@\n\"@\n$(Write-Output pwned)\n`n#>\r\ncaf\u00e9 \u4e2d \u2019\x00",
	})
}

func TestPowerShellScriptsParse(t *testing.T) {
	pwsh := pwshOrSkip(t)
	files := windowsTestFiles(t)
	work := t.TempDir()
	deploy, err := buildPowerShellDeployScript("bundle_0000000000000000, win-01", files)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := buildPowerShellRollbackScript("bundle_0000000000000000, win-01", files)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for name, script := range map[string]string{"deploy.ps1": deploy, "rollback.ps1": rollback} {
		p := filepath.Join(work, name)
		if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, psQuote(p))
	}
	command := fmt.Sprintf(`foreach ($f in @(%s)) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$parseErrors)
    foreach ($e in $parseErrors) { Write-Output ($f + ': ' + $e.Message) }
}
Write-Output 'parsed'`, strings.Join(paths, ", "))
	out, err := runPwsh(t, pwsh, work, command)
	if err != nil || out != "parsed\n" {
		t.Fatalf("pwsh parse: %v\n%s", err, out)
	}
}

// localScripts renders deploy.ps1 and rollback.ps1 for files, with each Windows path replaced by a path
// under root so the scripts run on this machine.
func localScripts(t *testing.T, root string, files []core.TrapBundleFile) (deploy, rollback string, local []string) {
	t.Helper()
	deploy, err := buildPowerShellDeployScript("bundle_0000000000000000, win-01", files)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err = buildPowerShellRollbackScript("bundle_0000000000000000, win-01", files)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		rel, err := BundleFileRelPath(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		lp := filepath.Join(root, filepath.FromSlash(rel))
		// deploy.ps1 names each path when it checks it and when it places it.
		if strings.Count(deploy, psQuote(f.Path)) != 2 || strings.Count(rollback, psQuote(f.Path)) != 1 {
			t.Fatalf("scripts name %s %d and %d times", f.Path, strings.Count(deploy, psQuote(f.Path)), strings.Count(rollback, psQuote(f.Path)))
		}
		deploy = strings.ReplaceAll(deploy, psQuote(f.Path), psQuote(lp))
		rollback = strings.ReplaceAll(rollback, psQuote(f.Path), psQuote(lp))
		local = append(local, lp)
	}
	return deploy, rollback, local
}

// icaclsStub defines icacls as a function in the caller's scope: it logs its arguments, one call per line,
// and sets $LASTEXITCODE to exitCode.
func icaclsStub(logPath string, exitCode int) string {
	return fmt.Sprintf("function icacls { Add-Content -LiteralPath %s -Value (@($args | ForEach-Object { $_ }) -join '|'); $global:LASTEXITCODE = %d }\n",
		psQuote(logPath), exitCode)
}

func readFileOrEmpty(t *testing.T, p string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func TestPowerShellScriptsDeployAndRollBack(t *testing.T) {
	pwsh := pwshOrSkip(t)
	files := windowsTestFiles(t)
	root := t.TempDir()
	work := t.TempDir()
	deploy, rollback, local := localScripts(t, root, files)
	for name, script := range map[string]string{"deploy.ps1": deploy, "rollback.ps1": rollback} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(work, "icacls.log")
	run := func(script string) {
		t.Helper()
		out, err := runPwsh(t, pwsh, work, icaclsStub(logPath, 0)+"& "+psQuote(filepath.Join(work, script)))
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
	}
	wantGrants := []string{
		"*S-1-5-18:(F)|*S-1-5-32-544:(F)|*" + testOwnerSID + ":(R,W)",
		"*S-1-5-18:(F)|*S-1-5-32-544:(F)",
		"*S-1-5-18:(F)|*S-1-5-32-544:(F)",
	}
	checkDeployed := func(step string, calls int) {
		t.Helper()
		for i, f := range files {
			got, ok := readFileOrEmpty(t, local[i])
			if !ok || got != deployedContent(f) {
				t.Fatalf("%s: %s holds other content than its decoy (exists %v)", step, f.Path, ok)
			}
		}
		log, _ := readFileOrEmpty(t, logPath)
		lines := strings.Split(strings.TrimSuffix(log, "\n"), "\n")
		if len(lines) != calls {
			t.Fatalf("%s: icacls ran %d times, want %d:\n%s", step, len(lines), calls, log)
		}
		for i, line := range lines {
			if want := local[i%len(files)] + "|/inheritance:r|/grant:r|" + wantGrants[i%len(files)]; line != want {
				t.Fatalf("%s: icacls call %d\n got: %s\nwant: %s", step, i, line, want)
			}
		}
	}

	// A host without the files: deploy places every decoy, twice changes nothing, rollback removes them.
	run("deploy.ps1")
	checkDeployed("deploy", len(files))
	run("deploy.ps1")
	checkDeployed("second deploy", 2*len(files))
	for _, lp := range local {
		if _, ok := readFileOrEmpty(t, lp+".kyuu.bak"); ok {
			t.Fatalf("deploy backed up %s, which did not exist before", lp)
		}
	}
	run("rollback.ps1")
	run("rollback.ps1")
	for _, lp := range local {
		for _, p := range []string{lp, lp + ".kyuu.bak"} {
			if _, ok := readFileOrEmpty(t, p); ok {
				t.Fatalf("rollback left %s", p)
			}
		}
	}

	// A host with a file at a decoy path: deploy keeps it as .kyuu.bak, rollback puts it back.
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	const original = "APP_ENV=staging\r\nLEGACY_MARKER=keep\r\n"
	if err := os.WriteFile(local[0], []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	run("deploy.ps1")
	run("deploy.ps1")
	checkDeployed("deploy over an existing file", 2*len(files))
	if got, _ := readFileOrEmpty(t, local[0]+".kyuu.bak"); got != original {
		t.Fatalf("backup of %s holds %q", files[0].Path, got)
	}
	run("rollback.ps1")
	run("rollback.ps1")
	if got, _ := readFileOrEmpty(t, local[0]); got != original {
		t.Fatalf("rollback restored %q", got)
	}
	for _, p := range []string{local[0] + ".kyuu.bak", local[1], local[2]} {
		if _, ok := readFileOrEmpty(t, p); ok {
			t.Fatalf("rollback left %s", p)
		}
	}

	// A file someone changed after deploy is no decoy, so rollback without a backup leaves it.
	run("deploy.ps1")
	if err := os.WriteFile(local[1], []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("rollback.ps1")
	if got, _ := readFileOrEmpty(t, local[1]); got != "edited\n" {
		t.Fatalf("rollback removed a file that no longer is the decoy: %q", got)
	}
}

func TestPowerShellDeployStopsOnFailure(t *testing.T) {
	pwsh := pwshOrSkip(t)
	files := windowsTestFiles(t)[:1]
	root := t.TempDir()
	work := t.TempDir()
	deploy, _, local := localScripts(t, root, files)
	logPath := filepath.Join(work, "icacls.log")

	// Decoy content that no longer matches its SHA-256 is not written.
	lines := strings.Split(deploy, "\n")
	tampered := false
	for i, line := range lines {
		if psDataLineRe.MatchString(line) {
			c := byte('A')
			if line[5] == 'A' {
				c = 'B'
			}
			lines[i] = line[:5] + string(c) + line[6:]
			tampered = true
			break
		}
	}
	if !tampered {
		t.Fatal("deploy.ps1 has no data line")
	}
	script := filepath.Join(work, "tampered.ps1")
	if err := os.WriteFile(script, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runPwsh(t, pwsh, work, icaclsStub(logPath, 0)+"& "+psQuote(script))
	if err == nil || !strings.Contains(out, "Decoy content does not match its SHA-256") {
		t.Fatalf("tampered deploy.ps1: %v\n%s", err, out)
	}
	if _, ok := readFileOrEmpty(t, local[0]); ok {
		t.Fatal("tampered deploy.ps1 wrote the decoy")
	}

	// A failed icacls stops the script.
	script = filepath.Join(work, "deploy.ps1")
	if err := os.WriteFile(script, []byte(deploy), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runPwsh(t, pwsh, work, icaclsStub(logPath, 5)+"& "+psQuote(script))
	if err == nil || !strings.Contains(out, "icacls failed") {
		t.Fatalf("deploy.ps1 with a failing icacls: %v\n%s", err, out)
	}
}

func TestPowerShellDeployStopsBeforeOverwritingABackup(t *testing.T) {
	pwsh := pwshOrSkip(t)
	files := windowsTestFiles(t)
	root := t.TempDir()
	work := t.TempDir()
	deploy, rollback, local := localScripts(t, root, files)
	// unchecked.ps1 skips the up-front check, to show Set-KyuuDecoy refuses on its own too.
	unchecked := strings.Replace(deploy, "if ($conflicts.Count -gt 0) {", "if ($false) {", 1)
	if unchecked == deploy {
		t.Fatal("deploy.ps1 has no up-front check")
	}
	for name, script := range map[string]string{"deploy.ps1": deploy, "rollback.ps1": rollback, "unchecked.ps1": unchecked} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(work, "icacls.log")
	run := func(script string) (string, error) {
		t.Helper()
		out, err := runPwsh(t, pwsh, work, icaclsStub(logPath, 0)+"& "+psQuote(filepath.Join(work, script)))
		return strings.Join(strings.Fields(out), " "), err
	}

	// The first deploy keeps A as the backup; then the decoy is changed to B and another decoy removed.
	const fileA, fileB = "APP_ENV=staging\r\n", "APP_ENV=changed-after-deploy\r\n"
	if err := os.MkdirAll(filepath.Dir(local[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local[0], []byte(fileA), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run("deploy.ps1"); err != nil {
		t.Fatalf("deploy.ps1: %v\n%s", err, out)
	}
	if err := os.WriteFile(local[0], []byte(fileB), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(local[1]); err != nil {
		t.Fatal(err)
	}

	// Deploying again stops, names the file and its backup, and changes nothing; so does Set-KyuuDecoy alone.
	conflict := local[0] + " is not this decoy and " + local[0] + ".kyuu.bak already exists"
	for _, tc := range []struct{ script, want string }{
		{"deploy.ps1", conflict + "; nothing was changed"},
		{"unchecked.ps1", conflict},
	} {
		out, err := run(tc.script)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Fatalf("%s over a changed decoy with a backup: %v\n%s", tc.script, err, out)
		}
		if got, _ := readFileOrEmpty(t, local[0]); got != fileB {
			t.Fatalf("%s replaced the changed file: %q", tc.script, got)
		}
		if got, _ := readFileOrEmpty(t, local[0]+".kyuu.bak"); got != fileA {
			t.Fatalf("%s replaced the backup: %q", tc.script, got)
		}
		if _, ok := readFileOrEmpty(t, local[1]); ok {
			t.Fatalf("%s placed a decoy after finding the conflict", tc.script)
		}
	}

	// Rollback puts the backup back.
	if out, err := run("rollback.ps1"); err != nil {
		t.Fatalf("rollback.ps1: %v\n%s", err, out)
	}
	if got, _ := readFileOrEmpty(t, local[0]); got != fileA {
		t.Fatalf("rollback.ps1 restored %q", got)
	}
}
