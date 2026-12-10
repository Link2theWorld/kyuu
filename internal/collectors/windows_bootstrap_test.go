package collectors

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pwshCleanEnv is a minimal environment for pwsh with its home and temporary directories in home.
// TERM=dumb: without a terminal type, .NET on Unix writes keypad mode sequences to stdout while
// it reads commands from stdin.
func pwshCleanEnv(pwsh, home string) []string {
	env := []string{
		"HOME=" + home,
		"TMPDIR=" + home,
		"TERM=dumb",
		"POWERSHELL_TELEMETRY_OPTOUT=1",
		"POWERSHELL_UPDATECHECK=Off",
	}
	if runtime.GOOS != "windows" {
		return append(env, "PATH="+filepath.Dir(pwsh)+":/usr/bin:/bin:/usr/sbin:/sbin")
	}
	for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env,
		"PATH="+filepath.Dir(pwsh)+string(os.PathListSeparator)+filepath.Join(os.Getenv("SystemRoot"), "System32"),
		"USERPROFILE="+home, "TEMP="+home, "TMP="+home, "APPDATA="+home, "LOCALAPPDATA="+home,
	)
}

// runWindowsBootstrap feeds stdin to `pwsh -NoProfile -NonInteractive -Command -`, as
// WindowsCollectorCommand does with powershell.exe, and returns stdout with LF line endings.
// Nothing may be written to the working directory.
func runWindowsBootstrap(t *testing.T, pwsh, stdin string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	work := t.TempDir()
	cmd := exec.CommandContext(ctx, pwsh, "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Dir = work
	cmd.Env = pwshCleanEnv(pwsh, t.TempDir())
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, stderr.String())
	}
	if ents, err := os.ReadDir(work); err != nil || len(ents) != 0 {
		names := make([]string, 0, len(ents))
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Errorf("working directory after the run: %v %v", names, err)
	}
	return strings.ReplaceAll(string(out), "\r\n", "\n")
}

// TestWindowsBootstrapHeadPwsh runs the first bootstrap line under StrictMode: it must parse
// without $IsWindows and set PSModuleAnalysisCachePath to 'nul' only on Windows, where 'nul' is
// the null device. Elsewhere PowerShell would write its module analysis cache to ./nul.
func TestWindowsBootstrapHeadPwsh(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	head, _, ok := strings.Cut(WindowsBootstrap(), "\n")
	if !ok {
		t.Fatal("bootstrap has no line break")
	}
	stdin := "Set-StrictMode -Version Latest\n$ErrorActionPreference='Stop'\n" + head + "\n" +
		"[Console]::Out.Write('cache=' + [string]$env:PSModuleAnalysisCachePath + [char]10)\n"
	got := runWindowsBootstrap(t, pwsh, stdin)
	want := "cache=\n"
	if runtime.GOOS == "windows" {
		want = "cache=nul\n"
	}
	if got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

// TestWindowsBootstrapPwshFixture sends the collector the way the SSH transport does, with
// -FixtureRoot added to the last line, and compares the output with the Go reference.
func TestWindowsBootstrapPwshFixture(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	root, err := filepath.Abs(windowsFixtureRoot)
	if err != nil {
		t.Fatal(err)
	}
	want, err := renderWindowsFixture(root)
	if err != nil {
		t.Fatal(err)
	}
	stdin := WindowsBootstrap()
	if !strings.HasSuffix(stdin, "\n") {
		t.Fatal("bootstrap does not end with a newline")
	}
	stdin = strings.TrimSuffix(stdin, "\n") + " -FixtureRoot '" + strings.ReplaceAll(root, "'", "''") + "'\n"
	got := runWindowsBootstrap(t, pwsh, stdin)
	if got != want {
		t.Fatalf("bootstrap output differs from the Go reference:\n%s", firstDiff(want, got))
	}
}

// TestWindowsBootstrapPwshLive runs the collector in live mode on a host that is not Windows:
// it must finish and report a status for every section.
func TestWindowsBootstrapPwshLive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("live collection of the test machine")
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	out := runWindowsBootstrap(t, pwsh, WindowsBootstrap())
	snap, err := parseWindowsOutput(out)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	if !snap.complete {
		t.Fatalf("no %s marker:\n%s", winMarkerEnd, out)
	}
	if snap.meta["format"] != WindowsOutputFormat || snap.meta["mode"] != "live" {
		t.Errorf("meta format=%q mode=%q", snap.meta["format"], snap.meta["mode"])
	}
	states := map[string]bool{"ok": true, "partial": true, "unavailable": true, "denied": true, "error": true}
	for _, name := range WindowsSections {
		sec := snap.section(name)
		switch {
		case sec == nil:
			t.Errorf("section %s missing", name)
		case !states[sec.state]:
			t.Errorf("section %s status %q", name, sec.state)
		}
	}
	if len(snap.unknown) != 0 || len(snap.duplicate) != 0 || snap.dropped != 0 {
		t.Errorf("unknown %v, duplicate %v, dropped %d", snap.unknown, snap.duplicate, snap.dropped)
	}
}
