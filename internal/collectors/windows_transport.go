package collectors

import (
	_ "embed"
	"encoding/base64"
	"strings"
)

const (
	// WindowsCollectorCommand starts Windows PowerShell reading commands from stdin. The
	// collector arrives on stdin (WindowsBootstrap) and is never written to the target disk.
	WindowsCollectorCommand = "powershell.exe -NoProfile -NonInteractive -Command -"
	// WindowsForcedCommandScript is where scripts/kyuu-target-init.ps1 installs the collector
	// for forced-command mode.
	WindowsForcedCommandScript = `C:\ProgramData\KYUU\kyuu-windows-collect.ps1`
	// WindowsOutputFormat is the META "format" value printed by the Windows collector.
	WindowsOutputFormat = "kyuu-windows/1"

	windowsBootstrapChunk = 3000
	// windowsBootstrapHead keeps PowerShell on Windows from writing its module analysis cache.
	// Elsewhere 'nul' is an ordinary file name in the working directory. Windows PowerShell 5.1
	// has no $IsWindows.
	windowsBootstrapHead = "if([Environment]::OSVersion.Platform -eq 'Win32NT'){$env:PSModuleAnalysisCachePath='nul'}\n"
)

// windowsCollectScript is a byte-identical copy of scripts/kyuu-windows-collect.ps1
// (TestWindowsCollectScriptMatchesRepository keeps both in sync).
//
//go:embed windows_collect.ps1
var windowsCollectScript string

// WindowsCollectScript returns the embedded read-only Windows collector script.
func WindowsCollectScript() string { return windowsCollectScript }

// WindowsBootstrap returns the stdin stream for WindowsCollectorCommand. `-Command -` runs
// stdin line by line, so the script travels as base64 chunks, one complete statement per
// line, and runs from memory as a script block.
func WindowsBootstrap() string {
	enc := base64.StdEncoding.EncodeToString([]byte(windowsCollectScript))
	var b strings.Builder
	b.Grow(len(enc) + len(enc)/windowsBootstrapChunk*8 + 256)
	b.WriteString(windowsBootstrapHead)
	b.WriteString("$k=''\n")
	for i := 0; i < len(enc); i += windowsBootstrapChunk {
		end := min(i+windowsBootstrapChunk, len(enc))
		b.WriteString("$k+='")
		b.WriteString(enc[i:end])
		b.WriteString("'\n")
	}
	b.WriteString("& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($k))))\n")
	return b.String()
}
