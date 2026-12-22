package app_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
)

// TestAudit_WindowsWebFiles audits the Windows fixture as committed and with a web shell and a probe
// directory added to its output.
func TestAudit_WindowsWebFiles(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01", "collector_output.txt"))
	if err != nil {
		t.Fatal(err)
	}
	const rootLine = "root|C:\\inetpub\\wwwroot|iis_config|ok\n"
	planted := strings.Replace(string(raw), rootLine, rootLine+
		`file|C:\inetpub\wwwroot|C:\inetpub\wwwroot\uploads\cl1208.aspx|S-1-5-82-1|IIS%20APPPOOL\Site|2026-12-08T03:00:00Z|2026-12-08T03:00:00Z|700|`+strings.Repeat("cd", 32)+`|asp_process;asp_request_input`+"\n"+
		`probe|C:\ProgramData\artx5v|dir|2026-12-08T03:00:00Z`+"\n", 1)
	if planted == string(raw) {
		t.Fatal("web root line not found in the fixture")
	}
	for _, tc := range []struct {
		name, output string
		want         map[string]core.RiskLevel
	}{
		{"as committed", string(raw), map[string]core.RiskLevel{}},
		{"planted", planted, map[string]core.RiskLevel{
			forensics.RuleWindowsWebScriptID: core.RiskCritical, forensics.RuleWindowsProbeArtifactID: core.RiskHigh,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			fixture := filepath.Join(dir, "win-02")
			if err := os.MkdirAll(fixture, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fixture, "collector_output.txt"), []byte(tc.output), 0o600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			g := app.GlobalOptions{
				ConfigPath: filepath.Join(dir, "kyuu.yaml"), NoLLM: true, NoColor: true,
				Passphrase: "windows-web-files-passphrase", Stdout: &out, Stderr: &out,
				Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
			}
			if _, err := app.RunInit(context.Background(), g, app.InitOptions{NonInteractive: true, FixtureDirs: []string{fixture}}); err != nil {
				t.Fatalf("RunInit: %v", err)
			}
			rep, err := app.RunAudit(context.Background(), g, app.AuditOptions{NoNotify: true})
			if err != nil {
				t.Fatalf("RunAudit: %v", err)
			}
			got := make(map[string]core.RiskLevel)
			for _, f := range rep.Findings {
				if f.RuleID == forensics.RuleWindowsWebScriptID || f.RuleID == forensics.RuleWindowsProbeArtifactID {
					got[f.RuleID] = f.Severity
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %v, want %v", got, tc.want)
			}
			for id, sev := range tc.want {
				if got[id] != sev {
					t.Errorf("%s = %s, want %s", id, got[id], sev)
				}
			}
		})
	}
}
