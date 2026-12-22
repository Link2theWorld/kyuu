package forensics

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func windowsWebFindings(t *testing.T, raw string) map[string][]core.Finding {
	t.Helper()
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "win-a"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	reg := core.NewRegistry()
	if err := RegisterWindowsRules(reg); err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	eval := core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	by := make(map[string][]core.Finding)
	for _, r := range reg.Rules() {
		fs, err := r.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			by[f.RuleID] = append(by[f.RuleID], f)
		}
	}
	return by
}

func windowsWebOutput(extra ...string) string {
	lines := []string{"===KYUU_META===", "format=kyuu-windows/1", "host=WIN-A", "===KYUU_SECTION:win_web_files===", `root|C:\inetpub\wwwroot|iis_config|ok`}
	for i := 0; i < 40; i++ {
		lines = append(lines, fmt.Sprintf(`file|C:\inetpub\wwwroot|C:\inetpub\wwwroot\app\Page%d.aspx|S-1-5-32-544|BUILTIN\Administrators|2026-06-01T10:00:%02dZ|2026-06-01T10:00:%02dZ|2048||asp_request_input`, i, i, i))
	}
	lines = append(lines, extra...)
	return strings.Join(append(lines, "status|ok|", "===KYUU_END==="), "\n") + "\n"
}

func TestWindowsWebScriptFindings(t *testing.T) {
	const pool = `S-1-5-82-271721585|IIS%20APPPOOL\Shop`
	by := windowsWebFindings(t, windowsWebOutput(
		`file|C:\inetpub\wwwroot|c:\inetpub\wwwroot\Uploads\pwn3.aspx|`+pool+`|2026-12-10T03:00:00Z|2026-12-10T03:00:00Z|700|`+strings.Repeat("cd", 32)+`|asp_process;asp_request_input`,
		`probe|C:\ProgramData\artx5v|dir|2026-12-10T03:00:00Z`))
	f := one(t, by, RuleWindowsWebScriptID, core.RiskCritical)
	if len(f.Remediation.Commands) != 0 {
		t.Errorf("POSIX commands on a Windows finding: %v", f.Remediation.Commands)
	}
	raw := fmt.Sprint(f.Evidence)
	if !strings.Contains(raw, `IIS APPPOOL`) || strings.Contains(raw, iisWorkerOwner) {
		t.Errorf("owner missing in evidence: %s", raw)
	}
	one(t, by, RuleWindowsProbeArtifactID, core.RiskHigh)
}

func TestWindowsWebScriptNegatives(t *testing.T) {
	demo, err := os.ReadFile("../../demo/windows_fixtures/win-01/collector_output.txt")
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"deployed site":   windowsWebOutput(),
		"demo host":       string(demo),
		"one later page":  windowsWebOutput(`file|C:\inetpub\wwwroot|C:\inetpub\wwwroot\app\News.aspx|S-1-5-32-544|BUILTIN\Administrators|2026-12-01T10:00:00Z|2026-12-01T10:00:00Z|2048||asp_request_input`),
		"section missing": "===KYUU_META===\nformat=kyuu-windows/1\nhost=WIN-A\n===KYUU_END===\n",
	} {
		if by := windowsWebFindings(t, raw); len(by) != 0 {
			t.Errorf("%s: findings %v", name, by)
		}
	}
}
