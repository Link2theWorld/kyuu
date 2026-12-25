package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// TestAudit_WindowsFixture_NoLLMParity audits the synthetic Windows host. Findings must be
// identical with and without an LLM, and no credential or command-line value of the fixture
// may reach reports, stored state or the LLM request.
func TestAudit_WindowsFixture_NoLLMParity(t *testing.T) {
	fixture, err := filepath.Abs(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01"))
	if err != nil {
		t.Fatal(err)
	}
	refNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	leaked := func(s string) string {
		for _, v := range []string{"fixture-placeholder", "EXAMPLEKEYID0000TEST", "placeholder-not-a-key", "placeholder-value"} {
			if strings.Contains(s, v) {
				return v
			}
		}
		return ""
	}

	var (
		mu       sync.Mutex
		llmCalls int
	)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if v := leaked(string(body)); v != "" {
			t.Errorf("fixture value %q sent to the LLM", v)
		}
		mu.Lock()
		llmCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"choices": [{"message": {"role": "assistant", "content": "{\"template_id\":\"WIN-05/require-rdp-nla\",\"explanation\":\"Require NLA on HOST_01.\"}"}}],
			"usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
		}`))
	}))
	defer llmSrv.Close()

	run := func(name string, noLLM bool) *core.AuditReport {
		dir := t.TempDir()
		var out bytes.Buffer
		g := app.GlobalOptions{
			ConfigPath: filepath.Join(dir, "kyuu.yaml"),
			NoLLM:      noLLM,
			NoColor:    true,
			Passphrase: "windows-parity-passphrase",
			Stdout:     &out,
			Stderr:     &out,
			Now:        func() time.Time { return refNow },
		}
		if _, err := app.RunInit(context.Background(), g, app.InitOptions{
			NonInteractive: true,
			FixtureDirs:    []string{fixture},
			LLMProvider:    "openai",
			LLMURL:         llmSrv.URL,
			LLMAPIKey:      "sk-test-mock-llm-key-1234567890123456",
		}); err != nil {
			t.Fatalf("[%s] RunInit: %v", name, err)
		}
		rep, err := app.RunAudit(context.Background(), g, app.AuditOptions{
			ExportJSONLPath: filepath.Join(dir, "findings.jsonl"),
			ExportSARIFPath: filepath.Join(dir, "findings.sarif"),
		})
		if err != nil {
			t.Fatalf("[%s] RunAudit: %v", name, err)
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if v := leaked(out.String() + string(raw)); v != "" {
			t.Fatalf("[%s] fixture value %q in output or report", name, v)
		}
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if v := leaked(string(b)); v != "" {
				t.Errorf("[%s] fixture value %q written to %s", name, v, filepath.Base(p))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	noLLM := run("no-llm", true)
	withLLM := run("llm", false)
	mu.Lock()
	calls := llmCalls
	mu.Unlock()
	if calls == 0 {
		t.Fatal("mock LLM was not called")
	}

	byRule := make(map[string]int)
	for _, f := range noLLM.Findings {
		byRule[f.RuleID]++
		t.Logf("%-40s %-8s %s", f.RuleID, f.Severity, f.Title)
	}
	t.Logf("zero trust %s", noLLM.ZeroTrust.Summary())
	for _, law := range noLLM.ZeroTrust.Laws {
		t.Logf("  %s %s %d findings: %s", law.ID, law.Status, len(law.FindingIDs), law.Summary)
	}
	if got := noLLM.ZeroTrust.Summary(); got != "19/100 · 4/6" {
		t.Errorf("ZeroTrust = %q, want 19/100 · 4/6", got)
	}
	// win-01 could not read two ACLs (win_acl partial), which ZT-06 depends on.
	for _, law := range noLLM.ZeroTrust.Laws {
		if partial := strings.HasSuffix(law.Summary, " · 1 host partially collected"); partial != (law.ID == core.LawZT06) {
			t.Errorf("%s summary = %q", law.ID, law.Summary)
		}
	}
	for rule, n := range map[string]int{
		"zt02.public_rdp":                      1,
		"zt05.windows_rdp_without_nla":         1,
		"zt05.windows_smb1_enabled":            1,
		"zt02.windows_firewall_disabled":       1,
		"zt06.windows_defender_realtime_off":   1,
		"zt06.windows_user_writable_autostart": 4,
		"zt02.public_management_panel":         1,
		"zt02.public_winrm":                    0,
		"zt02.public_smb":                      0,
	} {
		if byRule[rule] != n {
			t.Errorf("%s findings = %d, want %d", rule, byRule[rule], n)
		}
	}
	if byRule["secrets.credential_file"] == 0 {
		t.Error("no credential file findings")
	}

	if len(withLLM.Findings) != len(noLLM.Findings) {
		t.Fatalf("finding count: llm %d vs no-llm %d", len(withLLM.Findings), len(noLLM.Findings))
	}
	if noLLM.ZeroTrust.Summary() != withLLM.ZeroTrust.Summary() {
		t.Fatalf("ZeroTrust: %q vs %q", noLLM.ZeroTrust.Summary(), withLLM.ZeroTrust.Summary())
	}
	for i := range noLLM.Findings {
		a, b := noLLM.Findings[i], withLLM.Findings[i]
		if a.Fingerprint != b.Fingerprint || a.RuleID != b.RuleID || a.Title != b.Title || a.Severity != b.Severity ||
			a.Reachability.Level != b.Reachability.Level || a.Remediation.TemplateID != b.Remediation.TemplateID ||
			strings.Join(a.Remediation.Commands, "\n") != strings.Join(b.Remediation.Commands, "\n") {
			t.Fatalf("rank %d differs:\nno-llm: %s %s %s\nllm:    %s %s %s", i+1, a.Title, a.Severity, a.Fingerprint, b.Title, b.Severity, b.Fingerprint)
		}
		if a.AIExplanation != "" {
			t.Errorf("--no-llm finding %s has an AI explanation", a.ShortID())
		}
	}
}

// rewriteWindowsSections replaces, in kyuu-windows/1 output, the whole body of each section in
// bodies and only the status record of each section in statuses.
func rewriteWindowsSections(t *testing.T, out string, bodies, statuses map[string]string) string {
	t.Helper()
	pending := make(map[string]bool)
	for name := range bodies {
		pending[name] = true
	}
	for name := range statuses {
		pending[name] = true
	}
	var b strings.Builder
	section, skip := "", false
	for _, line := range strings.SplitAfter(out, "\n") {
		marker := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(marker, "===KYUU_") {
			b.WriteString(line)
			section = strings.TrimSuffix(strings.TrimPrefix(marker, "===KYUU_SECTION:"), "===")
			body, replaced := bodies[section]
			if replaced {
				b.WriteString(body)
				delete(pending, section)
			}
			skip = replaced
			continue
		}
		if skip {
			continue
		}
		if status, ok := statuses[section]; ok && strings.HasPrefix(marker, "status|") {
			b.WriteString(status)
			delete(pending, section)
			continue
		}
		b.WriteString(line)
	}
	if len(pending) != 0 {
		t.Fatalf("sections not found: %v", pending)
	}
	return b.String()
}

// windowsStandardModeOutput rewrites the win-01 output as collected by an account without
// administrator rights: credential files of other profiles, scheduled tasks hidden from the
// account, the SMB server configuration and the WinRM service settings cannot be read.
func windowsStandardModeOutput(t *testing.T, out string) string {
	t.Helper()
	rewritten := rewriteWindowsSections(t, out, map[string]string{
		"win_credential_files": "scan|user\nstatus|partial|requires_admin\n",
		"win_smb": "kv|cfg_state|denied\nkv|smb1_registry|1\nkv|smb1_driver_present|True\nkv|smb1_driver_start|3\n" +
			"kv|smb1_client_driver_start|3\nstatus|partial|server_configuration\n",
		"win_winrm": "listener|*|HTTP|5985|1||registry\nstatus|partial|wsman_requires_admin\n",
	}, map[string]string{
		"win_tasks": "status|partial|requires_admin\n",
	})
	standard := strings.Replace(rewritten, "\nelevated=True\n", "\nelevated=False\n", 1)
	if standard == rewritten {
		t.Fatal("elevated flag not found")
	}
	return standard
}

// TestAudit_WindowsPartialCollection audits hosts whose collection is incomplete: a host where no
// section could be read, and the Windows fixture collected without administrator rights.
func TestAudit_WindowsPartialCollection(t *testing.T) {
	refNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	audit := func(t *testing.T, output string) *core.AuditReport {
		t.Helper()
		dir := t.TempDir()
		fixture := filepath.Join(dir, "win-02")
		if err := os.MkdirAll(fixture, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fixture, "collector_output.txt"), []byte(output), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		g := app.GlobalOptions{
			ConfigPath: filepath.Join(dir, "kyuu.yaml"),
			NoLLM:      true,
			NoColor:    true,
			Passphrase: "windows-partial-passphrase",
			Stdout:     &out,
			Stderr:     &out,
			Now:        func() time.Time { return refNow },
		}
		if _, err := app.RunInit(context.Background(), g, app.InitOptions{NonInteractive: true, FixtureDirs: []string{fixture}}); err != nil {
			t.Fatalf("RunInit: %v", err)
		}
		rep, err := app.RunAudit(context.Background(), g, app.AuditOptions{NoNotify: true})
		if err != nil {
			t.Fatalf("RunAudit: %v", err)
		}
		t.Logf("zero trust %s", rep.ZeroTrust.Summary())
		for _, law := range rep.ZeroTrust.Laws {
			t.Logf("  %s %s %d findings: %s", law.ID, law.Status, len(law.FindingIDs), law.Summary)
		}
		return rep
	}
	law := func(t *testing.T, rep *core.AuditReport, id core.ZeroTrustLawID) core.ZeroTrustLawAssessment {
		t.Helper()
		for _, l := range rep.ZeroTrust.Laws {
			if l.ID == id {
				return l
			}
		}
		t.Fatalf("law %s missing", id)
		return core.ZeroTrustLawAssessment{}
	}

	t.Run("unavailable", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "zerotrust", "testdata", "win-unavailable", "collector_output.txt"))
		if err != nil {
			t.Fatal(err)
		}
		rep := audit(t, string(raw))
		if got := rep.ZeroTrust.Summary(); got != "N/A · 0/6" {
			t.Errorf("ZeroTrust = %q, want N/A · 0/6", got)
		}
		for _, l := range rep.ZeroTrust.Laws {
			if l.Status != core.ZTNotAssessed {
				t.Errorf("%s = %s %q, want not assessed", l.ID, l.Status, l.Summary)
			}
		}
	})

	t.Run("standard", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01", "collector_output.txt"))
		if err != nil {
			t.Fatal(err)
		}
		rep := audit(t, windowsStandardModeOutput(t, string(raw)))
		for _, f := range rep.Findings {
			if f.RuleID == "secrets.credential_file" {
				t.Fatalf("credential file finding without file records: %s", f.Title)
			}
		}
		if l := law(t, rep, core.LawZT01); l.Status != core.ZTNotAssessed || l.Score != nil {
			t.Errorf("ZT-01 = %s %q, want not assessed", l.Status, l.Summary)
		}
		// ZT-06 reads the scheduled tasks, which an account without administrator rights sees only in part.
		for _, id := range []core.ZeroTrustLawID{core.LawZT05, core.LawZT06} {
			if l := law(t, rep, id); l.Status == core.ZTNotAssessed || !strings.HasSuffix(l.Summary, " · 1 host partially collected") {
				t.Errorf("%s = %s %q, want assessed with the partially collected host noted", id, l.Status, l.Summary)
			}
		}
		if l := law(t, rep, core.LawZT02); l.Status == core.ZTNotAssessed || strings.Contains(l.Summary, "partially collected") {
			t.Errorf("ZT-02 = %s %q, want assessed from complete sections", l.Status, l.Summary)
		}
	})

	// Windows Server without Defender (and without Security Center), on win-01 with all ACLs read:
	// the section is complete, so ZT-06 assesses the host, and there is no Defender whose real-time
	// protection could be off.
	t.Run("defender not installed", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01", "collector_output.txt"))
		if err != nil {
			t.Fatal(err)
		}
		rep := audit(t, rewriteWindowsSections(t, string(raw), map[string]string{
			"win_defender": "kv|installed|False\nkv|available|False\nkv|av_state|unavailable\nstatus|ok|\n",
		}, map[string]string{
			"win_acl": "status|ok|\n",
		}))
		for _, f := range rep.Findings {
			if f.RuleID == "zt06.windows_defender_realtime_off" {
				t.Errorf("Defender finding on a host without Defender: %s", f.Title)
			}
		}
		if l := law(t, rep, core.LawZT06); l.Status == core.ZTNotAssessed || strings.Contains(l.Summary, "partially collected") {
			t.Errorf("ZT-06 = %s %q, want assessed from complete sections", l.Status, l.Summary)
		}
	})

	// Security Center could not be read: another antivirus product may protect the host, so
	// real-time protection is not reported off, and ZT-06 leaves the host out.
	t.Run("antivirus products unknown", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "windows_fixtures", "win-01", "collector_output.txt"))
		if err != nil {
			t.Fatal(err)
		}
		out := strings.Replace(string(raw), "kv|av_state|ok\nstatus|ok|\n", "kv|av_state|denied\nstatus|partial|antivirus_products\n", 1)
		if out == string(raw) {
			t.Fatal("av_state of win-01 not found")
		}
		rep := audit(t, rewriteWindowsSections(t, out, nil, map[string]string{"win_acl": "status|ok|\n"}))
		for _, f := range rep.Findings {
			if f.RuleID == "zt06.windows_defender_realtime_off" {
				t.Errorf("Defender finding while other antivirus products are unknown: %s", f.Title)
			}
		}
		if l := law(t, rep, core.LawZT06); l.Status == core.ZTNotAssessed || !strings.HasSuffix(l.Summary, " · 1 host partially collected") {
			t.Errorf("ZT-06 = %s %q, want assessed with the partially collected host noted", l.Status, l.Summary)
		}
	})
}

func TestAuditRescanPrunesStaleFactsForDashboardAndMCPParity(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "kyuu.db")
	ledgerPath := filepath.Join(tmp, "ledger.jsonl")
	fixtureDir := filepath.Join(tmp, "host-01")
	if err := os.MkdirAll(fixtureDir, 0o755); err != nil {
		t.Fatal(err)
	}

	writeFixture := func(priv bool) {
		t.Helper()
		containers := `[{"name":"web","image":"nginx:alpine","user":"1000:1000","privileged":false,"docker_sock_mounted":false}]`
		if priv {
			containers = `[{"name":"web","image":"nginx:alpine","user":"1000:1000","privileged":false,"docker_sock_mounted":false},{"name":"worker","image":"alpine:3.20","user":"0:0","privileged":true,"docker_sock_mounted":false}]`
		}
		snap := `{"host_id":"host-01","hostname":"host-01","public_ip":"203.0.113.55","collected_at":"2026-12-10T12:00:00Z","os":{"id":"ubuntu","version_id":"24.04"},"containers":` + containers + `}`
		if err := os.WriteFile(filepath.Join(fixtureDir, "host_snapshot.json"), []byte(snap), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = dbPath
	cfg.Storage.LedgerPath = ledgerPath
	cfg.Targets = []core.TargetConfig{{ID: "host-01", Type: core.TargetTypeFixture, FixturePath: fixtureDir}}

	g := app.GlobalOptions{
		NoLLM:  true,
		Now:    func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) },
		Stdout: io.Discard,
		Stderr: io.Discard,
	}

	// Scan 1: 1 compliant + 1 privileged container -> ZT-06 = 50.
	writeFixture(true)
	rep1, err := app.RunAuditWithConfig(ctx, g, &cfg, app.AuditOptions{Quiet: true})
	if err != nil {
		t.Fatalf("scan 1: %v", err)
	}
	if rep1.ZeroTrust.Summary() != "83/100 · 3/6" {
		t.Fatalf("scan 1 ZeroTrust = %q, want \"83/100 · 3/6\"", rep1.ZeroTrust.Summary())
	}

	// Scan 2: privileged worker removed -> ZT-06 = 100 (100/100 · 3/6), AND stored facts must match!
	writeFixture(false)
	rep2, err := app.RunAuditWithConfig(ctx, g, &cfg, app.AuditOptions{Quiet: true})
	if err != nil {
		t.Fatalf("scan 2: %v", err)
	}
	if rep2.ZeroTrust.Summary() != "100/100 · 3/6" {
		t.Fatalf("scan 2 ZeroTrust = %q, want \"100/100 · 3/6\"", rep2.ZeroTrust.Summary())
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	storedFacts, err := st.ListFacts(ctx, "host-01", "container.runtime")
	if err != nil {
		t.Fatal(err)
	}
	if len(storedFacts) != 1 || storedFacts[0].Key != "web" {
		t.Fatalf("stale container.runtime fact was not pruned on rescan: %+v", storedFacts)
	}
}
