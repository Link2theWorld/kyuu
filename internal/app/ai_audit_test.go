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
)

// TestAudit_AIHostFixture_NoLLMParity audits the synthetic self-hosted AI host (Open WebUI, LiteLLM,
// MCP Inspector, Ollama). It must yield ZT-02 exposure and config findings with identical results with
// and without an LLM, and no container environment value may reach reports, stored state or the LLM.
func TestAudit_AIHostFixture_NoLLMParity(t *testing.T) {
	fixture, err := filepath.Abs(filepath.Join("..", "zerotrust", "testdata", "ai-host"))
	if err != nil {
		t.Fatal(err)
	}
	refNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	const synthMarker = "kyuu_synth_"

	var (
		mu       sync.Mutex
		llmCalls int
	)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), synthMarker) {
			t.Error("container environment value sent to the LLM")
		}
		mu.Lock()
		llmCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"choices": [{"message": {"role": "assistant", "content": "{\"template_id\":\"ZT-02/panel-tunnel-isolate\",\"explanation\":\"Keep the service on loopback on HOST_01.\"}"}}],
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
			Passphrase: "ai-host-parity-passphrase",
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
			NoNotify:        true,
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
		if strings.Contains(out.String()+string(raw), synthMarker) {
			t.Fatalf("[%s] container environment value in output or report", name)
		}
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if strings.Contains(string(b), synthMarker) {
				t.Errorf("[%s] container environment value written to %s", name, filepath.Base(p))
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

	byTitle := make(map[string]core.RiskLevel)
	for _, f := range noLLM.Findings {
		byTitle[f.Title] = f.Severity
	}
	for title, sev := range map[string]core.RiskLevel{
		"LiteLLM 4000 open to the internet":                              core.RiskCritical,
		"Open WebUI 3000 open to the internet":                           core.RiskCritical,
		"Ollama 11434 open to the internet":                              core.RiskHigh,
		"Open WebUI sign-up open · default role user":                    core.RiskCritical,
		"LiteLLM models editable through the API · admin UI without SSO": core.RiskMedium,
		"MCP Inspector proxy auth off":                                   core.RiskHigh,
		"MCP Inspector 6277 listening on 10.0.0.5":                       core.RiskHigh,
	} {
		got, ok := byTitle[title]
		if !ok {
			t.Errorf("missing finding %q", title)
			continue
		}
		if got != sev {
			t.Errorf("%q severity = %s, want %s", title, got, sev)
		}
	}
	for _, law := range noLLM.ZeroTrust.Laws {
		if law.ID == core.LawZT02 && len(law.FindingIDs) == 0 {
			t.Errorf("ZT-02 has no findings: %s", law.Summary)
		}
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
			t.Fatalf("rank %d differs:\nno-llm: %s %s %q %q\nllm:    %s %s %q %q", i+1, a.Title, a.Severity, a.Remediation.TemplateID, a.Remediation.Commands, b.Title, b.Severity, b.Remediation.TemplateID, b.Remediation.Commands)
		}
		if a.AIExplanation != "" {
			t.Errorf("--no-llm finding %s has an AI explanation", a.ShortID())
		}
	}
}
