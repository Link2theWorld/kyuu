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
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile/credfiletest"
)

// TestAudit_CredentialFiles_NoLLMParity_NoSecretValues audits a synthetic host with AI tool,
// cloud and gateway credential files. Findings must be identical with and without an LLM, and
// no credential value may reach reports, exports, stored state, logs or the LLM request.
func TestAudit_CredentialFiles_NoLLMParity_NoSecretValues(t *testing.T) {
	root := filepath.Join(t.TempDir(), "credhost")
	m := credfiletest.Materialize(t, root)
	refNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	leaked := func(s string) bool {
		for _, v := range m.Secrets {
			if strings.Contains(s, v) {
				return true
			}
		}
		return false
	}

	var (
		mu       sync.Mutex
		llmCalls int
	)
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if leaked(string(body)) {
			t.Error("credential value sent to the LLM")
		}
		mu.Lock()
		llmCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"choices": [{"message": {"role": "assistant", "content": "{\"template_id\":\"ZT-01/env-token-rotate\",\"explanation\":\"Rotate the stored credential on HOST_01.\"}"}}],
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
			Passphrase: "credfile-parity-passphrase",
			Stdout:     &out,
			Stderr:     &out,
			Now:        func() time.Time { return refNow },
		}
		if _, err := app.RunInit(context.Background(), g, app.InitOptions{
			NonInteractive: true,
			FixtureDirs:    []string{root},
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
		if leaked(out.String()) {
			t.Fatalf("[%s] credential value printed", name)
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if leaked(string(raw)) {
			t.Fatalf("[%s] credential value in the audit report", name)
		}
		// Config, vault, state database, ledger and exports.
		err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || d.IsDir() {
				return walkErr
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if leaked(string(b)) {
				t.Errorf("[%s] credential value written to %s", name, filepath.Base(p))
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
	}
	// Only their owners read the other twelve.
	if byRule[secrets.RuleCredentialFile] != 1 || byRule[secrets.RuleLLMGatewayKey] != 1 {
		t.Fatalf("credential findings by rule = %v", byRule)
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
