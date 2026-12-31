package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func repoFixturesDir(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures"))
	if err != nil {
		t.Fatalf("resolve demo/fixtures: %v", err)
	}
	return abs
}

func assertCopyRules(t *testing.T, label, text string) {
	t.Helper()
	if err := ui.ValidateCopy(text); err != nil {
		t.Errorf("%s violated copy rules: %v\nOutput:\n%s", label, err, text)
	}
}

func TestInit_VaultEncryption_TargetScripts_AndStrictDefaults(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	cfgPath := filepath.Join(tmpDir, "kyuu.yaml")
	scriptsDir := filepath.Join(tmpDir, "exported-scripts")

	var stdout, stderr bytes.Buffer
	g := app.GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Passphrase: "unit-test-vault-passphrase",
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	const (
		discordSecretURL = "https://discord.example.test/api/webhooks/11111/super_secret_discord_tok"
		slackSecretURL   = "https://hooks.slack.com/services/T123456/B123456/superSecretSlackToken1234"
		tgSecretToken    = "999888777:AAH_super_secret_telegram_bot_token"
		llmSecretAPIKey  = "sk-proj-superSecretOpenAIKeyForTestOnly123456"
	)

	res, err := app.RunInit(context.Background(), g, app.InitOptions{
		NonInteractive:       true,
		Hosts:                []string{"prod-01=kyuu-ro@203.0.113.55:2222"},
		FixtureDirs:          []string{repoFixturesDir(t)},
		GitHubUsers:          []string{"alice"},
		TrustedKeys:          []string{"SHA256:KyuuTrustedAliceEd25519KeyFingerprint000001"},
		NtfyURL:              "https://:tk_ntfy_secret_token@ntfy.sh/kyuu-personal-topic",
		DiscordWebhook:       discordSecretURL,
		SlackWebhook:         slackSecretURL,
		TelegramToken:        tgSecretToken,
		TelegramChat:         "-100123456",
		LLMProvider:          "openai",
		LLMURL:               "http://127.0.0.1:19999",
		LLMModel:             "gpt-4o-mini",
		LLMAPIKey:            llmSecretAPIKey,
		WriteTargetScriptDir: scriptsDir,
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}

	assertCopyRules(t, "kyuu init stdout", stdout.String())

	// External view MUST default strictly to 'none' unless explicitly chosen.
	if res.ExternalViewMode != core.ExternalViewNone {
		t.Fatalf("ExternalViewMode = %q, want %q", res.ExternalViewMode, core.ExternalViewNone)
	}
	if !strings.Contains(stdout.String(), "Shodan InternetDB · non-commercial · weekly · sends IP") {
		t.Errorf("expected factual Shodan InternetDB tradeoff in init output:\n%s", stdout.String())
	}

	// Verify zero plaintext secrets exist anywhere in kyuu.yaml.
	rawYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read kyuu.yaml: %v", err)
	}
	yamlStr := string(rawYAML)
	for _, secret := range []string{
		discordSecretURL,
		"super_secret_discord_tok",
		slackSecretURL,
		"superSecretSlackToken1234",
		tgSecretToken,
		llmSecretAPIKey,
		"tk_ntfy_secret_token",
	} {
		if strings.Contains(yamlStr, secret) {
			t.Fatalf("plaintext secret %q leaked into kyuu.yaml:\n%s", secret, yamlStr)
		}
	}

	loadedCfg, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if loadedCfg.ExternalView.Mode != core.ExternalViewNone {
		t.Errorf("loaded external_view.mode = %q, want none", loadedCfg.ExternalView.Mode)
	}
	if len(loadedCfg.Targets) != 4 {
		t.Errorf("targets count = %d, want 4 (1 ssh + 3 golden fixtures)", len(loadedCfg.Targets))
	}

	// Verify encrypted Vault unlocks ONLY with the correct passphrase and holds all secrets.
	if _, err := security.OpenVault(res.VaultPath, "wrong-passphrase"); !errors.Is(err, security.ErrVaultDecryptFailed) {
		t.Fatalf("expected ErrVaultDecryptFailed on wrong passphrase, got %v", err)
	}
	vault, err := security.OpenVault(res.VaultPath, "unit-test-vault-passphrase")
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	if got, _ := vault.Get("notifier_discord_webhook"); got != discordSecretURL {
		t.Errorf("vault discord webhook = %q, want %q", got, discordSecretURL)
	}
	if got, _ := vault.Get("notifier_slack_webhook"); got != slackSecretURL {
		t.Errorf("vault slack webhook = %q, want %q", got, slackSecretURL)
	}
	if got, _ := vault.Get("notifier_telegram_token"); got != tgSecretToken {
		t.Errorf("vault telegram token = %q, want %q", got, tgSecretToken)
	}
	if got, _ := vault.Get("notifier_ntfy_token"); got != "tk_ntfy_secret_token" {
		t.Errorf("vault ntfy token = %q, want tk_ntfy_secret_token", got)
	}
	if got, _ := vault.Get("llm_api_key"); got != llmSecretAPIKey {
		t.Errorf("vault llm api key = %q, want %q", got, llmSecretAPIKey)
	}
	if !vault.Has("canary_hmac_secret") {
		t.Errorf("expected canary_hmac_secret in vault")
	}

	// Verify exported read-only target onboarding scripts.
	initScript, err := os.ReadFile(res.TargetInitScriptPath)
	if err != nil {
		t.Fatalf("read target init script: %v", err)
	}
	if !strings.Contains(string(initScript), `KYUU_USER="kyuu-ro"`) || !strings.Contains(string(initScript), "POST=0") {
		t.Errorf("exported kyuu-target-init.sh missing kyuu-ro or POST=0 guardrails")
	}
	if _, err := os.Stat(res.CollectorScriptPath); err != nil {
		t.Errorf("missing kyuu-readonly-collect.sh at %s: %v", res.CollectorScriptPath, err)
	}

	// Verify hash-chain Audit Ledger entry.
	ledger, err := security.OpenLedger(res.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger failed: %v", err)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) != 1 || entries[0].Action != "config.init" {
		t.Fatalf("unexpected ledger entries: %+v (err=%v)", entries, err)
	}
}

func TestInit_InteractiveWizardPrompts(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	cfgPath := filepath.Join(tmpDir, "kyuu.yaml")

	wizardInput := strings.Join([]string{
		"edge-01=kyuu-ro@198.51.100.10:22", // Target SSH host
		"",                                 // SSH private key (generate one)
		"alice",                            // GitHub user
		"https://ntfy.sh/kyuu-wizard-test", // ntfy URL
		"",                                 // Discord webhook (skip)
		"korean",                           // language of messages, asked again
		"KO",                               // language of messages
		"none",                             // LLM API key: none = no LLM
		"",                                 // External view -> default none
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	g := app.GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Passphrase: "wizard-passphrase-123",
		Stdin:      strings.NewReader(wizardInput),
		Stdout:     &stdout,
		Stderr:     &stderr,
	}

	res, err := app.RunInit(context.Background(), g, app.InitOptions{
		NonInteractive: false,
	})
	if err != nil {
		t.Fatalf("interactive RunInit failed: %v", err)
	}
	assertCopyRules(t, "interactive wizard stdout", stdout.String())
	if res.ExternalViewMode != core.ExternalViewNone {
		t.Fatalf("wizard default ExternalViewMode = %q, want none", res.ExternalViewMode)
	}
	if res.TargetsConfigured != 1 || res.NotifiersConfigured != 1 {
		t.Fatalf("unexpected wizard result: %+v", res)
	}
	if cfg, err := core.LoadConfig(cfgPath); err != nil || cfg.Notifiers.Language != "ko" {
		t.Fatalf("language of messages: %+v, %v", cfg, err)
	}
}

func TestAudit_NoLLMvsMockOpenAIAndOllamaParity_Webhooks_Exports_AndGitHubIssue(t *testing.T) {
	fixturesDir := repoFixturesDir(t)
	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// 1. Mock Discord & ntfy notification receivers.
	var (
		webhookMu    sync.Mutex
		discordCalls int
		ntfyCalls    int
	)
	notifySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		webhookMu.Lock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/discord"):
			discordCalls++
			if strings.Contains(string(body), "kyuu_synth_") {
				t.Errorf("raw secret value leaked into Discord payload: %s", string(body))
			}
		case strings.HasPrefix(r.URL.Path, "/ntfy"):
			ntfyCalls++
		}
		webhookMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer notifySrv.Close()

	// 2. Mock OpenAI /v1/chat/completions server verifying semantic redaction in outbound prompts.
	var openAICalls int
	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq, _ := io.ReadAll(r.Body)
		reqStr := string(rawReq)
		for _, forbidden := range []string{"kyuu_synth_", "203.0.113.", "deploy_old", "legacy_admin", "host-01", "host-02", "host-03", "/home/deploy_old", "/data/coolify"} {
			if strings.Contains(reqStr, forbidden) {
				t.Errorf("unredacted sensitive token %q sent to mock OpenAI: %s", forbidden, reqStr)
			}
		}
		webhookMu.Lock()
		openAICalls++
		webhookMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"choices": [{"message": {"role": "assistant", "content": "{\"template_id\":\"NDAY-01/upgrade-package\",\"explanation\":\"Service on HOST_01 is reachable and requires immediate patching.\"}"}}],
			"usage": {"prompt_tokens": 120, "completion_tokens": 24, "total_tokens": 144}
		}`))
	}))
	defer openAISrv.Close()

	// 3. Mock Ollama /api/chat server.
	var ollamaCalls int
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawReq, _ := io.ReadAll(r.Body)
		for _, forbidden := range []string{"kyuu_synth_", "203.0.113.", "deploy_old", "legacy_admin", "host-01", "host-02", "host-03", "/home/deploy_old", "/data/coolify"} {
			if strings.Contains(string(rawReq), forbidden) {
				t.Errorf("unredacted sensitive token %q sent to mock Ollama: %s", forbidden, string(rawReq))
			}
		}
		webhookMu.Lock()
		ollamaCalls++
		webhookMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "llama3.2",
			"message": {"role": "assistant", "content": "{\"template_id\":\"NDAY-01/upgrade-package\",\"explanation\":\"Local Ollama explanation for HOST_01 finding.\"}"},
			"prompt_eval_count": 100,
			"eval_count": 18
		}`))
	}))
	defer ollamaSrv.Close()

	// 4. Mock GitHub Issues REST API server.
	var ghIssuesCreated int
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/labels") {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"kyuu:critical","color":"8B5000"}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/issues") {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "kyuu_synth_") {
				t.Errorf("raw secret leaked in GitHub Issue body: %s", string(body))
			}
			webhookMu.Lock()
			ghIssuesCreated++
			webhookMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":42,"html_url":"https://github.com/acme/infra/issues/42","title":"[CRITICAL] Jenkins 2.441"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ghSrv.Close()

	runVariant := func(name, provider, llmURL string, noLLMFlag bool) (*core.AuditReport, string, string) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "kyuu.yaml")
		var initOut, auditOut bytes.Buffer
		g := app.GlobalOptions{
			ConfigPath:       cfgPath,
			NoLLM:            noLLMFlag,
			NoColor:          true,
			Passphrase:       "parity-passphrase",
			Stdout:           &initOut,
			Stderr:           io.Discard,
			GitHubAPIBaseURL: ghSrv.URL,
			Now:              func() time.Time { return refNow },
		}

		_, err := app.RunInit(context.Background(), g, app.InitOptions{
			NonInteractive: true,
			FixtureDirs:    []string{fixturesDir},
			DiscordWebhook: notifySrv.URL + "/discord-hook",
			NtfyURL:        notifySrv.URL + "/ntfy-topic",
			GitHubToken:    "ghp_mockTokenForUnitTests1234567890",
			LLMProvider:    provider,
			LLMURL:         llmURL,
			LLMAPIKey:      "sk-test-mock-llm-key-1234567890123456",
			ExternalView:   "external_probe",
		})
		if err != nil {
			t.Fatalf("[%s] RunInit: %v", name, err)
		}

		g.Stdout = &auditOut
		jsonlPath := filepath.Join(dir, "findings.jsonl")
		sarifPath := filepath.Join(dir, "findings.sarif")

		rep, err := app.RunAudit(context.Background(), g, app.AuditOptions{
			ExportJSONLPath: jsonlPath,
			ExportSARIFPath: sarifPath,
		})
		if err != nil {
			t.Fatalf("[%s] RunAudit: %v", name, err)
		}
		assertCopyRules(t, name+" audit stdout", auditOut.String())
		return rep, jsonlPath, sarifPath
	}

	repNoLLM, jsonlPath, sarifPath := runVariant("no-llm", "openai", openAISrv.URL, true)
	repOpenAI, _, _ := runVariant("openai", "openai", openAISrv.URL, false)
	repOllama, _, _ := runVariant("ollama", "ollama", ollamaSrv.URL, false)

	// Verify --no-llm made zero LLM calls while OpenAI and Ollama ran.
	webhookMu.Lock()
	gotOpenAI, gotOllama, gotDiscord, gotNtfy := openAICalls, ollamaCalls, discordCalls, ntfyCalls
	webhookMu.Unlock()
	if gotOpenAI == 0 || gotOllama == 0 {
		t.Fatalf("expected mock LLM servers to be called: openai=%d ollama=%d", gotOpenAI, gotOllama)
	}
	if gotDiscord != 3 || gotNtfy != 3 {
		t.Fatalf("expected 3 Discord and 3 ntfy deliveries across 3 variants, got discord=%d ntfy=%d", gotDiscord, gotNtfy)
	}

	// Verify 100% deterministic parity across --no-llm, OpenAI, and Ollama runs!
	if len(repNoLLM.Findings) != 15 {
		t.Fatalf("expected 15 golden findings, got %d", len(repNoLLM.Findings))
	}
	if repNoLLM.ZeroTrust.Summary() != "47/100 · 3/6" {
		t.Fatalf("ZeroTrust = %q, want 47/100 · 3/6", repNoLLM.ZeroTrust.Summary())
	}
	for _, other := range []*core.AuditReport{repOpenAI, repOllama} {
		if len(other.Findings) != len(repNoLLM.Findings) {
			t.Fatalf("finding count mismatch: %d vs %d", len(other.Findings), len(repNoLLM.Findings))
		}
		if other.ZeroTrust.Summary() != repNoLLM.ZeroTrust.Summary() {
			t.Fatalf("ZeroTrust mismatch: %q vs %q", other.ZeroTrust.Summary(), repNoLLM.ZeroTrust.Summary())
		}
		if len(other.PushFindings) != 5 || len(repNoLLM.PushFindings) != 5 {
			t.Fatalf("expected Top 5 push slice, got %d vs %d", len(other.PushFindings), len(repNoLLM.PushFindings))
		}
		for i := range repNoLLM.Findings {
			a, b := repNoLLM.Findings[i], other.Findings[i]
			if a.Fingerprint != b.Fingerprint || a.RuleID != b.RuleID || a.Severity != b.Severity ||
				a.Reachability.Level != b.Reachability.Level || a.Remediation.TemplateID != b.Remediation.TemplateID ||
				strings.Join(a.Remediation.Commands, "\n") != strings.Join(b.Remediation.Commands, "\n") {
				t.Fatalf("rank %d parity violation between --no-llm and LLM:\nno-llm: %+v\nllm:    %+v", i+1, a, b)
			}
			if a.AIExplanation != "" {
				t.Errorf("--no-llm finding %s unexpectedly had AIExplanation=%q", a.ShortID(), a.AIExplanation)
			}
			if b.AIExplanation == "" || strings.Contains(b.AIExplanation, "HOST_01") {
				t.Errorf("LLM finding %s failed placeholder restoration: AIExplanation=%q", b.ShortID(), b.AIExplanation)
			}
		}
	}

	// Verify SARIF v2.1.0 has ONLY the 5 repo findings and 0 host findings.
	rawSARIF, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read SARIF: %v", err)
	}
	if strings.Contains(string(rawSARIF), "kyuu_synth_") {
		t.Fatalf("raw secret value leaked into SARIF file")
	}
	var sarifDoc exporters.SARIFLog
	if err := json.Unmarshal(rawSARIF, &sarifDoc); err != nil {
		t.Fatalf("decode SARIF: %v", err)
	}
	if len(sarifDoc.Runs) != 1 || len(sarifDoc.Runs[0].Results) != 5 {
		t.Fatalf("SARIF results = %d, want strictly 5 repo findings", len(sarifDoc.Runs[0].Results))
	}
	for _, sr := range sarifDoc.Runs[0].Results {
		if sr.Properties["assetScope"] != "repo" {
			t.Errorf("non-repo finding exported to SARIF: %+v", sr)
		}
	}

	// Verify JSONL has all 15 sanitized findings and zero raw secrets.
	rawJSONL, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read JSONL: %v", err)
	}
	if strings.Contains(string(rawJSONL), "kyuu_synth_") {
		t.Fatalf("raw secret value leaked into JSONL file")
	}
	parsedJSONL, err := exporters.ReadFindingsJSONL(bytes.NewReader(rawJSONL))
	if err != nil || len(parsedJSONL) != 15 {
		t.Fatalf("JSONL findings = %d (err=%v), want 15", len(parsedJSONL), err)
	}

	// Verify the self-contained HTML export is written during a normal audit and stays sanitized.
	issueDir := filepath.Dir(jsonlPath)
	htmlPath := filepath.Join(issueDir, "audit-report.html")
	gHTML := app.GlobalOptions{
		ConfigPath: filepath.Join(issueDir, "kyuu.yaml"),
		NoLLM:      true,
		NoColor:    true,
		Passphrase: "parity-passphrase",
		Stdout:     io.Discard,
		Stderr:     io.Discard,
		Now:        func() time.Time { return refNow },
	}
	if _, err := app.RunAudit(context.Background(), gHTML, app.AuditOptions{
		Quiet:          true,
		ExportHTMLPath: htmlPath,
	}); err != nil {
		t.Fatalf("RunAudit --export-html: %v", err)
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read HTML export: %v", err)
	}
	htmlText := string(rawHTML)
	for _, want := range []string{"Audit report", "Zero Trust posture", "Jenkins 2.441", "Sanitized evidence"} {
		if !strings.Contains(htmlText, want) {
			t.Errorf("HTML export missing %q", want)
		}
	}
	if strings.Contains(htmlText, "kyuu_synth_") {
		t.Fatal("raw secret value leaked into HTML export")
	}

	// Verify GitHub Issue creation transitions finding to StatusTicketed.
	gIssue := app.GlobalOptions{
		ConfigPath:       filepath.Join(issueDir, "kyuu.yaml"),
		NoLLM:            true,
		NoColor:          true,
		Passphrase:       "parity-passphrase",
		Stdout:           io.Discard,
		Stderr:           io.Discard,
		GitHubAPIBaseURL: ghSrv.URL,
		Now:              func() time.Time { return refNow },
	}
	topShortID := repNoLLM.Findings[0].ShortID()
	repAfterIssue, err := app.RunAudit(context.Background(), gIssue, app.AuditOptions{
		OnlyNew:             true,
		CreateGitHubIssueID: topShortID,
		GitHubRepo:          "acme/infra",
	})
	if err != nil {
		t.Fatalf("RunAudit --create-github-issue: %v", err)
	}
	if ghIssuesCreated != 1 {
		t.Fatalf("ghIssuesCreated = %d, want 1", ghIssuesCreated)
	}
	if repAfterIssue.Findings[0].Status != core.StatusTicketed || repAfterIssue.Findings[0].TicketURL != "https://github.com/acme/infra/issues/42" {
		t.Fatalf("expected rank 1 finding to be ticketed, got status=%s url=%s",
			repAfterIssue.Findings[0].Status, repAfterIssue.Findings[0].TicketURL)
	}
}

func TestShow_TrapPlan_TrapTest_LiveServe_Ask_AndLedgerTamperCheck(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "kyuu.yaml")
	refNow := time.Now().UTC().Truncate(time.Second)

	var (
		alertMu         sync.Mutex
		intrusionEvents []string
		reconEvents     []string
	)
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		alertMu.Lock()
		if strings.Contains(text, "Decoy used") {
			intrusionEvents = append(intrusionEvents, text)
		} else if strings.Contains(strings.ToLower(text), "recon digest") {
			reconEvents = append(reconEvents, text)
		}
		alertMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "gpt-4o-mini",
			"choices": [{"message": {"role": "assistant", "content": "{\"template_id\":\"NDAY-01/upgrade-package\",\"explanation\":\"Expanded AI risk explanation for operator review.\"}"}}],
			"usage": {"prompt_tokens": 80, "completion_tokens": 12, "total_tokens": 92}
		}`))
	}))
	defer mockLLM.Close()

	g := app.GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Passphrase: "e2e-suite-passphrase",
		Stdout:     io.Discard,
		Stderr:     io.Discard,
		Now:        func() time.Time { return refNow },
	}

	initRes, err := app.RunInit(context.Background(), g, app.InitOptions{
		NonInteractive: true,
		FixtureDirs:    []string{repoFixturesDir(t)},
		DiscordWebhook: webhookSrv.URL + "/discord",
		LLMProvider:    "openai",
		LLMURL:         mockLLM.URL,
		LLMAPIKey:      "sk-test-mock-key-0000000000000000",
		ExternalView:   "external_probe",
	})
	if err != nil {
		t.Fatalf("RunInit: %v", err)
	}

	rep, err := app.RunAudit(context.Background(), g, app.AuditOptions{NoNotify: true, Quiet: true})
	if err != nil {
		t.Fatalf("RunAudit: %v", err)
	}
	shortID := rep.Findings[0].ShortID()

	// 1. kyuu show: default folded AI ("▸ AI") vs --ai expanded prose, plus --accept --expires 24h.
	var showFoldedBuf, showExpandedBuf bytes.Buffer
	g.Stdout = &showFoldedBuf
	if _, err := app.RunShow(context.Background(), g, app.ShowOptions{FindingID: shortID, ExpandAI: false}); err != nil {
		t.Fatalf("RunShow folded: %v", err)
	}
	assertCopyRules(t, "show folded", showFoldedBuf.String())
	if !strings.Contains(showFoldedBuf.String(), "▸ AI") || strings.Contains(showFoldedBuf.String(), "Expanded AI risk explanation") {
		t.Fatalf("expected folded AI marker without prose, got:\n%s", showFoldedBuf.String())
	}

	g.Stdout = &showExpandedBuf
	if _, err := app.RunShow(context.Background(), g, app.ShowOptions{FindingID: shortID, ExpandAI: true}); err != nil {
		t.Fatalf("RunShow --ai: %v", err)
	}
	assertCopyRules(t, "show expanded", showExpandedBuf.String())
	if !strings.Contains(showExpandedBuf.String(), "Expanded AI risk explanation") {
		t.Fatalf("expected expanded AI explanation with --ai, got:\n%s", showExpandedBuf.String())
	}

	// --accept without --expires MUST fail.
	g.Stdout = io.Discard
	if _, err := app.RunShow(context.Background(), g, app.ShowOptions{FindingID: shortID, Accept: true}); err == nil {
		t.Fatalf("expected --accept without --expires to fail")
	}
	acceptedFinding, err := app.RunShow(context.Background(), g, app.ShowOptions{
		FindingID: shortID,
		Accept:    true,
		Expires:   "24h",
	})
	if err != nil || acceptedFinding.Status != core.StatusAccepted || acceptedFinding.ExpiresAt == nil {
		t.Fatalf("RunShow --accept --expires 24h failed: finding=%+v err=%v", acceptedFinding, err)
	}

	// Allowlist the finding of the lowest rank.
	allowShortID := rep.Findings[len(rep.Findings)-1].ShortID()
	allowFinding, err := app.RunShow(context.Background(), g, app.ShowOptions{
		FindingID: allowShortID,
		Allowlist: true,
		Expires:   "7d",
	})
	if err != nil || allowFinding.Status != core.StatusAllowlisted {
		t.Fatalf("RunShow --allowlist failed: %+v err=%v", allowFinding, err)
	}

	// 2. kyuu ask: strictly read-only natural language query (--no-llm).
	var askBuf bytes.Buffer
	gAsk := g
	gAsk.NoLLM = true
	gAsk.Stdout = &askBuf
	askRes, err := app.RunAsk(context.Background(), gAsk, app.AskOptions{
		Query: "Find stale SSH keys and any public databases",
	})
	if err != nil {
		t.Fatalf("RunAsk: %v", err)
	}
	assertCopyRules(t, "kyuu ask stdout", askBuf.String())
	if !askRes.ReadOnly || len(askRes.Findings) < 2 {
		t.Fatalf("expected >= 2 findings (orphan SSH key + public Redis), got %d", len(askRes.Findings))
	}

	// 3. Start live `kyuu serve` daemon on ephemeral port 127.0.0.1:0.
	serveCtx, cancelServe := context.WithCancel(context.Background())
	defer cancelServe()
	readyCh := make(chan string, 1)
	serveErrCh := make(chan error, 1)

	gServe := g
	gServe.NoLLM = true
	gServe.Stdout = io.Discard
	gServe.Now = nil // real-time clock for live HTTP HMAC checks
	go func() {
		serveErrCh <- app.RunServe(serveCtx, gServe, app.ServeOptions{
			ListenAddr: "127.0.0.1:0",
			Interval:   "24h",
			ReadyCh:    readyCh,
		})
	}()

	var boundAddr string
	select {
	case boundAddr = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for kyuu serve listener")
	}
	liveCallbackURL := "http://" + boundAddr

	// 4. kyuu trap plan against live kyuu serve callback URL.
	var planBuf bytes.Buffer
	gPlan := gServe
	gPlan.Stdout = &planBuf
	bundleOutDir := filepath.Join(tmpDir, "bundle-out")
	planRes, err := app.RunTrapPlan(context.Background(), gPlan, app.TrapPlanOptions{
		OutputDir:    bundleOutDir,
		CallbackMode: "cloudflare_worker",
		CallbackURL:  liveCallbackURL,
	})
	if err != nil {
		t.Fatalf("RunTrapPlan: %v", err)
	}
	assertCopyRules(t, "kyuu trap plan stdout", planBuf.String())
	if len(planRes.Bundle.Traps) != 3 {
		t.Fatalf("expected 3 planned traps, got %d", len(planRes.Bundle.Traps))
	}
	// The demo decoys span host-01 and host-03: one subdirectory per host, manifest.json at the top.
	if len(planRes.Bundle.Hosts) != 2 {
		t.Fatalf("expected decoys on 2 hosts, got %+v", planRes.Bundle.Hosts)
	}
	if _, err := os.Stat(filepath.Join(bundleOutDir, "manifest.json")); err != nil {
		t.Errorf("missing bundle artifact manifest.json: %v", err)
	}
	for _, h := range planRes.Bundle.Hosts {
		for _, requiredFile := range []string{"deploy.sh", "rollback.sh", "diff.patch", "files"} {
			if _, err := os.Stat(filepath.Join(bundleOutDir, h.ID, requiredFile)); err != nil {
				t.Errorf("missing bundle artifact %s/%s: %v", h.ID, requiredFile, err)
			}
		}
	}

	// 5. kyuu trap test against live kyuu serve listener -> recorded as self_test, zero false red alerts.
	var testBuf bytes.Buffer
	gPlan.Stdout = &testBuf
	selfResults, err := app.RunTrapTest(context.Background(), gPlan, app.TrapTestOptions{
		CallbackURL: liveCallbackURL,
	})
	if err != nil || len(selfResults) != 3 {
		t.Fatalf("RunTrapTest failed: results=%+v err=%v", selfResults, err)
	}
	assertCopyRules(t, "kyuu trap test stdout", testBuf.String())
	alertMu.Lock()
	if len(intrusionEvents) != 0 {
		t.Fatalf("self-test must never trigger intrusion alerts, got %d", len(intrusionEvents))
	}
	alertMu.Unlock()

	// 6. Send live external recon hit + live internal decoy credential trigger to kyuu serve.
	vault, err := security.OpenVault(initRes.VaultPath, "e2e-suite-passphrase")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	hmacHex, _ := vault.Get("canary_hmac_secret")
	hmacBytes := []byte(hmacHex)

	var intTrap, extTrap core.IssuedTrap
	for _, tr := range planRes.Bundle.Traps {
		if tr.Tier == core.TrapTierInternal && intTrap.ID == "" {
			intTrap = tr
		}
		if tr.Tier == core.TrapTierExternal && extTrap.ID == "" {
			extTrap = tr
		}
	}

	// External hit -> silent recording, zero red alert.
	extBody, _ := json.Marshal(map[string]any{
		"schema_version":  "1.0",
		"event_id":        "live_ext_01",
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
		"tier":            "external",
		"decoy_kind":      "proxy_decoy_route",
		"decoy_id":        extTrap.TokenID,
		"source":          map[string]any{"ip": "198.51.100.200", "asn": 14061, "as_organization": "DigitalOcean", "country": "US"},
		"user_agent":      "Nuclei/3.0",
		"request_summary": map[string]any{"method": "GET", "path": "/.env"},
	})
	tsSec := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	extReq, _ := http.NewRequest(http.MethodPost, liveCallbackURL+"/_kyuu/webhook", bytes.NewReader(extBody))
	extReq.Header.Set("X-Kyuu-Timestamp", tsSec)
	extReq.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(hmacBytes, tsSec, extBody))
	resp, err := http.DefaultClient.Do(extReq)
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("external webhook failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	alertMu.Lock()
	if len(intrusionEvents) != 0 {
		t.Fatalf("external recon hit must never trigger intrusion alert")
	}
	alertMu.Unlock()

	// Internal hit -> immediate INTRUSION red alert pushed to Discord webhook.
	intReq, _ := http.NewRequest(http.MethodGet, intTrap.CallbackURL, nil)
	intReq.Header.Set("Authorization", "Bearer svc_live_"+intTrap.TokenID+"_livehit")
	intReq.Header.Set("User-Agent", "curl/8.5.0")
	resp2, err := http.DefaultClient.Do(intReq)
	if err != nil {
		t.Fatalf("internal canary hit failed: %v", err)
	}
	_ = resp2.Body.Close()

	gotIntrusions := 0
	for end := time.Now().Add(10 * time.Second); gotIntrusions == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		alertMu.Lock()
		gotIntrusions = len(intrusionEvents)
		alertMu.Unlock()
	}
	if gotIntrusions != 1 {
		t.Fatalf("expected immediate INTRUSION webhook delivery, got %d", gotIntrusions)
	}

	// Shut down background kyuu serve cleanly, then run `kyuu serve --once --flush-recon`.
	cancelServe()
	if sErr := <-serveErrCh; sErr != nil {
		t.Fatalf("kyuu serve graceful shutdown returned error: %v", sErr)
	}

	if err := app.RunServe(context.Background(), gServe, app.ServeOptions{
		ListenAddr: "127.0.0.1:0",
		Once:       true,
		FlushRecon: true,
	}); err != nil {
		t.Fatalf("RunServe --once --flush-recon: %v", err)
	}

	alertMu.Lock()
	gotRecon := len(reconEvents)
	alertMu.Unlock()
	if gotRecon != 1 {
		t.Fatalf("expected 1 ReconDigest webhook delivery from --flush-recon, got %d", gotRecon)
	}

	// 7. Verify hash-chain Audit Ledger integrity and tamper detection!
	ledger, err := security.OpenLedger(initRes.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) < 4 {
		t.Fatalf("expected >= 4 ledger entries (init, accept, allowlist, trap plan), got %d (err=%v)", len(entries), err)
	}

	// Tamper with a single byte in audit_ledger.jsonl and confirm Verify() detects it.
	rawLedger, err := os.ReadFile(initRes.LedgerPath)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	tampered := bytes.Replace(rawLedger, []byte("operator"), []byte("attacker"), 1)
	if err := os.WriteFile(initRes.LedgerPath, tampered, 0o600); err != nil {
		t.Fatalf("write tampered ledger: %v", err)
	}
	if err := ledger.Verify(); !errors.Is(err, security.ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered after modifying ledger, got %v", err)
	}

	// Regression (A1): With a tampered ledger, `kyuu show <id> --allowlist` and `--accept` MUST fail
	// BEFORE mutating SQLite so no unlogged suppression is ever persisted.
	untouchedID := rep.Findings[1].ShortID()
	g.Stdout = io.Discard
	beforeFailedMutation, err := app.RunShow(context.Background(), g, app.ShowOptions{FindingID: untouchedID})
	if err != nil {
		t.Fatalf("RunShow read before rejected mutation: %v", err)
	}
	origStatus := beforeFailedMutation.Status
	if origStatus == core.StatusAllowlisted || origStatus == core.StatusAccepted {
		t.Fatalf("expected untouched finding status before test, got %s", origStatus)
	}
	if _, err := app.RunShow(context.Background(), g, app.ShowOptions{
		FindingID: untouchedID,
		Allowlist: true,
	}); !errors.Is(err, security.ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered from RunShow --allowlist on tampered ledger, got %v", err)
	}
	if _, err := app.RunShow(context.Background(), g, app.ShowOptions{
		FindingID: untouchedID,
		Accept:    true,
		Expires:   "24h",
	}); !errors.Is(err, security.ErrLedgerTampered) {
		t.Fatalf("expected ErrLedgerTampered from RunShow --accept on tampered ledger, got %v", err)
	}
	afterFailedMutation, err := app.RunShow(context.Background(), g, app.ShowOptions{FindingID: untouchedID})
	if err != nil {
		t.Fatalf("RunShow read after rejected mutation: %v", err)
	}
	if afterFailedMutation.Status != origStatus {
		t.Fatalf("tampered ledger allowed unlogged SQLite status mutation: got %s, want %s", afterFailedMutation.Status, origStatus)
	}
}

func TestParseExpiryRejectsOverflowingDayAndWeekDurations(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, raw := range []string{"106752d", "15251w", "1000000000d", "1000000000w"} {
		got, err := app.ParseExpiry(raw, now)
		if err == nil {
			t.Fatalf("expected overflowing duration %q to be rejected, got expiry %s", raw, got)
		}
	}

	maxDay, err := app.ParseExpiry("106751d", now)
	if err != nil || !maxDay.After(now) {
		t.Fatalf("expected maximum representable day duration to remain valid, got %s err=%v", maxDay, err)
	}
	maxWeek, err := app.ParseExpiry("15250w", now)
	if err != nil || !maxWeek.After(now) {
		t.Fatalf("expected maximum representable week duration to remain valid, got %s err=%v", maxWeek, err)
	}
}
