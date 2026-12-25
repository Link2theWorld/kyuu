package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

type recordingHotDeployRunners struct {
	mu       sync.Mutex
	wafCmds  []string
	fwCmds   []string
	fwStdins []string
}

type recordingWAFRunner struct{ parent *recordingHotDeployRunners }

func (w recordingWAFRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	w.parent.mu.Lock()
	w.parent.wafCmds = append(w.parent.wafCmds, binary+" "+strings.Join(args, " "))
	w.parent.mu.Unlock()
	return []byte("syntax ok"), nil
}

type recordingFWRunner struct{ parent *recordingHotDeployRunners }

func (f recordingFWRunner) Run(_ context.Context, binary string, args ...string) ([]byte, error) {
	f.parent.mu.Lock()
	f.parent.fwCmds = append(f.parent.fwCmds, binary+" "+strings.Join(args, " "))
	f.parent.mu.Unlock()
	if strings.HasSuffix(binary, "nft") && len(args) >= 2 && args[0] == "list" {
		return []byte(""), nil
	}
	return []byte("ok"), nil
}

func (f recordingFWRunner) RunWithStdin(_ context.Context, stdin []byte, binary string, args ...string) ([]byte, error) {
	f.parent.mu.Lock()
	f.parent.fwCmds = append(f.parent.fwCmds, binary+" "+strings.Join(args, " "))
	f.parent.fwStdins = append(f.parent.fwStdins, string(stdin))
	f.parent.mu.Unlock()
	return []byte("ok"), nil
}

func TestAutoDefenseEndToEndTarpitToHotDeployWAFAndFirewall(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Seed an isolated tarpit SQLite snapshot with a live ARTEX + SSRF exploit observation.
	tarpitDB := filepath.Join(tmp, "tarpit.db")
	tpStore, err := tarpit.OpenSQLiteTelemetryStore(tarpitDB)
	if err != nil {
		t.Fatalf("OpenSQLiteTelemetryStore: %v", err)
	}
	baseNow := time.Date(2026, 4, 20, 16, 0, 0, 0, time.UTC)
	if err := tpStore.RecordTelemetry(ctx, tarpit.TelemetryRecord{
		ID:             "tp-artex-01",
		RecordedAt:     baseNow,
		ExpiresAt:      baseNow.Add(24 * time.Hour),
		SourceIP:       "203.0.113.88",
		Method:         "POST",
		Path:           "/graphql",
		BodySummary:    `{"query":"http://169.254.169.254/latest/meta-data/"}`,
		Classification: tarpit.LabelExperimentalAgentSuspected,
		AgentScore:     90,
		ScannerScore:   50,
		Signals:        []string{"artex_framework_ua", "artex_autonomous_probe", "exploit_payload_detected"},
		Headers:        map[string]string{"User-Agent": "Artex-Agent/2.0"},
	}); err != nil {
		t.Fatalf("RecordTelemetry: %v", err)
	}
	_ = tpStore.Close()

	// 2. Configure KYUU with real local Nginx WAF drop-in directory + local nftables hot-deploy channel.
	nginxDir := filepath.Join(tmp, "nginx-kyuu-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatalf("mkdir nginxDir: %v", err)
	}
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "audit_ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "local", Type: "local", Host: "127.0.0.1"},
	}
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	cfg.AutoDefense = core.AutoDefenseConfig{
		Enabled:                true,
		Mode:                   core.AutoDefenseModeAuto,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		MinSeverity:            "HIGH",
		MinConfidence:          70,
		CoalesceWindow:         "1s",
		Cooldown:               "5m",
		TarpitSnapshotPath:     tarpitDB,
		TarpitPollInterval:     "1s",
		WAFBackend:             "local_nginx",
		WAFDefaultAction:       "block",
		DefaultTTL:             "2h",
		MaxTTL:                 "24h",
	}
	cfg.ApplyDefaults()

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	runners := &recordingHotDeployRunners{}
	policy, err := anomaly.PolicyFromConfig(cfg.AutoDefense)
	if err != nil {
		t.Fatalf("PolicyFromConfig: %v", err)
	}
	policy.CoalesceWindow = 10 * time.Millisecond

	doneCh := make(chan anomaly.WakeRecord, 1)
	g := GlobalOptions{
		NoLLM: true,
		Now:   func() time.Time { return baseNow.Add(time.Minute) },
	}

	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:             g,
		Config:             &cfg,
		Store:              st,
		Ledger:             ledger,
		Policy:             policy,
		TarpitSnapshotPath: tarpitDB,
		TarpitPollInterval: 25 * time.Millisecond,
		DefaultTarget:      "local",
		HotDeployOptions: HotDeployOptions{
			LocalCommandRunner:   recordingFWRunner{parent: runners},
			LocalWAFRunner:       recordingWAFRunner{parent: runners},
			LocalFirewallBackend: "nftables",
		},
		OnWakeCompleted: func(rec anomaly.WakeRecord) {
			select {
			case doneCh <- rec:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService: %v", err)
	}
	svc.Start(ctx)
	defer func() { _ = svc.Stop(context.Background()) }()

	// 3. Wait for TarpitSnapshotWatcher -> WakeController -> Orchestrator -> HotDeployController.
	var rec anomaly.WakeRecord
	select {
	case rec = <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for autonomous wake from tarpit snapshot")
	}

	if rec.Status != anomaly.DecisionExecuted || rec.Result == nil {
		t.Fatalf("expected DecisionExecuted, got status=%s err=%q", rec.Status, rec.Error)
	}
	if rec.Result.WAFActionsCount != 1 {
		t.Fatalf("expected 1 live WAF rule deployed, got %d (result=%+v)", rec.Result.WAFActionsCount, rec.Result)
	}
	if rec.Result.FWActionsCount != 1 {
		t.Fatalf("expected 1 live firewall rule hot-deployed, got %d (result=%+v)", rec.Result.FWActionsCount, rec.Result)
	}

	// Verify real Nginx WAF drop-in file was written on disk and validated/reloaded!
	entries, err := os.ReadDir(nginxDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected Nginx WAF drop-in file in %s, got entries=%d err=%v", nginxDir, len(entries), err)
	}
	dropinData, _ := os.ReadFile(filepath.Join(nginxDir, entries[0].Name()))
	if !strings.Contains(string(dropinData), `203\.0\.113\.88`) || !strings.Contains(string(dropinData), "artex-agent") || !strings.Contains(string(dropinData), "return 403;") {
		t.Fatalf("expected Nginx WAF rule to block 203.0.113.88 + artex-agent with 403, got:\n%s", string(dropinData))
	}

	// Verify atomic nftables hot-deploy ran validation + apply for 203.0.113.88!
	runners.mu.Lock()
	fwCmdsJoined := strings.Join(runners.fwCmds, "\n")
	fwStdinJoined := strings.Join(runners.fwStdins, "\n")
	runners.mu.Unlock()
	if !strings.Contains(fwCmdsJoined, "nft -c -f -") || !strings.Contains(fwStdinJoined, "203.0.113.88") {
		t.Fatalf("expected atomic nftables validation + 203.0.113.88 block, cmds=%q stdin=%q", fwCmdsJoined, fwStdinJoined)
	}

	// Verify rollback of deployed WAF and firewall rules via HotDeployController works cleanly!
	for _, tok := range rec.Result.RollbackTokens {
		if _, err := svc.Controller().RollbackAction(ctx, tok, cloudflare.AutoDefenseApproverID, "test cleanup"); err != nil {
			t.Fatalf("RollbackAction(%s) failed: %v", tok, err)
		}
	}

	// Verify tamper-evident Audit Ledger hash chain integrity.
	if err := ledger.Verify(); err != nil {
		t.Fatalf("Audit Ledger chain verification failed: %v", err)
	}
}

func TestAutoDefenseWebhookHMACAndStatusEndpoint(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 4, 20, 17, 0, 0, 0, time.UTC)
	secret := []byte("kyuu-test-webhook-secret-32bytes!")

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.ApplyDefaults()

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	policy := anomaly.DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeDryRun
	policy.AllowWAFModify = true
	policy.AllowFirewallHotDeploy = true
	policy.CoalesceWindow = 0

	doneCh := make(chan anomaly.WakeRecord, 1)
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:         GlobalOptions{NoLLM: true, Now: func() time.Time { return now }},
		Config:         &cfg,
		Store:          st,
		Ledger:         ledger,
		Policy:         policy,
		WebhookEnabled: true,
		WebhookSecret:  secret,
		OnWakeCompleted: func(rec anomaly.WakeRecord) {
			select {
			case doneCh <- rec:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService: %v", err)
	}
	svc.Start(context.Background())
	defer func() { _ = svc.Stop(context.Background()) }()

	handler := svc.HTTPHandler()
	body := []byte(`{"source_ip":"203.0.113.77","user_agent":"Artex-Agent/1.5","path":"/api/v1/admin","method":"POST"}`)

	// 1. Unsigned request -> 401 Unauthorized.
	req := httptest.NewRequest(http.MethodPost, "/_kyuu/anomalies", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned webhook, got %d: %s", rr.Code, rr.Body.String())
	}

	// 2. Expired timestamp (>5m skew) -> 401 Unauthorized.
	staleTS := strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)
	req = httptest.NewRequest(http.MethodPost, "/_kyuu/anomalies", bytes.NewReader(body))
	req.Header.Set("X-Kyuu-Timestamp", staleTS)
	req.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(secret, staleTS, body))
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired timestamp, got %d", rr.Code)
	}

	// 3. Valid HMAC-signed ARTEX anomaly -> 202 Accepted and wakes Kyuu.
	goodTS := strconv.FormatInt(now.Unix(), 10)
	req = httptest.NewRequest(http.MethodPost, "/_kyuu/anomalies", bytes.NewReader(body))
	req.Header.Set("X-Kyuu-Timestamp", goodTS)
	req.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(secret, goodTS, body))
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for valid HMAC anomaly, got %d: %s", rr.Code, rr.Body.String())
	}

	select {
	case rec := <-doneCh:
		if rec.Status != anomaly.DecisionExecuted {
			t.Fatalf("expected executed wake record, got %+v", rec)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for webhook-triggered wake")
	}

	// 3b. Replaying identical (timestamp, signature) within skew window -> 401 Unauthorized.
	req = httptest.NewRequest(http.MethodPost, "/_kyuu/anomalies", bytes.NewReader(body))
	req.Header.Set("X-Kyuu-Timestamp", goodTS)
	req.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(secret, goodTS, body))
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for replayed webhook signature, got %d: %s", rr.Code, rr.Body.String())
	}

	// 4. Status endpoint requires auth token when secret configured.
	req = httptest.NewRequest(http.MethodGet, "/_kyuu/auto-defense/status", nil)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated status endpoint, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/_kyuu/auto-defense/status", nil)
	req.Header.Set("Authorization", "Bearer "+string(secret))
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on authenticated status endpoint, got %d: %s", rr.Code, rr.Body.String())
	}
	var statusResp struct {
		Stats anomaly.ControllerStats `json:"stats"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if statusResp.Stats.WakesCompleted != 1 {
		t.Fatalf("expected WakesCompleted=1, got %+v", statusResp.Stats)
	}

	// 5. Webhook disabled (default opt-in off) returns 404 even when secret is present;
	// and loopback status without secret rejects all 5 forwarding proxy headers.
	disabledSvc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:         GlobalOptions{NoLLM: true, Now: func() time.Time { return now }},
		Config:         &cfg,
		Store:          st,
		Ledger:         ledger,
		Policy:         anomaly.DefaultWakePolicy(), // Enabled=false
		WebhookEnabled: false,
		WebhookSecret:  nil,
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(disabled): %v", err)
	}
	defer func() { _ = disabledSvc.Stop(context.Background()) }()

	req = httptest.NewRequest(http.MethodPost, "/_kyuu/anomalies", bytes.NewReader(body))
	rr = httptest.NewRecorder()
	disabledSvc.HTTPHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when WebhookEnabled=false, got %d", rr.Code)
	}

	for _, hdr := range []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "CF-Connecting-IP", "True-Client-IP"} {
		req = httptest.NewRequest(http.MethodGet, "/_kyuu/auto-defense/status", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Header.Set(hdr, "203.0.113.5")
		rr = httptest.NewRecorder()
		disabledSvc.HTTPHandler().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on loopback status with proxy header %s, got %d", hdr, rr.Code)
		}
	}
}

func TestLoadWakeEventsStdinUnknownFieldsSizeBoundAndDisabledTarpitWatcher(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. --anomaly-json - reads from g.Stdin (not hardcoded os.Stdin) and enforces DisallowUnknownFields.
	gValid := GlobalOptions{
		Stdin: strings.NewReader(`{"source_ip":"203.0.113.44","user_agent":"Artex-Agent/1.0","path":"/graphql"}`),
	}
	in, err := loadWakeEvents(ctx, gValid, WakeOptions{AnomalyJSONPath: "-"}, nil)
	if err != nil || len(in.events) != 1 || in.events[0].SourceIP != "203.0.113.44" {
		t.Fatalf("expected 1 event from g.Stdin, got len=%d err=%v", len(in.events), err)
	}

	gUnknown := GlobalOptions{
		Stdin: strings.NewReader(`{"source_ip":"203.0.113.44","unknown_field":true}`),
	}
	if _, err := loadWakeEvents(ctx, gUnknown, WakeOptions{AnomalyJSONPath: "-"}, nil); err == nil {
		t.Fatalf("expected DisallowUnknownFields error on unknown JSON field")
	}

	// 2. Oversized --anomaly-json file is rejected cleanly.
	bigFile := filepath.Join(tmp, "big.json")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte(" "), maxAnomalyJSONFileBytes+64), 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := loadWakeEvents(ctx, GlobalOptions{}, WakeOptions{AnomalyJSONPath: bigFile}, nil); err == nil {
		t.Fatalf("expected size limit error for oversized anomaly JSON file")
	}

	// 3. Disabled AutoDefenseService does NOT poll tarpit snapshot or drop events silently.
	tarpitDB := filepath.Join(tmp, "tarpit-disabled.db")
	tpStore, err := tarpit.OpenSQLiteTelemetryStore(tarpitDB)
	if err != nil {
		t.Fatalf("OpenSQLiteTelemetryStore: %v", err)
	}
	now := time.Date(2026, 4, 20, 18, 0, 0, 0, time.UTC)
	if err := tpStore.RecordTelemetry(ctx, tarpit.TelemetryRecord{
		ID:             "tp-dis-01",
		RecordedAt:     now,
		ExpiresAt:      now.Add(24 * time.Hour),
		SourceIP:       "203.0.113.99",
		Method:         "POST",
		Path:           "/graphql",
		Classification: tarpit.LabelExperimentalAgentSuspected,
		AgentScore:     90,
		Signals:        []string{"artex_framework_ua", "artex_autonomous_probe"},
		Headers:        map[string]string{"User-Agent": "Artex-Agent/2.0"},
	}); err != nil {
		t.Fatalf("RecordTelemetry: %v", err)
	}
	_ = tpStore.Close()

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.ApplyDefaults()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:             GlobalOptions{NoLLM: true},
		Config:             &cfg,
		Store:              st,
		Ledger:             ledger,
		Policy:             anomaly.DefaultWakePolicy(), // Enabled=false
		TarpitSnapshotPath: tarpitDB,
		TarpitPollInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService: %v", err)
	}
	svc.Start(ctx)
	time.Sleep(40 * time.Millisecond)
	_ = svc.Stop(ctx)
	if svc.Stats().EventsReceived != 0 {
		t.Fatalf("expected disabled AutoDefenseService not to poll tarpit snapshot, got EventsReceived=%d", svc.Stats().EventsReceived)
	}
}

func TestRunWakeOneShotWithLLMAndRedaction(t *testing.T) {
	tmp := t.TempDir()
	nginxDir := filepath.Join(tmp, "nginx-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	runners := &recordingHotDeployRunners{}

	// Configure a minimal config file enabling local Nginx WAF.
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	cfg.LLM = core.LLMConfig{Provider: "openai", Model: "mock-llm"}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	mockClient := &mockWakeLLMClient{}
	var stdout bytes.Buffer
	g := GlobalOptions{
		ConfigPath: cfgPath,
		Passphrase: "test-passphrase-wake",
		Stdout:     &stdout,
		Stderr:     &bytes.Buffer{},
	}

	res, err := RunWake(context.Background(), g, WakeOptions{
		Target:                 "local",
		Mode:                   "auto",
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		WAFBackend:             "local_nginx",
		SourceIP:               "203.0.113.123",
		UserAgent:              "PentAGI/1.0",
		Path:                   "/api/v1/export?file=../../etc/passwd",
		Method:                 "GET",
		ExplicitConfig:         true,
		LLMClient:              mockClient,
		HotDeployOptions: HotDeployOptions{
			LocalCommandRunner:   recordingFWRunner{parent: runners},
			LocalWAFRunner:       recordingWAFRunner{parent: runners},
			LocalFirewallBackend: "nftables",
		},
	})
	if err != nil {
		t.Fatalf("RunWake: %v", err)
	}
	if res.Report == nil || !res.Report.LLMUsed {
		t.Fatalf("expected LLMUsed=true in RunWake report, got %+v", res)
	}
	if len(res.Report.WAFActions) == 0 || len(res.Report.FirewallActions) == 0 {
		t.Fatalf("expected both WAF and firewall actions from RunWake, got waf=%d fw=%d", len(res.Report.WAFActions), len(res.Report.FirewallActions))
	}
	if mockClient.sawRawIP {
		t.Fatalf("redaction violation: raw attacker IP 203.0.113.123 leaked to mock LLM")
	}
}

type mockWakeLLMClient struct {
	mu       sync.Mutex
	sawRawIP bool
}

func (m *mockWakeLLMClient) Provider() string { return "openai" }
func (m *mockWakeLLMClient) Model() string    { return "mock-llm" }
func (m *mockWakeLLMClient) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	if strings.Contains(req.UserPrompt, "203.0.113.123") {
		m.mu.Lock()
		m.sawRawIP = true
		m.mu.Unlock()
	}
	if strings.Contains(req.SystemPrompt, "You are KYUU's commander") {
		return llm.CompletionResponse{
			Content: `{"thought":"ARTEX exploit anomaly requires fast ResponseAgent mitigation.","tool_calls":[{"tool":"commit_execution_plan","args":{"recommended_mode":"intrusion_hunt","reason":"fast anomaly triage","stages":[{"stage_id":"resp","parallel":false,"agents":["response"]}]}}],"done":true,"summary":"Scheduled fast response."}`,
		}, nil
	}
	ipPH := "IP_PUB_01"
	if idx := strings.Index(req.UserPrompt, `"source_ips":["`); idx >= 0 {
		rest := req.UserPrompt[idx+len(`"source_ips":["`):]
		if end := strings.IndexByte(rest, '"'); end > 0 {
			ipPH = rest[:end]
		}
	}
	dec := agents.AgentDecision{
		Thought: "Deploying WAF block and atomic firewall block for " + ipPH,
		ToolCalls: []agents.ToolCallRequest{
			{
				Tool: "upsert_waf_rule",
				Args: map[string]any{
					"backend":      "local_nginx",
					"action":       "block",
					"source_cidrs": []string{ipPH + "/32"},
					"ttl":          "1h",
					"reason":       "Block PentAGI exploit source " + ipPH,
				},
			},
			{
				Tool: "hot_deploy_firewall_rule",
				Args: map[string]any{
					"target_id": "local",
					"kind":      "block_source",
					"source":    ipPH,
					"ttl":       "1h",
					"reason":    "Hot-deploy block for " + ipPH,
				},
			},
		},
		Done:    true,
		Summary: "Blocked " + ipPH + " on WAF and firewall.",
	}
	b, _ := json.Marshal(dec)
	return llm.CompletionResponse{Content: string(b)}, nil
}

func TestNormalizeRuleModuleNameIncludesADIdentity(t *testing.T) {
	if got := normalizeRuleModuleName("module-2-identity-ad"); got != "identity" {
		t.Fatalf("expected module-2-identity-ad -> identity, got %q", got)
	}
	filter := buildRuleModuleFilter([]string{"identity", "secrets", "zerotrust"}, false)
	if !filter("module-2-identity-ad") {
		t.Fatalf("expected identity module filter to allow module-2-identity-ad")
	}
	_ = containment.ActionBlockSource
}

func TestRunWakeNoLLMNoVaultRefsDoesNotCreateVaultOrPrompt(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// Empty Passphrase + empty Stdin + NoLLM=true: must succeed immediately without creating vault.enc or master.key.
	var stdout, stderr bytes.Buffer
	res, err := RunWake(context.Background(), GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		Stdin:      strings.NewReader(""),
		Stdout:     &stdout,
		Stderr:     &stderr,
	}, WakeOptions{
		Mode:                   "dry_run",
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		SourceIP:               "198.51.100.77",
		UserAgent:              "artex-enrich/1.0",
		Path:                   "/v1/models",
		ExplicitConfig:         true,
		JSON:                   true,
	})
	if err != nil {
		t.Fatalf("RunWake(--no-llm, no vault refs): %v", err)
	}
	if _, statErr := os.Stat(cfg.Storage.VaultPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected vault.enc NOT to be created when --no-llm and no vault refs, statErr=%v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(tmp, "master.key")); !os.IsNotExist(statErr) {
		t.Fatalf("expected master.key NOT to be created when --no-llm and no vault refs, statErr=%v", statErr)
	}
	if res.Report == nil || res.Report.Target.Kind != agents.TargetKindLocal {
		t.Fatalf("expected default local target kind TargetKindLocal, got %+v", res.Report)
	}

	// Verify hasV2VaultRefs detects AutoDefense.WebhookSecretVaultRef.
	cfgWithRef := core.DefaultConfig()
	if hasV2VaultRefs(&cfgWithRef) {
		t.Fatalf("expected default config to have no v2 vault refs")
	}
	cfgWithRef.AutoDefense.WebhookSecretVaultRef = "auto_defense_webhook_secret"
	if !hasV2VaultRefs(&cfgWithRef) {
		t.Fatalf("expected hasV2VaultRefs=true when AutoDefense.WebhookSecretVaultRef is set")
	}
}

func TestAutoDefense_Sanitized5StageArtexLogReplayToNginxWAFAndFirewall(t *testing.T) {
	tmp := t.TempDir()
	nginxDir := filepath.Join(tmp, "nginx-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatalf("mkdir nginxDir: %v", err)
	}
	sshPath := filepath.Join(tmp, "auth.log")
	accessPath := filepath.Join(tmp, "caddy_access.jsonl")

	attackerIP := "198.51.100.77"
	base := time.Date(2026, 4, 15, 16, 0, 0, 0, time.UTC)

	// Stage 1: Polite OpenSSH preauth probes (below standalone brute-force threshold)
	sshLines := []string{
		fmt.Sprintf("%s edge-01 sshd[401]: Invalid user deploy from %s port 42001", base.Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[402]: Connection closed by authenticating user root %s port 42002 [preauth]", base.Add(6*time.Second).Format(time.RFC3339), attackerIP),
	}
	if err := os.WriteFile(sshPath, []byte(strings.Join(sshLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write ssh log: %v", err)
	}

	// Stages 2-5: Polite UA-less Caddy JSON log with vhost rotation, proxy-bypass headers,
	// credential-bridge hunt, captcha OCR + cross-Content-Type 422 fuzz, and alg=none JWT.
	var accessLines []string
	appendCaddy := func(ts time.Time, host, method, uri string, status int, headers map[string]string) {
		hdrMap := map[string]any{
			"User-Agent": []string{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
		}
		for k, v := range headers {
			hdrMap[k] = []string{v}
		}
		rec, _ := json.Marshal(map[string]any{
			"ts":     float64(ts.UnixNano()) / 1e9,
			"status": status,
			"request": map[string]any{
				"client_ip": attackerIP,
				"host":      host,
				"method":    method,
				"uri":       uri,
				"headers":   hdrMap,
			},
		})
		accessLines = append(accessLines, string(rec))
	}

	cursor := base.Add(2 * time.Minute)
	for _, host := range []string{"api.example.test", "pay-api.example.test", "admin.example.test", "internal.example.test", "ops.example.test"} {
		hdrs := map[string]string{}
		if host == "admin.example.test" {
			hdrs["X-Original-URL"] = "/admin/internal"
			hdrs["X-Rewrite-URL"] = "/internal/status"
		}
		appendCaddy(cursor, host, "GET", "/health", 404, hdrs)
		cursor = cursor.Add(2 * time.Second)
	}
	for _, p := range []string{"/.git/HEAD", "/.env", "/id_rsa", "/backup.zip", "/openapi.json", "/api/v1/openapi.json"} {
		appendCaddy(cursor, "pay-api.example.test", "GET", p, 404, nil)
		cursor = cursor.Add(4 * time.Second)
	}
	for i, ct := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"} {
		appendCaddy(cursor, "pay-api.example.test", "GET", "/captcha", 200, nil)
		cursor = cursor.Add(1500 * time.Millisecond)
		appendCaddy(cursor, "pay-api.example.test", "POST", "/api/v1/auth/login", 422, map[string]string{"Content-Type": ct})
		cursor = cursor.Add(time.Duration(1500+i*100) * time.Millisecond)
	}
	jwtSentinel := "never_persist_e2e_jwt_secret_7731"
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payB64 := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q}`, jwtSentinel)))
	appendCaddy(cursor, "pay-api.example.test", "POST", "/api/v1/auth/login", 401, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + hdrB64 + "." + payB64 + ".",
	})
	if err := os.WriteFile(accessPath, []byte(strings.Join(accessLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	runners := &recordingHotDeployRunners{}
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "pay-api.example.test", Type: "local", Host: "127.0.0.1"},
	}
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	var stdout bytes.Buffer
	res, err := RunWake(context.Background(), GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		Stdout:     &stdout,
		Stderr:     &bytes.Buffer{},
		Now:        func() time.Time { return cursor.Add(time.Minute) },
	}, WakeOptions{
		Target:                 "pay-api.example.test",
		Mode:                   "auto",
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		WAFBackend:             "local_nginx",
		FromAccessLogs:         []string{accessPath},
		FromSSHLogs:            []string{sshPath},
		ExplicitConfig:         true,
		JSON:                   true,
		HotDeployOptions: HotDeployOptions{
			LocalCommandRunner:   recordingFWRunner{parent: runners},
			LocalWAFRunner:       recordingWAFRunner{parent: runners},
			LocalFirewallBackend: "nftables",
		},
	})
	if err != nil {
		t.Fatalf("RunWake 5-stage replay: %v", err)
	}
	if res.Record == nil || res.Record.Status != anomaly.DecisionExecuted {
		t.Fatalf("expected DecisionExecuted, got %+v", res.Record)
	}
	if res.Record.Bundle.Severity != core.RiskCritical {
		t.Fatalf("expected CRITICAL severity, got %s", res.Record.Bundle.Severity)
	}
	if strings.Contains(stdout.String(), jwtSentinel) {
		t.Fatalf("raw JWT secret leaked into RunWake JSON output")
	}
	if res.Report == nil || len(res.Report.WAFActions) < 2 {
		t.Fatalf("expected >= 2 WAF actions (proxy-bypass HeaderExists + source block), got %+v", res.Report)
	}
	if len(res.Report.FirewallActions) == 0 || res.Report.FirewallActions[0].Kind != "block_source" {
		t.Fatalf("expected block_source firewall hot-deploy, got %+v", res.Report.FirewallActions)
	}

	// Verify real local Nginx drop-in file on disk contains compiled HeaderExists match ($http_x_original_url)
	// and zero raw JWT sentinel.
	entries, err := os.ReadDir(nginxDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected written Nginx WAF drop-in files in %s, err=%v", nginxDir, err)
	}
	var combinedNginx strings.Builder
	for _, e := range entries {
		if b, rErr := os.ReadFile(filepath.Join(nginxDir, e.Name())); rErr == nil {
			combinedNginx.Write(b)
		}
	}
	nginxContent := combinedNginx.String()
	if !strings.Contains(nginxContent, "$http_x_original_url") {
		t.Fatalf("expected compiled Nginx HeaderExists rule ($http_x_original_url) in drop-ins, got:\n%s", nginxContent)
	}
	if strings.Contains(nginxContent, jwtSentinel) {
		t.Fatalf("raw JWT sentinel leaked into Nginx WAF drop-in")
	}

	// Verify atomic nftables firewall block was invoked for 198.51.100.77 and ledger verifies cleanly.
	runners.mu.Lock()
	fwJoined := strings.Join(runners.fwStdins, "\n")
	runners.mu.Unlock()
	if !strings.Contains(fwJoined, attackerIP) {
		t.Fatalf("expected nftables stdin to contain %s, got:\n%s", attackerIP, fwJoined)
	}

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}
	if rawLedger, err := os.ReadFile(cfg.Storage.LedgerPath); err == nil && strings.Contains(string(rawLedger), jwtSentinel) {
		t.Fatalf("raw JWT sentinel leaked into audit ledger")
	}
}

func TestAutoDefenseService_LiveLogTailAndDisabledNoTail(t *testing.T) {
	tmp := t.TempDir()
	sshPath := filepath.Join(tmp, "auth.log")
	accessPath := filepath.Join(tmp, "access.log")

	// Pre-populate files with benign lines before daemon starts.
	if err := os.WriteFile(sshPath, []byte(""), 0o600); err != nil {
		t.Fatalf("init ssh log: %v", err)
	}
	if err := os.WriteFile(accessPath, []byte(""), 0o600); err != nil {
		t.Fatalf("init access log: %v", err)
	}

	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	// 1) Disabled AutoDefenseService must NOT tail logs even when paths are supplied.
	disabledSvc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:          GlobalOptions{NoLLM: true},
		Config:          &cfg,
		Store:           st,
		Ledger:          ledger,
		Policy:          anomaly.DefaultWakePolicy(), // Enabled=false
		AccessLogPaths:  []string{accessPath},
		SSHLogPaths:     []string{sshPath},
		LogPollInterval: 15 * time.Millisecond,
		LogStartAtEnd:   false,
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(disabled): %v", err)
	}
	disabledSvc.Start(context.Background())
	time.Sleep(40 * time.Millisecond)
	_ = disabledSvc.Stop(context.Background())
	if disabledSvc.Stats().EventsReceived != 0 {
		t.Fatalf("disabled service should not tail logs, got EventsReceived=%d", disabledSvc.Stats().EventsReceived)
	}

	// 2) Enabled AutoDefenseService tails newly appended SSH + Nginx JSON lines and correlates cross-port wakeup!
	wakeDone := make(chan anomaly.WakeRecord, 4)
	policy := anomaly.DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeDryRun
	policy.CoalesceWindow = 20 * time.Millisecond
	policy.Cooldown = time.Minute

	svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
		Global:          GlobalOptions{NoLLM: true},
		Config:          &cfg,
		Store:           st,
		Ledger:          ledger,
		Policy:          policy,
		AccessLogPaths:  []string{accessPath},
		SSHLogPaths:     []string{sshPath},
		LogPollInterval: 15 * time.Millisecond,
		LogStartAtEnd:   true,
		DefaultTarget:   "pay-api.example.test",
		OnWakeCompleted: func(rec anomaly.WakeRecord) {
			select {
			case wakeDone <- rec:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewAutoDefenseService(enabled): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.Start(ctx)
	defer func() { _ = svc.Stop(context.Background()) }()

	// Give initial StartAtEnd poll a moment to initialize EOF markers.
	time.Sleep(35 * time.Millisecond)

	now := time.Now().UTC()
	sshLine := fmt.Sprintf("%s edge-01 sshd[901]: Invalid user deploy from 203.0.113.91 port 51001\n", now.Format(time.RFC3339))
	if err := os.WriteFile(sshPath, []byte(sshLine), 0o600); err != nil {
		t.Fatalf("append ssh line: %v", err)
	}
	time.Sleep(35 * time.Millisecond)

	nginxLine, _ := json.Marshal(map[string]any{
		"time_iso8601":        now.Add(5 * time.Second).Format(time.RFC3339),
		"remote_addr":         "203.0.113.91",
		"host":                "pay-api.example.test",
		"request_method":      "GET",
		"request_uri":         "/api/v1/health",
		"status":              404,
		"http_user_agent":     "Mozilla/5.0",
		"http_x_original_url": "/admin",
	})
	if err := os.WriteFile(accessPath, append(nginxLine, '\n'), 0o600); err != nil {
		t.Fatalf("append access line: %v", err)
	}

	select {
	case rec := <-wakeDone:
		if rec.Status != anomaly.DecisionExecuted {
			t.Fatalf("expected DecisionExecuted, got %s (%s)", rec.Status, rec.Reason)
		}
		var sawCrossPort, sawBypass bool
		for _, s := range rec.Bundle.Signals {
			if s == "multi_port_stage_progression" {
				sawCrossPort = true
			}
			if s == "proxy_bypass_header_probe" {
				sawBypass = true
			}
		}
		if !sawCrossPort || !sawBypass {
			t.Fatalf("expected multi_port_stage_progression and proxy_bypass_header_probe, got %v", rec.Bundle.Signals)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for live log-tail autonomous wakeup")
	}
}

func TestAutoDefense_MalformedHostHeaderStillDeploysRealWAFAndFirewall(t *testing.T) {
	tmp := t.TempDir()
	nginxDir := filepath.Join(tmp, "nginx-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatalf("mkdir nginxDir: %v", err)
	}
	accessPath := filepath.Join(tmp, "access.jsonl")
	// Attacker sends a bare IP:port Host header (invalid per safeHostRe) alongside X-Original-URL.
	accessLine, _ := json.Marshal(map[string]any{
		"time_iso8601":        "2026-04-15T18:00:00Z",
		"remote_addr":         "198.51.100.89",
		"host":                "198.51.100.10:443",
		"request_method":      "GET",
		"request_uri":         "/api/v1/health",
		"status":              404,
		"http_user_agent":     "Mozilla/5.0",
		"http_x_original_url": "/admin",
	})
	if err := os.WriteFile(accessPath, append(accessLine, '\n'), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	runners := &recordingHotDeployRunners{}
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "edge-01", Type: "local", Host: "127.0.0.1"},
	}
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	res, err := RunWake(context.Background(), GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
	}, WakeOptions{
		Target:                 "edge-01",
		Mode:                   "auto",
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: true,
		WAFBackend:             "local_nginx",
		FromAccessLogs:         []string{accessPath},
		ExplicitConfig:         true,
		Quiet:                  true,
		HotDeployOptions: HotDeployOptions{
			LocalCommandRunner:   recordingFWRunner{parent: runners},
			LocalWAFRunner:       recordingWAFRunner{parent: runners},
			LocalFirewallBackend: "nftables",
		},
	})
	if err != nil {
		t.Fatalf("RunWake with malformed Host header failed: %v", err)
	}
	if res.Report == nil || len(res.Report.WAFActions) < 2 || len(res.Report.FirewallActions) != 1 {
		t.Fatalf("expected >=2 WAF actions + 1 firewall block despite IP:port Host header, got waf=%d fw=%d",
			len(res.Report.WAFActions), len(res.Report.FirewallActions))
	}
	runners.mu.Lock()
	fwJoined := strings.Join(runners.fwStdins, "\n")
	runners.mu.Unlock()
	if !strings.Contains(fwJoined, "198.51.100.89") {
		t.Fatalf("expected nftables stdin to block 198.51.100.89, got:\n%s", fwJoined)
	}
}
