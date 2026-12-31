package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func newTestVault(t *testing.T) *security.Vault {
	t.Helper()
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	v, err := security.OpenVault(vaultPath, "unit-test-master-passphrase",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	return v
}

func seedRichTestStore(t *testing.T, now time.Time) *store.Store {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ctx := context.Background()

	histDays := 98
	f1 := core.Finding{
		RuleID:   "nday.kev_public",
		Module:   "module-1-nday",
		Title:    "Public service on prod-db-01 203.0.113.42:8080 exposed to CVE-2024-3094",
		Severity: core.RiskCritical,
		Impact:   core.ImpactRootOrEscape,
		Asset: core.Asset{
			Type:     "service",
			ID:       "prod-db-01:app:8080",
			Name:     "edge-api",
			Host:     "prod-db-01",
			Location: "/opt/edge-api/bin/server",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Sources:  []string{"socket", "shodan_internetdb"},
			Detail:   "Listening on 0.0.0.0:8080, public IP 203.0.113.42, upstream 104.16.12.34, internal peer 10.24.8.15, mesh 100.88.1.9, local health 127.0.0.1:9090",
		},
		Vuln: &core.VulnIntel{
			ID:               "GHSA-test-3094",
			CVE:              "CVE-2024-3094",
			KEV:              true,
			EPSS:             0.94,
			CVSS:             10.0,
			Impact:           core.ImpactRootOrEscape,
			Package:          "xz-utils",
			Ecosystem:        "Debian",
			InstalledVersion: "5.6.0",
			FixedVersion:     "5.6.1+really5.4.5",
		},
		Evidence: map[string]any{
			"listen_addr": "0.0.0.0:8080",
			"public_ip":   "203.0.113.42",
			"cf_proxy_ip": "104.16.12.34",
			"private_ip":  "10.24.8.15",
			"mesh_ip":     "100.88.1.9",
			"loopback_ip": "127.0.0.1",
			"domain":      "db.acme.internal",
			"raw_log":     "2026-12-08 FULL RAW SYSTEM LOG MUST NEVER LEAK",
			"api_token":   "ghp_abcdefghijklmnopqrstuvwxyz123456",
		},
		AttackPath: []string{
			"Internet client reaches 203.0.113.42:8080 via 104.16.12.34",
			"Service runs as deploy_old@prod-db-01 reading /srv/coolify/compose.yml",
		},
		Explanation:   "Service xz-utils 5.6.0 on prod-db-01 (203.0.113.42:8080) matches CVE-2024-3094 in CISA KEV.",
		AIExplanation: "```bash\nsudo apt-get install xz-utils\n```\nUpgrade xz-utils on prod-db-01 at /opt/edge-api/bin/server.",
		Remediation: core.RemediationPlan{
			TemplateID: "nday/apt-upgrade",
			Commands:   []string{"sudo apt-get update && sudo apt-get install --only-upgrade xz-utils"},
		},
		Status:      core.StatusNew,
		FirstSeenAt: now.Add(-2 * time.Hour),
		LastSeenAt:  now,
	}
	f1.EnsureFingerprint("cve-2024-3094")

	f2 := core.Finding{
		RuleID:   "identity.orphan_ssh_key",
		Module:   "module-2-identity",
		Title:    "Orphan SSH key · deploy_old on prod-db-01",
		Severity: core.RiskHigh,
		Impact:   core.ImpactRootOrEscape,
		Asset: core.Asset{
			Type:     "user",
			ID:       "prod-db-01:user:deploy_old",
			Name:     "deploy_old",
			Host:     "prod-db-01",
			Location: "/home/deploy_old/.ssh/authorized_keys",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicInferred,
			Verified: false,
			Detail:   "SSH listening on 0.0.0.0:22 on prod-db-01",
		},
		HistoryDays: &histDays,
		Evidence: map[string]any{
			"username":        "deploy_old",
			"authorized_path": "/home/deploy_old/.ssh/authorized_keys",
			"key_comment":     "ex_contractor@corp-laptop.acme.internal",
			"groups":          []string{"sudo", "docker"},
		},
		Status:      core.StatusNew,
		FirstSeenAt: now.Add(-24 * time.Hour),
		LastSeenAt:  now,
	}
	f2.EnsureFingerprint("orphan-deploy-old")

	f3 := core.Finding{
		RuleID:   "secrets.compose_plaintext",
		Module:   "module-2-secrets",
		Title:    "Plaintext DB password in /srv/coolify/compose.yml on vps-edge-02",
		Severity: core.RiskHigh,
		Impact:   core.ImpactDataExposure,
		Asset: core.Asset{
			Type:     "file",
			ID:       "vps-edge-02:/srv/coolify/compose.yml",
			Name:     "compose.yml",
			Host:     "vps-edge-02",
			Location: "/srv/coolify/compose.yml:26",
			Scope:    core.AssetScopeRepo,
		},
		Reachability: core.Reachability{
			Level: core.ReachLocalOnly,
		},
		Evidence: map[string]any{
			"secret_kind":     "postgres_dsn",
			"path":            "/srv/coolify/compose.yml:26",
			"secret_age_days": 45,
			"raw_value":       "postgres://admin:SuperSecretPass123@db.acme.internal:5432/prod",
			"aws_access_key":  "AKIAIOSFODNN7EXAMPLE",
			"file_content":    "DATABASE_URL=postgres://admin:SuperSecretPass123@db.acme.internal:5432/prod\nOPENAI_KEY=sk-live-1234567890abcdefghijklmnop",
		},
		Status:      core.StatusNew,
		FirstSeenAt: now.Add(-12 * time.Hour),
		LastSeenAt:  now,
	}
	f3.EnsureFingerprint("compose-secret")

	f4 := core.Finding{
		RuleID:   "zt02.public_redis",
		Module:   "module-4-zerotrust",
		Title:    "Redis 6379 open to the internet on prod-db-01",
		Severity: core.RiskCritical,
		Impact:   core.ImpactDataExposure,
		Asset: core.Asset{
			Type:     "socket",
			ID:       "prod-db-01:tcp:6379",
			Name:     "redis-server",
			Host:     "prod-db-01",
			Location: "/etc/redis/redis.conf",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Detail:   "0.0.0.0:6379 reachable on 203.0.113.42",
		},
		Evidence: map[string]any{
			"zt_law":      "ZT-02",
			"listen_addr": "0.0.0.0:6379",
			"port":        6379,
		},
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f4.EnsureFingerprint("redis-6379")

	f5 := core.Finding{
		RuleID:   "egress.unrestricted_outbound",
		Module:   "module-3-egress",
		Title:    "Outbound 0.0.0.0/0 unrestricted and bare IP connection to 198.51.100.77 on vps-edge-02",
		Severity: core.RiskHigh,
		Impact:   core.ImpactDataExposure,
		Asset: core.Asset{
			Type:     "host",
			ID:       "vps-edge-02",
			Name:     "vps-edge-02",
			Host:     "vps-edge-02",
			Location: "/etc/nftables.conf",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level: core.ReachInternalOnly,
		},
		Evidence: map[string]any{
			"dest_ip":    "198.51.100.77",
			"raw_config": "table inet filter { chain output { type filter hook output priority 0; policy accept; } }",
		},
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	f5.EnsureFingerprint("egress-unrestricted")

	if _, err := st.UpsertScanFindings(ctx, []core.Finding{f1, f2, f3, f4, f5}, now); err != nil {
		t.Fatalf("UpsertScanFindings: %v", err)
	}

	// Insert egress and container facts.
	egressFact := core.NewFact("egress_collector", "vps-edge-02", "egress_policy", "outbound", map[string]any{
		"default_outbound_policy": "ACCEPT 0.0.0.0/0",
		"unrestricted_outbound":   true,
		"firewall_backend":        "nftables",
		"destinations":            []string{"198.51.100.77:4444", "c2.shadow-drop.xyz", "104.16.12.34:443"},
		"full_config":             "RAW NFTABLES CONFIG SHOULD BE DROPPED",
	})
	egressFact.CollectedAt = now
	if _, err := st.UpsertFacts(ctx, []core.Fact{egressFact}); err != nil {
		t.Fatalf("UpsertFacts: %v", err)
	}

	// Insert internal & external traps.
	if err := st.SaveTrap(ctx, core.IssuedTrap{
		ID:             "trap_int_01",
		TokenID:        "tok_super_secret_999",
		PluginID:       "fake_dotenv",
		Tier:           core.TrapTierInternal,
		TargetID:       "prod-db-01",
		Host:           "prod-db-01",
		Location:       "/srv/coolify/.env.canary",
		CallbackURL:    "https://canary.mycorp.com:8443/hooks/tok_super_secret_999?sig=secret_hmac",
		CredentialHint: "KYUU_FAKE_API_KEY_HINT",
		Active:         true,
		CreatedAt:      now.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatalf("SaveTrap internal: %v", err)
	}

	if err := st.SaveTrap(ctx, core.IssuedTrap{
		ID:          "trap_ext_01",
		TokenID:     "tok_ext_route_777",
		PluginID:    "proxy_decoy_route",
		Tier:        core.TrapTierExternal,
		TargetID:    "vps-edge-02",
		Host:        "vps-edge-02",
		Location:    "/.git/config",
		CallbackURL: "https://canary.mycorp.com/recon/tok_ext_route_777",
		Active:      true,
		CreatedAt:   now.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatalf("SaveTrap external: %v", err)
	}

	// Record trap events (internal intrusion + external recon hits including "/oauth/token" route key edge-case).
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID:             "ev_int_1",
		TrapID:         "trap_int_01",
		TokenID:        "tok_super_secret_999",
		Tier:           core.TrapTierInternal,
		Kind:           core.TrapEventIntrusion,
		Host:           "prod-db-01",
		SourceIP:       "198.51.100.88",
		ASN:            "AS64512 ExampleNet",
		Country:        "DE",
		UserAgent:      "curl/8.5.0 (deploy_old@prod-db-01)",
		CredentialUsed: "kyuu_live_canary_secret_value_do_not_leak",
		RoutePath:      "/v1/internal/auth",
		RequestSummary: "POST /v1/internal/auth from 198.51.100.88 targeting db.acme.internal",
		TriggeredAt:    now.Add(-30 * time.Minute),
	}); err != nil {
		t.Fatalf("RecordTrapEvent internal: %v", err)
	}

	for i, path := range []string{"/.env", "/.git/config", "/oauth/token"} {
		if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
			ID:             fmt.Sprintf("ev_ext_%d", i),
			TrapID:         "trap_ext_01",
			TokenID:        "tok_ext_route_777",
			Tier:           core.TrapTierExternal,
			Kind:           core.TrapEventRecon,
			Host:           "vps-edge-02",
			SourceIP:       fmt.Sprintf("203.0.113.%d", 100+i),
			ASN:            "AS14061 DigitalOcean",
			Country:        "US",
			UserAgent:      "Nuclei - Open-source project",
			RoutePath:      path,
			RequestSummary: "GET " + path,
			TriggeredAt:    now.Add(-time.Duration(i+1) * time.Hour),
		}); err != nil {
			t.Fatalf("RecordTrapEvent external %d: %v", i, err)
		}
	}

	return st
}

func assertZeroSensitiveLeaks(t *testing.T, contextLabel, rawOutput string) {
	t.Helper()
	forbidden := []string{
		"203.0.113.42",
		"203.0.113.100",
		"198.51.100.77",
		"198.51.100.88",
		"10.24.8.15",
		"100.88.1.9",
		"104.16.12.34",
		"127.0.0.1",
		"prod-db-01",
		"vps-edge-02",
		"db.acme.internal",
		"canary.mycorp.com",
		"c2.shadow-drop.xyz",
		"deploy_old",
		"ex_contractor",
		"/opt/edge-api/bin/server",
		"/home/deploy_old/.ssh/authorized_keys",
		"/srv/coolify/compose.yml",
		"/srv/coolify/.env.canary",
		"/etc/redis/redis.conf",
		"/etc/nftables.conf",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz123456",
		"sk-live-1234567890abcdefghijklmnop",
		"SuperSecretPass123",
		"FULL RAW SYSTEM LOG",
		"RAW NFTABLES CONFIG",
		"tok_super_secret_999",
		"tok_ext_route_777",
		"secret_hmac",
		"kyuu_live_canary_secret_value_do_not_leak",
		"https://",
		"http://",
	}
	for _, needle := range forbidden {
		if strings.Contains(rawOutput, needle) {
			t.Fatalf("%s leaked forbidden raw value %q in output:\n%s", contextLabel, needle, rawOutput)
		}
	}
}

func TestMCPInitializeToolsListAndReadOnlyBoundary(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	st := seedRichTestStore(t, now)

	srv, err := NewServer(Config{
		ReadDB: st,
		Clock:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()

	// 1. Initialize
	initRespBytes, err := srv.HandleJSONRPC(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code","version":"1.0"}}}`))
	if err != nil {
		t.Fatalf("initialize error: %v", err)
	}
	var initResp struct {
		JSONRPC string           `json:"jsonrpc"`
		ID      int              `json:"id"`
		Result  InitializeResult `json:"result"`
		Error   *RPCError        `json:"error"`
	}
	if err := json.Unmarshal(initRespBytes, &initResp); err != nil {
		t.Fatalf("unmarshal initialize: %v", err)
	}
	if initResp.Error != nil {
		t.Fatalf("unexpected initialize RPC error: %+v", initResp.Error)
	}
	if initResp.Result.ProtocolVersion != "2024-11-05" || initResp.Result.ServerInfo.Name != ServerName {
		t.Fatalf("unexpected initialize result: %+v", initResp.Result)
	}
	if err := ui.ValidateCopy(initResp.Result.Instructions); err != nil {
		t.Fatalf("instructions violated copy rules: %v", err)
	}

	// 2. notifications/initialized (omitted id -> zero response bytes)
	notifBytes, err := srv.HandleJSONRPC(ctx, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatalf("notifications/initialized error: %v", err)
	}
	if len(notifBytes) != 0 {
		t.Fatalf("expected empty response for JSON-RPC notification, got %s", string(notifBytes))
	}

	// 3. ping
	pingBytes, err := srv.HandleJSONRPC(ctx, []byte(`{"jsonrpc":"2.0","id":"p1","method":"ping"}`))
	if err != nil {
		t.Fatalf("ping error: %v", err)
	}
	if !strings.Contains(string(pingBytes), `"result":{}`) {
		t.Fatalf("unexpected ping response: %s", string(pingBytes))
	}

	// 4. tools/list — verify exact 7 read-only tools and ZERO write/mutation tools.
	listBytes, err := srv.HandleJSONRPC(ctx, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if err != nil {
		t.Fatalf("tools/list error: %v", err)
	}
	var listResp struct {
		Result ListToolsResult `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(listBytes, &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}

	wantTools := map[string]bool{
		"kyuu_list_findings":       true,
		"kyuu_get_finding":         true,
		"kyuu_zero_trust_score":    true,
		"kyuu_trap_status":         true,
		"kyuu_recon_digest":        true,
		"kyuu_egress_summary":      true,
		"kyuu_ask":                 true,
		"kyuu_enforcement_status":  true,
		"kyuu_auto_defense_status": true,
		"kyuu_asset_graph":         true,
	}
	if len(listResp.Result.Tools) != len(wantTools) {
		t.Fatalf("expected %d read-only tools, got %d", len(wantTools), len(listResp.Result.Tools))
	}

	forbiddenVerbs := []string{"deploy", "delete", "update", "write", "block", "approve", "accept", "allowlist", "mutate", "execute"}
	for _, tool := range listResp.Result.Tools {
		if !wantTools[tool.Name] {
			t.Fatalf("unexpected tool exposed: %q", tool.Name)
		}
		if !tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint {
			t.Fatalf("tool %q must declare readOnlyHint=true and destructiveHint=false: %+v", tool.Name, tool.Annotations)
		}
		if err := ui.ValidateCopy(tool.Description); err != nil {
			t.Fatalf("tool %q description violated copy rules: %v", tool.Name, err)
		}
		lowerName := strings.ToLower(tool.Name)
		for _, verb := range forbiddenVerbs {
			if strings.Contains(lowerName, verb) {
				t.Fatalf("tool %q contains forbidden write/mutation verb %q", tool.Name, verb)
			}
		}
	}

	// 5. Reject write/mutation tool calls at runtime with -32602 InvalidParams.
	disallowedCalls := []string{
		"kyuu_deploy_trap",
		"kyuu_block_ip",
		"kyuu_approve_waf",
		"kyuu_accept_finding",
		"kyuu_allowlist_finding",
		"kyuu_delete_finding",
		"kyuu_run_audit",
	}
	for _, badTool := range disallowedCalls {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, badTool)
		raw, err := srv.HandleJSONRPC(ctx, []byte(req))
		if err != nil {
			t.Fatalf("HandleJSONRPC(%s): %v", badTool, err)
		}
		var errResp RPCResponse
		if err := json.Unmarshal(raw, &errResp); err != nil {
			t.Fatalf("unmarshal error response: %v", err)
		}
		if errResp.Error == nil || errResp.Error.Code != CodeInvalidParams {
			t.Fatalf("expected -32602 rejection for write tool %q, got %s", badTool, string(raw))
		}
	}
}

func TestMCPCallMetadataDoesNotRelaxArgumentValidation(t *testing.T) {
	now := time.Now().UTC()
	srv, err := NewServer(Config{ReadDB: seedRichTestStore(t, now)})
	if err != nil {
		t.Fatal(err)
	}
	for _, params := range []string{
		`{"name":"kyuu_list_findings","arguments":{},"_meta":123}`,
		`{"name":"kyuu_list_findings","arguments":{"_meta":{}}}`,
		`{"name":"kyuu_list_findings","arguments":{},"unknown":true}`,
	} {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":%s}`, params)
		data, err := srv.HandleJSONRPC(context.Background(), []byte(req))
		var resp RPCResponse
		if err != nil || json.Unmarshal(data, &resp) != nil || resp.Error == nil || resp.Error.Code != CodeInvalidParams {
			t.Fatalf("expected invalid params for %s, got %s (%v)", params, data, err)
		}
	}
}

func TestMCPAllSevenToolsSemanticRedactionAndVaultPersistence(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	st := seedRichTestStore(t, now)
	vault := newTestVault(t)

	srv, err := NewServer(Config{
		ReadDB:    st,
		MapSaver:  st,
		Vault:     vault,
		SessionID: "mcp_test_session_01",
		Clock:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx := context.Background()
	callTool := func(name string, args map[string]any) string {
		t.Helper()
		argBytes, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"threadId":"client-private","progressToken":42},"name":%q,"arguments":%s}}`, name, string(argBytes))
		respBytes, err := srv.HandleJSONRPC(ctx, []byte(req))
		if err != nil {
			t.Fatalf("HandleJSONRPC(%s): %v", name, err)
		}
		if strings.Contains(string(respBytes), "client-private") {
			t.Fatal("transport metadata leaked into the tool response")
		}
		var resp struct {
			Result CallToolResult `json:"result"`
			Error  *RPCError      `json:"error"`
		}
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			t.Fatalf("unmarshal(%s): %v", name, err)
		}
		if resp.Error != nil {
			t.Fatalf("tool %s returned JSON-RPC error: %+v", name, resp.Error)
		}
		if resp.Result.IsError {
			t.Fatalf("tool %s returned tool error: %+v", name, resp.Result)
		}
		if len(resp.Result.Content) != 1 || resp.Result.Content[0].Type != "text" {
			t.Fatalf("tool %s unexpected content blocks: %+v", name, resp.Result.Content)
		}
		text := resp.Result.Content[0].Text
		assertZeroSensitiveLeaks(t, name, text)
		return text
	}

	// 1. kyuu_list_findings (verify placeholders + preserved 0.0.0.0:8080, CVE-2024-3094, version 5.6.0)
	listText := callTool(ToolListFindings, map[string]any{"top_push_only": true})
	for _, mustContain := range []string{
		"IP_PUB_",
		"IP_PRIV_",
		"IP_CF_",
		"IP_LOOPBACK",
		"0.0.0.0:8080",
		"0.0.0.0:6379",
		"CVE-2024-3094",
		"5.6.0",
		"HOST_",
		"DOMAIN_",
		"USER_",
		"PATH_",
		`"redaction_session_id":"mcp_test_session_01"`,
	} {
		if !strings.Contains(listText, mustContain) {
			t.Fatalf("kyuu_list_findings missing expected semantic token %q in:\n%s", mustContain, listText)
		}
	}
	if strings.Contains(listText, "```") {
		t.Fatalf("AIExplanation code fence was not flattened:\n%s", listText)
	}

	var listParsed struct {
		Findings []MCPFindingView `json:"findings"`
	}
	if err := json.Unmarshal([]byte(listText), &listParsed); err != nil {
		t.Fatalf("parse kyuu_list_findings output: %v", err)
	}
	if len(listParsed.Findings) == 0 {
		t.Fatalf("expected findings from kyuu_list_findings")
	}
	firstShortID := listParsed.Findings[0].FindingID
	firstHostPlaceholder := listParsed.Findings[0].Host

	// 2. kyuu_get_finding (lookup by 8-char short ID)
	getFindingText := callTool(ToolGetFinding, map[string]any{"id": firstShortID})
	if !strings.Contains(getFindingText, firstShortID) || !strings.Contains(getFindingText, firstHostPlaceholder) {
		t.Fatalf("kyuu_get_finding inconsistent session placeholder mapping:\n%s", getFindingText)
	}

	// 3. kyuu_zero_trust_score (verify 6 laws + "Score/100 · Assessed/6" format + "Not assessed" without verbose excuse)
	ztText := callTool(ToolZeroTrustScore, map[string]any{})
	var ztParsed struct {
		ZeroTrust MCPZeroTrustView `json:"zero_trust"`
	}
	if err := json.Unmarshal([]byte(ztText), &ztParsed); err != nil {
		t.Fatalf("parse kyuu_zero_trust_score: %v", err)
	}
	if len(ztParsed.ZeroTrust.Laws) != 6 || ztParsed.ZeroTrust.TotalLaws != 6 {
		t.Fatalf("expected 6 Zero Trust laws, got %+v", ztParsed.ZeroTrust)
	}
	// The seed holds ZT-01 and ZT-02 evidence only; with no container inventory ZT-06 must stay unassessed.
	if !strings.Contains(ztParsed.ZeroTrust.ScoreSummary, "/100 · 2/6") {
		t.Fatalf("expected Score/100 · 2/6 summary format, got %q", ztParsed.ZeroTrust.ScoreSummary)
	}
	for _, law := range ztParsed.ZeroTrust.Laws {
		if law.LawID == string(core.LawZT06) && law.Status != string(core.ZTNotAssessed) {
			t.Fatalf("ZT-06 without container data must be not assessed, got %s %q", law.Status, law.Summary)
		}
	}
	for _, law := range ztParsed.ZeroTrust.Laws {
		if law.Status == string(core.ZTNotAssessed) && law.Summary != "Not assessed" {
			t.Fatalf("unassessed law %s violated copy rules ('Not assessed' only): got %q", law.LawID, law.Summary)
		}
	}

	// 4. kyuu_trap_status (verify defanged URLs + redacted domain + zero raw token/callback URL/credential)
	trapText := callTool(ToolTrapStatus, map[string]any{"active_only": true})
	if !strings.Contains(trapText, "hxxps[://]") {
		t.Fatalf("expected defanged hxxps[://] URL in kyuu_trap_status:\n%s", trapText)
	}

	// 5. kyuu_recon_digest (verify ASN aggregation including "/oauth/token" route without secret-key false positive)
	reconText := callTool(ToolReconDigest, map[string]any{"window_hours": 24})
	if !strings.Contains(reconText, "AS14061 DigitalOcean") || !strings.Contains(reconText, "/oauth/token") {
		t.Fatalf("unexpected kyuu_recon_digest output:\n%s", reconText)
	}

	// 6. kyuu_egress_summary (filterable by placeholder or host, redacts bare IPs & C2 domains, drops raw nftables config)
	egressText := callTool(ToolEgressSummary, map[string]any{})
	if !strings.Contains(egressText, `"unrestricted_host_count":1`) {
		t.Fatalf("expected unrestricted_host_count=1 in kyuu_egress_summary:\n%s", egressText)
	}

	// 7. kyuu_ask (natural language query using session placeholder HOST_01!)
	askText := callTool(ToolAsk, map[string]any{"query": "Find stale SSH keys and any public databases on " + firstHostPlaceholder})
	var askParsed struct {
		FindingCount int              `json:"finding_count"`
		Findings     []MCPFindingView `json:"findings"`
	}
	if err := json.Unmarshal([]byte(askText), &askParsed); err != nil {
		t.Fatalf("parse kyuu_ask: %v", err)
	}
	if askParsed.FindingCount < 2 {
		t.Fatalf("expected kyuu_ask to match orphan SSH key and public Redis on %s, got %d:\n%s",
			firstHostPlaceholder, askParsed.FindingCount, askText)
	}

	// 8. Verify encrypted placeholder map was saved in SQLite via Vault and raw SQLite ciphertext leaks zero plaintext.
	var rawCiphertext []byte
	if err := st.DB().QueryRow(`SELECT ciphertext FROM redaction_maps WHERE session_id = ?`, "mcp_test_session_01").Scan(&rawCiphertext); err != nil {
		t.Fatalf("query redaction_maps ciphertext: %v", err)
	}
	if bytes.Contains(rawCiphertext, []byte("prod-db-01")) || bytes.Contains(rawCiphertext, []byte("203.0.113.42")) {
		t.Fatalf("redaction_maps ciphertext stored plaintext values without AES-256-GCM encryption")
	}
	restorer, err := llm.LoadRedactionMap(ctx, st, vault, "mcp_test_session_01")
	if err != nil {
		t.Fatalf("LoadRedactionMap: %v", err)
	}
	if got := restorer.Restore(firstHostPlaceholder); got != "prod-db-01" {
		t.Fatalf("decrypted redaction map failed to restore %s -> prod-db-01, got %q", firstHostPlaceholder, got)
	}
}

func TestMCPStdioDualFramingAndLocalHTTPTransport(t *testing.T) {
	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	st := seedRichTestStore(t, now)

	srv, err := NewServer(Config{
		ReadDB:      st,
		BearerToken: "local-mcp-token",
		Clock:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Build a mixed stdio stream:
	// 1) Newline-delimited initialize
	// 2) Newline-delimited notifications/initialized (produces 0 output frames)
	// 3) Content-Length framed ping (produces Content-Length framed response)
	line1 := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}` + "\n"
	line2 := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"
	clBody := `{"jsonrpc":"2.0","id":3,"method":"ping"}`
	frame3 := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(clBody), clBody)

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(line1+line2+frame3), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	outStr := out.String()
	if !strings.Contains(outStr, `"serverInfo":{"name":"kyuu-mcp-readonly"`) {
		t.Fatalf("missing newline-delimited initialize response in stdio output:\n%s", outStr)
	}
	if !strings.Contains(outStr, "Content-Length: ") || !strings.Contains(outStr, `"id":3,"result":{}`) {
		t.Fatalf("missing Content-Length framed ping response in stdio output:\n%s", outStr)
	}

	// Verify HTTP POST /mcp handler, method guard, and bearer token guard.
	handler := srv.HTTPHandler()

	// GET rejected with 405
	recGet := httptest.NewRecorder()
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8788/mcp", nil)
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /mcp, got %d", recGet.Code)
	}

	// Missing Bearer token rejected with 401
	recNoAuth := httptest.NewRecorder()
	reqNoAuth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/mcp", strings.NewReader(clBody))
	reqNoAuth.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", recNoAuth.Code)
	}

	// Valid POST /mcp with Bearer token
	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/mcp", strings.NewReader(clBody))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Authorization", "Bearer local-mcp-token")
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || !strings.Contains(recOK.Body.String(), `"result":{}`) {
		t.Fatalf("expected 200 OK on authenticated POST /mcp, got %d: %s", recOK.Code, recOK.Body.String())
	}

	// What a page in a browser can send is refused, also with the token.
	for name, change := range map[string]func(*http.Request){
		"another site": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"rebound name": func(r *http.Request) { r.Host = "evil.example:8788" },
		"plain text":   func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/mcp", strings.NewReader(clBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer local-mcp-token")
		change(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}

	// Notification over HTTP returns 202 Accepted with empty body
	recNotif := httptest.NewRecorder()
	reqNotif := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/mcp", strings.NewReader(line2))
	reqNotif.Header.Set("Content-Type", "application/json")
	reqNotif.Header.Set("Authorization", "Bearer local-mcp-token")
	handler.ServeHTTP(recNotif, reqNotif)
	if recNotif.Code != http.StatusAccepted || recNotif.Body.Len() != 0 {
		t.Fatalf("expected 202 Accepted with empty body for notification, got %d (%q)", recNotif.Code, recNotif.Body.String())
	}

	// ValidateLocalListenAddr refuses 0.0.0.0 and public IPs while accepting loopback.
	for _, badAddr := range []string{"0.0.0.0:8788", ":8788", "[::]:8788", "203.0.113.10:8788"} {
		if err := ValidateLocalListenAddr(badAddr); err == nil {
			t.Fatalf("expected ValidateLocalListenAddr(%q) to fail", badAddr)
		}
	}
	for _, goodAddr := range []string{"127.0.0.1:8788", "[::1]:8788", "localhost:8788"} {
		if err := ValidateLocalListenAddr(goodAddr); err != nil {
			t.Fatalf("expected ValidateLocalListenAddr(%q) to pass: %v", goodAddr, err)
		}
	}
}

// minimalReadOnlyMock proves at compile time that mcp.Server requires ONLY the 6 narrow read-only query methods.
type minimalReadOnlyMock struct {
	findings []core.Finding
}

func (m *minimalReadOnlyMock) GetFinding(_ context.Context, id string) (*core.Finding, error) {
	for i := range m.findings {
		if m.findings[i].Fingerprint == id || m.findings[i].ShortID() == id {
			cp := m.findings[i]
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *minimalReadOnlyMock) ListFindings(_ context.Context, _ store.FindingFilter) ([]core.Finding, error) {
	return m.findings, nil
}

func (m *minimalReadOnlyMock) ListFacts(_ context.Context, _, _ string) ([]core.Fact, error) {
	return nil, nil
}

func (m *minimalReadOnlyMock) ListTraps(_ context.Context, _ core.TrapTier, _ bool) ([]core.IssuedTrap, error) {
	return nil, nil
}

func (m *minimalReadOnlyMock) ListTrapEvents(_ context.Context, _ store.TrapEventFilter) ([]core.TrapTriggerEvent, error) {
	return nil, nil
}

func (m *minimalReadOnlyMock) Coverage(_ context.Context) (core.Coverage, error) {
	return core.Coverage{Audited: true}, nil
}

func TestMCPFiltersBatchAndMinimalReadOnlyProvider(t *testing.T) {
	f := core.Finding{
		RuleID:   "secrets.env",
		Module:   "module-2-secrets",
		Title:    "Plaintext secret in /srv/app/.env on web-prod-09",
		Severity: core.RiskHigh,
		Asset: core.Asset{
			Type:     "file",
			ID:       "web-prod-09:/srv/app/.env",
			Host:     "web-prod-09",
			Location: "/srv/app/.env",
			Scope:    core.AssetScopeRepo,
		},
		Reachability: core.Reachability{Level: core.ReachLocalOnly},
		Status:       core.StatusNew,
	}
	f.EnsureFingerprint("mock-1")

	srv, err := NewServer(Config{
		ReadDB: &minimalReadOnlyMock{findings: []core.Finding{f}},
	})
	if err != nil {
		t.Fatalf("NewServer with minimalReadOnlyMock: %v", err)
	}

	ctx := context.Background()

	// Filter by module, severity, status, reachability, and full 64-char fingerprint lookup in a JSON-RPC batch.
	batchReq := fmt.Sprintf(`[
		{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"kyuu_list_findings","arguments":{"module":"secrets","severity":"HIGH","status":"new","reachability":"local_only","limit":5}}},
		{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"kyuu_get_finding","arguments":{"id":%q}}},
		{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"kyuu_get_finding","arguments":{"id":"deadbeef"}}},
		{"jsonrpc":"2.0","id":13,"method":"unknown/write_action"}
	]`, f.Fingerprint)

	respBytes, err := srv.HandleJSONRPC(ctx, []byte(batchReq))
	if err != nil {
		t.Fatalf("batch HandleJSONRPC: %v", err)
	}
	if strings.Contains(string(respBytes), "web-prod-09") || strings.Contains(string(respBytes), "/srv/app/.env") {
		t.Fatalf("batch response leaked unredacted host/path:\n%s", string(respBytes))
	}

	var batchResp []RPCResponse
	if err := json.Unmarshal(respBytes, &batchResp); err != nil {
		t.Fatalf("unmarshal batch response: %v", err)
	}
	if len(batchResp) != 4 {
		t.Fatalf("expected 4 batch responses, got %d", len(batchResp))
	}
	if batchResp[3].Error == nil || batchResp[3].Error.Code != CodeMethodNotFound {
		t.Fatalf("expected -32601 MethodNotFound for unknown method, got %+v", batchResp[3])
	}

	// Malformed JSON -> -32700 Parse error
	badJSONResp, err := srv.HandleJSONRPC(ctx, []byte(`{"jsonrpc":"2.0", broken`))
	if err != nil {
		t.Fatalf("HandleJSONRPC malformed: %v", err)
	}
	if !strings.Contains(string(badJSONResp), fmt.Sprintf(`"code":%d`, CodeParseError)) {
		t.Fatalf("expected -32700 parse error, got %s", string(badJSONResp))
	}
}

func TestMCPDefaultZeroTrustEvaluatorMatchesZTv2AndHonorsLawOverride(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Seed ZT-03 (1 of 2 MFA -> 50), ZT-05 (1 missing JWT exp -> 80), and an explicit zerotrust_law override for ZT-04 (pass -> 100).
	facts := []core.Fact{
		core.NewFact("idp.okta", "okta", "idp.user", "u1", map[string]any{
			"provider": "okta", "email": "alice@acme.example", "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("idp.okta", "okta", "idp.user", "u2", map[string]any{
			"provider": "okta", "email": "bob@acme.example", "privileged": true, "mfa_enabled": false,
		}),
		core.NewFact("ztv2.static_auth", "repo-1", "zt05.auth_policy", "jwt-no-exp", map[string]any{
			"config_path": "/srv/app/config.yaml", "line": 12, "policy_kind": "jwt_lifecycle",
			"subject_name": "jwt_ttl", "expiry_enabled": false, "rate_limit_enabled": true,
		}),
		core.NewFact("manual", "global", "zerotrust_law", "ZT-04", map[string]any{
			"law_id": "ZT-04", "status": "pass", "score": 100, "summary": "Verified segmentation",
		}),
	}
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatalf("UpsertFacts: %v", err)
	}

	zt := evaluateZeroTrustFromStore(ctx, facts, nil, now)
	// (50 + 100 + 80) / 3 = 230 / 3 = 76.67 -> 77/100 · 3/6.
	if zt.Summary() != "77/100 · 3/6" {
		t.Fatalf("evaluateZeroTrustFromStore = %q, want \"77/100 · 3/6\" (laws=%+v)", zt.Summary(), zt.Laws)
	}

	// Overriding an assessed law to not_assessed with empty summary must clear Score, FindingIDs, and Summary.
	factsWithNA := append(append([]core.Fact(nil), facts...),
		core.NewFact("manual", "global", "zerotrust_law", "ZT-03", map[string]any{
			"law_id": "ZT-03", "status": "not_assessed",
		}),
	)
	ztNA := evaluateZeroTrustFromStore(ctx, factsWithNA, nil, now)
	// Remaining assessed: ZT-04 (100) + ZT-05 (80) -> 90/100 · 2/6.
	if ztNA.Summary() != "90/100 · 2/6" {
		t.Fatalf("not_assessed override ZeroTrust = %q, want \"90/100 · 2/6\" (laws=%+v)", ztNA.Summary(), ztNA.Laws)
	}
	for _, l := range ztNA.Laws {
		if l.ID == core.LawZT03 {
			if l.Status != core.ZTNotAssessed || l.Score != nil || len(l.FindingIDs) != 0 || l.Summary != "Not assessed" {
				t.Fatalf("ZT-03 not_assessed override left stale fields: %+v", l)
			}
		}
	}
}

func TestMCPEnforcementAutoDefenseAndAssetGraphReadOnlyRedaction(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	st := seedRichTestStore(t, now)
	vault := newTestVault(t)

	// Seed enforcement records (one active, one pending) + kill-switch override + sensitive Candidate payload.
	exp := now.Add(2 * time.Hour)
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID:        "enf_active_001",
		Key:       "block_source|prod-db-01|198.51.100.77",
		Kind:      "block_source",
		TargetID:  "prod-db-01",
		Subject:   "198.51.100.77/32",
		Summary:   "Blocked ARTEX probe from 198.51.100.77 targeting prod-db-01",
		Status:    core.EnforcementActive,
		Verdict:   "allow",
		Reason:    "multi_port_stage_progression",
		Severity:  core.RiskCritical,
		Source:    "autodefense",
		Candidate: `{"secret_internal_candidate":"NEVER_LEAK_CANDIDATE_JSON"}`,
		CreatedAt: now,
		UpdatedAt: now,
		ExpiresAt: &exp,
	}); err != nil {
		t.Fatalf("PutEnforcementRecord active: %v", err)
	}
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID:        "enf_pending_002",
		Key:       "waf_rule|prod-db-01|proxy_bypass",
		Kind:      "waf_rule",
		TargetID:  "prod-db-01",
		Subject:   "X-Original-URL",
		Summary:   "Pending proxy-bypass WAF rule on db.acme.internal",
		Status:    core.EnforcementPending,
		Verdict:   "ask",
		Reason:    "approve_only",
		Severity:  core.RiskHigh,
		Source:    "autodefense",
		CreatedAt: now,
		UpdatedAt: now,
		ExpiresAt: &exp,
	}); err != nil {
		t.Fatalf("PutEnforcementRecord pending: %v", err)
	}
	if err := st.SetEnforcementState(ctx, "mode_override", "observe"); err != nil {
		t.Fatalf("SetEnforcementState: %v", err)
	}

	adCfg := core.AutoDefenseConfig{
		Enabled:                true,
		Mode:                   core.AutoDefenseModeApproveOnly,
		AllowWAFModify:         true,
		AllowFirewallHotDeploy: false,
		WAFBackend:             "local_nginx",
		WAFDefaultAction:       "managed_challenge",
		WebhookEnabled:         true,
		WebhookSecretVaultRef:  "secret_webhook_ref_never_leak",
		TarpitSnapshotPath:     "/var/lib/kyuu/secret-tarpit.db",
		AccessLogPaths:         []string{"/var/log/nginx/private-site-access.log"},
		SSHLogPaths:            []string{"/var/log/auth.log"},
	}
	enfCfg := core.EnforcementConfig{
		Mode: "auto",
		LocalWAF: core.LocalWAFConfig{
			Enabled:    true,
			Engine:     "nginx",
			SnippetDir: "/etc/nginx/kyuu-waf",
		},
	}

	srv, err := NewServer(Config{
		ReadDB:            st,
		MapSaver:          st,
		Vault:             vault,
		AutoDefensePolicy: &adCfg,
		EnforcementConfig: &enfCfg,
		Clock:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	callTool := func(id int, name string, args map[string]any) string {
		t.Helper()
		payload := map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      name,
				"arguments": args,
			},
		}
		rawReq, _ := json.Marshal(payload)
		rawResp, err := srv.HandleJSONRPC(ctx, rawReq)
		if err != nil {
			t.Fatalf("%s HandleJSONRPC: %v", name, err)
		}
		var env struct {
			Result CallToolResult `json:"result"`
			Error  *RPCError      `json:"error"`
		}
		if err := json.Unmarshal(rawResp, &env); err != nil {
			t.Fatalf("%s unmarshal: %v", name, err)
		}
		if env.Error != nil || env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("%s returned error: rpcErr=%+v result=%+v", name, env.Error, env.Result)
		}
		return env.Result.Content[0].Text
	}

	// 1. kyuu_enforcement_status
	enfText := callTool(10, ToolEnforcementStatus, map[string]any{"status": "all", "limit": 20})
	for _, forbidden := range []string{"prod-db-01", "198.51.100.77", "db.acme.internal", "NEVER_LEAK_CANDIDATE_JSON"} {
		if strings.Contains(enfText, forbidden) {
			t.Fatalf("kyuu_enforcement_status leaked %q:\n%s", forbidden, enfText)
		}
	}
	var enfOut map[string]any
	if err := json.Unmarshal([]byte(enfText), &enfOut); err != nil {
		t.Fatalf("decode enforcement status: %v", err)
	}
	if enfOut["stopped"] != true || enfOut["effective_mode"] != "observe" || enfOut["configured_mode"] != "auto" {
		t.Fatalf("unexpected kill-switch/mode state: %+v", enfOut)
	}
	if enfOut["action_count"] != float64(2) {
		t.Fatalf("expected 2 redacted actions, got %v", enfOut["action_count"])
	}

	// 2. kyuu_auto_defense_status
	adText := callTool(11, ToolAutoDefenseStatus, map[string]any{"recent_limit": 10})
	for _, forbidden := range []string{"secret_webhook_ref_never_leak", "private-site-access.log", "secret-tarpit.db", "prod-db-01", "198.51.100.77"} {
		if strings.Contains(adText, forbidden) {
			t.Fatalf("kyuu_auto_defense_status leaked %q:\n%s", forbidden, adText)
		}
	}
	var adOut map[string]any
	if err := json.Unmarshal([]byte(adText), &adOut); err != nil {
		t.Fatalf("decode auto defense status: %v", err)
	}
	if adOut["enabled"] != true || adOut["mode"] != core.AutoDefenseModeApproveOnly || adOut["access_log_watchers_count"] != float64(1) {
		t.Fatalf("unexpected auto-defense posture: %+v", adOut)
	}

	// 3. kyuu_asset_graph (verifying opaque node_id/edge_id + zero raw host/IP/domain/canary-callback/token leaks + placeholder filtering!)
	graphText := callTool(12, ToolAssetGraph, map[string]any{"include_mitigated": true})
	for _, forbidden := range []string{
		"prod-db-01", "vps-edge-02", "203.0.113.42", "198.51.100.77",
		"db.acme.internal", "SuperSecretPass123", "ghp_",
		"canary.mycorp", "canary[.]mycorp", "mycorp.com", "mycorp[.]com",
		"tok_super_secret_999", "tok_ext_route_777", "secret_hmac", "sig=",
		"KYUU_FAKE_API_KEY_HINT", "/srv/coolify",
	} {
		if strings.Contains(graphText, forbidden) {
			t.Fatalf("kyuu_asset_graph leaked %q:\n%s", forbidden, graphText)
		}
	}
	var graphOut struct {
		Nodes []MCPTopologyNodeView `json:"nodes"`
		Edges []MCPTopologyEdgeView `json:"edges"`
	}
	if err := json.Unmarshal([]byte(graphText), &graphOut); err != nil {
		t.Fatalf("decode asset graph: %v", err)
	}
	if len(graphOut.Nodes) == 0 {
		t.Fatalf("expected non-empty redacted asset graph nodes")
	}
	nodeIDs := make(map[string]bool)
	var firstHostPH string
	var sawCanaryTrap bool
	for _, n := range graphOut.Nodes {
		if !strings.HasPrefix(n.NodeID, "node_") {
			t.Fatalf("expected opaque node_id prefix node_, got %q", n.NodeID)
		}
		nodeIDs[n.NodeID] = true
		if firstHostPH == "" && strings.HasPrefix(n.Host, "HOST_") {
			firstHostPH = n.Host
		}
		if n.Kind == "canary_trap" {
			sawCanaryTrap = true
			if defanged, ok := n.Metadata["defanged_url"].(string); ok && defanged != "" {
				if !strings.Contains(defanged, "[TOKEN_REDACTED]") {
					t.Fatalf("expected canary trap defanged_url to redact token, got %q", defanged)
				}
			}
		}
	}
	if !sawCanaryTrap {
		t.Fatalf("expected at least one canary_trap node in kyuu_asset_graph:\n%s", graphText)
	}
	for _, e := range graphOut.Edges {
		if !nodeIDs[e.From] || !nodeIDs[e.To] {
			t.Fatalf("edge %s references unknown node_id (%s -> %s)", e.EdgeID, e.From, e.To)
		}
	}

	// 4. Filter kyuu_asset_graph using redacted HOST_XX placeholder!
	if firstHostPH != "" {
		scopedText := callTool(13, ToolAssetGraph, map[string]any{"host": firstHostPH})
		if strings.Contains(scopedText, "prod-db-01") || strings.Contains(scopedText, "vps-edge-02") {
			t.Fatalf("scoped kyuu_asset_graph leaked raw host:\n%s", scopedText)
		}
	}
}
