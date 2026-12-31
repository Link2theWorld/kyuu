package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func openTestVaultAndLedger(t *testing.T) (*security.Vault, *security.Ledger) {
	t.Helper()
	dir := t.TempDir()
	fastKDF := security.WithArgon2Params(security.Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
	})
	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-master-passphrase", fastKDF)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	ledger, err := security.OpenLedger(filepath.Join(dir, "audit_ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	return vault, ledger
}

func assertCFRestrainedCopy(t *testing.T, label, text string) {
	t.Helper()
	if strings.Contains(text, "!") {
		t.Errorf("%s contains exclamation mark prohibited: %q", label, text)
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
		t.Errorf("%s contains prohibited marketing phrase: %q", label, text)
	}
}

func TestReadOnlyExposureCollectorAndReachabilityEnrichment(t *testing.T) {
	vault, _ := openTestVaultAndLedger(t)
	roToken := "cf-ro-token-value-11223344"
	if err := vault.Set("cf_readonly_token", roToken); err != nil {
		t.Fatal(err)
	}

	// Reject inline secret material passed instead of a Vault key reference.
	if _, err := NewExposureCollector(ExposureConfig{ReadOnlyTokenVaultRef: "Bearer " + roToken}, vault); !errors.Is(err, ErrInlineSecretRejected) {
		t.Fatalf("expected ErrInlineSecretRejected for inline Bearer token, got %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("ExposureCollector must execute strictly read-only GET requests, got %s %s", r.Method, r.URL.Path)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+roToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "zone_1", "name": "example.com", "status": "active", "account": map[string]any{"id": "acc_1"}},
				},
				"result_info": map[string]int{"page": 1, "total_pages": 1},
			})
		case "/accounts/acc_1/access/apps":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"type": "self_hosted", "domain": "app.example.com"},
					{"type": "self_hosted", "domain": "direct.example.com"},
				},
				"result_info": map[string]int{"page": 1, "total_pages": 1},
			})
		case "/zones/zone_1/dns_records":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					// Orange-cloud proxied main app pointing to host-01 (203.0.113.10)
					{"id": "rec_1", "type": "A", "name": "app.example.com", "content": "203.0.113.10", "proxied": true, "proxiable": true, "ttl": 1},
					// Grey-cloud DNS-only subdomain pointing directly to host-02 (203.0.113.20)
					{"id": "rec_2", "type": "A", "name": "direct.example.com", "content": "203.0.113.20", "proxied": false, "proxiable": true, "ttl": 300},
					// TXT record whose value might hold sensitive verification tokens
					{"id": "rec_3", "type": "TXT", "name": "_acme-challenge.example.com", "content": "sk_live_" + "secret_token_should_be_omitted_123456", "proxied": false, "ttl": 120},
				},
				"result_info": map[string]int{"page": 1, "total_pages": 1},
			})
		case "/zones/zone_1/settings/ssl":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "ssl", "value": "strict"},
			})
		case "/zones/zone_1/settings/always_use_https":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "always_use_https", "value": "on"},
			})
		case "/zones/zone_1/settings/security_level":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "security_level", "value": "high"},
			})
		case "/zones/zone_1/rulesets/phases/http_request_firewall_managed/entrypoint":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":    "rs_managed_1",
					"phase": "http_request_firewall_managed",
					"rules": []map[string]any{{"id": "mrule_1", "action": "execute", "enabled": true}},
				},
			})
		case "/zones/zone_1/rulesets/phases/http_request_firewall_custom/entrypoint":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":    "rs_custom_1",
					"phase": "http_request_firewall_custom",
					"rules": []map[string]any{{"id": "crule_1", "action": "managed_challenge", "enabled": true}},
				},
			})
		case "/zones/zone_1/settings/waf":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "waf", "value": "on"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	col, err := NewExposureCollector(ExposureConfig{
		BaseURL:               srv.URL,
		ReadOnlyTokenVaultRef: "cf_readonly_token",
	}, vault)
	if err != nil {
		t.Fatalf("NewExposureCollector: %v", err)
	}

	facts, err := col.Collect(context.Background(), core.TargetConfig{ID: "cf-account"})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	var dnsCount, zoneSecCount int
	for _, f := range facts {
		if err := core.ValidateEvidence(f.Data); err != nil {
			t.Fatalf("fact %s failed ValidateEvidence: %v", f.Kind, err)
		}
		rawBytes, _ := json.Marshal(f.Data)
		if strings.Contains(string(rawBytes), "sk_live_secret_token") || strings.Contains(string(rawBytes), roToken) {
			t.Fatalf("raw secret leaked into emitted fact: %s", string(rawBytes))
		}
		switch f.Kind {
		case FactCloudflareDNSRecord:
			dnsCount++
			// Access only sees what goes through Cloudflare.
			if want := f.Data["name"] == "app.example.com"; f.Data["access_protected"] != want {
				t.Errorf("%v: access_protected is %v", f.Data["name"], f.Data["access_protected"])
			}
		case FactCloudflareZoneSecurity:
			zoneSecCount++
			if f.Data["ssl_mode"] != "strict" || f.Data["waf_enabled"] != true || f.Data["managed_ruleset_enabled"] != true {
				t.Fatalf("unexpected zone security data: %+v", f.Data)
			}
		}
	}
	if dnsCount != 3 || zoneSecCount != 1 {
		t.Fatalf("expected 3 dns_record facts and 1 zone_security fact, got dns=%d sec=%d", dnsCount, zoneSecCount)
	}

	// Verify EnrichReachability distinguishes:
	// (A) Cloudflare-proxied web service whose origin IP is locked down / behind tunnel -> public via Cloudflare proxy, origin shielded!
	shieldedBase := core.Reachability{Level: core.ReachLocalOnly, Sources: []string{"socket", "cloudflare_tunnel"}}
	shieldedReach, shieldedExp := EnrichReachabilityForHost("203.0.113.10", "app.example.com", 443, shieldedBase, facts)
	if !shieldedReach.IsPublic() || !shieldedExp.CloudflareProxied || shieldedExp.OriginIPDirectlyExposed || shieldedExp.WAFBypassable {
		t.Fatalf("expected Cloudflare-proxied with shielded origin, got reach=%+v exp=%+v", shieldedReach, shieldedExp)
	}

	// (B) Cloudflare-proxied web service whose origin IP ALSO accepts direct 0.0.0.0:443 traffic -> WAF bypassable!
	openOriginBase := core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"socket", "external_view"}}
	bypassReach, bypassExp := EnrichReachabilityForHost("203.0.113.10", "app.example.com", 443, openOriginBase, facts)
	if !bypassReach.IsPublic() || !bypassExp.CloudflareProxied || !bypassExp.OriginIPDirectlyExposed || !bypassExp.WAFBypassable {
		t.Fatalf("expected WAF-bypassable direct origin exposure, got reach=%+v exp=%+v", bypassReach, bypassExp)
	}

	// (C) Non-HTTP port (Redis 6379) on an orange-clouded host -> NOT protected by Cloudflare HTTP proxy!
	redisReach, redisExp := EnrichReachabilityForHost("203.0.113.10", "", 6379, openOriginBase, facts)
	if redisExp.CloudflareProxied || !redisExp.OriginIPDirectlyExposed || !redisReach.IsPublic() {
		t.Fatalf("expected Redis 6379 on origin IP to NOT be marked Cloudflare-proxied, got reach=%+v exp=%+v", redisReach, redisExp)
	}

	// (D) Grey-cloud (`proxied: false`) DNS record on 203.0.113.20 -> direct origin exposure in DNS!
	greyReach, greyExp := EnrichReachabilityForHost("203.0.113.20", "direct.example.com", 443, openOriginBase, facts)
	if greyExp.CloudflareProxied || !greyExp.OriginIPLeakedInDNS || !greyExp.OriginIPDirectlyExposed || !containsStrTest(greyReach.Sources, "cloudflare_dns_only") {
		t.Fatalf("expected unproxied direct origin DNS exposure, got reach=%+v exp=%+v", greyReach, greyExp)
	}
}

// A setting that the token may not read is not known to be off.
func TestZoneSettingsThatCannotBeRead(t *testing.T) {
	refused := http.StatusForbidden
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/settings/ssl") {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "ssl", "value": "strict"}})
			return
		}
		w.WriteHeader(refused)
	}))
	defer srv.Close()
	c := &ExposureCollector{cfg: ExposureConfig{BaseURL: srv.URL}}
	for status, want := range map[int]any{
		http.StatusForbidden: nil,
		http.StatusNotFound:  false, // the zone has no rules
	} {
		refused = status
		f, err := c.fetchZoneSecurityFact(t.Context(), "token", "cloudflare", cfZone{ID: "zone_1", Name: "example.com"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if f.Data["ssl_mode"] != "strict" || f.Data["always_use_https"] != nil || f.Data["waf_enabled"] != want || f.Data["managed_ruleset_enabled"] != want {
			t.Errorf("HTTP %d: %v", status, f.Data)
		}
	}
}

func TestTemporaryVirtualPatchMitigationDrafts(t *testing.T) {
	_, ledger := openTestVaultAndLedger(t)

	finding := core.Finding{
		RuleID:   "nday.kev_reachable",
		Module:   "module-1-nday",
		Title:    "Path traversal in legacy-web 1.2.0 (CVE-2026-4100)",
		Severity: core.RiskCritical,
		Asset: core.Asset{
			Type:  "package",
			ID:    "host-01:pkg:legacy-web",
			Name:  "legacy-web",
			Host:  "host-01",
			Scope: core.AssetScopeHost,
		},
		Vuln: &core.VulnIntel{
			ID:      "CVE-2026-4100",
			CVE:     "CVE-2026-4100",
			KEV:     true,
			Package: "legacy-web",
		},
	}
	finding.EnsureFingerprint("legacy-web@1.2.0:CVE-2026-4100")

	draft, err := GenerateMitigationDraft(finding, MitigationOptions{
		Hostname:            "app.example.com",
		BlockedPathPrefixes: []string{"/cgi-bin", "/actuator"},
		BlockedMethods:      []string{"TRACE"},
		Ledger:              ledger,
		Actor:               "alice",
	})
	if err != nil {
		t.Fatalf("GenerateMitigationDraft failed: %v", err)
	}

	if !draft.HumanReviewRequired || draft.AutoApplied {
		t.Fatalf("mitigation draft must strictly require human review and never auto-apply: %+v", draft)
	}
	if draft.RecommendedWAFAction != "managed_challenge" {
		t.Fatalf("expected default recommended WAF action managed_challenge, got %q", draft.RecommendedWAFAction)
	}
	if !strings.Contains(draft.CaddySnippet, "respond @") || !strings.Contains(draft.CaddySnippet, "403") {
		t.Fatalf("unexpected Caddy snippet:\n%s", draft.CaddySnippet)
	}
	if !strings.Contains(draft.NginxSnippet, "return 403;") || !strings.Contains(draft.NginxSnippet, "location ^~ /actuator") {
		t.Fatalf("unexpected Nginx snippet:\n%s", draft.NginxSnippet)
	}
	if !strings.Contains(draft.CloudflareWAFExpression, `http.host eq "app.example.com"`) ||
		!strings.Contains(draft.CloudflareWAFExpression, `starts_with(http.request.uri.path, "/actuator")`) {
		t.Fatalf("unexpected Cloudflare WAF expression: %s", draft.CloudflareWAFExpression)
	}
	assertCFRestrainedCopy(t, "MitigationDraft.Notes", draft.Notes)

	// Reject untrusted injection attempts in path or hostname.
	if _, err := GenerateMitigationFromSpec(MitigationSpec{
		Service:             "web",
		BlockedPathPrefixes: []string{"/admin; return 200;"},
	}); err == nil {
		t.Fatal("expected injection characters in blocked path prefix to be rejected")
	}
	if _, err := GenerateMitigationFromSpec(MitigationSpec{
		Service:  "web",
		Hostname: `evil.com" or true or "a`,
	}); err == nil {
		t.Fatal("expected injection characters in hostname to be rejected")
	}

	// Verify Registry integration.
	reg := core.NewRegistry()
	if err := RegisterAll(reg, nil); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}
	tpl, ok := reg.RemediationTemplate(TemplateVirtualPatchID)
	if !ok {
		t.Fatalf("expected %s registered in core.Registry", TemplateVirtualPatchID)
	}
	plan, err := tpl.Render(finding, map[string]string{"hostname": "app.example.com"})
	if err != nil || plan.TemplateID != TemplateVirtualPatchID {
		t.Fatalf("VirtualPatchTemplate.Render failed: plan=%+v err=%v", plan, err)
	}
	assertCFRestrainedCopy(t, "VirtualPatchTemplate.Notes", plan.Notes)

	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}
}

func TestApprovedWAFActionDefaultOffTokenSeparationApproversAndLedgerOrder(t *testing.T) {
	vault, ledger := openTestVaultAndLedger(t)
	roToken := "cf-readonly-secret-token-001"
	wafToken := "cf-minimal-waf-secret-token-002"
	if err := vault.Set("cf_ro", roToken); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_waf_min", wafToken); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_duplicate_ro", roToken); err != nil {
		t.Fatal(err)
	}

	var apiCalls atomic.Int32
	now := time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC)

	// 1. Default-off verification: DefaultWAFApprovalConfig MUST have Enabled == false and make zero calls.
	defCfg := DefaultWAFApprovalConfig()
	if defCfg.Enabled {
		t.Fatal("DefaultWAFApprovalConfig().Enabled must be false")
	}
	disabledGate, err := NewWAFApprovalGate(defCfg, vault, ledger)
	if err != nil {
		t.Fatalf("NewWAFApprovalGate(disabled) failed: %v", err)
	}
	if disabledGate.Enabled() {
		t.Fatal("disabledGate.Enabled() must be false")
	}
	if _, err := disabledGate.CreateRequest(WAFMitigationRequest{SourceIP: "198.51.100.42"}); !errors.Is(err, ErrWAFActionDisabled) {
		t.Fatalf("expected ErrWAFActionDisabled from CreateRequest when disabled, got %v", err)
	}
	if _, err := disabledGate.ApproveAndExecute(context.Background(), WAFMitigationRequest{RequestID: "r1", SourceIP: "198.51.100.42"}, HumanApproval{RequestID: "r1", ApproverID: "alice"}); !errors.Is(err, ErrWAFActionDisabled) {
		t.Fatalf("expected ErrWAFActionDisabled from ApproveAndExecute when disabled, got %v", err)
	}

	// 2. Separate minimal-privilege token checks:
	// 2a. Reject same Vault ref name as ReadOnlyTokenVaultRef.
	_, err = NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:               true,
		ZoneID:                "zone_1",
		WAFTokenVaultRef:      "cf_ro",
		ReadOnlyTokenVaultRef: "cf_ro",
		AllowedApprovers:      []string{"U_ALICE"},
	}, vault, ledger)
	if !errors.Is(err, ErrSeparateWAFTokenRequired) {
		t.Fatalf("expected ErrSeparateWAFTokenRequired when sharing vault key ref, got %v", err)
	}

	// 2b. Reject distinct Vault ref names that resolve to the exact same token value.
	sameSecretGate, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:               true,
		ZoneID:                "zone_1",
		WAFTokenVaultRef:      "cf_duplicate_ro",
		ReadOnlyTokenVaultRef: "cf_ro",
		AllowedApprovers:      []string{"U_ALICE"},
	}, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sameSecretGate.CreateRequest(WAFMitigationRequest{SourceIP: "198.51.100.42"}); !errors.Is(err, ErrSeparateWAFTokenRequired) {
		t.Fatalf("expected ErrSeparateWAFTokenRequired when distinct vault refs store identical token, got %v", err)
	}

	// 2c. Reject nil Ledger when enabled.
	if _, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:          true,
		ZoneID:           "zone_1",
		WAFTokenVaultRef: "cf_waf_min",
		AllowedApprovers: []string{"U_ALICE"},
	}, vault, nil); !errors.Is(err, ErrLedgerRequired) {
		t.Fatalf("expected ErrLedgerRequired when ledger is nil, got %v", err)
	}

	// 3. Mock Cloudflare Rulesets API server that verifies `security.Ledger` ALREADY holds
	// request, approval, AND execution entries BEFORE the HTTP server even responds.
	var deletedRuleID atomic.Value
	rules := []map[string]any{}
	writeRules := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"result":  map[string]any{"id": "rs_custom_1", "phase": "http_request_firewall_custom", "rules": rules},
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+wafToken {
			t.Errorf("expected minimal-privilege WAF token, got %q", r.Header.Get("Authorization"))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Method == http.MethodGet && r.URL.Path == "/zones/zone_1/rulesets/phases/http_request_firewall_custom/entrypoint" {
			writeRules(w)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/zones/zone_1/rulesets/rs_custom_1/rules" {
			// Verify pre-execution Ledger entries exist ON DISK at the moment Cloudflare receives the API request.
			if err := ledger.Verify(); err != nil {
				t.Errorf("ledger.Verify failed during HTTP call: %v", err)
			}
			entries, err := ledger.List()
			if err != nil {
				t.Errorf("ledger.List failed during HTTP call: %v", err)
			}
			var sawReq, sawApp, sawExec bool
			for _, e := range entries {
				switch e.Action {
				case "cloudflare.waf.request":
					sawReq = true
				case "cloudflare.waf.approval":
					sawApp = true
				case "cloudflare.waf.execution":
					sawExec = true
				}
			}
			if !sawReq || !sawApp || !sawExec {
				t.Errorf("expected request, approval, AND execution entries in Ledger BEFORE Cloudflare API call; got entries=%+v", entries)
			}

			var payload cfCustomRulePayload
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode custom rule payload: %v", err)
			}
			if payload.Action != "managed_challenge" {
				t.Errorf("expected default action managed_challenge, got %q", payload.Action)
			}
			_, _, end := ParseKYUUWAFDescription(payload.Description)
			if end == nil || payload.Expression != fmt.Sprintf("((ip.src eq 198.51.100.42)) and http.request.timestamp.sec lt %d", end.Unix()) {
				t.Errorf("unexpected expression: %q", payload.Expression)
			}

			rules = append(rules, map[string]any{"id": "cf_rule_77", "action": payload.Action, "description": payload.Description, "enabled": true})
			writeRules(w)
			return
		}

		if r.Method == http.MethodDelete && r.URL.Path == "/zones/zone_1/rulesets/rs_custom_1/rules/cf_rule_77" {
			deletedRuleID.Store("cf_rule_77")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
			return
		}

		http.NotFound(w, r)
	}))
	defer srv.Close()

	gate, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:               true,
		BaseURL:               srv.URL,
		ZoneID:                "zone_1",
		WAFTokenVaultRef:      "cf_waf_min",
		ReadOnlyTokenVaultRef: "cf_ro",
		AllowedApprovers:      []string{"U_ALICE", "U_BOB"},
	}, vault, ledger)
	if err != nil {
		t.Fatalf("NewWAFApprovalGate: %v", err)
	}

	// Reject loopback / private RFC1918 source IPs.
	for _, badIP := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "100.64.0.10", "0.0.0.0", "not-an-ip"} {
		if _, err := gate.CreateRequest(WAFMitigationRequest{SourceIP: badIP, RequestedAt: now}); !errors.Is(err, ErrInvalidAttackerIP) {
			t.Fatalf("expected ErrInvalidAttackerIP for %q, got %v", badIP, err)
		}
	}

	// Create valid request leaving Action and ExpiresAt empty to verify defaults.
	req, err := gate.CreateRequest(WAFMitigationRequest{
		SourceIP:    "198.51.100.42",
		Reason:      "Internal .env canary triggered",
		TrapEventID: "ev_101",
		RequestedBy: "kyuu-serve",
		RequestedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateRequest failed: %v", err)
	}
	if req.Action != WAFActionManagedChallenge {
		t.Fatalf("expected default action managed_challenge, got %q", req.Action)
	}
	wantExpiry := now.Add(7 * 24 * time.Hour)
	if !req.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("expected 7-day expiry %s, got %s", wantExpiry, req.ExpiresAt)
	}

	// Unauthorized approver MUST be rejected and trigger zero Cloudflare API calls.
	_, err = gate.ApproveAndExecute(context.Background(), req, HumanApproval{
		RequestID:  req.RequestID,
		ApproverID: "U_MALLORY",
		ApprovedAt: now.Add(1 * time.Minute),
		Channel:    "slack",
	})
	if !errors.Is(err, ErrUnauthorizedApprover) {
		t.Fatalf("expected ErrUnauthorizedApprover for U_MALLORY, got %v", err)
	}
	if apiCalls.Load() != 0 {
		t.Fatalf("expected 0 Cloudflare API calls after unauthorized approval attempt, got %d", apiCalls.Load())
	}

	// Authorized approver U_ALICE succeeds.
	applied, err := gate.ApproveAndExecute(context.Background(), req, HumanApproval{
		RequestID:  req.RequestID,
		ApproverID: "U_ALICE",
		ApprovedAt: now.Add(2 * time.Minute),
		Channel:    "slack",
		Note:       "Confirmed internal canary trigger",
	})
	if err != nil {
		t.Fatalf("ApproveAndExecute failed: %v", err)
	}
	if applied.Action != WAFActionManagedChallenge || !applied.ExpiresAt.Equal(wantExpiry) || applied.RuleID != "cf_rule_77" {
		t.Fatalf("unexpected applied rule: %+v", applied)
	}
	if apiCalls.Load() != 2 {
		t.Fatalf("expected one read and one write at Cloudflare, got %d calls", apiCalls.Load())
	}

	// Verify automatic 7-day expiration revocation: before 7d -> 0 revoked; at/after 7d -> revoked!
	revokedEarly, err := gate.RevokeExpired(context.Background(), now.Add(6*24*time.Hour))
	if err != nil || len(revokedEarly) != 0 {
		t.Fatalf("expected 0 rules revoked at day 6, got %v (err=%v)", revokedEarly, err)
	}
	revokedAfter7d, err := gate.RevokeExpired(context.Background(), now.Add(7*24*time.Hour+time.Minute))
	if err != nil || len(revokedAfter7d) != 1 || revokedAfter7d[0] != "cf_rule_77" || deletedRuleID.Load() != "cf_rule_77" {
		t.Fatalf("expected cf_rule_77 revoked after 7 days, got %v (err=%v)", revokedAfter7d, err)
	}

	if err := ledger.Verify(); err != nil {
		t.Fatalf("final ledger.Verify failed: %v", err)
	}
}

func TestCrowdSecPassiveSignalClient(t *testing.T) {
	vault, ledger := openTestVaultAndLedger(t)
	if err := vault.Set("crowdsec_machine_pwd", "cs-secret-password-9988"); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)
	intrusionEvent := core.TrapTriggerEvent{
		ID:          "ev_900",
		TrapID:      "trap_env_01",
		TokenID:     "tok_01",
		Tier:        core.TrapTierInternal,
		Kind:        core.TrapEventIntrusion,
		Host:        "host-02",
		SourceIP:    "198.51.100.88",
		ASN:         "AS64500",
		Country:     "DE",
		TriggeredAt: now,
	}

	// 1. Default-off check.
	defCfg := DefaultCrowdSecConfig()
	if defCfg.Enabled {
		t.Fatal("DefaultCrowdSecConfig().Enabled must be false")
	}
	disabledClient, err := NewCrowdSecClient(defCfg, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := disabledClient.SubmitCanarySignal(context.Background(), intrusionEvent); !errors.Is(err, ErrCrowdSecDisabled) {
		t.Fatalf("expected ErrCrowdSecDisabled when disabled, got %v", err)
	}

	var loginHits, signalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/watchers/login":
			loginHits.Add(1)
			var req crowdSecLoginRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Password != "cs-secret-password-9988" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":   200,
				"expire": time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
				"token":  "cs-jwt-token-xyz",
			})
		case "/v1/signals":
			signalHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer cs-jwt-token-xyz" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var signals []CrowdSecSignal
			if err := json.NewDecoder(r.Body).Decode(&signals); err != nil || len(signals) != 1 {
				http.Error(w, "bad payload", http.StatusBadRequest)
				return
			}
			if signals[0].Source.IP != "198.51.100.88" || signals[0].Scenario != DefaultCrowdSecScenario {
				t.Errorf("unexpected CrowdSec signal payload: %+v", signals[0])
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"OK"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewCrowdSecClient(CrowdSecConfig{
		Enabled:          true,
		LAPIURL:          srv.URL,
		MachineID:        "kyuu-prod-01",
		PasswordVaultRef: "crowdsec_machine_pwd",
	}, vault, ledger)
	if err != nil {
		t.Fatalf("NewCrowdSecClient: %v", err)
	}

	// Reject external recon background noise, self-tests, and public scanner leaks.
	reconEvent := intrusionEvent
	reconEvent.Tier = core.TrapTierExternal
	reconEvent.Kind = core.TrapEventRecon
	if _, err := client.SubmitCanarySignal(context.Background(), reconEvent); !errors.Is(err, ErrNonIntrusionSignalRejected) {
		t.Fatalf("expected external recon decoy hit rejected, got %v", err)
	}

	selfTestEvent := intrusionEvent
	selfTestEvent.SelfTest = true
	if _, err := client.SubmitCanarySignal(context.Background(), selfTestEvent); !errors.Is(err, ErrNonIntrusionSignalRejected) {
		t.Fatalf("expected self-test hit rejected, got %v", err)
	}
	if signalHits.Load() != 0 {
		t.Fatalf("expected 0 CrowdSec LAPI signals sent for rejected non-intrusion events, got %d", signalHits.Load())
	}

	// Submit genuine internal canary intrusion signal twice to verify JWT caching as well.
	sig, err := client.SubmitCanarySignal(context.Background(), intrusionEvent)
	if err != nil {
		t.Fatalf("SubmitCanarySignal failed: %v", err)
	}
	assertCFRestrainedCopy(t, "CrowdSecSignal.Message", sig.Message)

	if _, err := client.SubmitCanarySignal(context.Background(), intrusionEvent); err != nil {
		t.Fatalf("second SubmitCanarySignal failed: %v", err)
	}
	if loginHits.Load() != 1 || signalHits.Load() != 2 {
		t.Fatalf("expected 1 cached LAPI login and 2 signal submissions, got login=%d signals=%d", loginHits.Load(), signalHits.Load())
	}

	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify failed: %v", err)
	}
}

func TestEdgeCasesEntrypointBootstrapCIDRMitigationAndNoHackBackGuard(t *testing.T) {
	vault, ledger := openTestVaultAndLedger(t)
	if err := vault.Set("waf_tok", "waf-only-token-888"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cs_direct_tok", "cs-direct-bearer-999"); err != nil {
		t.Fatal(err)
	}

	// 1. Endpoint CIDR allowlist mitigation profile (Caddy, Nginx, Cloudflare WAF)
	draft, err := GenerateMitigationFromSpec(MitigationSpec{
		FindingID:           "abcd1234",
		CVE:                 "CVE-2026-9900",
		Service:             "admin-panel",
		Hostname:            "panel.example.com",
		Profile:             ProfileEndpointAllowlist,
		BlockedPathPrefixes: []string{"/admin"},
		AllowedSourceCIDRs:  []string{"203.0.113.5", "198.51.100.0/24"},
	})
	if err != nil {
		t.Fatalf("ProfileEndpointAllowlist failed: %v", err)
	}
	if !strings.Contains(draft.CaddySnippet, "not remote_ip") ||
		!strings.Contains(draft.NginxSnippet, "allow 203.0.113.5/32;") ||
		!strings.Contains(draft.CloudflareWAFExpression, "not ip.src in {") {
		t.Fatalf("unexpected CIDR allowlist draft: %+v", draft)
	}
	assertCFRestrainedCopy(t, "CIDR.Notes", draft.Notes)

	// 2. WAFApprovalGate direct ApproveAndExecute (without prior CreateRequest) in a zone without a ruleset
	var created atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/zones/zone_bootstrap/rulesets" {
			created.Store(true)
			entries, err := ledger.List()
			if err != nil || len(entries) < 3 {
				t.Errorf("expected request+approval+execution in ledger before the ruleset is created, got %d (%v)", len(entries), err)
			}
			var in cfNewRuleset
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Rules) != 1 {
				t.Errorf("new ruleset: %+v (%v)", in, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": map[string]any{
					"id":    "rs_bootstrapped",
					"rules": []map[string]any{{"id": "rule_boot_1", "action": "managed_challenge", "description": in.Rules[0].Description, "enabled": true}},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	gate, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:          true,
		BaseURL:          srv.URL,
		ZoneID:           "zone_bootstrap",
		WAFTokenVaultRef: "waf_tok",
		AllowedApprovers: []string{"U_LEAD"},
	}, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 8, 22, 30, 0, 0, time.UTC)
	directReq := WAFMitigationRequest{
		RequestID:   "wafreq_direct_01",
		SourceIP:    "203.0.113.77",
		RequestedAt: now,
	}
	applied, err := gate.ApproveAndExecute(context.Background(), directReq, HumanApproval{
		RequestID:  "wafreq_direct_01",
		ApproverID: "U_LEAD",
		ApprovedAt: now,
	})
	if err != nil || !created.Load() || applied.RuleID != "rule_boot_1" {
		t.Fatalf("expected a new ruleset with the rule, applied=%+v err=%v", applied, err)
	}

	// 3. CrowdSec direct TokenVaultRef + No-Hack-Back check refusing LAPIURL pointing at attacker IP!
	hackBackClient, err := NewCrowdSecClient(CrowdSecConfig{
		Enabled:       true,
		LAPIURL:       "http://198.51.100.88:8080",
		TokenVaultRef: "cs_direct_tok",
	}, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hackBackClient.SubmitCanarySignal(context.Background(), core.TrapTriggerEvent{
		ID:       "ev_hb",
		Tier:     core.TrapTierInternal,
		Kind:     core.TrapEventIntrusion,
		SourceIP: "198.51.100.88",
	})
	if err == nil {
		t.Fatal("expected CrowdSecClient to refuse connection when LAPIURL host matches attacker source IP")
	}

	// Also exercise EnrichReachability convenience wrapper.
	base := core.Reachability{Level: core.ReachPublicInferred, Sources: []string{"socket"}}
	outReach := EnrichReachability("203.0.113.99", 443, base, nil)
	if outReach.Level != core.ReachPublicInferred {
		t.Fatalf("expected unchanged reachability when no Cloudflare facts match, got %+v", outReach)
	}
}

func containsStrTest(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}

func TestWAFApprovalGate_TrackAppliedRules_CrossProcessRevoke(t *testing.T) {
	vault, ledger := openTestVaultAndLedger(t)
	if err := vault.Set("waf_tok", "waf-only-token-cross-proc"); err != nil {
		t.Fatal(err)
	}

	var deletedRules []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rs_1","rules":[
				{"id":"rule_expired_1","description":"KYUU approved mitigation req=wafreq_expired expires=2026-12-15T12:00:00Z"},
				{"id":"rule_active_2","description":"KYUU approved mitigation req=wafreq_active expires=2026-12-16T12:00:00Z"}]}}`))
			return
		}
		if r.Method == http.MethodDelete {
			deletedRules = append(deletedRules, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":{}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	gate, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:          true,
		BaseURL:          srv.URL,
		ZoneID:           "zone_persist",
		WAFTokenVaultRef: "waf_tok",
		AllowedApprovers: []string{"U_OPS"},
	}, vault, ledger)
	if err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	persisted := []WAFAppliedRule{
		{
			RequestID:  "wafreq_expired",
			ZoneID:     "zone_persist",
			RulesetID:  "rs_1",
			RuleID:     "rule_expired_1",
			SourceIP:   "198.51.100.21",
			Action:     WAFActionManagedChallenge,
			ApproverID: "U_OPS",
			AppliedAt:  base,
			ExpiresAt:  base.Add(7 * 24 * time.Hour),
		},
		{
			RequestID:  "wafreq_active",
			ZoneID:     "zone_persist",
			RulesetID:  "rs_1",
			RuleID:     "rule_active_2",
			SourceIP:   "198.51.100.22",
			Action:     WAFActionManagedChallenge,
			ApproverID: "U_OPS",
			AppliedAt:  base.Add(24 * time.Hour),
			ExpiresAt:  base.Add(8 * 24 * time.Hour),
		},
	}
	// Duplicate import must deduplicate by RuleID.
	gate.TrackAppliedRules(persisted)
	gate.TrackAppliedRules(persisted)
	if got := len(gate.AppliedRules()); got != 2 {
		t.Fatalf("AppliedRules len = %d, want 2", got)
	}

	revoked, err := gate.RevokeExpired(context.Background(), base.Add(7*24*time.Hour+time.Minute))
	if err != nil {
		t.Fatalf("RevokeExpired: %v", err)
	}
	if len(revoked) != 1 || revoked[0] != "rule_expired_1" || len(deletedRules) != 1 {
		t.Fatalf("unexpected revoked=%v deleted=%v", revoked, deletedRules)
	}
	remaining := gate.AppliedRules()
	if len(remaining) != 1 || remaining[0].RuleID != "rule_active_2" {
		t.Fatalf("unexpected remaining rules: %+v", remaining)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify: %v", err)
	}
}
