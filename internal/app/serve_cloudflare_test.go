package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func (s *servedConsole) postRaw(path string, body any) (int, string) {
	s.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, s.url+"/api/v1/"+path, bytes.NewReader(raw))
	req.Header.Set("Origin", s.url)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, buf.String()
}

func (s *servedConsole) fullHome() (dashboard.HomeResponse, string) {
	s.t.Helper()
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Get(s.url + "/api/v1/home")
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		s.t.Fatal(err)
	}
	var home dashboard.HomeResponse
	if err := json.Unmarshal(buf.Bytes(), &home); err != nil {
		s.t.Fatal(err)
	}
	return home, buf.String()
}

// Guards the four product rules: tokens never leak into kyuu.yaml/API/ledger/log, write-capable read tokens are refused,
// removal is refused while a KYUU rule is in effect on Cloudflare, and saving preserves unrelated settings.
func TestConsoleCloudflareConnectSaveRemoveAndSecretBoundary(t *testing.T) {
	const (
		readTok  = "cf-read-tok-fixture-000111222333"
		writeTok = "cf-overbroad-tok-fixture-444555"
		wafTok   = "cf-waf-tok-fixture-666777888999"
		pass     = "cf-test-vault-passphrase"
	)

	now := time.Now().UTC().Truncate(time.Second)
	var graphqlStatus atomic.Int32
	graphqlStatus.Store(http.StatusOK)

	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer " + readTok:
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-ro","status":"active"}}`)
			case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/tok-ro":
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"success":false}`)
			case r.Method == http.MethodGet && (r.URL.Path == "/zones" || r.URL.Path == "/zones/z1"):
				if r.URL.Path == "/zones/z1" {
					_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"z1","name":"example.org","status":"active","account":{"id":"acct1"},"plan":{"name":"Free Website"}}}`)
				} else {
					_, _ = fmt.Fprint(w, `{"success":true,"result":[{"id":"z1","name":"example.org","status":"active","account":{"id":"acct1"},"plan":{"name":"Free Website"}}],"result_info":{"page":1,"total_pages":1}}`)
				}
			case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/dns_records":
				_, _ = fmt.Fprint(w, `{"success":true,"result":[]}`)
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/z1/settings/"):
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"ssl","value":"strict"}}`)
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/z1/rulesets/"):
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprint(w, `{"success":false}`)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/access/apps"):
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"success":false}`)
			case r.Method == http.MethodPost && r.URL.Path == "/graphql":
				if code := int(graphqlStatus.Load()); code != http.StatusOK {
					w.WriteHeader(code)
					_, _ = fmt.Fprint(w, `{"data":null,"errors":[{"message":"not authorized"}]}`)
					return
				}
				_, _ = fmt.Fprintf(w, `{"data":{"viewer":{"zones":[{"firewallEventsAdaptive":[{"rayName":"r1","clientIP":"203.0.113.7","clientCountryName":"DE","datetime":%[1]q,"action":"block","source":"firewallManaged","clientRequestPath":"/wp-login.php?x=1","ruleId":"rule-1"},
					{"rayName":"r2","clientIP":"203.0.113.8","clientCountryName":"KR","datetime":%[1]q,"action":"managed_challenge_bypassed","source":"firewallCustom","clientRequestPath":"/","ruleId":"rule-2"},
					{"rayName":"r3","clientIP":"203.0.113.8","clientCountryName":"KR","datetime":%[1]q,"action":"managed_challenge_non_interactive_solved","source":"firewallCustom","clientRequestPath":"/","ruleId":"rule-2"}]}]}},"errors":null}`, now.Add(-10*time.Minute).Format(time.RFC3339)) // r2 and r3 passed
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case "Bearer " + writeTok:
			switch r.URL.Path {
			case "/user/tokens/verify":
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-rw","status":"active"}}`)
			case "/user/tokens/tok-rw":
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-rw","status":"active","policies":[{"effect":"allow","permission_groups":[{"id":"g1","name":"Zone Read"},{"id":"g2","name":"Zone WAF Write"}]}]}}`)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		case "Bearer " + wafTok:
			switch r.URL.Path {
			case "/user/tokens/verify":
				_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"tok-waf","status":"active"}}`)
			case "/user/tokens/tok-waf":
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"success":false}`)
			case "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint",
				"/zones/z1/rulesets/phases/http_ratelimit/entrypoint":
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprint(w, `{"success":false}`)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"success":false}`)
		}
	}))
	defer cfSrv.Close()

	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("KYUU_PASSPHRASE", pass)

	// Start with unrelated settings in kyuu.yaml that Save and Remove must preserve.
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, ".kyuu", "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, ".kyuu", "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, ".kyuu", "audit_ledger.jsonl")
	cfg.Trust.GitHubUsers = []string{"alice"}
	cfg.Notifiers.MinimalDetail = true
	cfg.Enforcement.Mode = core.EnforcementModeApproveOnly
	cfg.Cloudflare.APIBaseURL = cfSrv.URL
	cfg.Cloudflare.CrowdSec = core.CrowdSecSettings{LAPIURL: "http://127.0.0.1:8080", Scenario: "kyuu/test"}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	s := serveConsole(t, GlobalOptions{
		ConfigPath: cfgPath,
		NoLLM:      true,
		NoColor:    true,
		Passphrase: pass,
		HTTPClient: cfSrv.Client(),
	}, ServeOptions{DashboardInteractive: true})

	// 1. Write-capable read token is refused.
	code, body := s.postRaw("cloudflare", dashboard.CloudflareCheckRequest{Token: writeTok})
	if code != http.StatusBadRequest || !strings.Contains(body, `"code":"cf_write_token"`) {
		t.Fatalf("write-capable read token = %d %s", code, body)
	}
	if strings.Contains(body, writeTok) {
		t.Fatalf("error leaked write token: %s", body)
	}

	// 2. Valid read token returns zones and missing access permission, stores nothing.
	code, body = s.postRaw("cloudflare", dashboard.CloudflareCheckRequest{Token: readTok})
	if code != http.StatusOK || !strings.Contains(body, `"example.org"`) || !strings.Contains(body, `"access"`) {
		t.Fatalf("check read token = %d %s", code, body)
	}
	if strings.Contains(body, readTok) {
		t.Fatalf("check leaked read token: %s", body)
	}
	if loaded, err := core.LoadConfig(cfgPath); err != nil || loaded.Cloudflare.Enabled {
		t.Fatalf("check must store nothing: enabled=%v err=%v", loaded.Cloudflare.Enabled, err)
	}

	// 3. Reusing the read token as the WAF token is refused.
	code, body = s.postRaw("cloudflare/save", dashboard.CloudflareSaveRequest{
		ReadToken: readTok, ZoneIDs: []string{"z1"}, WAFToken: readTok, WAFZoneID: "z1",
	})
	if code != http.StatusBadRequest || !strings.Contains(body, `"code":"cf_same_token"`) {
		t.Fatalf("same token save = %d %s", code, body)
	}

	// 4. Save with step 1 + step 2 persists tokens in vault, updates only chosen fields, and restarts serve.
	code, body = s.postRaw("cloudflare/save", dashboard.CloudflareSaveRequest{
		ReadToken: readTok, ZoneIDs: []string{"z1"}, WAFToken: wafTok, WAFZoneID: "z1",
	})
	if code != http.StatusOK {
		t.Fatalf("save = %d %s", code, body)
	}
	s.openedAgain(2)

	savedCfg, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !savedCfg.Cloudflare.Enabled || !savedCfg.Cloudflare.SecurityEvents.Enabled ||
		savedCfg.Cloudflare.ReadOnlyTokenVaultRef != cloudflareReadTokenRef ||
		!slices.Equal(savedCfg.Cloudflare.ZoneIDs, []string{"z1"}) ||
		!savedCfg.Cloudflare.WAF.Enabled || savedCfg.Cloudflare.WAF.ZoneID != "z1" ||
		savedCfg.Cloudflare.WAF.WAFTokenVaultRef != cloudflareWAFTokenRef {
		t.Fatalf("saved cloudflare config = %+v", savedCfg.Cloudflare)
	}
	for _, approver := range []string{"web:session", "web:bearer", "web:loopback"} {
		if !slices.Contains(savedCfg.Cloudflare.WAF.AllowedApprovers, approver) {
			t.Errorf("missing console approver %q in %v", approver, savedCfg.Cloudflare.WAF.AllowedApprovers)
		}
	}
	// Unrelated settings must be preserved.
	if !slices.Equal(savedCfg.Trust.GitHubUsers, []string{"alice"}) ||
		!savedCfg.Notifiers.MinimalDetail ||
		savedCfg.Enforcement.Mode != core.EnforcementModeApproveOnly ||
		savedCfg.Cloudflare.CrowdSec.Scenario != "kyuu/test" {
		t.Fatalf("unrelated settings changed: trust=%+v notifiers=%+v enf=%+v crowdsec=%+v",
			savedCfg.Trust, savedCfg.Notifiers, savedCfg.Enforcement, savedCfg.Cloudflare.CrowdSec)
	}

	// Wait for the zone card to show up with the refreshed attack aggregate.
	s.wait("cloudflare zone card", func() bool {
		home, _ := s.fullHome()
		return len(home.Cloudflare) == 1 && home.Cloudflare[0].Stopped24h == 1 && len(home.Cloudflare[0].Countries) == 1 && home.Cloudflare[0].ReadAt != ""
	})

	// Check secret boundary across kyuu.yaml, API response, ledger and serve log.
	yamlRaw, _ := os.ReadFile(cfgPath)
	ledgerRaw, _ := os.ReadFile(cfg.Storage.LedgerPath)
	_, homeRaw := s.fullHome()
	for name, blob := range map[string]string{
		"kyuu.yaml": string(yamlRaw),
		"save body": body,
		"home JSON": homeRaw,
		"ledger":    string(ledgerRaw),
		"serve log": s.out.String(),
	} {
		for _, secret := range []string{readTok, writeTok, wafTok} {
			if strings.Contains(blob, secret) {
				t.Errorf("%s leaked secret %q", name, secret)
			}
		}
	}
	if strings.Contains(homeRaw, "203.0.113.7") {
		t.Errorf("home JSON leaked client IP from Cloudflare events")
	}

	// Verify both tokens are stored in vault.
	v, err := security.OpenVault(cfg.Storage.VaultPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Get(cloudflareReadTokenRef); got != readTok {
		t.Fatalf("vault read token mismatch")
	}
	if got, _ := v.Get(cloudflareWAFTokenRef); got != wafTok {
		t.Fatalf("vault waf token mismatch")
	}

	// 5. Remove is refused while a KYUU rule is still in effect on Cloudflare.
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	activeRec := core.EnforcementRecord{
		ID:        "enf_cf_active",
		Key:       "block_source||203.0.113.99",
		Kind:      string(containment.ActionBlockSource),
		Subject:   "203.0.113.99",
		Channels:  []string{containment.LegEdge},
		Status:    core.EnforcementActive,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.PutEnforcementRecord(context.Background(), activeRec); err != nil {
		t.Fatal(err)
	}
	code, body = s.postRaw("cloudflare/remove", dashboard.CloudflareRemoveRequest{})
	if code != http.StatusBadRequest || !strings.Contains(body, `"code":"cf_has_blocks"`) {
		t.Fatalf("remove while rule active = %d %s", code, body)
	}

	// Once the rule is rolled back, remove succeeds, cleans kyuu.yaml and deletes tokens from vault.
	activeRec.Status = core.EnforcementRolledBack
	activeRec.UpdatedAt = now.Add(time.Second)
	if err := st.PutEnforcementRecord(context.Background(), activeRec); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	pictures := filepath.Join(dir, ".kyuu", "pictures")
	if err := os.Mkdir(pictures, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example.org.jpg", "holiday.jpg"} {
		if err := os.WriteFile(filepath.Join(pictures, name), []byte("picture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	code, body = s.postRaw("cloudflare/remove", dashboard.CloudflareRemoveRequest{})
	if code != http.StatusOK {
		t.Fatalf("remove after rollback = %d %s", code, body)
	}
	if left, err := filepath.Glob(filepath.Join(pictures, "*")); err != nil || len(left) != 1 || filepath.Base(left[0]) != "holiday.jpg" {
		t.Fatalf("pictures after remove = %v %v", left, err)
	}
	s.openedAgain(3)

	afterCfg, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if afterCfg.Cloudflare.Enabled || afterCfg.Cloudflare.WAF.Enabled || afterCfg.Cloudflare.ReadOnlyTokenVaultRef != "" {
		t.Fatalf("cloudflare still present after remove: %+v", afterCfg.Cloudflare)
	}
	if !slices.Equal(afterCfg.Trust.GitHubUsers, []string{"alice"}) || afterCfg.Cloudflare.CrowdSec.Scenario != "kyuu/test" {
		t.Fatalf("remove altered unrelated settings: %+v", afterCfg)
	}
	v, err = security.OpenVault(cfg.Storage.VaultPath, pass)
	if err != nil {
		t.Fatal(err)
	}
	if v.Has(cloudflareReadTokenRef) || v.Has(cloudflareWAFTokenRef) {
		t.Fatalf("vault still has Cloudflare tokens after remove: %v", v.ListKeys())
	}
}

func TestCloudflareRefreshFailureNeverFailsAudit(t *testing.T) {
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/zones/z1" {
			_, _ = fmt.Fprint(w, `{"success":true,"result":{"id":"z1","name":"example.org","status":"active","plan":{"name":"Free"}}}`)
			return
		}
		if r.URL.Path == "/graphql" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"data":null,"errors":[{"message":"not authorized"}]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	defer cfSrv.Close()

	dir := t.TempDir()
	vault, err := security.OpenVault(filepath.Join(dir, "vault.enc"), "test-pass")
	if err != nil {
		t.Fatal(err)
	}
	const secret = "cf-secret-refresh-token"
	if err := vault.Set(cloudflareReadTokenRef, secret); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &core.Config{
		Cloudflare: core.CloudflareConfig{
			Enabled:               true,
			APIBaseURL:            cfSrv.URL,
			ReadOnlyTokenVaultRef: cloudflareReadTokenRef,
			ZoneIDs:               []string{"z1"},
		},
	}
	var logBuf strings.Builder
	refresher := &cloudflareRefresher{
		g:     GlobalOptions{HTTPClient: cfSrv.Client()},
		cfg:   cfg,
		vault: vault,
		st:    st,
		say:   func(line string) { logBuf.WriteString(line + "\n") },
	}
	refresher.refresh(context.Background(), true)

	zones, err := st.ListCloudflareZones(context.Background())
	if err != nil || len(zones) != 1 || zones[0].LastWhy != "permission" {
		t.Fatalf("zones after failed refresh = %+v, err=%v", zones, err)
	}
	if strings.Contains(logBuf.String(), secret) || strings.Contains(zones[0].LastError, secret) {
		t.Fatalf("refresh failure leaked token")
	}
	// Verify helper compiles against cloudflare package.
	_ = cloudflare.FactCloudflareZoneSecurity
}
