package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const behaviorTestZone = "zone-test"

var behaviorTestNow = time.Date(2026, 4, 20, 16, 0, 0, 0, time.UTC)

// fakeCloudflare is an httptest stand-in for the Rulesets API. It keeps rules in memory and logs writes. The zone
// starts with a ruleset for custom rules and with none for rate limits.
type fakeCloudflare struct {
	mu     sync.Mutex
	srv    *httptest.Server
	nextID int
	rules  map[string][]map[string]any // by ruleset ID, which is the phase
	writes []string
	reject int              // HTTP status returned to writes when non-zero
	level  string           // the security level of the zone
	listed []map[string]any // the entries of the IP List

	// before runs without the lock for each request. lose, when set, decides what happens to a write whose
	// connection is then dropped: "before" discards it, "after" applies it.
	before func(method string)
	lose   string
}

func newFakeCloudflare(t *testing.T) *fakeCloudflare {
	t.Helper()
	f := &fakeCloudflare{rules: map[string][]map[string]any{cloudflare.WAFPhaseCustom: {}}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCloudflare) set(edit func(*fakeCloudflare)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	edit(f)
}

func (f *fakeCloudflare) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	before := f.before
	f.mu.Unlock()
	if before != nil {
		before(r.Method)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, raw))
		if f.reject != 0 {
			w.WriteHeader(f.reject)
			return
		}
		switch f.lose {
		case "before":
			panic(http.ErrAbortHandler)
		case "after":
			defer panic(http.ErrAbortHandler)
			w = httptest.NewRecorder()
		}
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	add := func(phase string, rule map[string]any) {
		f.nextID++
		rule["id"] = fmt.Sprintf("cf_rule_%d", f.nextID)
		f.rules[phase] = append(f.rules[phase], rule)
	}
	// Only the calls that https://developers.cloudflare.com/ruleset-engine/rulesets-api/ describes exist.
	_, path, inZone := strings.Cut(r.URL.Path, "/rulesets")
	entrypoint, isEntrypoint := strings.CutSuffix(path, "/entrypoint")
	set, ruleID, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/rules")
	ruleID = strings.TrimPrefix(ruleID, "/")
	at := slices.IndexFunc(f.rules[set], func(rule map[string]any) bool { return rule["id"] == ruleID })
	switch {
	case strings.HasSuffix(r.URL.Path, "/settings/security_level"):
		if r.Method == http.MethodPatch {
			f.level = fmt.Sprint(body["value"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"value": f.level}})
		return
	case strings.HasPrefix(r.URL.Path, "/accounts/acct/rules/lists/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": f.list(r, raw)})
		return
	case !inZone:
		http.NotFound(w, r)
		return
	case r.Method == http.MethodGet && isEntrypoint:
		set = strings.TrimPrefix(entrypoint, "/phases/")
	case r.Method == http.MethodPost && path == "":
		set = fmt.Sprint(body["phase"])
		for _, rule := range body["rules"].([]any) {
			add(set, rule.(map[string]any))
		}
	case r.Method == http.MethodPost && f.rules[set] != nil && ruleID == "":
		add(set, body)
	case r.Method == http.MethodPatch && at >= 0:
		body["id"] = ruleID
		f.rules[set][at] = body
	case r.Method == http.MethodDelete && at >= 0:
		f.rules[set] = slices.Delete(f.rules[set], at, at+1)
	default:
		set = ""
	}
	if f.rules[set] == nil {
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": set, "rules": f.rules[set]}})
}

// list answers for an IP List. Its entries change at once.
func (f *fakeCloudflare) list(r *http.Request, raw []byte) any {
	switch {
	case !strings.HasSuffix(r.URL.Path, "/items"):
		return map[string]any{"name": "kyuu_blocked", "kind": "ip", "status": "completed"}
	case r.Method == http.MethodPost:
		_ = json.Unmarshal(raw, &f.listed)
		f.listed[0]["id"] = "item"
	case r.Method == http.MethodDelete:
		f.listed = nil
	default:
		return append([]map[string]any{}, f.listed...)
	}
	return map[string]any{"operation_id": "op"}
}

func (f *fakeCloudflare) snapshot() (rules []map[string]any, writes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append(slices.Clone(f.rules[cloudflare.WAFPhaseCustom]), f.rules[cloudflare.WAFPhaseRateLimit]...), slices.Clone(f.writes)
}

// behaviorTestConfig writes a config whose Cloudflare API is the fake and returns its path.
func behaviorTestConfig(t *testing.T, cf *fakeCloudflare, edit func(*core.Config)) (string, *core.Config, *security.Vault) {
	t.Helper()
	dir := t.TempDir()
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(dir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(dir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(dir, "ledger.jsonl")
	cfg.Cloudflare.APIBaseURL = cf.srv.URL
	cfg.Cloudflare.WAF.Enabled = true
	cfg.Cloudflare.WAF.ZoneID = behaviorTestZone
	cfg.Cloudflare.WAF.WAFTokenVaultRef = "cf_waf_token"
	cfg.Cloudflare.WAF.AllowedApprovers = []string{"operator"}
	cfg.Enforcement.AllowCIDRs = []string{"203.0.113.0/28"}
	if edit != nil {
		edit(&cfg)
	}
	path := filepath.Join(dir, "kyuu.yaml")
	if err := core.SaveConfig(path, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, "test-passphrase")
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	if err := vault.Set("cf_waf_token", "synthetic-token"); err != nil {
		t.Fatalf("vault.Set: %v", err)
	}
	return path, &cfg, vault
}

var (
	behaviorActionIDRe = regexp.MustCompile(`enf_[0-9a-f]{12}`)
	behaviorLedgerRe   = regexp.MustCompile(`"ledger_hash": "[0-9a-f]{64}"`)
	behaviorExemptRe   = regexp.MustCompile(`auto-exempted \d+ operator/host`)
)

// normalizeBehaviorGolden removes random IDs and the addresses of the machine that runs the test, which
// the anti-lockout guard adds to the exclusion list.
func normalizeBehaviorGolden(s string) string {
	s = behaviorActionIDRe.ReplaceAllString(s, "enf_X")
	s = behaviorLedgerRe.ReplaceAllString(s, `"ledger_hash": "X"`)
	s = behaviorExemptRe.ReplaceAllString(s, "auto-exempted N operator/host")
	for _, ip := range containment.DetectLocalHostIPs() {
		addr := regexp.QuoteMeta(ip.Unmap().String())
		s = regexp.MustCompile(`([{ ])`+addr+` `).ReplaceAllString(s, "$1")
		s = regexp.MustCompile(` `+addr+`}`).ReplaceAllString(s, "}")
	}
	return s
}

// TestWakeOutputUnchangedWithoutBehaviorRules compares WAF actions, firewall actions, hardening steps and
// Cloudflare API writes with a golden file generated before behavior rules existed (origin/main 5798a1d).
func TestWakeOutputUnchangedWithoutBehaviorRules(t *testing.T) {
	var out bytes.Buffer
	inputs := []WakeOptions{
		{SourceIP: "198.51.100.77", UserAgent: "artex-enrich/1.0", Path: "/v1/models"},
		{SourceIP: "198.51.100.78", UserAgent: "curl/8.5.0", Path: "/api/v1/auth/login", Signals: []string{"auth_bruteforce_burst"}, Category: "auth_bruteforce"},
		{SourceIP: "198.51.100.79", UserAgent: "Mozilla/5.0", Path: "/.env", Signals: []string{"credential_bridge_path_hunt", "proxy_bypass_header_probe"}},
	}
	for _, mode := range []string{"observe", "dry_run", "approve_only", "auto"} {
		for i, in := range inputs {
			cf := newFakeCloudflare(t)
			path, _, vault := behaviorTestConfig(t, cf, nil)
			in.Mode = mode
			in.AllowWAFModify = true
			in.ExplicitConfig = true
			in.JSON = true
			in.WAFBackend = "cloudflare"
			in.HotDeployOptions.Vault = vault
			var stdout bytes.Buffer
			res, err := RunWake(context.Background(), GlobalOptions{
				ConfigPath: path, NoLLM: true, Passphrase: "test-passphrase", HTTPClient: cf.srv.Client(),
				Stdout: &stdout, Stderr: &bytes.Buffer{}, Now: func() time.Time { return behaviorTestNow },
			}, in)
			if err != nil {
				t.Fatalf("mode %s input %d: %v", mode, i, err)
			}
			var printed map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &printed); err != nil {
				t.Fatalf("decode output: %v", err)
			}
			keys := make([]string, 0, len(printed))
			for _, k := range []string{"record", "report", "behavior_rules"} {
				if _, ok := printed[k]; ok {
					keys = append(keys, k)
				}
			}
			_, writes := cf.snapshot()
			raw, err := json.MarshalIndent(map[string]any{
				"output_keys": keys, "waf": res.Report.WAFActions, "firewall": res.Report.FirewallActions,
				"hardening": res.Report.Hardening.Steps, "writes": writes,
			}, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "## %s %d\n%s\n", mode, i, normalizeBehaviorGolden(string(raw)))
		}
	}
	golden := filepath.Join("testdata", "wake_existing.golden")
	if os.Getenv("KYUU_UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, out.Bytes()) {
		t.Fatalf("wake output changed for existing inputs\n got:\n%s\nwant:\n%s", out.Bytes(), want)
	}
}
