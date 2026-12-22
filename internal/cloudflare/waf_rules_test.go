package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateAndCompileWAFRuleSpec(t *testing.T) {
	guard := WAFRuleGuard{
		ProtectedCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		HostIPs:        []netip.Addr{netip.MustParseAddr("203.0.113.10")},
		ProtectedPaths: []string{"/admin/health"},
		MaxTTL:         DefaultWAFTTL,
	}

	t.Run("compiles rich ARTEX/agent predicate with auto-exemptions", func(t *testing.T) {
		spec := WAFRuleSpec{
			Backend: "cloudflare",
			Action:  WAFActionManagedChallenge,
			Predicate: WAFRulePredicate{
				Hostnames:         []string{"api.example.com"},
				PathPrefixes:      []string{"/graphql", "/.env"},
				PathContains:      []string{"../"},
				Methods:           []string{"post", "get"},
				UserAgentContains: []string{"artex-enrich", "pentagi"},
				HeaderMatches:     map[string]string{"X-Agent-Id": "auto"},
			},
			TTL:    24 * time.Hour,
			Reason: "suspected ARTEX agentic recon",
		}
		norm, notes, err := ValidateWAFRuleSpec(spec, guard)
		if err != nil {
			t.Fatalf("ValidateWAFRuleSpec: %v", err)
		}
		if len(notes) < 2 {
			t.Fatalf("expected auto-exemption guard notes, got %v", notes)
		}
		expr, err := CompileCloudflareExpression(norm)
		if err != nil {
			t.Fatalf("CompileCloudflareExpression: %v", err)
		}
		for _, want := range []string{
			`http.host eq "api.example.com"`,
			`starts_with(http.request.uri.path, "/.env")`,
			`starts_with(http.request.uri.path, "/graphql")`,
			`lower(raw.http.request.uri) contains "../"`,
			`http.request.method in {"GET" "POST"}`,
			`lower(http.user_agent) contains "artex-enrich"`,
			`any(lower(http.request.headers["x-agent-id"][*])[*] contains "auto")`,
			`not ip.src in {198.51.100.0/24 203.0.113.10}`,
			`starts_with(http.request.uri.path, "/_kyuu/")`,
			`starts_with(http.request.uri.path, "/admin/health")`,
		} {
			if !strings.Contains(expr, want) {
				t.Errorf("compiled expression missing %q\nfull expr: %s", want, expr)
			}
		}

		preview, err := PreviewWAFRule(spec, guard)
		if err != nil || !preview.Valid {
			t.Fatalf("PreviewWAFRule: valid=%v err=%v", preview.Valid, err)
		}
		if !strings.Contains(preview.NginxSnippet, "return 403;") || !strings.Contains(preview.CaddySnippet, "respond @kyuu_waf_") {
			t.Fatalf("expected valid Nginx and Caddy snippets in preview")
		}
	})

	t.Run("rejects anti-lockout violations and catch-alls", func(t *testing.T) {
		badCases := []struct {
			name string
			spec WAFRuleSpec
			want error
		}{
			{
				name: "empty predicate catch-all",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "root slash only catch-all",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "loopback source",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceIPs: []string{"127.0.0.1"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "private source on cloudflare",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceIPs: []string{"10.0.0.5"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "protected operator CIDR overlap",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceIPs: []string{"198.51.100.42"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "monitored host IP",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceIPs: []string{"203.0.113.10"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "too broad IPv4 /7",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceCIDRs: []string{"192.0.0.0/7"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "protected KYUU callback path",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/_kyuu/callback"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "TTL exceeds 168h",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceIPs: []string{"203.0.113.99"}}, TTL: 200 * time.Hour},
				want: ErrInvalidWAFRuleSpec,
			},
			{
				name: "quote injection in UA",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{UserAgentContains: []string{`bad" or true`}}},
				want: ErrInvalidWAFRuleSpec,
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := ValidateWAFRuleSpec(tc.spec, guard)
				if !errors.Is(err, tc.want) {
					t.Fatalf("got err %v, want %v", err, tc.want)
				}
			})
		}
	})

	t.Run("backend aliases normalize cleanly", func(t *testing.T) {
		for raw, want := range map[string]string{
			"":            WAFBackendAuto,
			"auto":        WAFBackendAuto,
			"cf":          WAFBackendCloudflare,
			"cloudflare":  WAFBackendCloudflare,
			"nginx":       WAFBackendLocalNginx,
			"local_nginx": WAFBackendLocalNginx,
			"caddy":       WAFBackendLocalCaddy,
			"local_caddy": WAFBackendLocalCaddy,
		} {
			got, err := NormalizeWAFBackend(raw)
			if err != nil || got != want {
				t.Fatalf("NormalizeWAFBackend(%q) = (%q, %v), want %q", raw, got, err, want)
			}
		}
	})
}

func TestWAFApprovalGateInspectUpsertPatchAndRollback(t *testing.T) {
	vault, ledger := openTestVaultAndLedger(t)
	if err := vault.Set("cf_ro_tok", "ro-token-111"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf_waf_tok", "waf-write-token-222"); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	customRules := []map[string]any{
		{
			"id":          "existing_rule_1",
			"action":      "managed_challenge",
			"expression":  `(ip.src eq 198.51.100.77)`,
			"description": "operator existing rule",
			"enabled":     true,
		},
	}
	var rateLimitRules []map[string]any
	var calls []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_custom", "phase": WAFPhaseCustom, "rules": customRules},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z1/rulesets/phases/http_ratelimit/entrypoint":
			if len(rateLimitRules) == 0 {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_rl", "phase": WAFPhaseRateLimit, "rules": rateLimitRules},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint/rules":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = "cf_rule_new_1"
			customRules = append(customRules, body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_custom", "phase": WAFPhaseCustom, "rules": customRules},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/rulesets/phases/http_ratelimit/entrypoint/rules":
			http.NotFound(w, r)
		case r.Method == http.MethodPut && r.URL.Path == "/zones/z1/rulesets/phases/http_ratelimit/entrypoint":
			var body struct {
				Rules []map[string]any `json:"rules"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			for i := range body.Rules {
				body.Rules[i]["id"] = "cf_rl_1"
			}
			rateLimitRules = body.Rules
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_rl", "phase": WAFPhaseRateLimit, "rules": rateLimitRules},
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/zones/z1/rulesets/rs_custom/rules/"):
			ruleID := strings.TrimPrefix(r.URL.Path, "/zones/z1/rulesets/rs_custom/rules/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = ruleID
			for i := range customRules {
				if customRules[i]["id"] == ruleID {
					customRules[i] = body
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  map[string]any{"id": "rs_custom", "rules": customRules},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z1/rulesets/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gate, err := NewWAFApprovalGate(WAFApprovalConfig{
		Enabled:               true,
		BaseURL:               srv.URL,
		ZoneID:                "z1",
		WAFTokenVaultRef:      "cf_waf_tok",
		ReadOnlyTokenVaultRef: "cf_ro_tok",
		AllowedApprovers:      []string{AutoDefenseApproverID},
		HTTPClient:            srv.Client(),
	}, vault, ledger)
	if err != nil {
		t.Fatalf("NewWAFApprovalGate: %v", err)
	}

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Inspect live rules.
	live, err := gate.InspectCustomRules(ctx, "z1")
	if err != nil || len(live) != 1 || live[0].RuleID != "existing_rule_1" || live[0].KYUUManaged {
		t.Fatalf("InspectCustomRules: %+v err=%v", live, err)
	}

	// 2. Dry-run makes zero write HTTP calls and logs to ledger.
	dryRes, err := gate.UpsertCustomRule(ctx, WAFRuleSpec{
		Action:    WAFActionBlock,
		Predicate: WAFRulePredicate{SourceIPs: []string{"203.0.113.55"}},
		TTL:       12 * time.Hour,
		DryRun:    true,
		Reason:    "dry run check",
	}, WAFRuleGuard{}, HumanApproval{ApproverID: AutoDefenseApproverID, ApprovedAt: now})
	if err != nil || dryRes.Expression != `(ip.src eq 203.0.113.55)` {
		t.Fatalf("dry run failed: %+v err=%v", dryRes, err)
	}

	// 3. Create new rate-limit rule (triggers 404 -> PUT entrypoint bootstrap).
	rlApplied, err := gate.UpsertCustomRule(ctx, WAFRuleSpec{
		Action:    WAFActionRateLimit,
		Predicate: WAFRulePredicate{PathPrefixes: []string{"/v1/models"}, UserAgentContains: []string{"artex"}},
		RateLimit: &WAFRateLimitSpec{RequestsPerPeriod: 20, PeriodSeconds: 60, MitigationTimeoutSeconds: 300},
		TTL:       24 * time.Hour,
		Reason:    "throttle ARTEX AI API recon",
	}, WAFRuleGuard{}, HumanApproval{ApproverID: AutoDefenseApproverID, ApprovedAt: now})
	if err != nil {
		t.Fatalf("UpsertCustomRule rate_limit: %v", err)
	}
	if rlApplied.RuleID != "cf_rl_1" || rlApplied.Phase != WAFPhaseRateLimit {
		t.Fatalf("unexpected rate limit rule: %+v", rlApplied)
	}
	// The API rejects a rate limit without cf.colo.id, and below Enterprise a challenge with a mitigation timeout.
	sent, _ := json.Marshal(rateLimitRules[0]["ratelimit"])
	if got := string(sent); got != `{"characteristics":["ip.src","cf.colo.id"],"mitigation_timeout":0,"period":60,"requests_per_period":20}` {
		t.Fatalf("ratelimit payload = %s", got)
	}

	// 4. Patch existing rule in-place -> snapshots previous expression -> Rollback restores prior rule via PATCH!
	patched, err := gate.UpsertCustomRule(ctx, WAFRuleSpec{
		RuleID:    "existing_rule_1",
		Action:    WAFActionBlock,
		Predicate: WAFRulePredicate{SourceCIDRs: []string{"203.0.113.0/24"}},
		TTL:       6 * time.Hour,
		Reason:    "tighten existing rule",
	}, WAFRuleGuard{}, HumanApproval{ApproverID: AutoDefenseApproverID, ApprovedAt: now})
	if err != nil {
		t.Fatalf("UpsertCustomRule patch: %v", err)
	}
	if !patched.WasUpdated || patched.PreviousExpression != `(ip.src eq 198.51.100.77)` || patched.PreviousAction != WAFActionManagedChallenge {
		t.Fatalf("expected snapshot of previous rule, got %+v", patched)
	}
	if err := gate.Rollback(ctx, patched, AutoDefenseApproverID); err != nil {
		t.Fatalf("Rollback patched rule: %v", err)
	}

	mu.Lock()
	restoredExpr := customRules[0]["expression"]
	restoredAction := customRules[0]["action"]
	mu.Unlock()
	if restoredExpr != `(ip.src eq 198.51.100.77)` || restoredAction != "managed_challenge" {
		t.Fatalf("rollback did not restore prior rule: expr=%v action=%v", restoredExpr, restoredAction)
	}

	// Verify ledger integrity.
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger tampered: %v", err)
	}
}

func TestWAFRuleVerifierSecurityRegressions(t *testing.T) {
	guard := WAFRuleGuard{
		ProtectedCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		HostIPs:        []netip.Addr{netip.MustParseAddr("203.0.113.10")},
		ProtectedPaths: []string{"/admin/health"},
		MaxTTL:         DefaultWAFTTL,
	}

	t.Run("Caddyfile quoting, distinct header_regexp names, root glob, and path OR semantics", func(t *testing.T) {
		spec := WAFRuleSpec{
			Backend: WAFBackendLocalCaddy,
			Action:  WAFActionBlock,
			Predicate: WAFRulePredicate{
				PathPrefixes:      []string{"/graphql", "/.env"},
				PathContains:      []string{"../", "foo #bar {test} $x"},
				UserAgentContains: []string{"Mozilla/5.0 artex #1 {agent} $v"},
				HeaderMatches: map[string]string{
					"X-Agent-Id":   "auto #tag",
					"X-Custom-Sig": "sig {val} $1",
				},
			},
			TTL: time.Hour,
		}
		norm, _, err := ValidateWAFRuleSpec(spec, guard)
		if err != nil {
			t.Fatalf("ValidateWAFRuleSpec: %v", err)
		}
		caddy := CompileCaddyWAFRule("lwaf_test01", norm, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))

		// Both PathPrefixes and PathContains MUST combine into ONE path_regexp (OR semantics), not separate path + path_regexp (AND).
		if strings.Contains(caddy, "\n    path ") {
			t.Fatalf("Caddy snippet emitted separate `path` alongside `path_regexp` (AND mismatch):\n%s", caddy)
		}
		if !strings.Contains(caddy, `path_regexp kyuu_path_lwaf_test01 "(?i)(^/\\.env|^/graphql|\\.\\./|foo #bar \\{test\\} \\$x)"`) {
			t.Fatalf("Caddy path_regexp missing safe quoting or combined alternation:\n%s", caddy)
		}
		// Distinct matcher names and double-quoted regex arguments for UA and multiple HeaderMatches.
		if !strings.Contains(caddy, `header_regexp kyuu_ua_lwaf_test01 User-Agent "(?i)(Mozilla/5\\.0 artex #1 \\{agent\\} \\$v)"`) {
			t.Fatalf("Caddy UA header_regexp not safely quoted/named:\n%s", caddy)
		}
		if !strings.Contains(caddy, `header_regexp kyuu_hdr_lwaf_test01_0 x-agent-id "(?i)auto #tag"`) ||
			!strings.Contains(caddy, `header_regexp kyuu_hdr_lwaf_test01_1 x-custom-sig "(?i)sig \\{val\\} \\$1"`) {
			t.Fatalf("Caddy multiple header_regexp missing distinct names or quoting:\n%s", caddy)
		}
		// Root path glob must yield "/*" not bare "*".
		if got := caddyPathGlob("/"); got != "/*" {
			t.Fatalf("caddyPathGlob(\"/\") = %q, want \"/*\"", got)
		}
		if got := caddyPathGlob("/_kyuu/"); got != "/_kyuu/*" {
			t.Fatalf("caddyPathGlob(\"/_kyuu/\") = %q, want \"/_kyuu/*\"", got)
		}
	})

	t.Run("Nginx cidrToNginxRegex exact across arbitrary IPv4 CIDRs and IPv6 validation", func(t *testing.T) {
		// Exhaustively test every aligned power-of-2 octet range in 0..255 across all 256 byte values.
		for bits := 0; bits <= 8; bits++ {
			step := 1 << (8 - bits)
			for lo := 0; lo < 256; lo += step {
				hi := lo + step - 1
				rx := decimalByteRangeRegex(lo, hi)
				re, err := regexp.Compile("^" + rx + "$")
				if err != nil {
					t.Fatalf("invalid regex for [%d,%d]: %q: %v", lo, hi, rx, err)
				}
				for v := 0; v <= 255; v++ {
					want := v >= lo && v <= hi
					if got := re.MatchString(strconv.Itoa(v)); got != want {
						t.Fatalf("decimalByteRangeRegex(%d,%d)=%q: match(%d)=%v, want %v", lo, hi, rx, v, got, want)
					}
				}
			}
		}

		// Verify real CIDR boundary checks (/12, /10, /25, /28, /30, and IPv6 /10, /7, /32).
		cidrCases := []struct {
			cidr  string
			match []string
			no    []string
		}{
			{"172.16.0.0/12", []string{"172.16.0.1", "172.24.10.2", "172.31.255.254"}, []string{"172.15.255.255", "172.32.0.0"}},
			{"100.64.0.0/10", []string{"100.64.0.1", "100.100.5.5", "100.127.255.255"}, []string{"100.63.255.255", "100.128.0.0"}},
			{"203.0.113.128/25", []string{"203.0.113.128", "203.0.113.200", "203.0.113.255"}, []string{"203.0.113.0", "203.0.113.127"}},
			{"198.51.100.16/28", []string{"198.51.100.16", "198.51.100.25", "198.51.100.31"}, []string{"198.51.100.15", "198.51.100.32"}},
			{"fe80::/10", []string{"fe80::1", "fe9a:1::2", "febf:ffff::1"}, []string{"fe7f::1", "fec0::1"}},
			{"fc00::/7", []string{"fc00::1", "fd12:3456::1"}, []string{"fbff::1", "fe00::1"}},
			{"2001:db8::/32", []string{"2001:db8::", "2001:db8::1", "2001:db8:abcd::1"}, []string{"2001:db80::1", "2001:db9::1"}},
		}
		for _, tc := range cidrCases {
			rx, err := cidrToNginxRegex(tc.cidr)
			if err != nil {
				t.Fatalf("cidrToNginxRegex(%q): %v", tc.cidr, err)
			}
			re, err := regexp.Compile("^(" + rx + ")$")
			if err != nil {
				t.Fatalf("compile regex %q for %q: %v", rx, tc.cidr, err)
			}
			for _, ip := range tc.match {
				if !re.MatchString(ip) {
					t.Errorf("%q (%q) failed to match %q", tc.cidr, rx, ip)
				}
			}
			for _, ip := range tc.no {
				if re.MatchString(ip) {
					t.Errorf("%q (%q) unexpectedly matched %q", tc.cidr, rx, ip)
				}
			}
		}

		// Ambiguous zero-group IPv6 CIDR must be explicitly rejected on local_nginx (not silently downgraded to base IP).
		_, _, err := ValidateWAFRuleSpec(WAFRuleSpec{
			Backend:   WAFBackendLocalNginx,
			Action:    WAFActionBlock,
			Predicate: WAFRulePredicate{SourceCIDRs: []string{"2001:0:0::/48"}},
			TTL:       time.Hour,
		}, guard)
		if !errors.Is(err, ErrInvalidWAFRuleSpec) {
			t.Fatalf("expected ErrInvalidWAFRuleSpec for zero-group IPv6 CIDR on local_nginx, got %v", err)
		}
		// On Cloudflare, preview succeeds with a warning and omits broken NginxSnippet.
		prev, err := PreviewWAFRule(WAFRuleSpec{
			Backend:   WAFBackendCloudflare,
			Action:    WAFActionBlock,
			Predicate: WAFRulePredicate{SourceCIDRs: []string{"2001:0:0::/48"}},
			TTL:       time.Hour,
		}, guard)
		if err != nil || prev.NginxSnippet != "" || len(prev.Warnings) == 0 {
			t.Fatalf("expected cloudflare preview with nginx warning, got %+v err=%v", prev, err)
		}
	})

	t.Run("rejects catch-all path bypasses and IPv4-mapped IPv6 umbrella prefixes", func(t *testing.T) {
		badCases := []struct {
			name string
			spec WAFRuleSpec
			want error
		}{
			{
				name: "mixed root / with /login catch-all OR bypass",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/", "/login"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "mixed root / with path_contains catch-all OR bypass",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/"}, PathContains: []string{"wp-login"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "duplicate slash prefix //",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"//"}}},
				want: ErrInvalidWAFRuleSpec,
			},
			{
				name: "duplicate slash prefix /admin//x",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathPrefixes: []string{"/admin//x"}}},
				want: ErrInvalidWAFRuleSpec,
			},
			{
				name: "catch-all path_contains /",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathContains: []string{"/"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "single-char path_contains a",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathContains: []string{"a"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "protected path substring _kyuu in path_contains",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{PathContains: []string{"_kyuu"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "IPv4-mapped IPv6 umbrella ::fffe:0:0/95",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceCIDRs: []string{"::fffe:0:0/95"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "NAT64 well-known 64:ff9b::/96",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceCIDRs: []string{"64:ff9b::/96"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
			{
				name: "NAT64 single host 64:ff9b::cb00:7105/128",
				spec: WAFRuleSpec{Backend: "cloudflare", Action: WAFActionBlock, Predicate: WAFRulePredicate{SourceCIDRs: []string{"64:ff9b::cb00:7105/128"}}},
				want: ErrWAFAntiLockoutBlocked,
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, _, err := ValidateWAFRuleSpec(tc.spec, guard)
				if !errors.Is(err, tc.want) {
					t.Fatalf("got err %v, want %v", err, tc.want)
				}
			})
		}

		// Valid single public IPv4-mapped IPv6 address still unmaps cleanly to IPv4.
		norm, _, err := ValidateWAFRuleSpec(WAFRuleSpec{
			Backend:   "cloudflare",
			Action:    WAFActionBlock,
			Predicate: WAFRulePredicate{SourceIPs: []string{"::ffff:203.0.113.55"}},
			TTL:       time.Hour,
		}, guard)
		if err != nil || len(norm.Predicate.SourceCIDRs) != 1 || norm.Predicate.SourceCIDRs[0] != "203.0.113.55" {
			t.Fatalf("expected ::ffff:203.0.113.55 to unmap to 203.0.113.55, got %+v err=%v", norm.Predicate.SourceCIDRs, err)
		}
	})

	t.Run("PATCH missing rule skips execution ledger and non-IP revoke populates ledger target", func(t *testing.T) {
		vault, ledger := openTestVaultAndLedger(t)
		_ = vault.Set("cf_waf_tok", "waf-secret-tok")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "http_request_firewall_custom"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  map[string]any{"id": "rs_1", "phase": WAFPhaseCustom, "rules": []any{}},
				})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rules"):
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  map[string]any{"id": "rs_1", "rules": []any{map[string]any{"id": "ua_rule_1"}}},
				})
			case r.Method == http.MethodDelete:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gate, err := NewWAFApprovalGate(WAFApprovalConfig{
			Enabled:          true,
			BaseURL:          srv.URL,
			ZoneID:           "zone_abc",
			WAFTokenVaultRef: "cf_waf_tok",
			AllowedApprovers: []string{AutoDefenseApproverID},
			HTTPClient:       srv.Client(),
		}, vault, ledger)
		if err != nil {
			t.Fatalf("NewWAFApprovalGate: %v", err)
		}

		ctx := context.Background()
		_, err = gate.UpsertCustomRule(ctx, WAFRuleSpec{
			RuleID:    "does_not_exist",
			Action:    WAFActionBlock,
			Predicate: WAFRulePredicate{UserAgentContains: []string{"artex"}},
			TTL:       time.Hour,
		}, guard, HumanApproval{ApproverID: AutoDefenseApproverID, ApprovedAt: time.Now().UTC()})
		if err == nil {
			t.Fatalf("expected error patching non-existent rule")
		}
		entries, _ := ledger.List()
		for _, e := range entries {
			if e.Action == "cloudflare.waf.update" || e.Action == "cloudflare.waf.execution" {
				t.Fatalf("non-existent rule PATCH wrote false execution ledger entry: %+v", e)
			}
		}

		// Create & revoke a UA-only (empty SourceIP) rule: revoke ledger target must not be empty.
		applied, err := gate.UpsertCustomRule(ctx, WAFRuleSpec{
			Action:    WAFActionManagedChallenge,
			Predicate: WAFRulePredicate{UserAgentContains: []string{"artex-agent"}},
			TTL:       time.Hour,
		}, guard, HumanApproval{ApproverID: AutoDefenseApproverID, ApprovedAt: time.Now().UTC()})
		if err != nil {
			t.Fatalf("UpsertCustomRule UA: %v", err)
		}
		if err := gate.Revoke(ctx, applied, "operator"); err != nil {
			t.Fatalf("Revoke UA rule: %v", err)
		}
		entries, _ = ledger.List()
		foundRevoke := false
		for _, e := range entries {
			if e.Action == "cloudflare.waf.revoke" {
				foundRevoke = true
				if strings.TrimSpace(e.Target) == "" {
					t.Fatalf("cloudflare.waf.revoke ledger entry has empty Target: %+v", e)
				}
			}
		}
		if !foundRevoke {
			t.Fatalf("missing cloudflare.waf.revoke ledger entry")
		}
		if err := ledger.Verify(); err != nil {
			t.Fatalf("ledger verify: %v", err)
		}
	})
}

func TestHeaderExistsAndAntiARTEXWAFPresets(t *testing.T) {
	guard := WAFRuleGuard{
		ProtectedCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		HostIPs:        []netip.Addr{netip.MustParseAddr("203.0.113.10")},
		MaxTTL:         DefaultWAFTTL,
	}

	t.Run("HeaderExists rejects essential headers and invalid names", func(t *testing.T) {
		for _, essential := range []string{
			"Host", "User-Agent", "Accept", "Content-Type", "Authorization",
			"Cookie", "Connection", "Content-Length", "Transfer-Encoding",
			"X-Forwarded-For", "True-Client-IP", "CF-Connecting-IP", "CF-Visitor",
			"Sec-CH-UA", "Sec-CH-UA-Mobile", "Sec-CH-UA-Platform",
		} {
			_, _, err := ValidateWAFRuleSpec(WAFRuleSpec{
				Backend:   WAFBackendCloudflare,
				Action:    WAFActionManagedChallenge,
				Predicate: WAFRulePredicate{HeaderExists: []string{essential}},
				TTL:       time.Hour,
			}, guard)
			if !errors.Is(err, ErrWAFAntiLockoutBlocked) {
				t.Fatalf("essential header %q: got err %v, want ErrWAFAntiLockoutBlocked", essential, err)
			}
		}
		for _, bad := range []string{`X-Bad"Quote`, "X Space", "X\r\nInject", "123-Bad"} {
			_, _, err := ValidateWAFRuleSpec(WAFRuleSpec{
				Backend:   WAFBackendCloudflare,
				Action:    WAFActionManagedChallenge,
				Predicate: WAFRulePredicate{HeaderExists: []string{bad}},
				TTL:       time.Hour,
			}, guard)
			if !errors.Is(err, ErrInvalidWAFRuleSpec) {
				t.Fatalf("invalid header %q: got err %v, want ErrInvalidWAFRuleSpec", bad, err)
			}
		}
	})

	t.Run("HeaderExists compiles single and multi-header OR across Cloudflare, Nginx, and Caddy", func(t *testing.T) {
		single := WAFRuleSpec{
			Backend:   WAFBackendCloudflare,
			Action:    WAFActionManagedChallenge,
			Predicate: WAFRulePredicate{HeaderExists: []string{"X-Original-URL"}},
			TTL:       6 * time.Hour,
		}
		prevSingle, err := PreviewWAFRule(single, guard)
		if err != nil || !prevSingle.Valid {
			t.Fatalf("PreviewWAFRule single: %+v err=%v", prevSingle, err)
		}
		if !strings.Contains(prevSingle.Expression, `any(lower(http.request.headers.names[*])[*] == "x-original-url")`) {
			t.Fatalf("Cloudflare single HeaderExists expr: %s", prevSingle.Expression)
		}
		if !strings.Contains(prevSingle.NginxSnippet, `if ($http_x_original_url != "")`) {
			t.Fatalf("Nginx single HeaderExists snippet:\n%s", prevSingle.NginxSnippet)
		}
		if !strings.Contains(prevSingle.CaddySnippet, "    header X-Original-URL *\n") {
			t.Fatalf("Caddy single HeaderExists snippet:\n%s", prevSingle.CaddySnippet)
		}

		multi := BuildAntiARTEXProxyBypassWAFRule(AntiARTEXWAFOptions{
			Backend:   WAFBackendCloudflare,
			Hostnames: []string{"api.example.test"},
			TTL:       12 * time.Hour,
		})
		prevMulti, err := PreviewWAFRule(multi, guard)
		if err != nil || !prevMulti.Valid {
			t.Fatalf("PreviewWAFRule multi proxy bypass: %+v err=%v", prevMulti, err)
		}
		for _, want := range []string{
			`any(lower(http.request.headers.names[*])[*] == "x-forwarded-host")`,
			`any(lower(http.request.headers.names[*])[*] == "x-original-url")`,
			`any(lower(http.request.headers.names[*])[*] == "x-rewrite-url")`,
			" or ",
			`not ip.src in {198.51.100.0/24 203.0.113.10}`,
			`starts_with(http.request.uri.path, "/_kyuu/")`,
		} {
			if !strings.Contains(prevMulti.Expression, want) {
				t.Errorf("multi proxy bypass expr missing %q: %s", want, prevMulti.Expression)
			}
		}
		if !strings.Contains(prevMulti.NginxSnippet, "$http_x_original_url != \"\"") ||
			!strings.Contains(prevMulti.NginxSnippet, "$http_x_rewrite_url != \"\"") ||
			!strings.Contains(prevMulti.NginxSnippet, "$http_x_forwarded_host != \"\"") {
			t.Fatalf("Nginx multi HeaderExists missing headers:\n%s", prevMulti.NginxSnippet)
		}
		wantCaddyExpr := "expression `header({'X-Forwarded-Host': ['*']}) || header({'X-Original-URL': ['*']}) || header({'X-Rewrite-URL': ['*']})`"
		if !strings.Contains(prevMulti.CaddySnippet, wantCaddyExpr) {
			t.Fatalf("Caddy multi HeaderExists missing CEL map OR expression:\n%s", prevMulti.CaddySnippet)
		}
	})

	t.Run("BuildAntiARTEXReconTrapWAFRule and BuildAntiOCRCaptchaChallengeWAFRule presets", func(t *testing.T) {
		recon := BuildAntiARTEXReconTrapWAFRule(AntiARTEXWAFOptions{
			Backend:   WAFBackendCloudflare,
			Hostnames: []string{"api.example.test"},
			Action:    WAFActionBlock,
			TTL:       24 * time.Hour,
		})
		prevRecon, err := PreviewWAFRule(recon, guard)
		if err != nil || !prevRecon.Valid || prevRecon.Phase != WAFPhaseCustom {
			t.Fatalf("PreviewWAFRule recon trap: %+v err=%v", prevRecon, err)
		}
		for _, p := range []string{"/.env", "/.git/HEAD", "/openapi.json", "/docs", "/redoc"} {
			if !strings.Contains(prevRecon.Expression, p) {
				t.Errorf("recon trap expr missing %q: %s", p, prevRecon.Expression)
			}
		}

		// When HeaderExists is provided without PathPrefixes, recon builder builds header-presence rule.
		hdrOnly := BuildAntiARTEXReconTrapWAFRule(AntiARTEXWAFOptions{
			Backend:      WAFBackendCloudflare,
			HeaderExists: []string{"X-Original-URL", "X-Rewrite-URL"},
		})
		prevHdr, err := PreviewWAFRule(hdrOnly, guard)
		if err != nil || !prevHdr.Valid || !strings.Contains(prevHdr.Expression, `x-original-url`) {
			t.Fatalf("PreviewWAFRule hdr-only recon trap: %+v err=%v", prevHdr, err)
		}

		// Anti-OCR auth challenge with rate limit.
		ocr := BuildAntiOCRCaptchaChallengeWAFRule(AntiOCRWAFOptions{
			Backend:      WAFBackendCloudflare,
			Hostnames:    []string{"api.example.test"},
			UseRateLimit: true,
			Methods:      []string{"GET", "POST"},
		})
		prevOCR, err := PreviewWAFRule(ocr, guard)
		if err != nil || !prevOCR.Valid || prevOCR.Phase != WAFPhaseRateLimit {
			t.Fatalf("PreviewWAFRule anti-OCR: %+v err=%v", prevOCR, err)
		}
		for _, p := range []string{"/captcha", "/login", "/register", "/api/v1/auth/"} {
			if !strings.Contains(prevOCR.Expression, p) {
				t.Errorf("anti-OCR expr missing %q: %s", p, prevOCR.Expression)
			}
		}
		if !strings.Contains(prevOCR.NginxSnippet, "return 429;") || !strings.Contains(prevOCR.CaddySnippet, "429") {
			t.Fatalf("expected 429 status in Nginx/Caddy anti-OCR snippets")
		}
	})

	t.Run("ProfileAntiARTEXShield advisory mitigation draft", func(t *testing.T) {
		draft, err := GenerateMitigationFromSpec(MitigationSpec{
			FindingID: "artex-01",
			Service:   "pay-api",
			Hostname:  "api.example.test",
			Profile:   ProfileAntiARTEXShield,
		})
		if err != nil {
			t.Fatalf("GenerateMitigationFromSpec: %v", err)
		}
		if !strings.Contains(draft.CloudflareWAFExpression, `any(lower(http.request.headers.names[*])[*] == "x-original-url")`) ||
			!strings.Contains(draft.NginxSnippet, "$http_x_original_url") ||
			!strings.Contains(draft.CaddySnippet, "header({'X-Original-URL': ['*']})") {
			t.Fatalf("anti_artex_shield draft missing proxy-bypass header checks:\ncf=%s\nnginx=%s\ncaddy=%s",
				draft.CloudflareWAFExpression, draft.NginxSnippet, draft.CaddySnippet)
		}
	})
}

func TestEffectiveCloudflareRateLimit(t *testing.T) {
	limit := &WAFRateLimitSpec{RequestsPerPeriod: 5, PeriodSeconds: 60, MitigationTimeoutSeconds: 300, Characteristics: []string{"cf.colo.id", "ip.src"}}
	block := WAFRuleSpec{Action: WAFActionBlock, RateLimit: limit}.EffectiveCloudflareRateLimit()
	if block.MitigationTimeoutSeconds != 300 || len(block.Characteristics) != 2 {
		t.Fatalf("block = %+v", block)
	}
	challenge := WAFRuleSpec{Action: WAFActionJSChallenge, RateLimit: limit}.EffectiveCloudflareRateLimit()
	if challenge.MitigationTimeoutSeconds != 0 || limit.MitigationTimeoutSeconds != 300 {
		t.Fatalf("challenge = %+v, input = %+v", challenge, limit)
	}
	if (WAFRuleSpec{Action: WAFActionBlock}).EffectiveCloudflareRateLimit() != nil {
		t.Fatal("a rule without a rate limit got one")
	}
}
