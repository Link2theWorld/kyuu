package cloudflare

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestExistingWAFRuleOutputUnchanged compares compiled output with a golden file generated from the
// code before behavior rules existed (origin/main 5798a1d). Inputs without behavior conditions must
// keep producing the same bytes. Since then the rules for nginx and Caddy got their end, nginx has no rule that only logs,
// and the caddy rules changed because Caddy did not apply them: it does not unescape backslashes, and it sorts respond
// behind handle and route.
func TestExistingWAFRuleOutputUnchanged(t *testing.T) {
	guard := WAFRuleGuard{
		ProtectedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("203.0.113.0/28"),
			netip.MustParsePrefix("2001:db8:1::/48"),
		},
		HostIPs:        []netip.Addr{netip.MustParseAddr("192.0.2.10")},
		ProtectedPaths: []string{"/hooks/canary"},
		MaxTTL:         72 * time.Hour,
	}
	specs := []WAFRuleSpec{
		{Backend: "cloudflare", Predicate: WAFRulePredicate{SourceIPs: []string{"198.51.100.7"}}},
		{Backend: "cloudflare", ZoneID: "z1", Name: "n", Reason: "r", Action: WAFActionBlock, TTL: time.Hour,
			Predicate: WAFRulePredicate{
				SourceCIDRs: []string{"198.51.100.0/25"}, Hostnames: []string{"api.example.test", "www.example.test"},
				PathPrefixes: []string{"/admin", "/.env"}, PathContains: []string{"wp-content"}, Methods: []string{"post", "GET"},
				UserAgentContains: []string{"Artex-Enrich", "sqlmap"}, HeaderMatches: map[string]string{"X-Tool": "scan", "X-A": "b"},
				HeaderExists: []string{"X-Rewrite-URL", "X-Original-URL"},
			}},
		{Backend: "cloudflare", Predicate: WAFRulePredicate{UserAgentContains: []string{"artex-enrich"}, PathPrefixes: []string{"/v1/models"}}},
		{Backend: "cloudflare", Action: WAFActionRateLimit, Predicate: WAFRulePredicate{PathPrefixes: []string{"/login"}}},
		{Backend: "local_nginx", Action: WAFActionBlock, Predicate: WAFRulePredicate{HeaderExists: []string{"X-Original-URL"}, PathPrefixes: []string{"/internal"}}},
		{Backend: "local_caddy", Action: WAFActionLog, Predicate: WAFRulePredicate{PathContains: []string{"xmlrpc"}, ExcludeCIDRs: []string{"192.0.2.0/24"}, ExcludePaths: []string{"/status"}}},
		BuildAntiARTEXReconTrapWAFRule(AntiARTEXWAFOptions{}),
		BuildAntiARTEXProxyBypassWAFRule(AntiARTEXWAFOptions{}),
		BuildAntiOCRCaptchaChallengeWAFRule(AntiOCRWAFOptions{UseRateLimit: true}),
	}
	exp := time.Date(2026, 4, 20, 16, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	for i, s := range specs {
		norm, notes, err := ValidateWAFRuleSpec(s, guard)
		if err != nil {
			t.Fatalf("spec %d: %v", i, err)
		}
		expr, err := CompileCloudflareExpression(norm)
		if err != nil {
			t.Fatalf("spec %d compile: %v", i, err)
		}
		raw, err := json.Marshal(norm)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "## %d\nspec %s\nnotes %q\nexpr %s\n%s%s", i, raw, notes, expr,
			CompileNginxWAFRule("rule", norm, exp), CompileCaddyWAFRule("rule", norm, exp))
	}
	golden := filepath.Join("testdata", "waf_rules_existing.golden")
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
		t.Fatalf("compiled output changed for existing inputs\n got:\n%s\nwant:\n%s", out.Bytes(), want)
	}
}
