package cloudflare

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	testBrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	testJA4       = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	botExclusion  = "not cf.client.bot"
)

var behaviorAllKinds = []string{core.BehaviorMatchPathAndClient, core.BehaviorMatchJA4, core.BehaviorMatchASN}

func behaviorOpts(matchOn ...string) BehaviorRuleOptions {
	return BehaviorRuleOptions{
		MatchOn: matchOn, TTL: 6 * time.Hour, ZoneID: "zone-test",
		TrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28"), netip.MustParsePrefix("10.0.0.0/8")},
	}
}

func behaviorEvent(path, ua string, signals ...string) BehaviorEvent {
	return BehaviorEvent{
		ID: "anom_1", ObservedAt: time.Date(2026, 4, 20, 15, 0, 0, 0, time.UTC),
		SourceIP: "198.51.100.7", Hostname: "www.example.test", Path: path, UserAgent: ua, Signals: signals,
	}
}

// mustBehaviorExpr validates a rule the way the deploy path does and returns its expression.
func mustBehaviorExpr(t *testing.T, r BehaviorRule) string {
	t.Helper()
	norm, _, err := ValidateWAFRuleSpec(r.Spec, WAFRuleGuard{MaxTTL: 72 * time.Hour})
	if err != nil {
		t.Fatalf("ValidateWAFRuleSpec(%+v): %v", r.Spec.Predicate.Behavior, err)
	}
	expr, err := CompileCloudflareExpression(norm)
	if err != nil {
		t.Fatalf("CompileCloudflareExpression: %v", err)
	}
	again, _, err := ValidateWAFRuleSpec(norm, WAFRuleGuard{MaxTTL: 72 * time.Hour})
	if err != nil {
		t.Fatalf("second validation: %v", err)
	}
	if e2, _ := CompileCloudflareExpression(again); e2 != expr {
		t.Fatalf("validation is not idempotent:\n%s\n%s", expr, e2)
	}
	return expr
}

const behaviorTestExclusions = ` and not ip.src in {203.0.113.0/28} and not (starts_with(http.request.uri.path, "/_kyuu/") or starts_with(http.request.uri.path, "/api/v1/traps/callback") or starts_with(http.request.uri.path, "/canary/") or starts_with(http.request.uri.path, "/healthz") or starts_with(http.request.uri.path, "/relay/")))`

func TestBuildBehaviorRulesExpressions(t *testing.T) {
	const host = `(http.host eq "www.example.test" and `
	tests := []struct {
		name   string
		kind   string
		events []BehaviorEvent
		want   string
	}{
		{
			name: "offensive header and sign-in path", kind: core.BehaviorMatchPathAndClient,
			events: []BehaviorEvent{behaviorEvent("/login", testBrowserUA, "offensive_tool_header")},
			want:   host + `lower(http.request.uri.path) in {"/login"} and (any(lower(http.request.headers.names[*])[*] == "x-artx-key") or any(lower(http.request.headers.names[*])[*] == "x-cairn-worker") or any(lower(http.request.headers.names[*])[*] == "x-implant-token")) and ` + botExclusion,
		},
		{
			name: "tool product and paths from two addresses", kind: core.BehaviorMatchPathAndClient,
			events: []BehaviorEvent{
				behaviorEvent("/Admin?x=1", "artex-enrich/1.2", "artex_framework_ua"),
				behaviorEvent("/api/v1/users", "artex-enrich/1.3", "artex_framework_ua"),
			},
			want: host + `lower(http.request.uri.path) in {"/admin" "/api/v1/users"} and lower(http.user_agent) contains "artex-enrich/" and ` + botExclusion,
		},
		{
			name: "missing-page probe becomes a prefix family", kind: core.BehaviorMatchPathAndClient,
			events: []BehaviorEvent{
				behaviorEvent("/nonexistent-a81f03", "python-requests/2.32.0", "nonexistent_path_probe"),
				behaviorEvent("/nonexistent-77bc21", "python-requests/2.32.0", "nonexistent_path_probe"),
			},
			want: host + `starts_with(lower(http.request.uri.path), "/nonexistent-") and lower(http.user_agent) contains "python-requests/" and ` + botExclusion,
		},
		{
			name: "path normalization probe", kind: core.BehaviorMatchPathAndClient,
			events: []BehaviorEvent{behaviorEvent("/public/..;/admin", "curl/8.5.0", "path_normalization_probe")},
			want:   host + `lower(raw.http.request.uri.path) contains "..;" and lower(http.user_agent) contains "curl/" and ` + botExclusion,
		},
		{
			name: "JA4 with a probed path", kind: core.BehaviorMatchJA4,
			events: []BehaviorEvent{func() BehaviorEvent {
				ev := behaviorEvent("/internal/backup", testBrowserUA, "forbidden_diff_fuzz")
				ev.JA4 = testJA4
				return ev
			}()},
			want: host + `lower(http.request.uri.path) in {"/internal/backup"} and cf.bot_management.ja4 in {"` + testJA4 + `"} and ` + botExclusion,
		},
		{
			name: "ASN with an offensive client", kind: core.BehaviorMatchASN,
			events: []BehaviorEvent{func() BehaviorEvent {
				ev := behaviorEvent("/login", "sqlmap/1.8", "known_scanner_signature")
				ev.ASN = 64500
				return ev
			}()},
			want: host + `lower(http.user_agent) contains "sqlmap/" and ip.src.asnum in {64500} and ` + botExclusion,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules, skipped := BuildBehaviorRules(tc.events, behaviorOpts(tc.kind))
			if len(rules) != 1 {
				t.Fatalf("got %d rules, skipped %v", len(rules), skipped)
			}
			if got, want := mustBehaviorExpr(t, rules[0]), tc.want+behaviorTestExclusions; got != want {
				t.Fatalf("expression\n got %s\nwant %s", got, want)
			}
			if rules[0].Spec.Action != WAFActionManagedChallenge || rules[0].Events != len(tc.events) {
				t.Fatalf("unexpected rule %+v", rules[0])
			}
		})
	}
}

// Ordinary traffic, and evidence that is too weak, must not lead to a rule even when every match_on value is on.
func TestBuildBehaviorRulesNoRule(t *testing.T) {
	withNet := func(ev BehaviorEvent) BehaviorEvent {
		ev.JA4, ev.ASN = testJA4, 64500
		return ev
	}
	tests := map[string][]BehaviorEvent{
		"human browsing":            {withNet(behaviorEvent("/products/lamp", testBrowserUA)), withNet(behaviorEvent("/", testBrowserUA))},
		"single-page app polling":   {withNet(behaviorEvent("/api/notifications", testBrowserUA, "machine_cadence"))},
		"CI job":                    {withNet(behaviorEvent("/releases/upload", "curl/8.5.0", "generic_http_client_ua", "machine_cadence"))},
		"uptime monitor":            {withNet(behaviorEvent("/health", "Go-http-client/2.0", "machine_cadence"))},
		"mobile client retrying":    {withNet(behaviorEvent("/api/orders", "okhttp/4.12.0", "json_error_recovery_retry", "generic_http_client_ua"))},
		"mistyped password twice":   {withNet(behaviorEvent("/login", testBrowserUA)), withNet(behaviorEvent("/account", testBrowserUA))},
		"strix user agent alone":    {withNet(behaviorEvent("/admin", testBrowserUA, "strix_fixed_ua"))},
		"both weak signals":         {withNet(behaviorEvent("/admin", testBrowserUA, "strix_fixed_ua", "machine_cadence"))},
		"root path":                 {withNet(behaviorEvent("/", "python-requests/2.32.0", "nonexistent_path_probe"))},
		"sign-in page, HTTP client": {withNet(behaviorEvent("/login", "python-requests/2.32.0", "auth_path_variant_sweep", "forbidden_diff_fuzz"))},
		"recovery page, browser":    {withNet(behaviorEvent("/account/recovery", testBrowserUA, "account_recovery_abuse"))},
		"callback page, browser":    {withNet(behaviorEvent("/oauth/callback", testBrowserUA, "forged_oauth_callback"))},
		"ordinary page in an exploit": {
			withNet(behaviorEvent("/products", "python-requests/2.32.0", "exploit_payload_detected")),
		},
		"static asset":    {withNet(behaviorEvent("/assets/app.js", testBrowserUA, "credential_bridge_path_hunt"))},
		"common API path": {withNet(behaviorEvent("/v1/models", "OpenAI/Python 1.50.0", "nonexistent_path_probe", "agent_or_tool_header"))},
		"decoy route":     {withNet(behaviorEvent("/llm/pool", "artex/1.0", "artex_framework_ua", "decoy_console_login"))},
		"ssh evidence":    {{ID: "a", SourceIP: "198.51.100.7", Signals: []string{"ssh_auth_success_after_failures"}, ASN: 64500}},
		"protected route": {behaviorEvent("/_kyuu/anomalies", "python-requests/2.32.0", "nonexistent_path_probe")},
		"claimed crawler": {behaviorEvent("/internal/x", "Mozilla/5.0 (compatible; Googlebot/2.1)", "nonexistent_path_probe")},
		"unknown product": {behaviorEvent("/internal/x", "acme-partner/3.1", "nonexistent_path_probe")},
		"path and client in different events": {
			behaviorEvent("/", "artex/1.0", "artex_framework_ua"), behaviorEvent("/internal/x", testBrowserUA, "forbidden_diff_fuzz"),
		},
		"trusted source": {func() BehaviorEvent {
			ev := behaviorEvent("/internal/x", "sqlmap/1.8", "known_scanner_signature")
			ev.SourceIP = "203.0.113.9"
			return ev
		}()},
	}
	for name, events := range tests {
		t.Run(name, func(t *testing.T) {
			rules, skipped := BuildBehaviorRules(events, behaviorOpts(behaviorAllKinds...))
			if len(rules) != 0 {
				t.Fatalf("got a rule from %s: %+v", name, rules[0].Spec.Predicate.Behavior)
			}
			if len(skipped) == 0 {
				t.Fatal("no reason was given")
			}
		})
	}
}

// A sign-in path that was only seen with an offensive tool must not become matchable for an HTTP library that was
// seen on another path in the same bundle.
func TestBuildBehaviorRulesKeepsClientClassesApart(t *testing.T) {
	rules, _ := BuildBehaviorRules([]BehaviorEvent{
		behaviorEvent("/login", "artex/1.0", "artex_framework_ua"),
		behaviorEvent("/internal/backup", "curl/8.5.0", "forbidden_diff_fuzz"),
	}, behaviorOpts(core.BehaviorMatchPathAndClient))
	if len(rules) != 1 {
		t.Fatalf("got %d rules", len(rules))
	}
	if expr := mustBehaviorExpr(t, rules[0]); strings.Contains(expr, "curl/") || !strings.Contains(expr, `"/login"`) {
		t.Fatalf("client classes were joined: %s", expr)
	}
}

func TestBehaviorExpressionInjection(t *testing.T) {
	payloads := []string{
		`/x") or (http.host ne "`, `/x" or true or "`, `/x\`, "/x\n) or (true", "/x\x00", `/x"} or ip.src in {0.0.0.0/0`, `/x' or '1'='1`,
		"/" + strings.Repeat("a", 5000), "/x/../../y", "/ä", `/x or not cf.client.bot`,
	}
	for _, p := range payloads {
		ev := behaviorEvent(p, "sqlmap/1.8", "known_scanner_signature", "nonexistent_path_probe", "path_normalization_probe")
		ev.UserAgent = "sqlmap/1.8 " + p + ` curl" or true/1`
		ev.HeaderNames = []string{p, `x-original-url"] == "a`, "X-Artx-Key" + p}
		ev.Hostname = p
		ev.JA4 = testJA4 + p
		ev.Signals = append(ev.Signals, "proxy_bypass_header_probe", p)
		rules, _ := BuildBehaviorRules([]BehaviorEvent{ev, behaviorEvent("/internal/backup", "sqlmap/1.8", "known_scanner_signature")}, behaviorOpts(behaviorAllKinds...))
		if len(rules) != 1 {
			t.Fatalf("payload %q: got %d rules, want only path_and_client", p, len(rules))
		}
		want := `(lower(http.request.uri.path) in {"/internal/backup"} and lower(http.user_agent) contains "sqlmap/" and ` + botExclusion + behaviorTestExclusions
		got := strings.Replace(mustBehaviorExpr(t, rules[0]), `http.host eq "www.example.test" and `, "", 1)
		if got != want {
			t.Fatalf("payload %q changed the expression\n got %s\nwant %s", p, got, want)
		}
	}
}

func TestValidateBehaviorPredicateRejects(t *testing.T) {
	path := []string{"/internal/backup"}
	tests := map[string]struct {
		b      WAFBehaviorPredicate
		action WAFAction
		edit   func(*WAFRuleSpec)
		want   error
	}{
		"path alone":             {b: WAFBehaviorPredicate{Paths: path}, want: ErrWAFAntiLockoutBlocked},
		"client alone":           {b: WAFBehaviorPredicate{UserAgentTokens: []string{"sqlmap/"}}, want: ErrWAFAntiLockoutBlocked},
		"JA4 alone":              {b: WAFBehaviorPredicate{JA4: []string{testJA4}}, want: ErrWAFAntiLockoutBlocked},
		"ASN alone":              {b: WAFBehaviorPredicate{ASNs: []uint32{64500}}, want: ErrWAFAntiLockoutBlocked},
		"JA4 and ASN only":       {b: WAFBehaviorPredicate{JA4: []string{testJA4}, ASNs: []uint32{64500}}, want: ErrWAFAntiLockoutBlocked},
		"JA4 and sign-in page":   {b: WAFBehaviorPredicate{JA4: []string{testJA4}, Paths: []string{"/login"}}, want: ErrWAFAntiLockoutBlocked},
		"ASN and root":           {b: WAFBehaviorPredicate{ASNs: []uint32{64500}, Paths: []string{"/"}}, want: ErrWAFAntiLockoutBlocked},
		"ASN and HTTP library":   {b: WAFBehaviorPredicate{ASNs: []uint32{64500}, UserAgentTokens: []string{"curl/"}}, want: ErrWAFAntiLockoutBlocked},
		"browser product":        {b: WAFBehaviorPredicate{Paths: path, UserAgentTokens: []string{"mozilla/"}}, want: ErrWAFAntiLockoutBlocked},
		"browser product chrome": {b: WAFBehaviorPredicate{Paths: path, UserAgentTokens: []string{"chrome/"}}, want: ErrWAFAntiLockoutBlocked},
		"library and login":      {b: WAFBehaviorPredicate{Paths: []string{"/login"}, UserAgentTokens: []string{"curl/"}}, want: ErrWAFAntiLockoutBlocked},
		"mixed client, login":    {b: WAFBehaviorPredicate{Paths: []string{"/login"}, UserAgentTokens: []string{"curl/", "sqlmap/"}}, want: ErrWAFAntiLockoutBlocked},
		"common header":          {b: WAFBehaviorPredicate{Paths: path, HeaderNames: []string{"accept"}}, want: ErrInvalidWAFRuleSpec},
		"protected path":         {b: WAFBehaviorPredicate{Paths: []string{"/healthz/x"}, HeaderNames: []string{"x-artx-key"}}, want: ErrWAFAntiLockoutBlocked},
		"free path family":       {b: WAFBehaviorPredicate{PathFamilies: []string{"/products/"}, HeaderNames: []string{"x-artx-key"}}, want: ErrInvalidWAFRuleSpec},
		"free raw marker":        {b: WAFBehaviorPredicate{RawPathMarkers: []string{"/"}, HeaderNames: []string{"x-artx-key"}}, want: ErrInvalidWAFRuleSpec},
		"malformed JA4":          {b: WAFBehaviorPredicate{Paths: path, JA4: []string{`t13d1516h2_8daaf6152771_e5627efa2ab1" or true`}}, want: ErrInvalidWAFRuleSpec},
		"private ASN":            {b: WAFBehaviorPredicate{Paths: path, ASNs: []uint32{64512}}, want: ErrInvalidWAFRuleSpec},
		"block with JA4":         {b: WAFBehaviorPredicate{Paths: path, JA4: []string{testJA4}}, action: WAFActionBlock, want: ErrWAFAntiLockoutBlocked},
		"block with ASN":         {b: WAFBehaviorPredicate{Paths: path, ASNs: []uint32{64500}}, action: WAFActionBlock, want: ErrWAFAntiLockoutBlocked},
		"log action":             {b: WAFBehaviorPredicate{Paths: path, UserAgentTokens: []string{"sqlmap/"}}, action: WAFActionLog, want: ErrInvalidWAFRuleSpec},
		"local backend": {b: WAFBehaviorPredicate{Paths: path, UserAgentTokens: []string{"sqlmap/"}}, want: ErrInvalidWAFRuleSpec,
			edit: func(s *WAFRuleSpec) { s.Backend = WAFBackendLocalNginx }},
		"joined with other conditions": {b: WAFBehaviorPredicate{Paths: path, UserAgentTokens: []string{"sqlmap/"}}, want: ErrInvalidWAFRuleSpec,
			edit: func(s *WAFRuleSpec) { s.Predicate.UserAgentContains = []string{"x"} }},
		"too many paths": {b: WAFBehaviorPredicate{UserAgentTokens: []string{"sqlmap/"},
			Paths: []string{"/a1", "/a2", "/a3", "/a4", "/a5", "/a6", "/a7", "/a8", "/a9"}}, want: ErrInvalidWAFRuleSpec},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			b := tc.b
			spec := WAFRuleSpec{Backend: WAFBackendCloudflare, Action: tc.action, Predicate: WAFRulePredicate{Behavior: &b}}
			if tc.edit != nil {
				tc.edit(&spec)
			}
			if _, _, err := ValidateWAFRuleSpec(spec, WAFRuleGuard{}); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBehaviorRuleActionCaps(t *testing.T) {
	ev := behaviorEvent("/internal/backup", "sqlmap/1.8", "known_scanner_signature", "forbidden_diff_fuzz")
	ev.JA4, ev.ASN = testJA4, 64500
	opts := behaviorOpts(behaviorAllKinds...)
	opts.Action = WAFActionBlock
	rules, _ := BuildBehaviorRules([]BehaviorEvent{ev}, opts)
	if len(rules) != 3 {
		t.Fatalf("got %d rules", len(rules))
	}
	for _, r := range rules {
		want := WAFActionManagedChallenge
		if r.Kind == core.BehaviorMatchPathAndClient {
			want = WAFActionBlock
		}
		if r.Spec.Action != want {
			t.Errorf("%s: action %s, want %s", r.Kind, r.Spec.Action, want)
		}
		if want != WAFActionBlock && (len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "at most a challenge")) {
			t.Errorf("%s: notes %v", r.Kind, r.Notes)
		}
		mustBehaviorExpr(t, r)
	}

	// Without a public trusted address there is nothing to exclude, so the rule is not a block.
	opts.TrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	rules, _ = BuildBehaviorRules([]BehaviorEvent{ev}, opts)
	if rules[0].Spec.Action != WAFActionManagedChallenge || !strings.Contains(strings.Join(rules[0].Notes, " "), "allow_cidrs") {
		t.Fatalf("unexpected rule %+v", rules[0])
	}
}

func TestBehaviorTrustedCIDRExclusion(t *testing.T) {
	opts := behaviorOpts(core.BehaviorMatchPathAndClient)
	opts.TrustedCIDRs = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/8"), // overlaps 192.168.0.0/16 and still holds public addresses
		netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("203.0.113.77/32"),
		netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("127.0.0.0/8"),
	}
	rules, _ := BuildBehaviorRules([]BehaviorEvent{behaviorEvent("/internal/x", "sqlmap/1.8", "known_scanner_signature")}, opts)
	expr := mustBehaviorExpr(t, rules[0])
	if !strings.Contains(expr, `not ip.src in {192.0.0.0/8 2001:db8::/32 203.0.113.77}`) {
		t.Fatalf("trusted addresses missing: %s", expr)
	}

	// An exclusion list that does not fit is never cut: the rule is refused.
	opts.TrustedCIDRs = nil
	for i := 0; i < 512; i++ {
		opts.TrustedCIDRs = append(opts.TrustedCIDRs, netip.MustParsePrefix(fmt.Sprintf("2001:db8::%x/128", i)))
	}
	rules, _ = BuildBehaviorRules([]BehaviorEvent{behaviorEvent("/internal/x", "sqlmap/1.8", "known_scanner_signature")}, opts)
	if _, err := PreviewWAFRule(rules[0].Spec, WAFRuleGuard{}); !errors.Is(err, ErrInvalidWAFRuleSpec) {
		t.Fatalf("got %v, want a refusal", err)
	}
}

func TestBehaviorRuleBounds(t *testing.T) {
	var events []BehaviorEvent
	for i := 0; i < 40; i++ {
		ev := behaviorEvent("/internal/"+strings.Repeat("p", i+1), "sqlmap/1.8", "known_scanner_signature", "forbidden_diff_fuzz")
		ev.ASN = 64496 + uint32(i%16)
		events = append(events, ev)
	}
	rules, _ := BuildBehaviorRules(events, behaviorOpts(core.BehaviorMatchPathAndClient, core.BehaviorMatchASN))
	if len(rules) != 2 {
		t.Fatalf("got %d rules", len(rules))
	}
	for _, r := range rules {
		b := r.Spec.Predicate.Behavior
		if len(b.Paths) != maxBehaviorPaths || len(b.ASNs) > maxBehaviorASNs || len(r.EventIDs) > maxBehaviorEventIDs || len(r.Notes) == 0 {
			t.Fatalf("limits not applied: %+v notes=%v", b, r.Notes)
		}
		if expr := mustBehaviorExpr(t, r); len(expr) > maxCloudflareExprBytes {
			t.Fatalf("expression has %d bytes", len(expr))
		}
	}
}

func TestPreviewBehaviorRuleOmitsLocalSnippets(t *testing.T) {
	rules, _ := BuildBehaviorRules([]BehaviorEvent{behaviorEvent("/internal/x", "sqlmap/1.8", "known_scanner_signature")}, behaviorOpts(core.BehaviorMatchPathAndClient))
	p, err := PreviewWAFRule(rules[0].Spec, WAFRuleGuard{})
	if err != nil {
		t.Fatal(err)
	}
	if p.NginxSnippet != "" || p.CaddySnippet != "" || len(p.Warnings) == 0 {
		t.Fatalf("unexpected preview %+v", p)
	}
}

func TestMatchesBehaviorRequest(t *testing.T) {
	rules, _ := BuildBehaviorRules([]BehaviorEvent{
		behaviorEvent("/internal/x", "sqlmap/1.8", "known_scanner_signature"),
	}, behaviorOpts(core.BehaviorMatchPathAndClient))
	spec := rules[0].Spec
	tests := []struct {
		req  BehaviorRequest
		want bool
	}{
		{BehaviorRequest{SourceIP: "192.0.2.4", Host: "www.example.test:443", Path: "/Internal/X", UserAgent: "SQLMap/1.9"}, true},
		{BehaviorRequest{SourceIP: "192.0.2.4", Path: "/internal/x", UserAgent: "sqlmap/1.9"}, true},
		{BehaviorRequest{SourceIP: "192.0.2.4", Host: "api.example.test", Path: "/internal/x", UserAgent: "sqlmap/1.9"}, false},
		{BehaviorRequest{SourceIP: "192.0.2.4", Path: "/internal/x", UserAgent: testBrowserUA}, false},
		{BehaviorRequest{SourceIP: "192.0.2.4", Path: "/internal/y", UserAgent: "sqlmap/1.9"}, false},
		{BehaviorRequest{SourceIP: "203.0.113.3", Path: "/internal/x", UserAgent: "sqlmap/1.9"}, false},
		{BehaviorRequest{SourceIP: "not-an-ip", Path: "/internal/x", UserAgent: "sqlmap/1.9"}, false},
	}
	for _, tc := range tests {
		if got := MatchesBehaviorRequest(spec, tc.req); got != tc.want {
			t.Errorf("%+v: got %v", tc.req, got)
		}
	}
	for _, b := range []*WAFBehaviorPredicate{{HeaderNames: []string{"x-artx-key"}}, {JA4: []string{testJA4}}, {ASNs: []uint32{64500}}} {
		if BehaviorAssessable(WAFRuleSpec{Predicate: WAFRulePredicate{Behavior: b}}) {
			t.Errorf("%+v must not be assessable from an access log", b)
		}
	}
}

func TestCoversBehavior(t *testing.T) {
	mk := func(b WAFBehaviorPredicate, hosts ...string) WAFRuleSpec {
		return WAFRuleSpec{ZoneID: "z", Predicate: WAFRulePredicate{Hostnames: hosts, Behavior: &b}}
	}
	wide := mk(WAFBehaviorPredicate{Paths: []string{"/a1", "/b1"}, UserAgentTokens: []string{"sqlmap/"}})
	narrow := mk(WAFBehaviorPredicate{Paths: []string{"/a1"}, UserAgentTokens: []string{"sqlmap/"}}, "www.example.test")
	if !CoversBehavior(wide, narrow) || CoversBehavior(narrow, wide) || !CoversBehavior(narrow, narrow) {
		t.Fatal("path subset is not recognized")
	}
	ja4 := mk(WAFBehaviorPredicate{Paths: []string{"/a1"}, JA4: []string{testJA4}})
	if CoversBehavior(wide, ja4) || CoversBehavior(ja4, narrow) {
		t.Fatal("rules with different condition groups were treated as equal")
	}
	other := narrow
	other.ZoneID = "y"
	if CoversBehavior(wide, other) || CoversBehavior(WAFRuleSpec{}, narrow) {
		t.Fatal("another zone or a rule without behavior conditions was treated as covering")
	}
}

func TestValidJA4AndASN(t *testing.T) {
	for _, s := range []string{testJA4, "q13d0310h3_55b375c5d22e_cd85d2d88918", "t00i000000_000000000000_000000000000"} {
		if !ValidJA4(s) {
			t.Errorf("%q rejected", s)
		}
	}
	for _, s := range []string{"", "t13d1516h2", testJA4 + "a", strings.ToUpper(testJA4), "x13d1516h2_8daaf6152771_e5627efa2ab1", testJA4 + "\n"} {
		if ValidJA4(s) {
			t.Errorf("%q accepted", s)
		}
	}
	for n, want := range map[uint32]bool{0: false, 1: true, 23456: false, 64500: true, 64512: false, 65534: false, 65535: false, 65536: true, 4199999999: true, 4200000000: false, 4294967295: false} {
		if ValidASN(n) != want {
			t.Errorf("ValidASN(%d) = %v", n, !want)
		}
	}
}
