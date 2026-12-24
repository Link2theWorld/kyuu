package egress

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

var oobFixtureNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestEmbeddedOOBServiceList(t *testing.T) {
	m, err := DefaultOOBMatcher()
	if err != nil {
		t.Fatalf("embedded list: %v", err)
	}
	if OOBListVersion() == "" || OOBListVersion() != m.Version() {
		t.Fatalf("list version %q / %q", OOBListVersion(), m.Version())
	}
	kinds := map[string]bool{}
	for _, svc := range m.Services() {
		if !validOOBKinds[svc.Kind] {
			t.Errorf("service %q has kind %q", svc.Name, svc.Kind)
		}
		kinds[svc.Kind] = true
	}
	for _, k := range []string{OOBKindRequestBin, OOBKindOAST, OOBKindQuickTunnel, OOBKindDNSLog} {
		if !kinds[k] {
			t.Errorf("no service of kind %s", k)
		}
	}

	listed := map[string]string{
		"webhook.site":                         OOBKindRequestBin,
		"requestcatcher.com":                   OOBKindRequestBin,
		"demo.requestcatcher.com":              OOBKindRequestBin,
		"quiet-river-sample.trycloudflare.com": OOBKindQuickTunnel,
		"api.trycloudflare.com":                OOBKindQuickTunnel,
		"c0ffee11.oast.site":                   OOBKindOAST,
		"c0ffee11.oast.me":                     OOBKindOAST,
		"c0ffee11.oast.fun":                    OOBKindOAST,
		"c0ffee11.oast.pro":                    OOBKindOAST,
		"c0ffee11.oast.live":                   OOBKindOAST,
		"c0ffee11.oast.online":                 OOBKindOAST,
		"c0ffee11.interact.sh":                 OOBKindOAST,
		"c0ffee11.interactsh.com":              OOBKindOAST,
		"c0ffee11.oastify.com":                 OOBKindOAST,
		"c0ffee11.burpcollaborator.net":        OOBKindOAST,
		"eo0a1b2c3d.x.pipedream.net":           OOBKindRequestBin,
		"sample.free.beeceptor.com":            OOBKindRequestBin,
		"requestbin.net":                       OOBKindRequestBin,
		"sample.ngrok-free.app":                OOBKindQuickTunnel,
		"sample.ngrok-free.dev":                OOBKindQuickTunnel,
		"sample.loca.lt":                       OOBKindQuickTunnel,
		"sample.serveo.net":                    OOBKindQuickTunnel,
		"sample.lhr.life":                      OOBKindQuickTunnel,
		"c0ffee11.dnslog.cn":                   OOBKindDNSLog,
		"c0ffee11.ceye.io":                     OOBKindDNSLog,
	}
	for host, kind := range listed {
		svc, ok := LookupOOBService(host)
		if !ok {
			t.Errorf("LookupOOBService(%q) = not listed", host)
			continue
		}
		if svc.Kind != kind {
			t.Errorf("LookupOOBService(%q).Kind = %q, want %q", host, svc.Kind, kind)
		}
	}

	// Production roots of the same vendors stay unlisted.
	for _, host := range []string{
		"cloudflare.com", "api.cloudflare.com", "sample.cfargotunnel.com", "region1.v2.argotunnel.com",
		"ngrok.com", "tunnel.us.ngrok.com", "sample.ngrok.io", "sample.ngrok.app", "sample.ngrok.dev",
		"eo0a1b2c3d.m.pipedream.net", "pipedream.com", "beeceptor.com", "app.beeceptor.com",
		"canarytokens.com", "trycloudflare.com", "x.pipedream.net", "pipedream.net",
	} {
		if svc, ok := LookupOOBService(host); ok {
			t.Errorf("LookupOOBService(%q) matched %q (%s), want unlisted", host, svc.Name, svc.Matched)
		}
	}
}

func TestLookupOOBServiceBoundaries(t *testing.T) {
	cases := []struct {
		in      string
		want    bool
		matched string
	}{
		{"x.webhook.site", true, "webhook.site"},
		{"webhook.site", true, "webhook.site"},
		{"WEBHOOK.SITE.", true, "webhook.site"},
		{"https://webhook.site/0000-bin?x=1", true, "webhook.site"},
		{"webhook.site:443", true, "webhook.site"},
		{"user@webhook.site", true, "webhook.site"},
		{"evil-webhook.site.example.com", false, ""},
		{"evilwebhook.site", false, ""},
		{"webhook.site.example.test", false, ""},
		{"a.b.c.oast.fun", true, "oast.fun"},
		{"oast.fun.example.test", false, ""},
		{"notoast.fun", false, ""},
		{"sample.trycloudflare.com", true, "*.trycloudflare.com"},
		{"a.b.trycloudflare.com", true, "*.trycloudflare.com"},
		{"trycloudflare.com", false, ""},
		{"xtrycloudflare.com", false, ""},
		{"trycloudflare.com.example.test", false, ""},
		{"198.51.100.7", false, ""},
		{"[2001:db8::1]:443", false, ""},
		{"", false, ""},
		{"bad host.oast.fun", false, ""},
		{strings.Repeat("a", 250) + ".oast.fun", false, ""},
		{strings.Repeat("a.", 1200) + "oast.fun", false, ""},
	}
	for _, c := range cases {
		svc, ok := LookupOOBService(c.in)
		if ok != c.want {
			t.Errorf("LookupOOBService(%q) ok = %v, want %v", c.in, ok, c.want)
			continue
		}
		if ok && svc.Matched != c.matched {
			t.Errorf("LookupOOBService(%q).Matched = %q, want %q", c.in, svc.Matched, c.matched)
		}
	}
}

func TestOOBMatcherExtrasAndExemptions(t *testing.T) {
	m, err := NewOOBMatcher(
		[]OOBService{{Name: "Internal capture", Kind: "Request_Bin", Domains: []string{"*.capture.example.test"}}},
		[]string{"webhook.site", "known.trycloudflare.com", "*.oast.me"},
	)
	if err != nil {
		t.Fatalf("NewOOBMatcher: %v", err)
	}
	expect := map[string]bool{
		"a.capture.example.test":   true,
		"capture.example.test":     false, // wildcard entries match subdomains only
		"webhook.site":             false, // exempt domain and its subdomains
		"x.webhook.site":           false,
		"known.trycloudflare.com":  false,
		"other.trycloudflare.com":  true,
		"c0ffee11.oast.me":         false, // exempt subdomains
		"oast.me":                  true,  // "*." exemption leaves the apex listed
		"c0ffee11.oast.fun":        true,
		"evil.capture.example.com": false,
	}
	for host, want := range expect {
		if _, ok := m.Lookup(host); ok != want {
			t.Errorf("Lookup(%q) = %v, want %v", host, ok, want)
		}
	}
	if svc, _ := m.Lookup("a.capture.example.test"); svc.Name != "Internal capture" || svc.Kind != OOBKindRequestBin {
		t.Errorf("extra service = %+v", svc)
	}
	// The embedded default stays untouched by overrides.
	if _, ok := LookupOOBService("webhook.site"); !ok {
		t.Fatal("overrides leaked into the default matcher")
	}

	invalid := []struct {
		name   string
		extra  []OOBService
		exempt []string
	}{
		{"unknown kind", []OOBService{{Name: "x", Kind: "proxy", Domains: []string{"capture.example.test"}}}, nil},
		{"no domains", []OOBService{{Name: "x", Kind: OOBKindOAST}}, nil},
		{"bare wildcard", []OOBService{{Kind: OOBKindOAST, Domains: []string{"*"}}}, nil},
		{"inner wildcard", []OOBService{{Kind: OOBKindOAST, Domains: []string{"a.*.example.test"}}}, nil},
		{"single label", []OOBService{{Kind: OOBKindOAST, Domains: []string{"test"}}}, nil},
		{"ip literal", []OOBService{{Kind: OOBKindOAST, Domains: []string{"198.51.100.7"}}}, nil},
		{"empty label", []OOBService{{Kind: OOBKindOAST, Domains: []string{"a..example.test"}}}, nil},
		{"bad exempt", nil, []string{"*.*.example.test"}},
		{"shell chars", []OOBService{{Kind: OOBKindOAST, Domains: []string{"a;b.example.test"}}}, nil},
	}
	for _, c := range invalid {
		if _, err := NewOOBMatcher(c.extra, c.exempt); err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
	tooMany := make([]OOBService, maxOOBExtraServices+1)
	for i := range tooMany {
		tooMany[i] = OOBService{Kind: OOBKindOAST, Domains: []string{"capture.example.test"}}
	}
	if _, err := NewOOBMatcher(tooMany, nil); err == nil {
		t.Error("expected an error for too many extra services")
	}

	reg := core.NewRegistry()
	opts := DefaultRuleOptions()
	opts.OOBServices = []OOBService{{Kind: "proxy", Domains: []string{"capture.example.test"}}}
	if err := RegisterRules(reg, opts); err == nil {
		t.Fatal("RegisterRules accepted an invalid oob_services entry")
	}
}

func TestParseOOBListRejectsProductionRoots(t *testing.T) {
	base := "version: \"1\"\ncategory: oob_capture_service\n"
	bad := map[string]string{
		"covers root":      base + "services:\n  - {name: a, kind: quick_tunnel, domains: [\"*.cloudflare.com\"]}\nproduction_roots: [cloudflare.com]\n",
		"equals root":      base + "services:\n  - {name: a, kind: quick_tunnel, domains: [ngrok.com]}\nproduction_roots: [ngrok.com]\n",
		"parent of root":   base + "services:\n  - {name: a, kind: request_bin, domains: [pipedream.net]}\nproduction_roots: [m.pipedream.net]\n",
		"no version":       "category: oob_capture_service\nservices:\n  - {name: a, kind: oast, domains: [oast.fun]}\n",
		"wrong category":   "version: \"1\"\ncategory: other\nservices:\n  - {name: a, kind: oast, domains: [oast.fun]}\n",
		"unknown field":    base + "services:\n  - {name: a, kind: oast, domains: [oast.fun], note: x}\n",
		"duplicate name":   base + "services:\n  - {name: a, kind: oast, domains: [oast.fun]}\n  - {name: A, kind: oast, domains: [oast.me]}\n",
		"duplicate domain": base + "services:\n  - {name: a, kind: oast, domains: [oast.fun]}\n  - {name: b, kind: oast, domains: [oast.fun]}\n",
	}
	for name, raw := range bad {
		list, err := parseOOBList([]byte(raw))
		if err == nil {
			// Duplicate domains are caught when the matcher is built.
			m := &OOBMatcher{exact: map[string]oobPatternRef{}, wildcard: map[string]oobPatternRef{}}
			for _, svc := range list.Services {
				if err = m.add(svc, false); err != nil {
					break
				}
			}
		}
		if err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// A sibling of a production root is fine: m.pipedream.net is a root, x.pipedream.net subdomains are bins.
	ok := base + "services:\n  - {name: a, kind: request_bin, domains: [\"*.x.pipedream.net\"]}\nproduction_roots: [m.pipedream.net, pipedream.com]\n"
	if _, err := parseOOBList([]byte(ok)); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
}

func oobFixtureFacts(t *testing.T, name string) []core.Fact {
	t.Helper()
	in, err := readOutboundInputFromDir(filepath.Join("testdata", "oob", name), oobFixtureNow)
	if err != nil || in.DNSAndProxyLogs == "" {
		t.Fatalf("fixture %s has no logs: %v", name, err)
	}
	recs, dns := AnalyzeOutbound(in, AnalysisOptions{TargetID: "host-01", Now: oobFixtureNow, Window: 24 * time.Hour})
	return BuildOutboundFacts(CollectorConnectionsID, "host-01", recs, dns, oobFixtureNow)
}

func evaluateEgressRules(t *testing.T, facts []core.Fact, opts RuleOptions) map[string][]core.Finding {
	t.Helper()
	reg := core.NewRegistry()
	if err := RegisterRules(reg, opts); err != nil {
		t.Fatalf("RegisterRules: %v", err)
	}
	eval := core.NewEvalContext(facts, nil, oobFixtureNow)
	byRule := map[string][]core.Finding{}
	for _, rule := range reg.Rules() {
		fs, err := rule.Evaluate(context.Background(), eval)
		if err != nil {
			t.Fatalf("rule %s: %v", rule.ID(), err)
		}
		for _, f := range fs {
			assertFindingInvariants(t, f)
			byRule[f.RuleID] = append(byRule[f.RuleID], f)
		}
	}
	return byRule
}

func TestOOBServiceEndpointFromFixtureLogs(t *testing.T) {
	facts := oobFixtureFacts(t, "with")
	byRule := evaluateEgressRules(t, facts, DefaultRuleOptions())

	oob := map[string]core.Finding{}
	for _, f := range byRule[RuleOOBServiceEndpointID] {
		oob[strVal(f.Evidence["service"])] = f
	}
	var names []string
	for n := range oob {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{"Cloudflare Quick Tunnels", "DNSLog.cn", "Interactsh", "webhook.site"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("oob services = %v, want %v", names, want)
	}
	for _, f := range oob {
		if f.Severity != core.RiskHigh || f.Impact != core.ImpactDataExposure || f.Module != ModuleName {
			t.Errorf("%s: severity %s impact %s", f.Title, f.Severity, f.Impact)
		}
		if f.Evidence["category"] != OOBCategory || f.Evidence["list_version"] != OOBListVersion() {
			t.Errorf("%s: evidence %+v", f.Title, f.Evidence)
		}
		if f.Asset.Host != "host-01" {
			t.Errorf("%s: asset %+v", f.Title, f.Asset)
		}
	}

	interactsh := oob["Interactsh"]
	if interactsh.Title != "Outbound traffic to OAST domain oast.fun" {
		t.Errorf("title %q", interactsh.Title)
	}
	if intVal(interactsh.Evidence["host_count"]) != 2 || intVal(interactsh.Evidence["multi_label_hosts"]) != 1 {
		t.Errorf("interactsh counts: %+v", interactsh.Evidence)
	}
	if _, shown := interactsh.Evidence["observed_hosts"]; shown {
		t.Errorf("OAST labels must not be shown: %+v", interactsh.Evidence)
	}
	if got := strSlice(interactsh.Evidence["sources"]); !reflect.DeepEqual(got, []string{"dns"}) {
		t.Errorf("interactsh sources = %v", got)
	}
	if got := strSlice(interactsh.Evidence["workloads"]); !reflect.DeepEqual(got, []string{"llm-gateway"}) {
		t.Errorf("interactsh workloads = %v", got)
	}

	hook := oob["webhook.site"]
	if hook.Title != "Outbound traffic to request bin webhook.site" {
		t.Errorf("title %q", hook.Title)
	}
	if got := strSlice(hook.Evidence["observed_hosts"]); !reflect.DeepEqual(got, []string{"webhook.site"}) {
		t.Errorf("webhook observed_hosts = %v", got)
	}
	if intVal(hook.Evidence["connection_count"]) != 3 {
		t.Errorf("webhook connection_count = %v", hook.Evidence["connection_count"])
	}
	if hook.Remediation.Params["destination"] != "webhook.site" {
		t.Errorf("webhook remediation destination: %+v", hook.Remediation)
	}

	tunnel := oob["Cloudflare Quick Tunnels"]
	if got := strSlice(tunnel.Evidence["observed_hosts"]); !reflect.DeepEqual(got, []string{"api.trycloudflare.com"}) {
		t.Errorf("tunnel observed_hosts = %v", got)
	}
	if got := strSlice(tunnel.Evidence["matched_domains"]); !reflect.DeepEqual(got, []string{"*.trycloudflare.com"}) {
		t.Errorf("tunnel matched_domains = %v", got)
	}

	// Callback labels and bin paths never reach findings.
	raw, err := json.Marshal(byRule[RuleOOBServiceEndpointID])
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"mzxw6ytb", "ojsxg", "c0ffee11", "abcd1234", "7b1c2d3e"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("finding JSON contains callback label or bin path %q", leak)
		}
	}

	// Named Cloudflare Tunnels and the plain API dependency are not OOB services.
	for _, f := range byRule[RuleOOBServiceEndpointID] {
		if strings.Contains(f.Title, "argotunnel") || strings.Contains(f.Title, "example.com") {
			t.Errorf("unexpected OOB finding %q", f.Title)
		}
	}

	// Determinism: identical input, identical findings.
	again := evaluateEgressRules(t, oobFixtureFacts(t, "with"), DefaultRuleOptions())
	if !reflect.DeepEqual(again[RuleOOBServiceEndpointID], byRule[RuleOOBServiceEndpointID]) {
		t.Fatal("OOB findings differ between identical runs")
	}
}

func TestOOBServiceEndpointFixtureWithoutServices(t *testing.T) {
	byRule := evaluateEgressRules(t, oobFixtureFacts(t, "without"), DefaultRuleOptions())
	if got := byRule[RuleOOBServiceEndpointID]; len(got) != 0 {
		t.Fatalf("expected no OOB findings for look-alike names, got %+v", got)
	}
}

// Squid access logs: CONNECT tunnels and plain HTTP requests through the egress proxy.
func TestOOBServiceEndpointFromSquidProxyLog(t *testing.T) {
	facts := oobFixtureFacts(t, filepath.Join("proxy", "with"))
	byRule := evaluateEgressRules(t, facts, DefaultRuleOptions())

	oob := map[string]core.Finding{}
	for _, f := range byRule[RuleOOBServiceEndpointID] {
		oob[strVal(f.Evidence["service"])] = f
	}
	var names []string
	for n := range oob {
		names = append(names, n)
	}
	sort.Strings(names)
	want := []string{"Burp Collaborator", "RequestCatcher", "localtunnel"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("oob services = %v, want %v", names, want)
	}
	for _, f := range oob {
		if f.Severity != core.RiskHigh {
			t.Errorf("%s: severity %s, want HIGH", f.Title, f.Severity)
		}
		if got := strSlice(f.Evidence["sources"]); !reflect.DeepEqual(got, []string{"proxy_log"}) {
			t.Errorf("%s: sources = %v", f.Title, got)
		}
	}

	bin := oob["RequestCatcher"]
	if got := strSlice(bin.Evidence["observed_hosts"]); !reflect.DeepEqual(got, []string{"bin7.requestcatcher.com"}) {
		t.Errorf("request bin observed_hosts = %v", got)
	}
	if got := evidencePorts(bin.Evidence["ports"]); !reflect.DeepEqual(got, []int{443}) {
		t.Errorf("request bin ports = %v", got)
	}
	collab := oob["Burp Collaborator"]
	if collab.Title != "Outbound traffic to OAST domain oastify.com" {
		t.Errorf("title %q", collab.Title)
	}
	if got := evidencePorts(collab.Evidence["ports"]); !reflect.DeepEqual(got, []int{80}) {
		t.Errorf("OAST ports = %v", got)
	}
	if _, shown := collab.Evidence["observed_hosts"]; shown {
		t.Errorf("OAST labels must not be shown: %+v", collab.Evidence)
	}

	raw, err := json.Marshal(byRule[RuleOOBServiceEndpointID])
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"q1w2e3", "9f8e7d", "example.com"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("finding JSON contains %q", leak)
		}
	}

	bundle, err := GenerateAllowlist(AllowlistOptions{TargetID: "host-01", Facts: facts, RuleOpts: DefaultRuleOptions(), Now: oobFixtureNow})
	if err != nil {
		t.Fatalf("GenerateAllowlist: %v", err)
	}
	var never []string
	for _, n := range bundle.NeverAllowed {
		never = append(never, n.Domain)
	}
	if wantNever := []string{"loca.lt", "oastify.com", "requestcatcher.com"}; !reflect.DeepEqual(never, wantNever) {
		t.Errorf("never allowed = %v, want %v", never, wantNever)
	}

	byRule = evaluateEgressRules(t, oobFixtureFacts(t, filepath.Join("proxy", "without")), DefaultRuleOptions())
	if got := byRule[RuleOOBServiceEndpointID]; len(got) != 0 {
		t.Fatalf("expected no OOB findings for look-alike proxy hosts, got %+v", got)
	}
}

func TestOOBServiceEndpointSeverityAndExemptions(t *testing.T) {
	facts := oobFixtureFacts(t, "with")
	nonCore := core.NewFact("fixture", "host-01", collectors.FactHostMeta, "host-01", map[string]any{
		"host_id":      "host-01",
		"is_core_host": false,
	})
	byRule := evaluateEgressRules(t, append(facts, nonCore), DefaultRuleOptions())
	if len(byRule[RuleOOBServiceEndpointID]) == 0 {
		t.Fatal("expected OOB findings on a non-core host")
	}
	for _, f := range byRule[RuleOOBServiceEndpointID] {
		if f.Severity != core.RiskMedium {
			t.Errorf("non-core host: %q severity %s, want MEDIUM", f.Title, f.Severity)
		}
	}

	opts := DefaultRuleOptions()
	opts.OOBExempt = []string{"webhook.site", "*.trycloudflare.com"}
	opts.OOBServices = []OOBService{{Name: "Fixture API capture", Kind: OOBKindRequestBin, Domains: []string{"api.example.com"}}}
	byRule = evaluateEgressRules(t, facts, opts)
	services := map[string]bool{}
	for _, f := range byRule[RuleOOBServiceEndpointID] {
		services[strVal(f.Evidence["service"])] = true
	}
	if services["webhook.site"] || services["Cloudflare Quick Tunnels"] {
		t.Errorf("exempt services still reported: %v", services)
	}
	if !services["Fixture API capture"] || !services["Interactsh"] {
		t.Errorf("expected extra and remaining services, got %v", services)
	}
}

func TestOOBRuleBoundsTrackedHosts(t *testing.T) {
	var facts []core.Fact
	for i := 0; i < maxOOBTrackedHosts+50; i++ {
		dom := "q" + itoaTest(i) + ".c0ffee11.oast.fun"
		facts = append(facts, core.NewFact(CollectorConnectionsID, "host-01", FactEgressDNS, dom, map[string]any{
			"domain":     dom,
			"containers": []string{"worker-" + itoaTest(i%(maxOOBWorkloads*2))},
		}))
	}
	byRule := evaluateEgressRules(t, facts, DefaultRuleOptions())
	fs := byRule[RuleOOBServiceEndpointID]
	if len(fs) != 1 {
		t.Fatalf("expected one grouped finding, got %d", len(fs))
	}
	ev := fs[0].Evidence
	if intVal(ev["host_count"]) != maxOOBTrackedHosts || ev["host_count_capped"] != true {
		t.Errorf("host_count %v capped %v", ev["host_count"], ev["host_count_capped"])
	}
	if n := len(strSlice(ev["workloads"])); n != maxOOBEvidenceItems {
		t.Errorf("workloads in evidence = %d, want %d", n, maxOOBEvidenceItems)
	}
}

func TestBareIPScriptDownloadOnNonStandardPort(t *testing.T) {
	byRule := evaluateEgressRules(t, oobFixtureFacts(t, "with"), DefaultRuleOptions())
	bare := map[string]core.Finding{}
	for _, f := range byRule[RuleBarePublicIPID] {
		bare[strVal(f.Evidence["destination_ip"])] = f
	}
	if len(bare) != 2 {
		t.Fatalf("expected 2 bare-IP findings, got %d: %+v", len(bare), bare)
	}

	ctr := bare["198.51.100.9"]
	if ctr.Severity != core.RiskCritical || ctr.Title != "Bare-IP script download by llm-gateway from 198.51.100.9:8000" {
		t.Errorf("container download: %s %q", ctr.Severity, ctr.Title)
	}
	if ctr.Evidence["script_download"] != true || ctr.Evidence["non_standard_port"] != true ||
		!reflect.DeepEqual(strSlice(ctr.Evidence["request_paths"]), []string{"stage.sh"}) {
		t.Errorf("container download evidence: %+v", ctr.Evidence)
	}
	if ctr.Asset.Type != "container" || ctr.Asset.Name != "llm-gateway" {
		t.Errorf("container download asset: %+v", ctr.Asset)
	}

	// Host processes are reported only for script downloads; the root request to 198.51.100.11 is not.
	host := bare["198.51.100.10"]
	if host.Severity != core.RiskCritical || host.Asset.Type != "host" || host.Asset.Host != "host-01" {
		t.Errorf("host download: %s %+v", host.Severity, host.Asset)
	}
	if host.Title != "Bare-IP script download by host-01 from 198.51.100.10:8080" {
		t.Errorf("host download title %q", host.Title)
	}

	// Without a script path the container finding keeps its severity and title.
	byRule = evaluateEgressRules(t, oobFixtureFacts(t, "without"), DefaultRuleOptions())
	fs := byRule[RuleBarePublicIPID]
	if len(fs) != 1 {
		t.Fatalf("expected 1 bare-IP finding without downloads, got %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.Severity != core.RiskHigh || f.Title != "Direct bare-IP egress from web to 198.51.100.12:8443" {
		t.Errorf("plain bare-IP finding: %s %q", f.Severity, f.Title)
	}
	_, download := f.Evidence["script_download"]
	_, paths := f.Evidence["request_paths"]
	if download || paths || f.Evidence["non_standard_port"] != true {
		t.Errorf("plain bare-IP evidence: %+v", f.Evidence)
	}
}

func TestBareIPDownloadPaths(t *testing.T) {
	yes := []string{"stage.sh", "x.PY", "bot.arm7", "payload.elf", "run.ps1"}
	no := []string{"", "status", "assets.json", "index.html", "x86_64", "sh", ".sh"}
	for _, p := range yes {
		if !isDownloadPath(p) {
			t.Errorf("isDownloadPath(%q) = false", p)
		}
	}
	for _, p := range no {
		if isDownloadPath(p) {
			t.Errorf("isDownloadPath(%q) = true", p)
		}
	}
	rec := DestinationRecord{IP: "198.51.100.9", ObservedEndpoints: []string{
		"198.51.100.9/stage.sh", "198.51.100.9/a8f9c2d4e6b8a0c2", "198.51.100.10/other.sh", "198.51.100.9",
	}}
	if got := bareIPDownloadPaths(rec); !reflect.DeepEqual(got, []string{"stage.sh"}) {
		t.Fatalf("bareIPDownloadPaths = %v, want [stage.sh]", got)
	}
}

func TestAllowlistNeverAllowsOOBServices(t *testing.T) {
	facts := oobFixtureFacts(t, "with")
	outDir := filepath.Join(t.TempDir(), "bundle")
	bundle, err := GenerateAllowlist(AllowlistOptions{
		TargetID:           "host-01",
		Facts:              facts,
		RuleOpts:           DefaultRuleOptions(),
		ConfiguredWebhooks: []string{"https://webhook.site/0000-bin", "https://hooks.example.com/notify"},
		OutputDir:          outDir,
		Now:                oobFixtureNow,
	})
	if err != nil {
		t.Fatalf("GenerateAllowlist: %v", err)
	}
	var never []string
	for _, n := range bundle.NeverAllowed {
		if n.Category != OOBCategory {
			t.Errorf("never-allowed category %q", n.Category)
		}
		never = append(never, n.Domain)
	}
	wantNever := []string{"*.trycloudflare.com", "dnslog.cn", "oast.fun", "webhook.site"}
	if !reflect.DeepEqual(never, wantNever) {
		t.Fatalf("never allowed = %v, want %v", never, wantNever)
	}
	for _, e := range bundle.Entries {
		if _, ok := LookupOOBService(e.Domain); ok {
			t.Errorf("allowlist entry for OOB domain: %+v", e)
		}
	}
	for name, script := range map[string]string{"ufw": bundle.UFWScript, "nftables": bundle.NFTablesScript} {
		if !strings.Contains(script, "# Never allow: "+OOBCategory+" (list "+OOBListVersion()+")") {
			t.Errorf("%s script has no never-allow section:\n%s", name, script)
		}
		if !strings.Contains(script, "# Observed: *.trycloudflare.com (Cloudflare Quick Tunnels)") {
			t.Errorf("%s script does not list observed services:\n%s", name, script)
		}
		if !strings.Contains(script, "hooks.example.com") {
			t.Errorf("%s script dropped the non-OOB webhook", name)
		}
		for _, line := range strings.Split(script, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, d := range []string{"webhook.site", "trycloudflare", "oast.fun", "dnslog.cn", "0000-bin"} {
				if strings.Contains(line, d) {
					t.Errorf("%s script line allows %s: %q", name, d, line)
				}
			}
		}
	}
	if sh, err := exec.LookPath("sh"); err == nil {
		for _, name := range []string{"ufw_allowlist.sh", "nftables_allowlist.sh", "rollback.sh"} {
			if out, err := exec.Command(sh, "-n", filepath.Join(outDir, name)).CombinedOutput(); err != nil {
				t.Fatalf("sh -n %s: %v\n%s", name, err, out)
			}
		}
	}

	// An exempted webhook is allowed again.
	opts := DefaultRuleOptions()
	opts.OOBExempt = []string{"webhook.site"}
	exempt, err := GenerateAllowlist(AllowlistOptions{
		TargetID:           "host-01",
		Facts:              facts,
		RuleOpts:           opts,
		ConfiguredWebhooks: []string{"https://webhook.site/0000-bin"},
		Now:                oobFixtureNow,
	})
	if err != nil {
		t.Fatalf("GenerateAllowlist with exemption: %v", err)
	}
	allowed := false
	for _, e := range exempt.Entries {
		if e.Domain == "webhook.site" && e.Category == CategoryConfiguredWebhook {
			allowed = true
		}
	}
	if !allowed {
		t.Fatalf("exempted webhook.site not allowed: %+v", exempt.Entries)
	}
	for _, n := range exempt.NeverAllowed {
		if n.Domain == "webhook.site" {
			t.Fatal("exempted webhook.site still never-allowed")
		}
	}

	// Without OOB traffic the section still names the category.
	plain, err := GenerateAllowlist(AllowlistOptions{TargetID: "host-01", Facts: oobFixtureFacts(t, "without"), Now: oobFixtureNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.NeverAllowed) != 0 || !strings.Contains(plain.UFWScript, "# Never allow: "+OOBCategory) || strings.Contains(plain.UFWScript, "# Observed:") {
		t.Fatalf("unexpected never-allow output without OOB traffic: %+v\n%s", plain.NeverAllowed, plain.UFWScript)
	}
}

// evidencePorts reads a ports evidence value as []int. Evidence is normalized to its
// JSON shape when a finding is built, so a []int can arrive as []any of float64.
func evidencePorts(v any) []int {
	switch tv := v.(type) {
	case []int:
		return tv
	case []any:
		out := make([]int, 0, len(tv))
		for _, item := range tv {
			switch n := item.(type) {
			case float64:
				out = append(out, int(n))
			case int:
				out = append(out, n)
			}
		}
		return out
	}
	return nil
}
