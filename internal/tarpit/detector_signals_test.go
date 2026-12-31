package tarpit

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Golden sequences below are anonymized: documentation address ranges, generic paths, synthetic times.

var rotatingCrawlerUAs = []string{
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot",
	"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
	"Mozilla/5.0 (compatible; xAI-SearchBot/1.0)",
	"Mozilla/5.0 (compatible; MistralBot/1.0)",
	"Mozilla/5.0 (compatible; DeepSeekBot/1.0)",
	"Mozilla/5.0 (compatible; CohereBot/1.0)",
	"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
	"Mozilla/5.0 (compatible; Google-CloudVertexBot/1.0)",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
	"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
	"CCBot/2.0 (https://commoncrawl.org/faq/)",
	"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
	"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
	"DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
}

var genericSecretPaths = []string{
	"/.env", "/.env.production", "/.git/config", "/config.json",
	"/.aws/credentials", "/docker-compose.yml", "/actuator/env", "/backup.sql",
}

func hasSignal(a DetectionAssessment, signal string) bool {
	for _, s := range a.Signals {
		if s == signal {
			return true
		}
	}
	return false
}

func TestEmbeddedCrawlerCatalog(t *testing.T) {
	cat, err := loadCrawlerCatalog()
	if err != nil {
		t.Fatalf("embedded crawler catalog: %v", err)
	}
	if CrawlerCatalogVersion() == "" || len(KnownCrawlers()) < 20 {
		t.Fatalf("unexpected crawler catalog: version=%q entries=%d", CrawlerCatalogVersion(), len(cat.Crawlers))
	}
	for _, ua := range rotatingCrawlerUAs {
		if matchCrawlerIdentity(strings.ToLower(ua)) == "" {
			t.Errorf("crawler UA not recognized: %q", ua)
		}
	}
	for _, name := range []string{"searchbot", "gptbot", "ChatGPT-User", "BINGBOT"} {
		if _, ok := crawlerByName(name); !ok {
			t.Errorf("crawlerByName(%q) not resolved", name)
		}
	}

	bad := map[string]string{
		"no version":         "crawlers:\n  - {name: A, operator: X, kind: ai_crawler, tokens: [abcdbot]}\n",
		"unknown kind":       "version: \"1\"\ncrawlers:\n  - {name: A, operator: X, kind: robot, tokens: [abcdbot]}\n",
		"duplicate name":     "version: \"1\"\ncrawlers:\n  - {name: A, operator: X, kind: ai_crawler, tokens: [abcdbot]}\n  - {name: a, operator: X, kind: ai_crawler, tokens: [efghbot]}\n",
		"overlapping tokens": "version: \"1\"\ncrawlers:\n  - {name: A, operator: X, kind: ai_crawler, tokens: [searchbot]}\n  - {name: B, operator: Y, kind: ai_crawler, tokens: [oai-searchbot]}\n",
		"short token":        "version: \"1\"\ncrawlers:\n  - {name: A, operator: X, kind: ai_crawler, tokens: [ab]}\n",
		"unknown field":      "version: \"1\"\ncrawlers:\n  - {name: A, operator: X, kind: ai_crawler, tokens: [abcdbot], ranges: [192.0.2.0/24]}\n",
	}
	for name, doc := range bad {
		if _, err := parseCrawlerCatalog([]byte(doc)); err == nil {
			t.Errorf("%s: expected parse error", name)
		}
	}
}

func TestUserAgentProfileMarkers(t *testing.T) {
	cases := []struct {
		ua   string
		want userAgentProfile
	}{
		{rotatingCrawlerUAs[0], userAgentProfile{crawler: "ClaudeBot"}},
		{rotatingCrawlerUAs[1], userAgentProfile{crawler: "OAI-SearchBot"}},
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot", userAgentProfile{crawler: "ChatGPT-User"}},
		{"OpenAI/Python 1.40.0", userAgentProfile{agentTooling: true}},
		{"deepseek-harness/0.1.0", userAgentProfile{harness: true}},
		{"codex_cli_rs/0.1.0 (Linux 6.8; x86_64) xterm-256color", userAgentProfile{harness: true}},
		{"artex-enrich/1.0", userAgentProfile{artex: true}},
		{"Mozilla/5.0 (compatible; ARTEX-worker/3.1)", userAgentProfile{artex: true}},
		{"artex2", userAgentProfile{artex: true}},
		{"artexhibition-app/2.0", userAgentProfile{}},
		{"Mozilla/5.0 (compatible; ArtExVerify/1.0)", userAgentProfile{artex: true}},
		{"artx-1234probe", userAgentProfile{artex: true}},
		{"artxpress/2.0", userAgentProfile{}},
		{"klartext/2.0", userAgentProfile{}},
		{"Mozilla/5.0 (compatible; Cartex/1.0)", userAgentProfile{}},
		{"Mozilla/5.0 (Scopeweaver objective9 authz disposition)", userAgentProfile{artex: true}},
		{"Mozilla/5.0 (X11; Linux x86_64) scopeweaver-i105832", userAgentProfile{artex: true}},
		{"antifox-enrich/1.0", userAgentProfile{artex: true}},
		{"Mozilla/5.0 (spa-api-recon spider)", userAgentProfile{artex: true}},
		{"ai-mass-rce/2.0", userAgentProfile{artex: true}},
		{"$ARTEX_UA", userAgentProfile{artex: true}},
		{"Fuzz Faster U Fool v2.1.0-dev", userAgentProfile{scanner: true}},
		{"OpenMapView/2.1", userAgentProfile{}},
		{"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", userAgentProfile{scanner: true}},
		{"norma/2.1", userAgentProfile{artex: true}},
		{"normal-client/1.0", userAgentProfile{}},
		{"Mozilla/5.0 (X11; Linux x86_64) normandy", userAgentProfile{}},
		{"python-requests/2.32.3", userAgentProfile{genericClient: true}},
		{"Python/3.12 aiohttp/3.9.5", userAgentProfile{genericClient: true}},
		{"python-httpx/0.27.0", userAgentProfile{genericClient: true}},
		{"curl/8.5.0", userAgentProfile{genericClient: true}},
		{"Go-http-client/1.1", userAgentProfile{genericClient: true}},
		{"Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", userAgentProfile{scanner: true}},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36", userAgentProfile{}},
		{"", userAgentProfile{}},
		{strings.Repeat("A", 2*maxUserAgentBytes) + " sqlmap/1.8", userAgentProfile{}},
	}
	for _, tc := range cases {
		if got := profileUserAgent(tc.ua); got != tc.want {
			t.Errorf("profileUserAgent(%.60q) = %+v, want %+v", tc.ua, got, tc.want)
		}
	}
}

func TestClassifyDiscoveryStageAIAPIRoutes(t *testing.T) {
	aiRoutes := []string{
		"/v1/models", "/api/tags", "/model/info", "/key/generate", "/key/list",
		"/api/v1/auths/signup", "/api/v1/tools/create", "/api/v1/functions/create",
		"/mcp-rest/tools/list", "/health/test_connection",
		"/v1/chat/completions", "/v1/responses", "/api/chat", "/config/update",
		"/credentials", "/get/config/callbacks", "/V1/Models/", "/v1/models?limit=5",
	}
	for _, r := range aiRoutes {
		if got := classifyDiscoveryStage(normalizeDetectorRoute(r)); got != stageAIAPIDiscovery {
			t.Errorf("classifyDiscoveryStage(%q) = %d, want AI API discovery", r, got)
		}
	}
	others := map[string]discoveryStage{
		"/config.json":        stageSecretConfigDiscovery,
		"/.env":               stageSecretConfigDiscovery,
		"/swagger.json":       stageSchemaDiscovery,
		"/api/v1/users":       stageResourceAction,
		"/v1/users":           stageResourceAction,
		"/admin/auth/session": stageResourceAction,
		"/keys":               stageOther,
		"/robots.txt":         stageOther,
	}
	for r, want := range others {
		if got := classifyDiscoveryStage(normalizeDetectorRoute(r)); got != want {
			t.Errorf("classifyDiscoveryStage(%q) = %d, want %d", r, got, want)
		}
	}
}

// Pattern 1: one source rotates crawler User-Agents on secret paths, then switches to a generic
// HTTP library and walks the LLM gateway admin API.
func replayPattern1(det *CadenceDetector, base time.Time) []DetectionAssessment {
	const src = "203.0.113.7"
	var out []DetectionAssessment
	for i := 0; i < 40; i++ {
		a := det.Observe(ProbeObservation{
			SourceIP:  src,
			Timestamp: base.Add(time.Duration(i) * 50 * time.Millisecond),
			Method:    http.MethodGet,
			Path:      genericSecretPaths[i%len(genericSecretPaths)],
			UserAgent: rotatingCrawlerUAs[i%len(rotatingCrawlerUAs)],
		})
		det.RecordResponseStatus(src, http.StatusNotFound)
		out = append(out, a)
	}
	steps := []struct{ method, path string }{
		{http.MethodGet, "/v1/models"},
		{http.MethodGet, "/model/info"},
		{http.MethodGet, "/key/list"},
		{http.MethodPost, "/key/generate"},
	}
	for i, s := range steps {
		a := det.Observe(ProbeObservation{
			SourceIP:    src,
			Timestamp:   base.Add(time.Minute + time.Duration(i)*300*time.Millisecond),
			Method:      s.method,
			Path:        s.path,
			UserAgent:   "Python/3.12 aiohttp/3.9.5",
			Accept:      "application/json",
			ContentType: "application/json",
		})
		det.RecordResponseStatus(src, http.StatusOK)
		out = append(out, a)
	}
	return out
}

func TestGoldenPattern1CrawlerUARotationThenGatewayAdminAPI(t *testing.T) {
	base := time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	got := replayPattern1(NewCadenceDetector(DetectorConfig{}), base)

	for i, a := range got[:40] {
		rotation := hasSignal(a, "crawler_ua_rotation")
		if i < 2 && rotation {
			t.Fatalf("request %d: crawler_ua_rotation before 3 distinct crawler identities: %+v", i, a)
		}
		if i >= 2 && (!rotation || !hasSignal(a, "crawler_ua_spoofed")) {
			t.Fatalf("request %d: expected crawler_ua_rotation and crawler_ua_spoofed, got %+v", i, a)
		}
		if hasSignal(a, "agent_or_tool_header") {
			t.Fatalf("request %d: crawler UA counted as agent tooling: %+v", i, a)
		}
	}
	rotationEnd := got[39]
	if rotationEnd.Label != LabelAutomatedScanner || !rotationEnd.Experimental || !hasSignal(rotationEnd, "high_rate_recon_burst") {
		t.Fatalf("expected automated_scanner after crawler rotation burst, got %+v", rotationEnd)
	}

	final := got[len(got)-1]
	for _, s := range []string{"ai_api_discovery", "generic_http_client_ua", "crawler_ua_rotation", "crawler_ua_spoofed", "sequential_discovery_chain"} {
		if !hasSignal(final, s) {
			t.Fatalf("expected %s on gateway admin API phase, got %+v", s, final)
		}
	}
	if hasSignal(final, "agent_or_tool_header") || hasSignal(final, "harness_ua") {
		t.Fatalf("generic HTTP library counted as agent tooling: %+v", final)
	}
	if final.Label != LabelAutomatedScanner || final.AgentScore >= 60 {
		t.Fatalf("expected automated_scanner for spoofed-crawler source, got %+v", final)
	}

	// Detection is deterministic: the same sequence yields the same assessments.
	again := replayPattern1(NewCadenceDetector(DetectorConfig{}), base)
	if !reflect.DeepEqual(got, again) {
		t.Fatalf("detector output differs between identical runs")
	}
}

func TestCrawlerRotationDoesNotFlagOneIdentity(t *testing.T) {
	det := NewCadenceDetector(DetectorConfig{})
	base := time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	uas := []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
	}
	var last DetectionAssessment
	for i := 0; i < 6; i++ {
		last = det.Observe(ProbeObservation{
			SourceIP:  "192.0.2.80",
			Timestamp: base.Add(time.Duration(i) * 20 * time.Second),
			Method:    http.MethodGet,
			Path:      fmt.Sprintf("/docs/page-%d", i),
			UserAgent: uas[i%len(uas)],
		})
	}
	if hasSignal(last, "crawler_ua_rotation") || hasSignal(last, "crawler_ua_spoofed") {
		t.Fatalf("one crawler identity with desktop and mobile UAs must not count as rotation: %+v", last)
	}
}

// Pattern 2: many sources from different networks, one request each, same User-Agent, same deep decoy path.
type pattern2Request struct {
	src, method, path string
}

func pattern2Requests(sourceFor func(i int) string) []pattern2Request {
	reqs := make([]pattern2Request, 0, 46)
	for i := 0; i < 46; i++ {
		r := pattern2Request{src: sourceFor(i), method: http.MethodPost, path: "/admin/auth/session"}
		switch i % 8 {
		case 3:
			r.method, r.path = http.MethodGet, fmt.Sprintf("/admin/users/%d", 100+i)
		case 7:
			r.method, r.path = http.MethodGet, "/backup/site-archive.tar.gz"
		}
		reqs = append(reqs, r)
	}
	return reqs
}

func ipv6NetworkSource(i int) string { return fmt.Sprintf("2001:db8:%x::%x", 0x100+i, 0x10+i) }

func TestGoldenPattern2DistributedReplay(t *testing.T) {
	base := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	det := NewCadenceDetector(DetectorConfig{})
	sessionNetworks := 0
	for i, r := range pattern2Requests(ipv6NetworkSource) {
		a := det.Observe(ProbeObservation{
			SourceIP:  r.src,
			Timestamp: base.Add(time.Duration(i) * 3900 * time.Millisecond), // 46 requests within 3 minutes
			Method:    r.method,
			Path:      r.path,
			UserAgent: "curl/8.5.0",
		})
		if a.WindowRequests != 1 {
			t.Fatalf("request %d: expected a one-request source window, got %+v", i, a)
		}
		replay := hasSignal(a, "distributed_replay")
		if r.path != "/admin/auth/session" {
			if replay {
				t.Fatalf("request %d to %s: below the network threshold, got %+v", i, r.path, a)
			}
			continue
		}
		sessionNetworks++
		if sessionNetworks < defaultReplayMinNetworks {
			if replay || a.Label != LabelBackgroundProbe {
				t.Fatalf("request %d: %d networks is below threshold, got %+v", i, sessionNetworks, a)
			}
			continue
		}
		if !replay || a.Label != LabelAutomatedScanner || !hasSignal(a, "generic_http_client_ua") {
			t.Fatalf("request %d: expected distributed_replay after %d networks, got %+v", i, sessionNetworks, a)
		}
	}
	if sessionNetworks != 35 {
		t.Fatalf("fixture changed: %d session requests", sessionNetworks)
	}
}

func TestDistributedReplayCountsNetworksNotAddresses(t *testing.T) {
	base := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	sources := map[string]func(i int) string{
		"one IPv4 /24": func(i int) string { return fmt.Sprintf("203.0.113.%d", i+1) },
		"one IPv6 /48": func(i int) string { return fmt.Sprintf("2001:db8:77::%x", i+1) },
	}
	for name, sourceFor := range sources {
		det := NewCadenceDetector(DetectorConfig{})
		for i, r := range pattern2Requests(sourceFor) {
			a := det.Observe(ProbeObservation{
				SourceIP:  r.src,
				Timestamp: base.Add(time.Duration(i) * time.Second),
				Method:    r.method,
				Path:      r.path,
				UserAgent: "curl/8.5.0",
			})
			if hasSignal(a, "distributed_replay") {
				t.Fatalf("%s: addresses inside one network must count once, got %+v", name, a)
			}
		}
	}

	// Requests spread past the replay window do not accumulate.
	det := NewCadenceDetector(DetectorConfig{})
	for i := 0; i < 30; i++ {
		a := det.Observe(ProbeObservation{
			SourceIP:  ipv6NetworkSource(i),
			Timestamp: base.Add(time.Duration(i) * time.Minute),
			Method:    http.MethodPost,
			Path:      "/admin/auth/session",
		})
		if hasSignal(a, "distributed_replay") {
			t.Fatalf("one request per minute must stay below 10 networks in 5 minutes, got %+v", a)
		}
	}

	// Busy sources are visible per source and do not count as one-off replay sources.
	det = NewCadenceDetector(DetectorConfig{})
	for n := 0; n < 12; n++ {
		for k := 0; k < 5; k++ {
			det.Observe(ProbeObservation{
				SourceIP:  ipv6NetworkSource(n),
				Timestamp: base.Add(time.Duration(n*5+k) * time.Second),
				Method:    http.MethodGet,
				Path:      fmt.Sprintf("/admin/area-%d/item", k),
			})
		}
	}
	busy := det.Observe(ProbeObservation{
		SourceIP:  ipv6NetworkSource(99),
		Timestamp: base.Add(time.Minute),
		Method:    http.MethodGet,
		Path:      "/admin/area-4/item",
	})
	if hasSignal(busy, "distributed_replay") {
		t.Fatalf("sources with more than %d requests must not count toward replay, got %+v", defaultReplayMaxSourceRequests, busy)
	}
}

func TestReplayKey(t *testing.T) {
	cases := map[[2]string]string{
		{"/admin/users/42", ""}:              "path:/admin/users/:id",
		{"/admin/users/7", ""}:               "path:/admin/users/:id",
		{"/admin//auth/session", ""}:         "path:/admin/auth/session",
		{"/.env", ""}:                        "",
		{"/robots.txt", ""}:                  "",
		{"/", ""}:                            "",
		{"/api/v2/internal/nodes", "  "}:     "path:/api/v2/internal/nodes",
		{"/.env", "minted-0123456789abcdef"}: "token:" + shortDigestHex("minted-0123456789abcdef"),
	}
	for in, want := range cases {
		if got := replayKey(in[0], in[1]); got != want {
			t.Errorf("replayKey(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestEngineDecoyTokenReplayAcrossNetworks(t *testing.T) {
	now := time.Date(2026, 1, 15, 11, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	eng, err := NewEngine(EngineConfig{
		Isolation: IsolationOptions{AllowUnisolatedDevTest: true},
		Seed:      "replay-test-seed",
		Clock:     clock,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	cursor := eng.templates.MintCursor("/api/v2/internal/nodes", 3)
	for i := 0; i < 12; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://tarpit.local/api/v2/internal/nodes?cursor="+cursor, nil)
		req.RemoteAddr = net.JoinHostPort(fmt.Sprintf("2001:db8:%x::7", 0x200+i), "40000")
		req.Header.Set("User-Agent", "curl/8.5.0")
		eng.ServeHTTP(httptest.NewRecorder(), req)
		mu.Lock()
		now = now.Add(5 * time.Second)
		mu.Unlock()
	}
	records := eng.RecentTelemetry()
	if len(records) != 12 {
		t.Fatalf("expected 12 telemetry records, got %d", len(records))
	}
	contains := func(list []string, s string) bool {
		for _, v := range list {
			if v == s {
				return true
			}
		}
		return false
	}
	if contains(records[0].Signals, "distributed_replay") {
		t.Fatalf("first replayed token must not raise distributed_replay: %+v", records[0])
	}
	last := records[len(records)-1]
	if !contains(last.Signals, "distributed_replay") || !contains(last.Signals, "decoy_cursor_traversal") {
		t.Fatalf("expected distributed_replay on the replayed decoy cursor, got %+v", last.Signals)
	}
	if last.Classification != LabelAutomatedScanner || !last.Experimental {
		t.Fatalf("expected automated_scanner, got %s", last.Classification)
	}
}

// Pattern 3: harness and generic tool User-Agents, plus a browser User-Agent sent by a script.
func TestGoldenPattern3HarnessAndToolUserAgents(t *testing.T) {
	det := NewCadenceDetector(DetectorConfig{})
	base := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

	single := []struct {
		src, ua, method, path string
		want                  []string
		notWant               []string
	}{
		{"198.51.100.21", "deepseek-harness/0.1.0", http.MethodPost, "/v1/chat/completions",
			[]string{"harness_ua", "ai_api_discovery"}, []string{"agent_or_tool_header", "generic_http_client_ua"}},
		{"198.51.100.22", "codex_cli_rs/0.1.0 (Linux 6.8; x86_64) xterm-256color", http.MethodPost, "/v1/responses",
			[]string{"harness_ua", "ai_api_discovery"}, []string{"agent_or_tool_header", "generic_http_client_ua"}},
		{"198.51.100.23", "python-requests/2.32.3", http.MethodGet, "/v1/models",
			[]string{"generic_http_client_ua", "ai_api_discovery"}, []string{"agent_or_tool_header", "harness_ua"}},
		{"198.51.100.24", "Python/3.12 aiohttp/3.9.5", http.MethodPost, "/api/chat",
			[]string{"generic_http_client_ua", "ai_api_discovery"}, []string{"agent_or_tool_header", "harness_ua"}},
		{"198.51.100.25", "curl/8.5.0", http.MethodGet, "/api/tags",
			[]string{"generic_http_client_ua", "ai_api_discovery"}, []string{"agent_or_tool_header", "harness_ua"}},
		{"198.51.100.27", "artex-enrich/1.0", http.MethodGet, "/api/tags",
			[]string{"artex_framework_ua"}, []string{"agent_or_tool_header", "generic_http_client_ua"}},
		{"198.51.100.28", "norma/1.0", http.MethodGet, "/v1/models",
			[]string{"artex_framework_ua"}, []string{"agent_or_tool_header", "generic_http_client_ua"}},
	}
	for _, tc := range single {
		a := det.Observe(ProbeObservation{
			SourceIP:    tc.src,
			Timestamp:   base,
			Method:      tc.method,
			Path:        tc.path,
			UserAgent:   tc.ua,
			ContentType: "application/json",
		})
		for _, s := range tc.want {
			if !hasSignal(a, s) {
				t.Errorf("%s: expected signal %s, got %+v", tc.ua, s, a)
			}
		}
		for _, s := range tc.notWant {
			if hasSignal(a, s) {
				t.Errorf("%s: unexpected signal %s, got %+v", tc.ua, s, a)
			}
		}
		// User-Agent markers are signals, not verdicts: one request stays a background probe.
		if a.Label != LabelBackgroundProbe {
			t.Errorf("%s: one request must not produce a verdict, got %+v", tc.ua, a)
		}
		if strings.Contains(tc.ua, "aiohttp") || strings.Contains(tc.ua, "curl") || strings.Contains(tc.ua, "python-requests") {
			if a.AgentScore != 0 {
				t.Errorf("%s: generic HTTP library must not add agent score, got %+v", tc.ua, a)
			}
		}
	}

	// About 20 requests in the same second with a browser User-Agent.
	routes := []string{"/v1/models", "/v1/chat/completions", "/api/tags", "/model/info", "/key/list"}
	var last DetectionAssessment
	for i := 0; i < 20; i++ {
		last = det.Observe(ProbeObservation{
			SourceIP:  "198.51.100.26",
			Timestamp: base.Add(time.Duration(i) * 40 * time.Millisecond),
			Method:    http.MethodGet,
			Path:      routes[i%len(routes)],
			UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
		})
	}
	if last.Label != LabelAutomatedScanner || !hasSignal(last, "high_rate_recon_burst") || !hasSignal(last, "ai_api_discovery") {
		t.Fatalf("expected automated_scanner for a same-second browser-UA burst, got %+v", last)
	}
	if hasSignal(last, "harness_ua") || hasSignal(last, "agent_or_tool_header") {
		t.Fatalf("browser UA must not carry tool markers: %+v", last)
	}
}

func TestDetectorMemoryBounds(t *testing.T) {
	cfg := DetectorConfig{
		MaxTrackedSources:       32,
		MaxEventsPerSource:      8,
		MaxReplayKeys:           16,
		MaxReplayNetworksPerKey: 12,
		ReplayMinNetworks:       10,
	}
	det := NewCadenceDetector(cfg)
	base := time.Date(2026, 1, 15, 13, 0, 0, 0, time.UTC)
	longPath := "/admin/" + strings.Repeat("x", 100_000)
	longUA := strings.Repeat("Mozilla/5.0 ", 10_000)
	manyKeys := make([]string, 5000)
	for i := range manyKeys {
		manyKeys[i] = fmt.Sprintf("k%05d", i)
	}

	for i := 0; i < 1000; i++ {
		for k := 0; k < 3; k++ {
			path := fmt.Sprintf("/area-%d/item-%d", i, k)
			if i%100 == 0 {
				path = longPath
			}
			det.Observe(ProbeObservation{
				SourceIP:  fmt.Sprintf("2001:db8:%x::%x", i, k),
				Timestamp: base.Add(time.Duration(i) * time.Millisecond),
				Method:    strings.Repeat("P", 64),
				Path:      path,
				QueryKeys: manyKeys,
				UserAgent: longUA,
			})
		}
	}
	// One source sends far more than MaxEventsPerSource.
	for i := 0; i < 500; i++ {
		det.Observe(ProbeObservation{SourceIP: "192.0.2.200", Timestamp: base.Add(2 * time.Second), Path: "/x"})
	}
	// One key from far more networks than MaxReplayNetworksPerKey.
	var keyed DetectionAssessment
	for i := 0; i < 500; i++ {
		keyed = det.Observe(ProbeObservation{
			SourceIP:  fmt.Sprintf("2001:db8:%x:1::1", 0x8000+i),
			Timestamp: base.Add(3 * time.Second),
			Method:    http.MethodPost,
			Path:      "/admin/auth/session",
		})
	}
	// A very long source string is cut.
	det.Observe(ProbeObservation{SourceIP: strings.Repeat("s", 4096), Timestamp: base.Add(4 * time.Second), Path: "/"})

	det.mu.Lock()
	defer det.mu.Unlock()
	if len(det.sources) > cfg.MaxTrackedSources || det.lru.Len() != len(det.sources) {
		t.Fatalf("tracked sources %d (lru %d) exceed cap %d", len(det.sources), det.lru.Len(), cfg.MaxTrackedSources)
	}
	for src, win := range det.sources {
		if len(src) > maxDetectorSourceBytes {
			t.Fatalf("source key of %d bytes exceeds %d", len(src), maxDetectorSourceBytes)
		}
		if len(win.events) > cfg.MaxEventsPerSource {
			t.Fatalf("source %s keeps %d events, cap %d", src, len(win.events), cfg.MaxEventsPerSource)
		}
		for _, ev := range win.events {
			if len(ev.normalizedRoute) > maxDetectorRouteBytes || len(ev.paramSignature) > 128 || len(ev.method) > 16 {
				t.Fatalf("unbounded event fields: route=%d sig=%d method=%d", len(ev.normalizedRoute), len(ev.paramSignature), len(ev.method))
			}
		}
	}
	if len(det.replay.keys) > cfg.MaxReplayKeys || det.replay.lru.Len() != len(det.replay.keys) {
		t.Fatalf("replay keys %d (lru %d) exceed cap %d", len(det.replay.keys), det.replay.lru.Len(), cfg.MaxReplayKeys)
	}
	for key, entry := range det.replay.keys {
		if len(key) > len("path:")+maxDetectorRouteBytes || len(entry.hits) > cfg.MaxReplayNetworksPerKey {
			t.Fatalf("replay entry unbounded: key=%d bytes hits=%d", len(key), len(entry.hits))
		}
	}
	if !hasSignal(keyed, "distributed_replay") {
		t.Fatalf("capped key must still report distributed_replay, got %+v", keyed)
	}
}

func TestCrawlerRangesOffline(t *testing.T) {
	published := `{"creationTime":"2026-01-01T00:00:00.000000","prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8:aaaa::/48"}]}`
	ranges, err := ParseCrawlerRanges("gptbot.json", []byte(published))
	if err != nil {
		t.Fatalf("ParseCrawlerRanges(gptbot.json): %v", err)
	}
	if got := ranges.Crawlers(); len(got) != 1 || got[0] != "GPTBot" || ranges.PrefixCount() != 2 {
		t.Fatalf("unexpected ranges: %v (%d prefixes)", got, ranges.PrefixCount())
	}
	if inside, known := ranges.Contains("GPTBot", "2001:db8:aaaa::5"); !inside || !known {
		t.Fatalf("expected IPv6 address inside GPTBot ranges")
	}
	if inside, known := ranges.Contains("ClaudeBot", "192.0.2.1"); inside || known {
		t.Fatalf("crawler without loaded ranges must be unknown")
	}

	kyuuDoc := "version: \"1\"\nranges:\n  - crawler: bingbot\n    prefixes: [198.51.100.0/24, 203.0.113.9]\n"
	if r, err := ParseCrawlerRanges("local.yaml", []byte(kyuuDoc)); err != nil || r.PrefixCount() != 2 {
		t.Fatalf("ParseCrawlerRanges(KYUU layout): %v", err)
	}
	invalid := map[string]string{
		"unknownbot.json": published,
		"bad-prefix.yaml": "ranges:\n  - crawler: GPTBot\n    prefixes: [not-a-prefix]\n",
		"unknown.yaml":    "ranges:\n  - crawler: NoSuchBot\n    prefixes: [192.0.2.0/24]\n",
		"empty.yaml":      "version: \"1\"\n",
	}
	for name, doc := range invalid {
		if _, err := ParseCrawlerRanges(name, []byte(doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := ParseCrawlerRanges("gptbot.json", make([]byte, maxCrawlerRangeFileBytes+1)); err == nil {
		t.Errorf("expected size cap error")
	}

	det := NewCadenceDetector(DetectorConfig{CrawlerRanges: ranges})
	base := time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC)
	gptbotUA := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	inRange := det.Observe(ProbeObservation{SourceIP: "192.0.2.10", Timestamp: base, Path: "/robots.txt", UserAgent: gptbotUA})
	if hasSignal(inRange, "crawler_ip_mismatch") || hasSignal(inRange, "crawler_ua_spoofed") {
		t.Fatalf("GPTBot from its published range flagged: %+v", inRange)
	}
	outOfRange := det.Observe(ProbeObservation{SourceIP: "203.0.113.10", Timestamp: base, Path: "/robots.txt", UserAgent: gptbotUA})
	if !hasSignal(outOfRange, "crawler_ip_mismatch") || !hasSignal(outOfRange, "crawler_ua_spoofed") {
		t.Fatalf("GPTBot outside its published range not flagged: %+v", outOfRange)
	}
	noRanges := det.Observe(ProbeObservation{SourceIP: "203.0.113.11", Timestamp: base, Path: "/robots.txt", UserAgent: rotatingCrawlerUAs[0]})
	if hasSignal(noRanges, "crawler_ip_mismatch") {
		t.Fatalf("crawler without loaded ranges flagged: %+v", noRanges)
	}
}

func TestDetectorConfigFromEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "searchbot.json"), []byte(`{"prefixes":[{"ipv4Prefix":"192.0.2.0/25"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "local.yml"), []byte("ranges:\n  - crawler: Applebot\n    prefixes: [198.51.100.0/24]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		EnvTarpitCrawlerRanges:     dir,
		EnvTarpitReplayMinNetworks: "12",
		EnvTarpitReplayWindow:      "2m",
	}
	cfg, err := DetectorConfigFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("DetectorConfigFromEnv: %v", err)
	}
	if cfg.ReplayMinNetworks != 12 || cfg.ReplayWindow != 2*time.Minute || cfg.CrawlerRanges.PrefixCount() != 2 {
		t.Fatalf("unexpected config: %+v (prefixes %d)", cfg, cfg.CrawlerRanges.PrefixCount())
	}
	if got := cfg.CrawlerRanges.Crawlers(); !reflect.DeepEqual(got, []string{"Applebot", "OAI-SearchBot"}) {
		t.Fatalf("unexpected crawlers %v", got)
	}

	empty, err := DetectorConfigFromEnv(func(string) string { return "" })
	if err != nil || empty.CrawlerRanges != nil || empty.ReplayMinNetworks != 0 {
		t.Fatalf("unset variables must keep defaults: %+v, %v", empty, err)
	}
	for k, v := range map[string]string{
		EnvTarpitCrawlerRanges:     filepath.Join(dir, "missing"),
		EnvTarpitReplayMinNetworks: "1",
		EnvTarpitReplayWindow:      "10h",
	} {
		if _, err := DetectorConfigFromEnv(func(key string) string {
			if key == k {
				return v
			}
			return ""
		}); err == nil {
			t.Errorf("%s=%s: expected error", k, v)
		}
	}
}

// Thousands of sources that come back slowly are all remembered, until together they fill the memory set aside for them.
func TestDetectorRemembersManySources(t *testing.T) {
	synctest.Test(t, testDetectorRemembersManySources)
}

func testDetectorRemembersManySources(t *testing.T) {
	start := time.Now()
	det := NewCadenceDetector(DetectorConfig{ProductionAccessLogMode: true, MaxTrackedRequests: 40_000})
	visit := func(source int, at time.Duration) DetectionAssessment {
		return det.Observe(ProbeObservation{
			SourceIP: fmt.Sprintf("10.%d.%d.1", source/250, source%250), Timestamp: start.Add(at),
			Method: "GET", Path: fmt.Sprintf("/old-%d-%d", source, at/time.Second), StatusCode: 404,
		})
	}
	const sources = 6000
	flagged := 0
	for round := range 6 {
		for i := range sources {
			if a := visit(i, time.Duration(round)*time.Minute+time.Duration(i)*time.Millisecond); round == 5 && a.ScannerScore > 0 {
				flagged++
			}
		}
	}
	if len(det.sources) != sources || flagged != sources || det.kept != 6*sources {
		t.Fatalf("%d sources with %d requests, %d flagged", len(det.sources), det.kept, flagged)
	}
	for i := range 20_000 {
		visit(sources+i%10_000, 10*time.Minute+time.Duration(i)*time.Millisecond)
	}
	if det.kept > 40_000 || det.sources["10.0.0.1"] != nil || det.sources["10.23.249.1"] == nil {
		t.Fatalf("%d requests of %d sources", det.kept, len(det.sources))
	}
	time.Sleep(5 * time.Hour)
	visit(1, 5*time.Hour)
	if len(det.sources) != 1 || det.kept != 1 || det.lru.Len() != 1 {
		t.Fatalf("hours later: %d requests of %d sources", det.kept, len(det.sources))
	}
}
