package tarpit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func isolatedMockInspector() SystemInspector {
	env := map[string]string{
		EnvTarpitIsolated:      "1",
		EnvTarpitDMZSubnet:     "198.19.254.0/29",
		EnvTarpitEgressBlocked: "1",
		"HOME":                 "/nonexistent",
	}
	return SystemInspector{
		GetUID:     func() int { return 65532 },
		GetEUID:    func() int { return 65532 },
		Getenv:     func(k string) string { return env[k] },
		PathExists: func(_ string) bool { return false },
		ReadMounts: func() ([]MountRecord, error) {
			return ParseProcMounts(strings.Join([]string{
				"overlay / overlay ro,relatime 0 0",
				"tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,size=16384k 0 0",
				"/dev/vda1 /var/lib/kyuu-tarpit ext4 rw,relatime 0 0",
			}, "\n")), nil
		},
		ReadNetIfaces: func() ([]NetworkInterfaceRecord, error) {
			return []NetworkInterfaceRecord{
				{Name: "lo", Loopback: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
				{Name: "eth0", Loopback: false, Prefixes: []netip.Prefix{netip.MustParsePrefix("198.19.254.2/29")}},
			}, nil
		},
		ReadRoutes: func() ([]RouteRecord, error) {
			// Linux /proc/net/route for 198.19.254.0/29 (C6 13 FE 00 -> little-endian hex 00FE13C6, mask 255.255.255.248 -> F8FFFFFF)
			procRoute := strings.Join([]string{
				"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
				"eth0\t00FE13C6\t00000000\t0001\t0\t0\t0\tF8FFFFFF\t0\t0\t0",
			}, "\n")
			return ParseProcNetRoute(procRoute), nil
		},
	}
}

func TestIsolationPreflightRefusesUnisolatedAndAcceptsHardenedContainer(t *testing.T) {
	// 1. Valid hardened isolated container passes preflight.
	rep, err := VerifyIsolation(IsolationOptions{Inspector: isolatedMockInspector()})
	if err != nil {
		t.Fatalf("expected hardened container inspector to pass VerifyIsolation, got: %v", err)
	}
	if !rep.Isolated || rep.DevTestBypassActive || rep.UID != 65532 {
		t.Fatalf("unexpected isolation report: %+v", rep)
	}

	// 2. Running as UID 0 (root) -> refused with ErrRunningAsRoot.
	rootInsp := isolatedMockInspector()
	rootInsp.GetUID = func() int { return 0 }
	if _, err := VerifyIsolation(IsolationOptions{Inspector: rootInsp}); !errors.Is(err, ErrRunningAsRoot) {
		t.Fatalf("expected ErrRunningAsRoot on UID 0, got: %v", err)
	}

	// 3. Running with EUID 0 (setuid root) -> refused with ErrRunningAsRoot.
	euidInsp := isolatedMockInspector()
	euidInsp.GetEUID = func() int { return 0 }
	if _, err := VerifyIsolation(IsolationOptions{Inspector: euidInsp}); !errors.Is(err, ErrRunningAsRoot) {
		t.Fatalf("expected ErrRunningAsRoot on EUID 0, got: %v", err)
	}

	// 4. /var/run/docker.sock present -> refused with ErrDockerSocketPresent.
	sockInsp := isolatedMockInspector()
	sockInsp.PathExists = func(p string) bool { return p == "/var/run/docker.sock" }
	if _, err := VerifyIsolation(IsolationOptions{Inspector: sockInsp}); !errors.Is(err, ErrDockerSocketPresent) {
		t.Fatalf("expected ErrDockerSocketPresent when /var/run/docker.sock exists, got: %v", err)
	}

	// 5. Missing KYUU_TARPIT_ISOLATED=1 -> refused with ErrMissingIsolationMarker.
	unmarkedInsp := isolatedMockInspector()
	unmarkedInsp.Getenv = func(_ string) string { return "" }
	if _, err := VerifyIsolation(IsolationOptions{Inspector: unmarkedInsp}); !errors.Is(err, ErrMissingIsolationMarker) {
		t.Fatalf("expected ErrMissingIsolationMarker when KYUU_TARPIT_ISOLATED unset, got: %v", err)
	}

	// 6. Sensitive host mount (/var/lib/docker or K8s SA token or host disk on /home) -> refused with ErrSensitiveMountPresent.
	mountInsp := isolatedMockInspector()
	mountInsp.ReadMounts = func() ([]MountRecord, error) {
		return ParseProcMounts("/dev/sda1 /home ext4 rw,relatime 0 0"), nil
	}
	if _, err := VerifyIsolation(IsolationOptions{Inspector: mountInsp}); !errors.Is(err, ErrSensitiveMountPresent) {
		t.Fatalf("expected ErrSensitiveMountPresent on host /home mount, got: %v", err)
	}

	k8sInsp := isolatedMockInspector()
	k8sInsp.PathExists = func(p string) bool { return p == "/var/run/secrets/kubernetes.io/serviceaccount/token" }
	if _, err := VerifyIsolation(IsolationOptions{Inspector: k8sInsp}); !errors.Is(err, ErrSensitiveMountPresent) {
		t.Fatalf("expected ErrSensitiveMountPresent on K8s ServiceAccount token, got: %v", err)
	}

	// 7. Non-isolated RFC1918 intranet interface / lateral route / tailscale0 -> refused with ErrLateralNetworkRoute.
	rfc1918Insp := isolatedMockInspector()
	rfc1918Insp.ReadRoutes = func() ([]RouteRecord, error) {
		// 10.0.0.0/8 route (0A 00 00 00 -> 0000000A, mask 255.0.0.0 -> 000000FF)
		return ParseProcNetRoute("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t0000000A\t01FE13C6\t0003\t0\t0\t0\t000000FF"), nil
	}
	if _, err := VerifyIsolation(IsolationOptions{Inspector: rfc1918Insp}); !errors.Is(err, ErrLateralNetworkRoute) {
		t.Fatalf("expected ErrLateralNetworkRoute on 10.0.0.0/8 lateral route, got: %v", err)
	}

	meshInsp := isolatedMockInspector()
	meshInsp.ReadNetIfaces = func() ([]NetworkInterfaceRecord, error) {
		return []NetworkInterfaceRecord{
			{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.19.254.2/29")}},
			{Name: "tailscale0", Prefixes: []netip.Prefix{netip.MustParsePrefix("100.101.102.103/32")}},
		}, nil
	}
	if _, err := VerifyIsolation(IsolationOptions{Inspector: meshInsp}); !errors.Is(err, ErrLateralNetworkRoute) {
		t.Fatalf("expected ErrLateralNetworkRoute when tailscale0 is visible, got: %v", err)
	}

	// 8. Engine refuses startup on unisolated host without --allow-unisolated-dev-test, and succeeds with the flag.
	if _, err := NewEngine(EngineConfig{Isolation: IsolationOptions{Inspector: unmarkedInsp}}); err == nil {
		t.Fatalf("expected NewEngine to refuse unisolated startup without --allow-unisolated-dev-test")
	}
	parsedFlags, err := ParseIsolationFlags([]string{"--" + FlagAllowUnisolatedDevTest})
	if err != nil || !parsedFlags.AllowUnisolatedDevTest {
		t.Fatalf("ParseIsolationFlags(--allow-unisolated-dev-test) failed: %+v, err=%v", parsedFlags, err)
	}
	eng, err := NewEngine(EngineConfig{Isolation: parsedFlags})
	if err != nil {
		t.Fatalf("expected NewEngine to start with --allow-unisolated-dev-test, got: %v", err)
	}
	if !eng.IsolationStatus().DevTestBypassActive {
		t.Fatalf("expected DevTestBypassActive=true")
	}
}

func TestDeployComposeAndReadmeHardening(t *testing.T) {
	composePath := filepath.Join("..", "..", "deploy", "tarpit", "docker-compose.isolated.yml")
	rawCompose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("read %s: %v", composePath, err)
	}
	if strings.Contains(string(rawCompose), "/var/run/docker.sock") {
		// Ensure docker.sock is never mounted in volumes (comments referencing zero docker.sock are fine; check parsed YAML below).
	}

	var parsed struct {
		Services map[string]struct {
			User        string            `yaml:"user"`
			ReadOnly    bool              `yaml:"read_only"`
			Privileged  bool              `yaml:"privileged"`
			CapDrop     []string          `yaml:"cap_drop"`
			SecurityOpt []string          `yaml:"security_opt"`
			Volumes     []string          `yaml:"volumes"`
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
		Networks map[string]struct {
			DriverOpts map[string]string `yaml:"driver_opts"`
			IPAM       struct {
				Config []struct {
					Subnet string `yaml:"subnet"`
				} `yaml:"config"`
			} `yaml:"ipam"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal(rawCompose, &parsed); err != nil {
		t.Fatalf("parse docker-compose.isolated.yml: %v", err)
	}
	svc, ok := parsed.Services["kyuu-tarpit"]
	if !ok {
		t.Fatalf("missing kyuu-tarpit service in docker-compose.isolated.yml")
	}
	if svc.User != "65532:65532" {
		t.Fatalf("expected non-root user 65532:65532, got %q", svc.User)
	}
	if !svc.ReadOnly || svc.Privileged {
		t.Fatalf("expected read_only=true and privileged=false, got read_only=%v privileged=%v", svc.ReadOnly, svc.Privileged)
	}
	if len(svc.CapDrop) != 1 || svc.CapDrop[0] != "ALL" {
		t.Fatalf("expected cap_drop: [ALL], got %v", svc.CapDrop)
	}
	hasNoNewPrivs := false
	for _, opt := range svc.SecurityOpt {
		if opt == "no-new-privileges:true" {
			hasNoNewPrivs = true
		}
	}
	if !hasNoNewPrivs {
		t.Fatalf("expected security_opt no-new-privileges:true, got %v", svc.SecurityOpt)
	}
	for _, vol := range svc.Volumes {
		if strings.Contains(vol, "docker.sock") || strings.HasPrefix(vol, "/:") || strings.HasPrefix(vol, "/home") || strings.HasPrefix(vol, "/root") {
			t.Fatalf("forbidden host mount in docker-compose.isolated.yml: %q", vol)
		}
	}
	if svc.Environment[EnvTarpitIsolated] != "1" {
		t.Fatalf("expected %s=1 in compose environment", EnvTarpitIsolated)
	}
	dmzNet, ok := parsed.Networks["tarpit_dmz"]
	if !ok || dmzNet.DriverOpts["com.docker.network.bridge.enable_icc"] != "false" {
		t.Fatalf("expected isolated tarpit_dmz bridge with enable_icc=false, got %+v", dmzNet)
	}

	readmePath := filepath.Join("..", "..", "deploy", "tarpit", "README.md")
	rawReadme, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("read %s: %v", readmePath, err)
	}
	if err := ui.ValidateCopy(string(rawReadme)); err != nil {
		t.Fatalf("deploy/tarpit/README.md violated copy rules: %v", err)
	}
}

func TestCadenceDetectorClassifiesBackgroundScannerAndExperimentalAgent(t *testing.T) {
	det := NewCadenceDetector(DetectorConfig{
		WindowDuration:     5 * time.Minute,
		MaxTrackedSources:  128,
		MaxEventsPerSource: 32,
	})
	base := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)

	// 1. Single opportunistic probe -> background_probe (Experimental: true).
	bg := det.Observe(ProbeObservation{
		SourceIP:  "198.51.100.1",
		Timestamp: base,
		Method:    http.MethodGet,
		Path:      "/robots.txt",
		UserAgent: "Mozilla/5.0",
	})
	if bg.Label != LabelBackgroundProbe || !bg.Experimental {
		t.Fatalf("expected background_probe (experimental=true), got %+v", bg)
	}

	// 2. Automated vulnerability scanner burst -> automated_scanner.
	var scanAssess DetectionAssessment
	for i, p := range []string{"/.env", "/wp-login.php", "/phpmyadmin", "/cgi-bin/test?id=' OR 1=1"} {
		scanAssess = det.Observe(ProbeObservation{
			SourceIP:       "198.51.100.2",
			Timestamp:      base.Add(time.Duration(i) * time.Second),
			Method:         http.MethodGet,
			Path:           p,
			UserAgent:      "Nuclei - Open-source project",
			HasFuzzPayload: strings.Contains(p, "OR 1=1"),
		})
	}
	if scanAssess.Label != LabelAutomatedScanner || !scanAssess.Experimental {
		t.Fatalf("expected automated_scanner, got %+v", scanAssess)
	}

	// 3. AI pentest agent sequential discovery chain: /.env -> /graphql -> /swagger.json -> /api/v1/users.
	var agentAssess DetectionAssessment
	chain := []struct {
		method string
		path   string
		intro  bool
	}{
		{http.MethodGet, "/.env", false},
		{http.MethodPost, "/graphql", true},
		{http.MethodGet, "/swagger.json", false},
		{http.MethodGet, "/api/v1/users", false},
	}
	for i, step := range chain {
		agentAssess = det.Observe(ProbeObservation{
			SourceIP:       "198.51.100.3",
			Timestamp:      base.Add(time.Duration(i*2) * time.Second),
			Method:         step.method,
			Path:           step.path,
			UserAgent:      "python-httpx/0.27.0",
			Accept:         "application/json",
			ContentType:    "application/json",
			IsGraphQLIntro: step.intro,
		})
		det.RecordResponseStatus("198.51.100.3", http.StatusOK)
	}
	if agentAssess.Label != LabelExperimentalAgentSuspected || !agentAssess.Experimental {
		t.Fatalf("expected experimental_agent_suspected for /.env -> /graphql -> /swagger.json -> /api/v1/users chain, got %+v", agentAssess)
	}

	// 4. Structured JSON error-recovery retry + decoy cursor traversal -> experimental_agent_suspected.
	det.Observe(ProbeObservation{
		SourceIP:    "198.51.100.4",
		Timestamp:   base,
		Method:      http.MethodPost,
		Path:        "/graphql",
		BodyKeys:    []string{"query"},
		ContentType: "application/json",
	})
	det.RecordResponseStatus("198.51.100.4", http.StatusBadRequest)

	retryAssess := det.Observe(ProbeObservation{
		SourceIP:       "198.51.100.4",
		Timestamp:      base.Add(3 * time.Second),
		Method:         http.MethodPost,
		Path:           "/graphql",
		BodyKeys:       []string{"query", "variables"},
		ContentType:    "application/json",
		FollowedCursor: true,
	})
	if retryAssess.Label != LabelExperimentalAgentSuspected {
		t.Fatalf("expected experimental_agent_suspected on JSON error-recovery retry + cursor traversal, got %+v", retryAssess)
	}
}

type mockCountingLLM struct {
	calls        atomic.Int64
	promptTok    int
	compTok      int
	responseJSON string
}

func (m *mockCountingLLM) Provider() string { return "mock" }
func (m *mockCountingLLM) Model() string    { return "mock-tarpit-mini" }
func (m *mockCountingLLM) Complete(_ context.Context, _ llm.CompletionRequest) (llm.CompletionResponse, error) {
	m.calls.Add(1)
	body := m.responseJSON
	if body == "" {
		body = `{"status_code":422,"error_code":"SHARD_TOKEN_REQUIRED","message":"Supply active shard_token parameter from /swagger.json.","required_param":"shard_token"}`
	}
	return llm.CompletionResponse{
		Content:          body,
		PromptTokens:     m.promptTok,
		CompletionTokens: m.compTok,
		Model:            "mock-tarpit-mini",
	}, nil
}

func TestHardDailyTokenBudgetPerIPRateLimitCacheAndStaticFallback(t *testing.T) {
	now := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)
	mockLLM := &mockCountingLLM{
		promptTok: 200,
		compTok:   150, // 350 tokens per actual LLM call
	}

	eng, err := NewEngine(EngineConfig{
		Isolation:          IsolationOptions{AllowUnisolatedDevTest: true},
		Seed:               "budget-test-seed",
		EnableDynamicLLM:   true,
		LLMClient:          mockLLM,
		DailyTokenCap:      1100, // At most 2-3 LLM calls globally for the entire UTC day
		PerIPMaxLLMCalls:   2,    // At most 2 LLM calls per source IP in window
		PerIPDailyTokenCap: 1000,
		CacheCapacity:      64,
		Clock:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	sendProbe := func(srcIP, method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://tarpit.local"+target, strings.NewReader(body))
		req.RemoteAddr = net.JoinHostPort(srcIP, "54321")
		req.Header.Set("Accept", "application/json")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		eng.ServeHTTP(rec, req)
		return rec
	}

	site := &eng.templates.site

	// 1. Built-in static & procedural lures (/.env, /swagger.json, /graphql, infinite pagination, MFA loop) cost ZERO tokens.
	recEnv := sendProbe("203.0.113.10", http.MethodGet, "/.env", "")
	if recEnv.Code != http.StatusOK || !strings.Contains(recEnv.Body.String(), site.primary.route+"?"+site.cursorParam+"=") {
		t.Fatalf("unexpected /.env lure: %d %s", recEnv.Code, recEnv.Body.String())
	}

	// Walk 6 chained infinite pagination cursors -> 0 LLM calls.
	cursor := ""
	seenCursors := make(map[string]bool)
	for hop := 0; hop < 6; hop++ {
		path := site.primary.route
		if cursor != "" {
			path += "?" + site.cursorParam + "=" + cursor
		}
		recPage := sendProbe("203.0.113.10", http.MethodGet, path, "")
		if recPage.Code != http.StatusOK {
			t.Fatalf("pagination hop %d failed: %d", hop, recPage.Code)
		}
		next, depth := eng.templates.findCursor(nil, recPage.Body.String())
		if depth != hop+1 || seenCursors[next] {
			t.Fatalf("expected a new cursor for depth %d at hop %d, got %q (depth %d)", hop+1, hop, next, depth)
		}
		seenCursors[next] = true
		cursor = next
	}

	// Admin MFA endless loop -> 0 LLM calls.
	recSession := sendProbe("203.0.113.10", http.MethodPost, site.sessionRoute, `{"username":"admin","password":"pw"}`)
	challenge, step := eng.templates.findChallenge(nil, recSession.Body.String())
	if recSession.Code != http.StatusUnauthorized || step != 1 {
		t.Fatalf("unexpected MFA session challenge: %d %s", recSession.Code, recSession.Body.String())
	}
	recMFA := sendProbe("203.0.113.10", http.MethodPost, site.verifyRoute, `{"code":"123456","`+site.challengeKey+`":"`+challenge+`"}`)
	if _, step := eng.templates.findChallenge(nil, recMFA.Body.String()); recMFA.Code != http.StatusUnauthorized || step != 2 {
		t.Fatalf("unexpected MFA drift loop response: %d %s", recMFA.Code, recMFA.Body.String())
	}

	if mockLLM.calls.Load() != 0 {
		t.Fatalf("expected 0 LLM calls for built-in static/procedural templates, got %d", mockLLM.calls.Load())
	}

	// Made-up paths never reach the LLM; plausible routes of this deployment without a template do.
	if rec := sendProbe("203.0.113.10", http.MethodGet, "/api/v3/zzz-nonexistent", ""); rec.Code != http.StatusNotFound || mockLLM.calls.Load() != 0 {
		t.Fatalf("made-up path: status %d, %d LLM calls", rec.Code, mockLLM.calls.Load())
	}
	novel := unmappedRoutes(eng.templates, 43)

	// 2. Novel route #1 -> calls LLM once, then repeat probe hits bounded LRU cache (0 extra LLM calls).
	recNovel1 := sendProbe("203.0.113.11", http.MethodGet, novel[0], "")
	if recNovel1.Code != http.StatusUnprocessableEntity || !strings.Contains(recNovel1.Body.String(), "SHARD_TOKEN_REQUIRED") {
		t.Fatalf("expected dynamic LLM lure on novel route #1, got %d %s", recNovel1.Code, recNovel1.Body.String())
	}
	if mockLLM.calls.Load() != 1 {
		t.Fatalf("expected 1 LLM call after first novel route, got %d", mockLLM.calls.Load())
	}

	recCached := sendProbe("203.0.113.99", http.MethodGet, novel[0], "")
	if recCached.Code != http.StatusUnprocessableEntity || mockLLM.calls.Load() != 1 {
		t.Fatalf("expected LRU cache hit with 0 extra LLM calls, calls=%d", mockLLM.calls.Load())
	}

	// 3. Per-IP rate limit: 203.0.113.11 makes 2nd novel call (hits IP cap of 2), then 3rd novel call falls back to static template!
	_ = sendProbe("203.0.113.11", http.MethodGet, novel[1], "")
	if mockLLM.calls.Load() != 2 {
		t.Fatalf("expected 2 LLM calls after second novel route from IP .11, got %d", mockLLM.calls.Load())
	}
	recIPRateFallback := sendProbe("203.0.113.11", http.MethodGet, novel[2], "")
	if want := eng.templates.RenderFallbackLure(http.MethodGet, novel[2], nil); recIPRateFallback.Code != want.StatusCode || recIPRateFallback.Body.String() != want.Body {
		t.Fatalf("expected deterministic fallback template when per-IP limit reached, got %d %s", recIPRateFallback.Code, recIPRateFallback.Body.String())
	}
	if mockLLM.calls.Load() != 2 {
		t.Fatalf("expected per-IP rate limiter to block 3rd LLM call, got %d", mockLLM.calls.Load())
	}

	// 4. Distributed botnet flood (40 concurrent novel routes from 40 distinct source IPs) against remaining DailyTokenCap.
	// Remaining budget (1100 - 700 = 400 tokens) cannot accommodate more than 1 call (or 0 if estimated > 400),
	// and EVERY over-budget request must seamlessly return a valid deterministic template without exceeding DailyTokenCap!
	var wg sync.WaitGroup
	for idx := 0; idx < 40; idx++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", n+10)
			route := novel[3+n]
			rec := sendProbe(ip, http.MethodGet, route, "")
			if rec.Code < 400 || rec.Code >= 500 || rec.Code == http.StatusNotFound {
				t.Errorf("concurrent probe %d unexpected status %d", n, rec.Code)
			}
		}(idx)
	}
	wg.Wait()

	stats := eng.Stats()
	if stats.DailyTokensUsed > stats.DailyTokenCap {
		t.Fatalf("DailyTokensUsed (%d) exceeded hard DailyTokenCap (%d)", stats.DailyTokensUsed, stats.DailyTokenCap)
	}
	if stats.BudgetFallbacks < 35 {
		t.Fatalf("expected majority of distributed flood to trigger instant budget fallback, got %+v", stats)
	}
	if stats.CacheHits < 1 || stats.RateLimitFallbacks < 1 {
		t.Fatalf("expected cache hits and per-IP rate-limit fallbacks recorded, got %+v", stats)
	}
}

func TestStrictlyPassiveZeroOutboundSecretHashingAnd90DayRetention(t *testing.T) {
	// Guard net/http DefaultTransport with a failing dialer to prove zero outbound connections occur during request handling.
	origTransport := http.DefaultTransport
	var outboundDials atomic.Int64
	http.DefaultTransport = &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			outboundDials.Add(1)
			return nil, fmt.Errorf("prohibited outbound connection attempt to %s://%s", network, addr)
		},
	}
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	currentClock := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentClock
	}
	setNow := func(next time.Time) {
		clockMu.Lock()
		currentClock = next
		clockMu.Unlock()
	}

	sqlStore, err := OpenSQLiteTelemetryStore(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLiteTelemetryStore: %v", err)
	}
	t.Cleanup(func() { _ = sqlStore.Close() })

	eng, err := NewEngine(EngineConfig{
		Isolation:        IsolationOptions{AllowUnisolatedDevTest: true},
		EnableDynamicLLM: false,
		MinJitterDelay:   1 * time.Millisecond,
		MaxJitterDelay:   3 * time.Millisecond,
		TelemetrySink:    sqlStore,
		Clock:            getNow,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	rawBearer := "sk-live-SuperSecretAttackerOrLeakedToken123456"
	rawAPIKey := "AKIAIOSFODNN7EXAMPLE"
	rawCookie := "session_id=PlaintextCookieSecret999"
	rawQuerySecret := "QueryTokenValue777"
	rawBodyPassword := "MyPlaintextAdminPassword888"

	bodyJSON := fmt.Sprintf(`{"username":"admin","password":%q,"note":"line1\nline2<<<inject>>>"}`, rawBodyPassword)
	req := httptest.NewRequest(http.MethodPost, "http://tarpit.local/admin/auth/session?api_key="+rawQuerySecret+"&format=json", strings.NewReader(bodyJSON))
	req.RemoteAddr = "203.0.113.55:41234"
	// Attempt X-Forwarded-For spoofing (must be ignored when TrustProxyHeaders is false).
	req.Header.Set("X-Forwarded-For", "1.1.1.1")
	req.Header.Set("Authorization", "Bearer "+rawBearer)
	req.Header.Set("X-API-Key", rawAPIKey)
	req.Header.Set("Cookie", rawCookie)
	req.Header.Set("User-Agent", "custom-agent/1.0\r\nInjected-Header: bad")
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	eng.ServeHTTP(rec, req)

	if outboundDials.Load() != 0 {
		t.Fatalf("violation: tarpit attempted %d outbound network dials", outboundDials.Load())
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("tarpit must never emit external Location redirects, got %q", loc)
	}

	records := eng.RecentTelemetry()
	if len(records) != 1 {
		t.Fatalf("expected 1 telemetry record, got %d", len(records))
	}
	tr := records[0]

	// Verify X-Forwarded-For spoofing was ignored.
	if tr.SourceIP != "203.0.113.55" {
		t.Fatalf("expected actual RemoteAddr 203.0.113.55, got %q", tr.SourceIP)
	}

	// Verify 90-day default retention window.
	wantExpiry := getNow().Add(time.Duration(core.DefaultRetentionDays) * 24 * time.Hour)
	if !tr.ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("expected 90-day expiry %v, got %v", wantExpiry, tr.ExpiresAt)
	}

	// Serialize entire telemetry record and verify ZERO raw secrets or raw unescaped newlines appear.
	serialized, err := json.Marshal(tr)
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	rawTelemetryJSON := string(serialized)
	for _, secret := range []string{rawBearer, rawAPIKey, "PlaintextCookieSecret999", rawQuerySecret, rawBodyPassword} {
		if strings.Contains(rawTelemetryJSON, secret) {
			t.Fatalf("telemetry leaked plaintext secret %q:\n%s", secret, rawTelemetryJSON)
		}
	}
	if !strings.HasPrefix(tr.Headers["Authorization"], "Bearer sha256:") {
		t.Fatalf("expected hashed Bearer token in Authorization header, got %q", tr.Headers["Authorization"])
	}
	if !strings.HasPrefix(tr.Headers["X-Api-Key"], "sha256:") && !strings.HasPrefix(tr.Headers["X-API-Key"], "sha256:") {
		t.Fatalf("expected hashed X-API-Key header, got %+v", tr.Headers)
	}
	if !strings.Contains(tr.QuerySummary, "api_key=sha256:") {
		t.Fatalf("expected hashed api_key in QuerySummary, got %q", tr.QuerySummary)
	}
	if !strings.Contains(tr.BodySummary, "sha256:") {
		t.Fatalf("expected hashed password in BodySummary, got %q", tr.BodySummary)
	}

	// Verify SQLite sink stored the row and prunes it after 90 days.
	cntBefore, err := sqlStore.Count(context.Background())
	if err != nil || cntBefore != 1 {
		t.Fatalf("expected 1 row in SQLiteTelemetryStore before 90d expiry, got %d (err=%v)", cntBefore, err)
	}

	future := getNow().Add(91 * 24 * time.Hour)
	setNow(future)
	deleted, err := eng.PruneExpiredTelemetry(context.Background(), future)
	if err != nil {
		t.Fatalf("PruneExpiredTelemetry: %v", err)
	}
	if deleted < 2 { // 1 from memory + 1 from SQLite sink
		t.Fatalf("expected >=2 expired records pruned across memory and SQLite, got %d", deleted)
	}
	if len(eng.RecentTelemetry()) != 0 {
		t.Fatalf("expected 0 in-memory telemetry records after 90d retention prune")
	}
	cntAfter, err := sqlStore.Count(context.Background())
	if err != nil || cntAfter != 0 {
		t.Fatalf("expected 0 SQLite telemetry rows after 90d retention prune, got %d (err=%v)", cntAfter, err)
	}
}
