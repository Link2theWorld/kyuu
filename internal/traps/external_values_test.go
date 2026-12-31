package traps

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

const testExternalToken = "ext_0123456789abcdef01234567"

func TestSourceNetwork_IPv4Slash24AndIPv6Slash48(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":               "203.0.113.0/24",
		"203.0.113.7:4444":          "203.0.113.0/24",
		" 198.51.100.200 ":          "198.51.100.0/24",
		"::ffff:192.0.2.9":          "192.0.2.0/24",
		"2001:db8:1:2::5":           "2001:db8:1::/48",
		"[2001:db8:abcd:12::1]:443": "2001:db8:abcd::/48",
		"not-an-ip":                 "",
		"Unknown":                   "",
		"":                          "",
	} {
		if got := SourceNetwork(in); got != want {
			t.Errorf("SourceNetwork(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPerSourceValues_DeterministicPerSaltAndNetwork(t *testing.T) {
	salt := perSourceSalt(testValuesHMAC, testExternalToken)
	otherTrap := perSourceSalt(testValuesHMAC, "ext_fedcba9876543210fedcba98")
	otherSecret := perSourceSalt([]byte("kyuu-test-values-hmac-secret-0002"), testExternalToken)
	if perSourceSalt(nil, testExternalToken) != nil {
		t.Fatal("per-source salt must be empty without an HMAC secret")
	}

	networks := []string{"203.0.113.0/24", "198.51.100.0/24", "2001:db8:1::/48"}
	for _, kind := range []string{ValueKindOpenAI, ValueKindLLMGateway, ValueKindPostgres, ValueKindSMTP, valueKindBackup, valueKindArchiveKey} {
		seen := make(map[string]string)
		for _, network := range networks {
			value, password := externalValue(salt, kind, network)
			again, againPassword := externalValue(salt, kind, network)
			if value == "" || value != again || password != againPassword {
				t.Fatalf("%s value for %s is not deterministic", kind, network)
			}
			if prev, dup := seen[value]; dup {
				t.Fatalf("%s value repeated for %s and %s", kind, prev, network)
			}
			seen[value] = network
			if v, _ := externalValue(otherTrap, kind, network); v == value {
				t.Errorf("%s value is shared across traps", kind)
			}
			if v, _ := externalValue(otherSecret, kind, network); v == value {
				t.Errorf("%s value is shared across HMAC secrets", kind)
			}
			gotKind, tag, ok := splitDecoyValue(value)
			if !ok || gotKind != kind || !tagIsExternal(tag) {
				t.Errorf("splitDecoyValue(%q) = %q %q %v, want external %s tag", value, gotKind, tag, ok, kind)
			}
			if tokenIDExtractRe.MatchString(value) {
				t.Errorf("%s value looks like a trap token ID: %q", kind, value)
			}
			if (kind == ValueKindPostgres || kind == ValueKindSMTP) && len(password) != 24 {
				t.Errorf("%s password length = %d", kind, len(password))
			}
		}
	}
	if a, b := externalValueSet(salt, networks[0], true), externalValueSet(salt, networks[0], true); !reflect.DeepEqual(a, b) {
		t.Fatal("externalValueSet is not deterministic")
	}
	if vs := externalValueSet(salt, networks[0], false); vs.PostgresUser != "" || vs.SMTPUser != "" {
		t.Fatal("login values must not be served without a listener host")
	}

	// Pinned derivation: values already served must keep matching after an upgrade.
	if got, _ := externalValue(salt, ValueKindOpenAI, "203.0.113.0/24"); sha256HexString(got) != pinnedOpenAIValueSHA256 {
		t.Fatalf("per-source derivation changed: got %q", got)
	}
}

func TestPerSourceValues_NeverCollideWithInternalValues(t *testing.T) {
	for i := 0; i < 4096; i++ {
		tag, err := randomInternalTag()
		if err != nil {
			t.Fatal(err)
		}
		if len(tag) != valueTagHexLen || tagIsExternal(tag) {
			t.Fatalf("internal tag %q is in the external range", tag)
		}
	}
	salt := perSourceSalt(testValuesHMAC, testExternalToken)
	kinds := []string{ValueKindOpenAI, ValueKindLLMGateway, ValueKindPostgres, ValueKindSMTP}
	for i := 0; i < 256; i++ {
		internal, err := newInternalValueSet(kinds)
		if err != nil {
			t.Fatal(err)
		}
		external := externalValueSet(salt, fmt.Sprintf("2001:db8:%x::/48", i), true)
		for _, pair := range [][2]string{
			{internal.OpenAIKey, external.OpenAIKey},
			{internal.GatewayKey, external.GatewayKey},
			{internal.PostgresUser, external.PostgresUser},
			{internal.SMTPUser, external.SMTPUser},
		} {
			_, internalTag, ok1 := splitDecoyValue(pair[0])
			_, externalTag, ok2 := splitDecoyValue(pair[1])
			if !ok1 || !ok2 || tagIsExternal(internalTag) || !tagIsExternal(externalTag) || pair[0] == pair[1] {
				t.Fatalf("tag ranges overlap: internal %q external %q", pair[0], pair[1])
			}
			if tokenIDExtractRe.MatchString(pair[0]) || tokenIDExtractRe.MatchString(pair[1]) {
				t.Fatalf("decoy value looks like a trap token ID")
			}
		}
	}
}

type perSourceFixture struct {
	t        *testing.T
	st       *store.Store
	clock    *testClock
	notif    *captureNotifier
	rec      *Receiver
	srv      *httptest.Server
	trap     core.IssuedTrap
	routeKey string
	salt     []byte
}

func newPerSourceFixture(t *testing.T, withListener bool) *perSourceFixture {
	t.Helper()
	d := DecoyDefaults{PerSourceValues: true}
	if withListener {
		d.ListenerHost = testListenerHost
	}
	return newPerSourceFixtureWith(t, d)
}

func newPerSourceFixtureWith(t *testing.T, d DecoyDefaults) *perSourceFixture {
	t.Helper()
	f := &perSourceFixture{
		t:     t,
		st:    openTestStore(t),
		clock: &testClock{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)},
		notif: &captureNotifier{},
	}
	rec, err := NewReceiver(ReceiverConfig{
		Store:                 f.st,
		Notifiers:             []core.Notifier{f.notif},
		HMACSecret:            testValuesHMAC,
		TrustForwardedHeaders: true,
		Now:                   f.clock.Now,
	})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	f.notif.wait = rec.Wait
	f.rec = rec
	f.srv = httptest.NewServer(rec)
	t.Cleanup(f.srv.Close)

	defaults, err := d.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams: %v", err)
	}
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Store:         f.st,
		Specs:         []core.TrapSpec{{PluginID: PluginIDProxyRoute, Host: "edge-01", CallbackURL: f.srv.URL}},
		DefaultParams: defaults,
		Now:           f.clock.Now(),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	f.trap = bundle.Traps[0]
	f.routeKey = snippetRouteKey(t, bundle)
	f.salt = perSourceSalt(testValuesHMAC, f.trap.TokenID)
	return f
}

// read sends a route read the way the generated proxy snippet forwards it.
func (f *perSourceFixture) read(route, clientIP, routeKey string) (int, string) {
	f.t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.srv.URL+"/canary/external/"+f.trap.TokenID, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("X-Kyuu-Decoy-Route", route)
	req.Header.Set(routeClientIPHeader, clientIP)
	req.Header.Set("X-Forwarded-For", clientIP)
	req.Header.Set("User-Agent", "scanner.test/1.0")
	if routeKey != "" {
		req.Header.Set(routeKeyHeader, routeKey)
	}
	return f.do(req)
}

func (f *perSourceFixture) do(req *http.Request) (int, string) {
	f.t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (f *perSourceFixture) events(kind core.TrapEventKind) []core.TrapTriggerEvent {
	f.t.Helper()
	evs, err := f.st.ListTrapEvents(context.Background(), store.TrapEventFilter{TrapID: f.trap.ID, Kind: kind})
	if err != nil {
		f.t.Fatal(err)
	}
	return evs
}

func TestPerSourceRoutes_ServeOnlyWithRouteKey_DeterministicPerNetwork(t *testing.T) {
	f := newPerSourceFixture(t, true)

	// Without the route key, or with a wrong one, nothing is served and the client IP header is not trusted.
	for _, key := range []string{"", strings.Repeat("0", 32)} {
		if code, body := f.read("/.env", "203.0.113.7", key); code != http.StatusNotFound || strings.Contains(body, "OPENAI_API_KEY") {
			t.Fatalf("unkeyed read served values: %d %q", code, body)
		}
	}

	code, body := f.read("/.env", "203.0.113.7", f.routeKey)
	if code != http.StatusOK {
		t.Fatalf("keyed read = %d %q", code, body)
	}
	const network = "203.0.113.0/24"
	wantKey, _ := externalValue(f.salt, ValueKindOpenAI, network)
	wantGateway, _ := externalValue(f.salt, ValueKindLLMGateway, network)
	wantPGUser, wantPGPass := externalValue(f.salt, ValueKindPostgres, network)
	wantSMTPUser, wantSMTPPass := externalValue(f.salt, ValueKindSMTP, network)
	if got := envValue(t, body, "\n", "OPENAI_API_KEY"); got != wantKey {
		t.Errorf("OPENAI_API_KEY = %q, want %q", got, wantKey)
	}
	if got := envValue(t, body, "\n", "OPENAI_BASE_URL"); got != f.trap.CallbackURL+"/v1" {
		t.Errorf("OPENAI_BASE_URL = %q", got)
	}
	if got := envValue(t, body, "\n", "LITELLM_MASTER_KEY"); got != wantGateway {
		t.Errorf("LITELLM_MASTER_KEY = %q", got)
	}
	user, pass, hostPort, _ := parseDatabaseURL(t, envValue(t, body, "\n", "DATABASE_URL"))
	if user != wantPGUser || pass != wantPGPass || hostPort != testListenerHost+":5432" {
		t.Errorf("DATABASE_URL = %s:%s@%s", user, pass, hostPort)
	}
	if envValue(t, body, "\n", "SMTP_USER") != wantSMTPUser || envValue(t, body, "\n", "SMTP_PASS") != wantSMTPPass {
		t.Error("SMTP values do not match the reader network")
	}

	// Same network, same values; another network, other values.
	if _, again := f.read("/.env", "203.0.113.99", f.routeKey); again != body {
		t.Error("same /24 received different values")
	}
	if _, other := f.read("/.env", "198.51.100.7", f.routeKey); envValue(t, other, "\n", "OPENAI_API_KEY") == wantKey {
		t.Error("different /24 received the same key")
	}

	// Each default route serves its own format, from the same per-network value set.
	const v6Reader, v6Network = "2001:db8:5::7", "2001:db8:5::/48"
	v6Key, _ := externalValue(f.salt, ValueKindOpenAI, v6Network)
	v6Gateway, _ := externalValue(f.salt, ValueKindLLMGateway, v6Network)
	v6PGUser, _ := externalValue(f.salt, ValueKindPostgres, v6Network)
	v6Backup, _ := externalValue(f.salt, valueKindBackup, v6Network)
	if _, environ := f.read("/proc/self/environ", v6Reader, f.routeKey); envValue(t, environ, "\x00", "OPENAI_API_KEY") != v6Key {
		t.Errorf("environ route did not serve the per-network key: %q", environ)
	}
	if _, aws := f.read("/.aws/credentials", v6Reader, f.routeKey); !strings.Contains(aws, "[default]\naws_access_key_id = AKIA") {
		t.Errorf("credentials route = %q", aws)
	}
	if _, cfg := f.read("/config.yaml", v6Reader, f.routeKey); !strings.Contains(cfg, "master_key: "+v6Gateway) || !strings.Contains(cfg, "api_key: "+v6Key) || !strings.Contains(cfg, "database_url: postgres://"+v6PGUser+":") {
		t.Errorf("gateway config route = %q", cfg)
	}
	if _, index := f.read("/backup/", v6Reader, f.routeKey); !strings.Contains(index, "<title>Index of /backup/</title>") || !strings.Contains(index, "X-Amz-Signature="+v6Backup) {
		t.Errorf("backup index route = %q", index)
	}
	if code, _ := f.read("/wp-login.php", v6Reader, f.routeKey); code != http.StatusNotFound {
		t.Errorf("route outside the trap was served: %d", code)
	}

	// Reads stay recon; nothing alerts.
	if n := len(f.notif.list()); n != 0 {
		t.Fatalf("route reads sent %d notifications", n)
	}
	served := 0
	for _, ev := range f.events(core.TrapEventRecon) {
		if ev.Headers[intelServed] != "" {
			served++
			if ev.SourceIP == "127.0.0.1" {
				t.Errorf("served read recorded the proxy address instead of the reader")
			}
		}
		for k := range ev.Headers {
			if strings.EqualFold(k, routeKeyHeader) {
				t.Errorf("route key header stored on event")
			}
		}
	}
	if served != 6 { // the one that came twice counts once
		t.Errorf("served reads = %d, want 6", served)
	}
}

func TestPerSourceRoutes_LaterUseIsExternalValueUsedNotIntrusion(t *testing.T) {
	ctx := context.Background()
	f := newPerSourceFixture(t, true)

	if code, _ := f.read("/.env", "203.0.113.7", f.routeKey); code != http.StatusOK {
		t.Fatalf("read = %d", code)
	}
	f.clock.Advance(time.Second)
	_, body := f.read("/.env", "203.0.113.99", f.routeKey)
	readAt := f.clock.Now()
	readerKey := envValue(t, body, "\n", "OPENAI_API_KEY")
	_, index := f.read("/backup/", "2001:db8:5::7", f.routeKey)
	f.clock.Advance(82 * time.Second)

	// The key read by 203.0.113.0/24 is used from 192.0.2.0/24 through the served base URL.
	use := func(ip, key string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, f.trap.CallbackURL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o"}`))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Kyuu.Read_network", "198.51.100.0/24") // client-sent intel headers are ignored
		req.Header.Set("User-Agent", "OpenAI/Python 1.0")
		return f.do(req)
	}
	if code, resp := use("192.0.2.44", readerKey); code != http.StatusUnauthorized || !strings.Contains(resp, "invalid_token") {
		t.Fatalf("value use = %d %q", code, resp)
	}

	uses := f.events(core.TrapEventExternalValueUsed)
	if len(uses) != 1 {
		t.Fatalf("external_value_used events = %d, want 1", len(uses))
	}
	ev := uses[0]
	if ev.Tier != core.TrapTierExternal || ev.RoutePath != "/.env" || ev.SourceIP != "192.0.2.44" {
		t.Fatalf("value use event = %+v", ev)
	}
	wantHeaders := map[string]string{
		intelValueKind:   ValueKindOpenAI,
		intelReadNetwork: "203.0.113.0/24",
		intelReadIP:      "203.0.113.99",
		intelReadAt:      readAt.Format(time.RFC3339Nano),
		intelUseNetwork:  "192.0.2.0/24",
	}
	for k, want := range wantHeaders {
		if ev.Headers[k] != want {
			t.Errorf("headers[%s] = %q, want %q", k, ev.Headers[k], want)
		}
	}
	for k, v := range ev.Headers {
		if strings.EqualFold(k, intelReadNetwork) && v != "203.0.113.0/24" {
			t.Errorf("client-sent %s survived: %q", k, v)
		}
	}
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), readerKey) {
		t.Error("presented key stored in full")
	}
	if n := len(f.notif.list()); n != 0 || len(f.rec.ActiveIntrusions()) != 0 {
		t.Fatalf("external value use raised %d notifications", n)
	}

	// A value derived for a network that was never served does not match.
	unserved, _ := externalValue(f.salt, ValueKindOpenAI, "192.0.2.0/24")
	if code, _ := use("192.0.2.45", unserved); code != http.StatusNotFound {
		t.Errorf("unserved value use = %d, want 404", code)
	}
	if n := len(f.events(core.TrapEventExternalValueUsed)); n != 1 {
		t.Errorf("unserved value recorded as use (%d events)", n)
	}
	f.clock.Advance(time.Second)

	// The backup link (decoy depth 1) answers like an expired signed URL and is recorded as a use.
	m := regexp.MustCompile(`href="([^"]*db-full\.sql\.gz[^"]*)"`).FindStringSubmatch(index)
	if m == nil {
		t.Fatalf("no backup link in index: %q", index)
	}
	req, _ := http.NewRequest(http.MethodGet, html.UnescapeString(m[1]), nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.50")
	if code, resp := f.do(req); code != http.StatusForbidden || !strings.Contains(resp, "<Code>AccessDenied</Code>") {
		t.Fatalf("backup link = %d %q", code, resp)
	}

	// The same key used again from a second network, 14 hours later.
	f.clock.Advance(14*time.Hour + 5*time.Minute)
	if code, _ := use("198.51.100.77", readerKey); code != http.StatusUnauthorized {
		t.Fatalf("second use = %d", code)
	}

	digest, err := BuildReconDigest(ctx, f.st, f.clock.Now())
	if err != nil {
		t.Fatalf("BuildReconDigest: %v", err)
	}
	if len(digest.ValueUses) != 3 {
		t.Fatalf("digest value uses = %+v", digest.ValueUses)
	}
	latest, backup, first := digest.ValueUses[0], digest.ValueUses[1], digest.ValueUses[2]
	if latest.ValueKind != ValueKindOpenAI || latest.UseNetwork != "198.51.100.0/24" || latest.UseNetworks != 2 || latest.SameNetwork {
		t.Errorf("latest use = %+v", latest)
	}
	if first.Route != "/.env" || first.ReadNetwork != "203.0.113.0/24" || first.UseNetwork != "192.0.2.0/24" || !first.ReadAt.Equal(readAt) || first.UsedAt.Sub(first.ReadAt) != 82*time.Second {
		t.Errorf("first use = %+v", first)
	}
	if backup.ValueKind != valueKindBackup || backup.Depth != 1 || first.Depth != 0 || backup.Route != "/backup/" || backup.ReadNetwork != "2001:db8:5::/48" || backup.UseNetwork != "203.0.113.0/24" || backup.UseNetworks != 1 {
		t.Errorf("backup use = %+v", backup)
	}
	// Uses are intel rows, never counted as recon hits: 3 route reads plus the unmatched request.
	if digest.TotalHits != 4 {
		t.Errorf("TotalHits = %d, want 4", digest.TotalHits)
	}
}

func TestPerSourceRoutes_ModeAndSecretRequirements(t *testing.T) {
	f := newPerSourceFixture(t, false)
	_, body := f.read("/.env", "203.0.113.7", f.routeKey)
	if strings.Contains(body, "DATABASE_URL") || strings.Contains(body, "SMTP_USER") || !strings.Contains(body, "OPENAI_API_KEY=") {
		t.Errorf("without a listener host only LLM values are served: %q", body)
	}

	// Without an HMAC secret the receiver cannot derive values and serves nothing.
	noSecret, err := NewReceiver(ReceiverConfig{Store: f.st, TrustForwardedHeaders: true, Now: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(noSecret)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/canary/external/"+f.trap.TokenID, nil)
	req.Header.Set("X-Kyuu-Decoy-Route", "/.env")
	req.Header.Set(routeClientIPHeader, "203.0.113.7")
	req.Header.Set(routeKeyHeader, f.routeKey)
	if code, body := f.do(req); code != http.StatusNotFound || strings.Contains(body, "OPENAI_API_KEY") {
		t.Errorf("receiver without secret served values: %d", code)
	}
}

func TestInternalLLMKeyUse_IntrusionBriefCountsNetworksAndFirstUse(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clock := &testClock{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	notif := &captureNotifier{}
	rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{notif}, HMACSecret: testValuesHMAC, TrustForwardedHeaders: true, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	notif.wait = rec.Wait
	srv := httptest.NewServer(rec)
	defer srv.Close()

	bundle, err := PlanBundle(ctx, PlanOptions{
		Store: st,
		Specs: []core.TrapSpec{{
			PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: srv.URL,
			Params: map[string]string{paramValueKinds: "openai,llm_gateway"},
		}},
		Now: clock.Now(),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	trap := bundle.Traps[0]
	content := bundle.Files[0].Content
	key := envValue(t, content, "\n", "OPENAI_API_KEY")
	baseURL := envValue(t, content, "\n", "OPENAI_BASE_URL")
	gatewayKey := envValue(t, content, "\n", "LITELLM_MASTER_KEY")

	use := func(ip, header, value, path string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(`{"model":"gpt-4o"}`))
		req.Header.Set(header, value)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("decoy key use = %d", resp.StatusCode)
		}
	}
	use("203.0.113.7", "Authorization", "Bearer "+key, "/chat/completions")
	clock.Advance(14*time.Hour + 5*time.Minute)
	use("198.51.100.9", "Authorization", "Bearer "+key, "/chat/completions")
	clock.Advance(time.Minute)
	use("198.51.100.10", "X-Litellm-Api-Key", gatewayKey, "/models")

	alerts := notif.list()
	if len(alerts) != 3 {
		t.Fatalf("intrusion notifications = %d, want 3", len(alerts))
	}
	brief := alerts[1].Intrusion.IntelBrief
	lines := strings.Split(brief, "\n")
	if len(lines) != 5 {
		t.Fatalf("brief has %d lines:\n%s", len(lines), brief)
	}
	if !strings.HasPrefix(lines[1], "Decoy: trap.fake_env · /srv/app/.env.bak · openai · hxxp[://]") {
		t.Errorf("decoy line = %q", lines[1])
	}
	if lines[2] != "Used by: 198.51.100.9 · 198.51.100.0/24 · ASN: Unknown · Country: Unknown" {
		t.Errorf("used-by line = %q", lines[2])
	}
	if lines[3] != "Networks using token: 2 · First use: 14h05m earlier" {
		t.Errorf("read-by line = %q", lines[3])
	}
	if third := strings.Split(alerts[2].Intrusion.IntelBrief, "\n"); !strings.Contains(third[1], "llm_gateway · hxxp[://]") || !strings.Contains(third[3], "Networks using token: 2") {
		t.Errorf("gateway key brief = %q", alerts[2].Intrusion.IntelBrief)
	}
	for _, a := range alerts {
		if a.Intrusion.Event.SourceVerified {
			t.Errorf("a forwarded-header source must not be verified: %s", a.Intrusion.Event.SourceIP)
		}
		b := a.Intrusion.IntelBrief
		if strings.Contains(b, "!") || strings.Contains(b, "http://") || strings.Contains(b, "https://") || strings.Contains(b, "[[.]]") || strings.Contains(b, key) {
			t.Errorf("brief breaks copy or defang rules:\n%s", b)
		}
	}
	evs, err := st.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: trap.ID, Kind: core.TrapEventIntrusion})
	if err != nil || len(evs) != 3 {
		t.Fatalf("intrusion events = %d %v", len(evs), err)
	}
}

func TestBuildIntelBrief_ReadNetworkRelationAndDelay(t *testing.T) {
	at := time.Date(2026, 12, 8, 9, 1, 22, 0, time.UTC)
	trap := core.IssuedTrap{
		ID: "trap_x", PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak",
		CallbackURL: testCallbackBase + "/canary/internal/tok_0123456789ab",
		Metadata:    map[string]string{"postgres_endpoint": testListenerHost + ":5432"},
	}
	ev := core.TrapTriggerEvent{
		SourceIP: "198.51.100.9", TriggeredAt: at, UserAgent: "psql",
		CredentialUsed: "postgres:app_ro_0123456789ab · password match",
		RequestSummary: "Postgres login db=app_prod · SELECT 1",
	}
	intel := useIntel{ValueKind: ValueKindPostgres, UseNetwork: "198.51.100.0/24", ReadNetwork: "203.0.113.0/24", ReadAt: at.Add(-82 * time.Second), Networks: 3}
	lines := strings.Split(buildIntelBrief(trap, ev, intel), "\n")
	if len(lines) != 5 {
		t.Fatalf("brief lines = %d", len(lines))
	}
	if lines[1] != "Decoy: trap.fake_env · /srv/app/.env.bak · postgres · listener[.]example[.]com:5432" {
		t.Errorf("decoy line = %q", lines[1])
	}
	if lines[3] != "Read by: 203.0.113.0/24 · different network · Delay: 1m22s · Networks using token: 3" {
		t.Errorf("read line = %q", lines[3])
	}
	intel.ReadNetwork = "198.51.100.0/24"
	if got := strings.Split(buildIntelBrief(trap, ev, intel), "\n")[3]; !strings.HasPrefix(got, "Read by: 198.51.100.0/24 · same network · Delay: 1m22s") {
		t.Errorf("same-network read line = %q", got)
	}
	if got := strings.Split(BuildDeterministicIntelBrief(trap, ev), "\n")[3]; got != "Networks using token: 1" {
		t.Errorf("default read line = %q", got)
	}
}

// pinnedOpenAIValueSHA256 is the SHA-256 of the openai value for testValuesHMAC, testExternalToken,
// and 203.0.113.0/24.
const pinnedOpenAIValueSHA256 = "b2ce895716504d2d0dc4bb726003de016430a0ccb3f5198b23d9636324c80e7a"

func TestIsExternalValueUse(t *testing.T) {
	for name, tc := range map[string]struct {
		kind             core.TrapEventKind
		valueKind, stage string
		want             bool
	}{
		"prompt with a per-source key":       {core.TrapEventExternalValueUsed, ValueKindOpenAI, core.InferenceStageUsed, true},
		"gateway call with a per-source key": {core.TrapEventExternalValueUsed, ValueKindLLMGateway, core.InferenceStageCall, true},
		"check of a per-source key":          {core.TrapEventExternalValueUsed, ValueKindOpenAI, core.InferenceStageProbe, false},
		"key sent to the callback":           {core.TrapEventExternalValueUsed, ValueKindLLMGateway, "", true},
		"database sign-in":                   {core.TrapEventExternalValueUsed, ValueKindPostgres, "", true},
		"key from the backup archive":        {core.TrapEventExternalValueUsed, valueKindArchiveKey, "", true},
		"backup link":                        {core.TrapEventExternalValueUsed, valueKindBackup, "", false},
		"prompt without a key":               {core.TrapEventRecon, "", core.InferenceStageUsed, false},
		"internal key, sent as an alert":     {core.TrapEventIntrusion, ValueKindOpenAI, core.InferenceStageUsed, false},
	} {
		ev := core.TrapTriggerEvent{Kind: tc.kind, Headers: map[string]string{intelValueKind: tc.valueKind, core.InferenceEventHeader: tc.stage}}
		if got := IsExternalValueUse(ev); got != tc.want {
			t.Errorf("%s = %v", name, got)
		}
	}
}
