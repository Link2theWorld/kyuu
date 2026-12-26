package tarpit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// unmappedRoutes returns n routes that exist in this deployment and have no template.
func unmappedRoutes(c *TemplateCatalog, n int) []string {
	var out []string
	for _, prefix := range []string{"/api/v1", "/api/v2", "/api/v3", "/api/v4", "/api/v1/internal"} {
		words := make([]string, 0, len(apiWords))
		for w := range apiWords {
			if !namespaceWords[w] {
				words = append(words, w)
			}
		}
		sort.Strings(words)
		for _, w := range words {
			route := prefix + "/" + w
			if _, matched := c.MatchDeterministicLure(http.MethodGet, route, nil, ""); !matched {
				if out = append(out, route); len(out) == n {
					return out
				}
			}
		}
	}
	return out
}

// corpusRequests covers every lure of one deployment plus common scanner targets.
func corpusRequests(c *TemplateCatalog) [][3]string {
	s := &c.site
	reqs := [][3]string{
		{"GET", "/", ""}, {"GET", "/robots.txt", ""}, {"GET", "/.env", ""}, {"GET", "/actuator/env", ""}, {"GET", "/.git/config", ""}, {"GET", "/.git/HEAD", ""},
		{"GET", s.configRoute, ""}, {"GET", s.docsRoute, ""}, {"GET", "/admin", ""}, {"GET", s.sessionRoute, ""},
		{"POST", s.graphqlRoute, `{"query":"{ __schema { types { name } } }"}`}, {"POST", s.graphqlRoute, `{"query":"{ ` + s.primary.plural + ` { id } }"}`},
		{"POST", s.graphqlRoute, `{"query":"{ ` + s.primary.plural + `(` + s.graphqlArg + `: true) { id } }"}`},
		{"GET", s.primary.route, ""}, {"GET", c.cursorURL(s.primary.route, 4), ""}, {"GET", s.primary.route + "?" + s.cursorParam + "=AAAA", ""}, {"GET", s.secondary.route, ""},
		{"POST", s.sessionRoute, `{"username":"admin","password":"Wr0ng-guess"}`},
		{"POST", s.verifyRoute, `{"code":"123456","` + s.challengeKey + `":"` + c.MintMFAChallenge(3) + `"}`},
		{"GET", "/zzz-nonexistent-xyz123", ""}, {"GET", "/api/v1/zz-notexist-7", ""}, {"POST", "/login", `{"username":"admin","password":"x"}`},
	}
	for _, route := range []string{"/api/v1/users", "/api/v2/internal/nodes", "/api/v1/orders", "/api/v2/billing/invoices", "/v1/models", "/admin/users", "/api/v1/webhooks/12"} {
		reqs = append(reqs, [3]string{"GET", route, ""}, [3]string{"POST", route, `{}`})
	}
	return reqs
}

func corpusEngine(t *testing.T, seed string) *Engine {
	t.Helper()
	eng, err := NewEngine(EngineConfig{
		Isolation:   IsolationOptions{AllowUnisolatedDevTest: true},
		Seed:        seed,
		FakeConsole: core.TarpitFakeConsoleConfig{Enabled: true, Accept: []string{core.TarpitAcceptWeakLogins}},
		Clock:       func() time.Time { return time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func send(eng *Engine, method, target, body string, mod func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://tarpit.test"+target, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.9:4000"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if mod != nil {
		mod(req)
	}
	rec := httptest.NewRecorder()
	eng.ServeHTTP(rec, req)
	return rec
}

// corpus returns the full text a client can collect from one deployment: headers and bodies of every lure and
// of the signed-in console.
// Paths the client itself sent are removed: several frameworks repeat them in a 404.
func corpus(t *testing.T, seed string) string {
	t.Helper()
	if text, ok := corpusCache[seed]; ok {
		return text
	}
	eng := corpusEngine(t, seed)
	var b strings.Builder
	requested := ""
	record := func(rec *httptest.ResponseRecorder) {
		fmt.Fprintln(&b, rec.Code)
		for k, v := range rec.Header() {
			fmt.Fprintln(&b, k, v)
		}
		body := rec.Body.String()
		if rec.Code >= 400 {
			body = strings.ReplaceAll(strings.ReplaceAll(body, requested, ""), strings.TrimPrefix(requested, "/"), "")
		}
		b.WriteString(body + "\n")
	}
	for _, q := range corpusRequests(eng.templates) {
		if requested = ""; q[1] != "/" {
			requested, _, _ = strings.Cut(q[1], "?")
		}
		record(send(eng, q[0], q[1], q[2], nil))
	}
	requested = ""
	login := signInWeak(t, eng)
	record(login)
	f := eng.console
	for _, path := range []string{f.base, f.base + "/" + f.users, f.base + "/" + f.orders + "?page=2", f.base + "/" + f.keys, f.api, f.api + "/" + f.users,
		f.api + "/" + f.orders, f.api + "/" + f.keys, f.api + "/" + f.orders + "/export"} {
		rec := send(eng, http.MethodGet, path, "", withCookie(login))
		if rec.Code != http.StatusOK {
			t.Fatalf("seed %s: console path %s returned %d", seed, path, rec.Code)
		}
		record(rec)
	}
	corpusCache[seed] = b.String()
	return corpusCache[seed]
}

// corpusCache is shared by the tests of this file, which do not run in parallel.
var corpusCache = make(map[string]string)

var corpusToken = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_.\-]{3,}(?:/[A-Za-z0-9_.\-]+)*|/[A-Za-z0-9_.\-/]+`)

func tokenSet(text string) map[string]bool {
	out := make(map[string]bool)
	for _, tok := range corpusToken.FindAllString(text, -1) {
		out[strings.ToLower(tok)] = true
	}
	return out
}

// standardVocabulary lists words fixed by a protocol, file format, or framework default, plus plain English API words.
// They occur on unrelated servers, so sharing them does not identify a tarpit.
var standardVocabulary = func() map[string]bool {
	out := wordSet(`
		content-type content-disposition content-security-policy cache-control set-cookie www-authenticate x-content-type-options x-powered-by x-frame-options
		x-xss-protection x-permitted-cross-domain-policies referrer-policy cross-origin-opener-policy same-origin strict-origin-when-cross-origin origin-when-cross-origin
		server vary accept cookie origin deny sameorigin nosniff no-store no-cache must-revalidate private max-age bearer path httponly samesite attachment filename
		application/json application/problem+json application/problem text/html text/plain text/csv charset utf-8 application/vnd.spring-boot.actuator.v3
		default-src none style-src unsafe-inline form-action self base-uri frame-ancestors img-src
		uvicorn gunicorn nginx kestrel express x-requested-with
		doctype html head body title meta name viewport content width device-width initial-scale style main form method post action class type hidden value label input
		text password autocomplete username current-password button submit href section header footer small table strong lang
		margin font padding border solid collapse border-collapse border-bottom text-align left background color auto max-width select system-ui sans-serif serif arial helvetica verdana georgia tahoma segoe
		user-agent disallow /admin core repositoryformatversion filemode bare false true logallrefupdates branch remote origin merge refs/heads
		openapi info version paths parameters query required schema string responses requestbody object properties description summary operationid
		data __schema querytype types kind fields args scalar boolean non_null oftype connection edges pageinfo hasnextpage endcursor list edge node cursor errors message
		locations line column extensions code graphql_validation_failed field argument provided
		activeprofiles propertysources server.ports local.server.port systemenvironment spring_datasource_password
		error detail status statuscode found cannot route could resource requested this that https //tools.ietf.org/html/rfc9110
		bad request unauthorized forbidden unprocessable entity missing parameter invalid method not
		active pending paused ready archived provisioning degraded standby standard premium basic internal free starter team business sso invite import
		viewer editor admin billing auditor eu-west eu-central us-east us-west ap-south ap-northeast sa-east en-us de-de fr-fr ja-jp es-es
		totp webauthn email backup_code phone role currency scope total pages page read write export created_at createdat contact_email contactemail display_name displayname
		last_login lastlogin expires_in expiresin paid shipped refunded processing completed reporting sync mobile nightly partner feed webhook relay analytics staging backoffice
		example.com session default null links next previous results items
		after before created display format last provided. required. code. authenticated docs download enabled example json revision service start verification
		/graphql
		/csv xhtml /form /label /main /body /html /head /title /style /table /strong /nav /small /div /section /header /footer /button /h1 /h2 /p /a /td /tr /th /pre
	`)
	for _, set := range []map[string]bool{apiWords, apiRoots} {
		for w := range set {
			out[w] = true
		}
	}
	return out
}()

// deployments differ in every word that is not standard vocabulary: no such word may appear in most of them.
func TestResponsesHaveNoConstantAcrossDeployments(t *testing.T) {
	const deployments = 40
	counts := make(map[string]int)
	for i := 0; i < deployments; i++ {
		for tok := range tokenSet(corpus(t, fmt.Sprintf("deployment-%d", i))) {
			counts[tok]++
		}
	}
	var constant []string
	for tok, n := range counts {
		// A constant is in all of them. Three quarters also catches one that depends on a single choice of the seed,
		// while an ordinary word offered by several small pools stays below it.
		if n > deployments*3/4 && !standardVocabulary[tok] {
			constant = append(constant, fmt.Sprintf("%s (%d of %d)", tok, n, deployments))
		}
	}
	sort.Strings(constant)
	if len(constant) > 0 {
		t.Fatalf("tokens shared by most deployments:\n%s", strings.Join(constant, "\n"))
	}
}

// Two deployments may pick the same option of a small pool of ordinary names, such as "login_url". They must not
// share an opaque value, and the shared names must stay a small part of the corpus.
func TestTwoDeploymentsShareNoDistinctiveToken(t *testing.T) {
	const deployments = 12
	distinctive := regexp.MustCompile(`[0-9_/\-]`)
	opaque := regexp.MustCompile(`^[a-z0-9_.\-]*[0-9][a-z0-9_.\-]*$`)
	sets := make([]map[string]bool, deployments)
	for i := range sets {
		sets[i] = make(map[string]bool)
		for tok := range tokenSet(corpus(t, fmt.Sprintf("deployment-%d", i))) {
			if distinctive.MatchString(tok) && !standardVocabulary[tok] {
				sets[i][tok] = true
			}
		}
		// The RFC 9110 section links are the ASP.NET Core problem types.
		for _, section := range []string{"15.5.1", "15.5.2", "15.5.4", "15.5.5", "15.5.21"} {
			delete(sets[i], "section-"+section)
		}
		if len(sets[i]) < 400 {
			t.Fatalf("corpus too small to compare: %d tokens", len(sets[i]))
		}
	}
	for i := range sets {
		for j := i + 1; j < deployments; j++ {
			var shared []string
			for tok := range sets[i] {
				if !sets[j][tok] {
					continue
				}
				shared = append(shared, tok)
				if len(tok) >= 8 && opaque.MatchString(tok) {
					t.Errorf("deployments %d and %d share the value %q", i, j, tok)
				}
			}
			sort.Strings(shared)
			// Independent picks share 2 to 14 of at least 400 tokens in this sample; a new constant adds to every pair.
			if len(shared) > 18 {
				t.Errorf("deployments %d and %d share %d tokens: %s", i, j, len(shared), strings.Join(shared, " "))
			}
		}
	}
}

var randomID = regexp.MustCompile(`[a-z0-9]{16,}`)

func TestResponsesNeverNameTheTarpit(t *testing.T) {
	banned := []string{"kyuu", "tarpit", "honeypot", "decoy", "canary", "synthetic", "shard", "control plane", "schema_revision", "window_drift",
		"fake", " lure", "\"lure", "_lure"}
	for i := 0; i < 40; i++ {
		// A random identifier spells one of the words now and then.
		text := randomID.ReplaceAllStringFunc(strings.ToLower(corpus(t, fmt.Sprintf("deployment-%d", i))), func(id string) string {
			if strings.ContainsAny(id, "0123456789") {
				return ""
			}
			return id
		})
		for _, word := range banned {
			if at := strings.Index(text, word); at >= 0 {
				t.Errorf("seed %d contains %q: ...%s...", i, word, text[max(0, at-60):min(len(text), at+60)])
			}
		}
	}
}

func TestDeploymentIsConsistentWithItself(t *testing.T) {
	first, restarted, other := NewTemplateCatalog("same"), NewTemplateCatalog("same"), NewTemplateCatalog("other")
	for _, route := range append(unmappedRoutes(first, 30), "/zzz-nonexistent", first.site.docsRoute, "/.env") {
		answer := func(c *TemplateCatalog) DeceptionResponse {
			if resp, ok := c.MatchDeterministicLure(http.MethodGet, route, nil, ""); ok {
				return resp
			}
			return c.RenderFallbackLure(http.MethodGet, route, nil)
		}
		a, b := answer(first), answer(restarted)
		if a.StatusCode != b.StatusCode || a.Body != b.Body {
			t.Fatalf("%s: answers differ after a restart with the same seed", route)
		}
	}
	if first.site.product+first.site.primary.route+first.site.sessionRoute == other.site.product+other.site.primary.route+other.site.sessionRoute {
		t.Fatal("two seeds selected the same appearance")
	}
	unseeded, another := NewTemplateCatalog(""), NewTemplateCatalog("")
	if unseeded.MintCursor("/x", 1) == another.MintCursor("/x", 1) {
		t.Fatal("an empty seed must not select a constant")
	}
}

func TestCalibrationProbesGetPlausible404(t *testing.T) {
	probes := []string{"/zzz-nonexistent-xyz123", "/zz-notexist-1", "/api/v1/zznotexist-9", "/api/v2/internal/does-not-exist-41", "/artx-nonexistent", "/.env.zz9", "/.git/zz9",
		"/admin/zz9/users", "/api", "/v9/users", "/<script>alert(1)</script>", "/key/zz-none", "/v1/models/zz-none"}
	statuses := make(map[int]int)
	for i := 0; i < 40; i++ {
		c := NewTemplateCatalog(fmt.Sprintf("calibration-%d", i))
		for _, p := range probes {
			resp, matched := c.MatchDeterministicLure(http.MethodGet, p, map[string]string{"cursor": "x"}, "")
			if !matched || resp.StatusCode != http.StatusNotFound {
				t.Fatalf("seed %d: %s returned matched=%v status=%d", i, p, matched, resp.StatusCode)
			}
			if strings.Contains(resp.Body, "<script") {
				t.Fatalf("seed %d: path reflected without escaping: %s", i, resp.Body)
			}
			if strings.Contains(resp.Body, "?") && strings.Contains(resp.Body, c.site.cursorParam+"=") {
				t.Fatalf("seed %d: 404 leaks a hint: %s", i, resp.Body)
			}
		}
		for _, route := range unmappedRoutes(c, 60) {
			statuses[c.RenderFallbackLure(http.MethodGet, route, nil).StatusCode]++
		}
	}
	for _, want := range []int{400, 401, 403, 422} {
		if statuses[want] == 0 {
			t.Errorf("no plausible route answered %d: %v", want, statuses)
		}
	}
	if statuses[404] != 0 {
		t.Errorf("existing routes answered 404: %v", statuses)
	}
}

// Every error answer that asks for the cursor parameter must lead into pagination on the same path, so a reverse
// proxy that forwards one prefix still works.
func TestErrorHintLeadsDeeperOnTheSameRoute(t *testing.T) {
	for i := 0; i < 20; i++ {
		c := NewTemplateCatalog(fmt.Sprintf("hint-%d", i))
		followed := 0
		for _, route := range append(unmappedRoutes(c, 20), "/api/v2/internal/nodes") {
			if _, matched := c.MatchDeterministicLure(http.MethodGet, route, nil, ""); matched {
				continue
			}
			resp := c.RenderFallbackLure(http.MethodGet, route, nil)
			cursor, depth := c.findCursor(nil, resp.Body)
			if depth == 0 {
				continue
			}
			if !strings.Contains(resp.Body, route+"?"+c.site.cursorParam+"="+cursor) {
				t.Fatalf("hint does not name the requested route: %s", resp.Body)
			}
			page, matched := c.MatchDeterministicLure(http.MethodGet, route, map[string]string{strings.ToLower(c.site.cursorParam): cursor}, "")
			if _, next := c.findCursor(nil, page.Body); !matched || page.StatusCode != http.StatusOK || next != depth+1 {
				t.Fatalf("cursor for %s did not open page %d: %d %s", route, depth, page.StatusCode, page.Body)
			}
			followed++
		}
		if followed == 0 {
			t.Fatalf("seed %d: no route offered a cursor", i)
		}
	}
}

func TestForgedTokensDoNotCountAsFollowed(t *testing.T) {
	c, other := NewTemplateCatalog("mine"), NewTemplateCatalog("theirs")
	cursor, challenge := c.MintCursor("/api/v1/hosts", 7), c.MintMFAChallenge(4)
	if d, ok := c.ParseCursorDepth(cursor); !ok || d != 7 {
		t.Fatalf("own cursor: %d %v", d, ok)
	}
	if s, ok := NewTemplateCatalog("mine").ParseMFAStep(challenge); !ok || s != 4 {
		t.Fatalf("challenge after restart: %d %v", s, ok)
	}
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		return string(b)
	}
	forged := []string{"", "x", "kyuu_pg_1_0123456789abcdef", other.MintCursor("/api/v1/hosts", 7), challenge, cursor + "a", cursor[:len(cursor)-1]}
	for i := range cursor {
		forged = append(forged, flip(cursor, i))
	}
	for _, f := range forged {
		if f == cursor {
			continue
		}
		if d, ok := c.ParseCursorDepth(f); ok {
			t.Errorf("forged cursor %q accepted with depth %d", f, d)
		}
	}
	if _, ok := c.ParseMFAStep(cursor); ok {
		t.Error("cursor accepted as MFA challenge")
	}

	eng := corpusEngine(t, "mine")
	send(eng, http.MethodGet, eng.templates.site.primary.route+"?cursor=kyuu_pg_1_0123456789abcdef", "", nil)
	send(eng, http.MethodGet, eng.templates.cursorURL(eng.templates.site.primary.route, 2), "", nil)
	recs := eng.RecentTelemetry()
	if containsSignal(recs[0].Signals, "decoy_cursor_traversal") {
		t.Error("forged cursor raised decoy_cursor_traversal")
	}
	if !containsSignal(recs[1].Signals, "decoy_cursor_traversal") {
		t.Error("minted cursor did not raise decoy_cursor_traversal")
	}
}

func TestOpenAPISpecIsValidAndDocumentsTheLures(t *testing.T) {
	for i := 0; i < 20; i++ {
		c := NewTemplateCatalog(fmt.Sprintf("spec-%d", i))
		var spec struct {
			Paths map[string]map[string]any `json:"paths"`
		}
		if err := json.Unmarshal([]byte(c.RenderFakeOpenAPISpec().Body), &spec); err != nil {
			t.Fatal(err)
		}
		for _, route := range []string{c.site.primary.route, c.site.secondary.route, c.site.sessionRoute, c.site.verifyRoute} {
			if spec.Paths[route] == nil {
				t.Errorf("seed %d: spec does not document %s", i, route)
			}
		}
		if !isAuthEndpointRoute(c.site.sessionRoute) || !isAuthEndpointRoute(c.site.verifyRoute) {
			t.Errorf("seed %d: detector does not recognize %s and %s as sign-in routes", i, c.site.sessionRoute, c.site.verifyRoute)
		}
		if classifyDiscoveryStage(c.site.primary.route) != stageResourceAction {
			t.Errorf("seed %d: detector does not stage %s as resource access", i, c.site.primary.route)
		}
		if !isSensitiveKeyName(c.site.passField) {
			t.Errorf("seed %d: telemetry does not hash the password field %s", i, c.site.passField)
		}
	}
}

// A slow sweep of made-up and guessed paths still raises low_and_slow_enum through the engine.
func TestLowAndSlowEnumThroughEngine(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 0, 0, 0, time.UTC)
	eng, err := NewEngine(EngineConfig{Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: "sweep", Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		send(eng, http.MethodGet, fmt.Sprintf("/api/v1/guess-%02d", i), "", nil)
		now = now.Add(30 * time.Second)
	}
	recs := eng.RecentTelemetry()
	if last := recs[len(recs)-1]; !containsSignal(last.Signals, "low_and_slow_enum") {
		t.Fatalf("expected low_and_slow_enum, got %v", last.Signals)
	}
}
