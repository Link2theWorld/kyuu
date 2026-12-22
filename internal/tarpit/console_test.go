package tarpit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func withCookie(login *httptest.ResponseRecorder) func(*http.Request) {
	return func(r *http.Request) {
		for _, ck := range login.Result().Cookies() {
			r.AddCookie(ck)
		}
	}
}

// signInWeak signs in with the first accepted default pair.
func signInWeak(t *testing.T, eng *Engine) *httptest.ResponseRecorder {
	t.Helper()
	for _, pair := range weakCredentials {
		if !eng.console.weak[pair] {
			continue
		}
		rec := send(eng, http.MethodPost, eng.templates.site.sessionRoute, `{"username":"`+pair[0]+`","password":"`+pair[1]+`"}`, nil)
		if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
			t.Fatalf("accepted pair returned %d %s", rec.Code, rec.Body.String())
		}
		return rec
	}
	t.Fatal("no accepted pair")
	return nil
}

func consoleEngine(t *testing.T, seed string, accept []string, hashes []string, sink TelemetrySink, clock func() time.Time) *Engine {
	t.Helper()
	eng, err := NewEngine(EngineConfig{
		Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: seed, TelemetrySink: sink, Clock: clock,
		FakeConsole:           core.TarpitFakeConsoleConfig{Enabled: true, Accept: accept, DecoyCredentialsFile: "unused"},
		DecoyCredentialSHA256: hashes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func loginBody(user, password string) string {
	b, _ := json.Marshal(map[string]string{"username": user, "password": password})
	return string(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestConsoleOffByDefault(t *testing.T) {
	eng, err := NewEngine(EngineConfig{Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: "off"})
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range weakCredentials {
		rec := send(eng, http.MethodPost, eng.templates.site.sessionRoute, loginBody(pair[0], pair[1]), nil)
		if _, step := eng.templates.findChallenge(nil, rec.Body.String()); step != 1 || rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("console disabled, but %v did not get the MFA challenge: %d", pair, rec.Code)
		}
	}
}

func TestConsoleAcceptsOnlyChosenCredentials(t *testing.T) {
	const decoy = "example-decoy-value-4417"
	accepted := func(eng *Engine, user, password string) bool {
		rec := send(eng, http.MethodPost, eng.templates.site.sessionRoute, loginBody(user, password), nil)
		if rec.Header().Get("Set-Cookie") != "" {
			return true
		}
		if _, step := eng.templates.findChallenge(nil, rec.Body.String()); step != 1 {
			t.Fatalf("rejected sign-in did not enter the MFA loop: %d %s", rec.Code, rec.Body.String())
		}
		return false
	}

	weak := consoleEngine(t, "weak", []string{core.TarpitAcceptWeakLogins}, []string{sha256Hex(decoy)}, nil, nil)
	n := 0
	for _, pair := range weakCredentials {
		if accepted(weak, pair[0], pair[1]) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("accepted %d built-in pairs, want 2", n)
	}
	if accepted(weak, "admin", decoy) {
		t.Error("decoy credential accepted without decoy_credentials")
	}
	// A random password is refused no matter how often it is tried.
	for i := 0; i < 300; i++ {
		if accepted(weak, "admin", RandomSeed()[:12]) {
			t.Fatal("random password accepted")
		}
	}
	if accepted(weak, "admin", "") || accepted(weak, "", "") {
		t.Error("empty password accepted")
	}

	decoys := consoleEngine(t, "weak", []string{core.TarpitAcceptDecoyCredentials}, []string{sha256Hex(decoy)}, nil, nil)
	if !accepted(decoys, "anyone", decoy) {
		t.Error("issued decoy credential refused")
	}
	for _, pair := range weakCredentials {
		if accepted(decoys, pair[0], pair[1]) {
			t.Errorf("%v accepted without weak_passwords", pair)
		}
	}

	_, err := NewEngine(EngineConfig{Isolation: IsolationOptions{AllowUnisolatedDevTest: true}, Seed: "x",
		FakeConsole: core.TarpitFakeConsoleConfig{Enabled: true}})
	if err == nil || !strings.Contains(err.Error(), "tarpit.fake_console.accept") {
		t.Errorf("enabled without accept: %v", err)
	}
}

func TestConsoleSessionCookie(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	clock := func() time.Time { return now }
	accept := []string{core.TarpitAcceptWeakLogins}
	eng := consoleEngine(t, "cookie", accept, nil, nil, clock)
	login := signInWeak(t, eng)
	ck := login.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != int(consoleSessionTTL.Seconds()) {
		t.Errorf("cookie attributes: %+v", ck)
	}
	path := eng.console.api + "/" + eng.console.users
	first := send(eng, http.MethodGet, path, "", withCookie(login))
	if first.Code != http.StatusOK {
		t.Fatalf("signed-in read: %d", first.Code)
	}

	// The same source and user resumes the session and sees the same records; another source gets its own.
	if again := send(eng, http.MethodGet, path, "", withCookie(signInWeak(t, eng))); again.Body.String() != first.Body.String() {
		t.Error("repeated sign-in returned different records")
	}
	// A restart with the same seed keeps the cookie valid and the records identical.
	restarted := consoleEngine(t, "cookie", accept, nil, nil, clock)
	if after := send(restarted, http.MethodGet, path, "", withCookie(login)); after.Body.String() != first.Body.String() {
		t.Errorf("records changed after a restart: %d", after.Code)
	}

	refused := func(name string, e *Engine, mod func(*http.Request)) {
		t.Helper()
		if rec := send(e, http.MethodGet, path, "", mod); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, rec.Code)
		}
		if rec := send(e, http.MethodGet, e.console.base, "", mod); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "<form") {
			t.Errorf("%s: console page without a session: %d", name, rec.Code)
		}
	}
	refused("no cookie", eng, nil)
	refused("altered cookie", eng, func(r *http.Request) {
		b := []byte(ck.Value)
		if b[3]++; ck.Value[3] == '9' || ck.Value[3] == 'z' || ck.Value[3] == 'Z' || ck.Value[3] == 'f' {
			b[3] = 'a'
		}
		r.AddCookie(&http.Cookie{Name: ck.Name, Value: string(b)})
	})
	refused("tracking value as cookie", eng, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: ck.Name, Value: eng.console.token(consoleSession{id: 1}, recordUser, 1)})
	})
	now = now.Add(consoleSessionTTL)
	refused("expired cookie", eng, withCookie(login))
}

func TestConsoleBounds(t *testing.T) {
	eng := consoleEngine(t, "bounds", []string{core.TarpitAcceptWeakLogins}, nil, nil, nil)
	f := eng.console
	login := signInWeak(t, eng)
	for i := 1; i <= maxConsoleExports+1; i++ {
		rec := send(eng, http.MethodGet, f.api+"/"+f.orders+"/export?rows=100000000", "", withCookie(login))
		if lines := strings.Count(rec.Body.String(), "\n"); lines > maxExportRows+1 {
			t.Fatalf("export has %d lines", lines)
		}
		if want := map[bool]int{true: http.StatusOK, false: http.StatusTooManyRequests}[i <= maxConsoleExports]; rec.Code != want {
			t.Fatalf("export %d: %d, want %d", i, rec.Code, want)
		}
	}
	for _, page := range []string{"0", "-4", "999999999999999999999", "x", "3000000", "9223372036854775807"} {
		rec := send(eng, http.MethodGet, f.base+"/"+f.users+"?page="+page, "", withCookie(login))
		if rec.Code != http.StatusOK || strings.Count(rec.Body.String(), "<tr>") > 52 {
			t.Errorf("page=%s: %d", page, rec.Code)
		}
	}

	for i := 0; i < maxConsoleSessions+50; i++ {
		f.signIn(time.Now(), "2001:db8::"+strconv.FormatInt(int64(i), 16), "sha256:x")
	}
	if len(f.byID) > maxConsoleSessions || len(f.byKey) > maxConsoleSessions || f.lru.Len() != len(f.byID) {
		t.Errorf("sessions are not bounded: %d ids, %d keys, %d entries", len(f.byID), len(f.byKey), f.lru.Len())
	}
	// A session dropped from memory still resolves from its cookie.
	if rec := send(eng, http.MethodGet, f.base, "", withCookie(login)); rec.Code != http.StatusOK {
		t.Errorf("evicted session: %d", rec.Code)
	}
}

func TestConsoleHasNoWritePath(t *testing.T) {
	eng := consoleEngine(t, "writes", []string{core.TarpitAcceptWeakLogins}, nil, nil, nil)
	f := eng.console
	login := signInWeak(t, eng)
	before := send(eng, http.MethodGet, f.api+"/"+f.users, "", withCookie(login)).Body.String()
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := send(eng, method, f.api+"/"+f.users, `{"role":"admin"}`, withCookie(login))
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d", method, rec.Code)
		}
	}
	if after := send(eng, http.MethodGet, f.api+"/"+f.users, "", withCookie(login)).Body.String(); after != before {
		t.Error("records changed")
	}
}

var (
	emailPattern = regexp.MustCompile(`[A-Za-z0-9._-]+@([A-Za-z0-9.-]+)`)
	phonePattern = regexp.MustCompile(`\+\d[\d ]{6,}`)
	// Published live key shapes: AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Google, npm, Hugging Face, SendGrid, JWT, and long unbroken hex.
	providerKeys = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|[srp]k_(?:live|test)_|\bsk-|AIza|npm_|\bhf_|\bSG\.|eyJ[A-Za-z0-9_-]+\.|\b[0-9a-f]{32,}\b`)
)

func TestConsoleRecordsAreRecognizableAndTraceable(t *testing.T) {
	for i := 0; i < 12; i++ {
		seed := fmt.Sprintf("records-%d", i)
		eng := consoleEngine(t, seed, []string{core.TarpitAcceptWeakLogins}, nil, nil, nil)
		f := eng.console
		login := signInWeak(t, eng)
		var session string
		for _, format := range []string{"csv", "json"} {
			rec := send(eng, http.MethodGet, f.api+"/"+f.orders+"/export?format="+format, "", withCookie(login))
			name := FindTrackingValues(seed, []byte(rec.Header().Get("Content-Disposition")))
			if len(name) != 1 || name[0].Record != "export file name" {
				t.Fatalf("export name is not traceable: %q", rec.Header().Get("Content-Disposition"))
			}
			session = name[0].Session
			if got := FindTrackingValues(seed, rec.Body.Bytes()); len(got) != 2*f.orderTotal() && len(got) != 2*maxExportRows {
				t.Fatalf("%s export: %d tracking values for %d rows", format, len(got), f.orderTotal())
			}
		}
		body := send(eng, http.MethodGet, f.api+"/"+f.users, "", withCookie(login)).Body.String()
		keys := send(eng, http.MethodGet, f.api+"/"+f.keys, "", withCookie(login)).Body.String()
		for _, text := range []string{body, keys} {
			for _, m := range FindTrackingValues(seed, []byte(text)) {
				if m.Session != session {
					t.Fatalf("value %s names session %s, want %s", m.Value, m.Session, session)
				}
			}
			if m := providerKeys.FindString(text); m != "" {
				t.Errorf("seed %s: %q looks like a provider key", seed, m)
			}
		}
		mails := emailPattern.FindAllStringSubmatch(body, -1)
		for _, m := range mails {
			if m[1] != "example.com" && !strings.HasSuffix(m[1], ".example.com") && !strings.HasSuffix(m[1], ".test") {
				t.Errorf("mail domain %q is not reserved", m[1])
			}
		}
		phones := phonePattern.FindAllString(body, -1)
		for _, p := range phones {
			if !regexp.MustCompile(`^\+1 [2-9]\d\d 555 01\d\d$`).MatchString(p) {
				t.Errorf("phone %q is outside 555-0100 to 555-0199", p)
			}
		}
		if len(mails) < 20 || len(phones) != len(mails) {
			t.Errorf("found %d mail addresses and %d phone numbers", len(mails), len(phones))
		}
	}
}

func TestConsoleDetailRecord(t *testing.T) {
	eng := consoleEngine(t, "detail", []string{core.TarpitAcceptWeakLogins}, nil, nil, nil)
	f := eng.console
	login := signInWeak(t, eng)
	other := f.signIn(time.Now(), "192.0.2.77", "sha256:other")
	page := send(eng, http.MethodGet, f.api+"/"+f.orders, "", withCookie(login)).Body.String()
	id := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(page)[1]
	rec := send(eng, http.MethodGet, f.api+"/"+f.orders+"/"+id, "", withCookie(login))
	if rec.Code != http.StatusOK || !strings.Contains(page, strings.TrimSpace(rec.Body.String())) {
		t.Errorf("detail of %s: %d %s", id, rec.Code, rec.Body.String())
	}
	for _, bad := range []string{"1", "nope", f.token(other, recordOrder, 0), f.token(consoleSession{id: other.id}, recordUser, 0)} {
		if rec := send(eng, http.MethodGet, f.api+"/"+f.orders+"/"+bad, "", withCookie(login)); rec.Code != http.StatusNotFound {
			t.Errorf("record %s: %d", bad, rec.Code)
		}
	}
}

func TestConsoleReflectsNoInput(t *testing.T) {
	for i := 0; i < 12; i++ {
		eng := consoleEngine(t, fmt.Sprintf("reflect-%d", i), []string{core.TarpitAcceptDecoyCredentials}, []string{sha256Hex("example-decoy")}, nil, nil)
		f := eng.console
		const probe = `"><script>alert(1)</script>`
		form := url.Values{"username": {probe}, "password": {"example-decoy"}}.Encode()
		login := send(eng, http.MethodPost, eng.templates.site.sessionRoute, form, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		})
		if login.Code != http.StatusOK || !strings.HasPrefix(login.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("form sign-in: %d %s", login.Code, login.Header().Get("Content-Type"))
		}
		out := login.Body.String()
		q := url.QueryEscape(probe)
		for _, path := range []string{f.base + "/" + f.users + "?page=" + q, f.base + "/" + f.orders + "?q=" + q, f.base + "/" + url.PathEscape(probe),
			f.api + "/" + f.orders + "/export?format=" + q, f.api + "/" + f.orders + "/" + url.PathEscape(probe)} {
			rec := send(eng, http.MethodGet, path, "", withCookie(login))
			out += rec.Body.String() + fmt.Sprint(rec.Header())
		}
		if strings.Contains(out, "<script") || strings.Contains(out, "alert(1)<") {
			t.Fatalf("input reflected in %s", eng.templates.site.fw.id)
		}
	}
}

func TestConsoleTelemetryAndTrace(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tarpit.db")
	sink, err := OpenSQLiteTelemetryStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	const secret, user = "example-decoy-value-9921", "ops-person@example.com"
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	var observed []string
	// Telemetry row ids include the time, so every request gets its own second.
	eng := consoleEngine(t, "telemetry", []string{core.TarpitAcceptDecoyCredentials}, []string{sha256Hex(secret)}, sink, func() time.Time {
		now = now.Add(time.Second)
		return now
	})
	f := eng.console

	// Rejected first, with the secret in every field shape a client may choose.
	for _, body := range []string{`{"username":"` + user + `","password":"wrong-` + secret + `"}`, `{"username":"` + user + `","pw":"wrong-` + secret + `"}`,
		`{"username":"` + user + `","password":"wrong-` + secret, "wrong-" + secret, "<login>wrong-" + secret + "</login>"} {
		send(eng, http.MethodPost, eng.templates.site.sessionRoute, body, nil)
	}
	login := send(eng, http.MethodPost, eng.templates.site.sessionRoute, loginBody(user, secret), nil)
	page := send(eng, http.MethodGet, f.api+"/"+f.users, "", withCookie(login))
	export := send(eng, http.MethodGet, f.api+"/"+f.orders+"/export", "", withCookie(login))
	send(eng, http.MethodGet, f.base, "", withCookie(login))

	recs := eng.RecentTelemetry()
	for i, rec := range recs {
		observed = append(observed, strings.Join(rec.Signals, ","))
		raw, _ := json.Marshal(rec)
		for _, leak := range []string{secret, user, sha256Hex(secret)[:16], shortDigestHex("wrong-" + secret), login.Result().Cookies()[0].Value} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("record %d stores %q: %s", i, leak, raw)
			}
		}
	}
	for i, want := range map[int]string{5: SignalConsoleLogin, 6: SignalConsoleDataRead, 7: SignalConsoleDataRead} {
		if !containsSignal(recs[i].Signals, want) {
			t.Errorf("request %d: signals %v, want %s", i, observed[i], want)
		}
	}
	if containsSignal(recs[4].Signals, SignalConsoleLogin) || containsSignal(recs[8].Signals, SignalConsoleDataRead) {
		t.Errorf("unexpected console signal: %v", observed)
	}

	// Copied record text resolves to the session offline, also in upper case and glued to other text.
	line := strings.Split(export.Body.String(), "\n")[3]
	other := f.signIn(now, "192.0.2.50", "sha256:other")
	leak := "row: " + strings.ToUpper(line) + " / id=xx" + f.token(other, recordUser, 4) + "yy"
	matches := FindTrackingValues("telemetry", []byte(leak))
	if len(matches) != 3 || matches[0].Session != matches[1].Session || matches[2].Session != other.label() || matches[2].Number != 5 {
		t.Fatalf("matches: %+v", matches)
	}
	act, err := ReadConsoleSession(context.Background(), dbPath, matches[0].Session)
	if err != nil {
		t.Fatal(err)
	}
	if act.Requests != 4 || !act.SignedIn.Equal(recs[5].RecordedAt) || !act.LastSeen.Equal(recs[8].RecordedAt) || len(act.SourceIPs) != 1 || act.SourceIPs[0] != "198.51.100.9" ||
		act.User != userFingerprint(user) || len(act.Reads) != 2 {
		t.Errorf("activity: %+v", act)
	}
	if unseen, err := ReadConsoleSession(context.Background(), dbPath, "00000000"); err != nil || unseen.Requests != 0 {
		t.Errorf("unknown session: %+v %v", unseen, err)
	}

	// Another deployment, ordinary text, and random strings do not match.
	if got := FindTrackingValues("another-deployment", page.Body.Bytes()); len(got) != 0 {
		t.Errorf("foreign deployment matched: %+v", got)
	}
	noise := strings.Repeat("lorem ipsum dolor sit amet 0123456789abcdfghjklmnpqrstvwxyz ", 200) + strings.Repeat(RandomSeed(), 200)
	if got := FindTrackingValues("telemetry", []byte(noise)); len(got) != 0 {
		t.Errorf("ordinary text matched: %+v", got)
	}
}

// A client cannot attribute its requests to a console session by sending a header named like the telemetry key.
func TestConsoleSessionKeyCannotBeForged(t *testing.T) {
	eng := consoleEngine(t, "forge", []string{core.TarpitAcceptWeakLogins}, nil, nil, nil)
	send(eng, http.MethodGet, "/", "", func(r *http.Request) {
		r.Header["Console:session"] = []string{"deadbeef"}
		r.Header["console:session"] = []string{"deadbeef"}
		r.Header.Set("X-Note", `","console:session":"deadbeef`)
	})
	if got := eng.RecentTelemetry()[0].Headers[consoleSessionKey]; got != "" {
		t.Errorf("forged session %q stored", got)
	}
}

func TestLoadDecoyCredentialHashes(t *testing.T) {
	write := func(s string) string {
		p := filepath.Join(t.TempDir(), "hashes")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sum := sha256Hex("example")
	got, err := LoadDecoyCredentialHashes(write("# comment\n\n" + sum + "\nhttp:" + strings.ToUpper(sum) + " # label\n"))
	if err != nil || len(got) != 2 || got[0] != sum || got[1] != sum {
		t.Fatalf("got %v %v", got, err)
	}
	// A credential pasted in clear is refused, and the message does not repeat it.
	if _, err := LoadDecoyCredentialHashes(write("plain-example-secret\n")); err == nil || strings.Contains(err.Error(), "plain-example") || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("plaintext line: %v", err)
	}
	if _, err := LoadDecoyCredentialHashes(write(strings.Repeat(sum+"\n", maxDecoyCredentialEntries+1))); err == nil {
		t.Error("oversized file accepted")
	}
	if _, err := LoadDecoyCredentialHashes(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file accepted")
	}
}
