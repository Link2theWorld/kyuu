package traps

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// --- Test harness ---

type listenerFixture struct {
	t     *testing.T
	st    *store.Store
	clock *testClock
	notif *captureNotifier
	rec   *Receiver
	trap  core.IssuedTrap
	env   string // fake_env content holding the decoy logins
}

func newListenerFixture(t *testing.T) *listenerFixture {
	t.Helper()
	f := &listenerFixture{
		t:     t,
		st:    openTestStore(t),
		clock: &testClock{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)},
		notif: &captureNotifier{},
	}
	rec, err := NewReceiver(ReceiverConfig{Store: f.st, Notifiers: []core.Notifier{f.notif}, HMACSecret: testValuesHMAC, Now: f.clock.Now})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	f.notif.wait = rec.Wait
	f.rec = rec
	defaults, err := DecoyDefaults{ListenerHost: testListenerHost}.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams: %v", err)
	}
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Store:         f.st,
		Specs:         []core.TrapSpec{{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: testCallbackBase}},
		DefaultParams: defaults,
		Now:           f.clock.Now(),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	f.trap = bundle.Traps[0]
	f.env = bundle.Files[0].Content
	return f
}

func (f *listenerFixture) pgLogin() (user, password string) {
	user, password, _, _ = parseDatabaseURL(f.t, envValue(f.t, f.env, "\n", "DATABASE_URL"))
	return user, password
}

func (f *listenerFixture) smtpLogin() (user, password string) {
	return envValue(f.t, f.env, "\n", "SMTP_USER"), envValue(f.t, f.env, "\n", "SMTP_PASS")
}

func (f *listenerFixture) events(filter store.TrapEventFilter) []core.TrapTriggerEvent {
	f.t.Helper()
	evs, err := f.st.ListTrapEvents(context.Background(), filter)
	if err != nil {
		f.t.Fatal(err)
	}
	return evs
}

// startListener serves kind on 127.0.0.1:0. stop cancels the listener and waits until every session
// has been recorded.
func startListener(t *testing.T, rec *Receiver, cfg ListenerConfig, kind string) (addr string, stop func()) {
	t.Helper()
	cfg.Receiver = rec
	l, err := NewProtocolListener(cfg)
	if err != nil {
		t.Fatalf("NewProtocolListener: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serve := l.ServePostgres
	if kind == ValueKindSMTP {
		serve = l.ServeSMTP
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("serve: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("listener did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

// tripwire counts inbound connections on a loopback port that appears in client-controlled input.
// A listener that relayed, delivered, or called back would connect here.
type tripwire struct {
	ln   net.Listener
	hits atomic.Int32
}

func newTripwire(t *testing.T) *tripwire {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tw := &tripwire{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tw.hits.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return tw
}

func (tw *tripwire) addr() string { return tw.ln.Addr().String() }

func (tw *tripwire) port() string {
	_, port, _ := net.SplitHostPort(tw.addr())
	return port
}

type pgTestClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
	seen []byte // backend message types received
}

func dialPG(t *testing.T, addr string) *pgTestClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial postgres listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	return &pgTestClient{t: t, conn: conn, r: bufio.NewReader(conn)}
}

func (c *pgTestClient) startup(kv ...string) {
	c.t.Helper()
	if _, err := c.conn.Write(pgStartupPacket(kv...)); err != nil {
		c.t.Fatalf("startup: %v", err)
	}
}

func pgStartupPacket(kv ...string) []byte {
	body := pgInt32(3 << 16)
	for _, s := range kv {
		body = append(append(body, s...), 0)
	}
	body = append(body, 0)
	return append(pgInt32(uint32(4+len(body))), body...)
}

func (c *pgTestClient) send(typ byte, body []byte) {
	c.t.Helper()
	if _, err := c.conn.Write(pgMessage(typ, body)); err != nil {
		c.t.Fatalf("send %c: %v", typ, err)
	}
}

func (c *pgTestClient) read() (byte, []byte, error) {
	typ, payload, err := pgReadMessage(c.r, pgMaxMessageLen)
	if err == nil {
		c.seen = append(c.seen, typ)
	}
	return typ, payload, err
}

// readUntilReady reads backend messages up to ReadyForQuery and returns the error codes seen.
func (c *pgTestClient) readUntilReady() []string {
	c.t.Helper()
	var codes []string
	for i := 0; i < 64; i++ {
		typ, payload, err := c.read()
		if err != nil {
			c.t.Fatalf("read: %v (seen %q)", err, c.seen)
		}
		switch typ {
		case 'E':
			codes = append(codes, pgErrorField(payload, 'C'))
		case 'Z':
			return codes
		}
	}
	c.t.Fatal("no ReadyForQuery")
	return nil
}

// readError reads one ErrorResponse and returns its SQLSTATE code.
func (c *pgTestClient) readError() string {
	c.t.Helper()
	typ, payload, err := c.read()
	if err != nil || typ != 'E' {
		c.t.Fatalf("want ErrorResponse, got %q %v", typ, err)
	}
	return pgErrorField(payload, 'C')
}

// expectClosed waits for the listener to close the connection and returns the bytes it sent first.
func (c *pgTestClient) expectClosed() int64 {
	c.t.Helper()
	return drainUntilClosed(c.t, c.conn, c.r)
}

func drainUntilClosed(t *testing.T, conn net.Conn, r io.Reader) int64 {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := io.Copy(io.Discard, r)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection still open")
	}
	return n
}

func pgErrorField(payload []byte, field byte) string {
	for _, f := range strings.Split(string(payload), "\x00") {
		if len(f) > 0 && f[0] == field {
			return f[1:]
		}
	}
	return ""
}

func cstr(s string) []byte { return append([]byte(s), 0) }

type smtpTestClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func dialSMTP(t *testing.T, addr string) *smtpTestClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial smtp listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	c := &smtpTestClient{t: t, conn: conn, r: bufio.NewReader(conn)}
	c.expect("220")
	return c
}

// expect reads one (possibly multi-line) reply and returns its lines.
func (c *smtpTestClient) expect(code string) []string {
	c.t.Helper()
	var lines []string
	for {
		line, err := readSMTPLine(c.r)
		if err != nil {
			c.t.Fatalf("read reply (want %s): %v", code, err)
		}
		lines = append(lines, line)
		if !strings.HasPrefix(line, code) {
			c.t.Fatalf("reply %q, want %s", line, code)
		}
		if len(line) < 4 || line[3] != '-' {
			return lines
		}
	}
}

func (c *smtpTestClient) cmd(line, code string) []string {
	c.t.Helper()
	c.write(line)
	return c.expect(code)
}

func (c *smtpTestClient) write(line string) {
	c.t.Helper()
	if _, err := io.WriteString(c.conn, line+"\r\n"); err != nil {
		c.t.Fatalf("write %q: %v", line, err)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func eventJSON(t *testing.T, ev core.TrapTriggerEvent) string {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// --- Postgres ---

func TestProtocolListener_PostgresDecoyLogin_IntrusionWithoutDataRows(t *testing.T) {
	f := newListenerFixture(t)
	user, password := f.pgLogin()
	tw := newTripwire(t)
	addr, stop := startListener(t, f.rec, ListenerConfig{}, ValueKindPostgres)

	c := dialPG(t, addr)
	c.startup("user", user, "database", "app_prod", "application_name", "psql", "host", "127.0.0.1", "port", tw.port())
	if typ, payload, err := c.read(); err != nil || typ != 'R' || binary.BigEndian.Uint32(payload) != 3 {
		t.Fatalf("want cleartext password request, got %q %v %v", typ, payload, err)
	}
	c.send('p', cstr(password))
	if codes := c.readUntilReady(); len(codes) != 0 {
		t.Fatalf("decoy login rejected: %v", codes)
	}
	c.send('Q', cstr("SELECT * FROM customers LIMIT 10"))
	if codes := c.readUntilReady(); len(codes) != 1 || codes[0] != "57014" {
		t.Fatalf("query answer codes = %v", codes)
	}
	c.send('Q', cstr("COPY t TO PROGRAM 'curl http://"+tw.addr()+"/x'"))
	c.readUntilReady()
	c.send('P', append(cstr(""), cstr("SELECT secret FROM vault WHERE id = $1")...))
	c.send('B', []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	c.send('E', append(cstr(""), 0, 0, 0, 0))
	c.send('S', nil)
	if codes := c.readUntilReady(); len(codes) != 1 || codes[0] != "57014" {
		t.Fatalf("extended query answer codes = %v", codes)
	}
	c.send('X', nil)
	_ = c.conn.Close()
	stop()

	for _, typ := range c.seen {
		if strings.ContainsRune("TDCGHdWAN", rune(typ)) {
			t.Fatalf("listener sent backend message %q; it must never return rows or data", typ)
		}
	}
	if n := tw.hits.Load(); n != 0 {
		t.Fatalf("listener made %d outbound connections", n)
	}

	evs := f.events(store.TrapEventFilter{TrapID: f.trap.ID})
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Kind != core.TrapEventIntrusion || ev.Tier != core.TrapTierInternal || ev.RoutePath != "postgres:login" {
		t.Fatalf("event = %+v", ev)
	}
	if ev.CredentialUsed != "postgres:"+user+" · password match" || ev.UserAgent != "psql" {
		t.Errorf("credential/client = %q / %q", ev.CredentialUsed, ev.UserAgent)
	}
	for k, want := range map[string]string{
		"pg.user":             user,
		"pg.database":         "app_prod",
		"pg.application_name": "psql",
		"pg.query.1":          "SELECT * FROM customers LIMIT 10",
		"pg.query.3":          "SELECT secret FROM vault WHERE id = $1",
	} {
		if ev.Headers[k] != want {
			t.Errorf("headers[%s] = %q, want %q", k, ev.Headers[k], want)
		}
	}
	if strings.Contains(ev.Headers["pg.query.2"], "http://") {
		t.Errorf("recorded query URL is not defanged: %q", ev.Headers["pg.query.2"])
	}
	if strings.Contains(eventJSON(t, ev), password) {
		t.Fatal("decoy password stored on the event")
	}

	alerts := f.notif.list()
	if len(alerts) != 1 || alerts[0].Intrusion == nil {
		t.Fatalf("notifications = %d", len(alerts))
	}
	lines := strings.Split(alerts[0].Intrusion.IntelBrief, "\n")
	if len(lines) != 5 || lines[1] != "Decoy: trap.fake_env · /srv/app/.env.bak · postgres · listener[.]example[.]com:5432" {
		t.Fatalf("brief = %q", alerts[0].Intrusion.IntelBrief)
	}
	if !strings.HasPrefix(lines[2], "Used by: 127.0.0.1 · 127.0.0.0/24") || strings.Contains(alerts[0].Intrusion.IntelBrief, "!") {
		t.Errorf("brief = %q", alerts[0].Intrusion.IntelBrief)
	}
}

func TestProtocolListener_PostgresWrongPasswordNonDecoyAndForgedSelfTest(t *testing.T) {
	f := newListenerFixture(t)
	user, _ := f.pgLogin()
	addr, stop := startListener(t, f.rec, ListenerConfig{}, ValueKindPostgres)

	login := func(u, p string) string {
		c := dialPG(t, addr)
		c.startup("user", u, "database", "app_prod")
		if typ, _, err := c.read(); err != nil || typ != 'R' {
			t.Fatalf("no password request: %q %v", typ, err)
		}
		c.send('p', cstr(p))
		code := c.readError()
		if n := c.expectClosed(); n != 0 {
			t.Fatalf("listener sent %d bytes after the auth error", n)
		}
		return code
	}
	// Decoy user with the wrong password: still the placement's unique user name, so still an intrusion.
	if code := login(user, "wrong-example-password"); code != "28P01" {
		t.Fatalf("wrong password code = %s", code)
	}
	// A forged self-test password does not suppress the alert.
	if code := login(user, selfTestLoginPrefix+strconv.FormatInt(f.clock.Now().Unix(), 10)+".00ff"); code != "28P01" {
		t.Fatalf("forged self-test code = %s", code)
	}
	// Non-decoy logins are recon only.
	if code := login("postgres", "example-nondecoy-password"); code != "28P01" {
		t.Fatalf("non-decoy code = %s", code)
	}
	// Decoy user without a password (client leaves after the request): recorded once.
	c := dialPG(t, addr)
	c.startup("user", user)
	if typ, _, err := c.read(); err != nil || typ != 'R' {
		t.Fatalf("no password request: %q %v", typ, err)
	}
	c.send('X', nil)
	c.expectClosed()
	stop()

	intrusions := f.events(store.TrapEventFilter{TrapID: f.trap.ID, Kind: core.TrapEventIntrusion})
	if len(intrusions) != 3 {
		t.Fatalf("intrusion events = %d, want 3", len(intrusions))
	}
	outcomes := map[string]int{}
	for _, ev := range intrusions {
		_, outcome, _ := strings.Cut(ev.CredentialUsed, " · ")
		outcomes[outcome]++
		if ev.SelfTest {
			t.Error("forged self-test recorded as self_test")
		}
	}
	if outcomes["password mismatch"] != 2 || outcomes["no password"] != 1 {
		t.Errorf("login outcomes = %v", outcomes)
	}
	recon := f.events(store.TrapEventFilter{Kind: core.TrapEventRecon})
	if len(recon) != 1 || recon[0].TrapID != "" || recon[0].Tier != core.TrapTierExternal || recon[0].CredentialUsed != "postgres:postgres" {
		t.Fatalf("recon events = %+v", recon)
	}
	if strings.Contains(eventJSON(t, recon[0]), "example-nondecoy-password") {
		t.Fatal("non-decoy password stored")
	}
	if n := len(f.notif.list()); n != 1 {
		t.Fatalf("notifications = %d, want 1 (one source, and none for the non-decoy login)", n)
	}
}

// --- SMTP ---

func TestProtocolListener_SMTPDecoyLogin_SwallowsMessageAndNeverRelays(t *testing.T) {
	f := newListenerFixture(t)
	user, password := f.smtpLogin()
	tw := newTripwire(t)
	addr, stop := startListener(t, f.rec, ListenerConfig{}, ValueKindSMTP)

	c := dialSMTP(t, addr)
	ehlo := c.cmd("EHLO client.example.com", "250")
	if !strings.Contains(strings.Join(ehlo, "\n"), "AUTH PLAIN LOGIN") {
		t.Fatalf("EHLO reply = %q", ehlo)
	}
	c.cmd("AUTH LOGIN", "334")
	c.cmd(b64(user), "334")
	c.cmd(b64(password), "235")
	c.cmd("MAIL FROM:<ops@example.com>", "250")
	c.cmd("RCPT TO:<finance@corp.test>", "250")
	c.cmd("RCPT TO:<probe@[127.0.0.1]>", "250")
	c.cmd("DATA", "354")
	for _, line := range []string{
		"From: ops@example.com",
		"To: finance@corp.test",
		"Subject: invoice batch",
		"X-Mailer: mailer.test 2.1",
		"X-Callback: http://" + tw.addr() + "/hit",
		"",
		"body-marker-unique-0c4f",
		".",
	} {
		c.write(line)
	}
	if reply := c.expect("250"); !strings.Contains(reply[0], "queued as") {
		t.Fatalf("DATA reply = %q", reply)
	}
	c.cmd("QUIT", "221")
	stop()
	time.Sleep(100 * time.Millisecond)
	if n := tw.hits.Load(); n != 0 {
		t.Fatalf("listener made %d outbound connections", n)
	}

	evs := f.events(store.TrapEventFilter{TrapID: f.trap.ID})
	if len(evs) != 1 {
		t.Fatalf("events = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Kind != core.TrapEventIntrusion || ev.RoutePath != "smtp:auth" || ev.CredentialUsed != "smtp:"+user+" · password match" {
		t.Fatalf("event = %+v", ev)
	}
	for k, want := range map[string]string{
		"smtp.ehlo":           "client.example.com",
		"smtp.auth_user.1":    user,
		"smtp.mail_from":      "ops@example.com",
		"smtp.rcpt.1":         "finance@corp.test",
		"smtp.rcpt.2":         "probe@[127.0.0.1]",
		"smtp.header.subject": "invoice batch",
	} {
		if ev.Headers[k] != want {
			t.Errorf("headers[%s] = %q, want %q", k, ev.Headers[k], want)
		}
	}
	if ev.UserAgent != "mailer.test 2.1" || !strings.Contains(ev.RequestSummary, "2 recipients") || !strings.Contains(ev.RequestSummary, "1 message discarded") {
		t.Errorf("client/summary = %q / %q", ev.UserAgent, ev.RequestSummary)
	}
	raw := eventJSON(t, ev)
	for _, leaked := range []string{password, "body-marker-unique-0c4f", "X-Callback"} {
		if strings.Contains(raw, leaked) {
			t.Errorf("event stores %q", leaked)
		}
	}
	alerts := f.notif.list()
	if len(alerts) != 1 || !strings.Contains(alerts[0].Intrusion.IntelBrief, "smtp · listener[.]example[.]com:587") {
		t.Fatalf("alerts = %+v", alerts)
	}
}

func TestProtocolListener_SMTPNonDecoyAndRelayProbe_ReconOnly(t *testing.T) {
	f := newListenerFixture(t)
	addr, stop := startListener(t, f.rec, ListenerConfig{}, ValueKindSMTP)

	// Non-decoy AUTH PLAIN: rejected; mail commands need authentication.
	c := dialSMTP(t, addr)
	c.cmd("EHLO scanner.example.com", "250")
	c.cmd("AUTH PLAIN "+b64("\x00someone@example.com\x00example-nondecoy-pass"), "535")
	c.cmd("MAIL FROM:<someone@example.com>", "530")
	c.cmd("RCPT TO:<target@corp.test>", "530")
	c.cmd("DATA", "530")
	c.cmd("QUIT", "221")

	// Open-relay probe without AUTH.
	r := dialSMTP(t, addr)
	r.cmd("HELO relay-check.example.com", "250")
	r.cmd("MAIL FROM:<a@example.test>", "530")
	r.cmd("RCPT TO:<b@corp.test>", "530")
	r.cmd("QUIT", "221")

	// Three failed logins end the session.
	x := dialSMTP(t, addr)
	x.cmd("EHLO x.example.com", "250")
	x.cmd("AUTH PLAIN "+b64("\x00a@example.test\x00p1"), "535")
	x.cmd("AUTH PLAIN "+b64("\x00a@example.test\x00p2"), "535")
	x.write("AUTH PLAIN " + b64("\x00a@example.test\x00p3"))
	x.expect("535")
	x.expect("421")
	stop()

	recon := f.events(store.TrapEventFilter{Kind: core.TrapEventRecon})
	if len(recon) != 3 {
		t.Fatalf("recon events = %d, want 3", len(recon))
	}
	routes := map[string]int{}
	for _, ev := range recon {
		routes[ev.RoutePath]++
		if ev.TrapID != "" || ev.Tier != core.TrapTierExternal {
			t.Errorf("non-decoy event bound to a trap: %+v", ev)
		}
		if strings.Contains(eventJSON(t, ev), "example-nondecoy-pass") {
			t.Error("non-decoy password stored")
		}
	}
	if routes["smtp:auth"] != 2 || routes["smtp:relay"] != 1 {
		t.Errorf("routes = %v", routes)
	}
	if n := len(f.notif.list()); n != 0 {
		t.Fatalf("non-decoy sessions sent %d notifications", n)
	}
}

// --- False-positive classes ---

// A public secret-scanning service that validates a leaked decoy login is a public leak, as it is for
// HTTP values: recorded against the placement, never an intrusion alert, and not counted as a network
// that used the token.
func TestProtocolListener_SecretScannerLoginIsPublicLeakNotIntrusion(t *testing.T) {
	f := newListenerFixture(t)
	pgUser, pgPass := f.pgLogin()
	smtpUser, smtpPass := f.smtpLogin()
	pgAddr, stopPG := startListener(t, f.rec, ListenerConfig{}, ValueKindPostgres)
	smtpAddr, stopSMTP := startListener(t, f.rec, ListenerConfig{}, ValueKindSMTP)

	c := dialPG(t, pgAddr)
	c.startup("user", pgUser, "database", "app_prod", "application_name", "trufflehog-verify")
	if typ, _, err := c.read(); err != nil || typ != 'R' {
		t.Fatalf("no password request: %q %v", typ, err)
	}
	c.send('p', cstr(pgPass))
	if codes := c.readUntilReady(); len(codes) != 0 {
		t.Fatalf("decoy login rejected: %v", codes)
	}
	c.send('X', nil)
	c.expectClosed()

	s := dialSMTP(t, smtpAddr)
	s.cmd("EHLO gitguardian-validity.example.com", "250")
	s.cmd("AUTH PLAIN "+b64("\x00"+smtpUser+"\x00"+smtpPass), "235")
	s.cmd("QUIT", "221")
	stopPG()
	stopSMTP()

	evs := f.events(store.TrapEventFilter{TrapID: f.trap.ID})
	if len(evs) != 2 {
		t.Fatalf("events = %d, want 2", len(evs))
	}
	routes := map[string]bool{}
	for _, ev := range evs {
		routes[ev.RoutePath] = true
		if ev.Kind != core.TrapEventPublicLeak || !ev.PublicScanner || ev.Tier != core.TrapTierInternal {
			t.Errorf("scanner login event = kind %s scanner %v tier %s, want public_leak on the internal placement", ev.Kind, ev.PublicScanner, ev.Tier)
		}
		raw := eventJSON(t, ev)
		for _, secret := range []string{pgPass, smtpPass} {
			if strings.Contains(raw, secret) {
				t.Error("scanner event stores a decoy password")
			}
		}
	}
	if !routes["postgres:login"] || !routes["smtp:auth"] {
		t.Errorf("routes = %v", routes)
	}
	if n := len(f.notif.list()); n != 0 {
		t.Fatalf("scanner logins sent %d notifications", n)
	}
	if n := len(f.rec.ActiveIntrusions()); n != 0 {
		t.Fatalf("scanner logins raised %d intrusions", n)
	}

	// A later real use from a documentation network counts only itself.
	ev := core.TrapTriggerEvent{ID: "evt_after_scanner", TrapID: f.trap.ID, SourceIP: "203.0.113.40", Kind: core.TrapEventIntrusion, TriggeredAt: f.clock.Now()}
	if intel := f.rec.collectUseIntel(context.Background(), f.trap, ev, eventContext{valueKind: ValueKindPostgres}); intel.Networks != 1 || !intel.FirstUseAt.IsZero() {
		t.Fatalf("use intel after scanner logins = %+v, want 1 network and no earlier use", intel)
	}
}

// --- Bounds ---

func TestProtocolListener_ConnectionCapTimeoutsAndOversizeInput(t *testing.T) {
	f := newListenerFixture(t)

	t.Run("connection cap", func(t *testing.T) {
		addr, _ := startListener(t, f.rec, ListenerConfig{MaxConns: 1}, ValueKindPostgres)
		holder := dialPG(t, addr)
		time.Sleep(100 * time.Millisecond) // let the listener accept the first connection
		busy := dialPG(t, addr)
		if code := busy.readError(); code != "53300" {
			t.Fatalf("busy code = %s", code)
		}
		if n := busy.expectClosed(); n != 0 {
			t.Fatalf("busy connection received %d more bytes", n)
		}
		_ = holder.conn.Close()
	})

	t.Run("idle timeout", func(t *testing.T) {
		addr, _ := startListener(t, f.rec, ListenerConfig{IdleTimeout: 150 * time.Millisecond}, ValueKindPostgres)
		started := time.Now()
		dialPG(t, addr).expectClosed()
		if d := time.Since(started); d > 3*time.Second {
			t.Fatalf("idle connection closed after %s", d)
		}
	})

	t.Run("session timeout", func(t *testing.T) {
		addr, _ := startListener(t, f.rec, ListenerConfig{IdleTimeout: time.Second, SessionTimeout: 300 * time.Millisecond}, ValueKindSMTP)
		c := dialSMTP(t, addr)
		started := time.Now()
		for time.Since(started) < 5*time.Second {
			if _, err := io.WriteString(c.conn, "NOOP\r\n"); err != nil {
				break
			}
			if _, err := readSMTPLine(c.r); err != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if d := time.Since(started); d > 3*time.Second {
			t.Fatalf("session lasted %s", d)
		}
	})

	t.Run("oversize startup and password", func(t *testing.T) {
		addr, stop := startListener(t, f.rec, ListenerConfig{}, ValueKindPostgres)
		c := dialPG(t, addr)
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[:4], 0x00ffffff)
		binary.BigEndian.PutUint32(hdr[4:], 3<<16)
		_, _ = c.conn.Write(hdr[:])
		if n := c.expectClosed(); n != 0 {
			t.Fatalf("oversize startup answered with %d bytes", n)
		}

		p := dialPG(t, addr)
		p.startup("user", "example_user")
		if typ, _, err := p.read(); err != nil || typ != 'R' {
			t.Fatalf("no password request: %q %v", typ, err)
		}
		var msg [5]byte
		msg[0] = 'p'
		binary.BigEndian.PutUint32(msg[1:], 1<<20)
		_, _ = p.conn.Write(msg[:])
		if n := p.expectClosed(); n != 0 {
			t.Fatalf("oversize password answered with %d bytes", n)
		}
		stop()
		if n := len(f.events(store.TrapEventFilter{Kind: core.TrapEventRecon, Since: f.clock.Now()})); n != 0 {
			t.Fatalf("oversize input recorded %d events", n)
		}
	})

	t.Run("per-connection byte cap", func(t *testing.T) {
		addr, _ := startListener(t, f.rec, ListenerConfig{ConnBytes: 256}, ValueKindSMTP)
		c := dialSMTP(t, addr)
		closed := false
		for i := 0; i < 200; i++ {
			if _, err := io.WriteString(c.conn, "NOOP\r\n"); err != nil {
				closed = true
				break
			}
			if _, err := readSMTPLine(c.r); err != nil {
				closed = true
				break
			}
		}
		if !closed {
			t.Fatal("connection survived past its byte cap")
		}
	})

	t.Run("daily byte cap", func(t *testing.T) {
		addr, _ := startListener(t, f.rec, ListenerConfig{DailyBytes: 64}, ValueKindPostgres)
		first := dialPG(t, addr)
		first.startup("user", "example_user", "application_name", strings.Repeat("a", 120))
		first.expectClosed()
		second := dialPG(t, addr)
		_, _ = second.conn.Write(pgStartupPacket("user", "example_user"))
		if n := second.expectClosed(); n != 0 {
			t.Fatalf("listener answered %d bytes after the daily cap", n)
		}
	})

	t.Run("smtp line and recipient caps", func(t *testing.T) {
		g := newListenerFixture(t)
		user, password := g.smtpLogin()
		addr, _ := startListener(t, g.rec, ListenerConfig{MaxRecipients: 2}, ValueKindSMTP)
		c := dialSMTP(t, addr)
		c.cmd("EHLO client.example.com", "250")
		c.cmd("AUTH PLAIN "+b64("\x00"+user+"\x00"+password), "235")
		c.cmd("MAIL FROM:<ops@example.com>", "250")
		c.cmd("RCPT TO:<a@corp.test>", "250")
		c.cmd("RCPT TO:<b@corp.test>", "250")
		c.cmd("RCPT TO:<c@corp.test>", "452")
		c.cmd("NOOP "+strings.Repeat("x", 2000), "500")
		c.expectClosedSMTP()
	})

	t.Run("postgres query cap", func(t *testing.T) {
		g := newListenerFixture(t)
		user, password := g.pgLogin()
		addr, stop := startListener(t, g.rec, ListenerConfig{MaxQueries: 2}, ValueKindPostgres)
		c := dialPG(t, addr)
		c.startup("user", user)
		c.read()
		c.send('p', cstr(password))
		c.readUntilReady()
		c.send('Q', cstr("SELECT 1"))
		c.readUntilReady()
		c.send('Q', cstr("SELECT 2"))
		c.readUntilReady()
		if code := c.readError(); code != "57P01" {
			t.Fatalf("cap code = %s", code)
		}
		if n := c.expectClosed(); n != 0 {
			t.Fatalf("listener sent %d bytes after the query cap", n)
		}
		stop()
		evs := g.events(store.TrapEventFilter{TrapID: g.trap.ID})
		if len(evs) != 1 || evs[0].Headers["pg.query.2"] != "SELECT 2" || evs[0].Headers["pg.query.3"] != "" {
			t.Fatalf("events = %+v", evs)
		}
	})

	t.Run("recon cap per day", func(t *testing.T) {
		g := newListenerFixture(t)
		addr, stop := startListener(t, g.rec, ListenerConfig{ReconPerDay: 1}, ValueKindPostgres)
		for i := 0; i < 3; i++ {
			c := dialPG(t, addr)
			c.startup("user", "postgres")
			c.read()
			c.send('p', cstr("example-password"))
			c.readError()
			c.expectClosed()
		}
		stop()
		if n := len(g.events(store.TrapEventFilter{Kind: core.TrapEventRecon})); n != 1 {
			t.Fatalf("recon events = %d, want 1", n)
		}
	})
}

func (c *smtpTestClient) expectClosedSMTP() {
	c.t.Helper()
	if n := drainUntilClosed(c.t, c.conn, c.r); n != 0 {
		c.t.Fatalf("listener sent %d more bytes", n)
	}
}

// --- No outbound code ---

// TestProtocolListener_SourceHasNoOutboundCalls guards the "inbound only" rule: the listener source
// must not import client packages or call any dial or lookup function.
func TestProtocolListener_SourceHasNoOutboundCalls(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "listener.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range file.Imports {
		switch strings.Trim(imp.Path.Value, `"`) {
		case "net/http", "net/smtp", "net/rpc", "net/mail", "crypto/tls", "os/exec", "os", "syscall":
			t.Errorf("listener.go imports %s", imp.Path.Value)
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := sel.Sel.Name
		if strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Lookup") || strings.HasPrefix(name, "Resolve") || name == "Dialer" {
			t.Errorf("listener.go calls %s at %s", name, fset.Position(sel.Pos()))
		}
		return true
	})
}

// --- Self-test and per-source logins ---

func TestRunProtocolSelfTest_RecordsSelfTestOnly(t *testing.T) {
	ctx := context.Background()
	f := newListenerFixture(t)

	results, err := RunProtocolSelfTest(ctx, f.st, f.trap, testValuesHMAC)
	if err != nil {
		t.Fatalf("RunProtocolSelfTest: %v", err)
	}
	if len(results) != 2 || results[0].Kind != ValueKindPostgres || results[1].Kind != ValueKindSMTP {
		t.Fatalf("results = %+v", results)
	}
	if results[0].DefangedURL != "listener[.]example[.]com:5432" || results[1].DefangedURL != "listener[.]example[.]com:587" {
		t.Errorf("defanged endpoints = %q, %q", results[0].DefangedURL, results[1].DefangedURL)
	}
	for _, r := range results {
		if !r.EventRecorded || r.EventID == "" {
			t.Errorf("self-test %s not recorded: %+v", r.Kind, r)
		}
	}
	// Without a configured secret an ephemeral one is used.
	if again, err := RunProtocolSelfTest(ctx, f.st, f.trap, nil); err != nil || len(again) != 2 {
		t.Fatalf("self-test without secret: %v %+v", err, again)
	}
	// HTTP-only traps have no login kinds.
	if none, err := RunProtocolSelfTest(ctx, f.st, core.IssuedTrap{ID: "trap_http"}, nil); err != nil || none != nil {
		t.Fatalf("http-only trap: %v %+v", err, none)
	}

	all := f.events(store.TrapEventFilter{TrapID: f.trap.ID})
	if len(all) != 4 {
		t.Fatalf("events = %d, want 4", len(all))
	}
	for _, ev := range all {
		if ev.Kind != core.TrapEventSelfTest || !ev.SelfTest {
			t.Errorf("self-test recorded as %s", ev.Kind)
		}
	}
	if n := len(f.notif.list()); n != 0 {
		t.Fatalf("self-test sent %d notifications", n)
	}
	digest, err := BuildReconDigest(ctx, f.st, time.Now().UTC().Add(time.Minute))
	if err != nil || digest.TotalHits != 0 || len(digest.ValueUses) != 0 {
		t.Fatalf("self-test reached the recon digest: %+v %v", digest, err)
	}
}

func TestProtocolListener_PerSourceLoginIsExternalValueUsed(t *testing.T) {
	p := newPerSourceFixture(t, true)
	_, body := p.read("/.env", "203.0.113.7", p.routeKey)
	user, password, _, _ := parseDatabaseURL(t, envValue(t, body, "\n", "DATABASE_URL"))
	smtpUser, smtpPass := envValue(t, body, "\n", "SMTP_USER"), envValue(t, body, "\n", "SMTP_PASS")
	p.clock.Advance(82 * time.Second)

	pgAddr, stopPG := startListener(t, p.rec, ListenerConfig{}, ValueKindPostgres)
	c := dialPG(t, pgAddr)
	c.startup("user", user, "database", "app_prod")
	c.read()
	c.send('p', cstr(password))
	if codes := c.readUntilReady(); len(codes) != 0 {
		t.Fatalf("per-source login rejected: %v", codes)
	}
	c.send('X', nil)
	_ = c.conn.Close()
	stopPG()

	smtpAddr, stopSMTP := startListener(t, p.rec, ListenerConfig{}, ValueKindSMTP)
	s := dialSMTP(t, smtpAddr)
	s.cmd("EHLO client.example.com", "250")
	s.cmd("AUTH PLAIN "+b64("\x00"+smtpUser+"\x00"+smtpPass), "235")
	s.cmd("QUIT", "221")
	stopSMTP()

	uses := p.events(core.TrapEventExternalValueUsed)
	if len(uses) != 2 {
		t.Fatalf("external_value_used events = %d, want 2", len(uses))
	}
	kinds := map[string]bool{}
	for _, ev := range uses {
		kinds[ev.Headers[intelValueKind]] = true
		if !IsExternalValueUse(ev) {
			t.Errorf("sign-in is not a value use: %+v", ev)
		}
		if ev.RoutePath != "/.env" || ev.Headers[intelReadNetwork] != "203.0.113.0/24" || ev.Headers[intelUseNetwork] != "127.0.0.0/24" {
			t.Errorf("use event = %+v", ev)
		}
		if ev.Tier != core.TrapTierExternal || strings.Contains(eventJSON(t, ev), password) || strings.Contains(eventJSON(t, ev), smtpPass) {
			t.Errorf("use event tier/password: %+v", ev)
		}
	}
	if !kinds[ValueKindPostgres] || !kinds[ValueKindSMTP] {
		t.Errorf("value kinds = %v", kinds)
	}
	if n := len(p.notif.list()); n != 0 {
		t.Fatalf("external value use sent %d notifications", n)
	}
}

// TestProtocolListener_ShutdownWaitsForSessions checks that cancelling serve closes open sessions
// and returns only after they are recorded.
func TestProtocolListener_ShutdownWaitsForSessions(t *testing.T) {
	f := newListenerFixture(t)
	user, password := f.pgLogin()
	addr, stop := startListener(t, f.rec, ListenerConfig{IdleTimeout: 30 * time.Second}, ValueKindPostgres)
	c := dialPG(t, addr)
	c.startup("user", user)
	c.read()
	c.send('p', cstr(password))
	c.readUntilReady()

	started := time.Now()
	stop()
	if d := time.Since(started); d > 5*time.Second {
		t.Fatalf("shutdown took %s", d)
	}
	if n := len(f.events(store.TrapEventFilter{TrapID: f.trap.ID, Kind: core.TrapEventIntrusion})); n != 1 {
		t.Fatalf("open session recorded %d events at shutdown", n)
	}
	if n := c.expectClosed(); n != 0 {
		t.Fatalf("listener sent %d bytes at shutdown", n)
	}
}
