package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/netip"
	"net/textproto"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

var abuseNow = time.Date(2026, 4, 20, 18, 0, 0, 0, time.UTC)

// abuseTestLogs writes logs of web-01 (203.0.113.10) with attackers from three networks, and others whom KYUU must not report.
func abuseTestLogs(t *testing.T) (access, auth string) {
	t.Helper()
	var web, ssh, older strings.Builder
	at := abuseNow.Add(-5 * time.Hour)
	get := func(ip, target string, status int) {
		at = at.Add(2 * time.Second)
		fmt.Fprintf(&web, "%s - - [%s] \"GET %s HTTP/1.1\" %d 153 \"-\" \"Mozilla/5.0 (X11; Linux x86_64)\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), target, status)
	}
	scan := func(ip string) {
		for _, p := range []string{"/.env", "/.git/config", "/wp-config.php.bak", "/.aws/credentials", "/backup.sql", "/config.json", "/.ssh/id_rsa", "/server-status", "/actuator/env", "/phpinfo.php"} {
			get(ip, p+"?to=203.0.113.10&site=web-01.example.test&token=s3cr3t-of-a-user", 404)
		}
	}
	login := func(ip, text string) {
		at = at.Add(2 * time.Second)
		fmt.Fprintf(&ssh, "%s web-01 sshd[811]: "+text+"\n", at.Format("2006-01-02T15:04:05.000000Z07:00"), ip)
	}
	for _, p := range []string{"/", "/blog", "/about", "/jobs", "/prices"} { // people
		get("2001:db8:1::5", p, 200)
	}
	scan("198.51.100.7")
	older, web = web, strings.Builder{} // log rotation
	scan("198.51.100.8")
	scan("192.0.2.200")     // nobody answers for it
	scan("203.0.113.99")    // the owner looks what a stranger sees
	scan("10.0.0.4")        // from inside
	scan("104.16.1.1")      // Cloudflare in front of the site
	scan("203.0.113.77")    // in ignore_cidrs
	scan("2001:db8:7:1::9") // refuses the letter
	for i := range 30 {
		login("192.0.2.50", "Failed password for invalid user admin"+fmt.Sprint(i)+" from %s port 40022 ssh2")
	}
	for range 30 {
		login("192.0.2.51", "Failed password for root from %s port 40022 ssh2")
	}
	login("192.0.2.51", "Accepted password for root from %s port 40022 ssh2")
	login("203.0.113.99", "Accepted publickey for ops from %s port 50022 ssh2: ED25519 SHA256:x")

	dir := t.TempDir()
	access, auth = filepath.Join(dir, "access.log"), filepath.Join(dir, "auth.log")
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, err := io.WriteString(z, older.String())
	if err := errors.Join(err, z.Close(), os.WriteFile(access+".2.gz", packed.Bytes(), 0o600),
		os.WriteFile(access, []byte(web.String()), 0o600), os.WriteFile(auth, []byte(ssh.String()), 0o600)); err != nil {
		t.Fatal(err)
	}
	return access, auth
}

// testRegistry answers like the address registries.
func testRegistry(t *testing.T) *abuse.Registry {
	t.Helper()
	network := func(first, last, name, box, technical string) string {
		return fmt.Sprintf(`{"startAddress": %q, "endAddress": %q, "name": %q, "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting"]]],
			"entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", %q]]]}]}, {"roles": ["technical"], "vcardArray": ["vcard", [["email", {}, "text", %q]]]}]}`,
			first, last, name, box, technical)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := ""
		switch path := r.URL.Path; {
		case path == "/ipv4.json", path == "/ipv6.json":
			answer = `{"services": [[["192.0.0.0/8", "198.0.0.0/8", "2001::/16"], ["https://` + r.Host + `/"]]]}`
		case strings.HasPrefix(path, "/ip/198.51.100."):
			answer = network("198.51.100.0", "198.51.100.255", "EXAMPLE-1", "abuse@one.example.test", "noc@one.example.test")
		case path == "/ip/192.0.2.50":
			answer = network("192.0.2.0", "192.0.2.127", "EXAMPLE-2", "abuse@digitalocean.com", "noc@digitalocean.com")
		case path == "/ip/192.0.2.200":
			answer = network("192.0.2.128", "192.0.2.255", "EXAMPLE-3", "hostmaster@ripe.net", "ops@ripe.net")
		case strings.HasPrefix(path, "/ip/2001:db8:7:1:"):
			answer = network("2001:db8:7::", "2001:db8:7:ffff:ffff:ffff:ffff:ffff", "EXAMPLE-4", "ipas@cnnic.cn", "abuse@four.example.test")
		default:
			t.Errorf("the registry was asked for %s", path)
			http.NotFound(w, r)
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return &abuse.Registry{Client: srv.Client(), Bootstrap: srv.URL + "/", Pause: time.Nanosecond}
}

// mailServers stands in for all mail servers. It refuses letters for one address.
type mailServers struct {
	t       *testing.T
	cert    tls.Certificate
	refused string
	mu      sync.Mutex
	letters []string
}

func newMailServers(t *testing.T) *mailServers {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS() // for its certificate
	defer srv.Close()
	return &mailServers{t: t, cert: srv.TLS.Certificates[0], refused: "abuse@four.example.test"}
}

func (s *mailServers) use(m *abuse.Mailer) {
	m.MX = func(_ context.Context, domain string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx." + domain + "."}}, nil
	}
	m.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.25")}, nil
	}
	m.Dial = func(_ context.Context, _, address string) (net.Conn, error) {
		if address != "198.51.100.25:25" {
			return nil, fmt.Errorf("dialed %s", address)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		defer func() { _ = l.Close() }()
		client, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			return nil, err
		}
		server, err := l.Accept()
		if err != nil {
			return nil, err
		}
		go s.serve(server)
		return client, nil
	}
}

func (s *mailServers) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	c := textproto.NewConn(conn)
	_ = c.PrintfLine("220 mx ready")
	for {
		line, err := c.ReadLine()
		if err != nil {
			return
		}
		switch verb, rest, _ := strings.Cut(line, " "); verb {
		case "EHLO":
			if rest != "web-01.example.test" {
				s.t.Errorf("the mail server was greeted by %q", rest)
			}
			_ = c.PrintfLine("250-mx\r\n250 STARTTLS")
		case "STARTTLS":
			_ = c.PrintfLine("220 go on")
			secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			conn, c = secure, textproto.NewConn(secure)
		case "RCPT":
			if s.refused != "" && strings.Contains(rest, s.refused) {
				_ = c.PrintfLine("550 5.1.1 no such user")
				continue
			}
			_ = c.PrintfLine("250 ok")
		case "DATA":
			_ = c.PrintfLine("354 go on")
			body, err := io.ReadAll(c.DotReader())
			if err != nil {
				return
			}
			s.mu.Lock()
			s.letters = append(s.letters, string(body))
			s.mu.Unlock()
			_ = c.PrintfLine("250 2.0.0 queued as 4F1C")
		case "QUIT":
			_ = c.PrintfLine("221 bye")
			return
		default:
			_ = c.PrintfLine("250 ok")
		}
	}
}

// KYUU reports attackers but not the owner, tells the networks nothing about the server, and sends nothing before a person agrees.
func TestAbuseReports(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.test", PublicIP: "203.0.113.10"})
	cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths = nil, nil
	cfg.AutoDefense.IgnoreCIDRs = []string{"203.0.113.77"}
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.Now = func() time.Time { return abuseNow }
	servers := newMailServers(t)
	opts := AbuseOptions{Registry: testRegistry(t), Mailer: servers.use}
	access, auth := abuseTestLogs(t)
	opts.AccessLogs, opts.SSHLogs = []string{access}, []string{auth}

	prepared, err := RunAbusePrepare(ctx, g, opts)
	if err != nil {
		t.Fatal(err)
	}
	about := make(map[string]string) // what each letter is about
	ids := make(map[string]int64)
	for _, r := range prepared.Reports {
		var who []string
		for _, s := range r.Sources {
			who = append(who, s.Address)
		}
		to := strings.Join(r.To, " ") + r.Form
		about[to], ids[to] = strings.Join(who, " "), r.ID
	}
	want := map[string]string{
		"abuse@one.example.test":                             "198.51.100.7 198.51.100.8",
		"https://www.digitalocean.com/company/contact/abuse": "192.0.2.50",
		"abuse@four.example.test":                            "2001:db8:7:1::/64",
	}
	if !reflect.DeepEqual(about, want) {
		t.Errorf("letters about %v", about)
	}
	why := make(map[string]string)
	for _, l := range prepared.LeftOut {
		why[l.Address] = l.Why
	}
	if want := map[string]string{
		"192.0.2.200": abuse.WhyNobody, "203.0.113.99": abuse.WhySignedIn, "10.0.0.4": abuse.WhyOwn, "104.16.1.1": abuse.WhyProxy,
		"203.0.113.77": abuse.WhyOwn, "192.0.2.51": abuse.WhySignedIn,
	}; !reflect.DeepEqual(why, want) {
		t.Errorf("left out %v", why)
	}
	files, _ := filepath.Glob(filepath.Join(prepared.Folder, "*"))
	if len(files) != 6 {
		t.Errorf("files %v", files)
	}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"203.0.113.10", "web-01", "s3cr3t"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s has %q", filepath.Base(name), secret)
			}
		}
	}

	// Without the settings, or without a person who agrees, nothing leaves.
	send := func(opts AbuseOptions, answer string, change func(*GlobalOptions)) ([]core.AbuseReport, error) {
		t.Helper()
		opts.Mailer, opts.Pause = servers.use, time.Nanosecond
		g := g
		g.NonInteractive, g.Yes, g.Stdin = false, false, strings.NewReader(answer)
		if change != nil {
			change(&g)
		}
		return RunAbuseSend(ctx, g, opts)
	}
	all := AbuseOptions{All: true}
	if _, err := send(all, "y\n", nil); err == nil || !strings.Contains(err.Error(), "abuse.name, abuse.from") {
		t.Errorf("send without settings: %v", err)
	}
	cfg.Abuse = core.AbuseConfig{Name: "Ada Example", From: "ada@example.test", Method: core.AbuseByDirect, Helo: "web-01.example.test"}
	savePartialAuditConfig(t, cfgPath, &cfg)
	for name, answer := range map[string]string{"no": "n\n", "nothing": "", "enter": "\n"} {
		if _, err := send(all, answer, nil); !errors.Is(err, ErrNotConfirmed) {
			t.Errorf("answer %s: %v", name, err)
		}
	}
	if _, err := send(all, "y\n", func(g *GlobalOptions) { g.NonInteractive = true }); !errors.Is(err, ErrNotConfirmed) {
		t.Errorf("without a terminal: %v", err)
	}
	if _, err := send(AbuseOptions{IDs: []int64{ids["https://www.digitalocean.com/company/contact/abuse"]}}, "y\n", nil); err == nil {
		t.Error("a letter for a form went out by mail")
	}
	if len(servers.letters) != 0 {
		t.Fatalf("%d letters left", len(servers.letters))
	}

	sent, err := send(all, "y\n", nil)
	if err == nil || len(sent) != 2 {
		t.Fatalf("sent %+v, %v", sent, err)
	}
	status := make(map[string]string)
	for _, r := range sent {
		status[r.To[0]] = string(r.Status) + ": " + r.Answer
	}
	if want := map[string]string{"abuse@one.example.test": "sent: 2.0.0 queued as 4F1C", "abuse@four.example.test": "refused: four.example.test: 550 5.1.1 no such user"}; !reflect.DeepEqual(status, want) {
		t.Errorf("status %v", status)
	}
	if len(servers.letters) != 1 {
		t.Fatalf("%d letters arrived", len(servers.letters))
	}
	letter, err := mail.ReadMessage(strings.NewReader(servers.letters[0]))
	if err != nil {
		t.Fatal(err)
	}
	if from, to := letter.Header.Get("From"), letter.Header.Get("To"); from != `"Ada Example" <ada@example.test>` || to != "abuse@one.example.test" {
		t.Errorf("from %s to %s", from, to)
	}
	body, _ := io.ReadAll(letter.Body)
	_, text, _ := strings.Cut(string(body), "\n\n")
	text, _, _ = strings.Cut(text, "\n--")
	plain, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(text, "\n", ""))
	if err != nil || !strings.Contains(string(plain), "198.51.100.8\r\n") {
		t.Errorf("text %q, %v", plain, err)
	}

	// What went out does not go out again.
	if _, err := send(AbuseOptions{IDs: []int64{ids["abuse@one.example.test"]}}, "y\n", nil); err == nil || len(servers.letters) != 1 {
		t.Errorf("sent twice: %v", err)
	}
	again, err := RunAbusePrepare(ctx, g, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range again.Reports {
		if len(r.To) > 0 && r.To[0] == "abuse@one.example.test" {
			t.Errorf("reported again: %+v", r)
		}
	}

	// What a person chose on the page goes out once.
	servers.refused = ""
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := newAbuseService(ctx, g, &cfg, st, opts, func(line string) { t.Error(line) }, func() {})
	defer svc.Close()
	waiting, err := st.ListAbuseReports(ctx, core.AbuseReady)
	i := slices.IndexFunc(waiting, func(r core.AbuseReport) bool { return slices.Contains(r.To, "abuse@four.example.test") })
	if err != nil || i < 0 {
		t.Fatalf("waiting %+v, %v", waiting, err)
	}
	for try, sent := range []bool{true, false} {
		err := svc.Send(ctx, []int64{waiting[i].ID}, "tester")
		for svc.State().Working != "" {
			time.Sleep(time.Millisecond)
		}
		if (err == nil) != sent || len(servers.letters) != 2 {
			t.Errorf("try %d: %d letters, %v", try, len(servers.letters), err)
		}
	}
}

// A letter built from KYUU's own records (without log files) must never reveal a decoy token or hint at a decoy.
func TestAbuseLetterFromRecordsHidesDecoy(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.org", PublicIP: "203.0.113.10"})
	cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths = nil, nil
	savePartialAuditConfig(t, cfgPath, &cfg)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const decoyToken = "tok_0123456789abcdef"
	if err := st.SaveTrap(ctx, core.IssuedTrap{
		ID:          "trap-1",
		TokenID:     decoyToken,
		PluginID:    "trap.fake_env",
		Tier:        core.TrapTierInternal,
		TargetID:    "web-01",
		Host:        "web-01.example.org",
		Location:    "/srv/app/.env",
		CallbackURL: "https://canary.example.org/canary/internal/" + decoyToken,
		Active:      true,
		CreatedAt:   abuseNow.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID:             "ev-1",
		TrapID:         "trap-1",
		TokenID:        decoyToken,
		Tier:           core.TrapTierInternal,
		Kind:           core.TrapEventIntrusion,
		Host:           "web-01.example.org",
		SourceIP:       "198.51.100.7",
		UserAgent:      "curl/8.4.0",
		CredentialUsed: "ak_" + decoyToken,
		RoutePath:      "/canary/internal/" + decoyToken + "/sync",
		RequestSummary: "POST /canary/internal/" + decoyToken + "/sync",
		TriggeredAt:    abuseNow.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutEnforcementRecord(ctx, core.EnforcementRecord{
		ID:        "enf_0123456789ab",
		Key:       "block:198.51.100.8",
		Kind:      "block_source",
		TargetID:  "web-01",
		Subject:   "198.51.100.8",
		Summary:   "Triggered internal decoy on web-01",
		Status:    core.EnforcementPending,
		Verdict:   "execute",
		Deed:      core.DeedDecoy,
		CreatedAt: abuseNow.Add(-1 * time.Hour),
		UpdatedAt: abuseNow.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.Now = func() time.Time { return abuseNow }
	prepared, err := RunAbusePrepare(ctx, g, AbuseOptions{Registry: testRegistry(t)})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Reports) != 1 || len(prepared.Reports[0].Sources) != 2 {
		t.Fatalf("reports = %+v", prepared.Reports)
	}
	for _, path := range []string{prepared.Reports[0].Letter, prepared.Reports[0].Evidence} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ToLower(string(raw))
		for _, forbidden := range []string{decoyToken, "decoy", "canary", "honeypot", "web-01", "203.0.113.10"} {
			if strings.Contains(text, strings.ToLower(forbidden)) {
				t.Errorf("%s leaked %q:\n%s", filepath.Base(path), forbidden, raw)
			}
		}
	}
}

// Preparing letters for one period must not throw away waiting letters from another period.
func TestAbuseReplacePreservesOtherPeriods(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.org", PublicIP: "203.0.113.10"})
	cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths = nil, nil
	savePartialAuditConfig(t, cfgPath, &cfg)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	day1 := abuseNow.Add(-36 * time.Hour)
	day2 := abuseNow.Add(-2 * time.Hour)
	for i, at := range []time.Time{day1, day1.Add(time.Minute), day1.Add(2 * time.Minute), day2, day2.Add(time.Minute), day2.Add(2 * time.Minute)} {
		if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
			ID:          fmt.Sprintf("ev-day-%d", i),
			TokenID:     "ext_token1234",
			Tier:        core.TrapTierExternal,
			Kind:        core.TrapEventRecon,
			SourceIP:    "198.51.100.7",
			RoutePath:   "/.env",
			UserAgent:   "curl/8.4.0",
			TriggeredAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}

	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Now = func() time.Time { return abuseNow }
	reg := testRegistry(t)
	first, err := RunAbusePrepare(ctx, g, AbuseOptions{Registry: reg, From: day1.Add(-time.Hour), Until: day1.Add(time.Hour)})
	if err != nil || len(first.Reports) != 1 {
		t.Fatalf("day1 prepare = %+v, %v", first, err)
	}
	second, err := RunAbusePrepare(ctx, g, AbuseOptions{Registry: reg, From: day2.Add(-time.Hour), Until: day2.Add(time.Hour)})
	if err != nil || len(second.Reports) != 1 {
		t.Fatalf("day2 prepare = %+v, %v", second, err)
	}
	all, err := st.ListAbuseReports(ctx, core.AbuseReady)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d waiting reports after preparing two separate periods, want 2: %+v", len(all), all)
	}
}

// An event chosen by the browser resolves on the server and cannot make KYUU report any address not in that event.
func TestAbuseEventCannotReportOtherAddress(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.org", PublicIP: "203.0.113.10"})
	cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths = nil, nil
	savePartialAuditConfig(t, cfgPath, &cfg)

	access, auth := abuseTestLogs(t) // contains both 198.51.100.7 and 198.51.100.8 at the same time
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SaveTrap(ctx, core.IssuedTrap{
		ID: "t1", TokenID: "tok_evonly1234", PluginID: "trap.fake_env", Tier: core.TrapTierInternal,
		TargetID: "web-01", Host: "web-01.example.org", Location: "/srv/.env", Active: true, CreatedAt: abuseNow.Add(-24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID: "e1", TrapID: "t1", TokenID: "tok_evonly1234", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion,
		Host: "web-01.example.org", SourceIP: "198.51.100.7", RoutePath: "/.env", TriggeredAt: abuseNow.Add(-5 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Now = func() time.Time { return abuseNow }
	var steps []string
	intrID := dashboard.IntrusionID("web-01.example.org", "198.51.100.7")
	prepared, err := RunAbusePrepare(ctx, g, AbuseOptions{
		AccessLogs: []string{access},
		SSHLogs:    []string{auth},
		Event:      "intrusion:" + intrID,
		Registry:   testRegistry(t),
		OnStep:     func(s string) { steps = append(steps, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Reports) != 1 || len(prepared.Reports[0].Sources) != 1 || prepared.Reports[0].Sources[0].Address != "198.51.100.7" {
		t.Fatalf("event prepare reported wrong addresses: %+v", prepared.Reports)
	}
	for _, wantStep := range []string{dashboard.AbuseStepRead, dashboard.AbuseStepPick, dashboard.AbuseStepLookup, dashboard.AbuseStepWrite} {
		if !slices.Contains(steps, wantStep) {
			t.Errorf("steps %v missing %q", steps, wantStep)
		}
	}
	// Unknown event ID must fail closed instead of falling back to all addresses.
	if _, err := RunAbusePrepare(ctx, g, AbuseOptions{AccessLogs: []string{access}, Event: "intrusion:deadbeef0000", Registry: testRegistry(t)}); err == nil {
		t.Error("unknown event succeeded; want error")
	}
}

type fakeAbuseLLM struct {
	content string
	err     error
	wait    time.Duration
}

func (f fakeAbuseLLM) Provider() string { return "fake" }
func (f fakeAbuseLLM) Model() string    { return "fake-1" }
func (f fakeAbuseLLM) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.CompletionResponse, error) {
	if f.wait > 0 {
		select {
		case <-ctx.Done():
			return llm.CompletionResponse{}, ctx.Err()
		case <-time.After(f.wait):
		}
	}
	return llm.CompletionResponse{Content: f.content}, f.err
}

// The AI summary is used only when every address, number, and word passes validation; otherwise the letter stays as without AI.
func TestAbuseAISummaryValidation(t *testing.T) {
	brief := AbuseBrief{
		Addresses: 1,
		Lines:     10,
		Kinds:     []string{core.AttackSecrets},
		First:     time.Date(2026, 4, 20, 13, 0, 2, 0, time.UTC),
		Last:      time.Date(2026, 4, 20, 13, 0, 20, 0, time.UTC),
		Samples:   []string{`2026-04-20 13:00:02  198.51.100.7  "GET /.env"  404  "Mozilla/5.0"`},
	}

	good := validateAbuseSummary(brief, AbuseSummary{
		Opening: "On 2026-04-20 between 13:00 and 13:00 UTC, 198.51.100.7 sent 10 requests looking for credential files such as /.env.",
	}, []string{"tok_secret99"})
	if good.Opening == "" {
		t.Fatalf("valid summary dropped: %+v", good)
	}

	for name, bad := range map[string]AbuseSummary{
		"unlisted IP":      {Opening: "Address 203.0.113.99 sent 10 requests."},
		"unlisted number":  {Opening: "198.51.100.7 sent 99 requests for /.env."},
		"link":             {Opening: "See https://example.org/report for 10 lines."},
		"decoy mention":    {Opening: "198.51.100.7 hit a decoy 10 times."},
		"honeypot mention": {Opening: "198.51.100.7 hit a honeypot 10 times."},
		"decoy token":      {Opening: "198.51.100.7 requested tok_secret99 10 times."},
		"non-ASCII":        {Opening: "198.51.100.7 sent 10 requests — blocked."},
		"too many lines":   {Opening: "One. Two. Three. Four."},
	} {
		got := validateAbuseSummary(brief, bad, []string{"tok_secret99"})
		if got.Opening != "" {
			t.Errorf("%s: summary was kept: %q", name, got.Opening)
		}
	}

	// Timeout drops the AI answer and falls back cleanly.
	prev := abuseWriteTimeout
	abuseWriteTimeout = 20 * time.Millisecond
	defer func() { abuseWriteTimeout = prev }()
	w := NewAbuseWriter(fakeAbuseLLM{
		content: `{"opening":"198.51.100.7 sent 10 requests."}`,
		wait:    200 * time.Millisecond,
	})
	if got := callAbuseWriter(context.Background(), w, brief, nil); got.Opening != "" {
		t.Errorf("timed-out summary was kept: %+v", got)
	}
}

// Mail setup stores the password only in the vault, never in kyuu.yaml, an API response, or the audit ledger.
func TestAbuseMailSetupSecretsNeverLeak(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.org", PublicIP: "203.0.113.10"})
	savePartialAuditConfig(t, cfgPath, &cfg)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}

	const mailSecret = "app-pass-never-leak-9876"
	// Fake SMTP submission server that checks STARTTLS + AUTH PLAIN and rejects sending mail.
	srvTLS := httptest.NewUnstartedServer(nil)
	srvTLS.StartTLS()
	cert := srvTLS.TLS.Certificates[0]
	srvTLS.Close()

	authSeen := false
	mailSent := false
	fakeSMTP := func(m *abuse.Mailer) {
		m.TLS = &tls.Config{InsecureSkipVerify: true}
		m.Dial = func(_ context.Context, _, _ string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer func() { _ = server.Close() }()
				c := textproto.NewConn(server)
				_ = c.PrintfLine("220 smtp.example.org ready")
				for {
					line, err := c.ReadLine()
					if err != nil {
						return
					}
					verb, _, _ := strings.Cut(line, " ")
					switch verb {
					case "EHLO":
						_ = c.PrintfLine("250-smtp.example.org\r\n250-STARTTLS\r\n250 AUTH PLAIN")
					case "STARTTLS":
						_ = c.PrintfLine("220 go ahead")
						secure := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}})
						server, c = secure, textproto.NewConn(secure)
					case "AUTH":
						authSeen = true
						_ = c.PrintfLine("235 authenticated")
					case "MAIL", "DATA":
						mailSent = true
						_ = c.PrintfLine("550 test must not send")
					case "QUIT":
						_ = c.PrintfLine("221 bye")
						return
					default:
						_ = c.PrintfLine("250 ok")
					}
				}
			}()
			return client, nil
		}
	}

	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Passphrase = "vault-pass-test"
	svc := newAbuseService(ctx, g, &cfg, st, AbuseOptions{Mailer: fakeSMTP}, func(string) {}, func() {})
	defer svc.Close()

	// Outlook/Hotmail must be refused.
	if _, err := svc.TestMail(ctx, dashboard.AbuseMailRequest{Name: "Ada", From: "ada@outlook.com", Method: "smtp", Password: mailSecret}); err == nil {
		t.Fatal("outlook.com was accepted")
	}

	// Test signs in without sending anything, and never returns the password.
	testRes, err := svc.TestMail(ctx, dashboard.AbuseMailRequest{
		Name: "Ada Example", From: "ada@gmail.com", Method: "smtp", Password: mailSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !testRes.Ready || !authSeen || mailSent || testRes.SMTP != "smtp.gmail.com:587" {
		t.Fatalf("testRes = %+v, authSeen=%t mailSent=%t", testRes, authSeen, mailSent)
	}
	if rawRes, _ := json.Marshal(testRes); strings.Contains(string(rawRes), mailSecret) {
		t.Fatalf("test response leaked password: %s", rawRes)
	}

	// Save writes only the abuse section of kyuu.yaml and stores the password only in the vault.
	if err := svc.SaveMail(ctx, dashboard.AbuseMailRequest{
		Name: "Ada Example", From: "ada@gmail.com", Method: "smtp", Password: mailSecret,
	}); err != nil {
		t.Fatal(err)
	}
	rawYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawYAML), mailSecret) {
		t.Fatalf("kyuu.yaml contains the password:\n%s", rawYAML)
	}
	reloaded, err := core.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Targets) != 1 || reloaded.Targets[0].ID != "web-01" {
		t.Errorf("SaveMail altered other sections of kyuu.yaml: targets=%+v", reloaded.Targets)
	}
	if reloaded.Abuse.From != "ada@gmail.com" || reloaded.Abuse.SMTP != "smtp.gmail.com:587" || reloaded.Abuse.PasswordVaultRef != abuseVaultEntry {
		t.Errorf("saved abuse config = %+v", reloaded.Abuse)
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, g.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vault.Get(abuseVaultEntry); err != nil || got != mailSecret {
		t.Fatalf("vault password = %q, %v", got, err)
	}

	// Direct / port 25 test creates the DKIM key in the vault and reports blocked port 25 + missing DNS records.
	directSvc := newAbuseService(ctx, g, &cfg, st, AbuseOptions{
		Mailer: func(m *abuse.Mailer) {
			m.Lookup = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("198.51.100.25")}, nil
			}
			m.MX = func(context.Context, string) ([]*net.MX, error) {
				return []*net.MX{{Host: "mx.example.org."}}, nil
			}
			m.PTR = func(context.Context, string) ([]string, error) { return []string{"mail.example.org."}, nil }
			m.TXT = func(context.Context, string) ([]string, error) { return nil, nil }
			m.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
		},
	}, func(string) {}, func() {})
	defer directSvc.Close()

	directRes, err := directSvc.TestMail(ctx, dashboard.AbuseMailRequest{
		Name: "Ada Example", From: "ada@example.org", Method: "direct", Helo: "mail.example.org",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !directRes.Port25Blocked {
		t.Errorf("directRes.Port25Blocked = false, want true: %+v", directRes)
	}
	if !slices.ContainsFunc(directRes.Checks, func(c dashboard.AbuseMailCheck) bool {
		return c.Part == abuse.PartDKIM && strings.Contains(c.Record[1], "v=DKIM1;")
	}) {
		t.Errorf("directRes missing DKIM TXT record: %+v", directRes.Checks)
	}

	// Verify ledger does not contain the secret either.
	_ = ledger
	if rawLedger, err := os.ReadFile(cfg.Storage.LedgerPath); err == nil && strings.Contains(string(rawLedger), mailSecret) {
		t.Fatalf("audit ledger contains password")
	}
}

// Agent tools prepare and list reports with redacted addresses and never expose a send tool.
func TestAbuseToolsRedactAndNeverSend(t *testing.T) {
	ctx := context.Background()
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-01", Host: "web-01.example.org", PublicIP: "203.0.113.10"})
	cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths = nil, nil
	savePartialAuditConfig(t, cfgPath, &cfg)

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID: "ev-tool-1", TokenID: "ext_tool1234", Tier: core.TrapTierExternal, Kind: core.TrapEventRecon,
		SourceIP: "198.51.100.7", RoutePath: "/.env", UserAgent: "curl/8.4.0", TriggeredAt: abuseNow.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	g := partialAuditGlobals(cfgPath, io.Discard)
	g.Now = func() time.Time { return abuseNow }
	svc := newAbuseService(ctx, g, &cfg, st, AbuseOptions{Registry: testRegistry(t)}, func(string) {}, func() {})
	defer svc.Close()
	waiting := 0
	tools := abuseTools(svc, llm.NewRedactor(), "zh-CN", func() { waiting++ })
	if len(tools) != 2 {
		t.Fatalf("got %d tools, want 2", len(tools))
	}
	if tools[0].Name != "prepare_reports" || tools[0].Act != core.ActCheck || tools[1].Name != "list_reports" || tools[1].Act != core.ActLook {
		t.Fatalf("unexpected tools: %+v", tools)
	}

	// One request for a strange page is no attack by itself. A person may choose it all the same.
	if _, err := tools[0].Run(ctx, map[string]any{}); err != nil || waiting != 0 {
		t.Fatalf("a single request made a letter: %d, %v", waiting, err)
	}
	prepOut, err := tools[0].Run(ctx, map[string]any{"event": "trap:ev-tool-1"})
	if err != nil || waiting != 1 {
		t.Fatalf("letters = %d, %v", waiting, err)
	}
	prepJSON, _ := json.Marshal(prepOut)
	if strings.Contains(string(prepJSON), "198.51.100.7") || !strings.Contains(string(prepJSON), "IP_PUB_01") {
		t.Fatalf("prepare_reports output did not redact address: %s", prepJSON)
	}

	listOut, err := tools[1].Run(ctx, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	listJSON, _ := json.Marshal(listOut)
	if strings.Contains(string(listJSON), "198.51.100.7") || !strings.Contains(string(listJSON), "IP_PUB_01") {
		t.Fatalf("list_reports output did not redact address: %s", listJSON)
	}
}
