package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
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
