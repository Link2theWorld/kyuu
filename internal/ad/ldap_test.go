package ad

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// This file runs the real go-ldap client against an in-process LDAP responder over net.Pipe.
// No socket is opened. The responder answers bind, search, and StartTLS from a fakeDir and
// records every operation it receives.

const (
	testBindDN   = "svc_kyuu@example.com"
	testPassword = "fixture-bind-value"
	startTLSOID  = "1.3.6.1.4.1.1466.20037"
)

// LDAP protocolOp tags (RFC 4511, [APPLICATION n]). Any other request fails the read-only check.
const (
	opBind     = 0x60
	opSearch   = 0x63
	opExtended = 0x77
)

// ---- minimal BER ----

type berElem struct {
	tag      byte
	content  []byte
	children []berElem
}

func decodeBER(b []byte) (berElem, []byte, error) {
	if len(b) < 2 {
		return berElem{}, nil, errors.New("ber: short element")
	}
	tag := b[0]
	n, hdr := int(b[1]), 2
	if b[1] >= 0x80 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 4 || len(b) < 2+k {
			return berElem{}, nil, errors.New("ber: bad length")
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		hdr += k
	}
	if len(b) < hdr+n {
		return berElem{}, nil, errors.New("ber: truncated")
	}
	e := berElem{tag: tag, content: b[hdr : hdr+n]}
	if tag&0x20 != 0 {
		rest := e.content
		for len(rest) > 0 {
			child, r, err := decodeBER(rest)
			if err != nil {
				return berElem{}, nil, err
			}
			e.children = append(e.children, child)
			rest = r
		}
	}
	return e, b[hdr+n:], nil
}

func readBER(r *bufio.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n := int(head[1])
	if head[1] >= 0x80 {
		lb := make([]byte, int(head[1]&0x7f))
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		n = 0
		for _, c := range lb {
			n = n<<8 | int(c)
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(head, body...), nil
}

func berIntValue(e berElem) int {
	v := 0
	for _, c := range e.content {
		v = v<<8 | int(c)
	}
	return v
}

func enc(tag byte, parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	n := len(content)
	var length []byte
	if n < 0x80 {
		length = []byte{byte(n)}
	} else {
		var lb []byte
		for v := n; v > 0; v >>= 8 {
			lb = append([]byte{byte(v)}, lb...)
		}
		length = append([]byte{0x80 | byte(len(lb))}, lb...)
	}
	return append(append([]byte{tag}, length...), content...)
}

func encInt(tag byte, v int) []byte {
	b := []byte{byte(v)}
	for v >>= 8; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return enc(tag, b)
}

func ldapResult(id int, op byte, code int, diag string, extra ...[]byte) []byte {
	parts := [][]byte{encInt(0x02, id), enc(op, encInt(0x0a, code), enc(0x04), enc(0x04, []byte(diag)))}
	return enc(0x30, append(parts, extra...)...)
}

// filterString renders the filter forms the collector uses.
func filterString(e berElem) string {
	switch e.tag {
	case 0xa0, 0xa1:
		op := "&"
		if e.tag == 0xa1 {
			op = "|"
		}
		var b strings.Builder
		b.WriteString("(" + op)
		for _, c := range e.children {
			b.WriteString(filterString(c))
		}
		return b.String() + ")"
	case 0xa3:
		if len(e.children) == 2 {
			return "(" + string(e.children[0].content) + "=" + string(e.children[1].content) + ")"
		}
	case 0x87:
		return "(" + string(e.content) + "=*)"
	}
	return "(?)"
}

// ---- responder ----

type pipeLDAP struct {
	dir    Searcher
	tlsCfg *tls.Config

	mu       sync.Mutex
	ops      []byte
	extended []string
	filters  []string
}

func (s *pipeLDAP) record(op byte) {
	s.mu.Lock()
	s.ops = append(s.ops, op)
	s.mu.Unlock()
}

func (s *pipeLDAP) opsSeen() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.ops...)
}

// asyncConn queues writes like a socket send buffer. net.Pipe alone deadlocks when both TLS
// peers write at the same time (for example a client alert during the server's first flight).
type asyncConn struct {
	net.Conn
	queue  chan []byte
	closed chan struct{}
	once   sync.Once
}

func newAsyncConn(c net.Conn) *asyncConn {
	a := &asyncConn{Conn: c, queue: make(chan []byte, 4096), closed: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-a.queue:
				if _, err := a.Conn.Write(b); err != nil {
					return
				}
			case <-a.closed:
				return
			}
		}
	}()
	return a
}

func (a *asyncConn) Write(b []byte) (int, error) {
	select {
	case a.queue <- append([]byte(nil), b...):
		return len(b), nil
	case <-a.closed:
		return 0, net.ErrClosed
	}
}

func (a *asyncConn) Close() error {
	a.once.Do(func() { close(a.closed) })
	return a.Conn.Close()
}

// connect returns a started go-ldap client wired to the responder.
func (s *pipeLDAP) connect(t *testing.T) *ldap.Conn {
	t.Helper()
	client, server := net.Pipe()
	go s.serve(newAsyncConn(server))
	conn := ldap.NewConn(client, false)
	conn.Start()
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (s *pipeLDAP) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	for {
		raw, err := readBER(r)
		if err != nil {
			return
		}
		msg, _, err := decodeBER(raw)
		if err != nil || len(msg.children) < 2 {
			return
		}
		id := berIntValue(msg.children[0])
		op := msg.children[1]
		s.record(op.tag)
		var out []byte
		switch op.tag {
		case opBind:
			code, diag := 0, ""
			if len(op.children) < 3 || string(op.children[1].content) != testBindDN || string(op.children[2].content) != testPassword {
				code, diag = ResultInvalidCredentials, "80090308: LdapErr: DSID-0C090447, comment: AcceptSecurityContext error, data 52e, v4563"
			}
			out = ldapResult(id, 0x61, code, diag)
		case opSearch:
			out = s.search(id, op, msg)
		case opExtended:
			oid := ""
			if len(op.children) > 0 {
				oid = string(op.children[0].content)
			}
			s.mu.Lock()
			s.extended = append(s.extended, oid)
			s.mu.Unlock()
			if oid != startTLSOID || s.tlsCfg == nil {
				_, _ = c.Write(ldapResult(id, 0x78, 2, "unsupported"))
				continue
			}
			if _, err := c.Write(ldapResult(id, 0x78, 0, "")); err != nil {
				return
			}
			tc := tls.Server(c, s.tlsCfg)
			c, r = tc, bufio.NewReader(tc)
			continue
		default:
			return
		}
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

func (s *pipeLDAP) search(id int, op, msg berElem) []byte {
	if len(op.children) < 8 {
		return ldapResult(id, 0x65, 2, "malformed")
	}
	req := SearchRequest{BaseDN: string(op.children[0].content), Filter: filterString(op.children[6])}
	if berIntValue(op.children[1]) == 0 {
		req.Scope = ScopeBase
	}
	for _, a := range op.children[7].children {
		req.Attributes = append(req.Attributes, string(a.content))
	}
	if len(msg.children) > 2 {
		for _, ctrl := range msg.children[2].children {
			if len(ctrl.children) < 2 || string(ctrl.children[0].content) != ldap.ControlTypePaging {
				continue
			}
			val, _, err := decodeBER(ctrl.children[len(ctrl.children)-1].content)
			if err == nil && len(val.children) == 2 {
				req.PageSize = berIntValue(val.children[0])
				req.Cookie = append([]byte(nil), val.children[1].content...)
			}
		}
	}
	s.mu.Lock()
	s.filters = append(s.filters, req.Filter)
	s.mu.Unlock()

	page, err := s.dir.Search(context.Background(), req)
	if err != nil {
		var re *ResultError
		code := 80
		if errors.As(err, &re) {
			code = re.Code
		}
		return ldapResult(id, 0x65, code, "")
	}
	var out []byte
	for _, e := range page.Entries {
		names := make([]string, 0, len(e.Attrs))
		for name := range e.Attrs {
			names = append(names, name)
		}
		sort.Strings(names)
		var attrs [][]byte
		for _, name := range names {
			wire := name
			for _, a := range req.Attributes {
				if strings.EqualFold(a, name) {
					wire = a // servers answer with the schema spelling, not lower case
				}
			}
			var vals [][]byte
			for _, v := range e.Attrs[name] {
				vals = append(vals, enc(0x04, v))
			}
			attrs = append(attrs, enc(0x30, enc(0x04, []byte(wire)), enc(0x31, vals...)))
		}
		out = append(out, enc(0x30, encInt(0x02, id), enc(0x64, enc(0x04, []byte(e.DN)), enc(0x30, attrs...)))...)
	}
	var controls [][]byte
	if req.PageSize > 0 {
		val := enc(0x30, encInt(0x02, 0), enc(0x04, page.Cookie))
		controls = append(controls, enc(0xa0, enc(0x30, enc(0x04, []byte(ldap.ControlTypePaging)), enc(0x04, val))))
	}
	return append(out, ldapResult(id, 0x65, 0, "", controls...)...)
}

func assertReadOnlyOps(t *testing.T, s *pipeLDAP) {
	t.Helper()
	for _, op := range s.opsSeen() {
		switch op {
		case opBind, opSearch:
		case opExtended:
			s.mu.Lock()
			ext := append([]string(nil), s.extended...)
			s.mu.Unlock()
			for _, oid := range ext {
				if oid != startTLSOID {
					t.Errorf("extended operation %s sent", oid)
				}
			}
		default:
			t.Errorf("operation 0x%02x sent to the directory", op)
		}
	}
}

// ---- tests ----

func TestLDAPCollectOverWireMatchesInMemory(t *testing.T) {
	want, err := collectFixture(insecureDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := insecureDir()
	dir.rangeSize = 1
	srv := &pipeLDAP{dir: dir}
	conn := srv.connect(t)
	d := testDomainConfig()
	sess, info, err := bindSession(context.Background(), conn, d, "plaintext", nil, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if info.TLSMode != "plaintext" || info.Verified || info.TLSVersion != "" {
		t.Errorf("conn info = %+v", info)
	}
	got, err := (&Collector{Domain: d, Searcher: sess, Now: func() time.Time { return testNow }}).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("facts collected over LDAP differ from the in-memory directory")
	}
	ops := srv.opsSeen()
	if len(ops) < 10 || ops[0] != opBind {
		t.Fatalf("unexpected operations: %x", ops)
	}
	assertReadOnlyOps(t, srv)
	for _, f := range []string{userFilter, computerFilter, groupFilter, "(objectClass=*)"} {
		found := false
		for _, seen := range srv.filters {
			found = found || seen == f
		}
		if !found {
			t.Errorf("filter %s never sent", f)
		}
	}
}

func TestLDAPBindFailureHidesPassword(t *testing.T) {
	srv := &pipeLDAP{dir: insecureDir()}
	conn := srv.connect(t)
	const wrong = "not-the-bind-value"
	_, _, err := bindSession(context.Background(), conn, testDomainConfig(), "plaintext", nil, wrong)
	var se *StageError
	if !errors.As(err, &se) || se.Stage != StageBind || se.Code != ResultInvalidCredentials {
		t.Fatalf("want bind StageError with code 49, got %#v", err)
	}
	if strings.Contains(err.Error(), wrong) || strings.Contains(err.Error(), testBindDN) {
		t.Errorf("error leaks bind input: %v", err)
	}
	if ops := srv.opsSeen(); len(ops) != 1 || ops[0] != opBind {
		t.Errorf("operations after failed bind: %x", ops)
	}
}

func TestLDAPSearchErrorsMapToResultCodes(t *testing.T) {
	dir := insecureDir()
	dir.domainErr = &ResultError{Code: ResultInsufficientAccessRights}
	srv := &pipeLDAP{dir: dir}
	sess, _, err := bindSession(context.Background(), srv.connect(t), testDomainConfig(), "plaintext", nil, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	facts, err := (&Collector{Domain: testDomainConfig(), Searcher: sess, Now: func() time.Time { return testNow }}).Collect(context.Background())
	if err != nil {
		t.Fatalf("insufficient access on the domain object should degrade, got %v", err)
	}
	d := factsByKind(facts)[FactKindDomain][0]
	if !reflect.DeepEqual(d.Data["degraded_checks"], []string{"domain_object_unreadable"}) {
		t.Errorf("degraded_checks = %v", d.Data["degraded_checks"])
	}

	dir = insecureDir()
	dir.memberErr = map[string]error{strings.ToLower(dnDomainAdmins): errors.New("server busy")}
	srv = &pipeLDAP{dir: dir}
	sess2, _, err := bindSession(context.Background(), srv.connect(t), testDomainConfig(), "plaintext", nil, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer sess2.Close()
	_, err = (&Collector{Domain: testDomainConfig(), Searcher: sess2}).Collect(context.Background())
	var re *ResultError
	if !errors.As(err, &re) || re.Code != 80 {
		t.Fatalf("want ldap result 80, got %v", err)
	}
}

func TestLDAPSessionClosesOnCancel(t *testing.T) {
	srv := &pipeLDAP{dir: insecureDir()}
	ctx, cancel := context.WithCancel(context.Background())
	sess, _, err := bindSession(ctx, srv.connect(t), testDomainConfig(), "plaintext", nil, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	req := SearchRequest{BaseDN: testBase, Scope: ScopeBase, Filter: "(objectClass=*)", Attributes: domainAttributes}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := sess.Search(context.Background(), req); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("session still searchable after its context was cancelled")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := sess.Search(ctx, req); !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
	_ = sess.Close()
}

func testPKI(t *testing.T, host string) (caPEM []byte, server tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLDAPStartTLSVerifiesCertificate(t *testing.T) {
	caPEM, cert := testPKI(t, "dc01.example.com")
	srv := &pipeLDAP{dir: hardenedDir(), tlsCfg: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	d := testDomainConfig()
	d.LDAPURL, d.StartTLS, d.CACertPath = "ldap://dc01.example.com", true, writeFile(t, "ca.pem", caPEM)
	cfg, err := tlsConfig(d, "dc01.example.com")
	if err != nil {
		t.Fatal(err)
	}
	sess, info, err := bindSession(context.Background(), srv.connect(t), d, d.TLSMode(), cfg, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if info.TLSMode != "starttls" || !info.Verified || !strings.HasPrefix(info.TLSVersion, "TLS 1.") {
		t.Errorf("conn info = %+v", info)
	}
	if _, err := (&Collector{Domain: d, Searcher: sess}).Collect(context.Background()); err != nil {
		t.Fatalf("collect over StartTLS: %v", err)
	}
	assertReadOnlyOps(t, srv)
	if ops := srv.opsSeen(); ops[0] != opExtended || ops[1] != opBind {
		t.Errorf("StartTLS must precede the bind: %x", ops)
	}
}

func TestLDAPStartTLSRejectsUntrustedCertificate(t *testing.T) {
	_, cert := testPKI(t, "dc01.example.com")
	otherCA, _ := testPKI(t, "dc01.example.com")
	srv := &pipeLDAP{dir: hardenedDir(), tlsCfg: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	d := testDomainConfig()
	d.LDAPURL, d.StartTLS, d.CACertPath = "ldap://dc01.example.com", true, writeFile(t, "other.pem", otherCA)
	cfg, err := tlsConfig(d, "dc01.example.com")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = bindSession(context.Background(), srv.connect(t), d, "starttls", cfg, testPassword)
	var se *StageError
	if !errors.As(err, &se) || se.Stage != StageStartTLS {
		t.Fatalf("want starttls StageError, got %v", err)
	}
	for _, op := range srv.opsSeen() {
		if op == opBind {
			t.Fatal("bind was sent after a failed TLS handshake")
		}
	}
}

func TestDialRejectsBadConfigWithoutNetwork(t *testing.T) {
	good := testDomainConfig()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	notPEM := writeFile(t, "ca.txt", []byte("not a certificate"))
	tooBig := writeFile(t, "big.pem", make([]byte, maxCACertBytes+1))
	cases := []struct {
		name string
		ctx  context.Context
		mod  func(*core.ADDomainConfig)
		pw   string
	}{
		{"empty password", context.Background(), func(*core.ADDomainConfig) {}, ""},
		{"bad url", context.Background(), func(d *core.ADDomainConfig) { d.LDAPURL = "ldaps://" }, "x"},
		{"plaintext", context.Background(), func(d *core.ADDomainConfig) { d.LDAPURL = "ldap://dc01.example.com" }, "x"},
		{"missing ca", context.Background(), func(d *core.ADDomainConfig) { d.CACertPath = filepath.Join(t.TempDir(), "none.pem") }, "x"},
		{"ca not pem", context.Background(), func(d *core.ADDomainConfig) { d.CACertPath = notPEM }, "x"},
		{"ca too big", context.Background(), func(d *core.ADDomainConfig) { d.CACertPath = tooBig }, "x"},
	}
	for _, tc := range cases {
		d := good
		tc.mod(&d)
		_, _, err := Dial(tc.ctx, d, tc.pw)
		var se *StageError
		if !errors.As(err, &se) || se.Stage != StageConfig {
			t.Errorf("%s: want config StageError, got %v", tc.name, err)
		}
	}
	if _, _, err := Dial(cancelled, good, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: %v", err)
	}
}

func TestTLSConfigDefaults(t *testing.T) {
	cfg, err := tlsConfig(testDomainConfig(), "dc01.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS12 || cfg.ServerName != "dc01.example.com" || cfg.InsecureSkipVerify || cfg.RootCAs != nil {
		t.Errorf("tls config = %+v", cfg)
	}
}
