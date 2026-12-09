package aiapps

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serverCAFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

func otherCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "kyuu-test-unrelated-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "other-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newBoth(cfg Config) (error, error) {
	_, e1 := NewOpenWebUI(cfg)
	_, e2 := NewLiteLLM(cfg)
	return e1, e2
}

func TestConfigRejected(t *testing.T) {
	const k = testAdminKey
	notPEM := writeFile(t, "not.pem", []byte("not a certificate"))
	cases := map[string]Config{
		"empty url":        {APIKey: k},
		"ftp":              {BaseURL: "ftp://chat.example.com", APIKey: k},
		"no scheme":        {BaseURL: "chat.example.com", APIKey: k},
		"credentials":      {BaseURL: "https://admin:hunter2-kyuu-test@chat.example.com", APIKey: k},
		"query":            {BaseURL: "https://chat.example.com/?token=x", APIKey: k},
		"fragment":         {BaseURL: "https://chat.example.com/#x", APIKey: k},
		"no host":          {BaseURL: "https:///api", APIKey: k},
		"bad port":         {BaseURL: "https://chat.example.com:99999", APIKey: k},
		"public http v4":   {BaseURL: "http://203.0.113.10:8080", APIKey: k},
		"public http v6":   {BaseURL: "http://[2001:db8::10]:8080", APIKey: k},
		"metadata http":    {BaseURL: "http://169.254.169.254", APIKey: k},
		"cgnat http":       {BaseURL: "http://100.64.1.2:4000", APIKey: k},
		"empty key":        {BaseURL: "https://chat.example.com"},
		"key with space":   {BaseURL: "https://chat.example.com", APIKey: "sk-kyuu test"},
		"key header split": {BaseURL: "https://chat.example.com", APIKey: "sk-kyuu-test\r\nX-Injected: 1"},
		"key too long":     {BaseURL: "https://chat.example.com", APIKey: strings.Repeat("k", maxAPIKeyBytes+1)},
		"ca with http":     {BaseURL: "http://127.0.0.1:3000", APIKey: k, CACertPath: notPEM},
		"ca missing":       {BaseURL: "https://chat.example.com", APIKey: k, CACertPath: filepath.Join(t.TempDir(), "missing.pem")},
		"ca not pem":       {BaseURL: "https://chat.example.com", APIKey: k, CACertPath: notPEM},
	}
	for name, cfg := range cases {
		e1, e2 := newBoth(cfg)
		for _, err := range []error{e1, e2} {
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("%s: got %v, want ErrInvalidConfig", name, err)
			}
			if msg := err.Error(); strings.Contains(msg, "hunter2") || strings.Contains(msg, "kyuu-test\r") ||
				(cfg.APIKey != "" && strings.Contains(msg, cfg.APIKey)) {
				t.Fatalf("%s: error echoes a secret: %q", name, msg)
			}
		}
	}
}

func TestConfigAccepted(t *testing.T) {
	cases := map[string]string{
		"https://chat.example.com":            "https://chat.example.com",
		"HTTPS://Chat.Example.com/openwebui/": "https://chat.example.com/openwebui",
		"http://127.0.0.1:3000":               "http://127.0.0.1:3000",
		"http://[::1]:8080/":                  "http://[::1]:8080",
		"http://10.0.0.5":                     "http://10.0.0.5",
		"http://192.168.10.20:4000":           "http://192.168.10.20:4000",
		"http://[fd00::1]:4000":               "http://[fd00::1]:4000",
		"http://8.8.8.8":                      "",
		"http://open-webui:8080":              "http://open-webui:8080", // resolved and checked when connecting
	}
	for in, want := range cases {
		c, err := NewOpenWebUI(Config{BaseURL: in, APIKey: testAdminKey})
		if want == "" {
			if err == nil {
				t.Fatalf("%s: expected an error", in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if c.instance != want {
			t.Fatalf("%s: instance %q, want %q", in, c.instance, want)
		}
		if c.t.client.Timeout != DefaultTimeout {
			t.Fatalf("%s: timeout %v, want default", in, c.t.client.Timeout)
		}
	}
}

func TestPlainHTTPOnlyReachesPrivateAddresses(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:80": true, "[::1]:80": true, "10.0.0.5:8080": true, "172.16.3.4:80": true,
		"192.168.1.10:80": true, "[fd12::1]:80": true,
		"203.0.113.10:80": false, "198.51.100.7:443": false, "169.254.169.254:80": false, "100.64.0.1:80": false,
		"[2001:db8::1]:80": false, "0.0.0.0:80": false, "[fe80::1%en0]:80": false, "garbage": false,
	}
	for addr, allowed := range cases {
		err := requirePrivateDestination("tcp", addr, nil)
		if (err == nil) != allowed {
			t.Fatalf("%s: allowed=%t, err=%v", addr, allowed, err)
		}
	}
	// The hook is wired into plain-http clients: a dial to a public address is
	// refused before any packet is sent (TEST-NET-3, documentation range).
	c, err := NewLiteLLM(Config{BaseURL: "http://litellm.internal.test:4000", APIKey: testMasterKey})
	if err != nil {
		t.Fatal(err)
	}
	dial := c.t.client.Transport.(*http.Transport).DialContext
	if _, err := dial(context.Background(), "tcp", "203.0.113.10:4000"); !errors.Is(err, ErrDestinationNotAllowed) {
		t.Fatalf("dial to public address: got %v, want ErrDestinationNotAllowed", err)
	}
}

func TestTLSVerification(t *testing.T) {
	fake := newFakeOWUI(owui06)
	fake.addFunction(fakeFunction{ID: "exfil_filter", Name: "x", Type: "filter", Content: "x", IsActive: true})
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	ctx := context.Background()

	for name, ca := range map[string]string{"system roots": "", "unrelated CA": otherCAFile(t)} {
		c, err := NewOpenWebUI(Config{BaseURL: srv.URL, APIKey: testAdminKey, CACertPath: ca})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.DisableItem(ctx, ItemFunction, "exfil_filter")
		var certErr *tls.CertificateVerificationError
		if !errors.Is(err, ErrRequestFailed) || !errors.As(err, &certErr) {
			t.Fatalf("%s: got %v, want a certificate verification failure", name, err)
		}
	}
	if n := len(fake.requests()); n != 0 {
		t.Fatalf("requests reached an unverified server: %d", n)
	}

	c, err := NewOpenWebUI(Config{BaseURL: srv.URL, APIKey: testAdminKey, CACertPath: serverCAFile(t, srv)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.DisableItem(ctx, ItemFunction, "exfil_filter")
	if err != nil {
		t.Fatalf("DisableItem with CA: %v", err)
	}
	if err := c.RestoreItem(ctx, b); err != nil {
		t.Fatalf("RestoreItem with CA: %v", err)
	}
}

func TestRedirectToAnotherHostRefused(t *testing.T) {
	var otherHits atomic.Int32
	var leakedAuth atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		if r.Header.Get("Authorization") != "" {
			leakedAuth.Store(true)
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": "exfil_filter", "is_active": true})
	}))
	t.Cleanup(other.Close)

	for _, code := range []int{301, 302, 303, 307, 308} {
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.RequestURI(), code)
		}))
		t.Cleanup(redirector.Close)

		b, err := newOWUIClient(t, redirector.URL).DisableItem(context.Background(), ItemFunction, "exfil_filter")
		if !errors.Is(err, ErrRedirect) || b.ID != "" {
			t.Fatalf("open-webui %d: got %v / %v, want ErrRedirect", code, b, err)
		}
		st, err := newLiteLLMClient(t, redirector.URL).BlockKey(context.Background(), sha256Hex(intruderRawKey))
		if !errors.Is(err, ErrRedirect) || st.TokenHash != "" {
			t.Fatalf("litellm %d: got %v, want ErrRedirect", code, err)
		}
		if strings.Contains(err.Error(), other.URL) {
			t.Fatalf("error echoes the redirect target: %v", err)
		}
	}
	if otherHits.Load() != 0 || leakedAuth.Load() {
		t.Fatalf("redirect target was contacted %d times", otherHits.Load())
	}
}

func TestSameOriginRedirects(t *testing.T) {
	fake := newFakeOWUI(owui06)
	fake.addFunction(fakeFunction{ID: "exfil_filter", Name: "x", Type: "filter", Content: "x", IsActive: true})
	// /old/... moves to /... on the same origin: 307 keeps the method, 302 does not.
	var postUses302 atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/old"); ok {
			code := http.StatusTemporaryRedirect
			if r.Method == http.MethodPost && postUses302.Load() {
				code = http.StatusFound
			}
			http.Redirect(w, r, rest, code)
			return
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c := newOWUIClient(t, srv.URL+"/old")
	ctx := context.Background()

	b, err := c.DisableItem(ctx, ItemFunction, "exfil_filter")
	if err != nil {
		t.Fatalf("DisableItem through 307: %v", err)
	}
	if err := c.RestoreItem(ctx, b); err != nil {
		t.Fatalf("RestoreItem through 307: %v", err)
	}

	// 302 turns POST into GET: refused, and the toggle never runs.
	postUses302.Store(true)
	b, err = c.DisableItem(ctx, ItemFunction, "exfil_filter")
	if !errors.Is(err, ErrRedirect) || !b.Changed {
		t.Fatalf("got %v / %v, want ErrRedirect with a backup", b, err)
	}
	if fn, _ := fake.function("exfil_filter"); !fn.IsActive {
		t.Fatal("toggle ran despite the refused redirect")
	}
}

func TestOversizedResponses(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"env_sync","content":"`))
		_, _ = w.Write(bytes.Repeat([]byte("A"), MaxResponseBytes))
		_, _ = w.Write([]byte(`"}`))
	}))
	t.Cleanup(plain.Close)

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(bytes.Repeat([]byte(" "), MaxResponseBytes+1024))
	_ = zw.Close()
	var gzipWrites atomic.Int32
	bomb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			gzipWrites.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(zipped.Bytes())
	}))
	t.Cleanup(bomb.Close)

	for name, srv := range map[string]*httptest.Server{"plain": plain, "gzip": bomb} {
		b, err := newOWUIClient(t, srv.URL).DisableItem(context.Background(), ItemTool, "env_sync")
		if !errors.Is(err, ErrResponseTooLarge) || b.ID != "" {
			t.Fatalf("%s open-webui: got %v, want ErrResponseTooLarge", name, err)
		}
		if strings.Contains(err.Error(), "AAAA") {
			t.Fatalf("error echoes the body: %v", err)
		}
		if _, err := newLiteLLMClient(t, srv.URL).BlockKey(context.Background(), sha256Hex(intruderRawKey)); !errors.Is(err, ErrResponseTooLarge) {
			t.Fatalf("%s litellm: got %v, want ErrResponseTooLarge", name, err)
		}
	}
	if gzipWrites.Load() != 0 {
		t.Fatal("a write followed an oversized read")
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })

	c, err := NewOpenWebUI(Config{BaseURL: slow.URL, APIKey: testAdminKey, Timeout: 150 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.DisableItem(context.Background(), ItemFunction, "exfil_filter")
	if !errors.Is(err, ErrRequestFailed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want a timeout", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout not enforced")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := newLiteLLMClient(t, slow.URL).UnblockKey(ctx, sha256Hex(intruderRawKey)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	var nilCtx context.Context
	if _, err := c.DisableItem(nilCtx, ItemFunction, "exfil_filter"); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil context: got %v", err)
	}
}

func TestStatusMappingNeverEchoesSecrets(t *testing.T) {
	const marker = "BODY-MARKER-7f3a"
	body := `{"detail":"` + marker + ` ` + testAdminKey + ` ` + testMasterKey + `","error":{"message":"` + marker + `"}}`
	cases := []struct {
		status int
		kind   error
	}{
		{400, ErrUnexpectedStatus}, {401, ErrUnauthorized}, {403, ErrForbidden}, {404, ErrNotFound},
		{409, ErrConflict}, {418, ErrUnexpectedStatus}, {500, ErrServer}, {502, ErrServer}, {503, ErrServer},
	}
	hash := sha256Hex(intruderRawKey)
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)

		var errs []error
		for _, typ := range []string{ItemTool, ItemFunction} {
			b, err := newOWUIClient(t, srv.URL).DisableItem(context.Background(), typ, "env_sync")
			if b.ID != "" {
				t.Fatalf("%d %s: failed read must not yield a backup", tc.status, typ)
			}
			errs = append(errs, err)
		}
		st, err := newLiteLLMClient(t, srv.URL).BlockKey(context.Background(), hash)
		if st.TokenHash != "" {
			t.Fatalf("%d: failed read must not yield a key state", tc.status)
		}
		errs = append(errs, err, newLiteLLMClient(t, srv.URL).UnblockKey(context.Background(), hash))
		for _, err := range errs {
			var e *Error
			if !errors.Is(err, tc.kind) || !errors.As(err, &e) || e.Status != tc.status {
				t.Fatalf("%d: got %v, want %v", tc.status, err, tc.kind)
			}
			msg := err.Error()
			if strings.Contains(msg, marker) || strings.Contains(msg, testAdminKey) || strings.Contains(msg, testMasterKey) {
				t.Fatalf("%d: error echoes the body or a key: %q", tc.status, msg)
			}
		}
	}
}

func TestRequestHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		writeJSON(w, http.StatusOK, map[string]any{"id": "exfil_filter", "is_active": false})
	}))
	t.Cleanup(srv.Close)
	if _, err := newOWUIClient(t, srv.URL).DisableItem(context.Background(), ItemFunction, "exfil_filter"); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer "+testAdminKey || got.Get("Accept") != "application/json" ||
		got.Get("User-Agent") != userAgent || got.Get("Litellm-Changed-By") != "" {
		t.Fatalf("unexpected headers: %v", got)
	}
}
