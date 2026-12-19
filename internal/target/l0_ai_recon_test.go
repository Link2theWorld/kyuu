package target_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
)

func makeIPOnlyTestCert(t *testing.T, ip string, now time.Time) *x509.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: ip},
		IPAddresses:  []net.IP{net.ParseIP(ip)},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestL0BareIPTLSCertLeakAndHardenedSuppression(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	spec, err := target.Resolve("203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Bare-IP HTTPS port 443 and 8443 serving production domain SANs (including admin subdomain) -> leak fact emitted.
	prodCert := makeTestCert(
		t,
		"api.example.test",
		[]string{"api.example.test", "pay-api.example.test", "admin.example.test"},
		now.Add(-10*24*time.Hour),
		now.Add(60*24*time.Hour),
		false,
	)
	col := target.NewL0Collector()
	col.Now = func() time.Time { return now }
	col.Ports = []int{443, 8443}
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: port == 443 || port == 8443}, nil
	})
	col.TLS = target.TLSDialerFunc(func(_ context.Context, _ string, serverName string) (*tls.ConnectionState, error) {
		if serverName != "" {
			t.Errorf("bare-IP TLS check sent unexpected SNI %q", serverName)
		}
		return &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{prodCert},
		}, nil
	})
	col.HTTP = target.HTTPDoerFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("not found"))}, nil
	})

	facts, err := col.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("CollectSpec: %v", err)
	}
	eval := core.NewEvalContext(facts, nil, now)
	leaks := eval.FactsOfKind(target.FactL0TLSIPCertLeak)
	if len(leaks) != 2 {
		t.Fatalf("expected 2 l0.tls_ip_cert_leak facts (443, 8443), got %d (%+v)", len(leaks), leaks)
	}
	for _, lf := range leaks {
		if err := core.ValidateEvidence(lf.Data); err != nil {
			t.Fatalf("ValidateEvidence(l0.tls_ip_cert_leak): %v", err)
		}
		if lf.Data["has_internal_subdomain"] != true {
			t.Fatalf("expected has_internal_subdomain=true for admin.example.test, got %+v", lf.Data)
		}
		domains, _ := lf.Data["leaked_domains"].([]string)
		if len(domains) != 3 {
			t.Fatalf("expected 3 leaked domains, got %v", domains)
		}
	}

	// 2. Hardened bare-IP server rejecting no-SNI handshake -> 0 leak facts.
	hardenedCol := target.NewL0Collector()
	hardenedCol.Now = func() time.Time { return now }
	hardenedCol.Ports = []int{443}
	hardenedCol.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: port == 443}, nil
	})
	hardenedCol.TLS = target.TLSDialerFunc(func(_ context.Context, _ string, _ string) (*tls.ConnectionState, error) {
		return nil, fmt.Errorf("remote error: tls: unrecognized name")
	})
	hardenedCol.HTTP = col.HTTP
	hardenedFacts, err := hardenedCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("hardened CollectSpec: %v", err)
	}
	if got := core.NewEvalContext(hardenedFacts, nil, now).FactsOfKind(target.FactL0TLSIPCertLeak); len(got) != 0 {
		t.Fatalf("rejected handshake must emit 0 leak facts, got %+v", got)
	}

	// 3. Self-signed IP-only placeholder cert -> 0 leak facts.
	ipCert := makeIPOnlyTestCert(t, "203.0.113.10", now)
	ipPlaceholderCol := target.NewL0Collector()
	ipPlaceholderCol.Now = func() time.Time { return now }
	ipPlaceholderCol.Ports = []int{443}
	ipPlaceholderCol.TCP = hardenedCol.TCP
	ipPlaceholderCol.TLS = target.TLSDialerFunc(func(_ context.Context, _ string, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{ipCert}}, nil
	})
	ipPlaceholderCol.HTTP = col.HTTP
	ipFacts, err := ipPlaceholderCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("ip placeholder CollectSpec: %v", err)
	}
	if got := core.NewEvalContext(ipFacts, nil, now).FactsOfKind(target.FactL0TLSIPCertLeak); len(got) != 0 {
		t.Fatalf("self-signed IP-only placeholder cert must emit 0 leak facts, got %+v", got)
	}
}

func TestL0AIReconMetadataAndErrorFingerprintDiff(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	spec, err := target.Resolve("api.example.test")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Vulnerable origin exposing robots.txt Disallow, llms.txt, OpenAPI, verbose /health, /legal, and 404 diff.
	apiCert := makeTestCert(t, "api.example.test", []string{"api.example.test"}, now.Add(-24*time.Hour), now.Add(60*24*time.Hour), false)
	mockTLS := target.TLSDialerFunc(func(_ context.Context, _ string, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{apiCert}}, nil
	})
	col := target.NewL0Collector()
	col.Now = func() time.Time { return now }
	col.Ports = []int{443}
	col.DNS = mockDNSResolver{ips: map[string][]net.IPAddr{"api.example.test": {{IP: net.ParseIP("198.51.100.25")}}}}
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: port == 443}, nil
	})
	col.TLS = mockTLS
	col.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		hdr.Set("Server", "nginx/1.26.2")
		if req.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		switch req.URL.Path {
		case "/robots.txt":
			hdr.Set("Content-Type", "text/plain")
			body := "User-agent: *\nDisallow: /admin/panel\nDisallow: /api/v1/internal?token=should-strip\nDisallow: /static/\n"
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/llms.txt":
			hdr.Set("Content-Type", "text/plain")
			body := "# pay-api v2.4.1\nInternal route: /api/v1/billing\nUpdates: https://api.example.test/releases/latest.json\nContact: secops@example.test\n"
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/openapi.json":
			hdr.Set("Content-Type", "application/json")
			body := `{"openapi":"3.1.0","info":{"title":"pay-api"},"paths":{"/api/v1/orders":{}}}`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/docs":
			hdr.Set("Content-Type", "text/html")
			body := `<!doctype html><html><script>SwaggerUIBundle({url:"/openapi.json"})</script></html>`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/health":
			hdr.Set("Content-Type", "application/json")
			body := `{"status":"ok","version":"2.4.1","framework":"fastapi","database":"connected"}`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/legal":
			hdr.Set("Content-Type", "text/html")
			body := `<html><body>Powered by FastAPI v2.4.1. Contact <a href="mailto:legal@example.test">legal</a>.</body></html>`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/kyuu-probe-nonexistent-9f3a2c":
			hdr.Set("Content-Type", "text/html")
			return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader("<html><title>404 Not Found</title><center>nginx</center></html>"))}, nil
		case "/api/v1/kyuu-probe-nonexistent-9f3a2c":
			hdr.Set("Content-Type", "application/json")
			hdr.Set("Allow", "GET, POST, OPTIONS")
			return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"detail":"Not Found"}`))}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader("not found"))}, nil
		}
	})

	facts, err := col.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("CollectSpec: %v", err)
	}
	eval := core.NewEvalContext(facts, nil, now)

	// Validate privacy and ValidateEvidence on every fact (no raw email addresses persisted).
	for _, f := range facts {
		if err := core.ValidateEvidence(f.Data); err != nil {
			t.Fatalf("fact %s failed ValidateEvidence: %v", f.Kind, err)
		}
		raw := fmt.Sprintf("%v", f.Data)
		if strings.Contains(raw, "secops@example.test") || strings.Contains(raw, "legal@example.test") || strings.Contains(raw, "should-strip") {
			t.Fatalf("fact %s leaked raw email or query token: %s", f.Kind, raw)
		}
	}

	metaFacts := eval.FactsOfKind(target.FactL0AIReconMetadata)
	if len(metaFacts) != 1 {
		t.Fatalf("expected 1 l0.ai_recon_metadata fact, got %d", len(metaFacts))
	}
	md := metaFacts[0].Data
	if md["has_leak"] != true {
		t.Fatalf("expected has_leak=true, got %+v", md)
	}
	if got, _ := md["robots_sensitive_paths"].([]string); len(got) != 2 {
		t.Fatalf("robots_sensitive_paths = %v, want 2 (/admin/panel, /api/v1/internal)", got)
	}
	if got, _ := md["exposed_openapi_paths"].([]string); len(got) != 2 {
		t.Fatalf("exposed_openapi_paths = %v, want 2 (/docs, /openapi.json)", got)
	}
	if got, _ := md["llms_txt_signals"].([]string); len(got) < 4 {
		t.Fatalf("llms_txt_signals = %v, want 4 signals", got)
	}
	if got, _ := md["health_leaked_fields"].([]string); len(got) != 3 {
		t.Fatalf("health_leaked_fields = %v, want 3 (database, framework, version)", got)
	}
	if got, _ := md["legal_signals"].([]string); len(got) != 3 {
		t.Fatalf("legal_signals = %v, want 3", got)
	}

	diffFacts := eval.FactsOfKind(target.FactL0ErrorFingerprintDiff)
	if len(diffFacts) != 1 {
		t.Fatalf("expected 1 l0.error_fingerprint_diff fact, got %d", len(diffFacts))
	}
	dd := diffFacts[0].Data
	if dd["root_body_class"] != "html" || dd["api_body_class"] != "json" || dd["api_allow_header"] != "GET, POST, OPTIONS" {
		t.Fatalf("unexpected error diff data: %+v", dd)
	}

	// 2. Hardened origin (uniform 404 JSON, minimal {"status":"ok"} health, no OpenAPI/llms/robots leaks) -> clean!
	cleanCol := target.NewL0Collector()
	cleanCol.Now = func() time.Time { return now }
	cleanCol.Ports = []int{443}
	cleanCol.DNS = col.DNS
	cleanCol.TCP = col.TCP
	cleanCol.TLS = mockTLS
	cleanCol.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		if req.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		switch req.URL.Path {
		case "/robots.txt":
			hdr.Set("Content-Type", "text/plain")
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader("User-agent: *\nDisallow: /\n"))}, nil
		case "/health":
			hdr.Set("Content-Type", "application/json")
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"status":"ok"}`))}, nil
		default:
			hdr.Set("Content-Type", "application/json")
			return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"error":"not_found"}`))}, nil
		}
	})
	cleanFacts, err := cleanCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("clean CollectSpec: %v", err)
	}
	cleanEval := core.NewEvalContext(cleanFacts, nil, now)
	cleanMeta := cleanEval.FactsOfKind(target.FactL0AIReconMetadata)
	if len(cleanMeta) != 1 || cleanMeta[0].Data["has_leak"] != false {
		t.Fatalf("hardened origin must emit clean l0.ai_recon_metadata(has_leak=false), got %+v", cleanMeta)
	}
	if diffs := cleanEval.FactsOfKind(target.FactL0ErrorFingerprintDiff); len(diffs) != 0 {
		t.Fatalf("uniform 404 envelope must emit 0 error diff facts, got %+v", diffs)
	}

	// 3. SPA catch-all returning 200 HTML on every path must NOT trigger false positives.
	spaCol := target.NewL0Collector()
	spaCol.Now = func() time.Time { return now }
	spaCol.Ports = []int{443}
	spaCol.DNS = col.DNS
	spaCol.TCP = col.TCP
	spaCol.TLS = mockTLS
	spaCol.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		hdr.Set("Content-Type", "text/html; charset=utf-8")
		return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader("<!doctype html><html><body><div id='app'></div></body></html>"))}, nil
	})
	spaFacts, err := spaCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("spa CollectSpec: %v", err)
	}
	spaEval := core.NewEvalContext(spaFacts, nil, now)
	if m := spaEval.FactsOfKind(target.FactL0AIReconMetadata); len(m) != 1 || m[0].Data["has_leak"] != false {
		t.Fatalf("SPA catch-all HTML 200 must have has_leak=false, got %+v", m)
	}
	if d := spaEval.FactsOfKind(target.FactL0ErrorFingerprintDiff); len(d) != 0 {
		t.Fatalf("SPA catch-all 200 must emit 0 error diff facts, got %+v", d)
	}

	// 4. Static HTML /docs prose mentioning openapi.json / openapi.yaml must NOT be flagged,
	// whereas interactive Swagger/ReDoc UI HTML MUST be flagged.
	proseCol := target.NewL0Collector()
	proseCol.Now = func() time.Time { return now }
	proseCol.Ports = []int{443}
	proseCol.DNS = col.DNS
	proseCol.TCP = col.TCP
	proseCol.TLS = mockTLS
	proseCol.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		if req.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if req.URL.Path == "/docs" {
			hdr.Set("Content-Type", "text/html; charset=utf-8")
			body := `<!doctype html><html><body><h1>Developer Guide</h1><p>Enterprise customers can export openapi.json or openapi.yaml after signing in.</p></body></html>`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		hdr.Set("Content-Type", "application/json")
		return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"error":"not_found"}`))}, nil
	})
	proseFacts, err := proseCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("prose CollectSpec: %v", err)
	}
	proseMeta := core.NewEvalContext(proseFacts, nil, now).FactsOfKind(target.FactL0AIReconMetadata)
	if len(proseMeta) != 1 || proseMeta[0].Data["has_leak"] != false {
		t.Fatalf("prose /docs mentioning openapi.json must NOT be flagged, got %+v", proseMeta)
	}

	redocCol := target.NewL0Collector()
	redocCol.Now = func() time.Time { return now }
	redocCol.Ports = []int{443}
	redocCol.DNS = col.DNS
	redocCol.TCP = col.TCP
	redocCol.TLS = mockTLS
	redocCol.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		hdr := make(http.Header)
		if req.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		switch req.URL.Path {
		case "/docs":
			hdr.Set("Content-Type", "text/html; charset=utf-8")
			body := `<!doctype html><html><body><div id="swagger-ui"></div><script src="/assets/swagger-ui-bundle.js"></script></body></html>`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		case "/redoc":
			hdr.Set("Content-Type", "text/html; charset=utf-8")
			body := `<!doctype html><html><body><redoc spec-url="/schema"></redoc><script src="redoc.standalone.js"></script></body></html>`
			return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
		default:
			hdr.Set("Content-Type", "application/json")
			return &http.Response{StatusCode: http.StatusNotFound, Header: hdr, Body: io.NopCloser(strings.NewReader(`{"error":"not_found"}`))}, nil
		}
	})
	redocFacts, err := redocCol.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("redoc CollectSpec: %v", err)
	}
	redocMeta := core.NewEvalContext(redocFacts, nil, now).FactsOfKind(target.FactL0AIReconMetadata)
	if len(redocMeta) != 1 || redocMeta[0].Data["has_leak"] != true {
		t.Fatalf("interactive Swagger/ReDoc HTML must be flagged, got %+v", redocMeta)
	}
	if got, _ := redocMeta[0].Data["exposed_openapi_paths"].([]string); len(got) != 2 || got[0] != "/docs" || got[1] != "/redoc" {
		t.Fatalf("exposed_openapi_paths = %v, want [/docs /redoc]", got)
	}
}
