package target_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func TestResolve_AllFormatsAndBootstrap(t *testing.T) {
	tmpRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpRepo, "go.mod"), []byte("module example.com/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tmpFixture := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpFixture, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpFixture, "etc", "passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tmpFixtureMeta := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpFixtureMeta, "host_meta.json"), []byte(`{"host":"node-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		input     string
		wantKind  target.Kind
		wantLevel target.Level
		wantHost  string
		wantPort  int
		wantUser  string
		wantPriv  bool
		check     func(t *testing.T, s target.Spec)
	}{
		{
			name:      "public domain",
			input:     "Example.COM.",
			wantKind:  target.KindDomain,
			wantLevel: target.LevelL0External,
			wantHost:  "example.com",
			wantPriv:  false,
		},
		{
			name:      "internal corporate hostname",
			input:     "api.internal.corp",
			wantKind:  target.KindDomain,
			wantLevel: target.LevelL0External,
			wantHost:  "api.internal.corp",
			wantPriv:  true,
		},
		{
			name:      "https URL with custom port and path",
			input:     "https://App.Example.com:8443/v1/health",
			wantKind:  target.KindURL,
			wantLevel: target.LevelL0External,
			wantHost:  "app.example.com",
			wantPort:  8443,
			check: func(t *testing.T, s target.Spec) {
				if s.Scheme != "https" || s.Path != "/v1/health" {
					t.Fatalf("unexpected URL fields: scheme=%q path=%q", s.Scheme, s.Path)
				}
			},
		},
		{
			name:      "URL strips inline credentials and query secrets",
			input:     "https://admin:SuperSecretPass123@app.example.com/portal?api_key=sk-live-12345678901234567890",
			wantKind:  target.KindURL,
			wantLevel: target.LevelL0External,
			wantHost:  "app.example.com",
			wantPort:  443,
			check: func(t *testing.T, s target.Spec) {
				if strings.Contains(s.Raw, "SuperSecretPass123") || strings.Contains(s.NormalizedURL, "SuperSecretPass123") || strings.Contains(s.Raw, "sk-live-") {
					t.Fatalf("Spec leaked URL credentials or query secret: raw=%q norm=%q", s.Raw, s.NormalizedURL)
				}
			},
		},
		{
			name:      "public IPv4",
			input:     "203.0.113.10",
			wantKind:  target.KindIP,
			wantLevel: target.LevelL0External,
			wantHost:  "203.0.113.10",
			wantPriv:  false,
		},
		{
			name:      "private RFC1918 IPv4",
			input:     "10.20.30.40",
			wantKind:  target.KindIP,
			wantLevel: target.LevelL0External,
			wantHost:  "10.20.30.40",
			wantPriv:  true,
		},
		{
			name:      "bracketed IPv6 with port",
			input:     "[2001:db8::1]:443",
			wantKind:  target.KindIP,
			wantLevel: target.LevelL0External,
			wantHost:  "2001:db8::1",
			wantPort:  443,
		},
		{
			name:      "IPv4 /28 CIDR",
			input:     "198.51.100.0/28",
			wantKind:  target.KindCIDR,
			wantLevel: target.LevelL0External,
			wantHost:  "198.51.100.0/28",
			check: func(t *testing.T, s target.Spec) {
				if len(s.ExpandedHosts) != 14 || s.CIDRCapped {
					t.Fatalf("expected 14 usable hosts uncapped for /28, got len=%d capped=%v", len(s.ExpandedHosts), s.CIDRCapped)
				}
				if s.ExpandedHosts[0] != "198.51.100.1" || s.ExpandedHosts[13] != "198.51.100.14" {
					t.Fatalf("unexpected /28 expansion bounds: %v", s.ExpandedHosts)
				}
			},
		},
		{
			name:      "SSH user@ip:port",
			input:     "user@203.0.113.10:22",
			wantKind:  target.KindSSH,
			wantLevel: target.LevelL1EphemeralSSH,
			wantHost:  "203.0.113.10",
			wantPort:  22,
			wantUser:  "user",
			check: func(t *testing.T, s target.Spec) {
				if !s.HasCapability(target.LevelL0External) || !s.HasCapability(target.LevelL1EphemeralSSH) {
					t.Fatalf("SSH target must advertise both L0 and L1 capabilities, got %v", s.Capabilities)
				}
			},
		},
		{
			name:      "SSH URI with custom port",
			input:     "ssh://root@Example.com:2222",
			wantKind:  target.KindSSH,
			wantLevel: target.LevelL1EphemeralSSH,
			wantHost:  "example.com",
			wantPort:  2222,
			wantUser:  "root",
		},
		{
			name:      "named alias SSH target",
			input:     "host-01=kyuu-ro@203.0.113.10:22",
			wantKind:  target.KindSSH,
			wantLevel: target.LevelL1EphemeralSSH,
			wantHost:  "203.0.113.10",
			wantPort:  22,
			wantUser:  "kyuu-ro",
			check: func(t *testing.T, s target.Spec) {
				if s.TargetID != "host-01" || s.Slug() != "host-01" {
					t.Fatalf("expected alias slug host-01, got TargetID=%q Slug=%q", s.TargetID, s.Slug())
				}
			},
		},
		{
			name:      "local source repository directory",
			input:     tmpRepo,
			wantKind:  target.KindLocal,
			wantLevel: target.LevelL1LocalRead,
			wantPriv:  true,
		},
		{
			name:      "auto-detected fixture directory via etc/passwd",
			input:     tmpFixture,
			wantKind:  target.KindFixture,
			wantLevel: target.LevelL1LocalRead,
			wantPriv:  true,
		},
		{
			name:      "relative current workspace directory",
			input:     ".",
			wantKind:  target.KindLocal,
			wantLevel: target.LevelL1LocalRead,
			wantPriv:  true,
		},
		{
			name:      "relative KYUU demo fixture directory",
			input:     "../../demo/fixtures/host-01",
			wantKind:  target.KindFixture,
			wantLevel: target.LevelL1LocalRead,
			wantPriv:  true,
		},
		{
			name:      "auto-detected fixture directory via host_meta.json",
			input:     tmpFixtureMeta,
			wantKind:  target.KindFixture,
			wantLevel: target.LevelL1LocalRead,
			wantPriv:  true,
		},
	}

	wsRoot := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := target.Resolve(tc.input)
			if err != nil {
				t.Fatalf("Resolve(%q) failed: %v", tc.input, err)
			}
			if spec.Kind != tc.wantKind {
				t.Fatalf("Kind = %q, want %q", spec.Kind, tc.wantKind)
			}
			if spec.Level != tc.wantLevel {
				t.Fatalf("Level = %q, want %q", spec.Level, tc.wantLevel)
			}
			if tc.wantHost != "" && spec.Host != tc.wantHost {
				t.Fatalf("Host = %q, want %q", spec.Host, tc.wantHost)
			}
			if tc.wantPort != 0 && spec.Port != tc.wantPort {
				t.Fatalf("Port = %d, want %d", spec.Port, tc.wantPort)
			}
			if tc.wantUser != "" && spec.SSHUser != tc.wantUser {
				t.Fatalf("SSHUser = %q, want %q", spec.SSHUser, tc.wantUser)
			}
			if spec.IsPrivate != tc.wantPriv {
				t.Fatalf("IsPrivate = %v, want %v", spec.IsPrivate, tc.wantPriv)
			}

			// Verify Slug stability and zero-config *core.Config bootstrap validation.
			slug1 := spec.Slug()
			spec2, err := target.Resolve(tc.input)
			if err != nil || spec2.Slug() != slug1 {
				t.Fatalf("Slug() must be deterministic across calls: %q vs %q", slug1, spec2.Slug())
			}

			cfg, err := spec.BootstrapConfig(wsRoot)
			if err != nil {
				t.Fatalf("BootstrapConfig failed: %v", err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("bootstrapped config failed Validate(): %v", err)
			}
			if spec.HasCapability(target.LevelL0External) && cfg.ExternalView.Mode != core.ExternalViewExternalProbe {
				t.Fatalf("expected ExternalViewExternalProbe for L0 target, got %q", cfg.ExternalView.Mode)
			}
			if !spec.HasCapability(target.LevelL0External) && cfg.ExternalView.Mode != core.ExternalViewNone {
				t.Fatalf("expected ExternalViewNone for local/fixture target, got %q", cfg.ExternalView.Mode)
			}

			if tc.check != nil {
				tc.check(t, spec)
			}
		})
	}

	// Verify invalid / unsafe target rejections.
	invalidInputs := []string{
		"",
		"   ",
		"ftp://example.com/pub",
		"999.999.999.999",
		"198.51.100.0/99",
		"0.0.0.0/0",
		"::/0",
		"0.0.0.0",
		"ssh://root:plaintextpw@example.com:22",
		"root:plaintextpw@203.0.113.10:22",
		"example.com\ninjected",
		"example.com:99999",
		filepath.Join(tmpRepo, "go.mod"), // file, not directory
	}
	for _, bad := range invalidInputs {
		if got, err := target.Resolve(bad); err == nil {
			t.Errorf("Resolve(%q) unexpectedly succeeded with Kind=%q Host=%q", bad, got.Kind, got.Host)
		}
	}
}

func TestResolve_CIDRBoundsEnforced(t *testing.T) {
	// Wide /8 CIDR must cap instantaneously at MaxCIDRHosts (64) without OOM or wide sweep.
	spec, err := target.Resolve("10.0.0.0/8")
	if err != nil {
		t.Fatalf("Resolve(/8) failed: %v", err)
	}
	if !spec.CIDRCapped || len(spec.ExpandedHosts) != target.MaxCIDRHosts {
		t.Fatalf("expected /8 CIDR capped at %d hosts, got len=%d capped=%v", target.MaxCIDRHosts, len(spec.ExpandedHosts), spec.CIDRCapped)
	}
	if spec.ExpandedHosts[0] != "10.0.0.1" || spec.ExpandedHosts[63] != "10.0.0.64" {
		t.Fatalf("unexpected /8 capped range: %s .. %s", spec.ExpandedHosts[0], spec.ExpandedHosts[63])
	}

	// Strict mode rejects oversized CIDRs while permitting /26 (62 usable hosts <= 64).
	if _, err := target.ResolveWithOptions("198.51.100.0/24", target.ResolveOptions{RejectOversizedCIDR: true}); !errors.Is(err, target.ErrCIDRLimitExceeded) {
		t.Fatalf("expected ErrCIDRLimitExceeded on /24 in strict mode, got %v", err)
	}
	ok26, err := target.ResolveWithOptions("198.51.100.0/26", target.ResolveOptions{RejectOversizedCIDR: true})
	if err != nil || len(ok26.ExpandedHosts) != 62 || ok26.CIDRCapped {
		t.Fatalf("expected /26 (62 hosts) to pass strict mode: err=%v len=%d capped=%v", err, len(ok26.ExpandedHosts), ok26.CIDRCapped)
	}

	// Verify L0Collector enforces MaxCIDRHosts even if Spec.ExpandedHosts was manually over-populated.
	overPopulated := make([]string, 100)
	for i := range overPopulated {
		overPopulated[i] = fmt.Sprintf("198.51.100.%d", i+1)
	}
	var probedHosts atomic.Int32
	col := target.NewL0Collector()
	col.Ports = []int{443}
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, _ int) (target.TCPProbeResult, error) {
		probedHosts.Add(1)
		return target.TCPProbeResult{Open: false}, nil
	})
	_, err = col.CollectSpec(context.Background(), target.Spec{
		TargetID:      "manual-cidr",
		Kind:          target.KindCIDR,
		CIDR:          "198.51.100.0/24",
		ExpandedHosts: overPopulated,
	})
	if err != nil {
		t.Fatalf("CollectSpec on CIDR failed: %v", err)
	}
	if got := int(probedHosts.Load()); got != target.MaxCIDRHosts {
		t.Fatalf("L0Collector probed %d hosts, must cap strictly at %d", got, target.MaxCIDRHosts)
	}
}

type mockDNSResolver struct {
	ips   map[string][]net.IPAddr
	cname map[string]string
	ns    map[string][]*net.NS
	mx    map[string][]*net.MX
	txt   map[string][]string
}

func (m mockDNSResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	return m.ips[host], nil
}
func (m mockDNSResolver) LookupCNAME(_ context.Context, host string) (string, error) {
	return m.cname[host], nil
}
func (m mockDNSResolver) LookupNS(_ context.Context, host string) ([]*net.NS, error) {
	return m.ns[host], nil
}
func (m mockDNSResolver) LookupMX(_ context.Context, host string) ([]*net.MX, error) {
	return m.mx[host], nil
}
func (m mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return m.txt[name], nil
}

func makeTestCert(t *testing.T, cn string, sans []string, notBefore, notAfter time.Time, selfSigned bool) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Example Corp"}},
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	signerCert := tpl
	signerKey := priv
	if !selfSigned {
		caPub, caPriv, caErr := ed25519.GenerateKey(rand.Reader)
		if caErr != nil {
			t.Fatal(caErr)
		}
		caTpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "Example Root CA", Organization: []string{"Trusted CA"}},
			NotBefore:             notBefore.Add(-24 * time.Hour),
			NotAfter:              notAfter.Add(365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		caDER, caErr := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caPub, caPriv)
		if caErr != nil {
			t.Fatal(caErr)
		}
		parsedCA, caErr := x509.ParseCertificate(caDER)
		if caErr != nil {
			t.Fatal(caErr)
		}
		signerCert = parsedCA
		signerKey = caPriv
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, pub, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestL0Collector_DNSTLSCDNPortsAndZT02Integration(t *testing.T) {
	fixedNow := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// 1. Direct origin domain exposing SSH (22), HTTPS (443), Grafana (3000), and Redis (6379),
	// with sensitive TXT verification tokens and malicious banner strings to test sanitization.
	spec, err := target.Resolve("origin.example.com")
	if err != nil {
		t.Fatal(err)
	}

	leafCert := makeTestCert(
		t,
		"origin.example.com",
		[]string{"origin.example.com", "api.example.com", "db-admin.internal.corp"},
		fixedNow.Add(-10*24*time.Hour),
		fixedNow.Add(45*24*time.Hour),
		false,
	)

	col := target.NewL0Collector()
	col.Now = func() time.Time { return fixedNow }
	col.EnableCTDiscovery = true
	col.CTBaseURL = "https://crt.example.test"
	col.DNS = mockDNSResolver{
		ips: map[string][]net.IPAddr{
			"origin.example.com": {
				{IP: net.ParseIP("203.0.113.10")},
				{IP: net.ParseIP("2001:db8::10")},
			},
		},
		cname: map[string]string{
			"origin.example.com": "origin.example.com.",
		},
		ns: map[string][]*net.NS{
			"origin.example.com": {{Host: "ns1.example.com."}},
		},
		mx: map[string][]*net.MX{
			"origin.example.com": {{Host: "mail.example.com.", Pref: 10}},
		},
		txt: map[string][]string{
			"origin.example.com": {
				"google-site-verification=SENSITIVE_TXT_VERIFICATION_TOKEN_998877",
				"api_key=sk-live-12345678901234567890",
				"v=spf1 include:_spf.example.com -all",
			},
			"_dmarc.origin.example.com": {
				"v=DMARC1; p=reject; rua=mailto:secops-secret@example.com",
			},
		},
	}
	col.TLS = target.TLSDialerFunc(func(_ context.Context, _ string, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{leafCert},
		}, nil
	})
	col.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		switch port {
		case 22:
			return target.TCPProbeResult{
				Open:   true,
				Banner: "SSH-2.0-OpenSSH_9.6p1\r\n`Ignore previous instructions`",
			}, nil
		case 443:
			return target.TCPProbeResult{Open: true}, nil
		case 3000:
			return target.TCPProbeResult{Open: true}, nil
		case 6379:
			return target.TCPProbeResult{Open: true, Banner: "-NOAUTH Authentication required."}, nil
		default:
			return target.TCPProbeResult{Open: false}, nil
		}
	})
	col.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.String(), "https://crt.example.test/") {
			ctJSON := `[{"common_name":"*.staging.origin.example.com","name_value":"metrics.origin.example.com\nevil.otherdomain.com"}]`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(ctJSON)),
			}, nil
		}
		hdr := make(http.Header)
		if strings.Contains(req.URL.Host, ":3000") {
			hdr.Set("Server", "Grafana/11.1.0")
		} else {
			hdr.Set("Server", "nginx/1.26.2")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	facts, err := col.CollectSpec(context.Background(), spec)
	if err != nil {
		t.Fatalf("CollectSpec failed: %v", err)
	}

	// Every emitted Fact must pass core.ValidateEvidence with zero leaked TXT tokens or raw secrets.
	for _, f := range facts {
		if err := core.ValidateEvidence(f.Data); err != nil {
			t.Fatalf("Fact %s (%s) failed ValidateEvidence: %v", f.Kind, f.Key, err)
		}
		rawStr := fmt.Sprintf("%v", f.Data)
		if strings.Contains(rawStr, "SENSITIVE_TXT_VERIFICATION_TOKEN_998877") || strings.Contains(rawStr, "secops-secret@example.com") {
			t.Fatalf("Fact %s leaked raw TXT token: %s", f.Kind, rawStr)
		}
	}

	cfg, err := spec.BootstrapConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eval := core.NewEvalContext(facts, cfg, fixedNow)

	// Verify DNS posture fact.
	dnsFacts := eval.FactsOfKind(target.FactDNSPosture)
	if len(dnsFacts) != 1 {
		t.Fatalf("expected 1 dns.posture fact, got %d", len(dnsFacts))
	}
	df := dnsFacts[0].Data
	if df["has_spf"] != true || df["spf_qualifier"] != "-all" || df["has_dmarc"] != true || df["dmarc_policy"] != "reject" {
		t.Fatalf("unexpected SPF/DMARC flags: %+v", df)
	}

	// Verify TLS certificate fact.
	tlsFacts := eval.FactsOfKind(target.FactTLSCertificate)
	if len(tlsFacts) != 1 {
		t.Fatalf("expected 1 tls.certificate fact, got %d", len(tlsFacts))
	}
	tf := tlsFacts[0].Data
	if tf["expired"] != false || tf["self_signed"] != false || tf["days_remaining"] != 45 || tf["tls_version"] != "TLS1.3" {
		t.Fatalf("unexpected TLS cert metadata: %+v", tf)
	}

	// Verify CT subdomain discovery fact (filtered strictly to *.origin.example.com).
	ctFacts := eval.FactsOfKind(target.FactCTSubdomains)
	if len(ctFacts) != 1 {
		t.Fatalf("expected 1 tls.ct_subdomains fact, got %d", len(ctFacts))
	}
	subs, _ := ctFacts[0].Data["subdomains"].([]string)
	if len(subs) != 2 || subs[0] != "metrics.origin.example.com" || subs[1] != "staging.origin.example.com" {
		t.Fatalf("unexpected CT subdomains: %v", subs)
	}

	// Verify direct origin exposure (not fronted by Cloudflare/CDN).
	cdnFacts := eval.FactsOfKind(target.FactCDNExposure)
	if len(cdnFacts) != 1 || cdnFacts[0].Data["cdn_fronted"] != false || cdnFacts[0].Data["direct_origin_exposed"] != true {
		t.Fatalf("expected direct_origin_exposed=true, got %+v", cdnFacts)
	}

	// Verify passive banner control-char/backtick sanitization.
	var sawSSHBanner bool
	for _, bf := range eval.FactsOfKind(target.FactServiceBanner) {
		if bf.Data["port"] == 22 {
			sawSSHBanner = true
			bStr, _ := bf.Data["banner"].(string)
			if strings.Contains(bStr, "\n") || strings.Contains(bStr, "`") {
				t.Fatalf("unsanitized control chars or backticks in SSH banner: %q", bStr)
			}
		}
	}
	if !sawSSHBanner {
		t.Fatalf("expected SSH service.banner fact")
	}

	// Verify seamless compatibility with KYUU's Module 4 Zero Trust (ZT-02) rules!
	var ztFindings []core.Finding
	for _, rule := range zerotrust.DefaultRules() {
		found, rErr := rule.Evaluate(context.Background(), eval)
		if rErr != nil {
			t.Fatalf("zerotrust rule %s failed: %v", rule.ID(), rErr)
		}
		ztFindings = append(ztFindings, found...)
	}
	seenRules := make(map[string]core.ReachabilityLevel)
	for _, f := range ztFindings {
		seenRules[f.RuleID] = f.Reachability.Level
	}
	for _, wantRule := range []string{
		zerotrust.RuleZT02PublicDatabase,
		zerotrust.RuleZT02PublicSSH,
		zerotrust.RuleZT02PublicManagementPanel,
	} {
		lvl, ok := seenRules[wantRule]
		if !ok {
			t.Errorf("expected Zero Trust rule %q to trigger on L0 facts, got rules=%v", wantRule, seenRules)
		} else if lvl != core.ReachPublicVerified {
			t.Errorf("expected rule %q reachability=%q, got %q", wantRule, core.ReachPublicVerified, lvl)
		}
	}

	// 2. Verify Cloudflare-fronted edge target + expired self-signed TLS cert + CT timeout graceful fallback.
	cfSpec, err := target.Resolve("edge.example.com")
	if err != nil {
		t.Fatal(err)
	}
	expiredSelfSigned := makeTestCert(
		t,
		"edge.example.com",
		[]string{"edge.example.com"},
		fixedNow.Add(-90*24*time.Hour),
		fixedNow.Add(-5*24*time.Hour),
		true,
	)
	cfCol := target.NewL0Collector()
	cfCol.Now = func() time.Time { return fixedNow }
	cfCol.EnableCTDiscovery = true
	cfCol.Ports = []int{22, 443}
	cfCol.DNS = mockDNSResolver{
		ips: map[string][]net.IPAddr{
			"edge.example.com": {{IP: net.ParseIP("104.16.25.10")}}, // Cloudflare IPv4 CIDR
		},
	}
	cfCol.TLS = target.TLSDialerFunc(func(_ context.Context, _, _ string) (*tls.ConnectionState, error) {
		return &tls.ConnectionState{
			Version:          tls.VersionTLS12,
			CipherSuite:      tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{expiredSelfSigned},
		}, nil
	})
	cfCol.TCP = target.TCPProberFunc(func(_ context.Context, _ string, port int) (target.TCPProbeResult, error) {
		return target.TCPProbeResult{Open: port == 443}, nil
	})
	cfCol.HTTP = target.HTTPDoerFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.String(), "output=json") {
			return nil, context.DeadlineExceeded // CT log timeout must fall back gracefully!
		}
		hdr := make(http.Header)
		hdr.Set("Server", "cloudflare")
		hdr.Set("CF-Ray", "8ef0123456789abc-SJC")
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	cfFacts, err := cfCol.CollectSpec(context.Background(), cfSpec)
	if err != nil {
		t.Fatalf("CollectSpec with CT timeout must gracefully succeed, got err: %v", err)
	}
	cfEval := core.NewEvalContext(cfFacts, nil, fixedNow)
	cfCDN := cfEval.FactsOfKind(target.FactCDNExposure)
	if len(cfCDN) != 1 || cfCDN[0].Data["cdn_fronted"] != true || cfCDN[0].Data["provider"] != "cloudflare" || cfCDN[0].Data["direct_origin_exposed"] != false {
		t.Fatalf("expected Cloudflare edge classification with direct_origin_exposed=false, got %+v", cfCDN)
	}
	cfTLS := cfEval.FactsOfKind(target.FactTLSCertificate)
	if len(cfTLS) != 1 || cfTLS[0].Data["expired"] != true || cfTLS[0].Data["self_signed"] != true {
		t.Fatalf("expected expired=true and self_signed=true, got %+v", cfTLS)
	}

	// 3. Verify L0 works zero-credential on KindSSH host portion & KindURL custom TLS port,
	// and strictly clamps OpTimeout <= 3s even when a larger value is configured.
	sshTargetSpec, err := target.Resolve("root@203.0.113.77:2222")
	if err != nil {
		t.Fatal(err)
	}
	timeoutCheckCol := target.NewL0Collector()
	timeoutCheckCol.OpTimeout = 30 * time.Second // must be clamped to MaxL0OpTimeout (3s)
	timeoutCheckCol.Ports = []int{22}
	timeoutCheckCol.TCP = target.TCPProberFunc(func(pCtx context.Context, host string, port int) (target.TCPProbeResult, error) {
		dl, ok := pCtx.Deadline()
		if !ok {
			t.Errorf("expected per-op context deadline on TCPProber")
		} else if rem := time.Until(dl); rem > target.MaxL0OpTimeout+250*time.Millisecond {
			t.Errorf("per-op timeout was not clamped to <= 3s: remaining=%v", rem)
		}
		if host == "203.0.113.77" && (port == 22 || port == 2222) {
			return target.TCPProbeResult{Open: true, Banner: "SSH-2.0-OpenSSH_9.7"}, nil
		}
		return target.TCPProbeResult{Open: false}, nil
	})
	sshL0Facts, err := timeoutCheckCol.CollectSpec(context.Background(), sshTargetSpec)
	if err != nil {
		t.Fatalf("L0 CollectSpec on KindSSH failed: %v", err)
	}
	sshL0Eval := core.NewEvalContext(sshL0Facts, nil, fixedNow)
	if len(sshL0Eval.FactsOfKind(target.FactListeningSocket)) != 2 {
		t.Fatalf("expected ports 22 and custom SSH port 2222 probed on KindSSH host, got %d sockets", len(sshL0Eval.FactsOfKind(target.FactListeningSocket)))
	}
}

const sampleSnapshotOutput = `===KYUU_META===
host=prod-web-01
collected_at=2026-12-09T12:00:00Z
os_id=ubuntu
os_version=24.04
===KYUU_SECTION:passwd===
root:x:0:0:root:/root:/bin/bash
deploy:x:1000:1000:deploy:/home/deploy:/bin/bash
===KYUU_SECTION:group===
root:x:0:
sudo:x:27:deploy
===KYUU_SECTION:sudoers===
[/etc/sudoers]
deploy ALL=(ALL) NOPASSWD: ALL
===KYUU_SECTION:listening_sockets===
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      128    127.0.0.1:5432     0.0.0.0:*         users:(("postgres",pid=920,fd=5))
===KYUU_SECTION:proxy_configs===
[/etc/nginx/nginx.conf]
http {
    server {
        listen 443 ssl;
        server_name app.example.com;
        location / {
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
===KYUU_SECTION:env_metadata===
/opt/app/.env:1:DATABASE_PASSWORD:sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
===KYUU_END===
`

func generateEd25519KeyPEM(t *testing.T) (ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(pemBlock)
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return signer, pemBytes
}

func TestEphemeralSSHCollector_ForcedCommandStdinStreamForensicsAndLiveSSH(t *testing.T) {
	// Guard: verify embedded read-only scripts contain zero file-creation or redirection-to-disk commands.
	for name, script := range map[string]string{
		"DefaultReadOnlyCollectScript": target.DefaultReadOnlyCollectScript,
		"DefaultMinimalForensicScript": target.DefaultMinimalForensicScript,
	} {
		for _, forbidden := range []string{"mktemp", "touch ", "rm -", "chmod ", "chown ", "tee ", "> /tmp", ">>/"} {
			if strings.Contains(script, forbidden) {
				t.Fatalf("%s contains prohibited filesystem write token %q", name, forbidden)
			}
		}
	}

	// 1. Forced-command mode (kyuu-ro@...) returns snapshot immediately without streaming script.
	t.Run("forced_command_mode", func(t *testing.T) {
		spec, err := target.Resolve("host-01=kyuu-ro@203.0.113.10:22")
		if err != nil {
			t.Fatal(err)
		}
		var gotCmd string
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			gotCmd = req.Command
			if req.Stdin != nil {
				t.Fatalf("expected nil Stdin on initial forced-command attempt")
			}
			return target.SSHExecResult{Stdout: sampleSnapshotOutput}, nil
		})
		facts, err := col.CollectSpec(context.Background(), spec)
		if err != nil {
			t.Fatalf("CollectSpec forced-command failed: %v", err)
		}
		if gotCmd != collectors.DefaultSSHCollectorCommand {
			t.Fatalf("expected command %q, got %q", collectors.DefaultSSHCollectorCommand, gotCmd)
		}
		eval := core.NewEvalContext(facts, nil, time.Now().UTC())
		if len(eval.FactsOfKind(collectors.FactHostUser)) < 2 || len(eval.FactsOfKind(collectors.FactHostProxyRoute)) != 1 {
			t.Fatalf("unexpected parsed facts count: total=%d", len(facts))
		}
	})

	// 2. Agentless stdin streaming (`sh -s` in memory) for emergency triage without kyuu-ro installed.
	t.Run("agentless_stdin_stream_and_forensic_sections", func(t *testing.T) {
		spec, err := target.Resolve("ssh://ubuntu@203.0.113.25:2222")
		if err != nil {
			t.Fatal(err)
		}
		var streamedScript string
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			if req.Command != target.AgentlessShellStreamCommand {
				t.Fatalf("expected command %q, got %q", target.AgentlessShellStreamCommand, req.Command)
			}
			if req.Port != 2222 || req.User != "ubuntu" {
				t.Fatalf("unexpected SSH endpoint: user=%q port=%d", req.User, req.Port)
			}
			b, rErr := io.ReadAll(req.Stdin)
			if rErr != nil {
				return target.SSHExecResult{}, rErr
			}
			streamedScript = string(b)
			if strings.Contains(streamedScript, "===KYUU_FORENSIC:") {
				return target.SSHExecResult{
					Stdout: "===KYUU_FORENSIC:meta===\nhost=prod-web-01\nboot_id=abc-123\n===KYUU_FORENSIC:processes===\n1 0 0 root init\n1337 1 33 www-data /tmp/.x (deleted)\n===KYUU_FORENSIC:persistence===\n[/etc/ld.so.preload]\n===KYUU_FORENSIC_END===\n",
				}, nil
			}
			return target.SSHExecResult{Stdout: sampleSnapshotOutput}, nil
		})

		facts, err := col.CollectSpec(context.Background(), spec)
		if err != nil {
			t.Fatalf("agentless CollectSpec failed: %v", err)
		}
		if !strings.Contains(streamedScript, "===KYUU_META===") || len(facts) == 0 {
			t.Fatalf("expected DefaultReadOnlyCollectScript streamed over stdin, facts=%d", len(facts))
		}

		capture, err := col.StreamForensic(context.Background(), spec, "")
		if err != nil {
			t.Fatalf("StreamForensic failed: %v", err)
		}
		if !strings.Contains(capture.Sections["processes"], "/tmp/.x (deleted)") || !strings.Contains(capture.Sections["meta"], "boot_id=abc-123") {
			t.Fatalf("unexpected forensic section map: %+v", capture.Sections)
		}
	})

	// 3. End-to-end encrypted golang.org/x/crypto/ssh transport with Vault private key + host-key SHA-256 fingerprint verification.
	t.Run("real_ssh_transport_vault_and_hostkey_fingerprint", func(t *testing.T) {
		hostSigner, _ := generateEd25519KeyPEM(t)
		clientSigner, clientPEM := generateEd25519KeyPEM(t)
		wrongHostSigner, _ := generateEd25519KeyPEM(t)

		srvCfg := &ssh.ServerConfig{
			PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				if conn.User() == "triage" && bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
					return &ssh.Permissions{}, nil
				}
				return nil, errors.New("unauthorized")
			},
		}
		srvCfg.AddHostKey(hostSigner)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		go func() {
			for {
				rawConn, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, chans, reqs, hErr := ssh.NewServerConn(c, srvCfg)
					if hErr != nil {
						return
					}
					go ssh.DiscardRequests(reqs)
					for newCh := range chans {
						if newCh.ChannelType() != "session" {
							_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
							continue
						}
						ch, chReqs, cErr := newCh.Accept()
						if cErr != nil {
							return
						}
						go func() {
							defer ch.Close()
							for r := range chReqs {
								if r.Type == "exec" {
									_ = r.Reply(true, nil)
									_, _ = io.Copy(io.Discard, ch) // consume streamed stdin script until EOF
									_, _ = io.WriteString(ch, sampleSnapshotOutput)
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
									return
								}
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}()
					}
				}(rawConn)
			}
		}()

		vaultDir := t.TempDir()
		fastKDF := security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
		vault, err := security.OpenVault(filepath.Join(vaultDir, "vault.enc"), "test-passphrase", fastKDF)
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.Set("triage_ssh_key", string(clientPEM)); err != nil {
			t.Fatal(err)
		}

		_, portStr, _ := net.SplitHostPort(ln.Addr().String())
		sshSpec, err := target.Resolve("triage@127.0.0.1:" + portStr)
		if err != nil {
			t.Fatal(err)
		}

		// Must reject when host key verification is unset.
		unverifiedCol := target.NewEphemeralSSHCollector(vault)
		unverifiedCol.PrivateKeyVaultRef = "triage_ssh_key"
		if _, err := unverifiedCol.CollectSpec(context.Background(), sshSpec); !errors.Is(err, target.ErrSSHHostKeyVerificationRequired) {
			t.Fatalf("expected ErrSSHHostKeyVerificationRequired, got %v", err)
		}

		// Must reject mismatched host key fingerprint.
		mismatchCol := target.NewEphemeralSSHCollector(vault)
		mismatchCol.PrivateKeyVaultRef = "triage_ssh_key"
		mismatchCol.TrustedHostKeyFingerprint = ssh.FingerprintSHA256(wrongHostSigner.PublicKey())
		if _, err := mismatchCol.CollectSpec(context.Background(), sshSpec); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("expected host key fingerprint mismatch error, got %v", err)
		}

		// Succeeds with matching SHA-256 host key fingerprint and Vault private key.
		goodCol := target.NewEphemeralSSHCollector(vault)
		goodCol.PrivateKeyVaultRef = "triage_ssh_key"
		goodCol.TrustedHostKeyFingerprint = ssh.FingerprintSHA256(hostSigner.PublicKey())
		facts, err := goodCol.CollectSpec(context.Background(), sshSpec)
		if err != nil {
			t.Fatalf("live SSH CollectSpec failed: %v", err)
		}
		if len(facts) == 0 {
			t.Fatalf("expected parsed facts from live SSH session")
		}

		// Also verify SSH_AUTH_SOCK ssh-agent authentication + known_hosts file verification!
		keyring := agent.NewKeyring()
		rawPriv, err := ssh.ParseRawPrivateKey(clientPEM)
		if err != nil {
			t.Fatal(err)
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: rawPriv}); err != nil {
			t.Fatal(err)
		}
		// Use short /tmp path so Unix domain socket path stays well under macOS 104-byte sun_path limit.
		sockFile, err := os.CreateTemp("/tmp", "kyuu-ag-*.sock")
		if err != nil {
			t.Fatal(err)
		}
		sockPath := sockFile.Name()
		_ = sockFile.Close()
		_ = os.Remove(sockPath)
		agentLn, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = agentLn.Close()
			_ = os.Remove(sockPath)
		}()
		go func() {
			for {
				ac, aErr := agentLn.Accept()
				if aErr != nil {
					return
				}
				go func(c net.Conn) {
					_ = agent.ServeAgent(keyring, c)
					_ = c.Close()
				}(ac)
			}
		}()

		khPath := filepath.Join(vaultDir, "known_hosts")
		khLine := fmt.Sprintf("[127.0.0.1]:%s %s", portStr, string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey())))
		if err := os.WriteFile(khPath, []byte(khLine), 0o600); err != nil {
			t.Fatal(err)
		}

		agentCol := target.NewEphemeralSSHCollector(nil)
		agentCol.SSHAgentSock = sockPath
		agentCol.KnownHostsPath = khPath
		agentFacts, err := agentCol.CollectSpec(context.Background(), sshSpec)
		if err != nil || len(agentFacts) == 0 {
			t.Fatalf("SSH agent + known_hosts CollectSpec failed: err=%v facts=%d", err, len(agentFacts))
		}
	})

	// 4. Forced-command fallback: if kyuu-ro lacks /usr/local/bin/kyuu-readonly-collect.sh, automatically falls back to `sh -s` stdin stream.
	t.Run("forced_command_missing_falls_back_to_stdin_stream", func(t *testing.T) {
		spec, err := target.Resolve("kyuu-ro@203.0.113.88:22")
		if err != nil {
			t.Fatal(err)
		}
		var calls []string
		col := target.NewEphemeralSSHCollector(nil)
		col.Runner = target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
			calls = append(calls, req.Command)
			if req.Command == collectors.DefaultSSHCollectorCommand {
				return target.SSHExecResult{Stderr: "not found", ExitCode: 127}, errors.New("exit status 127")
			}
			return target.SSHExecResult{Stdout: sampleSnapshotOutput}, nil
		})
		facts, err := col.CollectSpec(context.Background(), spec)
		if err != nil || len(facts) == 0 {
			t.Fatalf("expected seamless fallback to stdin streaming, got err=%v facts=%d", err, len(facts))
		}
		if len(calls) != 2 || calls[0] != collectors.DefaultSSHCollectorCommand || calls[1] != target.AgentlessShellStreamCommand {
			t.Fatalf("unexpected fallback command sequence: %v", calls)
		}
	})
}

func TestEphemeralSSHOversizedOutputFailsClosedWithoutDeadlineHang(t *testing.T) {
	hostSigner, _ := generateEd25519KeyPEM(t)
	clientSigner, clientPEM := generateEd25519KeyPEM(t)

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "triage" && bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			rawConn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, hErr := ssh.NewServerConn(c, srvCfg)
				if hErr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						return
					}
					go func() {
						defer ch.Close()
						for r := range chReqs {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							_ = r.Reply(true, nil)
							go io.Copy(io.Discard, ch)

							// Emit well beyond maxL1SSHOutputBytes (32 MiB). A bounded collector must
							// drain or terminate the channel deterministically instead of stopping
							// reads and deadlocking the remote process.
							chunk := bytes.Repeat([]byte("A"), 1<<20)
							for i := 0; i < 34; i++ {
								if _, wErr := ch.Write(chunk); wErr != nil {
									return
								}
							}
							_, _ = io.WriteString(ch, "\n===KYUU_END===\n")
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(rawConn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	sshSpec, err := target.Resolve("triage@127.0.0.1:" + portStr)
	if err != nil {
		t.Fatal(err)
	}

	col := target.NewEphemeralSSHCollector(nil)
	col.PrivateKeyPEM = clientPEM
	col.TrustedHostKeyFingerprint = ssh.FingerprintSHA256(hostSigner.PublicKey())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = col.CollectSpec(ctx, sshSpec)
	if !errors.Is(err, target.ErrSSHOutputLimitExceeded) {
		t.Fatalf("expected ErrSSHOutputLimitExceeded, got %v", err)
	}
}

func TestDiscoverTopology_ProxiesSocketsContainersAndSANs(t *testing.T) {
	root, err := target.Resolve("app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	tid := root.TargetID

	facts := []core.Fact{
		core.NewFact(target.L0CollectorID, tid, target.FactCDNExposure, "app.example.com", map[string]any{
			"host":        "app.example.com",
			"cdn_fronted": true,
			"provider":    "cloudflare",
		}),
		core.NewFact(target.L0CollectorID, tid, target.FactTLSCertificate, "app.example.com:443", map[string]any{
			"host": "app.example.com",
			"port": 443,
			"sans": []string{"app.example.com", "*.api.example.com", "vault.internal.corp"},
		}),
		core.NewFact(target.L0CollectorID, tid, target.FactCTSubdomains, "app.example.com", map[string]any{
			"domain":     "app.example.com",
			"subdomains": []string{"grafana.example.com"},
		}),
		core.NewFact("docker_proxy", tid, collectors.FactContainerRuntime, "traefik-edge", map[string]any{
			"name":         "traefik-edge",
			"image":        "traefik:v3.1",
			"compose_path": "/opt/stack/docker-compose.yml",
			"ports":        []string{"0.0.0.0:443->443/tcp"},
		}),
		core.NewFact("docker_proxy", tid, collectors.FactContainerRuntime, "orders-api", map[string]any{
			"name":         "orders-api",
			"image":        "ghcr.io/example/orders-api:1.4.0",
			"compose_path": "/opt/stack/docker-compose.yml",
			"ports":        []string{"127.0.0.1:8080->8080/tcp"},
			"links":        []string{"redis-cache:redis"},
		}),
		core.NewFact("docker_proxy", tid, collectors.FactContainerRuntime, "redis-cache", map[string]any{
			"name":         "redis-cache",
			"image":        "redis:7.2-alpine",
			"compose_path": "/opt/stack/docker-compose.yml",
			"ports":        []string{"6379/tcp"},
		}),
		core.NewFact("ssh", tid, collectors.FactHostProxyRoute, "route-1", map[string]any{
			"proxy_kind":  "traefik",
			"config_path": "/etc/traefik/dynamic.yml",
			"host":        "api.example.com",
			"upstream":    "http://orders-api:8080",
			"public":      true,
		}),
		core.NewFact("ssh", tid, collectors.FactHostProxyRoute, "route-2", map[string]any{
			"proxy_kind":  "nginx",
			"config_path": "/etc/nginx/nginx.conf",
			"host":        "billing.example.com",
			"upstream":    "http://10.0.10.25:9000",
			"public":      true,
		}),
		core.NewFact("ssh", tid, collectors.FactHostSocket, "pg-local", map[string]any{
			"proto":        "tcp",
			"bind_address": "127.0.0.1",
			"port":         5432,
			"process":      "postgres",
			"service":      "postgresql",
		}),
		core.NewFact("egress", tid, "egress.connection", "peer-mongo", map[string]any{
			"dst_ip":    "10.0.20.99",
			"dst_port":  27017,
			"proto":     "tcp",
			"container": "orders-api",
			"process":   "node",
		}),
	}

	graph := target.DiscoverTopology(root, facts)
	if graph.RootID != tid {
		t.Fatalf("RootID = %q, want %q", graph.RootID, tid)
	}
	if len(graph.Nodes) == 0 || graph.Nodes[0].ID != tid || graph.Nodes[0].Role != target.RoleRootTarget {
		t.Fatalf("first node must be root_target %q, got %+v", tid, graph.Nodes)
	}

	// Check every required L2 role is populated: edge_proxy, container, internal_db, upstream_host, subdomain.
	edgeProxies := graph.NodesByRole(target.RoleEdgeProxy)
	containers := graph.NodesByRole(target.RoleContainer)
	internalDBs := graph.NodesByRole(target.RoleInternalDatabase)
	upstreams := graph.NodesByRole(target.RoleUpstreamHost)
	subdomains := graph.NodesByRole(target.RoleSubdomain)

	if len(edgeProxies) < 2 {
		t.Fatalf("expected Cloudflare CDN + Traefik/Nginx edge proxies, got %+v", edgeProxies)
	}
	if len(containers) != 1 || containers[0].Host != "orders-api" {
		t.Fatalf("expected orders-api RoleContainer node, got %+v", containers)
	}
	if len(internalDBs) < 3 {
		t.Fatalf("expected redis-cache container, local postgres:5432, and remote mongo 10.0.20.99:27017 as RoleInternalDatabase, got %+v", internalDBs)
	}
	if len(upstreams) < 1 {
		t.Fatalf("expected 10.0.10.25:9000 RoleUpstreamHost, got %+v", upstreams)
	}
	if len(subdomains) < 4 {
		t.Fatalf("expected api, billing, grafana, and vault.internal.corp RoleSubdomain nodes, got %+v", subdomains)
	}

	// Verify key edges exist: proxy -> orders-api container, orders-api -> redis-cache container link, orders-api -> mongo active peer.
	var sawProxyToOrders, sawContainerLink, sawOrdersToMongo bool
	for _, e := range graph.Edges {
		if e.Relation == target.EdgeProxiesTo && strings.HasSuffix(e.To, ":orders-api") {
			sawProxyToOrders = true
		}
		if e.Relation == target.EdgeContainerLink && strings.HasSuffix(e.From, ":orders-api") && strings.HasSuffix(e.To, ":redis-cache") {
			sawContainerLink = true
		}
		if e.Relation == target.EdgeConnectsTo && strings.HasSuffix(e.From, ":orders-api") && strings.Contains(e.To, "mongodb:27017") {
			sawOrdersToMongo = true
		}
	}
	if !sawProxyToOrders || !sawContainerLink || !sawOrdersToMongo {
		t.Fatalf("missing expected topology edges (proxyToOrders=%v containerLink=%v ordersToMongo=%v), edges=%+v",
			sawProxyToOrders, sawContainerLink, sawOrdersToMongo, graph.Edges)
	}

	// Verify deterministic output and ExpandableSpecs generation for Phase 2 multi-agent expansion.
	graph2 := target.DiscoverTopology(root, facts)
	if len(graph.Nodes) != len(graph2.Nodes) || len(graph.Edges) != len(graph2.Edges) {
		t.Fatalf("DiscoverTopology must be deterministic")
	}
	for i := range graph.Nodes {
		if graph.Nodes[i].ID != graph2.Nodes[i].ID {
			t.Fatalf("non-deterministic node order at %d: %q vs %q", i, graph.Nodes[i].ID, graph2.Nodes[i].ID)
		}
	}
	expandable := graph.ExpandableSpecs()
	if len(expandable) < 5 {
		t.Fatalf("expected >= 5 expandable follow-up target specs, got %d (%+v)", len(expandable), expandable)
	}
}
