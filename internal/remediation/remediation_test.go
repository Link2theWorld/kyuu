package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestRegisterAll(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll failed: %v", err)
	}
	// Idempotent registration check.
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("second RegisterAll failed: %v", err)
	}

	for _, tpl := range remediation.BuiltinTemplates() {
		if _, ok := reg.RemediationTemplate(tpl.ID()); !ok {
			t.Errorf("template %q is not registered", tpl.ID())
		}
	}
}

func TestUntrustedPackageName(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}
	malicious := core.Finding{
		RuleID: "nday.vuln_package",
		Asset:  core.Asset{Type: "package", Host: "host-01"},
		Vuln:   &core.VulnIntel{Package: "bad; rm -rf / $(whoami) `id`", FixedVersion: "2", Ecosystem: "Debian:12"},
	}
	rendered := remediation.AttachRemediations(reg, []core.Finding{malicious}, nil)[0]
	for _, cmd := range rendered.Remediation.Commands {
		if strings.ContainsAny(cmd, ";|`") || strings.Contains(cmd, "$(") {
			t.Fatalf("shell metacharacter escaped sanitization in command: %q", cmd)
		}
	}
}

func TestAntiARTEXRemediationTemplates(t *testing.T) {
	reg := core.NewRegistry()
	if err := remediation.RegisterAll(reg); err != nil {
		t.Fatalf("RegisterAll: %v", err)
	}

	cases := []struct {
		name         string
		finding      core.Finding
		wantTemplate string
		wantSubstrs  []string
	}{
		{
			name: "bare_ip_tls_reject_handshake",
			finding: core.Finding{
				RuleID: "l0.tls_ip_cert_leak",
				Asset:  core.Asset{ID: "edge-01:tcp:443", Host: "edge-01"},
				Evidence: map[string]any{
					"port": 443,
				},
			},
			wantTemplate: remediation.TemplateProxyRejectBareIPTLS,
			wantSubstrs:  []string{"ssl_reject_handshake on;", "default_server", "nginx -t"},
		},
		{
			name: "uniform_error_envelope",
			finding: core.Finding{
				RuleID: "l0.error_fingerprint_diff",
				Asset:  core.Asset{ID: "edge-01:proxy:nginx", Host: "edge-01"},
			},
			wantTemplate: remediation.TemplateProxyUniformErrorEnvelope,
			wantSubstrs:  []string{"proxy_intercept_errors on;", "error_page 404 405 422 =404", "nginx -t"},
		},
		{
			name: "anti_ocr_auth_challenge",
			finding: core.Finding{
				RuleID: "anomaly.captcha_ocr_burst",
				Asset:  core.Asset{ID: "api.example.test:path:/captcha", Host: "edge-01"},
			},
			wantTemplate: remediation.TemplateWAFAntiOCRAuthChallenge,
			wantSubstrs:  []string{"http_ratelimit", "Turnstile", "/captcha", "/api/v1/auth/"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := remediation.AttachRemediations(reg, []core.Finding{tc.finding}, nil)[0]
			if out.Remediation.TemplateID != tc.wantTemplate {
				t.Fatalf("TemplateID = %q, want %q", out.Remediation.TemplateID, tc.wantTemplate)
			}
			joined := strings.Join(out.Remediation.Commands, "\n")
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(joined, sub) {
					t.Errorf("commands missing %q:\n%s", sub, joined)
				}
			}
			if strings.Contains(out.Explanation, "!") || strings.Contains(out.Remediation.Notes, "!") {
				t.Errorf("exclamation mark found in %q / %q", out.Explanation, out.Remediation.Notes)
			}
			lower := strings.ToLower(out.Explanation + " " + out.Remediation.Notes)
			if strings.Contains(lower, "100%") || strings.Contains(lower, "guaranteed") {
				t.Errorf("forbidden marketing term in %q", lower)
			}
		})
	}
}
