package remediation

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// renderRejectBareIPTLS makes nginx refuse TLS connections that name no site.
func renderRejectBareIPTLS(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	portNum := parseSafePort(params["port"], 443)
	port := strconv.Itoa(portNum)
	snippetPath := "/etc/nginx/conf.d/00-kyuu-reject-bare-ip.conf"
	if p := strings.TrimSpace(params["snippet_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
		snippetPath = p
	}
	copied := map[string]string{
		"port":         port,
		"snippet_path": snippetPath,
	}
	nginxBlock := fmt.Sprintf("server {\n    listen %s ssl default_server;\n    listen [::]:%s ssl default_server;\n    server_name _;\n    ssl_reject_handshake on;\n}\n", port, port)
	return core.RemediationPlan{
		TemplateID: TemplateProxyRejectBareIPTLS,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("printf %%s %s | sudo tee %s >/dev/null", shellQuote(nginxBlock), shellQuote(snippetPath)),
			"sudo nginx -t && sudo systemctl reload nginx",
		},
		Notes: fmt.Sprintf("Configure a default_server block with ssl_reject_handshake on for port %s so bare-IP TLS handshakes without a valid SNI hostname do not expose production certificate SANs.", port),
	}, nil
}

// renderUniformErrors makes the errors of the proxy and of the services behind it look the same.
func renderUniformErrors(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	snippetPath := "/etc/nginx/snippets/kyuu-uniform-errors.conf"
	if p := strings.TrimSpace(params["snippet_path"]); composePathParam.MatchString(p) && !strings.Contains(p, "..") {
		snippetPath = p
	}
	copied := map[string]string{
		"snippet_path": snippetPath,
	}
	nginxBlock := "proxy_intercept_errors on;\n" +
		"proxy_hide_header Allow;\n" +
		"error_page 404 405 422 =404 @kyuu_uniform_not_found;\n" +
		"location @kyuu_uniform_not_found {\n" +
		"    default_type application/json;\n" +
		"    return 404 '{\"detail\":\"Not Found\"}';\n" +
		"}\n"
	return core.RemediationPlan{
		TemplateID: TemplateProxyUniformErrorEnvelope,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("printf %%s %s | sudo tee %s >/dev/null", shellQuote(nginxBlock), shellQuote(snippetPath)),
			fmt.Sprintf("# Include %s inside proxied API server blocks, then validate and reload:", snippetPath),
			"sudo nginx -t && sudo systemctl reload nginx",
		},
		Notes: "Enable proxy_intercept_errors on and normalize 404, 405, and 422 envelopes at the reverse proxy so automated scanners cannot distinguish proxy routes from backend API endpoints.",
	}, nil
}

// renderAuthChallenge limits automated requests to the login pages at Cloudflare.
func renderAuthChallenge(_ core.Finding, params map[string]string) (core.RemediationPlan, error) {
	rateNum := 15
	if n, err := strconv.Atoi(strings.TrimSpace(params["rate_limit"])); err == nil && n >= 1 && n <= 1000 {
		rateNum = n
	}
	var validPaths []string
	for _, raw := range strings.Split(params["auth_paths"], ",") {
		p := strings.TrimSpace(raw)
		if safeURLPathParam.MatchString(p) && !strings.Contains(p, "//") && strings.Trim(p, "/") != "" {
			validPaths = append(validPaths, p)
		}
	}
	if len(validPaths) == 0 {
		validPaths = []string{"/captcha", "/login", "/register", "/api/v1/auth/"}
	}
	copied := map[string]string{
		"auth_paths": strings.Join(validPaths, ","),
		"rate_limit": strconv.Itoa(rateNum),
	}
	var exprParts []string
	for _, p := range validPaths {
		exprParts = append(exprParts, fmt.Sprintf(`starts_with(http.request.uri.path, "%s")`, p))
	}
	expr := "(" + strings.Join(exprParts, " or ") + ")"
	return core.RemediationPlan{
		TemplateID: TemplateWAFAntiOCRAuthChallenge,
		Params:     copied,
		Commands: []string{
			fmt.Sprintf("# Cloudflare WAF http_ratelimit (%d req/60s -> managed_challenge): %s", rateNum, expr),
			"# Replace image CAPTCHA on auth endpoints with Cloudflare Turnstile and disable public /docs, /redoc, and /openapi.json in production.",
			"kyuu wake --mode dry-run --allow-waf-modify --no-llm --path /captcha",
		},
		Notes: fmt.Sprintf("Protect authentication and CAPTCHA endpoints (%s) with Cloudflare Turnstile or Managed Challenge plus a %d req/60s edge rate limit to defeat automated OCR and schema fuzzing.", strings.Join(validPaths, ", "), rateNum),
	}, nil
}
