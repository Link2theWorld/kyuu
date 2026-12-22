package target

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Canonical AI recon surface Fact.Kind constants emitted by L0Collector.
const (
	FactL0TLSIPCertLeak        = core.FactKindL0TLSIPCertLeak
	FactL0AIReconMetadata      = core.FactKindL0AIReconMetadata
	FactL0ErrorFingerprintDiff = core.FactKindL0ErrorFingerprintDiff

	maxAIReconBodyBytes  = 64 << 10 // 64 KiB read bound for /robots.txt, /llms.txt, OpenAPI, /health, /legal
	maxErrorDiffBodyBytes = 8 << 10 // 8 KiB read bound for 404 differential probes

	errorDiffRootProbePath = "/kyuu-probe-nonexistent-9f3a2c"
	errorDiffAPIProbePath  = "/api/v1/kyuu-probe-nonexistent-9f3a2c"
)

var (
	// Strict DNS hostname pattern (optional leading "*.") so non-domain CN strings are ignored.
	prodDomainPattern = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

	// Privacy-safe signal matchers (matched indicators are counted/classified, never persisted raw).
	reconEmailPattern         = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	reconSemverPattern        = regexp.MustCompile(`(?i)(?:\bversion\s*[:=]?\s*v?[0-9]+\.[0-9]+(?:\.[0-9]+)?\b|\bv[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9._-]+)?\b)`)
	reconRoutePathPattern     = regexp.MustCompile(`(?i)(?:^|[\s("'\x60])(/(?:api|v[0-9]+|internal|admin|graphql|mcp|rpc|auth|oauth|debug|docs|redoc|openapi)[a-z0-9._/\-]*)`)
	reconUpdateManifestRe     = regexp.MustCompile(`(?i)(?:latest\.(?:json|yml|yaml)|update[-_]?manifest|auto[-_]?update|download[-_]?url|\.(?:dmg|exe|msi|appimage|pkg)\b|/releases/latest\b)`)
	reconFrameworkPattern     = regexp.MustCompile(`(?i)\b(?:powered\s+by|built\s+with|generated\s+by|fastapi|starlette|uvicorn|gunicorn|django|flask|express|next\.js|nuxt|laravel|ruby\s+on\s+rails|spring\s+boot|asp\.net|gin-gonic|fiber)\b`)
	reconOpenAPISchemaMarkers = []string{`"openapi"`, `"swagger"`, "\nopenapi:", "\nswagger:"}
	reconOpenAPIDocsMarkers   = []string{"swagger-ui", "swaggeruibundle", "redoc.standalone", "<redoc", "scalar/api-reference", "rapidoc", "spec-url="}
)

var openAPIProbePaths = []string{
	"/openapi.json",
	"/openapi.yaml",
	"/api/v1/openapi.json",
	"/docs",
	"/redoc",
	"/api/v1/docs",
}

var sensitiveRobotsPathPrefixes = []string{
	"/admin",
	"/api",
	"/internal",
	"/graphql",
	"/debug",
	"/metrics",
	"/swagger",
	"/openapi",
	"/docs",
	"/redoc",
	"/console",
	"/manage",
	"/staff",
	"/ops",
	"/private",
	"/backup",
	"/config",
	"/staging",
	"/actuator",
	"/pprof",
	"/phpinfo",
	"/wp-admin",
	"/cgi-bin",
	"/auth",
	"/oauth",
	"/mcp",
}

var verboseHealthMetadataKeys = map[string]bool{
	"version":        true,
	"app_version":    true,
	"release":        true,
	"build":          true,
	"build_id":       true,
	"commit":         true,
	"git_sha":        true,
	"git_commit":     true,
	"sha":            true,
	"revision":       true,
	"framework":      true,
	"runtime":        true,
	"language":       true,
	"python_version": true,
	"node_version":   true,
	"go_version":     true,
	"ruby_version":   true,
	"php_version":    true,
	"java_version":   true,
	"server":         true,
	"hostname":       true,
	"instance":       true,
	"region":         true,
	"environment":    true,
	"env":            true,
	"database":       true,
	"db":             true,
	"postgres":       true,
	"mysql":          true,
	"redis":          true,
	"dependencies":   true,
	"services":       true,
	"operator":       true,
	"maintainer":     true,
	"owner":          true,
	"debug":          true,
}

var internalSubdomainLabels = map[string]bool{
	"admin":        true,
	"internal":     true,
	"staging":      true,
	"stage":        true,
	"dev":          true,
	"ops":          true,
	"mgmt":         true,
	"manage":       true,
	"db":           true,
	"database":     true,
	"grafana":      true,
	"portainer":    true,
	"coolify":      true,
	"dokploy":      true,
	"vpn":          true,
	"intranet":     true,
	"corp":         true,
	"k8s":          true,
	"kube":         true,
	"jenkins":      true,
	"gitlab":       true,
	"vault":        true,
	"metrics":      true,
	"prometheus":   true,
	"kibana":       true,
	"debug":        true,
	"api-internal": true,
	"backoffice":   true,
}

// InspectBareIPTLSCertLeak performs a bounded read-only TLS handshake WITHOUT SNI against ip:port
// and emits a structured FactL0TLSIPCertLeak fact if the peer presents production domain hostnames
// in CN/SAN rather than rejecting the handshake or serving a non-domain IP placeholder certificate.
func InspectBareIPTLSCertLeak(
	ctx context.Context,
	dialer TLSDialer,
	collectorID, targetID, ip string,
	port int,
	timeout time.Duration,
	now time.Time,
) (core.Fact, bool) {
	if dialer == nil || port <= 0 {
		return core.Fact{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return core.Fact{}, false
	}
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	ipStr := addr.Unmap().String()
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	state, dialErr := dialer.DialTLS(tCtx, net.JoinHostPort(ipStr, strconv.Itoa(port)), "")
	cancel()
	if dialErr != nil || state == nil {
		return core.Fact{}, false
	}
	return buildTLSIPCertLeakFact(collectorID, targetID, ipStr, port, state, now)
}

func buildTLSIPCertLeakFact(
	collectorID, targetID, ip string,
	port int,
	state *tls.ConnectionState,
	now time.Time,
) (core.Fact, bool) {
	if state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return core.Fact{}, false
	}
	leaf := state.PeerCertificates[0]
	leaked := extractLeakedProdDomains(leaf)
	if len(leaked) == 0 {
		return core.Fact{}, false
	}
	if len(leaked) > 32 {
		leaked = leaked[:32]
	}

	hasInternalSub := false
	for _, d := range leaked {
		if hasInternalDomainLabel(d) {
			hasInternalSub = true
			break
		}
	}

	fpSum := sha256.Sum256(leaf.Raw)
	fpHex := hex.EncodeToString(fpSum[:])

	cid := strings.TrimSpace(collectorID)
	if cid == "" {
		cid = L0CollectorID
	}
	key := fmt.Sprintf("%s:%d", ip, port)
	data := map[string]any{
		"host":                   core.SanitizeUntrustedText(ip, 128),
		"port":                   port,
		"leaked_domains":         leaked,
		"leaked_domain_count":    len(leaked),
		"has_internal_subdomain": hasInternalSub,
		"common_name":            core.SanitizeUntrustedText(leaf.Subject.CommonName, 160),
		"issuer":                 core.SanitizeUntrustedText(leaf.Issuer.String(), 200),
		"self_signed":            isSelfSignedCertificate(leaf),
		"tls_version":            formatTLSVersion(state.Version),
		"sha256_fingerprint":     fpHex,
		"vantage":                core.VantageExternal,
	}
	return stampCollectedAt(core.NewFact(cid, targetID, FactL0TLSIPCertLeak, key, core.SanitizeEvidence(data)), now), true
}

func extractLeakedProdDomains(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		cand := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if cand == "" {
			return
		}
		if _, err := netip.ParseAddr(cand); err == nil {
			return
		}
		if !prodDomainPattern.MatchString(cand) {
			return
		}
		if isPlaceholderCertDomain(cand) {
			return
		}
		clean := core.SanitizeUntrustedText(cand, 253)
		if clean != "" && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	for _, d := range leaf.DNSNames {
		add(d)
	}
	add(leaf.Subject.CommonName)
	sort.Strings(out)
	return out
}

func isPlaceholderCertDomain(domain string) bool {
	base := strings.TrimPrefix(domain, "*.")
	if base == "localhost" || base == "invalid" || base == "local" || base == "snakeoil" || base == "ingress.local" {
		return true
	}
	for _, suffix := range []string{
		".localhost",
		".local",
		".localdomain",
		".invalid",
		".home.arpa",
		".cluster.local",
		".svc",
		".snakeoil",
	} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

func hasInternalDomainLabel(domain string) bool {
	base := strings.TrimPrefix(strings.ToLower(domain), "*.")
	labels := strings.Split(base, ".")
	if len(labels) < 3 {
		return false
	}
	// Check non-apex subdomain labels.
	for _, lbl := range labels[:len(labels)-2] {
		if internalSubdomainLabels[lbl] {
			return true
		}
		for _, pfx := range []string{"admin-", "internal-", "staging-", "ops-", "mgmt-", "db-"} {
			if strings.HasPrefix(lbl, pfx) {
				return true
			}
		}
	}
	return false
}

type webProbeTarget struct {
	scheme string
	port   int
	origin string
}

// selectAIReconWebTargets selects at most 2 standard web origins (preferring 443, 8443, or explicit URL port;
// falling back to 80 only when 443 is closed) so AI service ports like 11434/3000/4000/8000/8080 are not
// probed with extra HTTP GETs unless explicitly requested via a URL target.
func selectAIReconWebTargets(dialHost, serverName string, openPorts []int, explicitScheme string, explicitPort int) []webProbeTarget {
	openSet := make(map[int]bool, len(openPorts))
	for _, p := range openPorts {
		openSet[p] = true
	}
	hdrHost := dialHost
	if serverName != "" {
		hdrHost = serverName
	}

	makeTarget := func(scheme string, port int) webProbeTarget {
		origin := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(hdrHost, strconv.Itoa(port)))
		if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
			origin = fmt.Sprintf("%s://%s", scheme, formatHostForURL(hdrHost))
		}
		return webProbeTarget{scheme: scheme, port: port, origin: origin}
	}

	seen := make(map[int]bool)
	var out []webProbeTarget
	add := func(scheme string, port int) {
		if port <= 0 || !openSet[port] || seen[port] || len(out) >= 2 {
			return
		}
		seen[port] = true
		out = append(out, makeTarget(scheme, port))
	}

	if (explicitScheme == "https" || explicitScheme == "http") && explicitPort > 0 {
		add(explicitScheme, explicitPort)
	}
	if openSet[443] {
		add("https", 443)
	}
	if openSet[8443] {
		add("https", 8443)
	}
	if len(out) == 0 && openSet[80] {
		add("http", 80)
	}
	return out
}

type boundedHTTPResponse struct {
	status      int
	contentType string
	allow       string
	server      string
	body        []byte
	ok          bool
}

func doBoundedPassiveGET(ctx context.Context, doer HTTPDoer, rawURL string, maxBytes int64, timeout time.Duration) boundedHTTPResponse {
	if doer == nil {
		return boundedHTTPResponse{}
	}
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return boundedHTTPResponse{}
	}
	req.Header.Set("User-Agent", "KYUU-BlueTeam-Defender/1.0 (Passive-Audit)")
	req.Header.Set("Accept", "application/json, text/plain, text/html;q=0.5")

	resp, err := doer.Do(req)
	if err != nil || resp == nil {
		return boundedHTTPResponse{}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return boundedHTTPResponse{
		status:      resp.StatusCode,
		contentType: strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))),
		allow:       core.SanitizeUntrustedText(strings.TrimSpace(resp.Header.Get("Allow")), 120),
		server:      core.SanitizeUntrustedText(strings.TrimSpace(resp.Header.Get("Server")), 120),
		body:        body,
		ok:          true,
	}
}

// ProbeAIReconMetadata performs bounded read-only HTTP GET checks for AI-era recon metadata leaks:
// /robots.txt sensitive Disallow entries, /llms.txt disclosures, public OpenAPI/Swagger specs, and
// verbose /health or /legal metadata. Never persists raw emails, tokens, or response bodies.
func ProbeAIReconMetadata(
	ctx context.Context,
	doer HTTPDoer,
	collectorID, targetID, origin, host string,
	port int,
	timeout time.Duration,
	now time.Time,
) (core.Fact, bool) {
	if doer == nil || strings.TrimSpace(origin) == "" {
		return core.Fact{}, false
	}

	var (
		anyResponded        bool
		robotsSensitive     []string
		llmsSignals         []string
		llmsPaths           []string
		exposedOpenAPIPaths []string
		healthLeakedFields  []string
		legalSignals        []string
	)

	// 1. /robots.txt sensitive Disallow entries
	if ctx.Err() == nil {
		res := doBoundedPassiveGET(ctx, doer, origin+"/robots.txt", maxAIReconBodyBytes, timeout)
		if res.ok {
			anyResponded = true
			if res.status == http.StatusOK && !isHTMLResponse(res.contentType, res.body) {
				robotsSensitive = extractSensitiveRobotsPaths(string(res.body))
			}
		}
	}

	// 2. /llms.txt internal routes, version strings, email/manifest disclosures
	if ctx.Err() == nil {
		res := doBoundedPassiveGET(ctx, doer, origin+"/llms.txt", maxAIReconBodyBytes, timeout)
		if res.ok {
			anyResponded = true
			if res.status == http.StatusOK && !isHTMLResponse(res.contentType, res.body) {
				llmsSignals, llmsPaths = analyzeLLMsTxt(string(res.body))
			}
		}
	}

	// 3. Public OpenAPI / Swagger endpoints
	for _, p := range openAPIProbePaths {
		if ctx.Err() != nil {
			break
		}
		res := doBoundedPassiveGET(ctx, doer, origin+p, maxAIReconBodyBytes, timeout)
		if !res.ok {
			continue
		}
		anyResponded = true
		if res.status == http.StatusOK && isConfirmedOpenAPIResponse(p, res.contentType, res.body) {
			exposedOpenAPIPaths = appendUniqueStr(exposedOpenAPIPaths, p)
		}
	}
	sort.Strings(exposedOpenAPIPaths)

	// 4. Verbose /health metadata (ignoring minimal {"status":"ok"})
	if ctx.Err() == nil {
		res := doBoundedPassiveGET(ctx, doer, origin+"/health", maxAIReconBodyBytes, timeout)
		if res.ok {
			anyResponded = true
			if res.status == http.StatusOK {
				healthLeakedFields = extractVerboseHealthFields(res.contentType, res.body)
			}
		}
	}

	// 5. Verbose /legal metadata (structured signals only, zero raw emails/PII)
	if ctx.Err() == nil {
		res := doBoundedPassiveGET(ctx, doer, origin+"/legal", maxAIReconBodyBytes, timeout)
		if res.ok {
			anyResponded = true
			if res.status == http.StatusOK && len(bytes.TrimSpace(res.body)) > 0 {
				legalSignals = analyzeLegalMetadata(string(res.body))
			}
		}
	}

	if !anyResponded {
		return core.Fact{}, false
	}

	hasLeak := len(robotsSensitive) > 0 ||
		len(llmsSignals) > 0 ||
		len(exposedOpenAPIPaths) > 0 ||
		len(healthLeakedFields) > 0 ||
		len(legalSignals) > 0

	if robotsSensitive == nil {
		robotsSensitive = []string{}
	}
	if llmsSignals == nil {
		llmsSignals = []string{}
	}
	if llmsPaths == nil {
		llmsPaths = []string{}
	}
	if exposedOpenAPIPaths == nil {
		exposedOpenAPIPaths = []string{}
	}
	if healthLeakedFields == nil {
		healthLeakedFields = []string{}
	}
	if legalSignals == nil {
		legalSignals = []string{}
	}

	cid := strings.TrimSpace(collectorID)
	if cid == "" {
		cid = L0CollectorID
	}
	key := fmt.Sprintf("%s:%d", host, port)
	data := map[string]any{
		"origin":                core.SanitizeUntrustedText(origin, 253),
		"host":                  core.SanitizeUntrustedText(host, 253),
		"port":                  port,
		"probed":                true,
		"has_leak":              hasLeak,
		"robots_sensitive_paths": robotsSensitive,
		"llms_txt_signals":      llmsSignals,
		"llms_txt_paths":        llmsPaths,
		"exposed_openapi_paths": exposedOpenAPIPaths,
		"health_leaked_fields":  healthLeakedFields,
		"legal_signals":         legalSignals,
		"vantage":               core.VantageExternal,
	}
	return stampCollectedAt(core.NewFact(cid, targetID, FactL0AIReconMetadata, key, core.SanitizeEvidence(data)), now), true
}

func isHTMLResponse(contentType string, body []byte) bool {
	if strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(string(body)))
	if len(trimmed) > 256 {
		trimmed = trimmed[:256]
	}
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

func extractSensitiveRobotsPaths(body string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rawLine := range strings.Split(body, "\n") {
		if idx := strings.IndexByte(rawLine, '#'); idx >= 0 {
			rawLine = rawLine[:idx]
		}
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "disallow") {
			continue
		}
		p := strings.TrimSpace(v)
		if qIdx := strings.IndexAny(p, "?#"); qIdx >= 0 {
			p = strings.TrimSpace(p[:qIdx])
		}
		if p == "" || p == "/" || p == "/*" {
			continue
		}
		lower := strings.ToLower(p)
		matched := false
		for _, pfx := range sensitiveRobotsPathPrefixes {
			if lower == pfx || strings.HasPrefix(lower, pfx+"/") || strings.HasPrefix(lower, pfx+"*") || strings.HasPrefix(lower, pfx+"?") {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		clean := core.SanitizeUntrustedText(p, 120)
		if clean != "" && !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
			if len(out) >= 20 {
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func analyzeLLMsTxt(body string) (signals []string, paths []string) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil, nil
	}
	pathSeen := make(map[string]bool)
	for _, m := range reconRoutePathPattern.FindAllStringSubmatch(trimmed, 30) {
		if len(m) < 2 {
			continue
		}
		p := core.SanitizeUntrustedText(strings.TrimRight(m[1], ".,;:)>]\"'"), 100)
		if p != "" && p != "/" && !pathSeen[p] {
			pathSeen[p] = true
			paths = append(paths, p)
			if len(paths) >= 10 {
				break
			}
		}
	}
	if len(paths) > 0 {
		signals = appendUniqueStr(signals, "internal_api_routes")
	}
	if reconEmailPattern.MatchString(trimmed) {
		signals = appendUniqueStr(signals, "contact_or_admin_emails")
	}
	if reconSemverPattern.MatchString(trimmed) {
		signals = appendUniqueStr(signals, "version_strings")
	}
	if reconUpdateManifestRe.MatchString(trimmed) {
		signals = appendUniqueStr(signals, "update_manifest_urls")
	}
	sort.Strings(signals)
	sort.Strings(paths)
	return signals, paths
}

func isConfirmedOpenAPIResponse(probePath, contentType string, body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 16 {
		return false
	}
	lower := strings.ToLower(string(trimmed))
	if strings.HasSuffix(probePath, ".json") {
		if isHTMLResponse(contentType, trimmed) {
			return false
		}
		var doc map[string]any
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return false
		}
		_, hasOpenAPI := doc["openapi"]
		_, hasSwagger := doc["swagger"]
		_, hasPaths := doc["paths"]
		return (hasOpenAPI || hasSwagger) && hasPaths
	}
	if strings.HasSuffix(probePath, ".yaml") {
		if isHTMLResponse(contentType, trimmed) {
			return false
		}
		hasSpec := strings.HasPrefix(lower, "openapi:") || strings.HasPrefix(lower, "swagger:") ||
			strings.Contains(lower, "\nopenapi:") || strings.Contains(lower, "\nswagger:")
		hasPaths := strings.Contains(lower, "\npaths:") || strings.HasPrefix(lower, "paths:")
		return hasSpec && hasPaths
	}
	// Interactive docs HTML (/docs, /redoc, /api/v1/docs) or schema JSON returned directly.
	for _, marker := range reconOpenAPIDocsMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	hasSchemaMarker := false
	for _, m := range reconOpenAPISchemaMarkers {
		if strings.Contains(lower, m) {
			hasSchemaMarker = true
			break
		}
	}
	return hasSchemaMarker && (strings.Contains(lower, `"paths"`) || strings.Contains(lower, "\npaths:"))
}

func extractVerboseHealthFields(contentType string, body []byte) []string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || isHTMLResponse(contentType, trimmed) {
		return nil
	}
	if !strings.Contains(contentType, "json") && trimmed[0] != '{' {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil || len(obj) == 0 {
		return nil
	}
	var leaked []string
	for k, v := range obj {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if verboseHealthMetadataKeys[lk] {
			leaked = appendUniqueStr(leaked, core.SanitizeUntrustedText(lk, 48))
		}
	}
	sort.Strings(leaked)
	if len(leaked) > 16 {
		leaked = leaked[:16]
	}
	return leaked
}

func analyzeLegalMetadata(body string) []string {
	var signals []string
	lower := strings.ToLower(body)
	if strings.Contains(lower, "mailto:") || reconEmailPattern.MatchString(body) {
		signals = appendUniqueStr(signals, "operator_email")
	}
	if reconFrameworkPattern.MatchString(body) {
		signals = appendUniqueStr(signals, "framework_fingerprint")
	}
	if reconSemverPattern.MatchString(body) {
		signals = appendUniqueStr(signals, "version_string")
	}
	sort.Strings(signals)
	return signals
}

// ProbeErrorFingerprintDiff sends 2 bounded GET requests (a nonexistent root path vs a nonexistent
// /api/v1/ path) and compares status, Content-Type, body class (HTML proxy vs JSON backend), and Allow
// headers to detect differential error envelopes that enable AI agents to map hidden API prefixes.
func ProbeErrorFingerprintDiff(
	ctx context.Context,
	doer HTTPDoer,
	collectorID, targetID, origin, host string,
	port int,
	timeout time.Duration,
	now time.Time,
) (core.Fact, bool) {
	if doer == nil || strings.TrimSpace(origin) == "" || ctx.Err() != nil {
		return core.Fact{}, false
	}

	return errorFingerprintDiff(fetchErrorProbes(ctx, doer, origin, timeout), collectorID, targetID, origin, host, port, now)
}

// fetchErrorProbes requests the two nonexistent paths. The bodies are read up to maxErrorPageBytes so the same
// responses can be checked for debug pages without another request.
func fetchErrorProbes(ctx context.Context, doer HTTPDoer, origin string, timeout time.Duration) errorProbes {
	var probes errorProbes
	if doer == nil || strings.TrimSpace(origin) == "" || ctx.Err() != nil {
		return probes
	}
	probes.root = doBoundedPassiveGET(ctx, doer, origin+errorDiffRootProbePath, maxErrorPageBytes, timeout)
	if probes.root.ok && ctx.Err() == nil {
		probes.api = doBoundedPassiveGET(ctx, doer, origin+errorDiffAPIProbePath, maxErrorPageBytes, timeout)
	}
	return probes
}

func errorFingerprintDiff(
	probes errorProbes,
	collectorID, targetID, origin, host string,
	port int,
	now time.Time,
) (core.Fact, bool) {
	rootRes, apiRes := probes.root, probes.api
	if !rootRes.ok || !apiRes.ok {
		return core.Fact{}, false
	}
	if len(rootRes.body) > maxErrorDiffBodyBytes {
		rootRes.body = rootRes.body[:maxErrorDiffBodyBytes]
	}
	if len(apiRes.body) > maxErrorDiffBodyBytes {
		apiRes.body = apiRes.body[:maxErrorDiffBodyBytes]
	}

	// Only compare when at least one probe yields a non-2xx/3xx error status (avoid flagging catch-all 200 SPAs).
	if rootRes.status < 400 && apiRes.status < 400 {
		return core.Fact{}, false
	}

	rootClass := classifyErrorBodyClass(rootRes.contentType, rootRes.body)
	apiClass := classifyErrorBodyClass(apiRes.contentType, apiRes.body)
	rootProxyHint := detectProxyErrorSignature(rootRes.server, rootRes.body)
	apiBackendJSON := apiClass == "json" && hasBackendErrorJSONKey(apiRes.body)

	var reasons []string
	if rootClass != apiClass {
		reasons = appendUniqueStr(reasons, fmt.Sprintf("body_class:%s_vs_%s", rootClass, apiClass))
	}
	if rootRes.status != apiRes.status {
		reasons = appendUniqueStr(reasons, fmt.Sprintf("status:%d_vs_%d", rootRes.status, apiRes.status))
	}
	if rootRes.allow != apiRes.allow && (rootRes.allow != "" || apiRes.allow != "") {
		reasons = appendUniqueStr(reasons, "allow_header_diff")
	}
	if rootProxyHint != "" && apiBackendJSON {
		reasons = appendUniqueStr(reasons, "proxy_html_vs_backend_json")
	}

	if len(reasons) == 0 {
		return core.Fact{}, false
	}
	sort.Strings(reasons)

	cid := strings.TrimSpace(collectorID)
	if cid == "" {
		cid = L0CollectorID
	}
	key := fmt.Sprintf("%s:%d", host, port)
	data := map[string]any{
		"origin":            core.SanitizeUntrustedText(origin, 253),
		"host":              core.SanitizeUntrustedText(host, 253),
		"port":              port,
		"root_path":         errorDiffRootProbePath,
		"api_path":          errorDiffAPIProbePath,
		"root_status":       rootRes.status,
		"api_status":        apiRes.status,
		"root_body_class":   rootClass,
		"api_body_class":    apiClass,
		"root_content_type": core.SanitizeUntrustedText(rootRes.contentType, 80),
		"api_content_type":  core.SanitizeUntrustedText(apiRes.contentType, 80),
		"root_allow_header": rootRes.allow,
		"api_allow_header":  apiRes.allow,
		"proxy_hint":        rootProxyHint,
		"different":         true,
		"diff_reasons":      reasons,
		"vantage":           core.VantageExternal,
	}
	return stampCollectedAt(core.NewFact(cid, targetID, FactL0ErrorFingerprintDiff, key, core.SanitizeEvidence(data)), now), true
}

func classifyErrorBodyClass(contentType string, body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if strings.Contains(contentType, "json") {
			return "json"
		}
		if strings.Contains(contentType, "html") {
			return "html"
		}
		return "empty"
	}
	if strings.Contains(contentType, "json") {
		return "json"
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var js any
		if json.Unmarshal(trimmed, &js) == nil {
			return "json"
		}
	}
	if isHTMLResponse(contentType, trimmed) || bytes.Contains(bytes.ToLower(trimmed), []byte("<title>")) {
		return "html"
	}
	return "text"
}

func detectProxyErrorSignature(serverHeader string, body []byte) string {
	combined := strings.ToLower(serverHeader + " " + string(body))
	for _, sig := range []string{"openresty", "nginx", "caddy", "cloudflare", "envoy", "traefik", "apache"} {
		if strings.Contains(combined, sig) {
			return sig
		}
	}
	return ""
}

func hasBackendErrorJSONKey(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return false
	}
	for _, k := range []string{"detail", "error", "message", "code", "statusCode", "status_code", "path"} {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}
