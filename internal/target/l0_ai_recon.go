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
	"github.com/Link2theWorld/kyuu/internal/website"
)

// Canonical AI recon surface Fact.Kind constants emitted by L0Collector.
const (
	FactL0TLSIPCertLeak   = core.FactKindL0TLSIPCertLeak
	FactL0AIReconMetadata = core.FactKindL0AIReconMetadata

	maxAIReconBodyBytes = 64 << 10 // 64 KiB read bound for OpenAPI and /health

	errorRootProbePath = "/kyuu-probe-nonexistent-9f3a2c"
	errorAPIProbePath  = "/api/v1/kyuu-probe-nonexistent-9f3a2c"
)

var (
	// Strict DNS hostname pattern (optional leading "*.") so non-domain CN strings are ignored.
	prodDomainPattern = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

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

// verboseHealthMetadataKeys are the fields of /health that name the software, its version or the server.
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
	"python_version": true,
	"node_version":   true,
	"go_version":     true,
	"ruby_version":   true,
	"php_version":    true,
	"java_version":   true,
	"server":         true,
	"hostname":       true,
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
		if website.Placeholder(cand) {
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
		body:        body,
		ok:          true,
	}
}

// ProbeAIReconMetadata asks, with bounded read-only GET requests, whether everybody can read the OpenAPI description of
// an API, and which versions /health shows. It keeps the names of paths and fields, never their content.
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
		exposedOpenAPIPaths = []string{}
		healthLeakedFields  = []string{}
	)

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

	if ctx.Err() == nil {
		res := doBoundedPassiveGET(ctx, doer, origin+"/health", maxAIReconBodyBytes, timeout)
		if res.ok {
			anyResponded = true
			if res.status == http.StatusOK {
				healthLeakedFields = append(healthLeakedFields, extractVerboseHealthFields(res.contentType, res.body)...)
			}
		}
	}

	if !anyResponded {
		return core.Fact{}, false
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
		"has_leak":              len(exposedOpenAPIPaths)+len(healthLeakedFields) > 0,
		"exposed_openapi_paths": exposedOpenAPIPaths,
		"health_leaked_fields":  healthLeakedFields,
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

// fetchErrorProbes requests two paths that do not exist, to look at the error pages.
func fetchErrorProbes(ctx context.Context, doer HTTPDoer, origin string, timeout time.Duration) errorProbes {
	var probes errorProbes
	if doer == nil || strings.TrimSpace(origin) == "" || ctx.Err() != nil {
		return probes
	}
	probes.root = doBoundedPassiveGET(ctx, doer, origin+errorRootProbePath, maxErrorPageBytes, timeout)
	if probes.root.ok && ctx.Err() == nil {
		probes.api = doBoundedPassiveGET(ctx, doer, origin+errorAPIProbePath, maxErrorPageBytes, timeout)
	}
	return probes
}
