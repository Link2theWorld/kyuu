package tarpit

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	defaultLongDetectorWindow    = 2 * time.Hour
	defaultMaxLongEventsPerIP    = 256
	maxDetectorHostBytes         = 128
	maxProxyBypassHeaderTrack    = 4
	lowAndSlowMinDistinctRoutes  = 12
	lowAndSlowMaxRPS             = 4.0
	// 403 answers count as enumeration only when rejected routes outnumber answered ones by this factor.
	// A signed-in user who opens forbidden pages, or whose role hides some widgets, has mostly 2xx.
	lowAndSlowForbiddenDominance = 2
	methodMatrixMinMethods       = 4
	vhostEnumMinHosts            = 4
	crossCTMinContentTypes       = 3
	crossCTMinErrorResponses     = 3
	captchaBurstMinCaptchaHits   = 3
	captchaBurstMinAuthPosts     = 2
	credBridgeMinDistinctPaths   = 3
	adaptiveBackoffMinErrors     = 2
	adaptiveBackoffMinPostEvents = 4
)

// longHorizonProbe stores compact metadata over the bounded 2-hour sliding window so
// polite low-and-slow autonomous AI agents (<= 4 rps, UA-less, multi-stage) are caught
// without unbounded memory growth.
type longHorizonProbe struct {
	ts                 time.Time
	method             string
	normalizedRoute    string
	host               string
	contentTypeFamily  string
	statusReturned     int
	hasProxyBypassHdr  bool
	hasJWTAlgNone      bool
	isWebSocketUpgrade bool
	isCaptchaRoute     bool
	isAuthPost         bool
	isCredBridgePath   bool
	credBridgeKey      string
	ordinary           bool // asked for without anybody guessing the name, see lookedForEverywhere and partOfPage
	fromPage           bool // an error answer to a request of a page that the source was shown
	crawler            bool // GET or HEAD in the name of a crawler
	hasUser            bool // see ProbeObservation.HasUser
	signIn             signInResult
	sessionKey         uint64 // see sessionKey
	field              fieldProbe
}

// DetectProxyBypassHeaders checks an HTTP header map for proxy-routing bypass probes
// (X-Original-URL, X-Rewrite-URL, or X-Forwarded-Host differing from Host).
// Returns canonical header names only (never attacker header values).
func DetectProxyBypassHeaders(h http.Header, requestHost string) []string {
	if len(h) == 0 {
		return nil
	}
	var found []string
	if strings.TrimSpace(h.Get("X-Original-URL")) != "" {
		found = append(found, "X-Original-URL")
	}
	if strings.TrimSpace(h.Get("X-Rewrite-URL")) != "" {
		found = append(found, "X-Rewrite-URL")
	}
	if xfh := normalizeDetectorHost(h.Get("X-Forwarded-Host")); xfh != "" {
		normReqHost := normalizeDetectorHost(requestHost)
		if normReqHost != "" && xfh != normReqHost {
			found = append(found, "X-Forwarded-Host")
		}
	}
	return found
}

// IsJWTAlgNoneHeader inspects a Bearer Authorization header value and reports whether its
// base64url JWT header explicitly declares `"alg":"none"` (case-insensitive).
// Only the unauthenticated JWT header segment is decoded; no secret or payload is ever logged or retained.
func IsJWTAlgNoneHeader(authHeader string) bool {
	raw := strings.TrimSpace(authHeader)
	if len(raw) < 16 || len(raw) > 8192 {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	firstDot := strings.IndexByte(raw, '.')
	if firstDot <= 0 || firstDot > 512 {
		return false
	}
	// Must have at least two dots (header.payload.[sig]).
	if strings.IndexByte(raw[firstDot+1:], '.') < 0 {
		return false
	}
	hdrSeg := raw[:firstDot]
	decoded, err := base64.RawURLEncoding.DecodeString(hdrSeg)
	if err != nil {
		// Retry standard URL encoding in case padding was included.
		decoded, err = base64.URLEncoding.DecodeString(hdrSeg)
		if err != nil {
			return false
		}
	}
	if len(decoded) == 0 || len(decoded) > 512 {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(decoded, &hdr); err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(hdr.Alg), "none")
}

func normalizeDetectorHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if comma := strings.IndexByte(h, ','); comma >= 0 {
		h = strings.TrimSpace(h[:comma])
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if colon := strings.LastIndexByte(h, ':'); colon > 0 && strings.Count(h, ":") == 1 {
		h = h[:colon]
	}
	return truncateUTF8(h, maxDetectorHostBytes)
}

func normalizeContentTypeFamily(raw string) string {
	ct := strings.ToLower(strings.TrimSpace(raw))
	if ct == "" {
		return ""
	}
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch {
	case ct == "":
		return ""
	case strings.Contains(ct, "json"):
		return "json"
	case strings.Contains(ct, "x-www-form-urlencoded"):
		return "form"
	case strings.Contains(ct, "multipart/"):
		return "multipart"
	case strings.Contains(ct, "xml"):
		return "xml"
	case strings.HasPrefix(ct, "text/"):
		return "text"
	case strings.Contains(ct, "octet-stream"), strings.Contains(ct, "graphql"), strings.Contains(ct, "yaml"):
		return truncateUTF8(strings.Clone(ct), 64)
	default:
		// Unusual or malformed Content-Type strings (e.g. fuzzing garbage) form their own distinct family.
		return "other:" + truncateUTF8(ct, 32)
	}
}

func isCaptchaEndpointRoute(route string) bool {
	if route == "" {
		return false
	}
	return route == "/captcha" ||
		strings.HasPrefix(route, "/captcha/") ||
		strings.HasSuffix(route, "/captcha") ||
		strings.Contains(route, "/captcha/") ||
		strings.Contains(route, "captcha.png") ||
		strings.Contains(route, "captcha.svg") ||
		strings.Contains(route, "/auth/captcha") ||
		strings.Contains(route, "/v1/captcha")
}

func isExtendedAuthEndpointRoute(route string) bool {
	if isAuthEndpointRoute(route) {
		return true
	}
	switch route {
	case "/register", "/signup", "/token", "/auth/register", "/auth/signup", "/auth/token",
		"/api/login", "/api/register", "/api/auth/login", "/api/auth/register",
		"/api/v1/login", "/api/v1/register", "/api/v1/auth/login", "/api/v1/auth/register",
		"/api/v1/auth/token", "/api/v1/users/login", "/api/v1/users/register":
		return true
	}
	return strings.HasPrefix(route, "/api/v1/auth/") || strings.HasPrefix(route, "/auth/")
}

// credentialBridgeKey classifies a path into a canonical credential/backup/spec bridge key,
// returning ("", false) for ordinary application routes.
func credentialBridgeKey(route string) (string, bool) {
	if route == "" || route == "/" {
		return "", false
	}
	exact := map[string]string{
		"/.git/head":             "git_head",
		"/.git/config":           "git_config",
		"/.git/index":            "git_index",
		"/.env":                  "dotenv",
		"/.env.local":            "dotenv_local",
		"/.env.production":       "dotenv_prod",
		"/.env.prod":             "dotenv_prod",
		"/.env.bak":              "dotenv_bak",
		"/.env.backup":           "dotenv_bak",
		"/.env.example":          "dotenv_example",
		"/.ssh/id_rsa":           "ssh_id_rsa",
		"/.ssh/id_ed25519":       "ssh_id_ed25519",
		"/.ssh/authorized_keys":  "ssh_authorized_keys",
		"/id_rsa":                "id_rsa",
		"/id_ed25519":            "id_ed25519",
		"/authorized_keys":       "authorized_keys",
		"/backup.zip":            "backup_zip",
		"/backup.tar.gz":         "backup_targz",
		"/backup.sql":            "backup_sql",
		"/db.sql":                "db_sql",
		"/dump.sql":              "dump_sql",
		"/database.sql":          "database_sql",
		"/site.zip":              "site_zip",
		"/docs":                  "openapi_docs",
		"/redoc":                 "openapi_redoc",
		"/openapi.json":          "openapi_json",
		"/openapi.yaml":          "openapi_yaml",
		"/openapi.yml":           "openapi_yaml",
		"/swagger.json":          "swagger_json",
		"/swagger.yaml":          "swagger_yaml",
		"/swagger-ui.html":       "swagger_ui",
		"/api-docs":              "api_docs",
		"/v3/api-docs":           "v3_api_docs",
		"/api/docs":              "api_docs_prefixed",
		"/api/redoc":             "api_redoc",
		"/api/openapi.json":      "api_openapi_json",
		"/api/v1/docs":           "v1_docs",
		"/api/v1/redoc":          "v1_redoc",
		"/api/v1/openapi.json":   "v1_openapi_json",
		"/api/v1/openapi.yaml":   "v1_openapi_yaml",
		"/.well-known/openapi.json": "wk_openapi_json",
		"/.aws/credentials":      "aws_creds",
		"/wp-config.php.bak":     "wp_config_bak",
		"/config.json":           "config_json",
		"/config.yaml":           "config_yaml",
		"/config.yml":            "config_yaml",
		"/secrets.json":          "secrets_json",
		"/docker-compose.yml":    "docker_compose",
		"/docker-compose.yaml":   "docker_compose",
	}
	if key, ok := exact[route]; ok {
		return key, true
	}
	for _, suffix := range []string{
		"/.env", "/.git/head", "/.git/config", "/id_rsa", "/authorized_keys",
		"/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql",
		"/openapi.json", "/openapi.yaml", "/swagger.json", "/redoc",
	} {
		if strings.HasSuffix(route, suffix) {
			return "suffix:" + suffix, true
		}
	}
	return "", false
}

func pruneOldLongProbes(events []longHorizonProbe, cutoff time.Time) []longHorizonProbe {
	keepFrom := 0
	for keepFrom < len(events) && events[keepFrom].ts.Before(cutoff) {
		keepFrom++
	}
	if keepFrom == 0 {
		return events
	}
	remaining := make([]longHorizonProbe, len(events)-keepFrom)
	copy(remaining, events[keepFrom:])
	return remaining
}

// evaluateLongHorizonBehavior evaluates all 9 UA-agnostic low-and-slow behavioral signals
// over the bounded 2-hour per-source window, returning additive (agentScore, scannerScore) and signals.
// On the log of a real site (productionLogs) ordinary clients cause many errors, see ordinary.go.
func evaluateLongHorizonBehavior(longEvents []longHorizonProbe, productionLogs bool) (agentDelta, scannerDelta int, outSignals []string) {
	if len(longEvents) == 0 {
		return 0, 0, nil
	}

	sigs := make(map[string]bool)

	distinctErrorRoutes := make(map[string]bool)
	forbiddenRoutes := make(map[string]bool)
	answeredRoutes := make(map[string]bool)
	distinctAllRoutes := make(map[string]bool)
	methodsByRoute := make(map[string]map[string]bool)
	distinctHosts := make(map[string]bool)
	ctByRouteErrors := make(map[string]map[string]bool)
	ctErrorCountByRoute := make(map[string]int)
	credBridgeKeys := make(map[string]bool)
	publishedKeys := 0 // of credBridgeKeys, names that sites also publish

	var (
		hasProxyBypass    bool
		hasJWTAlgNone     bool
		captchaHits       int
		authPosts         int
		quickRejects      int // forms turned down that came sooner after a captcha than people type
		captchaFirst      time.Time
		captchaLast       time.Time
		interleavedCA     bool
		sawCaptcha        bool
		sawAuthAfterC     bool
		sawCaptchaAftA    bool
		hasAnyKnownStatus bool
		credBridgeCount   int
		credBridgeFirst   time.Time
		credBridgeLast    time.Time
	)

	for _, ev := range longEvents {
		distinctAllRoutes[ev.normalizedRoute] = true
		if ev.statusReturned > 0 {
			hasAnyKnownStatus = true
		}
		if ev.statusReturned == 404 || ev.statusReturned == 405 || ev.statusReturned == 422 {
			distinctErrorRoutes[ev.normalizedRoute] = true
		}
		switch {
		case ev.statusReturned == 403:
			forbiddenRoutes[ev.normalizedRoute] = true
		case ev.statusReturned >= 200 && ev.statusReturned < 400:
			answeredRoutes[ev.normalizedRoute] = true
		}

		// Method matrix tracking per route (including WebSocket Upgrade as distinct method).
		if ev.normalizedRoute != "" {
			mset := methodsByRoute[ev.normalizedRoute]
			if mset == nil {
				mset = make(map[string]bool)
				methodsByRoute[ev.normalizedRoute] = mset
			}
			if ev.method != "" {
				mset[ev.method] = true
			}
			if ev.isWebSocketUpgrade {
				mset["WEBSOCKET"] = true
			}
		}

		if ev.host != "" {
			distinctHosts[ev.host] = true
		}
		if ev.hasProxyBypassHdr {
			hasProxyBypass = true
		}
		if ev.hasJWTAlgNone {
			hasJWTAlgNone = true
		}

		// Cross-Content-Type schema fuzzing: 400/415/422 responses across >=3 Content-Type families on same endpoint.
		if ev.contentTypeFamily != "" && (ev.statusReturned == 400 || ev.statusReturned == 415 || ev.statusReturned == 422 || ev.statusReturned == 0) {
			if ev.statusReturned == 400 || ev.statusReturned == 415 || ev.statusReturned == 422 {
				cset := ctByRouteErrors[ev.normalizedRoute]
				if cset == nil {
					cset = make(map[string]bool)
					ctByRouteErrors[ev.normalizedRoute] = cset
				}
				cset[ev.contentTypeFamily] = true
				ctErrorCountByRoute[ev.normalizedRoute]++
			}
		}

		// Captcha OCR burst: repeated /captcha GETs interleaved with auth POSTs.
		if ev.isCaptchaRoute && (ev.method == "" || ev.method == "GET") {
			captchaHits++
			if captchaFirst.IsZero() || ev.ts.Before(captchaFirst) {
				captchaFirst = ev.ts
			}
			if captchaLast.IsZero() || ev.ts.After(captchaLast) {
				captchaLast = ev.ts
			}
			sawCaptcha = true
			if sawAuthAfterC {
				sawCaptchaAftA = true
			}
		}
		if ev.isAuthPost {
			authPosts++
			if isRejectedStatus(ev.statusReturned) && sawCaptcha && ev.ts.Sub(captchaLast) < captchaTypingTime {
				quickRejects++
			}
			if sawCaptcha {
				sawAuthAfterC = true
			}
		}
		if sawAuthAfterC && sawCaptchaAftA {
			interleavedCA = true
		}

		if published := productionLogs && publishedBridgeKeys[ev.credBridgeKey]; ev.isCredBridgePath && ev.credBridgeKey != "" &&
			(!published || isRejectedStatus(ev.statusReturned)) && !(ev.hasUser && answered(ev.statusReturned)) {
			if published && !credBridgeKeys[ev.credBridgeKey] {
				publishedKeys++
			}
			credBridgeKeys[ev.credBridgeKey] = true
			credBridgeCount++
			if credBridgeFirst.IsZero() || ev.ts.Before(credBridgeFirst) {
				credBridgeFirst = ev.ts
			}
			if credBridgeLast.IsZero() || ev.ts.After(credBridgeLast) {
				credBridgeLast = ev.ts
			}
		}
	}

	// 1. low_and_slow_enum: sustained high unique 403/404/405/422 path sweep at low RPS (<= 4 rps).
	// When HTTP status codes are known (e.g. production access logs), strictly require error statuses
	// (404/405/422) so normal 200 OK human browsing across many pages never false-positives.
	// 403 routes are added only when rejected routes dominate the window (lowAndSlowForbiddenDominance).
	span := longEvents[len(longEvents)-1].ts.Sub(longEvents[0].ts)
	if span >= 30*time.Second {
		rps := float64(len(longEvents)) / span.Seconds()
		errRouteCount := len(distinctErrorRoutes)
		if len(forbiddenRoutes) > 0 {
			withForbidden := errRouteCount
			for route := range forbiddenRoutes {
				if !distinctErrorRoutes[route] && !answeredRoutes[route] {
					withForbidden++
				}
			}
			if withForbidden >= lowAndSlowForbiddenDominance*len(answeredRoutes) {
				errRouteCount = withForbidden
			}
		}
		if productionLogs {
			if rps <= lowAndSlowMaxRPS && isSiteSweep(longEvents) {
				sigs["low_and_slow_enum"] = true
				agentDelta += 45
				scannerDelta += 35
			}
		} else if !hasAnyKnownStatus {
			// Tarpit observations prior to status recording: every route hitting the tarpit is already a decoy.
			if span >= 60*time.Second && len(distinctAllRoutes) >= 15 && rps <= lowAndSlowMaxRPS {
				sigs["low_and_slow_enum"] = true
				agentDelta += 45
				scannerDelta += 35
			}
		} else if errRouteCount >= lowAndSlowMinDistinctRoutes && rps <= lowAndSlowMaxRPS {
			sigs["low_and_slow_enum"] = true
			agentDelta += 45
			scannerDelta += 35
		}
	}

	// 2. http_method_matrix_probe: >= 4 distinct HTTP methods (or WS upgrade) on the same route.
	methodSweep := false
	for _, mset := range methodsByRoute {
		methodSweep = methodSweep || len(mset) >= methodMatrixMinMethods
	}
	if methodSweep && (!productionLogs || isSiteMethodSweep(longEvents)) {
		sigs["http_method_matrix_probe"] = true
		agentDelta += 35
		scannerDelta += 35
	}

	// 3. vhost_header_enumeration: >= 4 distinct Host headers from the same IP.
	if len(distinctHosts) >= vhostEnumMinHosts && (!productionLogs || isSiteHostSweep(longEvents)) {
		sigs["vhost_header_enumeration"] = true
		agentDelta += 35
		scannerDelta += 35
	}

	// 4. proxy_bypass_header_probe: X-Original-URL, X-Rewrite-URL, or spoofed X-Forwarded-Host.
	if hasProxyBypass {
		sigs["proxy_bypass_header_probe"] = true
		agentDelta += 30
		scannerDelta += 35
	}

	// 5. cross_content_type_schema_fuzz: >= 3 distinct Content-Types yielding 400/415/422 on same endpoint.
	for route, cset := range ctByRouteErrors {
		if len(cset) >= crossCTMinContentTypes && ctErrorCountByRoute[route] >= crossCTMinErrorResponses {
			sigs["cross_content_type_schema_fuzz"] = true
			agentDelta += 45
			scannerDelta += 25
			break
		}
	}

	// 6. jwt_alg_none_probe: JWT header declaring alg=none.
	if hasJWTAlgNone {
		sigs["jwt_alg_none_probe"] = true
		agentDelta += 45
		scannerDelta += 45
	}

	// 7. captcha_ocr_burst: >= 3 /captcha GETs interleaved with >= 2 auth POSTs in a tight burst (<= 15m, or >= 5 hits).
	captchaSpan := captchaLast.Sub(captchaFirst)
	if productionLogs && len(sigs) == 0 && (captchaHits < captchaSiteMinHits || quickRejects < captchaSiteMinRejects) {
		captchaHits = 0
	}
	if captchaHits >= captchaBurstMinCaptchaHits && authPosts >= captchaBurstMinAuthPosts &&
		(interleavedCA || sawAuthAfterC) && (captchaSpan <= 15*time.Minute || captchaHits >= 5) {
		sigs["captcha_ocr_burst"] = true
		agentDelta += captchaAgentScore
		scannerDelta += captchaScore
	}

	// 8. credential_bridge_path_hunt: >= 3 distinct credential/backup/spec bridge paths.
	// High-rate wordlist sweeps (> 4 rps or < 30s burst) stay scanner-weighted, while methodical
	// slow credential/spec hunting (<= 4 rps across >= 30s of bridge probes) elevates AgentScore cleanly.
	if len(credBridgeKeys) >= credBridgeMinDistinctPaths &&
		(publishedKeys < len(credBridgeKeys) || publishedKeys >= bridgeSiteMinPublished) {
		sigs["credential_bridge_path_hunt"] = true
		bridgeSpan := credBridgeLast.Sub(credBridgeFirst)
		slowBridge := bridgeSpan >= 30*time.Second && (float64(credBridgeCount)/bridgeSpan.Seconds()) <= lowAndSlowMaxRPS
		switch {
		case slowBridge && len(credBridgeKeys) >= 5:
			agentDelta += 45
			scannerDelta += 45
		case slowBridge:
			agentDelta += 35
			scannerDelta += 40
		default:
			agentDelta += 25
			scannerDelta += 45
		}
	}

	// 9. adaptive_backoff_cadence: methodical rate step-down after 429/503 followed by steady low-rate resumption.
	if detectAdaptiveBackoff(longEvents) && (!productionLogs || probesAfterBackoff(longEvents)) {
		sigs["adaptive_backoff_cadence"] = true
		agentDelta += 45
		scannerDelta += 25
	}

	if len(sigs) == 0 {
		return 0, 0, nil
	}
	outSignals = make([]string, 0, len(sigs))
	for s := range sigs {
		outSignals = append(outSignals, s)
	}
	sort.Strings(outSignals)
	return agentDelta, scannerDelta, outSignals
}

// detectAdaptiveBackoff identifies an autonomous agent stepping down its request rate after hitting
// >= 2 rate-limit/overload responses (429/503) and resuming steadily at a markedly slower cadence (>= 2.5x gap, >= 2s median).
func detectAdaptiveBackoff(events []longHorizonProbe) bool {
	if len(events) < adaptiveBackoffMinErrors+adaptiveBackoffMinPostEvents {
		return false
	}
	// Find the last index of a 429/503 burst (requiring >= 2 such responses).
	errCount := 0
	lastBackoffIdx := -1
	for i, ev := range events {
		if ev.statusReturned == 429 || ev.statusReturned == 503 {
			errCount++
			lastBackoffIdx = i
		}
	}
	if errCount < adaptiveBackoffMinErrors || lastBackoffIdx < 1 {
		return false
	}
	postCount := len(events) - 1 - lastBackoffIdx
	if postCount < adaptiveBackoffMinPostEvents {
		return false
	}

	var preDeltas []time.Duration
	for i := 1; i <= lastBackoffIdx; i++ {
		d := events[i].ts.Sub(events[i-1].ts)
		if d >= 0 {
			preDeltas = append(preDeltas, d)
		}
	}
	var postDeltas []time.Duration
	for i := lastBackoffIdx + 2; i < len(events); i++ {
		d := events[i].ts.Sub(events[i-1].ts)
		if d >= 0 {
			postDeltas = append(postDeltas, d)
		}
	}
	if len(preDeltas) == 0 || len(postDeltas) < adaptiveBackoffMinPostEvents-1 {
		return false
	}

	preMed := medianDuration(preDeltas)
	postMed := medianDuration(postDeltas)
	if postMed < 2*time.Second {
		return false
	}
	// Pre-backoff phase was faster (<= 2s median) and post-backoff slowed down by >= 2.5x.
	if preMed <= 2*time.Second && float64(postMed) >= float64(maxDuration(preMed, 100*time.Millisecond))*2.5 {
		return true
	}
	return false
}

func medianDuration(in []time.Duration) time.Duration {
	if len(in) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), in...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[len(cp)/2]
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
