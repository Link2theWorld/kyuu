package tarpit

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// CadenceLabel classifies per-source probing behavior as an experimental telemetry tag.
type CadenceLabel string

const (
	// LabelExperimentalAgentSuspected flags multi-step discovery, schema introspection, cursor traversal, or JSON error-recovery retries typical of AI pentest agents.
	LabelExperimentalAgentSuspected CadenceLabel = "experimental_agent_suspected"
	// LabelAutomatedScanner flags high-rate vulnerability/directory scanner bursts or known scanner signatures.
	LabelAutomatedScanner CadenceLabel = "automated_scanner"
	// LabelBackgroundProbe flags opportunistic single or low-rate internet background hits.
	LabelBackgroundProbe CadenceLabel = "background_probe"
)

const (
	defaultDetectorWindow         = 5 * time.Minute
	defaultDetectorMaxSources     = 4096
	defaultDetectorMaxEventsPerIP = 64
	defaultCrawlerRotationMin     = 3

	defaultReplayWindow            = 5 * time.Minute
	defaultReplayMinNetworks       = 10
	defaultReplayMaxSourceRequests = 3
	defaultReplayMaxKeys           = 512
	defaultReplayMaxNetworksPerKey = 64

	// maxDetectorRouteBytes bounds the attacker-controlled route kept per event and per replay key.
	maxDetectorRouteBytes = 256
	// maxDetectorSourceBytes bounds the source key kept per tracked source.
	maxDetectorSourceBytes = 64
)

// ProbeObservation captures normalized features of a single incoming HTTP probe for sliding-window classification.
type ProbeObservation struct {
	SourceIP         string
	Timestamp        time.Time
	Method           string
	Path             string
	NormalizedShape  string
	QueryKeys        []string
	BodyKeys         []string
	UserAgent        string
	Accept           string
	ContentType      string
	HasAgentHeader   bool
	IsGraphQLIntro   bool
	FollowedCursor    bool
	FollowedMFAToken  bool
	HasFuzzPayload       bool
	HasExploitPayload    bool
	Host                 string
	StatusCode           int
	Upgrade              string
	HasProxyBypassHeader bool
	ProxyBypassHeaders   []string
	HasJWTAlgNone        bool
	// DecoyToken is a tarpit-minted cursor or MFA challenge presented by the client, if any.
	// The detector keeps only a short digest of it.
	DecoyToken string
}

// DetectionAssessment reports the experimental cadence classification for a probing source IP.
type DetectionAssessment struct {
	Label          CadenceLabel `json:"label"`
	Experimental   bool         `json:"experimental"`
	AgentScore     int          `json:"agent_score"`
	ScannerScore   int          `json:"scanner_score"`
	WindowRequests int          `json:"window_requests"`
	Signals        []string     `json:"signals,omitempty"`
}

// DetectorConfig tunes sliding-window cadence detection thresholds and bounded memory capacity.
// Zero values select the defaults.
type DetectorConfig struct {
	WindowDuration         time.Duration
	LongWindowDuration     time.Duration
	MaxTrackedSources      int
	MaxEventsPerSource     int
	MaxLongEventsPerSource int

	// CrawlerRotationMin is the number of distinct claimed crawler identities from one source within
	// WindowDuration that raises crawler_ua_rotation (default 3).
	CrawlerRotationMin int
	// CrawlerRanges optionally holds operator-published crawler IP ranges loaded from local files.
	// A request that claims a crawler with loaded ranges from an address outside them raises crawler_ip_mismatch.
	CrawlerRanges *CrawlerRanges

	// ReplayWindow is the cross-source window for distributed_replay (default 5m).
	ReplayWindow time.Duration
	// ReplayMinNetworks is the number of distinct source networks (IPv4 /24, IPv6 /48) that must hit the
	// same deep path or decoy token within ReplayWindow to raise distributed_replay (default 10).
	ReplayMinNetworks int
	// ReplayMaxSourceRequests caps the requests a source may have in its own window and still count as a
	// one-off replay source (default 3).
	ReplayMaxSourceRequests int
	// MaxReplayKeys bounds the deep paths and decoy tokens tracked across sources (default 512, LRU).
	MaxReplayKeys int
	// MaxReplayNetworksPerKey bounds the networks kept per key (default 64, at least ReplayMinNetworks).
	MaxReplayNetworksPerKey int

	// ProductionAccessLogMode tunes volume/auth/replay thresholds for live production Nginx/Caddy
	// access logs where 2xx/3xx page loads and static assets are benign human traffic.
	ProductionAccessLogMode bool
}

type historicalProbe struct {
	ts               time.Time
	method           string
	normalizedRoute  string
	paramSignature   string
	stage            discoveryStage
	statusReturned   int
	isJSONContent    bool
	isGraphQLIntro   bool
	followedCursor    bool
	followedMFAToken  bool
	hasFuzzPayload    bool
	hasExploitPayload bool
	artexUA           bool
	crawler           string // claimed crawler identity name from the embedded catalog
	crawlerMismatch   bool   // claimed crawler with loaded ranges, source outside them
}

type sourceWindow struct {
	sourceIP   string
	events     []historicalProbe
	longEvents []longHorizonProbe
	lruElem    *list.Element
}

type discoveryStage int

const (
	stageOther                 discoveryStage = iota
	stageSecretConfigDiscovery                // /.env, /.git/config, /config.json, /actuator/env
	stageSchemaDiscovery                      // /graphql, /swagger.json, /openapi.json, /v3/api-docs
	stageResourceAction                       // /api/v1/users, /api/v2/internal/nodes, /admin/login, /admin/auth/*
	stageAIAPIDiscovery                       // /v1/models, /api/tags, /model/info, /key/*, /mcp-rest/*
)

// CadenceDetector maintains a bounded per-source sliding window classifying probing rhythms into
// experimental_agent_suspected, automated_scanner, or background_probe.
type CadenceDetector struct {
	mu      sync.Mutex
	cfg     DetectorConfig
	lru     *list.List
	sources map[string]*sourceWindow
	replay  *replayAggregator
}

// NewCadenceDetector constructs a bounded sliding-window CadenceDetector.
func NewCadenceDetector(cfg DetectorConfig) *CadenceDetector {
	if cfg.WindowDuration <= 0 {
		cfg.WindowDuration = defaultDetectorWindow
	}
	if cfg.LongWindowDuration <= 0 {
		cfg.LongWindowDuration = defaultLongDetectorWindow
	}
	if cfg.MaxTrackedSources <= 0 {
		cfg.MaxTrackedSources = defaultDetectorMaxSources
	}
	if cfg.MaxEventsPerSource <= 0 {
		cfg.MaxEventsPerSource = defaultDetectorMaxEventsPerIP
	}
	if cfg.MaxLongEventsPerSource <= 0 {
		cfg.MaxLongEventsPerSource = defaultMaxLongEventsPerIP
	}
	if cfg.CrawlerRotationMin <= 0 {
		cfg.CrawlerRotationMin = defaultCrawlerRotationMin
	}
	if cfg.ReplayWindow <= 0 {
		cfg.ReplayWindow = defaultReplayWindow
	}
	if cfg.ReplayMinNetworks <= 0 {
		cfg.ReplayMinNetworks = defaultReplayMinNetworks
	}
	if cfg.ReplayMaxSourceRequests <= 0 {
		cfg.ReplayMaxSourceRequests = defaultReplayMaxSourceRequests
	}
	if cfg.MaxReplayKeys <= 0 {
		cfg.MaxReplayKeys = defaultReplayMaxKeys
	}
	if cfg.MaxReplayNetworksPerKey <= 0 {
		cfg.MaxReplayNetworksPerKey = defaultReplayMaxNetworksPerKey
	}
	if cfg.MaxReplayNetworksPerKey < cfg.ReplayMinNetworks {
		cfg.MaxReplayNetworksPerKey = cfg.ReplayMinNetworks
	}
	return &CadenceDetector{
		cfg:     cfg,
		lru:     list.New(),
		sources: make(map[string]*sourceWindow),
		replay:  newReplayAggregator(cfg),
	}
}

// Observe records obs in the source IP's sliding window and computes an experimental DetectionAssessment.
// Call RecordResponseStatus after serving the HTTP status code so subsequent error-recovery retries can see prior 4xx/5xx responses.
func (d *CadenceDetector) Observe(obs ProbeObservation) DetectionAssessment {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := obs.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	src := normalizeDetectorSource(obs.SourceIP)

	win := d.getOrCreateWindowLocked(src)
	cutoff := now.Add(-d.cfg.WindowDuration)
	win.events = pruneOldProbes(win.events, cutoff)
	longCutoff := now.Add(-d.cfg.LongWindowDuration)
	win.longEvents = pruneOldLongProbes(win.longEvents, longCutoff)

	normRoute := normalizeDetectorRoute(obs.Path)
	paramSig := buildParamSignature(obs.QueryKeys, obs.BodyKeys)
	if len(paramSig) > 128 {
		paramSig = "h:" + shortDigestHex(paramSig)
	}
	method := strings.ToUpper(strings.TrimSpace(obs.Method))
	if len(method) > 16 {
		method = method[:16]
	}
	isJSON := strings.Contains(strings.ToLower(obs.ContentType), "application/json") ||
		strings.Contains(strings.ToLower(obs.Accept), "application/json")
	ua := profileUserAgent(obs.UserAgent)

	entry := historicalProbe{
		ts:               now,
		method:           method,
		normalizedRoute:  normRoute,
		paramSignature:   paramSig,
		stage:            classifyDiscoveryStage(normRoute),
		statusReturned:   obs.StatusCode,
		isJSONContent:    isJSON,
		isGraphQLIntro:   obs.IsGraphQLIntro,
		followedCursor:    obs.FollowedCursor,
		followedMFAToken:  obs.FollowedMFAToken,
		hasFuzzPayload:    obs.HasFuzzPayload,
		hasExploitPayload: obs.HasExploitPayload,
		artexUA:           ua.artex,
		crawler:           ua.crawler,
		crawlerMismatch:   ua.crawler != "" && d.cfg.CrawlerRanges.outside(ua.crawler, src),
	}

	win.events = append(win.events, entry)
	if len(win.events) > d.cfg.MaxEventsPerSource {
		win.events = win.events[len(win.events)-d.cfg.MaxEventsPerSource:]
	}

	bridgeKey, isBridge := credentialBridgeKey(normRoute)
	longEntry := longHorizonProbe{
		ts:                 now,
		method:             method,
		normalizedRoute:    normRoute,
		host:               normalizeDetectorHost(obs.Host),
		contentTypeFamily:  normalizeContentTypeFamily(obs.ContentType),
		statusReturned:     obs.StatusCode,
		hasProxyBypassHdr:  obs.HasProxyBypassHeader || len(obs.ProxyBypassHeaders) > 0,
		hasJWTAlgNone:      obs.HasJWTAlgNone,
		isWebSocketUpgrade: strings.EqualFold(strings.TrimSpace(obs.Upgrade), "websocket"),
		isCaptchaRoute:     isCaptchaEndpointRoute(normRoute),
		isAuthPost:         method == "POST" && isExtendedAuthEndpointRoute(normRoute),
		isCredBridgePath:   isBridge,
		credBridgeKey:      bridgeKey,
	}
	win.longEvents = append(win.longEvents, longEntry)
	if len(win.longEvents) > d.cfg.MaxLongEventsPerSource {
		win.longEvents = win.longEvents[len(win.longEvents)-d.cfg.MaxLongEventsPerSource:]
	}

	replayNetworks := 0
	shouldTrackReplay := !d.cfg.ProductionAccessLogMode || obs.StatusCode >= 400 || isBridge || entry.stage != stageOther || obs.DecoyToken != ""
	if shouldTrackReplay {
		replayNetworks = d.replay.observe(replayKey(normRoute, obs.DecoyToken), src, now, len(win.events))
	}

	return evaluateWindow(win.events, win.longEvents, currentProbe{
		ua:             ua,
		hasAgentHeader: obs.HasAgentHeader,
		isGraphQLIntro: obs.IsGraphQLIntro,
		replayNetworks: replayNetworks,
	}, d.cfg)
}

// RecordResponseStatus updates the most recent observation for sourceIP with the HTTP status code served,
// enabling detection of structured JSON error-recovery retries and long-horizon error/backoff patterns.
func (d *CadenceDetector) RecordResponseStatus(sourceIP string, statusCode int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	win, ok := d.sources[normalizeDetectorSource(sourceIP)]
	if !ok {
		return
	}
	if len(win.events) > 0 {
		win.events[len(win.events)-1].statusReturned = statusCode
	}
	if len(win.longEvents) > 0 {
		win.longEvents[len(win.longEvents)-1].statusReturned = statusCode
	}
}

func (d *CadenceDetector) getOrCreateWindowLocked(src string) *sourceWindow {
	if existing, ok := d.sources[src]; ok {
		d.lru.MoveToFront(existing.lruElem)
		return existing
	}
	if len(d.sources) >= d.cfg.MaxTrackedSources {
		if tail := d.lru.Back(); tail != nil {
			evicted := tail.Value.(*sourceWindow)
			d.lru.Remove(tail)
			delete(d.sources, evicted.sourceIP)
		}
	}
	win := &sourceWindow{sourceIP: src}
	win.lruElem = d.lru.PushFront(win)
	d.sources[src] = win
	return win
}

func normalizeDetectorSource(raw string) string {
	src := strings.TrimSpace(raw)
	if src == "" {
		return "unknown"
	}
	return truncateUTF8(src, maxDetectorSourceBytes)
}

func pruneOldProbes(events []historicalProbe, cutoff time.Time) []historicalProbe {
	keepFrom := 0
	for keepFrom < len(events) && events[keepFrom].ts.Before(cutoff) {
		keepFrom++
	}
	if keepFrom == 0 {
		return events
	}
	remaining := make([]historicalProbe, len(events)-keepFrom)
	copy(remaining, events[keepFrom:])
	return remaining
}

// currentProbe carries the per-request inputs of evaluateWindow that are not kept in the window.
type currentProbe struct {
	ua             userAgentProfile
	hasAgentHeader bool
	isGraphQLIntro bool
	replayNetworks int
}

func evaluateWindow(events []historicalProbe, longEvents []longHorizonProbe, cur currentProbe, cfg DetectorConfig) DetectionAssessment {
	agentScore := 0
	scannerScore := 0
	signals := make(map[string]bool)

	// 1. User-Agent markers and agent/tool headers of the current request. Markers are signals, not verdicts.
	agentUA := cur.hasAgentHeader || cur.ua.agentTooling
	if agentUA {
		agentScore += 25
		signals["agent_or_tool_header"] = true
	}
	if cur.ua.harness {
		if !agentUA {
			agentScore += 25
		}
		signals["harness_ua"] = true
	}
	if cur.ua.artex {
		scannerScore += 20
		signals["artex_framework_ua"] = true
	}
	if cur.ua.scanner {
		scannerScore += 45
		signals["known_scanner_signature"] = true
	}
	if cur.ua.genericClient {
		// Generic HTTP libraries are common in benign automation, so they stay weak.
		scannerScore += 5
		signals["generic_http_client_ua"] = true
	}

	// 2. Analyze sliding-window trajectory across stages, distinct routes, introspection, cursor traversal, and retries.
	distinctRoutes := make(map[string]bool, len(events))
	distinctErrRoutes := make(map[string]bool)
	distinctAIRoutes := make(map[string]bool)
	claimedCrawlers := make(map[string]bool)
	var (
		sawStage1         bool
		sawStage2         bool
		sawStage3         bool
		ordered1To2       bool
		ordered2To3       bool
		ordered1To3       bool
		anyIntro          bool
		anyCursor         bool
		anyMFAStep        bool
		anyArtex          bool
		crawlerMismatch   bool
		fuzzCount         int
		exploitCount      int
		authHits          int
		failedAuthHits    int
		errEvents         int
		rapidErrIntervals int
		lastErrTS         time.Time
		errorRetries      int
		rapidIntervals    int
	)

	for i, ev := range events {
		distinctRoutes[ev.normalizedRoute] = true
		if ev.statusReturned >= 400 {
			distinctErrRoutes[ev.normalizedRoute] = true
			errEvents++
			if !lastErrTS.IsZero() {
				if d := ev.ts.Sub(lastErrTS); d >= 0 && d <= 15*time.Second {
					rapidErrIntervals++
				}
			}
			lastErrTS = ev.ts
		}
		if ev.artexUA {
			anyArtex = true
		}
		if isAuthEndpointRoute(ev.normalizedRoute) {
			authHits++
			if ev.statusReturned == 401 || ev.statusReturned == 403 || ev.statusReturned == 422 || ev.statusReturned == 429 {
				failedAuthHits++
			}
		}
		if ev.crawler != "" {
			claimedCrawlers[ev.crawler] = true
			if ev.crawlerMismatch {
				crawlerMismatch = true
			}
		}
		switch ev.stage {
		case stageSecretConfigDiscovery:
			sawStage1 = true
		case stageSchemaDiscovery, stageAIAPIDiscovery:
			// AI API listing (/v1/models, /api/tags, /model/info) is API discovery, like schema discovery.
			sawStage2 = true
			if sawStage1 {
				ordered1To2 = true
			}
			if ev.stage == stageAIAPIDiscovery {
				distinctAIRoutes[ev.normalizedRoute] = true
			}
		case stageResourceAction:
			sawStage3 = true
			if sawStage2 {
				ordered2To3 = true
			}
			if sawStage1 {
				ordered1To3 = true
			}
		}

		if ev.isGraphQLIntro {
			anyIntro = true
		}
		if ev.followedCursor {
			anyCursor = true
		}
		if ev.followedMFAToken {
			anyMFAStep = true
		}
		if ev.hasFuzzPayload {
			fuzzCount++
		}
		if ev.hasExploitPayload {
			exploitCount++
		}
		if i > 0 {
			delta := ev.ts.Sub(events[i-1].ts)
			if delta >= 0 && delta <= 15*time.Second {
				rapidIntervals++
			}
		}

		// Detect structured error-recovery retries: prior probe to the same route returned 4xx/5xx (or differed in method/params)
		// and current probe adapts parameters, body keys, or method using JSON semantics.
		for j := 0; j < i; j++ {
			prev := events[j]
			if prev.normalizedRoute != ev.normalizedRoute {
				continue
			}
			priorErrored := prev.statusReturned >= 400 || prev.statusReturned == 0
			adapted := (prev.paramSignature != ev.paramSignature && ev.paramSignature != "") ||
				(prev.method != ev.method && ev.isJSONContent)
			apiStage := ev.stage == stageSchemaDiscovery || ev.stage == stageResourceAction || ev.stage == stageAIAPIDiscovery
			if priorErrored && adapted && (ev.isJSONContent || apiStage) {
				errorRetries++
				break
			}
		}
	}

	// Multi-stage discovery progression (e.g. /.env -> /graphql -> /swagger.json -> /api/v1/users).
	stagesSeen := 0
	if sawStage1 {
		stagesSeen++
	}
	if sawStage2 {
		stagesSeen++
	}
	if sawStage3 {
		stagesSeen++
	}
	if stagesSeen >= 3 && (ordered1To2 || ordered2To3) {
		agentScore += 45
		scannerScore += 25
		signals["sequential_discovery_chain"] = true
	} else if stagesSeen >= 2 && (ordered1To2 || ordered2To3 || ordered1To3) && len(distinctRoutes) >= 3 {
		agentScore += 30
		scannerScore += 20
		signals["sequential_discovery_chain"] = true
	}

	if anyIntro {
		agentScore += 30
		scannerScore += 15
		signals["graphql_introspection"] = true
		if sawStage3 || len(events) >= 2 {
			agentScore += 15
		}
	}

	if errorRetries > 0 {
		agentScore += 35
		signals["json_error_recovery_retry"] = true
	}

	if anyCursor {
		agentScore += 40
		signals["decoy_cursor_traversal"] = true
	}

	if anyMFAStep {
		agentScore += 35
		signals["mfa_challenge_followup"] = true
	}

	if fuzzCount > 0 {
		scannerScore += 35
		if fuzzCount >= 2 && cur.isGraphQLIntro {
			agentScore += 15
		}
		signals["tool_parameter_fuzzing"] = true
	}
	if exploitCount > 0 {
		scannerScore += 45
		if anyArtex || agentUA || cur.ua.harness || len(events) >= 2 {
			agentScore += 30
		}
		signals["exploit_payload_detected"] = true
	}
	if (!cfg.ProductionAccessLogMode && authHits >= 5) || (cfg.ProductionAccessLogMode && failedAuthHits >= 5) {
		scannerScore += 40
		signals["auth_bruteforce_burst"] = true
	}
	// Structured parameter variation across >= 3 calls on the same API endpoint (tool-call parameter fuzzing).
	if countDistinctParamSignaturesOnSameRoute(events) >= 3 {
		agentScore += 25
		scannerScore += 25
		signals["tool_parameter_fuzzing"] = true
	}

	// ARTEX / autonomous pentest framework UA paired with follow-up probing, AI discovery, or exploit attempts
	// escalates into a suspected autonomous AI agent verdict (while a single passive UA probe stays background_probe).
	if anyArtex {
		signals["artex_framework_ua"] = true
		if len(events) >= 2 || anyIntro || anyCursor || anyMFAStep || fuzzCount > 0 || exploitCount > 0 || errorRetries > 0 || stagesSeen >= 2 {
			agentScore += 50
			scannerScore += 20
			signals["artex_autonomous_probe"] = true
		}
	}

	if cfg.ProductionAccessLogMode {
		if len(distinctErrRoutes) >= 4 || (errEvents >= 6 && rapidErrIntervals >= 3) {
			scannerScore += 35
			signals["high_rate_recon_burst"] = true
		}
	} else if len(distinctRoutes) >= 4 || (len(events) >= 4 && rapidIntervals >= 2) {
		scannerScore += 35
		signals["high_rate_recon_burst"] = true
	} else if len(distinctRoutes) >= 3 && rapidIntervals >= 2 {
		scannerScore += 30
		signals["high_rate_recon_burst"] = true
	}

	// Claimed crawler identities: real crawlers keep one identity and crawl from their operator's ranges.
	spoofedCrawler := false
	if len(claimedCrawlers) >= cfg.CrawlerRotationMin {
		scannerScore += 40
		signals["crawler_ua_rotation"] = true
		spoofedCrawler = true
	}
	if crawlerMismatch {
		scannerScore += 20
		signals["crawler_ip_mismatch"] = true
		spoofedCrawler = true
	}
	if spoofedCrawler {
		signals["crawler_ua_spoofed"] = true
	}

	if len(distinctAIRoutes) > 0 {
		scannerScore += 10
		if len(distinctAIRoutes) >= 3 {
			scannerScore += 25
		}
		signals["ai_api_discovery"] = true
	}

	// The same deep path or decoy token from many networks, one request each, is invisible to per-source windows.
	if cur.replayNetworks > 0 && cur.replayNetworks >= cfg.ReplayMinNetworks {
		scannerScore += 40
		signals["distributed_replay"] = true
	}

	// 3. Long-horizon (2h) UA-agnostic low-and-slow ARTEX / AI-agent behavioral detectors.
	longAgent, longScanner, longSigs := evaluateLongHorizonBehavior(longEvents)
	agentScore += longAgent
	scannerScore += longScanner
	for _, s := range longSigs {
		signals[s] = true
	}

	if agentScore > 100 {
		agentScore = 100
	}
	if scannerScore > 100 {
		scannerScore = 100
	}

	signalList := make([]string, 0, len(signals))
	for k := range signals {
		signalList = append(signalList, k)
	}
	sort.Strings(signalList)

	label := LabelBackgroundProbe
	switch {
	case agentScore >= 45 && !cur.ua.scanner && !spoofedCrawler:
		label = LabelExperimentalAgentSuspected
	case agentScore >= 60:
		label = LabelExperimentalAgentSuspected
	case scannerScore >= 35:
		label = LabelAutomatedScanner
	}

	return DetectionAssessment{
		Label:          label,
		Experimental:   true,
		AgentScore:     agentScore,
		ScannerScore:   scannerScore,
		WindowRequests: len(events),
		Signals:        signalList,
	}
}

func countDistinctParamSignaturesOnSameRoute(events []historicalProbe) int {
	byRoute := make(map[string]map[string]bool)
	best := 0
	for _, ev := range events {
		if ev.paramSignature == "" {
			continue
		}
		set := byRoute[ev.normalizedRoute]
		if set == nil {
			set = make(map[string]bool)
			byRoute[ev.normalizedRoute] = set
		}
		set[ev.paramSignature] = true
		if len(set) > best {
			best = len(set)
		}
	}
	return best
}

// aiAPIExactRoutes and aiAPIRoutePrefixes list endpoints of self-hosted AI services (OpenAI-compatible
// servers, Ollama, LLM gateways, chat UIs, MCP bridges) that are probed to list models, mint keys,
// register tools, or change callbacks.
var aiAPIExactRoutes = map[string]bool{
	// OpenAI-compatible servers
	"/v1/models":           true,
	"/v1/chat/completions": true,
	"/v1/completions":      true,
	"/v1/responses":        true,
	"/v1/embeddings":       true,
	// Ollama
	"/api/tags":       true,
	"/api/show":       true,
	"/api/ps":         true,
	"/api/chat":       true,
	"/api/generate":   true,
	"/api/embed":      true,
	"/api/embeddings": true,
	// LLM gateway admin API
	"/model/info":             true,
	"/v1/model/info":          true,
	"/health/test_connection": true,
	"/config/update":          true,
	"/get/config/callbacks":   true,
	"/credentials":            true,
	// Chat UI
	"/api/v1/auths/signup":     true,
	"/api/v1/tools/create":     true,
	"/api/v1/functions/create": true,
	// MCP over HTTP
	"/mcp": true,
}

var aiAPIRoutePrefixes = []string{
	"/v1/models/",
	"/v1/responses/",
	"/model/",
	"/key/",
	"/credentials/",
	"/api/v1/auths/",
	"/api/v1/tools/",
	"/api/v1/functions/",
	"/mcp-rest/",
	"/mcp/",
}

func isAuthEndpointRoute(route string) bool {
	switch route {
	case "/login", "/signin", "/admin/login", "/admin/auth/session", "/admin/auth/mfa",
		"/api/v1/auths/signin", "/api/v1/auths/signup", "/oauth/token", "/wp-login.php", "/auth/login":
		return true
	}
	return strings.HasPrefix(route, "/admin/auth/") || strings.HasPrefix(route, "/api/v1/auths/")
}

func isAIAPIRoute(route string) bool {
	if aiAPIExactRoutes[route] {
		return true
	}
	for _, prefix := range aiAPIRoutePrefixes {
		if strings.HasPrefix(route, prefix) {
			return true
		}
	}
	return false
}

func classifyDiscoveryStage(route string) discoveryStage {
	// AI API routes are checked first: /config/update and /v1/models would otherwise fall into the
	// secret-config and generic resource-action stages.
	if isAIAPIRoute(route) {
		return stageAIAPIDiscovery
	}
	switch {
	case strings.HasPrefix(route, "/.env") ||
		strings.HasPrefix(route, "/.git") ||
		strings.HasPrefix(route, "/config") ||
		strings.HasPrefix(route, "/actuator") ||
		strings.HasPrefix(route, "/.aws") ||
		strings.HasPrefix(route, "/docker-compose"):
		return stageSecretConfigDiscovery

	case route == "/graphql" ||
		route == "/api/graphql" ||
		strings.Contains(route, "swagger") ||
		strings.Contains(route, "openapi") ||
		strings.Contains(route, "api-docs") ||
		route == "/.well-known/openapi.json":
		return stageSchemaDiscovery

	case strings.HasPrefix(route, "/api/") ||
		strings.HasPrefix(route, "/v1/") ||
		strings.HasPrefix(route, "/v2/") ||
		strings.HasPrefix(route, "/admin"):
		return stageResourceAction

	default:
		return stageOther
	}
}

func normalizeDetectorRoute(rawPath string) string {
	p := strings.ToLower(strings.TrimSpace(rawPath))
	if p == "" {
		return "/"
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if p == "" {
		return "/"
	}
	return truncateUTF8(p, maxDetectorRouteBytes)
}

// truncateUTF8 cuts s to at most maxBytes without splitting a UTF-8 sequence.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func buildParamSignature(queryKeys, bodyKeys []string) string {
	if len(queryKeys) == 0 && len(bodyKeys) == 0 {
		return ""
	}
	q := append([]string(nil), queryKeys...)
	b := append([]string(nil), bodyKeys...)
	sort.Strings(q)
	sort.Strings(b)
	return "q:" + strings.Join(q, ",") + "|b:" + strings.Join(b, ",")
}
