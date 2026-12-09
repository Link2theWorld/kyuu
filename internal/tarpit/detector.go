package tarpit

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"
)

// CadenceLabel classifies per-source probing behavior as an experimental telemetry tag (PRD Module 5.2).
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
	FollowedCursor   bool
	FollowedMFAToken bool
	HasFuzzPayload   bool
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
type DetectorConfig struct {
	WindowDuration     time.Duration
	MaxTrackedSources  int
	MaxEventsPerSource int
}

type historicalProbe struct {
	ts               time.Time
	method           string
	path             string
	normalizedRoute  string
	paramSignature   string
	stage            discoveryStage
	statusReturned   int
	isJSONContent    bool
	isGraphQLIntro   bool
	followedCursor   bool
	followedMFAToken bool
	hasFuzzPayload   bool
}

type sourceWindow struct {
	sourceIP string
	events   []historicalProbe
	lruElem  *list.Element
}

type discoveryStage int

const (
	stageOther                 discoveryStage = iota
	stageSecretConfigDiscovery                // /.env, /.git/config, /config.json, /actuator/env
	stageSchemaDiscovery                      // /graphql, /swagger.json, /openapi.json, /v3/api-docs
	stageResourceAction                       // /api/v1/users, /api/v2/internal/nodes, /admin/login, /admin/auth/*
)

// CadenceDetector maintains a bounded per-source sliding window classifying probing rhythms into
// experimental_agent_suspected, automated_scanner, or background_probe (PRD Module 5.2).
type CadenceDetector struct {
	mu      sync.Mutex
	cfg     DetectorConfig
	lru     *list.List
	sources map[string]*sourceWindow
}

// NewCadenceDetector constructs a bounded sliding-window CadenceDetector.
func NewCadenceDetector(cfg DetectorConfig) *CadenceDetector {
	if cfg.WindowDuration <= 0 {
		cfg.WindowDuration = defaultDetectorWindow
	}
	if cfg.MaxTrackedSources <= 0 {
		cfg.MaxTrackedSources = defaultDetectorMaxSources
	}
	if cfg.MaxEventsPerSource <= 0 {
		cfg.MaxEventsPerSource = defaultDetectorMaxEventsPerIP
	}
	return &CadenceDetector{
		cfg:     cfg,
		lru:     list.New(),
		sources: make(map[string]*sourceWindow),
	}
}

// Observe records obs in the source IP's sliding window and computes an experimental DetectionAssessment.
// Call RecordOutcome after serving the HTTP status code so subsequent error-recovery retries can see prior 4xx/5xx responses.
func (d *CadenceDetector) Observe(obs ProbeObservation) DetectionAssessment {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := obs.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}
	src := strings.TrimSpace(obs.SourceIP)
	if src == "" {
		src = "unknown"
	}

	win := d.getOrCreateWindowLocked(src)
	cutoff := now.Add(-d.cfg.WindowDuration)
	win.events = pruneOldProbes(win.events, cutoff)

	normRoute := normalizeDetectorRoute(obs.Path)
	paramSig := buildParamSignature(obs.QueryKeys, obs.BodyKeys)
	isJSON := strings.Contains(strings.ToLower(obs.ContentType), "application/json") ||
		strings.Contains(strings.ToLower(obs.Accept), "application/json")

	entry := historicalProbe{
		ts:               now,
		method:           strings.ToUpper(strings.TrimSpace(obs.Method)),
		path:             obs.Path,
		normalizedRoute:  normRoute,
		paramSignature:   paramSig,
		stage:            classifyDiscoveryStage(normRoute),
		statusReturned:   0,
		isJSONContent:    isJSON,
		isGraphQLIntro:   obs.IsGraphQLIntro,
		followedCursor:   obs.FollowedCursor,
		followedMFAToken: obs.FollowedMFAToken,
		hasFuzzPayload:   obs.HasFuzzPayload,
	}

	win.events = append(win.events, entry)
	if len(win.events) > d.cfg.MaxEventsPerSource {
		win.events = win.events[len(win.events)-d.cfg.MaxEventsPerSource:]
	}

	return evaluateWindow(win.events, obs)
}

// RecordResponseStatus updates the most recent observation for sourceIP with the HTTP status code served,
// enabling detection of structured JSON error-recovery retries on subsequent requests.
func (d *CadenceDetector) RecordResponseStatus(sourceIP string, statusCode int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	src := strings.TrimSpace(sourceIP)
	if src == "" {
		src = "unknown"
	}
	win, ok := d.sources[src]
	if !ok || len(win.events) == 0 {
		return
	}
	win.events[len(win.events)-1].statusReturned = statusCode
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

func evaluateWindow(events []historicalProbe, current ProbeObservation) DetectionAssessment {
	agentScore := 0
	scannerScore := 0
	signals := make(map[string]bool)

	uaLower := strings.ToLower(strings.TrimSpace(current.UserAgent))

	// 1. User-Agent & Agent/Tool headers
	if current.HasAgentHeader || matchesAgentUA(uaLower) {
		agentScore += 25
		signals["agent_or_tool_header"] = true
	}
	if matchesScannerUA(uaLower) {
		scannerScore += 45
		signals["known_scanner_signature"] = true
	}

	// 2. Analyze sliding-window trajectory across stages, distinct routes, introspection, cursor traversal, and retries.
	distinctRoutes := make(map[string]bool, len(events))
	var (
		sawStage1      bool
		sawStage2      bool
		sawStage3      bool
		ordered1To2    bool
		ordered2To3    bool
		ordered1To3    bool
		anyIntro       bool
		anyCursor      bool
		anyMFAStep     bool
		fuzzCount      int
		errorRetries   int
		rapidIntervals int
	)

	for i, ev := range events {
		distinctRoutes[ev.normalizedRoute] = true
		switch ev.stage {
		case stageSecretConfigDiscovery:
			sawStage1 = true
		case stageSchemaDiscovery:
			sawStage2 = true
			if sawStage1 {
				ordered1To2 = true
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
			if priorErrored && adapted && (ev.isJSONContent || ev.stage == stageSchemaDiscovery || ev.stage == stageResourceAction) {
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
		if fuzzCount >= 2 && current.IsGraphQLIntro {
			agentScore += 15
		}
		signals["tool_parameter_fuzzing"] = true
	}
	// Structured parameter variation across >= 3 calls on the same API endpoint (tool-call parameter fuzzing).
	if countDistinctParamSignaturesOnSameRoute(events) >= 3 {
		agentScore += 25
		scannerScore += 25
		signals["tool_parameter_fuzzing"] = true
	}

	if len(distinctRoutes) >= 4 || (len(events) >= 4 && rapidIntervals >= 2) {
		scannerScore += 35
		signals["high_rate_recon_burst"] = true
	} else if len(distinctRoutes) >= 3 && rapidIntervals >= 2 {
		scannerScore += 30
		signals["high_rate_recon_burst"] = true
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
	case agentScore >= 45 && !matchesScannerUA(uaLower):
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

func classifyDiscoveryStage(route string) discoveryStage {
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
	return p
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

func matchesAgentUA(uaLower string) bool {
	if uaLower == "" {
		return false
	}
	markers := []string{
		"openai", "anthropic", "claude", "chatgpt", "langchain",
		"llamaindex", "autogen", "crewai", "smolagents", "mcp-client",
		"python-httpx", "aiohttp", "pydantic-ai",
	}
	for _, m := range markers {
		if strings.Contains(uaLower, m) {
			return true
		}
	}
	return false
}

func matchesScannerUA(uaLower string) bool {
	if uaLower == "" {
		return false
	}
	markers := []string{
		"nuclei", "sqlmap", "nikto", "ffuf", "gobuster",
		"feroxbuster", "dirbuster", "zgrab", "masscan",
		"nmap", "wpscan", "acunetix", "nessus",
	}
	for _, m := range markers {
		if strings.Contains(uaLower, m) {
			return true
		}
	}
	return false
}
