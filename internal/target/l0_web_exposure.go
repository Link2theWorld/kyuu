package target

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Public web exposure Fact.Kind constants emitted by L0Collector.
const (
	FactL0WebBundles     = core.FactKindL0WebBundles
	FactL0BundleKey      = core.FactKindL0BundleKey
	FactL0ConfigEndpoint = core.FactKindL0ConfigEndpoint
	FactL0ErrorPage      = core.FactKindL0ErrorPage
)

// Request plan for one audited target. The worst case is 3 landing requests (one page, two redirects),
// 12 bundles, 12 source maps, 7 config paths and 1 malformed query: 35. maxExposureRequests is the hard
// stop, shared by every web origin of the target, and stays below 40 so the check can run by default.
const (
	maxExposureRequests = 36
	maxLandingRedirects = 2
	maxEntryBundles     = 8
	maxChunkBundles     = 4
	// A build either publishes its maps or it does not: after this many bundles without one, stop guessing.
	maxGuessedMapMisses = 3
	// Consecutive transport failures after which the origin is treated as unavailable.
	maxExposureFailures = 3

	maxLandingBytes       = 512 << 10
	maxBundleBytes        = 4 << 20 // a larger bundle is scanned up to this point and marked truncated
	maxSourceMapBytes     = 8 << 20 // maps are commonly several times the size of their bundle
	maxConfigFileBytes    = 256 << 10
	maxExposureTotalBytes = 32 << 20
	maxExposureDuration   = 20 * time.Second

	maxExternalScriptHosts = 16
	maxSourceMapRecords    = 16
	maxBundleKeyFacts      = 64
	maxKeyLocations        = 5

	l0UserAgent = "KYUU-BlueTeam-Defender/1.0 (Passive-Audit)"

	// A literal, unescaped percent sign is what a browser address bar or a badly written link sends for
	// "100%". Frameworks that decode the query strictly answer it with their own error page.
	malformedQuery = "q=100%"
)

// Coverage states of an l0.web_bundles fact.
const (
	exposureAssessed    = "assessed"
	exposurePartial     = "partial"
	exposureNotAssessed = "not_assessed"
)

// runtimeConfigPaths are well-known public locations of a front-end runtime config file.
var runtimeConfigPaths = []string{
	"/env.js",
	"/config.js",
	"/config.json",
	"/assets/config.json",
	"/runtime-config.js",
	"/env-config.js",
	"/__ENV.js",
}

// runtimeConfigNames are file names treated as runtime config when a page loads them as a script.
var runtimeConfigNames = map[string]bool{
	"env.js": true, "config.js": true, "config.json": true, "runtime-config.js": true,
	"env-config.js": true, "__env.js": true, "runtime-env.js": true, "app-config.js": true,
	"app-config.json": true, "settings.js": true, "environment.js": true,
}

// configuredHosts maps the host name of a configured target to its explicitly configured web ports.
type configuredHosts map[string]map[int]bool

// webHostsFromTargets lists the hosts of targets the user configured, for bundles served from another host.
func webHostsFromTargets(targets []core.TargetConfig) configuredHosts {
	out := make(configuredHosts)
	for _, tc := range targets {
		if tc.Type == core.TargetTypeFixture || tc.Type == core.TargetTypeLocal || strings.TrimSpace(tc.Host) == "" {
			continue
		}
		spec, err := Resolve(tc.Host)
		if err != nil {
			continue
		}
		switch spec.Kind {
		case KindDomain, KindURL, KindIP, KindSSH:
		default:
			continue
		}
		host := canonicalHost(spec.Host)
		if host == "" {
			continue
		}
		if out[host] == nil {
			out[host] = make(map[int]bool)
		}
		if spec.Port > 0 && spec.Kind != KindSSH {
			out[host][spec.Port] = true
		}
	}
	return out
}

func canonicalHost(raw string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return addr.Unmap().String()
	}
	return h
}

func effectivePort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0
		}
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

// webExposureScan holds the request, byte, and time budget of one audited target.
type webExposureScan struct {
	landingPath string // path of a URL target, used on its explicit origin only
	hosts       configuredHosts

	requests int
	bytes    int64
	elapsed  time.Duration
	landings map[[sha256.Size]byte]bool
}

func (c *L0Collector) newWebExposureScan(spec Spec) *webExposureScan {
	if c.DisableAIReconProbes || c.DisableWebExposure {
		return nil
	}
	return &webExposureScan{
		landingPath: spec.Path,
		hosts:       webHostsFromTargets(c.ConfiguredTargets),
		landings:    make(map[[sha256.Size]byte]bool),
	}
}

// exposureOrigin is one web origin under inspection.
type exposureOrigin struct {
	scan     *webExposureScan
	doer     HTTPDoer
	timeout  time.Duration
	origin   *url.URL
	failures int
	limits   []string
	visited  map[string]bool
}

type exposureResponse struct {
	url         *url.URL
	status      int
	contentType string
	location    string
	mapHeader   string
	body        []byte
	truncated   bool
	ok          bool
}

func (r exposureResponse) html() bool { return isHTMLResponse(r.contentType, r.body) }

var errRequestBudget = errors.New("target: web exposure request budget reached")

// noRedirectDoer returns doer with automatic redirects off, so a redirect can never leave the target.
func noRedirectDoer(doer HTTPDoer) HTTPDoer {
	client, ok := doer.(*http.Client)
	if !ok || client == nil {
		return doer
	}
	clone := *client
	clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &clone
}

// allows reports whether u may be requested: the origin under audit, or a host the user configured as a
// target on a default or configured port. Every other URL is recorded as referenced and never fetched.
func (o *exposureOrigin) allows(u *url.URL) bool {
	if u == nil || u.User != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host, port := canonicalHost(u.Hostname()), effectivePort(u)
	defaultPort := (u.Scheme == "https" && port == 443) || (u.Scheme == "http" && port == 80)
	if host == canonicalHost(o.origin.Hostname()) {
		return defaultPort || (u.Scheme == o.origin.Scheme && port == effectivePort(o.origin))
	}
	ports, configured := o.scan.hosts[host]
	return configured && (defaultPort || ports[port])
}

func (o *exposureOrigin) limit(reason string) {
	o.limits = appendUniqueStr(o.limits, reason)
}

// available reports whether another request may be sent.
func (o *exposureOrigin) available(ctx context.Context) bool {
	switch {
	case ctx.Err() != nil:
		o.limit("time")
	case o.scan.requests >= maxExposureRequests:
		o.limit("requests")
	case o.scan.bytes >= maxExposureTotalBytes:
		o.limit("bytes")
	case o.failures >= maxExposureFailures:
		o.limit("unavailable")
	default:
		return true
	}
	return false
}

// get sends one GET. It is the only place this check sends a request.
func (o *exposureOrigin) get(ctx context.Context, u *url.URL, accept string, maxBytes int64) (exposureResponse, error) {
	if !o.allows(u) {
		return exposureResponse{}, fmt.Errorf("target: %s is not a configured target", u.Hostname())
	}
	if !o.available(ctx) {
		return exposureResponse{}, errRequestBudget
	}
	if remaining := maxExposureTotalBytes - o.scan.bytes; maxBytes > remaining {
		maxBytes = remaining
	}
	reqURL := *u
	reqURL.Fragment, reqURL.RawFragment = "", ""
	o.visited[reqURL.String()] = true

	reqCtx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return exposureResponse{}, err
	}
	req.Header.Set("User-Agent", l0UserAgent)
	req.Header.Set("Accept", accept)

	o.scan.requests++
	resp, err := o.doer.Do(req)
	if err != nil || resp == nil {
		o.failures++
		return exposureResponse{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	// One byte past the limit tells a complete body from a cut one. A read error keeps what arrived.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	truncated := readErr != nil
	if int64(len(body)) > maxBytes {
		body, truncated = body[:maxBytes], true
	}
	o.scan.bytes += int64(len(body))
	if readErr != nil && len(body) == 0 {
		o.failures++
		return exposureResponse{}, readErr
	}
	o.failures = 0

	mapHeader := strings.TrimSpace(resp.Header.Get("SourceMap"))
	if mapHeader == "" {
		mapHeader = strings.TrimSpace(resp.Header.Get("X-SourceMap"))
	}
	return exposureResponse{
		url:         &reqURL,
		status:      resp.StatusCode,
		contentType: strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))),
		location:    strings.TrimSpace(resp.Header.Get("Location")),
		mapHeader:   mapHeader,
		body:        body,
		truncated:   truncated,
		ok:          true,
	}, nil
}

// webExposureResult accumulates what one origin discloses.
type webExposureResult struct {
	status, reason string
	offsiteHost    string
	bundles        int
	truncated      int
	missing        int
	externalHosts  map[string]int
	externalMaps   map[string]int
	maps           []sourceMapRecord
	keys           *bundleKeySet
	configs        []configFileRecord
	api            *apiInventory
	bundler        string
	mapMisses      int
}

type configFileRecord struct {
	path      string
	keys      []bundleKey
	addresses []string
}

// collectWebExposure inspects what one web origin serves to a browser and returns the resulting facts.
func (s *webExposureScan) collectWebExposure(
	ctx context.Context,
	doer HTTPDoer,
	targetID, origin, host string,
	port int,
	explicit, privateTarget bool,
	probes errorProbes,
	timeout time.Duration,
	now time.Time,
) []core.Fact {
	base, err := url.Parse(origin)
	if err != nil || base.Host == "" || s.elapsed >= maxExposureDuration || s.requests >= maxExposureRequests {
		return nil
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, maxExposureDuration-s.elapsed)
	defer cancel()
	defer func() { s.elapsed += time.Since(started) }()

	o := &exposureOrigin{
		scan: s, doer: noRedirectDoer(doer), timeout: timeout, origin: base,
		visited: make(map[string]bool),
	}
	before := s.requests
	res := &webExposureResult{
		status:        exposureAssessed,
		externalHosts: make(map[string]int),
		externalMaps:  make(map[string]int),
		keys:          newBundleKeySet(),
		api:           newAPIInventory(base.Hostname()),
	}

	landingPath := "/"
	if explicit && strings.HasPrefix(s.landingPath, "/") {
		landingPath = s.landingPath
	}
	pages := errorPagesFromProbes(probes)
	landing, ok := o.fetchLanding(ctx, landingPath, res)
	if ok {
		if sig, found := classifyErrorPage(landing.status, landing.body); found {
			sig.probe = "landing_page"
			pages = append(pages, sig)
		}
		if res.status == exposureAssessed {
			o.inspectBundles(ctx, landing, res)
			o.inspectConfigPaths(ctx, res)
		}
	}
	// A debug page already seen needs no second request.
	if ok && !hasDebugPage(pages) {
		if sig, found := o.probeMalformedQuery(ctx); found {
			pages = append(pages, sig)
		}
	}
	if res.status == exposureAssessed && (len(o.limits) > 0 || res.truncated > 0) {
		res.status = exposurePartial
	}

	meta := exposureMeta{
		targetID: targetID, host: host, origin: origin, port: port, private: privateTarget,
		requests: s.requests - before, limits: o.limits, now: now,
	}
	return meta.facts(res, pages)
}

// fetchLanding requests the landing page and follows redirects that stay on a configured target.
func (o *exposureOrigin) fetchLanding(ctx context.Context, landingPath string, res *webExposureResult) (exposureResponse, bool) {
	const accept = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
	next, err := o.origin.Parse(landingPath)
	if err != nil {
		res.status, res.reason = exposureNotAssessed, "invalid_landing_path"
		return exposureResponse{}, false
	}
	for hop := 0; ; hop++ {
		resp, err := o.get(ctx, next, accept, maxLandingBytes)
		if err != nil {
			res.status, res.reason = exposureNotAssessed, "no_response"
			return exposureResponse{}, false
		}
		if resp.status >= 300 && resp.status < 400 && resp.location != "" {
			target, err := resp.url.Parse(resp.location)
			if err != nil {
				res.status, res.reason = exposureNotAssessed, "invalid_redirect"
				return exposureResponse{}, false
			}
			if !o.allows(target) {
				res.status, res.reason = exposureNotAssessed, "redirects_to_unconfigured_host"
				res.offsiteHost = core.SanitizeUntrustedText(canonicalHost(target.Hostname()), 253)
				return exposureResponse{}, false
			}
			if hop >= maxLandingRedirects {
				res.status, res.reason = exposureNotAssessed, "too_many_redirects"
				return exposureResponse{}, false
			}
			next = target
			continue
		}
		if resp.status >= 400 || !resp.html() {
			res.status, res.reason = exposureNotAssessed, "no_html_landing_page"
			return resp, true
		}
		digest := sha256.Sum256(resp.body)
		if o.scan.landings[digest] {
			res.status, res.reason = exposureNotAssessed, "same_page_as_another_origin"
			return resp, true
		}
		o.scan.landings[digest] = true
		return resp, true
	}
}

// inspectBundles fetches the scripts of the landing page, a bounded number of their chunks, and their maps.
func (o *exposureOrigin) inspectBundles(ctx context.Context, landing exposureResponse, res *webExposureResult) {
	page := string(landing.body)
	landingPath := displayPath(landing.url)
	res.keys.add(landingPath, "", scanBundleKeys(page))

	var entries, chunks []*url.URL
	queued := make(map[string]bool)
	enqueue := func(list *[]*url.URL, u *url.URL) {
		if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		u.Fragment, u.RawFragment = "", ""
		key := u.String()
		if queued[key] {
			return
		}
		queued[key] = true
		if !o.allows(u) {
			countHost(res.externalHosts, u)
			return
		}
		*list = append(*list, u)
	}

	page = htmlCommentRe.ReplaceAllString(page, "")
	base := documentBase(landing.url, page)
	for _, ref := range extractScriptRefs(page) {
		if u, err := base.Parse(ref); err == nil {
			enqueue(&entries, u)
		}
	}
	for _, ref := range extractChunkRefs(page) {
		enqueue(&chunks, resolveChunkRef(landing.url, ref))
	}
	res.bundler = detectBundler(page, entries)

	fetch := func(u *url.URL) {
		resp, err := o.get(ctx, u, "*/*", maxBundleBytes)
		if err != nil {
			return
		}
		// A single-page app answers a missing script with its HTML shell.
		if resp.status != http.StatusOK || resp.html() || len(resp.body) == 0 {
			res.missing++
			return
		}
		if isRuntimeConfigFile(resp.url.Path) {
			o.recordConfig(resp, res)
			return
		}
		res.bundles++
		if resp.truncated {
			res.truncated++
		}
		text := string(resp.body)
		res.keys.add(displayPath(resp.url), "", scanBundleKeys(text))
		res.api.scan(text)
		for _, ref := range extractChunkRefs(text) {
			enqueue(&chunks, resolveChunkRef(resp.url, ref))
		}
		o.inspectSourceMap(ctx, resp, text, res)
	}

	if len(entries) > maxEntryBundles {
		o.limit("entry_bundles")
		entries = entries[:maxEntryBundles]
	}
	for _, u := range entries {
		fetch(u)
	}
	// Chunks found while fetching chunks are not followed. Names that suggest admin or config code go first.
	pending := append([]*url.URL(nil), chunks...)
	sort.SliceStable(pending, func(i, j int) bool { return chunkPriority(pending[i]) < chunkPriority(pending[j]) })
	if len(pending) > maxChunkBundles {
		o.limit("chunk_bundles")
		pending = pending[:maxChunkBundles]
	}
	for _, u := range pending {
		fetch(u)
	}
}

// inspectSourceMap looks for the source map of one bundle: inline, declared by comment or header, or at <bundle>.map.
func (o *exposureOrigin) inspectSourceMap(ctx context.Context, bundle exposureResponse, text string, res *webExposureResult) {
	bundlePath := displayPath(bundle.url)
	inline, declared := sourceMapRefs(text)
	if len(inline) > 0 {
		if rec, ok := parseInlineSourceMaps(inline); ok {
			rec.bundle, rec.path, rec.discovery = bundlePath, bundlePath, "inline"
			o.recordMap(rec, res)
		}
		if declared == "" {
			return
		}
	}

	discovery := "comment"
	if declared == "" && bundle.mapHeader != "" {
		declared, discovery = bundle.mapHeader, "header"
	}
	var mapURL *url.URL
	if declared != "" {
		u, err := bundle.url.Parse(declared)
		if err != nil {
			return
		}
		mapURL = u
	} else {
		if res.mapMisses >= maxGuessedMapMisses {
			return
		}
		guess := *bundle.url
		guess.RawQuery, guess.ForceQuery, guess.RawPath = "", false, ""
		guess.Path += ".map"
		mapURL, discovery = &guess, "bundle_suffix"
	}
	if !o.allows(mapURL) {
		countHost(res.externalMaps, mapURL)
		return
	}
	if o.visited[mapURL.String()] {
		return
	}
	resp, err := o.get(ctx, mapURL, "application/json, */*;q=0.5", maxSourceMapBytes)
	if err != nil {
		return
	}
	if resp.status == http.StatusOK && !resp.html() {
		if rec, ok := parseSourceMap(resp.body, resp.truncated); ok {
			rec.bundle, rec.path, rec.discovery = bundlePath, displayPath(resp.url), discovery
			o.recordMap(rec, res)
			return
		}
	}
	if discovery == "bundle_suffix" {
		res.mapMisses++
	}
}

func (o *exposureOrigin) recordMap(rec sourceMapRecord, res *webExposureResult) {
	for _, hit := range rec.keys {
		res.keys.add(rec.path, hit.source, []bundleKey{hit})
	}
	rec.keys = nil
	if rec.bundler != "" && res.bundler == "" {
		res.bundler = rec.bundler
	}
	if isVendorBundle(rec.bundle) {
		rec.firstParty, rec.privateModules, rec.samples = 0, 0, nil
	}
	if len(res.maps) >= maxSourceMapRecords {
		o.limit("source_map_records")
		return
	}
	res.maps = append(res.maps, rec)
}

// inspectConfigPaths requests the well-known runtime config files not already loaded by the page.
func (o *exposureOrigin) inspectConfigPaths(ctx context.Context, res *webExposureResult) {
	for _, p := range runtimeConfigPaths {
		u, err := o.origin.Parse(p)
		if err != nil || o.visited[u.String()] {
			continue
		}
		resp, err := o.get(ctx, u, "*/*", maxConfigFileBytes)
		if err != nil {
			if errors.Is(err, errRequestBudget) {
				return
			}
			continue
		}
		if resp.status != http.StatusOK || resp.html() || len(resp.body) == 0 {
			continue
		}
		o.recordConfig(resp, res)
	}
}

// recordConfig keeps a runtime config file only when it holds a secret or an internal address.
func (o *exposureOrigin) recordConfig(resp exposureResponse, res *webExposureResult) {
	text := string(resp.body)
	p := displayPath(resp.url)
	rec := configFileRecord{path: p, addresses: internalAddresses(text)}
	var public []bundleKey
	for _, k := range scanBundleKeys(text) {
		if k.public {
			public = append(public, k)
		} else {
			rec.keys = append(rec.keys, k)
		}
	}
	res.keys.add(p, "", public)
	if len(rec.keys) > 0 || len(rec.addresses) > 0 {
		res.configs = append(res.configs, rec)
	}
}

// probeMalformedQuery requests the landing route once with an unescaped percent sign in the query.
func (o *exposureOrigin) probeMalformedQuery(ctx context.Context) (errorPageSignal, bool) {
	u := *o.origin
	u.Path, u.RawQuery = "/", malformedQuery
	resp, err := o.get(ctx, &u, "text/html,*/*;q=0.5", maxErrorPageBytes)
	if err != nil {
		return errorPageSignal{}, false
	}
	sig, found := classifyErrorPage(resp.status, resp.body)
	sig.probe = "malformed_query"
	return sig, found
}

func isRuntimeConfigFile(p string) bool {
	return runtimeConfigNames[strings.ToLower(path.Base(p))]
}

// displayPath returns the path of u for evidence. Query strings are dropped: they can carry tokens.
func displayPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return core.SanitizeUntrustedText(p, 200)
}

func countHost(hosts map[string]int, u *url.URL) {
	h := core.SanitizeUntrustedText(canonicalHost(u.Hostname()), 253)
	if h == "" {
		return
	}
	if _, seen := hosts[h]; !seen && len(hosts) >= maxExternalScriptHosts {
		return
	}
	hosts[h]++
}

func sortedHosts(hosts map[string]int) []string {
	out := make([]string, 0, len(hosts))
	for h := range hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// exposureMeta carries the fields shared by every fact of one origin.
type exposureMeta struct {
	targetID, host, origin string
	port, requests         int
	private                bool
	limits                 []string
	now                    time.Time
}

func (m exposureMeta) fact(kind, key string, data map[string]any) core.Fact {
	data["origin"] = core.SanitizeUntrustedText(m.origin, 253)
	data["host"] = core.SanitizeUntrustedText(m.host, 253)
	data["port"] = m.port
	data["private_target"] = m.private
	data["vantage"] = core.VantageExternal
	return stampCollectedAt(core.NewFact(L0CollectorID, m.targetID, kind, key, data), m.now)
}

func (m exposureMeta) facts(res *webExposureResult, pages []errorPageSignal) []core.Fact {
	hostKey := fmt.Sprintf("%s:%d", m.host, m.port)
	limits := append([]string{}, m.limits...)
	sort.Strings(limits)
	scripts := 0
	for _, n := range res.externalHosts {
		scripts += n
	}
	maps := make([]map[string]any, 0, len(res.maps))
	for _, rec := range res.maps {
		maps = append(maps, rec.data())
	}
	bundleData := map[string]any{
		"status":                  res.status,
		"reason":                  res.reason,
		"redirect_host":           res.offsiteHost,
		"requests_sent":           m.requests,
		"limits_reached":          limits,
		"bundler":                 res.bundler,
		"bundles_scanned":         res.bundles,
		"bundles_truncated":       res.truncated,
		"bundles_missing":         res.missing,
		"unfetched_script_count":  scripts,
		"unfetched_script_hosts":  sortedHosts(res.externalHosts),
		"unfetched_map_hosts":     sortedHosts(res.externalMaps),
		"source_maps":             maps,
		"api_path_count":          res.api.pathCount(),
		"admin_path_count":        res.api.adminCount(),
		"internal_hostname_count": len(res.api.hosts),
		"api_path_examples":       res.api.examples(false),
		"admin_path_examples":     res.api.examples(true),
		"internal_hostnames":      res.api.hostExamples(),
	}
	out := []core.Fact{m.fact(FactL0WebBundles, hostKey, bundleData)}

	for _, k := range res.keys.list() {
		class := "secret"
		if k.public {
			class = "public"
		}
		out = append(out, m.fact(FactL0BundleKey, fmt.Sprintf("%s:%s:%s", hostKey, k.rule, k.fingerprint[:16]), map[string]any{
			"key_kind":        k.rule,
			"key_name":        k.name,
			"class":           class,
			"severity":        string(k.severity),
			"key_fingerprint": k.fingerprint,
			"locations":       k.locationData(),
			"location_count":  k.locationCount,
		}))
	}
	for _, cfg := range res.configs {
		keys := make([]map[string]any, 0, len(cfg.keys))
		for _, k := range cfg.keys {
			keys = append(keys, map[string]any{
				"key_kind": k.rule, "key_name": k.name, "severity": string(k.severity),
				"key_fingerprint": k.fingerprint, "offset": k.offset,
			})
		}
		out = append(out, m.fact(FactL0ConfigEndpoint, hostKey+":"+cfg.path, map[string]any{
			"config_path":        cfg.path,
			"keys_found":         keys,
			"internal_addresses": cfg.addresses,
		}))
	}
	for _, sig := range mergeErrorPages(pages) {
		out = append(out, m.fact(FactL0ErrorPage, fmt.Sprintf("%s:%s:%s", hostKey, sig.kind, sig.framework), sig.data()))
	}
	return out
}
