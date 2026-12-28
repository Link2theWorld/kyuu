package tarpit

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// The access log of a real site is full of errors that nobody caused by guessing: browsers look for icons, crawlers
// return to pages that are gone, a page asks for images that were deleted. The helpers below tell them from guesses.
// A decoy listener has no ordinary clients, so there every request counts.

const (
	// maxPageErrors is how many missing routes a page may ask for before they count as guesses. A page under a wrong
	// API address asks for the same few routes again and again; a tool that runs inside a page keeps finding new ones.
	maxPageErrors = 24

	// captcha_ocr_burst on a real site, when nothing else about the source stands out: people give up, or reset the
	// password, before the fifth rejected form.
	captchaSiteMinHits    = 5
	captchaSiteMinRejects = 5
	captchaTypingTime     = 10 * time.Second // that a person takes at least to read a captcha and fill in the form

	// auth_bruteforce_burst on a real site: ten wrong passwords is the usual limit before an account is locked, and
	// people reset the password before that. Slow guessing needs twice as many over the long window.
	guessingMinFailures     = 10
	guessingMinSlowFailures = 20

	// minSignedIn is how many sign-ins that worked make an address one of several people, who mistype their passwords in turn.
	minSignedIn = 3

	// maxTypedPayloads is how many different texts that only mention a payload one source may type within the short window.
	maxTypedPayloads = 4

	// maxAppRoutes is how many routes that need a session one app calls. Some sites answer 403 instead of 401 to a page whose
	// session ended, and web servers to files that nobody may read.
	maxAppRoutes, maxForbiddenRoutes = 40, 20

	// refusedWindow is for passwords and keys that a site turns down in a row.
	refusedWindow = 10 * time.Minute

	// credential_bridge_path_hunt on a real site: API descriptions alone need this many refused names.
	bridgeSiteMinPublished = 5

	// namedToolMinGuesses is what a client with the name of an attack framework has to guess on a real site before the name
	// counts. A route that does not exist weighs two, a forbidden one weighs one. An app whose session ended gets a 401.
	namedToolMinGuesses = 3
)

// lookedForEverywhere reports whether browsers, crawlers, phones or mail programs ask every site for the route.
func lookedForEverywhere(route string) bool {
	switch route {
	case "/robots.txt", "/ads.txt", "/app-ads.txt", "/llms.txt", "/humans.txt", "/security.txt",
		"/sitemap.xml", "/sitemap_index.xml", "/browserconfig.xml", "/crossdomain.xml", "/opensearch.xml",
		"/manifest.json", "/site.webmanifest", "/sw.js", "/service-worker.js",
		"/autodiscover/autodiscover.xml", "/mail/config-v1.1.xml", "/principals":
		return true
	}
	return strings.HasPrefix(route, "/.well-known/") || strings.HasPrefix(route, "/favicon") ||
		strings.HasPrefix(route, "/apple-touch-icon")
}

// partOfPage reports whether browsers load the file for a page they show, such as an image or a script bundle.
func partOfPage(route string, p fieldProbe) bool {
	if !p.has(fieldStatic) || p.has(fieldRuntimeConfig) {
		return false
	}
	switch routeExtension(route) {
	case "txt", "pdf", "ts":
		return false
	}
	return true
}

// VisitKind is what a path of a site is to a browser.
type VisitKind uint8

const (
	VisitOther  VisitKind = iota // what browsers and programs ask every site for
	VisitPage                    // also an API call
	VisitSignIn                  // a page where guesses begin too
	VisitFile                    // of a page
)

// KindOfVisit tells what a path is by its name.
func KindOfVisit(path string, m RequestMarkers) VisitKind {
	route := normalizeDetectorRoute(path)
	p := newFieldProbe("GET", route, m, false)
	switch {
	case lookedForEverywhere(route):
		return VisitOther
	case partOfPage(route, p):
		return VisitFile
	case p.has(fieldAuthSurface) || isExtendedAuthEndpointRoute(route):
		return VisitSignIn
	}
	return VisitPage
}

// NobodyAsks reports a request that no visitor of a site sends, whoever runs it: for a file with passwords that is not there,
// with a trick in its path, or in the name of a tool for attacks.
func NobodyAsks(method, path string, status int, m RequestMarkers) bool {
	route := normalizeDetectorRoute(path)
	key, bridge := credentialBridgeKey(route)
	if bridge && !publishedBridgeKeys[key] && !answered(status) || neverUsedMethods[strings.ToUpper(method)] {
		return true
	}
	return newFieldProbe(method, route, m, false).has(fieldPathTrickStrong | fieldOffensiveHeader | fieldOOBStrong)
}

// reDeclaredBot matches a crawler that names itself and its operator, as in "(compatible; SomeBot/1.0; +https://example.com/bot)".
var reDeclaredBot = regexp.MustCompile(`(?:bot|crawler|spider)\b[^()]*https?://`)

// publishedBridgeKeys are the names on the credential bridge list that sites also publish on purpose.
var publishedBridgeKeys = map[string]bool{
	"openapi_docs": true, "openapi_redoc": true, "openapi_json": true, "openapi_yaml": true, "swagger_json": true,
	"swagger_yaml": true, "swagger_ui": true, "api_docs": true, "v3_api_docs": true, "api_docs_prefixed": true,
	"api_redoc": true, "api_openapi_json": true, "v1_docs": true, "v1_redoc": true, "v1_openapi_json": true,
	"v1_openapi_yaml": true, "wk_openapi_json": true, "config_json": true, "config_yaml": true, "docker_compose": true,
	"dotenv_example": true, "suffix:/openapi.json": true,
	"suffix:/openapi.yaml": true, "suffix:/swagger.json": true, "suffix:/redoc": true,
}

// neverUsedMethods are methods that no browser, API client or WebDAV program sends to a site.
var neverUsedMethods = map[string]bool{"TRACE": true, "TRACK": true, "DEBUG": true, "CONNECT": true}

// appWords end the routes that an app calls on its own for whoever has it open. All of them fail once the session is over.
var appWords = map[string]bool{
	"refresh": true, "renew": true, "me": true, "session": true, "sessions": true, "userinfo": true, "profile": true,
	"heartbeat": true, "keepalive": true, "csrf": true, "logout": true,
}

func calledByApp(route string) bool {
	return slices.ContainsFunc(segmentWords(route[strings.LastIndexByte(route, '/')+1:]), func(word string) bool { return appWords[word] })
}

// answered reports an answer that shows the requested thing, or that the client's copy is still good.
func answered(status int) bool {
	return (status >= 200 && status < 300) || status == 304
}

// siteDown reports the answers of a proxy whose site does not run. They say nothing about the request.
func siteDown(status int) bool {
	return status >= 502 && status <= 504
}

// guessedWrong reports the answers to a name that does not exist or does not take the request.
func guessedWrong(status int) bool {
	return status == 404 || status == 405 || status == 422
}

// sessionKey names the route of a request that was turned down for who sent it, other than a sign-in. The numbers in it do
// not count: an app asks for one job after the other.
func sessionKey(route string) uint64 {
	segs := strings.Split(route, "/")
	for i, seg := range segs {
		digits := 0
		for _, c := range []byte(seg) {
			if c >= '0' && c <= '9' {
				digits++
			}
		}
		if digits >= 3 {
			segs[i] = ":id"
		}
	}
	return markerHash(strings.Join(segs, "/"))
}

// isAppSignedOut reports whether the requests that were turned down for who sent them can come from one app that goes on
// calling its routes after the session of its user ended, or after its key ran out.
func isAppSignedOut(events []longHorizonProbe) bool {
	routes, forbidden := make(map[uint64]bool), make(map[uint64]bool)
	for i := range events {
		if ev := &events[i]; ev.sessionKey != 0 {
			routes[ev.sessionKey] = true
			if ev.statusReturned == 403 {
				forbidden[ev.sessionKey] = true
			}
		}
	}
	return len(routes) <= maxAppRoutes && len(forbidden) <= maxForbiddenRoutes
}

// refusedInARow returns how often the site turned down the password or key that the last request came with, without taking
// one in between. That can be somebody who guesses, or a program of the owner with one that ran out.
func refusedInARow(events []longHorizonProbe) int {
	last := &events[len(events)-1]
	if !last.sentKey() || !last.refused() || last.signIn == signInFailed { // see isSitePasswordGuessing for the last
		return 0
	}
	n := 0
	for i := len(events) - 1; i >= 0 && last.ts.Sub(events[i].ts) < refusedWindow; i-- {
		ev := &events[i]
		if ev.method != last.method || ev.normalizedRoute != last.normalizedRoute {
			continue
		}
		if !ev.refused() {
			break
		}
		n++
	}
	return n
}

func (e *longHorizonProbe) refused() bool {
	return e.statusReturned == 401 || e.statusReturned == 403 || e.statusReturned == 400 && e.isAuthPost
}

// sentKey reports a request that carries a password or a key, as far as a log tells. A page whose session ended asks for the
// same thing over and over as well.
func (e *longHorizonProbe) sentKey() bool {
	return e.hasUser || e.isAuthPost || isAIAPIRoute(e.normalizedRoute) ||
		e.method == "POST" && strings.HasSuffix(e.normalizedRoute, "/token")
}

// servedTo reports whether the source was shown the page with this canonical path.
func servedTo(events []longHorizonProbe, canonicalKey uint64) bool {
	for i := range events {
		if events[i].field.canonicalKey == canonicalKey && answered(events[i].statusReturned) {
			return true
		}
	}
	return false
}

// onlyCrawler reports whether every request came as a GET or HEAD in the name of a crawler. The name is not proof:
// it only takes the weight off missing pages and off visits to many sites of one server, which is what crawlers do.
func onlyCrawler(events []longHorizonProbe) bool {
	for i := range events {
		if !events[i].crawler {
			return false
		}
	}
	return len(events) > 0
}

// isSiteSweep reports a slow run of guessed names on a real site: most of what the source asked for does not exist.
func isSiteSweep(events []longHorizonProbe) bool {
	if onlyCrawler(events) {
		return false
	}
	signedOut := isAppSignedOut(events)
	missing := make(map[string]bool)
	pageMissing := make(map[string]bool)
	forbidden := make(map[string]bool)
	served := make(map[string]bool)
	for i := range events {
		ev := &events[i]
		if ev.ordinary || signedOut && ev.sessionKey != 0 {
			continue
		}
		switch status := ev.statusReturned; {
		case guessedWrong(status) && ev.fromPage:
			pageMissing[ev.normalizedRoute] = true
		case guessedWrong(status):
			missing[ev.normalizedRoute] = true
		case status == 403:
			forbidden[ev.normalizedRoute] = true
		case status >= 200 && status < 400:
			served[ev.normalizedRoute] = true
		}
	}
	if len(pageMissing) > maxPageErrors {
		for route := range pageMissing {
			missing[route] = true
		}
	}
	for route := range missing {
		// A redirect to https or to the spelling with a slash comes before the 404 answer to the same name.
		delete(served, route)
	}
	guesses := len(missing)
	for route := range forbidden {
		if !missing[route] && !served[route] {
			guesses++
		}
	}
	if guesses < lowAndSlowForbiddenDominance*len(served) {
		guesses = len(missing)
	}
	return guesses >= lowAndSlowMinDistinctRoutes && guesses > len(served)
}

// isSiteMethodSweep reports a trial of methods on one route of a real site. Applications and WebDAV programs use four and
// more methods on a route, and the site takes them; a trial is mostly turned down. An answer about the content of a request,
// such as 400, 404 or 422, says that the site takes the method: that is what somebody sees who writes a client for an API.
func isSiteMethodSweep(events []longHorizonProbe) bool {
	byRoute := make(map[string]map[string]bool) // route -> method -> turned down every time
	for i := range events {
		ev := &events[i]
		if ev.normalizedRoute == "" || ev.method == "" || ev.statusReturned == 0 {
			continue
		}
		methods := byRoute[ev.normalizedRoute]
		if methods == nil {
			methods = make(map[string]bool)
			byRoute[ev.normalizedRoute] = methods
		}
		refused := ev.statusReturned == 405 || ev.statusReturned == 501
		note := func(name string) {
			if before, seen := methods[name]; !seen || before {
				methods[name] = refused
			}
		}
		note(ev.method)
		if ev.isWebSocketUpgrade {
			note("WEBSOCKET")
		}
	}
	for _, methods := range byRoute {
		if len(methods) < methodMatrixMinMethods {
			continue
		}
		refused := 0
		for name, down := range methods {
			if neverUsedMethods[name] {
				return true
			}
			if down {
				refused++
			}
		}
		if refused >= methodMatrixMinMethods-1 {
			return true
		}
	}
	return false
}

// isSiteHostSweep reports guesses of host names. Monitors, crawlers and the owner visit many sites of one server, and the
// sites answer. A guessed name gets an error or a redirect. A 401 or 5xx answer says that the site is there.
func isSiteHostSweep(events []longHorizonProbe) bool {
	if onlyCrawler(events) {
		return false
	}
	unknown := make(map[string]bool)
	for i := range events {
		ev := &events[i]
		if ev.host == "" {
			continue
		}
		switch status := ev.statusReturned; {
		case answered(status), status == 401, status >= 500:
			unknown[ev.host] = false
		case status > 0:
			if _, known := unknown[ev.host]; !known {
				unknown[ev.host] = true
			}
		}
	}
	guessed := 0
	for _, wrong := range unknown {
		if wrong {
			guessed++
		}
	}
	return guessed >= vhostEnumMinHosts
}

// probesAfterBackoff reports whether a source that slowed down after 429 or 503 answers goes on guessing. A page that was
// open while the server restarted slows down too, and then goes on polling routes that exist.
func probesAfterBackoff(events []longHorizonProbe) bool {
	last := -1
	for i := range events {
		if s := events[i].statusReturned; s == 429 || s == 503 {
			last = i
		}
	}
	rejected, served := make(map[string]bool), make(map[string]bool)
	signIns := 0
	for i := last + 1; i < len(events); i++ {
		ev := &events[i]
		switch {
		case ev.ordinary || ev.fromPage:
		case isRejectedStatus(ev.statusReturned):
			rejected[ev.normalizedRoute] = true
			if ev.field.has(fieldSignIn) {
				signIns++
			}
		case answered(ev.statusReturned):
			served[ev.normalizedRoute] = true
		}
	}
	return (len(rejected) >= adaptiveBackoffMinPostEvents && len(rejected) > len(served)) || signIns >= adaptiveBackoffMinPostEvents
}

// hasVisited reports whether the source was shown a page of the site other than the one for signing in.
func hasVisited(events []longHorizonProbe) bool {
	for i := range events {
		if ev := &events[i]; answered(ev.statusReturned) && !ev.ordinary && !ev.field.has(fieldSignIn) && !isAuthEndpointRoute(ev.normalizedRoute) {
			return true
		}
	}
	return false
}

// signInResult is what an access log tells about a sent sign-in form.
type signInResult uint8

const (
	signInNone signInResult = iota
	signInFailed
	signInAccepted
)

// siteSignIn reads the result of a sign-in from its status. WordPress answers 200 with the form again when the password is
// wrong, and redirects when it is right.
func siteSignIn(method, route string, status int, p fieldProbe) signInResult {
	if method != "POST" || !(p.has(fieldSignIn) || isAuthEndpointRoute(route)) {
		return signInNone
	}
	wordpress := strings.HasSuffix(route, "/wp-login.php")
	switch {
	case status == 401, status == 403, status == 422, status == 429, wordpress && status == 200,
		status == 400 && p.has(fieldSignIn): // a token endpoint answers 400 to an app whose token ran out
		return signInFailed
	case status >= 200 && status < 400:
		return signInAccepted
	}
	return signInNone
}

// isSitePasswordGuessing reports a source whose sign-ins fail, in the short window or slowly over the long one. An address that
// many people share has failures too, among more sign-ins that work.
func isSitePasswordGuessing(failed, accepted int, events []longHorizonProbe) bool {
	if failed >= guessingMinFailures && failed > accepted {
		return true
	}
	failed, accepted = countSignIns(events)
	return failed >= guessingMinSlowFailures && failed > authRunFailureFactor*accepted
}

func countSignIns(events []longHorizonProbe) (failed, accepted int) {
	for i := range events {
		switch events[i].signIn {
		case signInFailed:
			failed++
		case signInAccepted:
			accepted++
		}
	}
	return failed, accepted
}

// severalSignedIn reports an address from which several people sign in: the users of an app, in one office or behind one mobile
// network. Somebody who tries stolen passwords gets in now and then too, among many more that are wrong.
func severalSignedIn(events []longHorizonProbe) bool {
	failed, accepted := countSignIns(events)
	return accepted >= minSignedIn && failed <= authRunFailureFactor*accepted
}
