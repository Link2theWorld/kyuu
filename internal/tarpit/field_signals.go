package tarpit

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

// Signals derived from public field reports of agent frameworks (ARTEX and forks, Strix, Cairn, PentAGI,
// HexStrike AI, CyberStrikeAI). They are evaluated over the same bounded per-source window as the
// low-and-slow detectors.
const (
	signalOffensiveToolHeader   = "offensive_tool_header"
	signalStrixFixedUA          = "strix_fixed_ua"
	signalNonexistentPathProbe  = "nonexistent_path_probe"
	signalForbiddenDiffFuzz     = "forbidden_diff_fuzz"
	signalAuthPathVariantSweep  = "auth_path_variant_sweep"
	signalAccountRecoveryAbuse  = "account_recovery_abuse"
	signalForgedOAuthCallback   = "forged_oauth_callback"
	signalPathNormalization     = "path_normalization_probe"
	signalAuthSuccessAfterFails = "auth_success_after_failures"
	signalMachineCadence        = "machine_cadence"
	signalOOBCallbackInRequest  = "oob_callback_in_request"
	signalClientBundleChain     = "client_bundle_recon_chain"
)

const (
	// nonexistent_path_probe: a made-up path is a baseline request; it matters when guesses follow it.
	// Five distinct rejected routes is above the one or two dead links of a page and below the 500+
	// guesses of the reported runs.
	calibrationFollowWindow    = 30 * time.Minute
	calibrationFollowMinRoutes = 5

	// forbidden_diff_fuzz: application menus do not link to forbidden objects, so a person meets one or
	// two 403 answers under one parent. Five leaves room for shared links. Three allowed siblings make
	// the 200/403 difference observable. The span keeps out a single page load that fetches a list of
	// items with mixed permissions; a run of fifteen or more needs no span.
	forbiddenDiffWindow       = 10 * time.Minute
	forbiddenDiffMinForbidden = 5
	forbiddenDiffMinAllowed   = 3
	forbiddenDiffMinSiblings  = 10
	forbiddenDiffMinSpan      = 8 * time.Second
	forbiddenDiffBurstMin     = 15
	// Below half of the answers, 403 counts among numeric or hexadecimal IDs only, from this share and number on. The
	// people of one office meet five by chance. A role-limited user of named siblings such as /api/v1/<resource> loads
	// mostly allowed resources.
	forbiddenDiffIDSharePercent = 30
	forbiddenDiffIDMinForbidden = 8

	// auth_path_variant_sweep: the report counts 60+ SSO route spellings in about two minutes. The
	// richest ordinary sign-in flows touch about eight auth routes and know them, so they are not
	// rejected. Eight distinct rejected spellings, or sixteen in total for sites that answer 200 to
	// every path or 401/403 to all of them, is an eighth to a quarter of the reported volume. The total
	// also needs several first path segments: an identity console serves all its pages under one prefix
	// such as /auth, and answers 401 to many of them when the session expires.
	authVariantWindow      = 5 * time.Minute
	authVariantMinRejected = 8
	authVariantMinTotal    = 16
	authVariantMinRoots    = 5

	// account_recovery_abuse: a person who does not receive the mail submits the form two to four times.
	// Registration forms are resubmitted more often because of validation errors. Rate-limited requests
	// need three times as many because mobile clients retry them.
	recoveryWindow           = 15 * time.Minute
	recoveryMinResetSubmits  = 8
	recoveryMinRegisters     = 10
	recoveryRateLimitedRatio = 3
	// Distinct rejected reset tokens on one route. A person holds one link, or a few after asking again.
	// Accepted tokens are not counted: mail security gateways open the links of many users.
	recoveryMinTokens = 5

	// path_normalization_probe: one spelling with a dot segment, path parameter or encoded slash is
	// enough after a refusal; "//" needs two because some clients join URLs carelessly.
	pathVariantMinWeak   = 2
	pathVariantManyCount = 3

	// auth_success_after_failures: ten is the usual lockout limit and the count at which the SSH detector
	// raises CRITICAL; reported runs have 100+ failures over 20+ accounts. People stop or reset the
	// password before that. A client that retries a stored password backs off, so a run with a median gap
	// above authRunFastGap needs thirty failures.
	authRunMinFailures     = 10
	authRunFastGap         = 15 * time.Second
	authRunSlowMinFailures = 30
	// Password-spraying tools sign in to a known account now and then to reset lockout counters. A run
	// interrupted by successes still counts when failures outnumber them by this factor.
	authRunFailureFactor = 9

	// machine_cadence: reported median gap between agent commands is 1.4 s, between human commands
	// 23.9 s; bursts last 2 to 25 s. Gaps are measured between distinct whole seconds, because CLF logs
	// carry whole seconds and a browser page load puts many requests into one or two of them. A pause
	// above cadenceMaxPause ends a run, so page loads separated by reading time never add up.
	cadenceWindow       = 5 * time.Minute
	cadenceMaxMedianGap = 2
	cadenceMaxPause     = 5
	cadenceMinBeats     = 12
	cadenceMinSpan      = 15
	// Distinct method and route templates in a run. Map tiles, media ranges and pagination vary only the ID.
	cadenceMinTemplates = 6
	// A path requested this often inside the window is polling and is left out.
	cadencePolledMin = 5

	// client_bundle_recon_chain: API calls to at least this many endpoints after the source map or
	// after guesses of runtime configuration files.
	bundleWindow              = 30 * time.Minute
	bundleFollowWindow        = 10 * time.Minute
	bundleMinAPIEndpoints     = 3
	bundleMinRejected         = 2
	bundleMinRejectedRendered = 3
)

type fieldFlags uint32

const (
	fieldCalibration     fieldFlags = 1 << iota // made-up path, unambiguous shape
	fieldCalibrationWeak                        // made-up path, shape also used by short links
	fieldStatic                                 // static asset
	fieldRenderAsset                            // stylesheet, font or image: the source renders pages
	fieldSourceMap                              // JavaScript or CSS source map
	fieldRuntimeConfig                          // runtime configuration file of a single-page app
	fieldAPI                                    // API route
	fieldAuthSurface                            // login or SSO route
	fieldSignIn                                 // submission of a sign-in form or API
	fieldRecoverySubmit                         // password-reset submission
	fieldRegisterSubmit                         // registration submission
	fieldSiblingID                              // siblingKey groups numeric or hexadecimal IDs
	fieldPathTrickWeak                          // "//"
	fieldPathTrickStrong                        // dot segment, path parameter, encoded slash or dot
	fieldOAuthWeak                              // OAuth callback with a placeholder code
	fieldOAuthStrong                            // OAuth callback with placeholder code and unusable state
	fieldOffensiveHeader                        // header name of an offensive tool
	fieldSessionToken                           // X-Session-Token, also used by ordinary applications
	fieldOOBWeak                                // request bin or quick tunnel in the request
	fieldOOBStrong                              // OAST or DNS logging domain in the request
	fieldStrixUA                                // fixed browser User-Agent of the Strix container
)

// fieldProbe is the per-request state kept for the field-report signals. It holds flags and hashes with
// a per-process seed, no attacker-controlled text.
type fieldProbe struct {
	flags        fieldFlags
	spellingKey  uint64 // path as received
	canonicalKey uint64 // path after normalization
	templateKey  uint64 // method and route with IDs collapsed
	siblingKey   uint64 // parent directory, or route template when the path has an ID
	rootKey      uint64 // first path segment
	recoveryKey  uint64 // password-reset route without its token
	tokenKey     uint64 // reset token
}

func (p fieldProbe) has(f fieldFlags) bool { return p.flags&f != 0 }

func newFieldProbe(method, route string, m RequestMarkers, strixUA bool) fieldProbe {
	segs := pathSegments(m.CanonicalPath)
	template, sibling, siblingIsID := routeTemplate(segs)
	p := fieldProbe{
		spellingKey:  markerHash(m.RawPath),
		canonicalKey: markerHash(m.CanonicalPath),
		templateKey:  markerHash(method + " " + template),
		siblingKey:   markerHash(sibling),
		tokenKey:     m.resetTokenKey,
	}
	set := func(f fieldFlags, on bool) {
		if on {
			p.flags |= f
		}
	}
	if len(segs) > 0 {
		p.rootKey = markerHash(segs[0])
	}
	set(fieldSiblingID, siblingIsID)

	switch calibrationShape(segs) {
	case markerStrong:
		p.flags |= fieldCalibration
	case markerWeak:
		p.flags |= fieldCalibrationWeak
	}

	static, render := classifyStaticAsset(route)
	set(fieldStatic, static)
	set(fieldRenderAsset, render)
	set(fieldSourceMap, isSourceMapRoute(route))
	set(fieldRuntimeConfig, isRuntimeConfigRoute(segs))
	set(fieldAPI, isAPIRoute(segs))

	submit := method == "POST" || method == "PUT" || method == "PATCH"
	if !static {
		set(fieldAuthSurface, isAuthSurface(segs))
		set(fieldSignIn, submit && isSignInRoute(segs))
		if rr := classifyRecoveryRoute(segs); rr.kind != recoveryNone {
			p.recoveryKey = markerHash(rr.base)
			set(fieldRecoverySubmit, submit && rr.kind == recoveryReset)
			set(fieldRegisterSubmit, submit && rr.kind == recoveryRegister)
			p.flags &^= fieldSignIn
		}
	}

	set(fieldPathTrickWeak, m.pathTrick == markerWeak)
	set(fieldPathTrickStrong, m.pathTrick == markerStrong)
	set(fieldOAuthWeak, m.forgedOAuth == markerWeak)
	set(fieldOAuthStrong, m.forgedOAuth == markerStrong)
	set(fieldOffensiveHeader, m.OffensiveHeader != "")
	set(fieldSessionToken, m.sessionTokenHeader)
	if m.OOBService != "" {
		set(fieldOOBStrong, isBlindInjectionKind(m.OOBKind))
		set(fieldOOBWeak, !isBlindInjectionKind(m.OOBKind))
	}
	set(fieldStrixUA, strixUA)
	return p
}

// routeTemplate collapses ID segments. sibling is the group whose members are compared by
// forbidden_diff_fuzz: the template when the path has an ID, otherwise the parent directory.
func routeTemplate(segs []string) (template, sibling string, siblingIsID bool) {
	kept := make([]string, len(segs))
	for i, seg := range segs {
		kept[i] = seg
		if looksLikeDynamicIDSegment(seg) {
			kept[i] = ":id"
			siblingIsID = true
		}
	}
	template = "/" + strings.Join(kept, "/")
	if siblingIsID {
		return template, template, true
	}
	if len(kept) == 0 {
		return template, "/", false
	}
	return template, "/" + strings.Join(kept[:len(kept)-1], "/") + "/", false
}

var (
	// Reported spellings: /zzz-nonexistent-xyz123, /Notexist-xyz, /zz-notexist-*, /zznotexist-*, /artx-nonexistent*.
	reCalibrationMarker = regexp.MustCompile(`^(z{2,8}|artx)?[-_.]?(?:non[-_]?exist(?:ent|ant|ing)?|not[-_]?exist(?:s|ent|ing)?|does[-_]?not[-_]?exist|doesnt[-_]?exist)(?:[-_.]?([a-z0-9][a-z0-9._-]{0,48}))?$`)
	// /zzq, /zzz123: filler without a word. Short-link services use the same alphabet.
	reCalibrationFiller = regexp.MustCompile(`^(?:z{2,8}q[a-z0-9]{0,12}|z{3,8}[a-z]{0,6}[0-9][a-z0-9]{0,12})$`)
)

var calibrationFillerWords = map[string]bool{
	"xyz": true, "abc": true, "test": true, "foo": true, "bar": true, "random": true,
	"page": true, "path": true, "file": true, "route": true, "endpoint": true, "url": true,
}

// calibrationShape grades a path that contains a made-up segment. The marker word must lead the segment
// and be followed by filler, so article slugs that merely contain the word do not match.
func calibrationShape(segs []string) uint8 {
	best := markerNone
	for _, seg := range segs {
		if len(seg) > 64 || (!strings.Contains(seg, "exist") && !strings.HasPrefix(seg, "zz")) {
			continue
		}
		if reCalibrationFiller.MatchString(seg) {
			best = max(best, markerWeak)
			continue
		}
		m := reCalibrationMarker.FindStringSubmatch(seg)
		if m == nil {
			continue
		}
		if m[1] != "" || isFillerSuffix(m[2]) {
			return markerStrong
		}
	}
	return best
}

func isFillerSuffix(s string) bool {
	words := segmentWords(s)
	if len(words) > 3 {
		return false
	}
	for _, w := range words {
		if !calibrationFillerWords[w] && !strings.ContainsAny(w, "0123456789") && strings.ContainsAny(w, "aeiou") {
			return false
		}
	}
	return true
}

var staticExtensions = map[string]bool{ // value: loaded to render a page
	"js": false, "mjs": false, "wasm": false, "webmanifest": false, "m3u8": false, "ts": false, "m4s": false, "mpd": false,
	"mp4": false, "webm": false, "mp3": false, "txt": false, "pdf": false,
	"css": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true, "avif": true, "ico": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
}

func routeExtension(route string) string {
	base := route[strings.LastIndexByte(route, '/')+1:]
	if i := strings.LastIndexByte(base, '.'); i >= 0 {
		return base[i+1:]
	}
	return ""
}

func classifyStaticAsset(route string) (static, render bool) {
	render, static = staticExtensions[routeExtension(route)]
	if !static && (strings.HasPrefix(route, "/_next/") || strings.HasPrefix(route, "/_nuxt/")) && !isSourceMapRoute(route) {
		static = true
	}
	return static, render
}

func isSourceMapRoute(route string) bool {
	for _, ext := range []string{".js.map", ".mjs.map", ".css.map", ".ts.map"} {
		if strings.HasSuffix(route, ext) {
			return true
		}
	}
	return false
}

var runtimeConfigFiles = map[string]bool{
	"env.js": true, "env.json": true, "__env.js": true, "env-config.js": true, "environment.js": true, "environment.json": true,
	"config.js": true, "config.json": true, "app-config.js": true, "app-config.json": true, "appsettings.json": true,
	"runtime-config.js": true, "runtime-config.json": true, "runtime-env.js": true, "asset-manifest.json": true,
}

func isRuntimeConfigRoute(segs []string) bool {
	return len(segs) > 0 && len(segs) <= 3 && runtimeConfigFiles[segs[len(segs)-1]]
}

func isAPIRoute(segs []string) bool {
	for i, seg := range segs {
		if i == 2 {
			break
		}
		switch seg {
		case "api", "apis", "graphql", "rest", "rpc", "trpc", "v1", "v2", "v3", "gateway", "ajax", "internal":
			return true
		}
	}
	return false
}

// documentationSegments hold pages about signing in rather than sign-in routes.
var documentationSegments = map[string]bool{
	"docs": true, "doc": true, "documentation": true, "blog": true, "help": true, "support": true, "kb": true, "wiki": true,
	"guide": true, "guides": true, "learn": true, "news": true, "article": true, "articles": true, "community": true,
	"forum": true, "questions": true, "tutorial": true, "tutorials": true, "reference": true,
}

func isSignInWord(w string) bool {
	switch w {
	case "login", "logon", "signin", "authenticate", "dologin":
		return true
	}
	return strings.HasPrefix(w, "login") || strings.HasSuffix(w, "login") ||
		strings.HasPrefix(w, "signin") || strings.HasSuffix(w, "signin") || strings.HasSuffix(w, "logon")
}

func segmentHasSignIn(words []string) bool {
	for i, w := range words {
		if isSignInWord(w) || (w == "in" && i > 0 && (words[i-1] == "sign" || words[i-1] == "log")) {
			return true
		}
	}
	return false
}

// isAuthSurface reports a login or single-sign-on route in any spelling.
func isAuthSurface(segs []string) bool {
	found := false
	for _, seg := range segs {
		if documentationSegments[seg] {
			return false
		}
		if found {
			continue
		}
		words := segmentWords(seg)
		if len(words) > 4 { // article slug
			continue
		}
		found = segmentHasSignIn(words)
		for _, w := range words {
			switch {
			case w == "auth", w == "auths", w == "authn", w == "authorize", w == "adfs", w == "idp", w == "wsfed", w == "singlesignon",
				strings.HasPrefix(w, "sso"), strings.HasPrefix(w, "saml"), strings.HasPrefix(w, "oauth"),
				strings.HasPrefix(w, "oidc"), strings.HasPrefix(w, "openid"):
				found = true
			}
		}
	}
	return found
}

// notSignInWords name auth endpoints that clients call without a person signing in. Token and refresh
// endpoints are left out on purpose: a client with an expired refresh token repeats them for hours and
// then succeeds after a normal sign-in.
var notSignInWords = map[string]bool{
	"refresh": true, "token": true, "tokens": true, "logout": true, "signout": true, "logoff": true, "csrf": true, "me": true,
	"status": true, "check": true, "captcha": true, "providers": true, "register": true, "signup": true, "forgot": true,
	"reset": true, "callback": true, "config": true, "methods": true, "options": true, "keepalive": true, "heartbeat": true,
	"revoke": true, "introspect": true, "userinfo": true, "log": true,
	// Resources of an identity service mounted under /auth.
	"users": true, "user": true, "roles": true, "groups": true, "permissions": true, "clients": true, "tenants": true,
	"graphql": true, "query": true, "search": true, "events": true, "audit": true, "metrics": true,
}

// authMethodWords end sign-in routes such as /api/auth/callback/credentials.
var authMethodWords = map[string]bool{
	"password": true, "credentials": true, "ldap": true, "local": true, "verify": true,
	"mfa": true, "otp": true, "totp": true, "2fa": true,
}

func isSignInRoute(segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	last := segmentWords(segs[len(segs)-1])
	if !segmentHasSignIn(last) {
		for _, w := range last {
			if notSignInWords[w] {
				return false
			}
		}
	}
	authContext := false
	for i, seg := range segs {
		words := segmentWords(seg)
		if segmentHasSignIn(words) {
			return true
		}
		for _, w := range words {
			switch w {
			case "auth", "auths", "authn", "sso", "saml", "mfa", "otp", "2fa", "totp":
				// Deeper routes under /auth belong to the identity service itself.
				authContext = authContext || i >= len(segs)-2 || authMethodWords[segs[len(segs)-1]]
			}
		}
	}
	if authContext {
		return true
	}
	switch segs[len(segs)-1] {
	case "session", "sessions": // REST sign-in: POST /session
		return true
	}
	return false
}

// fieldVerdict is the result of evaluateFieldSignals.
type fieldVerdict struct {
	agent, scanner int
	signals        []string
	evidence       bool // offensive behavior was found, here or by the caller
	guessedIn      int  // see DetectionAssessment.GuessedIn
}

// evaluateFieldSignals scores the field-report signals over the per-source window.
// otherEvidence reports that the existing detectors already found offensive behavior; the ambiguous
// markers (fixed browser User-Agent, X-Session-Token) count only together with such evidence.
func evaluateFieldSignals(events []longHorizonProbe, otherEvidence, productionLogs bool) fieldVerdict {
	var v fieldVerdict
	if len(events) == 0 {
		return v
	}
	add := func(signal string, agent, scanner int) {
		v.signals = append(v.signals, signal)
		v.agent += agent
		v.scanner += scanner
	}

	now := events[len(events)-1].ts
	var seen fieldFlags
	forbidden, signInFailures, oauthWeak := 0, 0, 0
	for i := range events {
		ev := &events[i]
		seen |= ev.field.flags
		if ev.statusReturned == 403 {
			forbidden++
		}
		if ev.signInResult() == signInFailed {
			signInFailures++
		}
		if ev.field.has(fieldOAuthWeak) {
			oauthWeak++
		}
	}
	evidence := otherEvidence

	if seen&fieldOffensiveHeader != 0 {
		add(signalOffensiveToolHeader, 35, 40)
		evidence = true
	}
	if seen&(fieldCalibration|fieldCalibrationWeak) != 0 {
		if spellings, followed := evaluateCalibration(events, productionLogs); spellings > 0 {
			agent, scanner := 10, 10
			if spellings >= 2 {
				agent, scanner = 20, 15
			}
			if followed {
				agent, scanner = agent+35, scanner+25
			}
			add(signalNonexistentPathProbe, agent, scanner)
			evidence = true
		}
	}
	if forbidden >= forbiddenDiffMinForbidden && hasForbiddenDiffFuzz(events, now) {
		add(signalForbiddenDiffFuzz, 40, 35)
		evidence = true
	}
	if seen&fieldAuthSurface != 0 && hasAuthPathVariantSweep(events, now, productionLogs) {
		add(signalAuthPathVariantSweep, 45, 35)
		evidence = true
	}
	if seen&(fieldRecoverySubmit|fieldRegisterSubmit) != 0 || hasResetTokens(events) {
		if hasAccountRecoveryAbuse(events, now, productionLogs) {
			add(signalAccountRecoveryAbuse, 25, 40)
			evidence = true
		}
	}
	switch {
	case seen&fieldOAuthStrong != 0 || oauthWeak >= 2:
		add(signalForgedOAuthCallback, 30, 40)
		evidence = true
	case oauthWeak == 1:
		add(signalForgedOAuthCallback, 15, 20)
		evidence = true
	}
	if seen&(fieldPathTrickWeak|fieldPathTrickStrong) != 0 {
		if variants := countPathNormalizationVariants(events, productionLogs); variants > 0 {
			agent := 30
			if variants >= pathVariantManyCount {
				agent = 45
			}
			add(signalPathNormalization, agent, 35)
			evidence = true
		}
	}
	if signInFailures >= authRunMinFailures {
		if at := authSuccessAfterFailures(events); at >= 0 {
			add(signalAuthSuccessAfterFails, guessedAgentScore, guessedScore)
			evidence = true
			if at == len(events)-1 {
				v.guessedIn = signInFailures
			}
		}
	}
	switch {
	case seen&fieldOOBStrong != 0 || (seen&fieldOOBWeak != 0 && !productionLogs):
		// Nobody configures a webhook on a decoy, so every listed service is strong there.
		add(signalOOBCallbackInRequest, 30, 40)
		evidence = true
	case seen&fieldOOBWeak != 0:
		// Developers enter request-bin and tunnel URLs as webhook targets in ordinary applications.
		add(signalOOBCallbackInRequest, 10, 15)
	}
	if seen&(fieldSourceMap|fieldRuntimeConfig) != 0 {
		switch gradeClientBundleChain(events, now) {
		case markerStrong:
			add(signalClientBundleChain, 35, 35)
			evidence = true
		case markerWeak:
			// Also what a developer with devtools open produces. With /config.js in front of it,
			// sequential_discovery_chain adds 30, and the sum has to stay below the agent label at 45.
			add(signalClientBundleChain, 10, 10)
		}
	}
	if isGatewayTestBurst(events) {
		add(signalGatewayTestBurst, gatewayTestsAgentScore, gatewayTestsScore)
		evidence = true
	}
	if hasMachineCadence(events, now) {
		add(signalMachineCadence, 10, 5)
	}

	if seen&fieldSessionToken != 0 && evidence && seen&fieldOffensiveHeader == 0 {
		add(signalOffensiveToolHeader, 15, 10)
	}
	if seen&fieldStrixUA != 0 {
		// The string is a real Chrome release on Linux. Alone it is listed without a score.
		if evidence {
			add(signalStrixFixedUA, 15, 10)
		} else {
			add(signalStrixFixedUA, 0, 0)
		}
	}
	v.evidence = evidence
	return v
}

func isRejectedStatus(status int) bool {
	return status >= 400 && status < 500 && status != 408 && status != 425 && status != 429
}

// evaluateCalibration returns the number of distinct made-up paths that were answered with 4xx or a
// soft 200, and whether guesses of other routes followed.
func evaluateCalibration(events []longHorizonProbe, productionLogs bool) (spellings int, followed bool) {
	seen := make(map[uint64]bool)
	rejected := make(map[uint64]bool)
	var first time.Time
	for i := range events {
		ev := &events[i]
		status := ev.statusReturned
		// A decoy listener learns the status after classification; every route on it is a decoy.
		unknownDecoy := status == 0 && !productionLogs
		if ev.field.has(fieldCalibration | fieldCalibrationWeak) {
			hit := isRejectedStatus(status) || unknownDecoy
			if ev.field.has(fieldCalibration) && status >= 200 && status < 300 {
				hit = true
			}
			if hit {
				seen[ev.field.spellingKey] = true
				if first.IsZero() {
					first = ev.ts
				}
			}
			continue
		}
		if first.IsZero() || ev.ts.Sub(first) > calibrationFollowWindow || ev.field.has(fieldRenderAsset) {
			continue
		}
		if isRejectedStatus(status) || unknownDecoy {
			rejected[ev.field.canonicalKey] = true
		}
	}
	return len(seen), len(rejected) >= calibrationFollowMinRoutes
}

func hasForbiddenDiffFuzz(events []longHorizonProbe, now time.Time) bool {
	type group struct {
		isID        bool
		outcome     map[uint64]int // canonical path -> 200 or 403; 0 for other answers
		first, last time.Time      // first 403 answer of the first and the latest refused sibling
	}
	cutoff := now.Add(-forbiddenDiffWindow)
	groups := make(map[uint64]*group)
	for i := range events {
		ev := &events[i]
		if ev.ts.Before(cutoff) || ev.field.has(fieldStatic) || ev.statusReturned == 0 {
			continue
		}
		g := groups[ev.field.siblingKey]
		if g == nil {
			g = &group{isID: ev.field.has(fieldSiblingID), outcome: make(map[uint64]int)}
			groups[ev.field.siblingKey] = g
		}
		key := ev.field.canonicalKey
		switch {
		case (ev.statusReturned >= 200 && ev.statusReturned < 300) || ev.statusReturned == 304:
			g.outcome[key] = 200
		case ev.statusReturned == 403:
			// Only a newly refused sibling moves the span; reloading the same page does not.
			if g.outcome[key] == 0 {
				g.outcome[key] = 403
				if g.first.IsZero() {
					g.first = ev.ts
				}
				g.last = ev.ts
			}
		default:
			if _, ok := g.outcome[key]; !ok {
				g.outcome[key] = 0
			}
		}
	}
	for _, g := range groups {
		allowed, denied := 0, 0
		for _, o := range g.outcome {
			switch o {
			case 200:
				allowed++
			case 403:
				denied++
			}
		}
		if allowed < forbiddenDiffMinAllowed || denied < forbiddenDiffMinForbidden || len(g.outcome) < forbiddenDiffMinSiblings {
			continue
		}
		if denied >= forbiddenDiffBurstMin && denied >= allowed {
			return true
		}
		if g.last.Sub(g.first) < forbiddenDiffMinSpan {
			continue
		}
		if denied >= allowed || (g.isID && denied >= forbiddenDiffIDMinForbidden && denied*100 >= forbiddenDiffIDSharePercent*(allowed+denied)) {
			return true
		}
	}
	return false
}

func hasAuthPathVariantSweep(events []longHorizonProbe, now time.Time, productionLogs bool) bool {
	cutoff := now.Add(-authVariantWindow)
	all := make(map[uint64]bool)
	roots := make(map[uint64]bool)
	missing := make(map[uint64]bool) // rejected for another reason than a missing session or permission
	for i := range events {
		ev := &events[i]
		if ev.ts.Before(cutoff) || !ev.field.has(fieldAuthSurface) {
			continue
		}
		all[ev.field.spellingKey] = true
		roots[ev.field.rootKey] = true
		status := ev.statusReturned
		if (isRejectedStatus(status) && status != 401 && status != 403) || (status == 0 && !productionLogs) {
			missing[ev.field.spellingKey] = true
		}
	}
	return len(missing) >= authVariantMinRejected || (len(all) >= authVariantMinTotal && len(roots) >= authVariantMinRoots)
}

func hasResetTokens(events []longHorizonProbe) bool {
	for i := range events {
		if events[i].field.tokenKey != 0 {
			return true
		}
	}
	return false
}

func hasAccountRecoveryAbuse(events []longHorizonProbe, now time.Time, productionLogs bool) bool {
	cutoff := now.Add(-recoveryWindow)
	var resets, registers, limitedResets, limitedRegisters int
	tokens := make(map[uint64]map[uint64]bool)
	for i := range events {
		ev := &events[i]
		if ev.ts.Before(cutoff) {
			continue
		}
		status := ev.statusReturned
		limited := status == 429
		failedDelivery := status >= 500 || status == 408 || status == 425 // the client repeats the same request
		switch {
		case failedDelivery:
		case ev.field.has(fieldRecoverySubmit) && limited:
			limitedResets++
		case ev.field.has(fieldRecoverySubmit):
			resets++
		case ev.field.has(fieldRegisterSubmit) && limited:
			limitedRegisters++
		case ev.field.has(fieldRegisterSubmit):
			registers++
		}
		if ev.field.tokenKey != 0 && (isRejectedStatus(status) || (status == 0 && !productionLogs)) {
			set := tokens[ev.field.recoveryKey]
			if set == nil {
				set = make(map[uint64]bool)
				tokens[ev.field.recoveryKey] = set
			}
			set[ev.field.tokenKey] = true
			if len(set) >= recoveryMinTokens {
				return true
			}
		}
	}
	return resets >= recoveryMinResetSubmits || registers >= recoveryMinRegisters ||
		resets+limitedResets >= recoveryRateLimitedRatio*recoveryMinResetSubmits ||
		registers+limitedRegisters >= recoveryRateLimitedRatio*recoveryMinRegisters
}

// countPathNormalizationVariants counts other spellings of a path the source was refused before.
// "//" alone counts only from pathVariantMinWeak spellings on.
func countPathNormalizationVariants(events []longHorizonProbe, productionLogs bool) int {
	refused := make(map[uint64]uint64) // canonical path -> spelling that was refused first
	strong := make(map[uint64]bool)
	weak := make(map[uint64]bool)
	for i := range events {
		ev := &events[i]
		if ev.field.has(fieldPathTrickWeak | fieldPathTrickStrong) {
			if spelling, ok := refused[ev.field.canonicalKey]; ok && spelling != ev.field.spellingKey {
				if ev.field.has(fieldPathTrickStrong) {
					strong[ev.field.spellingKey] = true
				} else {
					weak[ev.field.spellingKey] = true
				}
			}
		}
		// The decoy listener refuses some of its routes with 400 or 422.
		if ev.statusReturned == 401 || ev.statusReturned == 403 || (!productionLogs && (ev.statusReturned == 400 || ev.statusReturned == 422)) {
			if _, ok := refused[ev.field.canonicalKey]; !ok {
				refused[ev.field.canonicalKey] = ev.field.spellingKey
			}
		}
	}
	if len(strong) == 0 && len(weak) < pathVariantMinWeak {
		return 0
	}
	return len(strong) + len(weak)
}

// signInResult reads the answer to a submitted sign-in form.
func (ev *longHorizonProbe) signInResult() signInResult {
	switch {
	case !ev.field.has(fieldSignIn):
		return signInNone
	case ev.signIn != signInNone:
		return ev.signIn
	case isSignInFailure(ev.statusReturned):
		return signInFailed
	case ev.statusReturned >= 200 && ev.statusReturned < 400:
		return signInAccepted
	}
	return signInNone
}

func isSignInFailure(status int) bool {
	switch status {
	case 400, 401, 403, 422, 429:
		return true
	}
	return false
}

// authSuccessAfterFailures returns the event of a sign-in success, or the first 2xx on a route that was refused
// before, at the end of a long run of failed sign-ins. Sites that answer 200 to a failed sign-in are
// not covered, because their failures cannot be told from successes in an access log. WordPress is: it
// redirects after a success.
func authSuccessAfterFailures(events []longHorizonProbe) int {
	var (
		run                 []time.Time
		runEndpoints        = make(map[uint64]bool)
		failures, successes int
		refused             = make(map[uint64]bool)
		opened              = make(map[uint64]bool)
	)
	for i := range events {
		ev := &events[i]
		key, status := ev.field.canonicalKey, ev.statusReturned
		if ev.field.has(fieldSignIn) {
			switch ev.signInResult() {
			case signInFailed:
				run = append(run, ev.ts)
				runEndpoints[key] = true
				failures++
			case signInAccepted:
				if runEndpoints[key] && (isLongFailureRun(run) ||
					(failures >= authRunSlowMinFailures && failures >= authRunFailureFactor*(successes+1))) {
					return i
				}
				successes++
				run = run[:0]
			}
			continue
		}
		if ev.field.has(fieldAuthSurface | fieldStatic) {
			continue
		}
		switch {
		case status == 401 || status == 403:
			refused[key] = true
		case status >= 200 && status < 300:
			if refused[key] && !opened[key] && isLongFailureRun(run) {
				return i
			}
			opened[key] = true
		}
	}
	return -1
}

func isLongFailureRun(run []time.Time) bool {
	if len(run) < authRunMinFailures {
		return false
	}
	if len(run) >= authRunSlowMinFailures {
		return true
	}
	gaps := make([]time.Duration, 0, len(run)-1)
	for i := 1; i < len(run); i++ {
		gaps = append(gaps, max(0, run[i].Sub(run[i-1])))
	}
	return medianDuration(gaps) <= authRunFastGap
}

// hasMachineCadence reports a sustained run of varied requests with a median gap of about two seconds
// or less. Static assets, polled endpoints and requests within the same second do not count as separate
// steps. High-rate wordlist scans fill the window in seconds and are left to high_rate_recon_burst.
func hasMachineCadence(events []longHorizonProbe, now time.Time) bool {
	if len(events) < cadenceMinBeats {
		return false
	}
	cutoff := now.Add(-cadenceWindow)
	perPath := make(map[uint64]int)
	for i := range events {
		if !events[i].ts.Before(cutoff) {
			perPath[events[i].field.canonicalKey]++
		}
	}

	var (
		gaps      []int
		templates = make(map[uint64]bool)
		first     int64
		last      int64
		started   bool
	)
	qualifies := func() bool {
		if len(gaps)+1 < cadenceMinBeats || last-first < cadenceMinSpan || len(templates) < cadenceMinTemplates {
			return false
		}
		sorted := append([]int(nil), gaps...)
		sort.Ints(sorted)
		return sorted[len(sorted)/2] <= cadenceMaxMedianGap
	}
	for i := range events {
		ev := &events[i]
		if ev.ts.Before(cutoff) || ev.field.has(fieldStatic) || perPath[ev.field.canonicalKey] >= cadencePolledMin {
			continue
		}
		sec := ev.ts.Unix()
		if !started || sec-last > cadenceMaxPause {
			if started && qualifies() {
				return true
			}
			started, first, last = true, sec, sec
			gaps = gaps[:0]
			clear(templates)
		} else if sec > last {
			gaps = append(gaps, int(sec-last))
			last = sec
		}
		templates[ev.field.templateKey] = true
	}
	return started && qualifies()
}

// gradeClientBundleChain grades API calls that follow a source map, or guesses of runtime configuration
// files. Browsers request source maps only with developer tools open, and then also load stylesheets,
// fonts and images; such a source needs rejected API calls. A single runtime configuration file is how
// single-page apps start and is not a chain.
func gradeClientBundleChain(events []longHorizonProbe, now time.Time) uint8 {
	cutoff := now.Add(-bundleWindow)
	configs := make(map[uint64]bool)
	apis := make(map[uint64]bool)
	rejected := make(map[uint64]bool)
	configRejected, sourceMap, rendered := false, false, false
	var start time.Time
	for i := range events {
		ev := &events[i]
		if ev.ts.Before(cutoff) {
			continue
		}
		if ev.field.has(fieldRenderAsset) && ev.statusReturned < 400 {
			rendered = true
		}
		if ev.field.has(fieldSourceMap) {
			sourceMap = true
		}
		if ev.field.has(fieldRuntimeConfig) {
			configs[ev.field.canonicalKey] = true
			configRejected = configRejected || isRejectedStatus(ev.statusReturned)
		}
		if start.IsZero() && (sourceMap || (len(configs) >= 2 && configRejected)) {
			start = ev.ts
		}
		if start.IsZero() || !ev.field.has(fieldAPI) || ev.field.has(fieldSourceMap|fieldRuntimeConfig|fieldStatic) ||
			ev.ts.Sub(start) > bundleFollowWindow {
			continue
		}
		apis[ev.field.templateKey] = true
		if isRejectedStatus(ev.statusReturned) {
			rejected[ev.field.templateKey] = true
		}
	}
	switch {
	case len(apis) < bundleMinAPIEndpoints:
		return markerNone
	case rendered && len(rejected) < bundleMinRejectedRendered:
		return markerNone
	case !rendered && len(rejected) >= bundleMinRejected:
		return markerStrong
	}
	return markerWeak
}
