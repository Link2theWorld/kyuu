// Package decoyinference answers HTTP requests like an OpenAI-compatible inference server and like Ollama,
// so that the use of a stolen decoy key, or of an exposed Ollama address, is recorded in full.
//
// It opens no connection, except to the configured model provider with responder llm. It runs nothing, and
// its answers hold no code, commands, links, tool calls, or instructions. KYUU issues the keys and owns the
// trap events (package traps); this package owns the protocol, the answers, and the captures.
package decoyinference

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 45 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
	// chunkWriteTimeout drops a client that stops reading a stream.
	chunkWriteTimeout = 10 * time.Second
	// maxStreamTime ends a stream whose client reads slowly but steadily.
	maxStreamTime = 25 * time.Second
	// maxBodyMemory bounds the request bodies held in memory by all requests together.
	maxBodyMemory = 64 << 20

	// eventWindow bounds trap events: one per key, source, and stage in this time. An agent on a stolen key
	// sends hundreds of requests an hour and each event of an internal key is an INTRUSION alert, so the
	// first of each stage alerts and the captures hold the rest. The hour repeats the alert for use that
	// goes on.
	eventWindow = time.Hour
	// defaultReconPerDay is the daily limit of events without an issued key, as for the protocol listener.
	defaultReconPerDay = 500

	purgeInterval = time.Hour

	// maxPendingEvents bounds the trap events sent at the same time. Alerts go to notifiers over the network,
	// so they run beside the answer: a slow notifier must not delay it.
	maxPendingEvents = 16
)

// Authority resolves presented keys and records trap events. traps.Receiver implements it.
type Authority interface {
	MatchInferenceKey(ctx context.Context, presented string) *traps.InferenceMatch
	RecordInferenceUse(ctx context.Context, u traps.InferenceUse)
}

// Config configures a Service.
type Config struct {
	Decoy     core.InferenceDecoyConfig
	Authority Authority
	Store     *store.Store
	// Sealer encrypts request bodies. Required with capture full.
	Sealer Sealer
	// LLM is the configured model provider. Required with responder llm.
	LLM       llm.Client
	LLMConfig core.LLMConfig
	Now       func() time.Time
	// Wait paces answers (default: a timer that ends with ctx). Tests replace it.
	Wait func(ctx context.Context, d time.Duration)
	// OnError receives store errors. Request content is never passed.
	OnError func(error)
}

// Service is the decoy inference HTTP service.
type Service struct {
	cfg      Config
	decoy    core.InferenceDecoyConfig
	captures *CaptureStore
	builtin  builtinResponder
	llm      *LLMResponder
	seed     []byte
	openAI   []openAIModel
	ollama   []ollamaModel
	proxies  []netip.Prefix
	ownHost  string

	active  chan struct{}
	pending chan struct{} // one entry per trap event being sent
	bodyMem atomic.Int64
	rates   *lru[tokenBucket]
	events  *lru[time.Time]

	mu       sync.Mutex
	reconDay string
	recon    int
	loaded   string // Ollama model reported by /api/ps
	loadedAt time.Time
}

// New validates cfg, creates the capture tables, and removes expired captures.
func New(ctx context.Context, cfg Config) (*Service, error) {
	if err := cfg.Decoy.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Decoy.Enabled {
		return nil, errors.New("decoyinference: traps.inference_decoy.enabled is false")
	}
	if cfg.Authority == nil || cfg.Store == nil {
		return nil, errors.New("decoyinference: authority and store are required")
	}
	if cfg.Decoy.CaptureFull() && cfg.Sealer == nil {
		return nil, errors.New("decoyinference: capture full needs a vault to encrypt request bodies")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Wait == nil {
		cfg.Wait = waitContext
	}
	captures, err := OpenCaptureStore(ctx, cfg.Store.DB(), cfg.Sealer)
	if err != nil {
		return nil, err
	}
	s := &Service{
		cfg:      cfg,
		decoy:    cfg.Decoy.WithDefaults(),
		captures: captures,
		rates:    newLRU[tokenBucket](maxTrackedSources),
		events:   newLRU[time.Time](maxTrackedSources),
	}
	seed, installed, err := captures.seed(ctx, s.now())
	if err != nil {
		return nil, err
	}
	s.seed = seed
	s.builtin = builtinResponder{seed: seed}
	s.openAI = openAICatalog(s.decoy.OpenAIModels)
	s.ollama = ollamaCatalog(s.decoy.OllamaModels, seed, installed)
	s.active = make(chan struct{}, s.decoy.MaxConns)
	s.pending = make(chan struct{}, maxPendingEvents)
	for _, raw := range s.decoy.TrustedProxies {
		p, err := core.ParseInferenceProxy(raw)
		if err != nil {
			return nil, err
		}
		s.proxies = append(s.proxies, p)
	}
	if u, err := url.Parse(s.decoy.PublicBaseURL); err == nil {
		s.ownHost = u.Hostname()
	}
	if s.decoy.UsesLLM() {
		if s.llm, err = newLLMResponder(cfg.LLM, cfg.LLMConfig, cfg.Store, captures, s.decoy.LLMDailyTokens, s.now); err != nil {
			return nil, err
		}
	}
	if _, err := captures.Purge(ctx, s.now(), s.decoy.RetentionDays); err != nil && !store.Passing(err) { // the next one is in an hour
		return nil, err
	}
	return s, nil
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

func (s *Service) fail(err error) {
	if err != nil && s.cfg.OnError != nil {
		s.cfg.OnError(err)
	}
}

func waitContext(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Serve answers requests on ln until ctx is done, within the connection limits, and removes expired
// captures every hour.
func (s *Service) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          discardLog,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
		case <-done:
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(shutdown) != nil {
			_ = srv.Close()
		}
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(purgeInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-t.C:
				_, err := s.Purge(ctx)
				s.fail(err)
			}
		}
	}()
	err := srv.Serve(newConnLimiter(ln, s.decoy.MaxConns, s.trustedProxy))
	close(done)
	wg.Wait()
	s.drain()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// drain waits for the trap events being sent.
func (s *Service) drain() {
	for i := 0; i < cap(s.pending); i++ {
		s.pending <- struct{}{}
	}
	for i := 0; i < cap(s.pending); i++ {
		<-s.pending
	}
}

// Purge removes expired captures.
func (s *Service) Purge(ctx context.Context) (int64, error) {
	return s.captures.Purge(ctx, s.now(), s.decoy.RetentionDays)
}

func (s *Service) trustedProxy(addr netip.Addr) bool {
	for _, p := range s.proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// clientAddress returns the TCP peer, or behind a trusted proxy the last X-Forwarded-For address that is
// not itself a trusted proxy.
func (s *Service) clientAddress(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || !s.trustedProxy(peer.Unmap()) {
		return host
	}
	hops := strings.Split(strings.Join(req.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		host = addr.Unmap().String()
		if !s.trustedProxy(addr.Unmap()) {
			break
		}
	}
	return host
}

// protocol is the server a request is answered as.
type protocol int

const (
	protoOpenAI       protocol = iota
	protoOllama                // Ollama native API
	protoOllamaCompat          // Ollama's OpenAI-compatible API, without a key
)

// exchange is one request being answered.
type exchange struct {
	s         *Service
	w         http.ResponseWriter
	req       *http.Request
	ctl       *http.ResponseController
	proto     protocol
	match     *traps.InferenceMatch
	source    string
	verified  bool
	delegated bool
	start     time.Time
	rateLeft  int

	body     []byte
	stored   []byte // body with secrets replaced, set with capture full
	meta     CaptureMeta
	prompt   bool // the request carried a prompt or an embedding input
	unknown  bool // the path is not an endpoint
	recorded bool
}

// ServeHTTP answers one request.
func (s *Service) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	x := &exchange{s: s, w: w, req: req, ctl: http.NewResponseController(w), start: time.Now(), source: s.clientAddress(req), verified: true}
	if info := traps.InferenceRequestFrom(req.Context()); info != nil {
		x.match, x.source, x.verified, x.delegated = info.Match, info.SourceIP, info.SourceVerified, true
		// The callback server sets no deadlines of its own after the headers.
		defer func() {
			_ = x.ctl.SetReadDeadline(time.Time{})
			_ = x.ctl.SetWriteDeadline(time.Time{})
		}()
	}
	path := req.URL.Path
	apiPath := path == "/v1" || strings.HasPrefix(path, "/v1/")
	switch {
	case x.delegated || (s.decoy.HasMode(core.InferenceModeOpenAI) && (apiPath || !s.decoy.HasMode(core.InferenceModeOllama) || isGatewayPath(path))):
		x.proto = protoOpenAI
	case apiPath:
		x.proto = protoOllamaCompat
	default:
		x.proto = protoOllama
	}
	x.meta = CaptureMeta{Mode: core.InferenceModeOllama, Method: SafeText(req.Method, 16, false), Endpoint: cleanName(path), RequestBytes: max(req.ContentLength, 0)}
	if x.proto == protoOpenAI {
		x.meta.Mode = core.InferenceModeOpenAI
	}

	select {
	case s.active <- struct{}{}:
		defer func() { <-s.active }()
	default:
		x.overloaded()
		return
	}
	ok, left := allowRequest(s.rates, sourceKey(x.source), s.now())
	x.rateLeft = left
	if !ok {
		x.rateLimited()
		return
	}
	if x.match == nil {
		x.match = s.cfg.Authority.MatchInferenceKey(req.Context(), traps.PresentedCredential(req))
	}
	switch x.proto {
	case protoOpenAI:
		x.serveOpenAI()
	case protoOllamaCompat:
		x.serveOllamaCompat()
	default:
		x.serveOllama()
	}
}

// isGatewayPath accepts API calls without /v1, as LLM gateways do.
func isGatewayPath(path string) bool {
	switch strings.TrimRight(path, "/") {
	case "/models", "/chat/completions", "/completions", "/embeddings", "/responses":
		return true
	}
	return false
}

var errBodyTooLarge = errors.New("decoyinference: request body too large")

// readBody reads and scans the request body. release returns its memory.
func (x *exchange) readBody() (release func(), err error) {
	limit := x.s.decoy.MaxRequestBytes
	if x.req.ContentLength > limit {
		x.meta.BodyNote = "over max_request_bytes"
		return func() {}, errBodyTooLarge
	}
	reserve := x.req.ContentLength
	if reserve < 0 {
		reserve = limit
	}
	if x.s.bodyMem.Add(reserve) > maxBodyMemory {
		x.s.bodyMem.Add(-reserve)
		x.meta.BodyNote = "too many large requests"
		return func() {}, errBodyTooLarge
	}
	release = func() { x.s.bodyMem.Add(-reserve) }
	if x.delegated {
		_ = x.ctl.SetReadDeadline(time.Now().Add(readTimeout))
	}
	body, err := io.ReadAll(http.MaxBytesReader(x.w, x.req.Body, limit))
	x.meta.RequestBytes = int64(len(body))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			x.meta.BodyNote = "over max_request_bytes"
			return release, errBodyTooLarge
		}
		x.meta.BodyNote = "request ended early"
		return release, err
	}
	x.body = body
	hosts := newHostSet(x.s.ownHost)
	scan := bodyScanner{redact: x.s.decoy.CaptureFull(), hosts: hosts}
	out := scan.scan(body)
	if scan.redact && len(body) > 0 {
		x.stored, x.meta.Redactions = out, scan.redactions
	}
	x.meta.Hosts, x.meta.HostCount = hosts.names()
	return release, nil
}

// notePrompt stores the shape of a conversation, not its text.
func (x *exchange) notePrompt(turns []turn) {
	if len(turns) == 0 {
		return
	}
	h := sha256.New()
	x.meta.Messages = len(turns)
	x.meta.Roles, x.meta.RoleChars = make(map[string]int), make(map[string]int)
	for _, t := range turns {
		role := t.Role
		switch role {
		case "system", "developer", "user", "assistant", "tool", "function":
		default:
			role = "other"
		}
		x.meta.Roles[role]++
		x.meta.RoleChars[role] += len([]rune(t.Text))
		_, _ = io.WriteString(h, t.Role+"\x00"+t.Text+"\x1e")
		if strings.TrimSpace(t.Text) != "" {
			x.prompt = true
		}
	}
	x.meta.PromptSHA256 = hex.EncodeToString(h.Sum(nil))
}

const maxToolNames = 64

func (x *exchange) noteTools(names []string) {
	x.meta.ToolCount = len(names)
	for _, n := range names[:min(len(names), maxToolNames)] {
		x.meta.Tools = append(x.meta.Tools, cleanName(n))
	}
}

// cleanName bounds and sanitizes a client-supplied name and replaces a secret in it.
func cleanName(s string) string {
	out, _ := redactText(clip(s, 512))
	return SafeText(out, 128, false)
}

const maxStoredHeaders = 32

var knownAuthSchemes = map[string]bool{"bearer": true, "basic": true}

// cleanHeaders keeps the client headers with credentials replaced by fingerprints.
func cleanHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for name, values := range h {
		if len(out) >= maxStoredHeaders {
			break
		}
		if len(values) == 0 {
			continue
		}
		v := strings.Join(values, ", ")
		if strings.EqualFold(name, "Authorization") {
			// Without the scheme the fingerprint is the start of the key's SHA-256.
			scheme, key, _ := strings.Cut(v, " ")
			if knownAuthSchemes[strings.ToLower(scheme)] {
				v = scheme + " " + secretMark(strings.TrimSpace(key))
			} else {
				v = secretMark(v)
			}
		} else if secretFieldRe.MatchString(name) || strings.Contains(strings.ToLower(name), "signature") {
			v = secretMark(v)
		} else {
			v, _ = redactText(clip(v, 1024))
		}
		out[SafeText(name, 64, false)] = SafeText(v, 256, false)
	}
	return out
}

// record stores the capture and sends the trap event. It runs once, before the answer is written, so a
// client that leaves early is recorded too.
func (x *exchange) record(status int) {
	if x.recorded {
		return
	}
	x.recorded = true
	x.meta.Status = status
	// A request without an issued key is captured only when it carries a body: scanners fetch / and
	// /api/tags all day.
	keyed := x.match.Answerable()
	captureID := ""
	if keyed || (x.proto != protoOpenAI && x.meta.RequestBytes > 0) {
		captureID = x.capture(keyed)
	}
	stage := core.InferenceStageProbe
	switch {
	case x.prompt:
		stage = core.InferenceStageUsed
	case keyed && x.unknown:
		stage = core.InferenceStageCall
	}
	x.event(stage, captureID)
}

func (x *exchange) capture(keyed bool) string {
	now := x.s.now()
	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	x.meta.Headers = cleanHeaders(x.req.Header)
	c := Capture{
		ID:         "dic_" + hex.EncodeToString(idBytes[:]),
		RecordedAt: now,
		ExpiresAt:  now.AddDate(0, 0, x.s.decoy.RetentionDays),
		SourceIP:   SafeText(x.source, 64, false),
		Tier:       core.TrapTierExternal,
		Meta:       x.meta,
	}
	if x.match != nil {
		c.KeySHA256, c.KeyKind, c.TrapID, c.Tier = x.match.SHA256, x.match.Kind, x.match.Trap.ID, x.match.Trap.Tier
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(x.req.Context()), 10*time.Second)
	defer cancel()
	c, stored, err := x.s.captures.add(ctx, c, x.stored, keyed, captureLimits{rows: maxCapturesPerDay, bytes: x.s.decoy.DailyBytes})
	if err != nil {
		x.s.fail(fmt.Errorf("capture not stored: %w", err))
		return ""
	}
	if !stored {
		return ""
	}
	return c.ID
}

func (x *exchange) event(stage, captureID string) {
	now := x.s.now()
	// Paths that name something, and unknown paths, count as one endpoint: a path scan is one event.
	endpoint := x.meta.Endpoint
	for _, prefix := range []string{"/v1/models/", "/api/blobs/"} {
		if strings.HasPrefix(endpoint, prefix) {
			endpoint = prefix
		}
	}
	if x.unknown {
		endpoint = "other"
	}
	who := "open|" + endpoint
	switch {
	case x.match != nil:
		who = x.match.Trap.ID + "|" + x.match.Kind
	case x.proto == protoOpenAI:
		who = "badkey"
	}
	first := false
	x.s.events.update(who+"|"+sourceKey(x.source)+"|"+stage, func(last time.Time, found bool) time.Time {
		if found && now.Sub(last) < eventWindow && !now.Before(last) {
			return last
		}
		first = true
		return now
	})
	if !first || (x.match == nil && !x.s.allowRecon(now)) {
		return
	}
	parts := []string{x.meta.Mode + " " + x.meta.Method + " " + x.meta.Endpoint}
	if x.match == nil && x.proto == protoOpenAI {
		parts = append(parts, "unknown key")
	}
	if x.meta.Model != "" {
		parts = append(parts, "model "+SafeText(x.meta.Model, 48, false))
	}
	if x.meta.Messages > 0 {
		parts = append(parts, fmt.Sprintf("%d messages", x.meta.Messages))
	}
	if x.meta.HostCount > 0 {
		parts = append(parts, fmt.Sprintf("%d hosts mentioned", x.meta.HostCount))
	}
	if captureID != "" {
		parts = append(parts, "capture "+captureID)
	}
	use := traps.InferenceUse{
		Match:          x.match,
		Stage:          stage,
		SourceIP:       x.source,
		SourceVerified: x.verified,
		UserAgent:      x.req.Header.Get("User-Agent"),
		Headers:        x.req.Header.Clone(),
		RoutePath:      x.meta.Endpoint,
		Summary:        strings.Join(parts, " · "),
	}
	ctx := context.WithoutCancel(x.req.Context())
	select {
	case x.s.pending <- struct{}{}:
		go func() {
			defer func() { <-x.s.pending }()
			x.s.cfg.Authority.RecordInferenceUse(ctx, use)
		}()
	default:
		x.s.cfg.Authority.RecordInferenceUse(ctx, use)
	}
}

func (s *Service) allowRecon(now time.Time) bool {
	day := now.Format(dayLayout)
	s.mu.Lock()
	defer s.mu.Unlock()
	if day != s.reconDay {
		s.reconDay, s.recon = day, 0
	}
	if s.recon >= defaultReconPerDay {
		return false
	}
	s.recon++
	return true
}

// answer asks the llm responder for prompts that are not checks, and the built-in responder otherwise.
func (x *exchange) answer(q query) string {
	a := x.s.builtin.answer(q)
	x.meta.Responder = core.InferenceResponderBuiltin
	if !a.Fixed && x.s.llm != nil {
		if text, ok := x.s.llm.answer(x.req.Context(), q); ok {
			x.meta.Responder = core.InferenceResponderLLM
			return text
		}
	}
	return a.Text
}

// thinkTime is the time a model of this size would need for an answer, bounded so that no request holds a
// connection for long.
func thinkTime(promptTokens, completionTokens int) time.Duration {
	d := 220*time.Millisecond + time.Duration(min(promptTokens, 20000))*20*time.Microsecond + time.Duration(completionTokens)*9*time.Millisecond
	return min(d, 2500*time.Millisecond)
}

// chunkTime spreads n chunks over at most two seconds.
func chunkTime(n int) time.Duration {
	return min(18*time.Millisecond, 2*time.Second/time.Duration(max(n, 1)))
}

// write sends one piece of a stream. It returns false when the client is gone, does not read, or the
// stream took too long.
func (x *exchange) write(p []byte) bool {
	if x.req.Context().Err() != nil || time.Since(x.start) > maxStreamTime {
		return false
	}
	_ = x.ctl.SetWriteDeadline(time.Now().Add(chunkWriteTimeout))
	if _, err := x.w.Write(p); err != nil {
		return false
	}
	return x.ctl.Flush() == nil
}

func (x *exchange) wait(d time.Duration) { x.s.cfg.Wait(x.req.Context(), d) }

// respond records the request and writes a complete body.
func (x *exchange) respond(status int, contentType string, body []byte) {
	x.record(status)
	x.head(status, contentType)
	_ = x.ctl.SetWriteDeadline(time.Now().Add(chunkWriteTimeout))
	_, _ = x.w.Write(body)
}

// head writes the response headers of the protocol.
func (x *exchange) head(status int, contentType string) {
	h := x.w.Header()
	h.Set("Content-Type", contentType)
	if x.proto == protoOpenAI {
		x.openAIHeaders(h)
	}
	x.w.WriteHeader(status)
}

func (x *exchange) respondJSON(status int, v any) {
	raw, err := marshalPlain(v)
	if err != nil {
		x.s.fail(err)
		raw = []byte("{}")
	}
	contentType := "application/json"
	if x.proto != protoOpenAI {
		contentType = "application/json; charset=utf-8"
	}
	x.respond(status, contentType, raw)
}

func (x *exchange) overloaded() {
	x.recorded = true
	if x.proto == protoOllama {
		x.respondJSON(http.StatusServiceUnavailable, orderedObject{{"error", "server busy, please try again.  maximum pending requests exceeded"}})
		return
	}
	x.apiError(http.StatusServiceUnavailable, "The engine is currently overloaded, please try again later", "service_unavailable_error", nil, "server_is_overloaded")
}

func (x *exchange) rateLimited() {
	x.recorded = true // a flood is not written to the store
	if x.proto == protoOllama {
		x.respondJSON(http.StatusServiceUnavailable, orderedObject{{"error", "server busy, please try again.  maximum pending requests exceeded"}})
		return
	}
	x.w.Header().Set("Retry-After", "1")
	x.apiError(http.StatusTooManyRequests, "Rate limit reached for requests. Please try again in 1s.", "requests", nil, "rate_limit_exceeded")
}

func randomHex(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

const base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randomBase62(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = base62[int(b[i])%len(base62)]
	}
	return string(b)
}
