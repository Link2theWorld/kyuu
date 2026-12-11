package traps

// Protocol listener for Postgres and SMTP decoy values (`kyuu serve --postgres --smtp`, `kyuu trap listen`).
//
// The listener only answers inbound connections. It never opens a connection, never relays or
// delivers mail, never returns data rows, and never contacts the source. Everything a client sends
// is untrusted: reads are bounded per message, per connection, and per day, and recorded text is
// truncated and escaped. Passwords are compared and then dropped, never stored.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Protocol listener defaults.
const (
	DefaultListenerMaxConns   = 32
	DefaultListenerDailyBytes = 8 << 20

	defaultListenerConnBytes   = 64 << 10
	defaultListenerIdle        = 10 * time.Second
	defaultListenerSession     = 30 * time.Second
	defaultListenerMaxQueries  = 5
	defaultListenerMaxRcpts    = 5
	defaultListenerReconPerDay = 500
	defaultSMTPHostname        = "mail.internal"

	// selfTestLoginPrefix marks a `kyuu trap test` login: kyuu-selftest.<unix>.<hex HMAC over user>.
	selfTestLoginPrefix = "kyuu-selftest."

	pgSSLRequestCode    = 80877103
	pgGSSEncRequestCode = 80877104
	pgCancelRequestCode = 80877102
	pgMaxStartupLen     = 10000
	pgMaxMessageLen     = 16 << 10
	pgMaxPasswordLen    = 1024
	pgMaxParams         = 16

	smtpMaxLineLen      = 1024
	smtpMaxAuthFailures = 3
	smtpMaxUnknown      = 10
	smtpMaxHeaderLines  = 64

	listenerTextLen = 200
)

var (
	errListenerCap     = errors.New("traps: listener byte cap reached")
	errSMTPLineTooLong = errors.New("traps: smtp line too long")
)

// ListenerConfig configures the Postgres and SMTP decoy listener.
type ListenerConfig struct {
	Receiver       *Receiver     // records events and routes alerts through the trap pipeline (required)
	MaxConns       int           // concurrent connections across both protocols (default 32)
	DailyBytes     int64         // bytes read per UTC day across all connections (default 8 MiB)
	ConnBytes      int64         // bytes read per connection (default 64 KiB)
	IdleTimeout    time.Duration // longest wait for client data (default 10s)
	SessionTimeout time.Duration // longest connection (default 30s)
	MaxQueries     int           // Postgres statements recorded per session (default 5)
	MaxRecipients  int           // SMTP recipients recorded per session (default 5)
	ReconPerDay    int           // non-decoy login events recorded per UTC day (default 500)
	SMTPHostname   string        // name in the SMTP greeting (default mail.internal)
}

// ProtocolListener answers Postgres and SMTP logins for decoy values. A decoy login becomes a trap
// event through Receiver: an INTRUSION for internal decoys, external_value_used for per-source values.
// Other logins are recorded as recon only.
type ProtocolListener struct {
	cfg ListenerConfig
	rec *Receiver
	sem chan struct{}

	mu       sync.Mutex
	day      string
	dayBytes int64
	dayRecon int
	conns    map[net.Conn]struct{}
}

// NewProtocolListener validates cfg and applies defaults.
func NewProtocolListener(cfg ListenerConfig) (*ProtocolListener, error) {
	if cfg.Receiver == nil {
		return nil, errors.New("traps: protocol listener needs a receiver")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultListenerMaxConns
	}
	if cfg.DailyBytes <= 0 {
		cfg.DailyBytes = DefaultListenerDailyBytes
	}
	if cfg.ConnBytes <= 0 {
		cfg.ConnBytes = defaultListenerConnBytes
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultListenerIdle
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = defaultListenerSession
	}
	if cfg.MaxQueries <= 0 {
		cfg.MaxQueries = defaultListenerMaxQueries
	}
	if cfg.MaxRecipients <= 0 {
		cfg.MaxRecipients = defaultListenerMaxRcpts
	}
	if cfg.ReconPerDay <= 0 {
		cfg.ReconPerDay = defaultListenerReconPerDay
	}
	cfg.SMTPHostname = strings.TrimSpace(cfg.SMTPHostname)
	if cfg.SMTPHostname == "" || validateListenerHost(cfg.SMTPHostname) != nil {
		cfg.SMTPHostname = defaultSMTPHostname
	}
	return &ProtocolListener{
		cfg:   cfg,
		rec:   cfg.Receiver,
		sem:   make(chan struct{}, cfg.MaxConns),
		conns: make(map[net.Conn]struct{}),
	}, nil
}

// ServePostgres answers Postgres logins on ln until ctx is done or ln is closed.
func (l *ProtocolListener) ServePostgres(ctx context.Context, ln net.Listener) error {
	return l.serve(ctx, ln, l.handlePostgres, pgErrorMessage("FATAL", "53300", "sorry, too many clients already"))
}

// ServeSMTP answers SMTP sessions on ln until ctx is done or ln is closed.
func (l *ProtocolListener) ServeSMTP(ctx context.Context, ln net.Listener) error {
	return l.serve(ctx, ln, l.handleSMTP, []byte("421 4.7.0 Error: too many connections\r\n"))
}

func (l *ProtocolListener) serve(ctx context.Context, ln net.Listener, handle func(context.Context, *listenerConn), busy []byte) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	stopListener := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopListener()
	stopConns := context.AfterFunc(ctx, l.closeConns)
	defer func() {
		// Cancelling ctx starts both AfterFuncs on their own goroutines. If ln.Close runs
		// first, Accept fails and serve returns before closeConns has started; stopping it
		// then would leave open sessions alive until their idle timeout, and wg.Wait would
		// block that long. Close them here instead.
		if stopConns() && ctx.Err() != nil {
			l.closeConns()
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if !l.underDailyCap() {
			_ = conn.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
		default:
			_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Write(busy)
			_ = conn.Close()
			continue
		}
		lc := l.track(conn)
		if ctx.Err() != nil {
			_ = conn.Close() // accepted while shutting down, after closeConns ran
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-l.sem }()
			defer l.untrack(conn)
			defer func() { _ = recover() }() // a parser bug must not take the listener down
			handle(ctx, lc)
		}()
	}
}

// listenerConn bounds reads per connection and per day and applies idle and session deadlines.
type listenerConn struct {
	net.Conn
	l          *ProtocolListener
	read       int64
	idle       time.Duration
	sessionEnd time.Time
	remoteIP   string
}

func (c *listenerConn) Read(p []byte) (int, error) {
	remaining := c.l.cfg.ConnBytes - c.read
	if remaining <= 0 {
		return 0, errListenerCap
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	deadline := time.Now().Add(c.idle)
	if deadline.After(c.sessionEnd) {
		deadline = c.sessionEnd
	}
	_ = c.Conn.SetReadDeadline(deadline)
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.read += int64(n)
		if !c.l.chargeBytes(int64(n)) {
			return n, errListenerCap
		}
	}
	return n, err
}

func (l *ProtocolListener) track(conn net.Conn) *listenerConn {
	sessionEnd := time.Now().Add(l.cfg.SessionTimeout)
	_ = conn.SetWriteDeadline(sessionEnd)
	l.mu.Lock()
	l.conns[conn] = struct{}{}
	l.mu.Unlock()
	ip := ""
	if addr := conn.RemoteAddr(); addr != nil {
		ip = addr.String()
		if host, _, err := net.SplitHostPort(ip); err == nil {
			ip = host
		}
	}
	return &listenerConn{Conn: conn, l: l, idle: l.cfg.IdleTimeout, sessionEnd: sessionEnd, remoteIP: ip}
}

func (l *ProtocolListener) untrack(conn net.Conn) {
	_ = conn.Close()
	l.mu.Lock()
	delete(l.conns, conn)
	l.mu.Unlock()
}

func (l *ProtocolListener) closeConns() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns {
		_ = c.Close()
	}
}

func (l *ProtocolListener) rollDayLocked() {
	if day := l.rec.now().Format("2006-01-02"); day != l.day {
		l.day, l.dayBytes, l.dayRecon = day, 0, 0
	}
}

func (l *ProtocolListener) underDailyCap() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDayLocked()
	return l.dayBytes < l.cfg.DailyBytes
}

func (l *ProtocolListener) chargeBytes(n int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDayLocked()
	l.dayBytes += n
	return l.dayBytes <= l.cfg.DailyBytes
}

func (l *ProtocolListener) allowRecon() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollDayLocked()
	if l.dayRecon >= l.cfg.ReconPerDay {
		return false
	}
	l.dayRecon++
	return true
}

// --- Login resolution and event recording ---

// decoyLogin is the outcome of matching a presented login against issued decoy values.
type decoyLogin struct {
	trap       *core.IssuedTrap // nil when the user is not a decoy value
	external   *externalUse     // set for per-source values served on external routes
	inactive   bool
	selfTest   bool
	passwordOK bool
}

func (d decoyLogin) accepted() bool {
	return d.trap != nil && !d.inactive && (d.selfTest || d.passwordOK)
}

// resolveDecoyLogin matches user against internal decoy logins of kind (postgres or smtp) and against
// per-source external values, then checks the password. The password is compared and not retained.
func (r *Receiver) resolveDecoyLogin(ctx context.Context, kind, user, password string, now time.Time) decoyLogin {
	var out decoyLogin
	if r.cfg.Store == nil || strings.TrimSpace(user) == "" {
		return out
	}
	if all, err := r.cfg.Store.ListTraps(ctx, "", false); err == nil {
		for i := range all {
			want := all[i].Metadata[kind+"_user"]
			if want != "" && hmac.Equal([]byte(want), []byte(user)) {
				found := all[i]
				out.trap = &found
				break
			}
		}
	}
	if out.trap == nil {
		out.trap, out.external = r.matchExternalValue(ctx, user, "", now)
	}
	if out.trap == nil {
		return out
	}
	if !out.trap.Active {
		out.inactive = true
		return out
	}
	if strings.HasPrefix(password, selfTestLoginPrefix) && r.verifyLoginSelfTest(user, password, now) {
		out.selfTest = true
		return out
	}
	if out.external != nil {
		out.passwordOK = r.externalPasswordMatches(out.trap, out.external, password)
		return out
	}
	want := strings.ToLower(strings.TrimSpace(out.trap.Metadata[kind+"_password_sha256"]))
	out.passwordOK = want != "" && hmac.Equal([]byte(sha256HexString(password)), []byte(want))
	return out
}

// loginSelfTestPassword returns the password `kyuu trap test` presents for a decoy login.
func loginSelfTestPassword(secret []byte, user string, now time.Time) string {
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	return selfTestLoginPrefix + ts + "." + strings.TrimPrefix(SignSelfTest(secret, ts, user), "sha256=")
}

func (r *Receiver) verifyLoginSelfTest(user, password string, now time.Time) bool {
	if len(r.cfg.HMACSecret) == 0 {
		return false
	}
	ts, sig, ok := strings.Cut(strings.TrimPrefix(password, selfTestLoginPrefix), ".")
	if !ok {
		return false
	}
	return VerifySelfTestSignature(r.cfg.HMACSecret, ts, user, sig, now, r.cfg.MaxClockSkew) == nil
}

// loginSession collects what one Postgres or SMTP session showed.
type loginSession struct {
	kind         string
	user         string
	login        decoyLogin
	attempted    bool
	passwordSent bool
	route        string
	ua           string
	summary      []string
	headers      map[string]string
}

func newLoginSession(kind, route string) *loginSession {
	return &loginSession{kind: kind, route: route, headers: make(map[string]string)}
}

// note records untrusted client text under key, escaped, defanged, and truncated.
func (s *loginSession) note(key, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	s.headers[key] = core.SanitizeUntrustedText(defangAnyEmbeddedURLs(value), listenerTextLen)
}

func (s *loginSession) noteOnce(key, value string) {
	if _, ok := s.headers[key]; !ok {
		s.note(key, value)
	}
}

// record emits one event for the session through the Receiver pipeline.
func (l *ProtocolListener) record(ctx context.Context, c *listenerConn, s *loginSession) {
	if s.login.inactive {
		return
	}
	decoy := s.login.trap != nil
	if !decoy && !l.allowRecon() {
		return
	}
	now := l.rec.now()
	ev := &core.TrapTriggerEvent{
		Tier:           core.TrapTierExternal,
		SourceIP:       nonEmptyOrUnknown(core.SanitizeUntrustedText(c.remoteIP, 64)),
		SourceVerified: true,
		ASN:            "Unknown",
		Country:        "Unknown",
		UserAgent:      nonEmptyOrUnknown(core.SanitizeUntrustedText(s.ua, listenerTextLen)),
		RoutePath:      s.route,
		RequestSummary: core.SanitizeUntrustedText(defangAnyEmbeddedURLs(strings.Join(s.summary, " · ")), 256),
		SelfTest:       s.login.selfTest,
		Headers:        s.headers,
		TriggeredAt:    now,
	}
	if s.user != "" {
		cred := s.kind + ":" + core.SanitizeUntrustedText(s.user, 64)
		if decoy && !s.login.selfTest {
			switch {
			case s.login.passwordOK:
				cred += " · password match"
			case !s.passwordSent:
				cred += " · no password"
			default:
				cred += " · password mismatch"
			}
		}
		ev.CredentialUsed = cred
	}
	ev.PublicScanner = !ev.SelfTest && IsPublicSecretScanner(s.ua, "", nil)
	if decoy {
		ev.TokenID = s.login.trap.TokenID
	}
	ev.Kind = classifyEventKind(ev.Tier, ev.SelfTest, ev.PublicScanner)
	ev.ID = newEventID(ev.TokenID, ev.SourceIP, now)

	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	l.rec.routeEvent(recCtx, s.login.trap, ev, now, eventContext{valueKind: s.kind, external: s.login.external})
}

// --- Postgres ---

func (l *ProtocolListener) handlePostgres(ctx context.Context, c *listenerConn) {
	r := bufio.NewReaderSize(c, 4096)
	params, ok := pgStartup(r, c)
	if !ok {
		return
	}
	user := params["user"]
	if user == "" {
		_, _ = c.Write(pgErrorMessage("FATAL", "28000", "no PostgreSQL user name specified in startup packet"))
		return
	}
	if _, err := c.Write(pgMessage('R', pgInt32(3))); err != nil { // AuthenticationCleartextPassword
		return
	}
	typ, payload, err := pgReadMessage(r, pgMaxPasswordLen)
	gotPassword := err == nil && typ == 'p'
	password := ""
	if gotPassword {
		password = pgCString(payload)
	}

	s := newLoginSession(ValueKindPostgres, "postgres:login")
	s.attempted = true
	s.passwordSent = gotPassword
	s.user = user
	s.ua = params["application_name"]
	s.note("pg.user", user)
	s.note("pg.database", params["database"])
	s.note("pg.application_name", params["application_name"])
	s.note("pg.replication", params["replication"])
	s.summary = append(s.summary, "Postgres login db="+firstNonEmpty(params["database"], user))
	s.login = l.rec.resolveDecoyLogin(ctx, ValueKindPostgres, user, password, l.rec.now())
	if !gotPassword {
		// A decoy user name alone is unique to one placement: record it even without a password.
		if s.login.trap != nil {
			s.summary = append(s.summary, "no password")
			l.record(ctx, c, s)
		}
		return
	}
	defer l.record(ctx, c, s)

	if !s.login.accepted() {
		msg := "password authentication failed for user \"" + core.SanitizeUntrustedText(user, 64) + "\""
		_, _ = c.Write(pgErrorMessage("FATAL", "28P01", msg))
		s.summary = append(s.summary, "auth failed")
		return
	}
	if _, err := c.Write(pgAuthOK()); err != nil {
		return
	}

	queries := 0
loop:
	for queries < l.cfg.MaxQueries {
		typ, payload, err := pgReadMessage(r, pgMaxMessageLen)
		if err != nil {
			break
		}
		switch typ {
		case 'Q': // simple query: answer with an error, never with rows
			queries++
			s.addQuery(queries, pgCString(payload))
			if _, err := c.Write(pgStatementError()); err != nil {
				return
			}
		case 'P': // Parse: statement name, then query text
			queries++
			_, rest, _ := bytes.Cut(payload, []byte{0})
			s.addQuery(queries, pgCString(rest))
		case 'S': // Sync ends an extended-protocol batch
			if _, err := c.Write(pgStatementError()); err != nil {
				return
			}
		case 'B', 'D', 'E', 'C', 'H': // Bind, Describe, Execute, Close, Flush: answered at Sync
		default: // Terminate or anything unexpected
			break loop
		}
	}
	if queries > 0 {
		s.summary = append(s.summary, countNoun(queries, "query", "queries"))
	}
	if queries >= l.cfg.MaxQueries {
		_, _ = c.Write(pgErrorMessage("FATAL", "57P01", "terminating connection due to administrator command"))
	}
}

func (s *loginSession) addQuery(n int, query string) {
	s.note("pg.query."+strconv.Itoa(n), query)
	if n == 1 {
		s.summary = append(s.summary, core.SanitizeUntrustedText(strings.TrimSpace(query), 120))
	}
}

// pgStartup reads the startup packet, declining SSL and GSS encryption, and returns the parameters.
func pgStartup(r *bufio.Reader, w io.Writer) (map[string]string, bool) {
	for round := 0; round < 3; round++ {
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, false
		}
		n := binary.BigEndian.Uint32(hdr[:4])
		code := binary.BigEndian.Uint32(hdr[4:])
		if n < 8 || n > pgMaxStartupLen {
			return nil, false
		}
		body := make([]byte, n-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, false
		}
		switch {
		case code == pgSSLRequestCode || code == pgGSSEncRequestCode:
			if _, err := w.Write([]byte{'N'}); err != nil {
				return nil, false
			}
		case code == pgCancelRequestCode:
			return nil, false
		case code>>16 == 3:
			return pgStartupParams(body), true
		default:
			_, _ = w.Write(pgErrorMessage("FATAL", "0A000", "unsupported frontend protocol"))
			return nil, false
		}
	}
	return nil, false
}

func pgStartupParams(body []byte) map[string]string {
	params := make(map[string]string)
	fields := bytes.Split(body, []byte{0})
	for i := 0; i+1 < len(fields) && len(params) < pgMaxParams; i += 2 {
		key := core.SanitizeUntrustedText(string(fields[i]), 64)
		if key == "" {
			break
		}
		params[key] = core.SanitizeUntrustedText(string(fields[i+1]), 256)
	}
	return params
}

// pgReadMessage reads one typed frontend message whose payload is at most maxLen bytes.
func pgReadMessage(r *bufio.Reader, maxLen int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n < 4 || n-4 > uint32(maxLen) {
		return 0, nil, errListenerCap
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func pgCString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func pgInt32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func pgMessage(typ byte, body []byte) []byte {
	out := make([]byte, 5, 5+len(body))
	out[0] = typ
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(body)))
	return append(out, body...)
}

func pgErrorMessage(severity, code, msg string) []byte {
	var body []byte
	for _, f := range []struct {
		t byte
		v string
	}{{'S', severity}, {'V', severity}, {'C', code}, {'M', msg}} {
		body = append(body, f.t)
		body = append(body, f.v...)
		body = append(body, 0)
	}
	return pgMessage('E', append(body, 0))
}

// pgStatementError answers a statement with a timeout error and ReadyForQuery. No rows are ever sent.
func pgStatementError() []byte {
	out := pgErrorMessage("ERROR", "57014", "canceling statement due to statement timeout")
	return append(out, pgMessage('Z', []byte{'I'})...)
}

// pgAuthOK is AuthenticationOk, server parameters, BackendKeyData, and ReadyForQuery.
func pgAuthOK() []byte {
	out := pgMessage('R', pgInt32(0))
	for _, kv := range [][2]string{
		{"server_version", "15.6"},
		{"server_encoding", "UTF8"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO, MDY"},
		{"integer_datetimes", "on"},
		{"standard_conforming_strings", "on"},
		{"TimeZone", "UTC"},
	} {
		body := append(append(append([]byte(kv[0]), 0), kv[1]...), 0)
		out = append(out, pgMessage('S', body)...)
	}
	key := make([]byte, 8)
	_, _ = rand.Read(key)
	out = append(out, pgMessage('K', key)...)
	return append(out, pgMessage('Z', []byte{'I'})...)
}

// --- SMTP ---

var smtpHeaderKeys = map[string]string{
	"subject":    "subject",
	"from":       "from",
	"to":         "to",
	"x-mailer":   "x_mailer",
	"user-agent": "user_agent",
}

func (l *ProtocolListener) handleSMTP(ctx context.Context, c *listenerConn) {
	r := bufio.NewReaderSize(c, 2048)
	host := l.cfg.SMTPHostname
	s := newLoginSession(ValueKindSMTP, "smtp:auth")
	defer func() {
		if s.attempted {
			l.record(ctx, c, s)
		}
	}()
	reply := func(lines ...string) bool {
		_, err := io.WriteString(c, strings.Join(lines, "\r\n")+"\r\n")
		return err == nil
	}
	if !reply("220 " + host + " ESMTP Postfix") {
		return
	}

	var (
		authed, inTxn             bool
		failures, unknown, rcpts  int
		txnRcpts, messages, auths int
		ehlo, mailer              string
	)
	defer func() {
		s.ua = firstNonEmpty(mailer, prefixIfSet("EHLO ", ehlo))
		if auths == 0 && s.attempted {
			s.route = "smtp:relay"
		}
		if rcpts > 0 {
			s.summary = append(s.summary, countNoun(rcpts, "recipient", "recipients"))
		}
		if messages > 0 {
			s.summary = append(s.summary, countNoun(messages, "message", "messages")+" discarded")
		}
	}()

	for {
		line, err := readSMTPLine(r)
		if errors.Is(err, errSMTPLineTooLong) {
			reply("500 5.5.0 Error: line too long")
			return
		}
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		arg = strings.TrimSpace(arg)
		switch strings.ToUpper(verb) {
		case "EHLO":
			ehlo = arg
			s.note("smtp.ehlo", arg)
			if !reply("250-"+host, "250-PIPELINING", "250-SIZE 10240000", "250-AUTH PLAIN LOGIN", "250-ENHANCEDSTATUSCODES", "250 8BITMIME") {
				return
			}
		case "HELO":
			ehlo = arg
			s.note("smtp.ehlo", arg)
			if !reply("250 " + host) {
				return
			}
		case "AUTH":
			if authed {
				reply("503 5.5.1 Error: already authenticated")
				continue
			}
			user, password, failReply, ok := smtpReadAuth(r, reply, arg)
			var login decoyLogin
			if user != "" {
				auths++
				s.attempted = true
				login = l.rec.resolveDecoyLogin(ctx, ValueKindSMTP, user, password, l.rec.now())
				if s.login.trap == nil || login.accepted() {
					s.login, s.user, s.passwordSent = login, user, password != ""
				}
				s.note("smtp.auth_user."+strconv.Itoa(auths), user)
			}
			if !ok {
				return
			}
			if failReply != "" {
				reply(failReply)
				continue
			}
			if login.accepted() {
				authed = true
				s.summary = append(s.summary, "SMTP AUTH accepted")
				if !reply("235 2.7.0 Authentication successful") {
					return
				}
				continue
			}
			failures++
			if !reply("535 5.7.8 Error: authentication failed: authentication failure") {
				return
			}
			if failures >= smtpMaxAuthFailures {
				reply("421 4.7.0 " + host + " Error: too many errors")
				s.summary = append(s.summary, "SMTP AUTH failed")
				return
			}
		case "MAIL":
			s.attempted = true
			s.noteOnce("smtp.mail_from", smtpPath(arg))
			if !authed {
				reply("530 5.7.0 Error: authentication required")
				continue
			}
			inTxn, txnRcpts = true, 0
			reply("250 2.1.0 Ok")
		case "RCPT":
			s.attempted = true
			if rcpts >= l.cfg.MaxRecipients {
				reply("452 4.5.3 Error: too many recipients")
				continue
			}
			rcpts++
			s.note("smtp.rcpt."+strconv.Itoa(rcpts), smtpPath(arg))
			switch {
			case !authed:
				reply("530 5.7.0 Error: authentication required")
			case !inTxn:
				reply("503 5.5.1 Error: need MAIL command")
			default:
				txnRcpts++
				reply("250 2.1.5 Ok")
			}
		case "DATA":
			switch {
			case !authed:
				reply("530 5.7.0 Error: authentication required")
				continue
			case txnRcpts == 0:
				reply("503 5.5.1 Error: need RCPT command")
				continue
			}
			if !reply("354 End data with <CR><LF>.<CR><LF>") {
				return
			}
			found, ok := smtpSwallowData(r, s)
			if found != "" {
				mailer = found
			}
			if !ok {
				return
			}
			messages++
			inTxn, txnRcpts = false, 0
			if !reply("250 2.0.0 Ok: queued as " + smtpQueueID()) {
				return
			}
		case "RSET":
			inTxn, txnRcpts = false, 0
			reply("250 2.0.0 Ok")
		case "NOOP":
			reply("250 2.0.0 Ok")
		case "QUIT":
			reply("221 2.0.0 Bye")
			return
		case "STARTTLS":
			reply("454 4.7.0 TLS not available due to local problem")
		case "VRFY":
			reply("252 2.0.0 Cannot VRFY user")
		default:
			unknown++
			if unknown >= smtpMaxUnknown {
				reply("421 4.7.0 " + host + " Error: too many errors")
				return
			}
			reply("502 5.5.2 Error: command not recognized")
		}
	}
}

// smtpReadAuth runs an AUTH PLAIN or AUTH LOGIN exchange. ok is false when the connection failed;
// failReply is set when the exchange produced no login.
func smtpReadAuth(r *bufio.Reader, reply func(...string) bool, arg string) (user, password, failReply string, ok bool) {
	mech, initial, _ := strings.Cut(arg, " ")
	initial = strings.TrimSpace(initial)
	next := func(prompt string) (string, bool) {
		if !reply("334 " + prompt) {
			return "", false
		}
		line, err := readSMTPLine(r)
		return strings.TrimSpace(line), err == nil
	}
	decode := func(v string) (string, bool) {
		b, err := base64.StdEncoding.DecodeString(v)
		return string(b), err == nil
	}
	const (
		aborted   = "501 5.7.0 Error: authentication aborted"
		undecoded = "501 5.5.2 Error: cannot decode response"
	)
	switch strings.ToUpper(mech) {
	case "PLAIN":
		resp := initial
		if resp == "" {
			if resp, ok = next(""); !ok {
				return "", "", "", false
			}
		}
		if resp == "*" {
			return "", "", aborted, true
		}
		dec, decOK := decode(resp)
		parts := strings.SplitN(dec, "\x00", 3)
		if !decOK || len(parts) != 3 {
			return "", "", undecoded, true
		}
		return parts[1], parts[2], "", true
	case "LOGIN":
		resp := initial
		if resp == "" {
			if resp, ok = next("VXNlcm5hbWU6"); !ok { // "Username:"
				return "", "", "", false
			}
		}
		if resp == "*" {
			return "", "", aborted, true
		}
		u, decOK := decode(resp)
		if !decOK {
			return "", "", undecoded, true
		}
		if resp, ok = next("UGFzc3dvcmQ6"); !ok { // "Password:"
			return u, "", "", false
		}
		if resp == "*" {
			return u, "", aborted, true
		}
		p, decOK := decode(resp)
		if !decOK {
			return u, "", undecoded, true
		}
		return u, p, "", true
	default:
		return "", "", "504 5.5.4 Error: unsupported authentication mechanism", true
	}
}

// smtpSwallowData reads a message up to the terminating dot line, notes a few headers, and discards it.
// It returns the X-Mailer or User-Agent value, if any.
func smtpSwallowData(r *bufio.Reader, s *loginSession) (string, bool) {
	inHeaders, headerLines := true, 0
	mailer := ""
	for {
		line, err := readSMTPLine(r)
		if err != nil {
			return mailer, false
		}
		if line == "." {
			return mailer, true
		}
		if !inHeaders {
			continue
		}
		if line == "" || headerLines >= smtpMaxHeaderLines {
			inHeaders = false
			continue
		}
		headerLines++
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := smtpHeaderKeys[strings.ToLower(strings.TrimSpace(name))]
		if key == "" {
			continue
		}
		s.noteOnce("smtp.header."+key, value)
		if (key == "x_mailer" || key == "user_agent") && mailer == "" {
			mailer = strings.TrimSpace(value)
		}
		if key == "subject" && len(s.summary) < 8 {
			s.summary = append(s.summary, "Subject: "+core.SanitizeUntrustedText(strings.TrimSpace(value), 80))
		}
	}
}

// readSMTPLine reads one CRLF- or LF-terminated line of at most smtpMaxLineLen bytes.
func readSMTPLine(r *bufio.Reader) (string, error) {
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		if len(b) >= smtpMaxLineLen {
			return "", errSMTPLineTooLong
		}
		b = append(b, c)
	}
}

// smtpPath extracts the address from "FROM:<a@b>" or "TO:<a@b>" arguments.
func smtpPath(arg string) string {
	if i := strings.IndexByte(arg, '<'); i >= 0 {
		if j := strings.IndexByte(arg[i:], '>'); j > 0 {
			return arg[i+1 : i+j]
		}
	}
	if _, v, ok := strings.Cut(arg, ":"); ok {
		arg = v
	}
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func smtpQueueID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

func countNoun(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(n) + " " + plural
}

func prefixIfSet(prefix, v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return prefix + v
}
