package tarpit

import (
	"bufio"
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// SignalConsoleLogin marks an accepted sign-in to the fake console.
	SignalConsoleLogin = "decoy_console_login"
	// SignalConsoleDataRead marks a read of synthetic console records.
	SignalConsoleDataRead = "decoy_console_data_read"

	// Telemetry header keys written by the console. A colon cannot occur in an HTTP field name, so a client
	// cannot supply them.
	consoleSessionKey = "console:session"
	consoleUserKey    = "console:user"
	consoleReadKey    = "console:read"

	// consoleSessionTTL is the lifetime of the session cookie.
	consoleSessionTTL = 2 * time.Hour
	// maxConsoleSessions bounds the session states kept in memory (LRU).
	maxConsoleSessions = 1024
	// maxConsoleReads bounds the record reads of one session. The whole data set is under 60 pages.
	maxConsoleReads = 2000
	// maxConsoleExports bounds the exports of one session.
	maxConsoleExports = 40
	// maxExportRows bounds one export.
	maxExportRows = 500

	maxDecoyCredentialEntries = 4096
	maxDecoyCredentialLine    = 256
)

// weakCredentials are default pairs that credential sprays commonly try. The list is public, so a deployment
// accepts two of them chosen by its seed: a server that accepts every listed pair would be recognizable.
var weakCredentials = [][2]string{
	{"admin", "admin"}, {"admin", "password"}, {"admin", "admin123"}, {"admin", "123456"}, {"admin", "changeme"}, {"admin", "admin@123"},
	{"root", "root"}, {"root", "toor"}, {"test", "test"}, {"guest", "guest"}, {"user", "user"}, {"demo", "demo"},
	{"administrator", "password"}, {"operator", "operator"}, {"support", "support"}, {"manager", "manager"},
}

// weakAdminCredentials is the number of leading admin pairs; one accepted pair comes from each part.
const weakAdminCredentials = 6

// fakeConsole answers sign-ins and serves synthetic admin pages. It holds no real data, opens no connection,
// and has no write path: every method except GET and HEAD is refused after sign-in.
type fakeConsole struct {
	catalog *TemplateCatalog
	weak    map[[2]string]bool
	decoys  map[string]bool // SHA-256 hex of issued decoy credentials
	cookies tokenCodec      // payload: session id (4), created (4)
	records tokenCodec      // payload: session id (4), kind and index (2)
	base    string
	api     string
	users   string
	orders  string
	keys    string

	mu    sync.Mutex
	lru   *list.List
	byID  map[uint32]*consoleSession
	byKey map[string]*consoleSession // source and user fingerprint
}

type consoleSession struct {
	id      uint32
	key     string
	userFP  string
	created time.Time
	reads   int
	exports int
	elem    *list.Element
}

func (s *consoleSession) label() string { return fmt.Sprintf("%08x", s.id) }

// consoleVisit is the outcome of one console request.
type consoleVisit struct {
	resp    DeceptionResponse
	signal  string
	session string
	userFP  string
	read    string
}

// newFakeConsole returns nil when the console is disabled.
func newFakeConsole(cfg core.TarpitFakeConsoleConfig, decoySHA256 []string, catalog *TemplateCatalog) (*fakeConsole, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return nil, nil
	}
	f := &fakeConsole{
		catalog: catalog,
		weak:    make(map[[2]string]bool),
		decoys:  make(map[string]bool),
		cookies: newTokenCodec(catalog.key, "console-cookie", "", tokenEncodings[catalog.num("console-cookie", "encoding")%2], 16, 8),
		records: recordCodec(catalog),
		base:    catalog.pick("console-base", "/admin/console", "/admin/dashboard", "/admin/home", "/admin/overview", "/admin/panel", "/admin/workspace"),
		api:     catalog.pick("console-api", "/admin/api", "/admin/api/v1", "/api/admin", "/api/v1/admin", "/api/v2/admin", "/admin/data"),
		users:   catalog.pick("console-users", "users", "members", "accounts", "staff", "customers"),
		orders:  catalog.pick("console-orders", "orders", "invoices", "bookings", "shipments"),
		keys:    catalog.pick("console-keys", "api-keys", "tokens", "access-keys", "credentials"),
		lru:     list.New(),
		byID:    make(map[uint32]*consoleSession),
		byKey:   make(map[string]*consoleSession),
	}
	if cfg.Accepts(core.TarpitAcceptWeakLogins) {
		f.weak[weakCredentials[catalog.num("weak", "admin")%weakAdminCredentials]] = true
		rest := weakCredentials[weakAdminCredentials:]
		f.weak[rest[catalog.num("weak", "other")%uint64(len(rest))]] = true
	}
	if cfg.Accepts(core.TarpitAcceptDecoyCredentials) {
		for _, sum := range decoySHA256 {
			f.decoys[strings.ToLower(sum)] = true
		}
		if len(f.decoys) == 0 {
			return nil, errors.New("tarpit: tarpit.fake_console.decoy_credentials_file lists no SHA-256 digest")
		}
	}
	return f, nil
}

// LoadDecoyCredentialHashes reads SHA-256 hex digests of issued decoy credentials, one per line. A label before a
// colon and text after "#" are ignored. The tarpit container never holds a decoy credential in clear.
func LoadDecoyCredentialHashes(path string) ([]string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("tarpit: read tarpit.fake_console.decoy_credentials_file: %w", err)
	}
	defer func() { _ = fh.Close() }()
	var out []string
	sc := bufio.NewScanner(io.LimitReader(fh, maxDecoyCredentialEntries*maxDecoyCredentialLine))
	sc.Buffer(make([]byte, 0, maxDecoyCredentialLine), maxDecoyCredentialLine)
	for line := 1; sc.Scan(); line++ {
		text, _, _ := strings.Cut(sc.Text(), "#")
		if i := strings.LastIndexByte(text, ':'); i >= 0 {
			text = text[i+1:]
		}
		text = strings.ToLower(strings.TrimSpace(text))
		if text == "" {
			continue
		}
		if b, err := hex.DecodeString(text); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("tarpit: decoy credentials file line %d is not a SHA-256 hex digest", line)
		}
		if len(out) >= maxDecoyCredentialEntries {
			return nil, fmt.Errorf("tarpit: decoy credentials file holds more than %d digests", maxDecoyCredentialEntries)
		}
		out = append(out, text)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("tarpit: read decoy credentials file: %w", err)
	}
	return out, nil
}

// accepts reports whether the pair signs in. A random password never does, and the same pair always gets the same answer.
func (f *fakeConsole) accepts(user, password string) bool {
	if password == "" {
		return false
	}
	if f.weak[[2]string{strings.ToLower(user), password}] {
		return true
	}
	sum := sha256.Sum256([]byte(password))
	return f.decoys[hex.EncodeToString(sum[:])]
}

// serve answers console sign-ins and pages. handled is false when the request belongs to the other lures,
// including every sign-in that is not accepted: those continue into the MFA loop.
func (f *fakeConsole) serve(now time.Time, sourceIP string, r *http.Request, rawBody string) (visit consoleVisit, handled bool) {
	if f == nil {
		return consoleVisit{}, false
	}
	norm := normalizeDetectorRoute(r.URL.Path)
	if r.Method == http.MethodPost && f.catalog.isLoginRoute(norm) {
		user, password := parseLogin(rawBody)
		if !f.accepts(user, password) {
			return consoleVisit{}, false
		}
		sess := f.signIn(now, sourceIP, userFingerprint(user))
		resp := f.renderSignedIn(sess, now, wantsJSON(r))
		resp.sessionCookie = f.cookie(sess, now)
		return consoleVisit{resp: resp, signal: SignalConsoleLogin, session: sess.label(), userFP: sess.userFP}, true
	}

	isAPI := norm == f.api || strings.HasPrefix(norm, f.api+"/")
	if !isAPI && norm != f.base && !strings.HasPrefix(norm, f.base+"/") {
		return consoleVisit{}, false
	}
	sess, ok := f.session(now, r)
	if !ok {
		if isAPI {
			return consoleVisit{resp: f.catalog.renderFailure("tarpit/console-unauthenticated", failure{kind: failUnauthenticated})}, true
		}
		resp := f.catalog.RenderFakeAdminLoginHTML()
		resp.StatusCode = http.StatusUnauthorized
		return consoleVisit{resp: resp}, true
	}
	visit = consoleVisit{session: sess.label(), userFP: sess.userFP}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		visit.resp = f.catalog.renderFailure("tarpit/console-read-only", failure{kind: failForbidden})
		return visit, true
	}
	visit.resp, visit.read = f.render(sess, norm, isAPI, r.URL.Query(), r.Method)
	if visit.read != "" {
		visit.signal = SignalConsoleDataRead
	}
	return visit, true
}

// signIn returns the live session of the same source and user, or starts one. Repeating a sign-in therefore
// shows the same records.
func (f *fakeConsole) signIn(now time.Time, sourceIP, userFP string) consoleSession {
	key := truncateUTF8(sourceIP, maxDetectorSourceBytes) + "|" + userFP
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.byKey[key]; ok && now.Before(s.created.Add(consoleSessionTTL)) {
		f.lru.MoveToFront(s.elem)
		return *s
	}
	var b [4]byte
	for {
		_, _ = rand.Read(b[:]) // crypto/rand.Read does not return an error.
		id := binary.BigEndian.Uint32(b[:])
		if _, taken := f.byID[id]; id != 0 && !taken {
			return *f.addLocked(&consoleSession{id: id, key: key, userFP: userFP, created: now.Truncate(time.Second)})
		}
	}
}

func (f *fakeConsole) addLocked(s *consoleSession) *consoleSession {
	if len(f.byID) >= maxConsoleSessions {
		if tail := f.lru.Back(); tail != nil {
			old := tail.Value.(*consoleSession)
			f.lru.Remove(tail)
			delete(f.byID, old.id)
			if f.byKey[old.key] == old {
				delete(f.byKey, old.key)
			}
		}
	}
	s.elem = f.lru.PushFront(s)
	f.byID[s.id] = s
	if s.key != "" {
		f.byKey[s.key] = s
	}
	return s
}

// session returns the session named by a valid, unexpired cookie. The cookie alone proves the session, so
// one issued before a restart keeps working until it expires.
func (f *fakeConsole) session(now time.Time, r *http.Request) (consoleSession, bool) {
	tried := 0
	for _, ck := range r.Cookies() {
		if ck.Name != f.catalog.site.fw.session || tried >= maxTokenCandidates {
			continue
		}
		tried++
		payload, ok := f.cookies.parse(ck.Value)
		if !ok {
			continue
		}
		id := binary.BigEndian.Uint32(payload[:4])
		created := time.Unix(int64(binary.BigEndian.Uint32(payload[4:])), 0).UTC()
		if !now.Before(created.Add(consoleSessionTTL)) {
			continue
		}
		f.mu.Lock()
		s, known := f.byID[id]
		if !known {
			s = f.addLocked(&consoleSession{id: id, created: created})
		}
		f.lru.MoveToFront(s.elem)
		out := *s
		f.mu.Unlock()
		return out, true
	}
	return consoleSession{}, false
}

func (f *fakeConsole) cookie(s consoleSession, now time.Time) *http.Cookie {
	payload := make([]byte, 8)
	binary.BigEndian.PutUint32(payload[:4], s.id)
	binary.BigEndian.PutUint32(payload[4:], uint32(s.created.Unix()))
	return &http.Cookie{
		Name:     f.catalog.site.fw.session,
		Value:    f.cookies.mint(payload),
		Path:     "/",
		MaxAge:   int(s.created.Add(consoleSessionTTL).Sub(now) / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// chargeRead counts one record read or export and reports whether the session is within its limits.
func (f *fakeConsole) chargeRead(id uint32, export bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.byID[id]
	if !ok {
		return false
	}
	if export {
		s.exports++
		return s.exports <= maxConsoleExports
	}
	s.reads++
	return s.reads <= maxConsoleReads
}

// annotate adds the console session to the telemetry record. The keys are reserved for this function.
func (v consoleVisit) annotate(rec *TelemetryRecord) {
	for _, k := range []string{consoleSessionKey, consoleUserKey, consoleReadKey} {
		delete(rec.Headers, k)
	}
	if v.session == "" {
		return
	}
	if rec.Headers == nil {
		rec.Headers = make(map[string]string, 3)
	}
	rec.Headers[consoleSessionKey] = v.session
	if v.userFP != "" {
		rec.Headers[consoleUserKey] = v.userFP
	}
	if v.read != "" {
		rec.Headers[consoleReadKey] = v.read
	}
}

func addSignal(signals []string, signal string) []string {
	if signal == "" {
		return signals
	}
	out := append(append([]string(nil), signals...), signal)
	sort.Strings(out)
	return out
}

func userFingerprint(user string) string {
	return "sha256:" + shortDigestHex(strings.ToLower(strings.TrimSpace(user)))
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") ||
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

var (
	loginUserFields = map[string]bool{"username": true, "email": true, "login": true, "user": true, "account": true, "user_id": true,
		"userid": true, "operator": true, "name": true, "log": true}
	loginPasswordFields = map[string]bool{"password": true, "passwd": true, "pwd": true, "user_password": true, "userpassword": true,
		"login_password": true, "loginpassword": true, "passcode": true, "pass": true}
)

// loginFields decodes a JSON object or a form body. Only string values are kept.
func loginFields(rawBody string) (map[string]string, bool) {
	trimmed := strings.TrimSpace(rawBody)
	out := make(map[string]string)
	if strings.HasPrefix(trimmed, "{") {
		var fields map[string]any
		if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
			return nil, false
		}
		for k, v := range fields {
			s, _ := v.(string)
			out[strings.ToLower(k)] = s
		}
		return out, true
	}
	if !strings.Contains(trimmed, "=") || strings.ContainsAny(trimmed, "\n<") {
		return nil, false
	}
	values, err := url.ParseQuery(trimmed)
	if err != nil {
		return nil, false
	}
	for k, v := range values {
		out[strings.ToLower(k)] = v[0]
	}
	return out, true
}

func parseLogin(rawBody string) (user, password string) {
	fields, _ := loginFields(rawBody)
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		switch {
		case user == "" && loginUserFields[k]:
			user = strings.TrimSpace(fields[k])
		case password == "" && loginPasswordFields[k]:
			password = fields[k]
		}
	}
	return user, password
}

// loginFieldSummary names the fields of a sign-in body. The user name is stored as a fingerprint and no other
// value is stored: a password can be submitted under any field name.
func loginFieldSummary(fields map[string]string) string {
	parts := make([]string, 0, len(fields))
	for k, v := range fields {
		part := core.SanitizeUntrustedText(k, 40)
		if loginUserFields[k] {
			part += "=" + userFingerprint(v)
		}
		parts = append(parts, part)
	}
	sort.Strings(parts)
	return core.SanitizeUntrustedText(strings.Join(parts, "&"), 512)
}
