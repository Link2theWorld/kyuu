package aiapps

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// DefaultTimeout bounds each HTTP request when Config.Timeout is not set.
	DefaultTimeout = 10 * time.Second
	// MaxResponseBytes caps every response body read from an application.
	MaxResponseBytes = 4 << 20

	maxRedirects   = 3
	maxCACertBytes = 1 << 20
	maxAPIKeyBytes = 4096
	userAgent      = "kyuu-aiapps/1"
)

// Config locates one application instance and the credential used to change it.
type Config struct {
	// BaseURL is the application root, e.g. https://chat.example.com or
	// https://gw.example.com/litellm. Plain http is accepted only for loopback
	// or private (RFC 1918 / RFC 4193) addresses; a host name is resolved and
	// checked when connecting.
	BaseURL string
	// APIKey is the Bearer credential: an Open WebUI admin API key (or admin
	// session token), or the LiteLLM master key. The caller decrypts it from
	// the vault. It is sent only in the Authorization header and never appears
	// in errors.
	APIKey string
	// CACertPath optionally names a PEM bundle. When set, only these CAs are
	// trusted for this client (system roots are not used). Requires https.
	CACertPath string
	// Timeout bounds each HTTP request. Zero means DefaultTimeout.
	Timeout time.Duration
}

// Errors returned by this package. Match them with errors.Is; the concrete
// type is *Error unless the failure is local input validation.
var (
	ErrInvalidConfig         = errors.New("aiapps: invalid config")
	ErrInvalidArgument       = errors.New("aiapps: invalid argument")
	ErrInvalidBackup         = errors.New("aiapps: invalid backup")
	ErrUnauthorized          = errors.New("aiapps: unauthorized")
	ErrForbidden             = errors.New("aiapps: forbidden")
	ErrNotFound              = errors.New("aiapps: not found")
	ErrConflict              = errors.New("aiapps: conflict")
	ErrServer                = errors.New("aiapps: server error")
	ErrUnexpectedStatus      = errors.New("aiapps: unexpected status")
	ErrResponseTooLarge      = errors.New("aiapps: response too large")
	ErrRedirect              = errors.New("aiapps: redirect refused")
	ErrDestinationNotAllowed = errors.New("aiapps: destination not allowed")
	ErrRequestFailed         = errors.New("aiapps: request failed")
	ErrBadResponse           = errors.New("aiapps: malformed response")
	ErrUnsupported           = errors.New("aiapps: unsupported by this server version")
	ErrNotApplied            = errors.New("aiapps: change not applied")
)

// Error describes a failed operation. Its message is built only from the
// operation, the HTTP status and fixed text chosen by this package: it never
// contains the API key or any part of a response body.
type Error struct {
	App    string // "open-webui" or "litellm"
	Op     string // what was attempted, e.g. `toggle function "evil_pipe"`
	Status int    // HTTP status; 0 when no response was received
	Kind   error  // one of the Err* values above
	Detail string // fixed explanation, may be empty

	cause error // context, timeout or TLS error behind a request failure
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("aiapps: ")
	b.WriteString(e.App)
	if e.Op != "" {
		b.WriteByte(' ')
		b.WriteString(e.Op)
	}
	b.WriteString(": ")
	b.WriteString(strings.TrimPrefix(e.Kind.Error(), "aiapps: "))
	if e.Status != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", e.Status)
	}
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	return b.String()
}

// Unwrap exposes Kind and, for request failures, a context, timeout or TLS
// verification error.
func (e *Error) Unwrap() []error {
	if e.cause == nil {
		return []error{e.Kind}
	}
	return []error{e.Kind, e.cause}
}

// transport is the HTTP layer shared by both clients.
type transport struct {
	app     string
	base    *url.URL
	apiKey  string
	headers map[string]string
	client  *http.Client
	maxBody int64
}

func newTransport(app string, cfg Config, headers map[string]string) (*transport, error) {
	invalid := func(detail string) error {
		return &Error{App: app, Op: "configure", Kind: ErrInvalidConfig, Detail: detail}
	}
	base, why := parseBaseURL(cfg.BaseURL)
	if why != "" {
		return nil, invalid(why)
	}
	if why := checkAPIKey(cfg.APIKey); why != "" {
		return nil, invalid(why)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if path := strings.TrimSpace(cfg.CACertPath); path != "" {
		if base.Scheme != "https" {
			return nil, invalid("ca_cert_path needs an https base_url")
		}
		pool, why := loadCAPool(path)
		if why != "" {
			return nil, invalid(why)
		}
		tlsConfig.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if base.Scheme == "http" {
		dialer.Control = requirePrivateDestination
	}
	rt := &http.Transport{
		Proxy:                  nil, // admin credentials never go through environment proxies
		DialContext:            dialer.DialContext,
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxIdleConns:           4,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &transport{
		app:     app,
		base:    base,
		apiKey:  cfg.APIKey,
		headers: headers,
		client:  &http.Client{Transport: rt, Timeout: timeout, CheckRedirect: checkRedirect},
		maxBody: MaxResponseBytes,
	}, nil
}

// parseBaseURL returns the normalised base URL, or a reason it is refused.
// The raw value is never echoed: it may carry credentials.
func parseBaseURL(raw string) (*url.URL, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "base_url is required"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "base_url is not a valid URL"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, "base_url must use https (or http for loopback/private addresses)"
	}
	if u.User != nil {
		return nil, "base_url must not contain credentials"
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return nil, "base_url needs a host"
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, "base_url must not contain a query or fragment"
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, "base_url has an invalid port"
		}
	}
	if scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip != nil && !plainHTTPAllowed(ip) {
			return nil, "plain http is allowed only for loopback or private addresses"
		}
	}
	out := &url.URL{Scheme: scheme, Host: strings.ToLower(u.Host), Path: strings.TrimRight(u.Path, "/")}
	if u.RawPath != "" {
		out.RawPath = strings.TrimRight(u.RawPath, "/")
	}
	return out, ""
}

func checkAPIKey(key string) string {
	if key == "" {
		return "api key is required"
	}
	if len(key) > maxAPIKeyBytes {
		return "api key is too long"
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return "api key must be printable ASCII without spaces"
		}
	}
	return ""
}

func loadCAPool(path string) (*x509.CertPool, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "cannot read ca_cert_path"
	}
	defer f.Close()
	pemBytes, err := io.ReadAll(io.LimitReader(f, maxCACertBytes+1))
	if err != nil {
		return nil, "cannot read ca_cert_path"
	}
	if len(pemBytes) > maxCACertBytes {
		return nil, "ca_cert_path is larger than 1 MiB"
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, "ca_cert_path holds no PEM certificate"
	}
	return pool, ""
}

// plainHTTPAllowed reports whether cleartext http may reach ip.
func plainHTTPAllowed(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate()
}

// requirePrivateDestination runs for every plain-http connection, after name
// resolution, so a host name cannot steer the API key to a public address.
func requirePrivateDestination(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrDestinationNotAllowed
	}
	if ip := net.ParseIP(host); ip == nil || !plainHTTPAllowed(ip) {
		return ErrDestinationNotAllowed
	}
	return nil
}

type redirectError struct{ reason string }

func (e *redirectError) Error() string        { return "aiapps: redirect refused: " + e.reason }
func (e *redirectError) Is(target error) bool { return target == ErrRedirect }

// checkRedirect follows a redirect only to the same scheme, host and port and
// only when the method is kept (307/308), so neither the API key nor a write
// request can be steered elsewhere.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return nil
	}
	if len(via) > maxRedirects {
		return &redirectError{reason: "too many redirects"}
	}
	first := via[0]
	if req.URL.Scheme != first.URL.Scheme || !strings.EqualFold(req.URL.Host, first.URL.Host) {
		return &redirectError{reason: "redirect to another host"}
	}
	if req.Method != first.Method {
		return &redirectError{reason: "redirect would change the request method"}
	}
	return nil
}

func (t *transport) fail(op string, status int, kind error, detail string) error {
	return &Error{App: t.app, Op: op, Status: status, Kind: kind, Detail: detail}
}

// do sends one request. escapedPath is appended to the base path and must
// already be escaped (dynamic segments through url.PathEscape). It returns the
// status and the body of any response that fits in maxBody.
func (t *transport) do(ctx context.Context, op, method, escapedPath string, query url.Values, payload any) (int, []byte, error) {
	if ctx == nil {
		return 0, nil, t.fail(op, 0, ErrInvalidArgument, "nil context")
	}
	u := *t.base
	u.RawPath = t.base.EscapedPath() + escapedPath
	path, err := url.PathUnescape(u.RawPath)
	if err != nil {
		return 0, nil, t.fail(op, 0, ErrInvalidArgument, "bad request path")
	}
	u.Path = path
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	var body io.Reader
	if payload != nil {
		buf, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, t.fail(op, 0, ErrInvalidArgument, "cannot encode request body")
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return 0, nil, t.fail(op, 0, ErrInvalidArgument, "cannot build request")
	}
	req.Header.Set("Authorization", "Bearer "+t.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return 0, nil, t.requestError(op, 0, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, t.maxBody+1))
	if err != nil {
		return resp.StatusCode, nil, t.requestError(op, resp.StatusCode, err)
	}
	if int64(len(data)) > t.maxBody {
		return resp.StatusCode, nil, t.fail(op, resp.StatusCode, ErrResponseTooLarge,
			fmt.Sprintf("body exceeds %d bytes", t.maxBody))
	}
	return resp.StatusCode, data, nil
}

// requestError classifies a transport failure. The text of the underlying
// error is not used: net/http can quote raw response bytes in its errors.
func (t *transport) requestError(op string, status int, err error) error {
	e := &Error{App: t.app, Op: op, Status: status, Kind: ErrRequestFailed, Detail: "transport error"}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	var redirect *redirectError
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	var opErr *net.OpError
	switch {
	case errors.As(err, &redirect):
		e.Kind, e.Detail = ErrRedirect, redirect.reason
	case errors.Is(err, ErrDestinationNotAllowed):
		e.Kind, e.Detail = ErrDestinationNotAllowed, "plain http may only reach loopback or private addresses"
	case errors.Is(err, context.Canceled):
		e.Detail, e.cause = "canceled", context.Canceled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		e.Detail, e.cause = "timed out", context.DeadlineExceeded
	case errors.As(err, &certErr):
		e.Detail, e.cause = "TLS certificate verification failed", certErr
	case errors.As(err, &recordErr):
		e.Detail = "TLS handshake failed (is the server speaking TLS?)"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		e.Detail = "connection failed"
	}
	return e
}

func statusKind(status int) error {
	switch {
	case status == http.StatusUnauthorized:
		return ErrUnauthorized
	case status == http.StatusForbidden:
		return ErrForbidden
	case status == http.StatusNotFound:
		return ErrNotFound
	case status == http.StatusConflict:
		return ErrConflict
	case status >= 500:
		return ErrServer
	default:
		return ErrUnexpectedStatus
	}
}

func isSuccess(status int) bool { return status >= 200 && status <= 299 }

func isJSONNull(b []byte) bool { return bytes.Equal(bytes.TrimSpace(b), []byte("null")) }

// jsonKind returns the first byte of a JSON value ('{', '[', 'n', '"', ...) or 0.
func jsonKind(b []byte) byte {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return 0
	}
	return b[0]
}

// compactJSON returns an owned, compact copy of a valid JSON value.
func compactJSON(b []byte) (json.RawMessage, bool) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return nil, false
	}
	return json.RawMessage(buf.Bytes()), true
}

// truncateUTF8 cuts s to at most n bytes without splitting a rune.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
