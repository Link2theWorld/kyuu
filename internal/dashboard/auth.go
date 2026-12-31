package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	// SessionCookieName is the HttpOnly, SameSite=Strict cookie name for browser sessions.
	SessionCookieName = "kyuu_session"

	// StrictCSP enforces offline-only assets, blocking all inline scripts/styles, eval, iframes, and external exfiltration.
	StrictCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// applySecurityHeaders sets hardened HTTP response headers on every dashboard response.
func applySecurityHeaders(w http.ResponseWriter, isStaticAsset bool) {
	h := w.Header()
	h.Set("Content-Security-Policy", StrictCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if !isStaticAsset {
		h.Set("Cache-Control", "no-store")
	} else {
		// The browser asks again each time, so a page never mixes scripts of two versions.
		h.Set("Cache-Control", "private, no-cache")
	}
}

// resolveExpectedToken loads the active dashboard auth token from Vault (preferred) or static fallback config.
func (s *Server) resolveExpectedToken() string {
	if s.cfg.Vault != nil && strings.TrimSpace(s.cfg.AuthTokenVaultRef) != "" {
		if secret, err := s.cfg.Vault.Get(strings.TrimSpace(s.cfg.AuthTokenVaultRef)); err == nil {
			if trimmed := strings.TrimSpace(secret); trimmed != "" {
				return trimmed
			}
		}
	}
	return strings.TrimSpace(s.cfg.AuthToken)
}

// tokenUnreadable reports whether a token is configured that cannot be read. Nobody is let in then.
func (s *Server) tokenUnreadable() bool {
	return strings.TrimSpace(s.cfg.AuthTokenVaultRef) != "" && s.resolveExpectedToken() == ""
}

// sessionKey is new with every start of KYUU. Without it, a cookie would be a way to try tokens.
var sessionKey = func() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return key
}()

// computeSessionDigest derives an HMAC-SHA256 session cookie token so the raw bearer token need not sit in cookies.
func computeSessionDigest(secret string) string {
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte("kyuu-dashboard-session:v2:" + secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// constantTimeTokenEqual compares two secrets in constant time via fixed-width SHA-256 digests.
func constantTimeTokenEqual(candidate, expected string) bool {
	if candidate == "" || expected == "" {
		return false
	}
	sumA := sha256.Sum256([]byte(candidate))
	sumB := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(sumA[:], sumB[:]) == 1
}

// OnThisComputer reports whether r comes from a browser or a program on the computer of KYUU, or through a tunnel to it.
// Behind a reverse proxy every visitor has a loopback address, and a web page can give its own name that address: neither
// is the owner. A proxy that runs as a person or as root and adds no header still passes for the owner, so any proxy needs
// a token.
func OnThisComputer(r *http.Request) bool {
	return directAddr(r).IsLoopback() && isLoopbackHostHeader(r.Host) && !fromService(r)
}

// directAddr returns the address that r came from, or none behind a proxy. What a proxy says about the client is not
// used, because a client can say it too.
func directAddr(r *http.Request) netip.Addr {
	if r == nil || viaProxy(r) {
		return netip.Addr{}
	}
	return connAddr(r)
}

func connAddr(r *http.Request) netip.Addr {
	host := strings.TrimSpace(r.RemoteAddr)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone("")
}

// viaProxy reports whether r itself shows that a reverse proxy passed it on. nginx names itself in no header, unless
// somebody tells it to. Up to version 1.29.6 it then speaks HTTP/1.0, which no browser does. A newer one, or one with
// proxy_http_version 1.1, shows nothing here.
func viaProxy(r *http.Request) bool {
	if !r.ProtoAtLeast(1, 1) {
		return true
	}
	for name := range r.Header {
		switch {
		case strings.HasPrefix(name, "X-Forwarded"), strings.HasPrefix(name, "Cf-"), strings.HasSuffix(name, "-Client-Ip"):
			return true
		case name == "Forwarded", name == "Via", name == "X-Real-Ip", name == "X-Original-Forwarded-For":
			return true
		}
	}
	return false
}

// extractRequestCredential extracts a candidate bearer token or session cookie value from r.
func extractRequestCredential(r *http.Request) (token string, fromHeader bool) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
		if t := strings.TrimSpace(authHdr[7:]); t != "" {
			return t, true
		}
	}
	if xTok := strings.TrimSpace(r.Header.Get("X-Kyuu-Token")); xTok != "" {
		return xTok, true
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value), false
	}
	return "", false
}

// checkAuthorized lets in the computer of KYUU when no token is configured, and otherwise whoever has the token or a
// session. After too many wrong tokens it returns how long to wait.
func (s *Server) checkAuthorized(w http.ResponseWriter, r *http.Request) (ok bool, wait time.Duration) {
	if s.tokenUnreadable() {
		return false, 0
	}
	expected := s.resolveExpectedToken()
	if expected == "" {
		return OnThisComputer(r), 0
	}

	if s.cfg.AllowLoopbackWithoutToken && OnThisComputer(r) {
		return true, 0
	}

	candidate, fromHeader := extractRequestCredential(r)
	if candidate == "" {
		return false, 0
	}
	if !fromHeader {
		return constantTimeTokenEqual(candidate, computeSessionDigest(expected)), 0
	}
	if ok, wait = s.guesses.judge(r, candidate, expected, s.now()); ok {
		// Browser asset and deep-link loads carry only the cookie.
		startSession(w, r, expected)
	}
	return ok, wait
}

func startSession(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    computeSessionDigest(token),
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) writeUnauthorized(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="KYUU"`)
	msg := s.bundle.msg(KeyErrorAuthNeeded)
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": msg,
			"code":  CodeSignIn,
		})
		return
	}
	form := "token"
	if strings.TrimSpace(s.cfg.AuthTokenVaultRef) == "" && s.resolveExpectedToken() == "" {
		form = "none"
		if withoutShell(r) {
			form = "shell"
		}
	}
	s.writePage(w, r, signInTemplate, http.StatusUnauthorized, shellData{SignIn: form})
}

// checkMutationOrigin enforces strict same-origin, loopback Host (anti-DNS-rebinding when tokenless),
// and explicit action-header checks on POST console endpoints.
func checkMutationOrigin(r *http.Request, requireLoopbackHost bool) bool {
	if r == nil {
		return false
	}
	if requireLoopbackHost && !isLoopbackHostHeader(r.Host) {
		return false
	}
	hasActionHeader := strings.TrimSpace(r.Header.Get("X-Kyuu-Action")) == "1"
	hasJSONContentType := false
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		if mediaType, _, err := mime.ParseMediaType(ct); err == nil && strings.EqualFold(mediaType, "application/json") {
			hasJSONContentType = true
		}
	}
	if !hasActionHeader && !hasJSONContentType {
		return false
	}

	if fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); fetchSite != "" {
		if fetchSite != "same-origin" && fetchSite != "none" {
			return false
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if strings.EqualFold(origin, "null") {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return false
		}
		if !sameHostOrigin(u.Host, r.Host) {
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return false
		}
		if !sameHostOrigin(u.Host, r.Host) {
			return false
		}
	}
	return true
}

func sameHostOrigin(originHost, reqHost string) bool {
	oh := strings.ToLower(strings.TrimSpace(originHost))
	rh := strings.ToLower(strings.TrimSpace(reqHost))
	if oh == "" || rh == "" {
		return false
	}
	return oh == rh
}

// isLoopbackHostHeader reports whether an HTTP Host header names localhost, 127.0.0.0/8, or ::1.
func isLoopbackHostHeader(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else {
		h = strings.Trim(h, "[]")
	}
	if idx := strings.IndexByte(h, '%'); idx > 0 {
		h = h[:idx]
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// requestAuditActor derives a sanitized non-secret operator identifier for SHA-256 ledger entries.
func requestAuditActor(r *http.Request) string {
	if r == nil {
		return "web:unknown"
	}
	if _, fromHeader := extractRequestCredential(r); fromHeader {
		return "web:bearer"
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return "web:session"
	}
	if OnThisComputer(r) {
		return "web:loopback"
	}
	return "web:operator"
}
