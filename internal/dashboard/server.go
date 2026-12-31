package dashboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard/assets"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Config configures the KYUU Web Dashboard / Interactive Console server.
// By default EnableInteractive is false, keeping all mutation endpoints strictly fail-closed (405).
type Config struct {
	Store                     *store.Store
	Vault                     *security.Vault
	Ledger                    *security.Ledger
	AuthTokenVaultRef         string
	AuthToken                 string
	AllowLoopbackWithoutToken bool
	AppConfig                 *core.Config
	Locale                    string
	Theme                     string
	Accent                    ui.AccentName
	AccentStyle               ui.AccentStyle
	Now                       func() time.Time
	ZeroTrustEvaluator        func(core.EvalContext, []core.Finding) core.ZeroTrustScore
	EnableInteractive         bool
	Console                   ConsoleController
	Chat                      ChatController
	Audits                    Audits         // nil when this process has nothing to audit
	Abuse                     AbuseDesk      // nil when this process prepares no reports
	Servers                   ServerDesk     // nil when this process cannot change its servers
	Cloudflare                CloudflareDesk // nil when this process cannot connect Cloudflare
	Sites                     SiteDesk       // nil when this process cannot look at sites
	Trust                     TrustDesk      // nil when this process cannot change its trusted keys
	Upkeep                    UpkeepDesk     // nil when this process cannot keep itself in order
	Sample                    bool           // the servers are those of kyuu demo
	// Locked reports whether this process asks for the passphrase of the vault in its terminal, without which it cannot
	// audit the servers in kyuu.yaml.
	Locked func() bool
	// Coverage says what the last audit read. The default is that of Store, which does not know the servers
	// in kyuu.yaml that were never audited.
	Coverage func(context.Context) (core.Coverage, error)
	// LoginDecoys returns the fake logins on the servers and whether KYUU sees their use, also for a read-only page.
	LoginDecoys func(context.Context) ([]HomeLoginDecoy, error)
	// OnUse is called for each request of somebody who signed in, with their address. Behind a proxy it is not known.
	OnUse func(netip.Addr)
	// Command returns a KYUU command for the config file of this process, ready to paste into a shell.
	Command func(args ...string) string
	// Reverse asks the DNS for the names of an address. Without it, only the name of a server says at which provider it is.
	Reverse func(ctx context.Context, ip string) ([]string, error)
	// PicturesDir holds the pictures of home pages, as <site>.jpg.
	PicturesDir string
	// BoardURL overrides the public board.json URL in tests. Empty uses board.PublicURL.
	BoardURL string
}

// Server serves the offline embedded Web Console UI, telemetry JSON/SSE API, and opt-in interactive controls.
type Server struct {
	cfg         Config
	bundle      LocaleBundle
	theme       string
	accent      ui.AccentName
	accentStyle ui.AccentStyle
	stream      *EventBus
	mux         *http.ServeMux
	closing     chan struct{} // closed by CloseStreams
	closeOnce   sync.Once
	boardMu     sync.Mutex
	boardCache  *cachedBoard
	reverseMu   sync.Mutex
	reverse     map[string]string // the provider of an address, empty until it is known
	guesses     guesses
}

// NewServer validates configuration (including strict accent constraints) and constructs a Dashboard Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("dashboard: store is required")
	}
	if cfg.EnableInteractive && cfg.Ledger == nil {
		return nil, errors.New("dashboard: audit ledger is required when interactive controls are enabled")
	}
	accent, err := NormalizeAccent(string(cfg.Accent))
	if err != nil {
		return nil, err
	}
	accentStyle, err := NormalizeAccentStyle(string(cfg.AccentStyle))
	if err != nil {
		return nil, err
	}
	theme := NormalizeThemeMode(cfg.Theme)
	locale := strings.TrimSpace(cfg.Locale)
	if locale == "" {
		locale = string(i18n.LocaleEN)
	}
	if cfg.Coverage == nil {
		cfg.Coverage = cfg.Store.Coverage
	}

	s := &Server{
		cfg:         cfg,
		bundle:      BuildLocaleBundle(locale),
		theme:       theme,
		accent:      accent,
		accentStyle: accentStyle,
		mux:         http.NewServeMux(),
		closing:     make(chan struct{}),
	}
	if s.tokenUnreadable() {
		return nil, fmt.Errorf("dashboard: the vault has no token for dashboard.auth_token_vault_ref (kyuu vault set %s)", strings.TrimSpace(cfg.AuthTokenVaultRef))
	}
	s.stream = NewEventBus(s.now)
	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler wrapped with security headers, read-only method guard, and auth middleware.
func (s *Server) Handler() http.Handler {
	return s
}

func (s *Server) now() time.Time {
	if s.cfg.Now != nil {
		t := s.cfg.Now()
		if !t.IsZero() {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}

// ServeHTTP enforces strict security headers, method guards (fail-closed read-only by default),
// and token/loopback authentication before routing.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	isAsset := strings.HasPrefix(r.URL.Path, "/assets/")
	applySecurityHeaders(w, isAsset)

	if r.URL.Path == signInPath {
		s.handleSignIn(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if r.Method != http.MethodPost || !isWriteRoute(r.URL.Path) || !s.interactiveEnabled() {
			w.Header().Set("Allow", "GET, HEAD")
			s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
	}

	// The page to sign in needs the assets. They are the same in every KYUU.
	ok, wait := s.checkAuthorized(w, r)
	switch {
	case wait > 0:
		s.writeWait(w, wait)
		return
	case !ok && !isAsset:
		s.writeUnauthorized(w, r)
		return
	}
	if addr := directAddr(r); ok && addr.IsValid() && s.cfg.OnUse != nil {
		s.cfg.OnUse(addr)
	}

	s.mux.ServeHTTP(w, r)
}

func isWriteRoute(path string) bool {
	if path == "/api/v1/audits" || path == "/api/v1/chats" || path == "/api/v1/servers" || path == "/api/v1/cloudflare" || path == "/api/v1/sites" || path == "/api/v1/board" || path == "/api/v1/trust" || path == "/api/v1/labels" {
		return true
	}
	for _, prefix := range []string{"/api/v1/enforcement/", "/api/v1/missions/", "/api/v1/chats/", "/api/v1/settings/", "/api/v1/intrusions/", "/api/v1/alerts/", "/api/v1/abuse/", "/api/v1/servers/", "/api/v1/cloudflare/", "/api/v1/upkeep/"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/assets/", s.handleAsset)
	s.mux.HandleFunc("/api/v1/upkeep/", s.handleAPIUpkeep)

	s.mux.HandleFunc("/api/v1/home", s.handleAPIHome)
	s.mux.HandleFunc("/api/v1/board", s.handleAPIBoard)
	s.mux.HandleFunc("/api/v1/audits", s.handleAPIAudits)
	s.mux.HandleFunc("/api/v1/chats", s.handleAPIChats)
	s.mux.HandleFunc("/api/v1/chats/", s.handleAPIChats)
	s.mux.HandleFunc("/api/v1/settings/", s.handleAPISettings)
	s.mux.HandleFunc("/api/v1/intrusions/", s.handleAPIIntrusionStep)
	s.mux.HandleFunc("/api/v1/alerts/", s.handleAPIAlerts)
	s.mux.HandleFunc("/api/v1/abuse/", s.handleAPIAbuse)
	s.mux.HandleFunc("/api/v1/servers", s.handleAPIServers)
	s.mux.HandleFunc("/api/v1/servers/", s.handleAPIServers)
	s.mux.HandleFunc("/api/v1/cloudflare", s.handleAPICloudflare)
	s.mux.HandleFunc("/api/v1/cloudflare/", s.handleAPICloudflare)
	s.mux.HandleFunc("/api/v1/sites", s.handleAPISites)
	s.mux.HandleFunc("/api/v1/sites/", s.handleAPISites)
	s.mux.HandleFunc("/api/v1/trust", s.handleAPITrust)
	s.mux.HandleFunc("/api/v1/labels", s.handleAPILabel)
	s.mux.HandleFunc("/api/v1/pictures/", s.handleAPIPicture)
	s.mux.HandleFunc("/api/v1/overview", s.handleAPIOverview)
	s.mux.HandleFunc("/api/v1/topology", s.handleAPITopology)
	s.mux.HandleFunc("/api/v1/findings", s.handleAPIFindings)
	s.mux.HandleFunc("/api/v1/findings/", s.handleAPIFindingByID)
	s.mux.HandleFunc("/api/v1/defense", s.handleAPIDefense)
	s.mux.HandleFunc("/api/v1/stream", s.handleAPIStream)
	s.mux.HandleFunc("/api/v1/enforcement/", s.handleAPIEnforcementAction)
	s.mux.HandleFunc("/api/v1/missions/", s.handleAPIMissions)
	s.mux.HandleFunc("/api/v1/traps", s.handleAPITraps)
	s.mux.HandleFunc("/api/v1/recon", s.handleAPIRecon)
	s.mux.HandleFunc("/api/v1/i18n/en", s.handleAPII18nEN)
	s.mux.HandleFunc("/api/v1/i18n/", s.handleAPII18nLocale)

	s.mux.HandleFunc("/findings/", s.handleFindingDetailPage)
	s.mux.HandleFunc("/levels", func(w http.ResponseWriter, r *http.Request) {
		s.writePage(w, r, levelsTemplate, http.StatusOK, shellData{})
	})
	s.mux.HandleFunc("/", s.handleIndexPage)
}

var assetTypes = map[string]string{
	".css":  "text/css; charset=utf-8",
	".js":   "application/javascript; charset=utf-8",
	".png":  "image/png",
	".svg":  "image/svg+xml",
	".webp": "image/webp",
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	contentType, ok := assetTypes[path.Ext(r.URL.Path)]
	data, err := assets.FS.ReadFile(strings.TrimPrefix(r.URL.Path, "/assets/"))
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("ETag", fmt.Sprintf(`"%x"`, sha256.Sum256(data)))
	if path.Ext(r.URL.Path) == ".png" { // the page draws the logo again while KYUU does not answer
		w.Header().Set("Cache-Control", "private, max-age=86400")
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

func (s *Server) handleAPIOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/overview" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	overview, err := s.buildOverview(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, overview)
}

func (s *Server) handleAPIFindings(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/findings" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	q := r.URL.Query()
	filter := store.FindingFilter{
		TargetHost: strings.TrimSpace(q.Get("host")),
		Module:     strings.TrimSpace(q.Get("module")),
	}
	if scope := core.AssetScope(strings.TrimSpace(q.Get("scope"))); scope.Valid() {
		filter.Scope = scope
	}
	if rawActive := strings.ToLower(strings.TrimSpace(q.Get("active_only"))); rawActive == "true" || rawActive == "1" {
		filter.ActiveOnly = true
	}
	if rawStatus := strings.TrimSpace(q.Get("status")); rawStatus != "" {
		for _, part := range strings.Split(rawStatus, ",") {
			st := core.FindingStatus(strings.TrimSpace(part))
			if st.Valid() {
				filter.Statuses = append(filter.Statuses, st)
			}
		}
	}

	rawFindings, err := s.cfg.Store.ListFindings(r.Context(), filter)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}

	sevFilter := strings.ToUpper(strings.TrimSpace(q.Get("severity")))
	views := make([]FindingView, 0, len(rawFindings))
	for _, f := range rawFindings {
		if sevFilter != "" && string(f.Severity) != sevFilter {
			continue
		}
		views = append(views, s.buildFindingView(f))
	}

	s.writeJSON(w, http.StatusOK, FindingsResponse{
		Total:    len(views),
		Findings: views,
	})
}

func (s *Server) handleAPIFindingByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/findings/")
	id = strings.Trim(id, "/")
	if id == "" || strings.Contains(id, "/") {
		s.writeJSONError(w, http.StatusNotFound, s.bundle.msg(KeyErrorNotFound))
		return
	}
	finding, err := s.cfg.Store.GetFinding(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.writeJSONError(w, http.StatusNotFound, s.bundle.msg(KeyErrorNotFound))
			return
		}
		if errors.Is(err, store.ErrAmbiguousShortID) {
			s.writeJSONError(w, http.StatusConflict, "Ambiguous short finding ID")
			return
		}
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, s.buildFindingView(*finding))
}

func (s *Server) handleAPITraps(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/traps" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	resp, err := s.buildTraps(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAPIRecon(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/recon" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	resp, err := s.buildRecon(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAPII18nEN(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/i18n/en" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	s.writeJSON(w, http.StatusOK, BuildLocaleBundle("en"))
}

func (s *Server) handleAPII18nLocale(w http.ResponseWriter, r *http.Request) {
	loc := strings.TrimPrefix(r.URL.Path, "/api/v1/i18n/")
	loc = strings.Trim(loc, "/")
	if loc == "" || strings.Contains(loc, "/") {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	s.writeJSON(w, http.StatusOK, BuildLocaleBundle(loc))
}

func (s *Server) resolveAppearanceQuery(r *http.Request) (theme string, accent ui.AccentName, style ui.AccentStyle, err error) {
	q := r.URL.Query()
	theme = s.theme
	if rawT := strings.TrimSpace(q.Get("theme")); rawT != "" {
		theme = NormalizeThemeMode(rawT)
	}
	accent = s.accent
	if rawA := strings.TrimSpace(q.Get("accent")); rawA != "" {
		accent, err = NormalizeAccent(rawA)
		if err != nil {
			return "", "", "", err
		}
	}
	style = s.accentStyle
	if rawS := strings.TrimSpace(q.Get("style")); rawS != "" {
		style, err = NormalizeAccentStyle(rawS)
		if err != nil {
			return "", "", "", err
		}
	}
	return theme, accent, style, nil
}

func (s *Server) handleIndexPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		s.writePage(w, r, shellTemplate, http.StatusOK, shellData{})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	s.writePage(w, r, shellTemplate, http.StatusNotFound, shellData{Missing: "page"})
}

// handleFindingDetailPage opens one alert. Chat cards link here (/findings/{id}).
func (s *Server) handleFindingDetailPage(w http.ResponseWriter, r *http.Request) {
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/findings/"), "/")
	if id == "" || strings.Contains(id, "/") {
		s.writePage(w, r, shellTemplate, http.StatusNotFound, shellData{Missing: "alert"})
		return
	}
	finding, err := s.cfg.Store.GetFinding(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrAmbiguousShortID):
		s.writePage(w, r, shellTemplate, http.StatusConflict, shellData{Missing: "alert"})
	case err != nil:
		s.writePage(w, r, shellTemplate, http.StatusNotFound, shellData{Missing: "alert"})
	default:
		s.writePage(w, r, shellTemplate, http.StatusOK, shellData{Open: finding.ShortID()})
	}
}

func (s *Server) writePage(w http.ResponseWriter, r *http.Request, shell *template.Template, status int, data shellData) {
	theme, accent, style, err := s.resolveAppearanceQuery(r)
	if err != nil {
		http.Error(w, "Invalid appearance parameter", http.StatusBadRequest)
		return
	}
	data.Lang = s.cfg.Locale
	data.Theme = "light"
	if theme == "dark" {
		data.Theme = "dark"
	}
	data.Accent = string(accent)
	data.AccentStyle = string(style)
	var page bytes.Buffer
	if err := shell.Execute(&page, data); err != nil {
		http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(page.Bytes())
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(payload)
}

func (s *Server) writeJSONError(w http.ResponseWriter, status int, message string) {
	s.writeJSON(w, status, map[string]string{
		"error": ui.SanitizeCopy(message),
	})
}
