package dashboard

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/topology"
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

	s := &Server{
		cfg:         cfg,
		bundle:      BuildLocaleBundle(locale),
		theme:       theme,
		accent:      accent,
		accentStyle: accentStyle,
		mux:         http.NewServeMux(),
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

	isInteractiveWriteRoute := strings.HasPrefix(r.URL.Path, "/api/v1/enforcement/") ||
		strings.HasPrefix(r.URL.Path, "/api/v1/missions/")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if r.Method != http.MethodPost || !isInteractiveWriteRoute || !s.interactiveEnabled() {
			w.Header().Set("Allow", "GET, HEAD")
			s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
	}

	if !s.checkAuthorized(w, r) {
		s.writeUnauthorized(w, r)
		return
	}

	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/assets/styles.css", s.handleStylesCSS)
	s.mux.HandleFunc("/assets/app.js", s.handleAppJS)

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
	s.mux.HandleFunc("/", s.handleIndexPage)
}

func (s *Server) handleStylesCSS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/assets/styles.css" {
		http.NotFound(w, r)
		return
	}
	data, err := embeddedAssets.ReadFile("assets/styles.css")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) handleAppJS(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/assets/app.js" {
		http.NotFound(w, r)
		return
	}
	data, err := embeddedAssets.ReadFile("assets/app.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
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

func (s *Server) basePageData(r *http.Request) (PageData, error) {
	theme, accent, style, err := s.resolveAppearanceQuery(r)
	if err != nil {
		return PageData{}, err
	}
	return PageData{
		Lang:        s.bundle.Locale,
		ThemeMode:   theme,
		Accent:      string(accent),
		AccentStyle: string(style),
		Interactive: s.interactiveEnabled(),
		Msg:         s.bundle.Messages,
	}, nil
}

func (s *Server) handleIndexPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.writeJSONError(w, http.StatusNotFound, "Not found")
			return
		}
		page, err := s.basePageData(r)
		if err != nil {
			http.Error(w, "Invalid appearance parameter", http.StatusBadRequest)
			return
		}
		page.ActiveNav = "overview"
		page.ViewMode = "not_found"
		page.PageTitle = s.bundle.msg(KeyPageOverview)
		page.NotFound = "Page not found"
		s.writeHTML(w, r, http.StatusNotFound, page)
		return
	}

	page, err := s.basePageData(r)
	if err != nil {
		http.Error(w, "Invalid appearance parameter", http.StatusBadRequest)
		return
	}

	view := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("view")))
	switch view {
	case "topology":
		topoResp, err := s.buildTopology(r.Context(), topology.FilterOptions{})
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		page.ActiveNav = "topology"
		page.ViewMode = "topology"
		page.PageTitle = s.bundle.msg(KeyPageTopology)
		page.Topology = &topoResp
	case "defense":
		defResp, err := s.buildDefense(r.Context())
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		page.ActiveNav = "defense"
		page.ViewMode = "defense"
		page.PageTitle = s.bundle.msg(KeyPageDefense)
		page.Defense = &defResp
	case "findings":
		rawFindings, err := s.cfg.Store.ListFindings(r.Context(), store.FindingFilter{})
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		views := make([]FindingView, 0, len(rawFindings))
		for _, f := range rawFindings {
			views = append(views, s.buildFindingView(f))
		}
		page.ActiveNav = "findings"
		page.ViewMode = "findings"
		page.PageTitle = s.bundle.msg(KeyPageFindings)
		page.Findings = &FindingsResponse{Total: len(views), Findings: views}
	case "traps":
		trapsResp, err := s.buildTraps(r.Context())
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		page.ActiveNav = "traps"
		page.ViewMode = "traps"
		page.PageTitle = s.bundle.msg(KeyPageTraps)
		page.Traps = &trapsResp
	case "recon":
		reconResp, err := s.buildRecon(r.Context())
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		page.ActiveNav = "recon"
		page.ViewMode = "recon"
		page.PageTitle = s.bundle.msg(KeyPageRecon)
		page.Recon = &reconResp
	default:
		overview, err := s.buildOverview(r.Context())
		if err != nil {
			http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
			return
		}
		page.ActiveNav = "overview"
		page.ViewMode = "overview"
		page.PageTitle = s.bundle.msg(KeyPageOverview)
		page.Overview = &overview
	}

	s.writeHTML(w, r, http.StatusOK, page)
}

// handleFindingDetailPage serves SSR + SPA deep links (/findings/{id}) for MinimalDetail chat cards.
func (s *Server) handleFindingDetailPage(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/findings/")
	id = strings.Trim(id, "/")
	page, err := s.basePageData(r)
	if err != nil {
		http.Error(w, "Invalid appearance parameter", http.StatusBadRequest)
		return
	}
	page.ActiveNav = "findings"

	if id == "" || strings.Contains(id, "/") {
		page.ViewMode = "not_found"
		page.PageTitle = s.bundle.msg(KeyPageFindingDetail)
		page.NotFound = s.bundle.msg(KeyErrorNotFound)
		s.writeHTML(w, r, http.StatusNotFound, page)
		return
	}

	finding, err := s.cfg.Store.GetFinding(r.Context(), id)
	if err != nil {
		page.ViewMode = "not_found"
		page.PageTitle = s.bundle.msg(KeyPageFindingDetail)
		page.NotFound = s.bundle.msg(KeyErrorNotFound)
		status := http.StatusNotFound
		if errors.Is(err, store.ErrAmbiguousShortID) {
			status = http.StatusConflict
			page.NotFound = "Ambiguous short finding ID"
		}
		s.writeHTML(w, r, status, page)
		return
	}

	detail := s.buildFindingView(*finding)
	page.ViewMode = "finding_detail"
	page.PageTitle = detail.Title
	page.Detail = &detail
	s.writeHTML(w, r, http.StatusOK, page)
}

func (s *Server) writeHTML(w http.ResponseWriter, r *http.Request, status int, page PageData) {
	rendered, err := renderPageHTML(page)
	if err != nil {
		http.Error(w, s.bundle.msg(KeyErrorLoadFailed), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(rendered)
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
