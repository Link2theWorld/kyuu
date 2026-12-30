package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// CollectorIDEntraSignIns is the plugin ID of the opt-in read-only Entra ID sign-in log collector.
	CollectorIDEntraSignIns = "idp.entra_id_sign_ins"
	// CollectorIDOktaSignIns is the plugin ID of the opt-in read-only Okta System Log collector.
	CollectorIDOktaSignIns = "idp.okta_sign_ins"

	// SourceKindIdPSignIns is the core.SourceFailure kind of sign-in log sources. It differs from
	// core.SourceKindIdP so that a missing log permission does not hold back findings built from the
	// user inventory.
	SourceKindIdPSignIns = "idp_sign_in_logs"

	// 1,000 is the maximum page size of both APIs:
	// https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0
	// https://developer.okta.com/docs/api/openapi/okta-management/management/tags/systemlog/other/listlogevents
	signInPageSize = 1000
	// Sign-in records carry conditional access and device details; a full page exceeds maxCloudResponseBytes.
	maxSignInPageBytes = 32 << 20
	maxSignInPages     = 1000
	maxNextLinkBytes   = 8 << 10

	// signInClockSkew widens the upper time bound and the order comparison between two logs.
	signInClockSkew = 5 * time.Minute

	// Graph allows five requests per 10 seconds per app and tenant on the reporting endpoints:
	// https://learn.microsoft.com/en-us/graph/throttling-limits (identity and access reports)
	graphReportRequests = 5
	graphReportWindow   = 10 * time.Second

	maxSignInRetries      = 5
	maxSignInRetryWait    = 2 * time.Minute
	signInCollectionLimit = 10 * time.Minute
	// Okta ends a System Log query after 30 seconds: https://developer.okta.com/docs/reference/system-log-query/
	signInRequestTimeout = 60 * time.Second
	oktaSlowWait         = 30 * time.Second

	// Entra ID logs this user ID for names that are not in the directory.
	zeroGUID = "00000000-0000-0000-0000-000000000000"

	permissionEntraAuditLog = "AuditLog.Read.All"
	permissionOktaLogs      = "okta.logs.read"
	licenseEntraP1          = "Microsoft Entra ID P1"
)

// SignInLogCollectorConfig configures the sign-in log collector of one Entra ID tenant or Okta org.
type SignInLogCollectorConfig struct {
	Provider      string // entra_id or okta
	TenantID      string // Entra ID
	OrgName       string // Okta
	BaseURL       string // Entra ID default https://graph.microsoft.com/v1.0
	AuthScheme    string // Okta: "SSWS" (default) or "Bearer"
	Vault         *security.Vault
	TokenVaultRef string
	HTTPClient    *http.Client
	Settings      core.IdPSignInSettings
	Now           func() time.Time
	// Sleep waits between requests; nil uses a timer.
	Sleep func(context.Context, time.Duration) error
}

// SignInLogCollector reads sign-in and audit logs with GET requests, runs the sign-in detections in memory,
// and returns one fact per detection, and one per service principal with the networks it signed in from. Log
// events are not stored.
type SignInLogCollector struct {
	cfg SignInLogCollectorConfig
}

// NewSignInLogCollector constructs a SignInLogCollector.
func NewSignInLogCollector(cfg SignInLogCollectorConfig) (*SignInLogCollector, error) {
	cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	switch cfg.Provider {
	case "entra_id":
		if base == "" {
			base = "https://graph.microsoft.com/v1.0"
		}
	case "okta":
		if base == "" {
			if strings.TrimSpace(cfg.OrgName) == "" {
				return nil, errors.New("cloud: okta base_url or org_name is required")
			}
			base = fmt.Sprintf("https://%s.okta.com", strings.TrimSpace(cfg.OrgName))
		}
		if strings.TrimSpace(cfg.AuthScheme) == "" {
			cfg.AuthScheme = "SSWS"
		}
	default:
		return nil, fmt.Errorf("cloud: sign-in logs are available for entra_id and okta, not %q", cfg.Provider)
	}
	if err := checkSignInBaseURL(base); err != nil {
		return nil, err
	}
	cfg.BaseURL = base
	if cfg.Settings.MaxEvents == 0 {
		settings, err := core.IdPSignInLogsConfig{}.Resolve()
		if err != nil {
			return nil, err
		}
		settings.ServicePrincipalsBeta = cfg.Settings.ServicePrincipalsBeta
		cfg.Settings = settings
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepContext
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: signInRequestTimeout}
	}
	cfg.HTTPClient = withoutRedirects(cfg.HTTPClient)
	return &SignInLogCollector{cfg: cfg}, nil
}

// withoutRedirects reports a redirect as an error, so the token is only ever sent to the configured host.
func withoutRedirects(c *http.Client) *http.Client {
	client := *c
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

// checkSignInBaseURL accepts https, and http on a loopback address only.
func checkSignInBaseURL(base string) error {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("cloud: sign-in log base_url is not a valid URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || (err == nil && ip.IsLoopback())) {
		return nil
	}
	return errors.New("cloud: sign-in log base_url must use https")
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *SignInLogCollector) ID() string {
	if c.cfg.Provider == "okta" {
		return CollectorIDOktaSignIns
	}
	return CollectorIDEntraSignIns
}

// Collect returns the detections of the lookback window. When a log could not be read in full it returns
// the detections from the part that was read together with an error that names what is Not assessed.
func (c *SignInLogCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := resolveVaultCredential(c.cfg.Vault, c.cfg.TokenVaultRef)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(c.cfg.BaseURL)
	if err != nil {
		return nil, errors.New("cloud: sign-in log base_url is not a valid URL")
	}
	s := &signInSession{
		client:   c.cfg.HTTPClient,
		base:     base,
		provider: c.cfg.Provider,
		auth:     "Bearer " + token,
		sleep:    c.cfg.Sleep,
		max:      c.cfg.Settings.MaxEvents,
		texts:    make(map[string]string),
		needs:    permissionEntraAuditLog,
		reports:  c.cfg.Provider == "entra_id",
	}
	if c.cfg.Provider == "okta" {
		s.auth, s.needs = strings.TrimSpace(c.cfg.AuthScheme)+" "+token, permissionOktaLogs
	}
	now := c.cfg.Now().UTC().Truncate(time.Second)
	s.since, s.until = now.Add(-c.cfg.Settings.Lookback), now.Add(signInClockSkew)

	readCtx, cancel := context.WithTimeout(ctx, signInCollectionLimit)
	defer cancel()
	var data signInData
	var gaps []signInGap
	if c.cfg.Provider == "okta" {
		data, gaps = s.readOkta(readCtx)
	} else {
		data, gaps = s.readEntra(readCtx, c.cfg.Settings.ServicePrincipalsBeta)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "idp:" + c.cfg.Provider + ":sign_in_logs"
	}
	tenant := c.cfg.TenantID
	if c.cfg.Provider == "okta" {
		tenant = c.cfg.OrgName
	}
	data.since = s.since
	found := detectSignInThreats(data, c.cfg.Settings)
	tenant = cleanLogText(tenant, 128)
	facts := found.facts(c.ID(), targetID, map[string]any{
		"provider":       c.cfg.Provider,
		"tenant_id":      tenant,
		"lookback_hours": int(c.cfg.Settings.Lookback / time.Hour),
	})
	facts = append(facts, appNetworkFacts(c.ID(), targetID, observeAppNetworks(data.apps, c.cfg.Provider, tenant), now)...)
	for i := range facts {
		facts[i].CollectedAt = now
	}
	return facts, signInGapError(gaps)
}

// signInGap describes one log, or its older part, that was not read.
type signInGap struct {
	log    string
	before time.Time // set when the newer part was read
	reason string
}

// signInGapError joins gaps with the same reason: "<log>, <log> Not assessed · <reason>; ...".
func signInGapError(gaps []signInGap) error {
	if len(gaps) == 0 {
		return nil
	}
	var order []string
	logs := make(map[string][]string)
	for _, g := range gaps {
		name := g.log
		if !g.before.IsZero() {
			name += " before " + g.before.UTC().Format(time.RFC3339)
		}
		if logs[g.reason] == nil {
			order = append(order, g.reason)
		}
		logs[g.reason] = mergeUniqueStrings(logs[g.reason], []string{name})
	}
	parts := make([]string, 0, len(order))
	for _, reason := range order {
		parts = append(parts, strings.Join(logs[reason], ", ")+" Not assessed · "+reason)
	}
	return errors.New(strings.Join(parts, "; "))
}

// ============================================================================
// HTTP: GET only, paging, throttling
// ============================================================================

type signInSession struct {
	client       *http.Client
	base         *url.URL
	provider     string
	auth         string
	sleep        func(context.Context, time.Duration) error
	max          int
	needs        string // the permission that a refused request lacks
	reports      bool   // the requests go to the reporting endpoints of Graph
	since, until time.Time
	recent       []time.Time       // start times of the last graphReportRequests requests
	notBefore    time.Time         // earliest start of the next request
	texts        map[string]string // interned client and app names
}

// signInPage is what decode reports for one page.
type signInPage struct {
	events int
	oldest time.Time
	next   string
}

// read follows next-page links from endpoint, newest event first, and returns the gap when it stops early.
func (s *signInSession) read(ctx context.Context, log string, endpoint *url.URL, decode func([]byte, http.Header) (signInPage, error)) *signInGap {
	var oldest time.Time
	total := 0
	gap := func(reason string) *signInGap {
		if ctx.Err() != nil {
			reason = "time limit of " + signInCollectionLimit.String() + " reached"
		}
		return &signInGap{log: log, before: oldest, reason: reason}
	}
	seen := make(map[string]bool)
	for page, next := 0, endpoint; ; page++ {
		if page == maxSignInPages {
			return gap(fmt.Sprintf("limit of %d pages reached", maxSignInPages))
		}
		if seen[next.String()] {
			return gap("next-page link repeats")
		}
		seen[next.String()] = true
		body, header, err := s.get(ctx, next)
		if err != nil {
			return gap(err.Error())
		}
		p, err := decode(body, header)
		if err != nil {
			return gap(err.Error())
		}
		total += p.events
		if !p.oldest.IsZero() && (oldest.IsZero() || p.oldest.Before(oldest)) {
			oldest = p.oldest
		}
		if p.next == "" {
			return nil
		}
		if total >= s.max {
			return gap(fmt.Sprintf("max_events %d reached", s.max))
		}
		if next, err = nextSignInPage(endpoint, p.next); err != nil {
			return gap(err.Error())
		}
	}
}

// each reads a list to its last page. decode returns the link to the next one.
func (s *signInSession) each(ctx context.Context, first, needs string, decode func([]byte, http.Header) (next string, err error)) error {
	endpoint, err := url.Parse(first)
	if err != nil {
		return errors.New("base_url is not a valid URL")
	}
	s.needs = needs
	seen := make(map[string]bool)
	for next := endpoint; ; {
		if seen[next.String()] || len(seen) == maxSignInPages {
			return errors.New("the list has no end")
		}
		seen[next.String()] = true
		body, header, err := s.get(ctx, next)
		if err != nil {
			return err
		}
		link, err := decode(body, header)
		if err != nil || link == "" {
			return err
		}
		if next, err = nextSignInPage(endpoint, link); err != nil {
			return err
		}
	}
}

// nextSignInPage accepts a next-page link only for the scheme, host, and path of the first request.
func nextSignInPage(endpoint *url.URL, raw string) (*url.URL, error) {
	if len(raw) > maxNextLinkBytes {
		return nil, errors.New("next-page link is too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("next-page link is not a valid URL")
	}
	if u.User != nil || !strings.EqualFold(u.Scheme, endpoint.Scheme) || !strings.EqualFold(hostWithPort(u), hostWithPort(endpoint)) {
		return nil, errors.New("next-page link points to another host and was not followed")
	}
	// Graph answers a signIns request with a link to auditLogs/signins.
	if !strings.EqualFold(u.EscapedPath(), endpoint.EscapedPath()) {
		return nil, errors.New("next-page link points to another path and was not followed")
	}
	return u, nil
}

func hostWithPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[strings.ToLower(u.Scheme)]
	}
	return u.Hostname() + ":" + port
}

// get sends one GET and retries throttled or temporarily unavailable responses after the time the server asks for.
func (s *signInSession) get(ctx context.Context, u *url.URL) ([]byte, http.Header, error) {
	for attempt := 0; ; attempt++ {
		if err := s.pace(ctx); err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, nil, errors.New("request could not be built")
		}
		req.Header.Set("Authorization", s.auth)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "kyuu-readonly-collector/0.3")
		resp, err := s.client.Do(req)
		if err != nil {
			// url.Error repeats the whole query string; the cause is enough.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, nil, fmt.Errorf("request failed: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSignInPageBytes+1))
		_ = resp.Body.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("response could not be read: %w", err)
		}
		if len(body) > maxSignInPageBytes {
			return nil, nil, fmt.Errorf("response is larger than %d MiB", maxSignInPageBytes>>20)
		}
		if resp.StatusCode == http.StatusOK {
			s.oktaHeadroom(resp.Header)
			return body, resp.Header, nil
		}
		switch busy := s.oktaTooSlow(resp.StatusCode, body); {
		case busy, resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
			wait := retryDelay(resp.Header, attempt)
			if busy {
				wait = max(wait, oktaSlowWait<<attempt)
			}
			if attempt < maxSignInRetries && wait <= maxSignInRetryWait {
				if err := s.sleep(ctx, wait); err != nil {
					return nil, nil, err
				}
				continue
			}
			if busy {
				return nil, nil, errors.New("Okta could not answer in time (HTTP 500)")
			}
			return nil, nil, fmt.Errorf("throttled (HTTP %d, retry after %s)", resp.StatusCode, wait)
		}
		return nil, nil, s.statusError(resp.StatusCode, body)
	}
}

// oktaTooSlow reports an answer with HTTP 500 after which Okta asks to try again: a log query that ran out of its 30
// seconds, or an error of its own. https://developer.okta.com/docs/reference/system-log-query/
func (s *signInSession) oktaTooSlow(status int, body []byte) bool {
	var answer struct {
		ErrorCode string `json:"errorCode"`
	}
	return s.provider == "okta" && status == http.StatusInternalServerError && json.Unmarshal(body, &answer) == nil &&
		(answer.ErrorCode == "E0000009" || answer.ErrorCode == "E0000053")
}

// pace keeps Graph requests inside the documented reporting limit and applies oktaHeadroom.
func (s *signInSession) pace(ctx context.Context) error {
	wait := time.Until(s.notBefore)
	if s.reports && len(s.recent) == graphReportRequests {
		wait = graphReportWindow - time.Since(s.recent[0])
		s.recent = s.recent[1:]
	}
	if wait > 0 {
		if err := s.sleep(ctx, wait); err != nil {
			return err
		}
	}
	if s.reports {
		s.recent = append(s.recent, time.Now())
	}
	return nil
}

// oktaHeadroom delays the next request to the next rate-limit window when less than a tenth of an allowance of the
// organization is left, so that other programs keep working. The System Log allows 20 to 120 requests per minute by plan,
// and one token half of that: https://developer.okta.com/docs/reference/rl-global-mgmt/
func (s *signInSession) oktaHeadroom(h http.Header) {
	limit, err1 := strconv.Atoi(h.Get("X-Rate-Limit-Limit"))
	remaining, err2 := strconv.Atoi(h.Get("X-Rate-Limit-Remaining"))
	if s.provider != "okta" || err1 != nil || err2 != nil || limit <= 0 || remaining*10 >= limit {
		return
	}
	if wait, ok := untilRateLimitReset(h); ok && wait <= maxSignInRetryWait {
		s.notBefore = time.Now().Add(wait)
	}
}

// retryDelay reads Retry-After (Graph: https://learn.microsoft.com/en-us/graph/throttling), then Okta's
// X-Rate-Limit-Reset (https://developer.okta.com/docs/reference/rl-best-practices/), and falls back to
// exponential backoff.
func retryDelay(h http.Header, attempt int) time.Duration {
	if raw := strings.TrimSpace(h.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
			return max(time.Duration(min(secs, 24*3600))*time.Second, time.Second)
		}
		if at, err := http.ParseTime(raw); err == nil {
			return max(at.Sub(serverTime(h)), time.Second)
		}
	}
	if wait, ok := untilRateLimitReset(h); ok {
		return wait
	}
	return 2 * time.Second << attempt
}

func untilRateLimitReset(h http.Header) (time.Duration, bool) {
	reset, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-Rate-Limit-Reset")), 10, 64)
	if err != nil || reset <= 0 {
		return 0, false
	}
	return max(time.Unix(reset, 0).Sub(serverTime(h))+time.Second, time.Second), true
}

// serverTime is the response's Date header, so a wrong local clock does not change the wait.
func serverTime(h http.Header) time.Time {
	if at, err := http.ParseTime(h.Get("Date")); err == nil {
		return at
	}
	return time.Now()
}

var apiErrorCodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$`)

// statusError names the missing permission or license.
//
// Microsoft requires AuditLog.Read.All (https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0)
// and an Entra ID P1 or P2 license (https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0).
// The reference does not list the license error code. Authentication_RequestFromNonPremiumTenantOrB2CTenant is
// the one administrators report: https://learn.microsoft.com/en-us/answers/questions/1061639/graph-apis-which-require-p1-p2-license-are-failing
// Okta answers 403 with E0000006 when the scope or administrator role is missing.
func (s *signInSession) statusError(status int, body []byte) error {
	var graph struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var okta struct {
		ErrorCode string `json:"errorCode"`
	}
	code := ""
	if s.provider == "okta" {
		_ = json.Unmarshal(body, &okta)
		code = okta.ErrorCode
	} else {
		_ = json.Unmarshal(body, &graph)
		code = graph.Error.Code
	}
	detail := fmt.Sprintf("(HTTP %d)", status)
	if apiErrorCodePattern.MatchString(code) {
		detail = fmt.Sprintf("(HTTP %d %s)", status, code)
	}
	if s.provider == "entra_id" && status >= 400 && status < 500 &&
		(strings.Contains(code, "NonPremiumTenant") || strings.Contains(strings.ToLower(graph.Error.Message), "premium license")) {
		return fmt.Errorf("%s license missing %s", licenseEntraP1, detail)
	}
	switch {
	case status == http.StatusUnauthorized:
		return fmt.Errorf("access token rejected %s", detail)
	case status == http.StatusForbidden:
		return fmt.Errorf("permission %s missing %s", s.needs, detail)
	case status >= 300 && status < 400:
		return fmt.Errorf("redirect was not followed %s", detail)
	}
	return fmt.Errorf("request rejected %s", detail)
}

// eventTime parses a log timestamp; ok is false outside the requested window.
func (s *signInSession) eventTime(raw string, p *signInPage) (at time.Time, ok bool, err error) {
	at, err = time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return at, false, errors.New("malformed event time in response")
	}
	at = at.UTC()
	if at.Before(s.since) || at.After(s.until) {
		return at, false, nil
	}
	if p.oldest.IsZero() || at.Before(p.oldest) {
		p.oldest = at
	}
	return at, true, nil
}

func (s *signInSession) intern(text string) string {
	if v, ok := s.texts[text]; ok {
		return v
	}
	s.texts[text] = text
	return text
}

// ============================================================================
// Microsoft Graph
// ============================================================================

type graphSignIn struct {
	ID                     string `json:"id"`
	CreatedDateTime        string `json:"createdDateTime"`
	UserID                 string `json:"userId"`
	UserPrincipalName      string `json:"userPrincipalName"`
	AppID                  string `json:"appId"`
	AppDisplayName         string `json:"appDisplayName"`
	IPAddress              string `json:"ipAddress"`
	ClientAppUsed          string `json:"clientAppUsed"`
	UserAgent              string `json:"userAgent"`              // beta only
	AutonomousSystemNumber int64  `json:"autonomousSystemNumber"` // beta only
	ServicePrincipalID     string `json:"servicePrincipalId"`     // beta only
	ServicePrincipalName   string `json:"servicePrincipalName"`   // beta only
	AppOwnerTenantID       string `json:"appOwnerTenantId"`       // beta only
	CredentialType         string `json:"clientCredentialType"`   // beta only
	CredentialKeyID        string `json:"servicePrincipalCredentialKeyId"`
	Status                 struct {
		ErrorCode int64 `json:"errorCode"`
	} `json:"status"`
	DeviceDetail struct {
		OperatingSystem string `json:"operatingSystem"`
		Browser         string `json:"browser"`
	} `json:"deviceDetail"`
}

type graphAudit struct {
	ID                  string `json:"id"`
	ActivityDateTime    string `json:"activityDateTime"`
	ActivityDisplayName string `json:"activityDisplayName"`
	Result              string `json:"result"`
	InitiatedBy         struct {
		User *struct {
			ID                string `json:"id"`
			UserPrincipalName string `json:"userPrincipalName"`
			IPAddress         string `json:"ipAddress"`
		} `json:"user"`
		App *struct {
			AppID              string `json:"appId"`
			DisplayName        string `json:"displayName"`
			ServicePrincipalID string `json:"servicePrincipalId"`
		} `json:"app"`
	} `json:"initiatedBy"`
	TargetResources []struct {
		ID                 string `json:"id"`
		DisplayName        string `json:"displayName"`
		Type               string `json:"type"`
		ModifiedProperties []struct {
			DisplayName string `json:"displayName"`
			OldValue    string `json:"oldValue"`
			NewValue    string `json:"newValue"`
		} `json:"modifiedProperties"`
	} `json:"targetResources"`
}

// graphList decodes one Graph collection page. A response without a value list is not an empty log.
func graphList[T any](body []byte) ([]T, string, error) {
	var page struct {
		Value    *[]T   `json:"value"`
		NextLink string `json:"@odata.nextLink"`
	}
	if err := json.Unmarshal(body, &page); err != nil || page.Value == nil {
		return nil, "", errors.New("malformed JSON in response")
	}
	return *page.Value, page.NextLink, nil
}

func (s *signInSession) graphURL(base *url.URL, path, filter, extra string) *url.URL {
	u := *base
	u.Path = strings.TrimRight(base.Path, "/") + path
	u.RawPath = ""
	u.RawQuery = "$filter=" + strings.ReplaceAll(url.QueryEscape(filter), "+", "%20") +
		"&$top=" + strconv.Itoa(min(signInPageSize, s.max)) + extra
	return &u
}

func (s *signInSession) readEntra(ctx context.Context, servicePrincipals bool) (signInData, []signInGap) {
	var data signInData
	var gaps []signInGap
	add := func(g *signInGap) {
		if g != nil {
			gaps = append(gaps, *g)
		}
	}
	bounds := func(field string) string {
		return fmt.Sprintf("%s ge %s and %s le %s", field, s.since.Format(time.RFC3339), field, s.until.Format(time.RFC3339))
	}

	// v1.0 returns interactive user sign-ins, most recent first, and has no service principal sign-ins,
	// user agent, or ASN: https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0
	// The sign-ins that apps make for users in the background are in beta only and are not read. There are many of them,
	// and their failures alone would look like a spray: what tells one from old saved passwords is who signs in.
	add(s.read(ctx, "user sign-ins", s.graphURL(s.base, "/auditLogs/signIns", bounds("createdDateTime"), ""),
		s.graphSignIns(&data.users, false)))

	if servicePrincipals {
		// Service principal sign-ins need an explicit signInEventTypes filter, which only beta supports:
		// https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta
		const log = "service principal sign-ins"
		if beta := graphBetaBase(s.base); beta == nil {
			add(&signInGap{log: log, reason: "base_url has no /v1.0 or /beta path"})
		} else {
			filter := "(" + bounds("createdDateTime") + ") and signInEventTypes/any(t: t eq 'servicePrincipal')"
			add(s.read(ctx, log, s.graphURL(beta, "/auditLogs/signIns", filter, ""), s.graphSignIns(&data.apps, true)))
		}
	}

	// $filter supports eq, ge, le and startswith, and activityDateTime supports $orderby:
	// https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0
	// Activity names: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
	for _, activity := range []string{
		"activityDisplayName eq 'Add service principal credentials'",
		// "Update application - Certificates and secrets management"; the separator is a hyphen in the
		// reference and a dash in exported logs, so the suffix is compared after download.
		"startswith(activityDisplayName,'Update application')",
	} {
		add(s.read(ctx, "directory audit log", s.graphURL(s.base, "/auditLogs/directoryAudits",
			bounds("activityDateTime")+" and "+activity, "&$orderby=activityDateTime%20desc"), s.graphAudits(&data.keys)))
	}
	return data, gaps
}

func graphBetaBase(base *url.URL) *url.URL {
	path := strings.TrimRight(base.Path, "/")
	if strings.HasSuffix(path, "/beta") {
		return base
	}
	root, ok := strings.CutSuffix(path, "/v1.0")
	if !ok {
		return nil
	}
	u := *base
	u.Path, u.RawPath = root+"/beta", ""
	return &u
}

func (s *signInSession) graphSignIns(dst *[]signInEvent, servicePrincipals bool) func([]byte, http.Header) (signInPage, error) {
	seen := make(map[string]bool)
	return func(body []byte, _ http.Header) (signInPage, error) {
		items, next, err := graphList[graphSignIn](body)
		if err != nil {
			return signInPage{}, err
		}
		p := signInPage{events: len(items), next: next}
		for i := range items {
			it := &items[i]
			at, ok, err := s.eventTime(it.CreatedDateTime, &p)
			if err != nil {
				return p, err
			}
			if !ok || (it.ID != "" && seen[it.ID]) {
				continue
			}
			seen[it.ID] = true
			code := strconv.FormatInt(it.Status.ErrorCode, 10)
			for _, id := range []*string{&it.UserID, &it.ServicePrincipalID} {
				if *id == zeroGUID {
					*id = "" // Graph has nobody for it
				}
			}
			ev := signInEvent{at: at, code: code, asn: it.AutonomousSystemNumber}
			ev.addr, ev.group = signInSource(it.IPAddress)
			if servicePrincipals {
				switch {
				case code == "0":
					ev.outcome = signInSucceeded
				case entraSecretFailures[code]:
					ev.outcome = signInFailed
				default:
					continue
				}
				ev.user = identityKey(firstNonEmpty(it.AppID, it.ServicePrincipalID))
				ev.userID = it.ServicePrincipalID
				ev.name = s.intern(cleanLogText(firstNonEmpty(it.ServicePrincipalName, it.AppDisplayName, it.AppID), 128))
				ev.owner = s.intern(identityKey(it.AppOwnerTenantID))
				ev.keyless = it.CredentialType == "federatedIdentityCredential" || it.CredentialType == "managedIdentity"
				ev.keyID = s.intern(safeID(it.CredentialKeyID))
			} else {
				if ev.outcome = entraOutcome(code); ev.outcome == 0 {
					continue
				}
				ev.user = identityKey(firstNonEmpty(it.UserPrincipalName, it.UserID))
				ev.userID = it.UserID
				ev.name = cleanLogText(firstNonEmpty(it.UserPrincipalName, it.UserID), 128)
				ev.client = s.intern(entraClient(it))
			}
			if ev.userID = identityKey(ev.userID); ev.user != "" {
				*dst = append(*dst, ev)
			}
		}
		return p, nil
	}
}

// entraClient identifies the client by application, protocol, operating system, and browser. v1.0 has no
// user agent.
func entraClient(it *graphSignIn) string {
	var parts []string
	for _, v := range []string{firstNonEmpty(it.AppDisplayName, it.AppID), it.ClientAppUsed, it.DeviceDetail.OperatingSystem, it.DeviceDetail.Browser, it.UserAgent} {
		if v = cleanLogText(v, 100); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " · ")
}

// KeyDescription holds entries such as [KeyIdentifier=<guid>,KeyType=Password,KeyUsage=Verify,DisplayName=ci].
var graphKeyPattern = regexp.MustCompile(`KeyIdentifier=([0-9A-Fa-f-]{36}),KeyType=([A-Za-z0-9]{1,40})`)

func (s *signInSession) graphAudits(dst *[]addedKey) func([]byte, http.Header) (signInPage, error) {
	return func(body []byte, _ http.Header) (signInPage, error) {
		items, next, err := graphList[graphAudit](body)
		if err != nil {
			return signInPage{}, err
		}
		p := signInPage{events: len(items), next: next}
		for i := range items {
			it := &items[i]
			at, ok, err := s.eventTime(it.ActivityDateTime, &p)
			if err != nil {
				return p, err
			}
			if !ok || !strings.EqualFold(it.Result, "success") {
				continue
			}
			activity := strings.ToLower(it.ActivityDisplayName)
			adds := strings.HasPrefix(activity, "add service principal credentials")
			manages := strings.Contains(activity, "certificates and secrets management")
			if !adds && !manages {
				continue
			}
			k := addedKey{at: at, activity: cleanLogText(it.ActivityDisplayName, 100)}
			if u := it.InitiatedBy.User; u != nil && firstNonEmpty(u.UserPrincipalName, u.ID) != "" {
				k.actor = identityKey(firstNonEmpty(u.UserPrincipalName, u.ID))
				k.actorID = identityKey(u.ID)
				k.actorName = cleanLogText(firstNonEmpty(u.UserPrincipalName, u.ID), 128)
				k.addr, k.group = signInSource(u.IPAddress)
			} else if a := it.InitiatedBy.App; a != nil {
				k.actorIsApp = true
				k.actor = identityKey(firstNonEmpty(a.AppID, a.ServicePrincipalID))
				k.actorID = identityKey(a.ServicePrincipalID)
				k.actorName = cleanLogText(firstNonEmpty(a.DisplayName, a.AppID, a.ServicePrincipalID), 128)
			}
			parsed := false
			for _, t := range it.TargetResources {
				if k.targetID == "" {
					k.targetID, k.targetName, k.targetType = identityKey(t.ID), cleanLogText(t.DisplayName, 128), cleanLogText(t.Type, 40)
				}
				for _, mp := range t.ModifiedProperties {
					if !strings.EqualFold(strings.TrimSpace(mp.DisplayName), "KeyDescription") {
						continue
					}
					parsed = true
					had := make(map[string]bool)
					for _, m := range graphKeyPattern.FindAllStringSubmatch(mp.OldValue, maxListedItems) {
						had[strings.ToLower(m[1])] = true
					}
					for _, m := range graphKeyPattern.FindAllStringSubmatch(mp.NewValue, maxListedItems) {
						if !had[strings.ToLower(m[1])] {
							k.keyIDs = append(k.keyIDs, strings.ToLower(m[1]))
							k.keyTypes = mergeUniqueStrings(k.keyTypes, []string{entraKeyType(m[2])})
						}
					}
				}
			}
			// The certificates and secrets activity also covers removals: skip it when the list only shrank.
			if parsed && len(k.keyIDs) == 0 && !adds {
				continue
			}
			*dst = append(*dst, k)
		}
		return p, nil
	}
}

const (
	keyTypeSecret      = "client secret"
	keyTypeCertificate = "certificate"
)

func entraKeyType(raw string) string {
	switch strings.ToLower(raw) {
	case "password":
		return keyTypeSecret
	case "asymmetricx509cert", "x509certanddirect":
		return keyTypeCertificate
	}
	return raw
}

// ============================================================================
// Okta System Log
// ============================================================================

type oktaLogEvent struct {
	UUID      string `json:"uuid"`
	Published string `json:"published"`
	EventType string `json:"eventType"`
	Actor     struct {
		ID          string `json:"id"`
		Type        string `json:"type"`
		AlternateID string `json:"alternateId"`
		DisplayName string `json:"displayName"`
	} `json:"actor"`
	Client struct {
		IPAddress string `json:"ipAddress"`
		UserAgent struct {
			Raw string `json:"rawUserAgent"`
		} `json:"userAgent"`
	} `json:"client"`
	Outcome struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
	} `json:"outcome"`
	AuthenticationContext struct {
		CredentialType string `json:"credentialType"`
	} `json:"authenticationContext"`
	SecurityContext struct {
		ASNumber int64 `json:"asNumber"`
	} `json:"securityContext"`
	Transaction struct {
		ID string `json:"id"`
	} `json:"transaction"`
	DebugContext struct {
		DebugData map[string]any `json:"debugData"`
	} `json:"debugContext"`
	Target []struct {
		ID          string `json:"id"`
		Type        string `json:"type"`
		DisplayName string `json:"displayName"`
	} `json:"target"`
}

// Event types: https://developer.okta.com/docs/reference/api/event-types/
// Identity Engine orgs log primary and second-factor checks as user.authentication.auth_via_mfa, Classic Engine orgs
// second-factor checks only; the prefix also covers the AD and LDAP agents. The reference describes
// credentials.lifecycle.create and .activate with each other's text, so both are read.
const (
	oktaAPIToken     = "API token"
	oktaSignInFilter = `eventType eq "user.session.start" or eventType sw "user.authentication.auth"`
	oktaKeyFilter    = `eventType eq "system.api_token.create" or eventType eq "app.oauth2.credentials.lifecycle.create" or eventType eq "app.oauth2.credentials.lifecycle.activate"`
)

func (s *signInSession) readOkta(ctx context.Context) (signInData, []signInGap) {
	var data signInData
	var gaps []signInGap
	// A request with since and until is bounded: it ends with a page that has no next link, and it accepts
	// sortOrder=DESCENDING. https://developer.okta.com/docs/reference/system-log-query/
	endpoint := func(filter string) *url.URL {
		u := *s.base
		u.Path = strings.TrimRight(s.base.Path, "/") + "/api/v1/logs"
		u.RawPath = ""
		const layout = "2006-01-02T15:04:05.000Z"
		u.RawQuery = url.Values{
			"since": {s.since.Format(layout)}, "until": {s.until.Format(layout)},
			"limit": {strconv.Itoa(min(signInPageSize, s.max))}, "sortOrder": {"DESCENDING"}, "filter": {filter},
		}.Encode()
		return &u
	}
	if g := s.read(ctx, "user sign-ins", endpoint(oktaSignInFilter), s.oktaSignIns(&data.users)); g != nil {
		gaps = append(gaps, *g)
	}
	if g := s.read(ctx, "credential events", endpoint(oktaKeyFilter), s.oktaKeys(&data.keys)); g != nil {
		gaps = append(gaps, *g)
	}
	return data, gaps
}

func oktaPage(body []byte, h http.Header) ([]oktaLogEvent, signInPage, error) {
	var items []oktaLogEvent
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return nil, signInPage{}, errors.New("malformed JSON in response")
	}
	return items, signInPage{events: len(items), next: nextFromLinkHeader(h)}, nil
}

// nextFromLinkHeader returns the rel="next" target of the Link headers.
func nextFromLinkHeader(h http.Header) string {
	for _, line := range h.Values("Link") {
		for line != "" {
			start := strings.IndexByte(line, '<')
			if start < 0 {
				break
			}
			end := strings.IndexByte(line[start:], '>')
			if end < 0 {
				break
			}
			target, rest := line[start+1:start+end], line[start+end+1:]
			params := rest
			if next := strings.IndexByte(rest, '<'); next >= 0 {
				params, line = rest[:next], rest[next:]
			} else {
				line = ""
			}
			if strings.Contains(strings.ReplaceAll(strings.ToLower(params), `"`, ""), "rel=next") {
				return target
			}
		}
	}
	return ""
}

func (s *signInSession) oktaSignIns(dst *[]signInEvent) func([]byte, http.Header) (signInPage, error) {
	seen := make(map[string]bool)
	byRequest := make(map[string]int)
	return func(body []byte, h http.Header) (signInPage, error) {
		items, p, err := oktaPage(body, h)
		if err != nil {
			return p, err
		}
		for i := range items {
			it := &items[i]
			at, ok, err := s.eventTime(it.Published, &p)
			if err != nil {
				return p, err
			}
			if !ok || (it.UUID != "" && seen[it.UUID]) {
				continue
			}
			seen[it.UUID] = true
			ev := signInEvent{at: at, outcome: oktaOutcome(it), asn: it.SecurityContext.ASNumber}
			ev.user = identityKey(firstNonEmpty(it.Actor.AlternateID, it.Actor.ID))
			if ev.outcome == 0 || ev.user == "" || it.EventType != "user.session.start" && !strings.HasPrefix(it.EventType, "user.authentication.auth") {
				continue
			}
			ev.code = cleanLogText(it.Outcome.Reason, 60)
			ev.userID = identityKey(it.Actor.ID)
			ev.name = cleanLogText(firstNonEmpty(it.Actor.AlternateID, it.Actor.ID), 128)
			ev.client = s.intern(cleanLogText(it.Client.UserAgent.Raw, 200))
			ev.addr, ev.group = signInSource(it.Client.IPAddress)
			// One request can log both the credential check and user.session.start. Counting both would
			// double the attempts and halve the gap between them.
			if tx := it.Transaction.ID; tx != "" {
				key := tx + "\x00" + ev.user
				if prev, dup := byRequest[key]; dup {
					if ev.outcome > (*dst)[prev].outcome {
						(*dst)[prev] = ev
					}
					continue
				}
				byRequest[key] = len(*dst)
			}
			*dst = append(*dst, ev)
		}
		return p, nil
	}
}

func (s *signInSession) oktaKeys(dst *[]addedKey) func([]byte, http.Header) (signInPage, error) {
	return func(body []byte, h http.Header) (signInPage, error) {
		items, p, err := oktaPage(body, h)
		if err != nil {
			return p, err
		}
		for i := range items {
			it := &items[i]
			at, ok, err := s.eventTime(it.Published, &p)
			if err != nil {
				return p, err
			}
			// A next-page link may leave the filter out.
			if !ok || !strings.EqualFold(it.Outcome.Result, "SUCCESS") || !strings.Contains(oktaKeyFilter, `"`+it.EventType+`"`) {
				continue
			}
			k := addedKey{
				at: at, activity: cleanLogText(it.EventType, 100),
				actor:      identityKey(firstNonEmpty(it.Actor.AlternateID, it.Actor.ID)),
				actorID:    identityKey(it.Actor.ID),
				actorName:  cleanLogText(firstNonEmpty(it.Actor.AlternateID, it.Actor.DisplayName, it.Actor.ID), 128),
				actorIsApp: !strings.EqualFold(it.Actor.Type, "User"),
				keyTypes:   []string{"client secret or public key"},
			}
			k.addr, k.group = signInSource(it.Client.IPAddress)
			if it.EventType == "system.api_token.create" {
				k.keyTypes = []string{oktaAPIToken}
			}
			// What a target is follows from its type, not from its place in the list.
			kind := "app"
			if k.keyTypes[0] == oktaAPIToken {
				kind = "token"
			}
			for n, t := range it.Target {
				named := strings.Contains(strings.ToLower(t.Type), kind)
				if n == 0 || named {
					k.targetID, k.targetName, k.targetType = identityKey(t.ID), cleanLogText(t.DisplayName, 128), cleanLogText(t.Type, 40)
				}
				if named {
					break
				}
			}
			*dst = append(*dst, k)
		}
		return p, nil
	}
}

// ============================================================================
// Untrusted field handling
// ============================================================================

// cleanLogText drops control, format, and line separator characters that core.SanitizeUntrustedText keeps,
// then escapes and truncates.
func cleanLogText(s string, maxRunes int) string {
	if limit := maxRunes * 8; len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || (r > 0x7e && unicode.IsControl(r)) {
			return -1
		}
		return r
	}, s)
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	return core.SanitizeUntrustedText(s, maxRunes)
}

// identityKey is the comparison form of a user or application identifier. Long values are replaced by a
// hash so that two of them never compare equal after truncation.
func identityKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > 256 {
		return "sha256:" + core.ComputeFingerprint("idp.identity", s, "")
	}
	return s
}

// signInSource returns the address and the network that stands for "a small group of sources": /24 for
// IPv4 and /64 for IPv6. Both are empty when the log has no valid address.
func signInSource(raw string) (addr, group string) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || ip.Zone() != "" {
		return "", ""
	}
	ip = ip.Unmap()
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return "", ""
	}
	return ip.String(), prefix.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
