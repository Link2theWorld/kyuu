package dashboard

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// CloudflareDesk checks, saves and removes a Cloudflare connection from the Web Console.
type CloudflareDesk interface {
	CloudflareSetup() CloudflareSetup
	// CheckCloudflare verifies a token and reports reachable zones and missing permissions without storing anything.
	CheckCloudflare(ctx context.Context, req CloudflareCheckRequest) (CloudflareCheckResult, error)
	SaveCloudflare(ctx context.Context, req CloudflareSaveRequest) error
	RemoveCloudflare(ctx context.Context, req CloudflareRemoveRequest) error
	// TryCloudflare blocks an address that nobody has, looks whether the rule is there, and takes it away again.
	TryCloudflare(ctx context.Context) (CloudflareTryResult, error)
}

// CloudflareTryResult says how far a trial got.
type CloudflareTryResult struct {
	Made    bool `json:"made"`    // Cloudflare took the rule
	Found   bool `json:"found"`   // the rule was in effect in the zone
	Removed bool `json:"removed"` // it is gone again
}

type cloudflareApproverKey struct{}

// WithCloudflareApprover carries the console identity of the person who asked for a trial.
func WithCloudflareApprover(ctx context.Context, approver string) context.Context {
	return context.WithValue(ctx, cloudflareApproverKey{}, approver)
}

// CloudflareApprover returns the console identity from WithCloudflareApprover, or "".
func CloudflareApprover(ctx context.Context) string {
	approver, _ := ctx.Value(cloudflareApproverKey{}).(string)
	return approver
}

// CloudflareCheckRequest checks one API token without persisting anything.
type CloudflareCheckRequest struct {
	Token  string `json:"token"`
	Role   string `json:"role,omitempty"`    // "read" (default) or "waf"
	ZoneID string `json:"zone_id,omitempty"` // target zone when role == "waf"
}

// CloudflareZoneChoice describes one Cloudflare zone in setup responses.
type CloudflareZoneChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Plan string `json:"plan,omitempty"`
}

// CloudflareCheckResult is returned by POST /api/v1/cloudflare. It never includes tokens.
type CloudflareCheckResult struct {
	Zones   []CloudflareZoneChoice `json:"zones"`
	Missing []string               `json:"missing"`
}

// CloudflareSaveRequest stores tokens in the vault and Cloudflare settings in kyuu.yaml.
type CloudflareSaveRequest struct {
	ReadToken  string   `json:"read_token,omitempty"`
	ZoneIDs    []string `json:"zone_ids"`
	WAFToken   string   `json:"waf_token,omitempty"`
	WAFZoneID  string   `json:"waf_zone_id,omitempty"`
	Passphrase string   `json:"passphrase,omitempty"`
}

// CloudflareRemoveRequest removes the Cloudflare connection from kyuu.yaml and the vault.
type CloudflareRemoveRequest struct {
	Passphrase string `json:"passphrase,omitempty"`
}

// CloudflareSetup tells the console whether Cloudflare is connected and whether a vault passphrase is needed.
type CloudflareSetup struct {
	Passphrase string                 `json:"passphrase"` // "new", "old", or ""
	Connected  bool                   `json:"connected"`
	Zones      []CloudflareZoneChoice `json:"zones"`
	WAFEnabled bool                   `json:"waf_enabled"`
	WAFZoneID  string                 `json:"waf_zone_id,omitempty"`
	ReadURL    string                 `json:"read_url,omitempty"`
	WAFURL     string                 `json:"waf_url,omitempty"`
}

// CloudflareReadTokenURL returns the Cloudflare form URL with Step 1 read permissions pre-filled.
func CloudflareReadTokenURL() string {
	const perms = `[{"key":"zone","type":"read"},{"key":"zone_settings","type":"read"},{"key":"dns","type":"read"},{"key":"analytics","type":"read"},{"key":"access","type":"read"}]`
	return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=" + url.QueryEscape(perms) + "&accountId=*&zoneId=all&name=KYUU%20read"
}

// CloudflareWAFTokenURL returns the Cloudflare form URL with firewall_services edit pre-filled for Step 2.
func CloudflareWAFTokenURL() string {
	const perms = `[{"key":"firewall_services","type":"edit"}]`
	return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=" + url.QueryEscape(perms) + "&accountId=*&zoneId=all&name=KYUU%20block"
}

// HomeCloudflareZone is one connected Cloudflare zone shown on the Assets page.
// It carries aggregates only: never client addresses or tokens.
type HomeCloudflareZone struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Plan       string       `json:"plan,omitempty"`
	WAF        bool         `json:"waf,omitempty"`
	Stopped24h int          `json:"stopped_24h"`
	Capped24h  bool         `json:"capped_24h,omitempty"`
	Stopped7d  int          `json:"stopped_7d"`
	Capped7d   bool         `json:"capped_7d,omitempty"`
	Blocked    int          `json:"blocked"`
	Challenged int          `json:"challenged"`
	Logged     int          `json:"logged"`
	Hours      []int        `json:"hours"`
	Days       []int        `json:"days"`
	Countries  []HomeSource `json:"countries"`
	Day        HomeEdgeDay  `json:"day"`
	Since      string       `json:"since,omitempty"` // hour of the first record
	ReadAt     string       `json:"read_at,omitempty"`
	Why        string       `json:"why,omitempty"`
}

// HomeEdgeDay holds for the last 24 hours what a zone otherwise holds for seven days.
type HomeEdgeDay struct {
	Blocked    int          `json:"blocked"`
	Challenged int          `json:"challenged"`
	Logged     int          `json:"logged"`
	Countries  []HomeSource `json:"countries"`
}

// handleAPICloudflare serves POST /api/v1/cloudflare, /save, /remove and /try.
func (s *Server) handleAPICloudflare(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	if s.cfg.Cloudflare == nil || !OnThisComputer(r) {
		s.writeJSONError(w, http.StatusForbidden, "Cloudflare is connected on the computer that runs KYUU")
		return
	}
	actor := requestAuditActor(r)
	switch strings.TrimPrefix(r.URL.Path, "/api/v1/cloudflare") {
	case "":
		var req CloudflareCheckRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.cfg.Cloudflare.CheckCloudflare(r.Context(), req)
		if err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
			return
		}
		s.writeJSON(w, http.StatusOK, sanitizeCloudflareCheckResult(res))
	case "/save":
		var req CloudflareSaveRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		// Never write tokens or passphrases to the ledger.
		detail := map[string]string{
			"zones": strconv.Itoa(len(req.ZoneIDs)),
			"waf":   strconv.FormatBool(strings.TrimSpace(req.WAFToken) != ""),
		}
		if err := s.recordConsoleLedger("dashboard.cloudflare.save", "cloudflare", actor, detail); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Cloudflare.SaveCloudflare(r.Context(), req); err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
			return
		}
		s.writeHome(w, r, http.StatusOK)
	case "/remove":
		var req CloudflareRemoveRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.cloudflare.remove", "cloudflare", actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Cloudflare.RemoveCloudflare(r.Context(), req); err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
			return
		}
		s.writeHome(w, r, http.StatusOK)
	case "/try":
		if s.cfg.Sample {
			s.writeCodedError(w, http.StatusForbidden, &CodedError{Code: CodeNoEdge, Err: errors.New("Cloudflare trials do not run in the sample")})
			return
		}
		if err := s.recordConsoleLedger("dashboard.cloudflare.try", "cloudflare", actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		res, err := s.cfg.Cloudflare.TryCloudflare(WithCloudflareApprover(r.Context(), actor))
		if err == nil {
			s.writeJSON(w, http.StatusOK, res)
			return
		}
		switch errorCode(err) {
		case CodeBusy:
			s.writeCodedError(w, http.StatusConflict, err)
		case CodeNoEdge, CodeNoApprover, CodePassphrase:
			s.writeCodedError(w, http.StatusBadRequest, err)
		default:
			body := map[string]any{
				"made": res.Made, "found": res.Found, "removed": res.Removed,
				"error": cleanSafeProse(err.Error()),
			}
			if code := errorCode(err); code != "" {
				body["code"] = code
			}
			s.writeJSON(w, http.StatusBadRequest, body)
		}
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
	}
}

func sanitizeCloudflareCheckResult(in CloudflareCheckResult) CloudflareCheckResult {
	out := CloudflareCheckResult{
		Zones:   make([]CloudflareZoneChoice, 0, len(in.Zones)),
		Missing: make([]string, 0, len(in.Missing)),
	}
	for _, z := range in.Zones {
		out.Zones = append(out.Zones, CloudflareZoneChoice{
			ID:   escapeUntrustedField(z.ID, 64),
			Name: escapeUntrustedField(z.Name, 128),
			Plan: escapeUntrustedField(z.Plan, 48),
		})
	}
	for _, m := range in.Missing {
		if clean := escapeUntrustedField(m, 32); clean != "" {
			out.Missing = append(out.Missing, clean)
		}
	}
	return out
}

func (s *Server) homeCloudflareZones(ctx context.Context, facts []core.Fact, now time.Time) ([]HomeCloudflareZone, error) {
	if s.cfg.AppConfig != nil && !s.cfg.AppConfig.Cloudflare.Enabled {
		return nil, nil
	}
	stored, err := s.cfg.Store.ListCloudflareZones(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]store.CloudflareZoneStatus, len(stored))
	var order []string
	for _, z := range stored {
		if z.ZoneID == "" {
			continue
		}
		byID[z.ZoneID] = z
		order = append(order, z.ZoneID)
	}
	factName := make(map[string]string)
	factPlan := make(map[string]string)
	for _, f := range facts {
		if f.Kind != "cloudflare.zone_security" {
			continue
		}
		zid, _ := f.Data["zone_id"].(string)
		if zid = strings.TrimSpace(zid); zid == "" {
			continue
		}
		if name, _ := f.Data["zone_name"].(string); strings.TrimSpace(name) != "" {
			factName[zid] = strings.TrimSpace(name)
		}
		if plan, _ := f.Data["zone_plan"].(string); strings.TrimSpace(plan) != "" {
			factPlan[zid] = strings.TrimSpace(plan)
		}
		if _, ok := byID[zid]; !ok {
			byID[zid] = store.CloudflareZoneStatus{ZoneID: zid, ZoneName: factName[zid], Plan: factPlan[zid]}
			order = append(order, zid)
		}
	}
	if s.cfg.AppConfig != nil && len(s.cfg.AppConfig.Cloudflare.ZoneIDs) > 0 {
		allowed := make(map[string]bool, len(s.cfg.AppConfig.Cloudflare.ZoneIDs))
		for _, raw := range s.cfg.AppConfig.Cloudflare.ZoneIDs {
			zid := strings.TrimSpace(raw)
			if zid == "" {
				continue
			}
			allowed[zid] = true
			if _, ok := byID[zid]; !ok {
				byID[zid] = store.CloudflareZoneStatus{ZoneID: zid, ZoneName: factName[zid], Plan: factPlan[zid]}
				order = append(order, zid)
			}
		}
		order = slices.DeleteFunc(order, func(id string) bool { return !allowed[id] })
	}
	if len(order) == 0 {
		return nil, nil
	}

	wafZone := ""
	if s.cfg.AppConfig != nil && s.cfg.AppConfig.Cloudflare.WAF.Enabled {
		wafZone = strings.TrimSpace(s.cfg.AppConfig.Cloudflare.WAF.ZoneID)
	}

	out := make([]HomeCloudflareZone, 0, len(order))
	for _, zid := range order {
		z := byID[zid]
		sum24, err := s.cfg.Store.CloudflareEdgeSummary(ctx, zid, now.Add(-24*time.Hour), now)
		if err != nil {
			return nil, err
		}
		sum7d, err := s.cfg.Store.CloudflareEdgeSummary(ctx, zid, now.Add(-7*24*time.Hour), now)
		if err != nil {
			return nil, err
		}
		view := HomeCloudflareZone{
			ID:         escapeUntrustedField(zid, 64),
			Name:       escapeUntrustedField(firstNonEmpty(z.ZoneName, factName[zid], zid), 128),
			Plan:       escapeUntrustedField(firstNonEmpty(z.Plan, factPlan[zid]), 48),
			WAF:        wafZone != "" && wafZone == zid,
			Stopped24h: sum24.Stopped,
			Capped24h:  sum24.Capped,
			Stopped7d:  sum7d.Stopped,
			Capped7d:   sum7d.Capped,
			Blocked:    sum7d.Blocked,
			Challenged: sum7d.Challenged,
			Logged:     sum7d.Logged,
			Hours:      sum24.Hours,
			Days:       sum7d.Days,
			Countries:  edgeCountries(sum7d),
			Day: HomeEdgeDay{
				Blocked:    sum24.Blocked,
				Challenged: sum24.Challenged,
				Logged:     sum24.Logged,
				Countries:  edgeCountries(sum24),
			},
			Why: escapeUntrustedField(z.LastWhy, 32),
		}
		if !z.LastReadAt.IsZero() {
			view.ReadAt = z.LastReadAt.UTC().Format(time.RFC3339)
		}
		if !z.Since.IsZero() {
			view.Since = z.Since.UTC().Format(time.RFC3339)
		}
		out = append(out, view)
	}
	slices.SortFunc(out, func(a, b HomeCloudflareZone) int {
		if c := cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out, nil
}

func edgeCountries(sum store.CloudflareEdgeSummary) []HomeSource {
	out := make([]HomeSource, 0, min(len(sum.Countries), maxHomeSources))
	for _, c := range sum.Countries {
		if len(out) == maxHomeSources {
			break
		}
		if cc := countryCode(c.Key); cc != "" {
			out = append(out, HomeSource{Country: cc, Count: c.Count})
		}
	}
	return out
}
