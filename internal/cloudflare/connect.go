package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

var (
	// ErrTokenInvalid reports a Cloudflare API token that failed verification or is not active.
	ErrTokenInvalid = errors.New("cloudflare: API token is invalid or inactive")
	// ErrReadTokenCanWrite reports a read token whose policies also allow writes.
	ErrReadTokenCanWrite = errors.New("cloudflare: read token can also write; writes need their own token")
	// ErrWAFPermissionMissing reports a write token that cannot access the zone's WAF rulesets.
	ErrWAFPermissionMissing = errors.New("cloudflare: token cannot access WAF rules for this zone")
)

// ZoneInfo describes one Cloudflare zone returned by the API.
type ZoneInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Plan      string `json:"plan,omitempty"`
	AccountID string `json:"account_id,omitempty"`
}

// TokenCheckResult reports the zones reachable with a token and any missing read permissions.
type TokenCheckResult struct {
	Zones   []ZoneInfo `json:"zones"`
	Missing []string   `json:"missing"`
}

type cfVerifyResult struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type cfTokenDetail struct {
	ID       string          `json:"id"`
	Status   string          `json:"status"`
	Policies []cfTokenPolicy `json:"policies"`
}

type cfTokenPolicy struct {
	Effect           string `json:"effect"`
	PermissionGroups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"permission_groups"`
}

// CleanCountryCode returns an uppercase ISO 3166 alpha-2 country code, or "" when invalid.
func CleanCountryCode(raw string) string {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
		return ""
	}
	return c
}

// ClassifyFirewallAction groups Cloudflare firewallEventsAdaptive actions into "blocked", "challenged",
// "logged", or "" (for non-blocking allow/skip actions, and visitors who passed a challenge).
func ClassifyFirewallAction(action string) string {
	a := strings.ToLower(strings.TrimSpace(action))
	switch {
	case a == "":
		return ""
	case a == "block" || a == "drop" || a == "connection_close" || a == "force_connection_close" || a == "read_timeout" || strings.HasPrefix(a, "block_"):
		return "blocked"
	case strings.Contains(a, "challenge"):
		// Cloudflare logs one more event when a visitor passes, and one for each later request that passes with it.
		if strings.HasSuffix(a, "solved") || strings.HasSuffix(a, "bypassed") || strings.HasSuffix(a, "skipped") {
			return ""
		}
		return "challenged"
	case a == "log" || a == "simulate" || strings.HasPrefix(a, "log_"):
		return "logged"
	case a == "allow" || a == "bypass" || a == "skip":
		return ""
	default:
		return "logged"
	}
}

func apiBase(baseURL string) string {
	if s := strings.TrimRight(strings.TrimSpace(baseURL), "/"); s != "" {
		return s
	}
	return DefaultAPIBaseURL
}

func apiHTTPClient(client *http.Client) *http.Client {
	if client != nil {
		return client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func cfGetJSON(ctx context.Context, baseURL, token, relPath string, client *http.Client, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase(baseURL)+relPath, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := apiHTTPClient(client).Do(req)
	if err != nil {
		return 0, fmt.Errorf("cloudflare: GET %s: %w", relPath, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return resp.StatusCode, fmt.Errorf("cloudflare: read %s: %w", relPath, readErr)
	}
	if out != nil && len(body) > 0 {
		_ = json.Unmarshal(body, out)
	}
	return resp.StatusCode, nil
}

func verifyToken(ctx context.Context, baseURL, token string, client *http.Client) (cfVerifyResult, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return cfVerifyResult{}, ErrTokenInvalid
	}
	var env cfEnvelope[cfVerifyResult]
	status, err := cfGetJSON(ctx, baseURL, token, "/user/tokens/verify", client, &env)
	if err != nil {
		return cfVerifyResult{}, err
	}
	if status == http.StatusTooManyRequests || status >= 500 {
		return cfVerifyResult{}, fmt.Errorf("cloudflare: token verify returned HTTP %d", status)
	}
	if status < 200 || status >= 300 || !env.Success || !strings.EqualFold(env.Result.Status, "active") {
		return cfVerifyResult{}, ErrTokenInvalid
	}
	return env.Result, nil
}

// inspectTokenPolicies reads GET /user/tokens/{id} without writing anything. Scoped tokens without
// User: API Tokens: Read receive 403, in which case ok is false.
func inspectTokenPolicies(ctx context.Context, baseURL, token, tokenID string, client *http.Client) ([]cfTokenPolicy, bool) {
	if strings.TrimSpace(tokenID) == "" {
		return nil, false
	}
	var env cfEnvelope[cfTokenDetail]
	status, err := cfGetJSON(ctx, baseURL, token, "/user/tokens/"+url.PathEscape(tokenID), client, &env)
	if err != nil || status != http.StatusOK || !env.Success || len(env.Result.Policies) == 0 {
		return nil, false
	}
	return env.Result.Policies, true
}

func policiesCanWrite(policies []cfTokenPolicy) bool {
	for _, p := range policies {
		if p.Effect != "" && !strings.EqualFold(p.Effect, "allow") {
			continue
		}
		for _, g := range p.PermissionGroups {
			lower := strings.ToLower(strings.TrimSpace(g.Name))
			if strings.Contains(lower, "write") || strings.Contains(lower, "edit") {
				return true
			}
		}
	}
	return false
}

func policiesCanWriteWAF(policies []cfTokenPolicy) bool {
	for _, p := range policies {
		if p.Effect != "" && !strings.EqualFold(p.Effect, "allow") {
			continue
		}
		for _, g := range p.PermissionGroups {
			lower := strings.ToLower(strings.TrimSpace(g.Name))
			if (strings.Contains(lower, "write") || strings.Contains(lower, "edit")) &&
				(strings.Contains(lower, "waf") || strings.Contains(lower, "firewall") || strings.Contains(lower, "ruleset")) {
				return true
			}
		}
	}
	return false
}

func toZoneInfo(z cfZone) ZoneInfo {
	return ZoneInfo{
		ID:        core.SanitizeUntrustedText(strings.TrimSpace(z.ID), 64),
		Name:      core.SanitizeUntrustedText(strings.TrimSpace(z.Name), 128),
		Plan:      core.SanitizeUntrustedText(firstCFString(z.Plan.Name, z.Plan.LegacyID), 48),
		AccountID: core.SanitizeUntrustedText(strings.TrimSpace(z.Account.ID), 64),
	}
}

// FetchZones fetches zone metadata (name, plan, account ID) for explicit zoneIDs or all active zones.
func FetchZones(ctx context.Context, baseURL, token string, zoneIDs []string, client *http.Client) ([]ZoneInfo, error) {
	if len(zoneIDs) > 0 {
		out := make([]ZoneInfo, 0, len(zoneIDs))
		for _, raw := range zoneIDs {
			zid := strings.TrimSpace(raw)
			if zid == "" {
				continue
			}
			var env cfEnvelope[cfZone]
			status, err := cfGetJSON(ctx, baseURL, token, "/zones/"+url.PathEscape(zid), client, &env)
			if err != nil {
				return nil, err
			}
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				return nil, fmt.Errorf("cloudflare: authentication failed on /zones/%s (HTTP %d)", zid, status)
			}
			if status < 200 || status >= 300 || !env.Success {
				return nil, fmt.Errorf("cloudflare: zone %q unavailable (HTTP %d)", zid, status)
			}
			out = append(out, toZoneInfo(env.Result))
		}
		return out, nil
	}
	var out []ZoneInfo
	for page := 1; page <= 20; page++ {
		var env cfEnvelope[[]cfZone]
		rel := fmt.Sprintf("/zones?status=active&per_page=50&page=%d", page)
		status, err := cfGetJSON(ctx, baseURL, token, rel, client, &env)
		if err != nil {
			return nil, err
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return nil, fmt.Errorf("cloudflare: authentication failed on /zones (HTTP %d)", status)
		}
		if status < 200 || status >= 300 || !env.Success {
			return nil, fmt.Errorf("cloudflare: list zones returned HTTP %d", status)
		}
		for _, z := range env.Result {
			out = append(out, toZoneInfo(z))
		}
		if env.ResultInfo == nil || page >= env.ResultInfo.TotalPages || len(env.Result) == 0 {
			break
		}
	}
	return out, nil
}

// CheckReadToken verifies a Cloudflare read token, refuses write-capable tokens when policies can be inspected
// without writing, lists active zones, and tries each read once to name any missing permission.
func CheckReadToken(ctx context.Context, baseURL, token string, client *http.Client) (TokenCheckResult, error) {
	res := TokenCheckResult{Zones: []ZoneInfo{}, Missing: []string{}}
	verified, err := verifyToken(ctx, baseURL, token, client)
	if err != nil {
		return res, err
	}
	if policies, ok := inspectTokenPolicies(ctx, baseURL, token, verified.ID, client); ok && policiesCanWrite(policies) {
		return res, ErrReadTokenCanWrite
	}

	var zonesEnv cfEnvelope[[]cfZone]
	status, err := cfGetJSON(ctx, baseURL, token, "/zones?status=active&per_page=50&page=1", client, &zonesEnv)
	if err != nil {
		return res, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || !zonesEnv.Success {
		res.Missing = append(res.Missing, "zone")
		return res, nil
	}
	if status < 200 || status >= 300 {
		return res, fmt.Errorf("cloudflare: list zones returned HTTP %d", status)
	}
	for _, z := range zonesEnv.Result {
		res.Zones = append(res.Zones, toZoneInfo(z))
	}
	if zonesEnv.ResultInfo != nil && zonesEnv.ResultInfo.TotalPages > 1 {
		for page := 2; page <= min(zonesEnv.ResultInfo.TotalPages, 20); page++ {
			var nextEnv cfEnvelope[[]cfZone]
			rel := fmt.Sprintf("/zones?status=active&per_page=50&page=%d", page)
			st, err := cfGetJSON(ctx, baseURL, token, rel, client, &nextEnv)
			if err != nil || st != http.StatusOK || !nextEnv.Success || len(nextEnv.Result) == 0 {
				break
			}
			for _, z := range nextEnv.Result {
				res.Zones = append(res.Zones, toZoneInfo(z))
			}
		}
	}
	if len(res.Zones) == 0 {
		return res, nil
	}

	// Try each read once on the first zone to name any missing permission.
	z := res.Zones[0]
	if !canReadEndpoint(ctx, baseURL, token, "/zones/"+url.PathEscape(z.ID)+"/dns_records?per_page=1", client) {
		res.Missing = append(res.Missing, "dns")
	}
	if !canReadEndpoint(ctx, baseURL, token, "/zones/"+url.PathEscape(z.ID)+"/settings/ssl", client) {
		res.Missing = append(res.Missing, "zone_settings")
	}
	if !canReadAnalytics(ctx, baseURL, token, z.ID, client) {
		res.Missing = append(res.Missing, "analytics")
	}
	if !canReadAccess(ctx, baseURL, token, z, client) {
		res.Missing = append(res.Missing, "access")
	}
	return res, nil
}

// CheckWAFToken verifies the optional blocking token and checks read-only access to the zone's WAF rulesets.
func CheckWAFToken(ctx context.Context, baseURL, token, zoneID string, client *http.Client) ([]string, error) {
	verified, err := verifyToken(ctx, baseURL, token, client)
	if err != nil {
		return nil, err
	}
	missing := []string{}
	if policies, ok := inspectTokenPolicies(ctx, baseURL, token, verified.ID, client); ok && !policiesCanWriteWAF(policies) {
		missing = append(missing, "waf")
		return missing, nil
	}
	if zid := strings.TrimSpace(zoneID); zid != "" {
		var env cfEnvelope[json.RawMessage]
		rel := "/zones/" + url.PathEscape(zid) + "/rulesets/phases/" + WAFPhaseCustom + "/entrypoint"
		status, err := cfGetJSON(ctx, baseURL, token, rel, client, &env)
		if err != nil {
			return nil, err
		}
		// 404 is normal when the zone has no custom ruleset yet; 401/403 means WAF permission is missing.
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			missing = append(missing, "waf")
		} else if status != http.StatusOK && status != http.StatusNotFound {
			return nil, fmt.Errorf("cloudflare: check WAF ruleset returned HTTP %d", status)
		}
	}
	return missing, nil
}

func canReadEndpoint(ctx context.Context, baseURL, token, relPath string, client *http.Client) bool {
	var env cfEnvelope[json.RawMessage]
	status, err := cfGetJSON(ctx, baseURL, token, relPath, client, &env)
	return err == nil && status == http.StatusOK && env.Success
}

func canReadAccess(ctx context.Context, baseURL, token string, z ZoneInfo, client *http.Client) bool {
	if z.AccountID != "" && canReadEndpoint(ctx, baseURL, token, "/accounts/"+url.PathEscape(z.AccountID)+"/access/apps?per_page=1", client) {
		return true
	}
	return canReadEndpoint(ctx, baseURL, token, "/zones/"+url.PathEscape(z.ID)+"/access/apps?per_page=1", client)
}

const analyticsProbeQuery = `query ProbeFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: 1, orderBy: [datetime_DESC]) {
        rayName
      }
    }
  }
}`

func canReadAnalytics(ctx context.Context, baseURL, token, zoneID string, client *http.Client) bool {
	now := time.Now().UTC().Truncate(time.Second)
	body, err := json.Marshal(map[string]any{
		"query": analyticsProbeQuery,
		"variables": map[string]any{
			"zoneTag": zoneID,
			"filter": map[string]string{
				"datetime_geq": now.Add(-time.Hour).Format(time.RFC3339),
				"datetime_leq": now.Format(time.RFC3339),
			},
		},
	})
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase(baseURL)+"/graphql", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := apiHTTPClient(client).Do(req)
	if err != nil {
		return false
	}
	answer, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return false
	}
	_, err = decodeFirewallEvents(resp.StatusCode, answer)
	return err == nil
}
