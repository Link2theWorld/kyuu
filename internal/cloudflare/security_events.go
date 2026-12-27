package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	SecurityEventsCollectorID = "cloudflare.security_events"
	FactSecurityEvent         = "cloudflare.security_event"
	SecurityEventsLookback    = time.Hour

	firewallEventsPerPage = 1000
	maxFirewallEventPages = 10
	maxFirewallEventsWait = 30 * time.Second
)

const firewallEventsQuery = `query ListFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: 1000, orderBy: [datetime_DESC]) {
        rayName clientIP clientCountryName datetime action source clientRequestPath ruleId
      }
    }
  }
}`

// FirewallEvent is one sanitized security event from Cloudflare's firewallEventsAdaptive API.
type FirewallEvent struct {
	RayID    string
	ClientIP string
	Country  string
	At       time.Time
	Action   string
	Source   string
	Path     string // URI path without query string
	RuleID   string
}

type SecurityEventsCollector struct {
	api *ExposureCollector
	now func() time.Time
}

func NewSecurityEventsCollector(cfg ExposureConfig, vault *security.Vault, now func() time.Time) (*SecurityEventsCollector, error) {
	api, err := NewExposureCollector(cfg, vault)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &SecurityEventsCollector{api: api, now: now}, nil
}

func (c *SecurityEventsCollector) ID() string { return SecurityEventsCollectorID }

func (c *SecurityEventsCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	token, err := c.api.vault.Get(c.api.cfg.ReadOnlyTokenVaultRef)
	if err != nil {
		return nil, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("cloudflare: empty read-only token in vault")
	}
	zoneIDs := c.api.cfg.ZoneIDs
	if len(zoneIDs) == 0 {
		zones, err := c.api.fetchZones(ctx, token)
		if err != nil {
			return nil, err
		}
		for _, zone := range zones {
			zoneIDs = append(zoneIDs, zone.ID)
		}
	}
	now := c.now().UTC().Truncate(time.Second)
	var facts []core.Fact
	var zoneFailures []error
	for _, zone := range zoneIDs {
		zone = strings.TrimSpace(zone)
		if zone == "" {
			continue
		}
		events, err := c.collectZone(ctx, token, target.ID, zone, now)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			zoneFailures = append(zoneFailures, fmt.Errorf("cloudflare: security events for zone %s: %w", zone, err))
		}
		facts = append(facts, events...)
	}
	return facts, errors.Join(zoneFailures...)
}

type firewallEvent struct {
	RayName           string `json:"rayName"`
	ClientIP          string `json:"clientIP"`
	ClientCountryName string `json:"clientCountryName"`
	Datetime          string `json:"datetime"`
	Action            string `json:"action"`
	Source            string `json:"source"`
	ClientRequestPath string `json:"clientRequestPath"`
	RuleID            string `json:"ruleId"`
}

// FetchFirewallEvents reads firewallEventsAdaptive for zone over [since, until], capped at 10,000 events (10 pages).
// When the cap is reached, capped is true and err is nil so callers can report "at least".
func FetchFirewallEvents(ctx context.Context, baseURL, token, zone string, since, until time.Time, client *http.Client) ([]FirewallEvent, bool, error) {
	events, _, capped, err := fetchFirewallEventsWindow(ctx, baseURL, token, zone, since, until, client)
	return events, capped, err
}

func fetchFirewallEventsWindow(ctx context.Context, baseURL, token, zone string, since, until time.Time, client *http.Client) ([]FirewallEvent, time.Time, bool, error) {
	since = since.UTC().Truncate(time.Second)
	until = until.UTC().Truncate(time.Second)
	now := until
	var out []FirewallEvent
	seen := make(map[string]bool)
	for page := 0; ; page++ {
		if page == maxFirewallEventPages {
			return out, until, true, nil
		}
		rawEvents, err := queryFirewallEventsPage(ctx, baseURL, token, zone, since, until, client)
		if err != nil {
			return out, until, false, err
		}
		oldest := until
		for _, event := range rawEvents {
			at, timeErr := time.Parse(time.RFC3339Nano, event.Datetime)
			if timeErr == nil && at.Before(oldest) {
				oldest = at.UTC()
			}
			if timeErr != nil || at.Before(since) || at.After(now) {
				continue
			}
			address := ""
			if ip, ipErr := netip.ParseAddr(strings.TrimSpace(event.ClientIP)); ipErr == nil && ip.Zone() == "" {
				address = ip.Unmap().String()
			}
			occurredAt := at.UTC().Format(time.RFC3339Nano)
			action := core.SanitizeUntrustedText(event.Action, 40)
			source := core.SanitizeUntrustedText(event.Source, 40)
			ray := core.SanitizeUntrustedText(event.RayName, 40)
			country := CleanCountryCode(event.ClientCountryName)
			pathOnly, _, _ := strings.Cut(event.ClientRequestPath, "?")
			pathOnly = core.SanitizeUntrustedText(strings.TrimSpace(pathOnly), 160)
			ruleID := core.SanitizeUntrustedText(strings.TrimSpace(event.RuleID), 64)
			key := core.ComputeFingerprint(zone, address, strings.Join([]string{occurredAt, ray, action, source, ruleID, pathOnly}, "/"))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, FirewallEvent{
				RayID:    ray,
				ClientIP: address,
				Country:  country,
				At:       at.UTC(),
				Action:   action,
				Source:   source,
				Path:     pathOnly,
				RuleID:   ruleID,
			})
		}
		switch {
		case len(rawEvents) < firewallEventsPerPage:
			return out, until, false, nil
		case !oldest.Before(until): // one second has more events than a page
			return out, until, true, nil
		}
		until = oldest
	}
}

// collectZone reads the events of the lookback, newest first. The API has no cursor: the next page begins with the second in
// which the last one ended. https://developers.cloudflare.com/analytics/graphql-api/features/pagination/
func (c *SecurityEventsCollector) collectZone(ctx context.Context, token, target, zone string, now time.Time) ([]core.Fact, error) {
	since := now.Add(-SecurityEventsLookback)
	events, stoppedAt, capped, err := fetchFirewallEventsWindow(ctx, c.api.cfg.BaseURL, token, zone, since, now, c.api.httpClient())
	facts := make([]core.Fact, 0, len(events))
	seen := make(map[string]bool)
	for _, ev := range events {
		if ev.ClientIP == "" {
			continue
		}
		occurredAt := ev.At.UTC().Format(time.RFC3339Nano)
		key := core.ComputeFingerprint(zone, ev.ClientIP, strings.Join([]string{occurredAt, ev.RayID, ev.Action, ev.Source}, "/"))
		if seen[key] {
			continue
		}
		seen[key] = true
		data := map[string]any{
			"zone_id": zone, "source_ip": ev.ClientIP, "event_at": occurredAt, "ray_id": ev.RayID,
			"action": ev.Action, "source": ev.Source,
		}
		if ev.Country != "" {
			data["country"] = ev.Country
		}
		if ev.Path != "" {
			data["path"] = ev.Path
		}
		if ev.RuleID != "" {
			data["rule_id"] = ev.RuleID
		}
		fact := core.NewFact(c.ID(), target, FactSecurityEvent, key, data)
		fact.CollectedAt = now
		facts = append(facts, fact)
	}
	if err != nil {
		return facts, err
	}
	if capped {
		return facts, fmt.Errorf("the events before %s were not read, there are too many", stoppedAt.Format(time.RFC3339))
	}
	return facts, nil
}

// queryFirewallEventsPage reads one page. It asks again when the API is busy, which it says with a 503, or with a 429 that names a
// short wait: https://developers.cloudflare.com/analytics/graphql-api/errors/
func queryFirewallEventsPage(ctx context.Context, baseURL, token, zone string, since, until time.Time, client *http.Client) ([]firewallEvent, error) {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultAPIBaseURL
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	body, err := json.Marshal(map[string]any{
		"query": firewallEventsQuery,
		"variables": map[string]any{
			"zoneTag": zone,
			"filter":  map[string]string{"datetime_geq": since.Format(time.RFC3339), "datetime_leq": until.Format(time.RFC3339)},
		},
	})
	if err != nil {
		return nil, err
	}
	for try, wait := 1, 2*time.Second; ; try, wait = try+1, wait*2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/graphql", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		answer, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		again := resp.StatusCode == http.StatusServiceUnavailable
		if asked, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && asked >= 0 {
			again = again || resp.StatusCode == http.StatusTooManyRequests
			wait = time.Duration(min(asked, 3600)) * time.Second
		}
		if !again || try == 3 || wait > maxFirewallEventsWait {
			return decodeFirewallEvents(resp.StatusCode, answer)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func decodeFirewallEvents(status int, answer []byte) ([]firewallEvent, error) {
	var payload struct {
		Errors []struct{ Message string }
		Data   struct {
			Viewer struct {
				Zones []struct{ FirewallEventsAdaptive []firewallEvent }
			}
		}
	}
	err := json.Unmarshal(answer, &payload)
	said := ""
	if len(payload.Errors) > 0 {
		said = ": " + core.SanitizeUntrustedText(payload.Errors[0].Message, 200)
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden || strings.Contains(said, "not authorized"):
		return nil, fmt.Errorf("the token needs the permission Analytics: Read for the zone (HTTP %d)%s", status, said)
	case status != http.StatusOK:
		return nil, fmt.Errorf("GraphQL Analytics API returned HTTP %d%s", status, said)
	case err != nil:
		return nil, fmt.Errorf("decode GraphQL Analytics response: %w", err)
	case said != "":
		return nil, errors.New("GraphQL Analytics API" + said)
	case len(payload.Data.Viewer.Zones) != 1 || payload.Data.Viewer.Zones[0].FirewallEventsAdaptive == nil:
		return nil, errors.New("GraphQL Analytics API returned no security events for the zone; check its ID and the permission Analytics: Read")
	}
	return payload.Data.Viewer.Zones[0].FirewallEventsAdaptive, nil
}
