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
        rayName clientIP datetime action source
      }
    }
  }
}`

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
	RayName, ClientIP, Datetime, Action, Source string
}

// collectZone reads the events of the lookback, newest first. The API has no cursor: the next page begins with the second in
// which the last one ended. https://developers.cloudflare.com/analytics/graphql-api/features/pagination/
func (c *SecurityEventsCollector) collectZone(ctx context.Context, token, target, zone string, now time.Time) ([]core.Fact, error) {
	since, until := now.Add(-SecurityEventsLookback), now
	var facts []core.Fact
	seen := make(map[string]bool)
	for page := 0; ; page++ {
		partly := fmt.Errorf("the events before %s were not read, there are too many", until.Format(time.RFC3339))
		if page == maxFirewallEventPages {
			return facts, partly
		}
		events, err := c.firewallEvents(ctx, token, zone, since, until)
		if err != nil {
			return facts, err
		}
		oldest := until
		for _, event := range events {
			ip, ipErr := netip.ParseAddr(event.ClientIP)
			at, timeErr := time.Parse(time.RFC3339Nano, event.Datetime)
			if timeErr == nil && at.Before(oldest) {
				oldest = at.UTC()
			}
			if ipErr != nil || ip.Zone() != "" || timeErr != nil || at.Before(since) || at.After(now) {
				continue
			}
			address, occurredAt := ip.Unmap().String(), at.UTC().Format(time.RFC3339Nano)
			action := core.SanitizeUntrustedText(event.Action, 40)
			source := core.SanitizeUntrustedText(event.Source, 40)
			ray := core.SanitizeUntrustedText(event.RayName, 40)
			key := core.ComputeFingerprint(zone, address, strings.Join([]string{occurredAt, ray, action, source}, "/"))
			if seen[key] {
				continue
			}
			seen[key] = true
			fact := core.NewFact(c.ID(), target, FactSecurityEvent, key, map[string]any{
				"zone_id": zone, "source_ip": address, "event_at": occurredAt, "ray_id": ray,
				"action": action, "source": source,
			})
			fact.CollectedAt = now
			facts = append(facts, fact)
		}
		switch {
		case len(events) < firewallEventsPerPage:
			return facts, nil
		case !oldest.Before(until): // one second has more events than a page
			return facts, partly
		}
		until = oldest
	}
}

// firewallEvents reads one page. It asks again when the API is busy, which it says with a 503, or with a 429 that names a
// short wait: https://developers.cloudflare.com/analytics/graphql-api/errors/
func (c *SecurityEventsCollector) firewallEvents(ctx context.Context, token, zone string, since, until time.Time) ([]firewallEvent, error) {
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
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.api.cfg.BaseURL, "/")+"/graphql", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.api.httpClient().Do(req)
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
