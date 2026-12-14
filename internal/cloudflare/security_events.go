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
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	SecurityEventsCollectorID = "cloudflare.security_events"
	FactSecurityEvent         = "cloudflare.security_event"
	SecurityEventsLookback    = time.Hour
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
			continue
		}
		facts = append(facts, events...)
	}
	return facts, errors.Join(zoneFailures...)
}

func (c *SecurityEventsCollector) collectZone(ctx context.Context, token, target, zone string, now time.Time) ([]core.Fact, error) {
	since := now.Add(-SecurityEventsLookback)
	body, err := json.Marshal(map[string]any{
		"query": firewallEventsQuery,
		"variables": map[string]any{
			"zoneTag": zone,
			"filter":  map[string]string{"datetime_geq": since.Format(time.RFC3339), "datetime_leq": now.Format(time.RFC3339)},
		},
	})
	if err != nil {
		return nil, err
	}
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GraphQL Analytics API returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Errors []json.RawMessage
		Data   struct {
			Viewer struct {
				Zones []struct {
					FirewallEventsAdaptive []struct {
						RayName, ClientIP, Datetime, Action, Source string
					}
				}
			}
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode GraphQL Analytics response: %w", err)
	}
	if len(payload.Errors) != 0 || len(payload.Data.Viewer.Zones) != 1 || payload.Data.Viewer.Zones[0].FirewallEventsAdaptive == nil {
		return nil, errors.New("GraphQL security events unavailable; check zone plan and Zone Analytics Read permission")
	}
	var facts []core.Fact
	for _, event := range payload.Data.Viewer.Zones[0].FirewallEventsAdaptive {
		ip, ipErr := netip.ParseAddr(event.ClientIP)
		at, timeErr := time.Parse(time.RFC3339Nano, event.Datetime)
		if ipErr != nil || ip.Zone() != "" || timeErr != nil || at.Before(since) || at.After(now) {
			continue
		}
		address, occurredAt := ip.Unmap().String(), at.UTC().Format(time.RFC3339Nano)
		action := core.SanitizeUntrustedText(event.Action, 40)
		source := core.SanitizeUntrustedText(event.Source, 40)
		ray := core.SanitizeUntrustedText(event.RayName, 40)
		key := core.ComputeFingerprint(zone, address, strings.Join([]string{occurredAt, ray, action, source}, "/"))
		fact := core.NewFact(c.ID(), target, FactSecurityEvent, key, map[string]any{
			"zone_id": zone, "source_ip": address, "event_at": occurredAt, "ray_id": ray,
			"action": action, "source": source,
		})
		fact.CollectedAt = now
		facts = append(facts, fact)
	}
	return facts, nil
}
