package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func TestCloudflareSecurityEventsCorrelateTarpitSequenceAndCanary(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/zones" {
			fmt.Fprint(w, `{"success":true,"result":[{"id":"bad-zone"},{"id":"zone-id"}]}`)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/graphql" || r.Header.Get("Authorization") != "Bearer readonly-fixture" {
			t.Error("unexpected GraphQL method, path or token")
		}
		var req struct {
			Variables struct {
				ZoneTag string
				Filter  map[string]string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if req.Variables.ZoneTag == "bad-zone" {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"data":null,"errors":[{"message":"too many queries in progress, please try again later","path":null,"extensions":{"timestamp":"2026-01-02T03:04:05Z"}}]}`)
			return
		}
		if req.Variables.ZoneTag != "zone-id" || req.Variables.Filter["datetime_geq"] != "2026-01-02T02:04:05Z" ||
			req.Variables.Filter["datetime_leq"] != "2026-01-02T03:04:05Z" {
			t.Errorf("unexpected GraphQL variables: %+v", req.Variables)
		}
		fmt.Fprint(w, `{"data":{"viewer":{"zones":[{"firewallEventsAdaptive":[
			{"clientIP":"203.0.113.7","datetime":"2026-01-02T03:00:00Z","action":"block","source":"waf","rayName":"fixture-a"},
			{"clientIP":"198.51.100.3","datetime":"2026-01-02T03:01:00Z","action":"challenge","source":"waf","rayName":"fixture-b"}
		]}]}},"errors":null}`)
	}))
	defer server.Close()
	vault, err := security.OpenVault(filepath.Join(dir, "vault"), "test vault passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("cf-read", "readonly-fixture"); err != nil {
		t.Fatal(err)
	}
	collector, err := cloudflare.NewSecurityEventsCollector(cloudflare.ExposureConfig{
		BaseURL: server.URL, HTTPClient: server.Client(), ReadOnlyTokenVaultRef: "cf-read",
	}, vault, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	sources := &v3Sources{global: []scopedCollector{{
		collector: collector, target: core.TargetConfig{ID: "cloudflare-security-events"}, kind: core.SourceKindCloudflare,
	}}}
	collectionRound := newAuditRound()
	facts, err := sources.collectRound(ctx, collectionRound)
	if err != nil || len(facts) != 2 || len(collectionRound.failures()) != 1 {
		t.Fatalf("collect: %d facts, failures %v, error %v", len(facts), collectionRound.failures(), err)
	}
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID: "canary-hit", SourceIP: "203.0.113.7", TriggeredAt: now.Add(-time.Minute), Tier: core.TrapTierInternal,
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := filepath.Join(dir, "tarpit snapshot.db")
	telemetry, err := tarpit.OpenSQLiteTelemetryStore(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []tarpit.TelemetryRecord{
		{ID: "too-early", SourceIP: "203.0.113.7", RecordedAt: now.Add(-20 * time.Minute)},
		{ID: "tarpit-first", SourceIP: "203.0.113.7", RecordedAt: now.Add(-5 * time.Minute)},
		{ID: "tarpit-second", SourceIP: "::ffff:203.0.113.7", RecordedAt: now.Add(-4 * time.Minute)},
		{ID: "different-address", SourceIP: "192.0.2.5", RecordedAt: now.Add(-3 * time.Minute)},
	} {
		row.ExpiresAt = now.Add(time.Hour)
		if err := telemetry.RecordTelemetry(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	if err := telemetry.Close(); err != nil {
		t.Fatal(err)
	}
	correlations, err := correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{TarpitSnapshotPath: snapshot}, newAuditRound(), facts)
	if err != nil || len(correlations) != 3 {
		t.Fatalf("correlate: %d facts, %v", len(correlations), err)
	}
	want := map[string]string{"tarpit-first": "tarpit", "tarpit-second": "tarpit", "canary-hit": "canary"}
	for _, match := range correlations {
		id := edgeFactString(match, "matched_event_id")
		if want[id] == "" || want[id] != edgeFactString(match, "matched_kind") || edgeFactString(match, "edge_event_id") != facts[0].ID {
			t.Fatalf("unexpected correlation: %+v", match.Data)
		}
		delete(want, id)
	}
	if _, err := st.UpsertFacts(ctx, append(facts, correlations...)); err != nil {
		t.Fatal(err)
	}
	if got, err := st.ListFacts(ctx, "", cloudflareCorrelationKind); err != nil || len(got) != 3 {
		t.Fatalf("persisted correlations: %d, %v", len(got), err)
	}
	for i := range cloudflareMatchesPerSource * 2 {
		if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
			ID: fmt.Sprintf("burst-%02d", i), SourceIP: "203.0.113.7",
			TriggeredAt: now.Add(-time.Duration(i) * time.Second), Tier: core.TrapTierInternal,
		}); err != nil {
			t.Fatal(err)
		}
	}
	correlations, err = correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{TarpitSnapshotPath: snapshot}, newAuditRound(), facts)
	if err != nil || len(correlations) != cloudflareMatchesPerSource+2 {
		t.Fatalf("correlate burst: %d facts, %v", len(correlations), err)
	}
	round := newAuditRound()
	correlations, err = correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{
		TarpitSnapshotPath: filepath.Join(dir, "missing.sqlite"),
	}, round, facts)
	if err != nil || len(correlations) != cloudflareMatchesPerSource || len(round.failures()) != 1 {
		t.Fatalf("correlate without tarpit: %d facts, failures %v, error %v", len(correlations), round.failures(), err)
	}
	round.ok("other-source")
	round.finish(facts)
	if round.keepUnseen(core.Finding{Asset: core.Asset{Host: "other-source"}}, now) {
		t.Fatal("missing tarpit snapshot masked a finding from another source")
	}
}

func TestCloudflareCorrelationReservesMatchesForQuietZones(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	record := func(id, ip string, at time.Time) {
		t.Helper()
		if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
			ID: id, SourceIP: ip, TriggeredAt: at, Tier: core.TrapTierInternal,
		}); err != nil {
			t.Fatal(err)
		}
	}
	record("quiet-hit", "198.51.100.7", now.Add(-time.Minute))
	for i := range cloudflareMatchesPerSource {
		record(fmt.Sprintf("busy-%d", i), "203.0.113.7", now)
	}
	for i := range cloudflareCorrelationBudget {
		record(fmt.Sprintf("unrelated-%d", i), "192.0.2.7", now.Add(time.Duration(i)*time.Millisecond))
	}
	event := func(zone, ip, id string) core.Fact {
		return core.NewFact(cloudflare.SecurityEventsCollectorID, "edge", cloudflare.FactSecurityEvent, id,
			map[string]any{"zone_id": zone, "source_ip": ip, "event_at": now.Format(time.RFC3339Nano)})
	}
	sparseFacts := []core.Fact{event("busy-zone", "203.0.113.7", "only-match")}
	for i := range cloudflareCorrelationBudget {
		sparseFacts = append(sparseFacts, event("busy-zone", "198.51.100.10", fmt.Sprint(i)))
	}
	matches, err := correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{}, newAuditRound(), sparseFacts)
	if err != nil || len(matches) != cloudflareMatchesPerSource {
		t.Fatalf("unmatched events and the disabled source must not use any budget: %d matches, %v", len(matches), err)
	}
	var facts []core.Fact
	for i := range cloudflareCorrelationBudget / cloudflareMatchesPerSource {
		facts = append(facts, event(fmt.Sprintf("busy-zone-%d", i/1000), "203.0.113.7", fmt.Sprint(i)))
	}
	quiet := event("quiet-zone", "198.51.100.7", "quiet")
	facts = append(facts, quiet)
	matches, err = correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{}, newAuditRound(), facts)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) > cloudflareCorrelationBudget {
		t.Fatalf("produced %d correlations above the budget", len(matches))
	}
	for _, match := range matches {
		if edgeFactString(match, "edge_event_id") == quiet.ID && edgeFactString(match, "matched_event_id") == "quiet-hit" {
			return
		}
	}
	t.Fatal("busy zones and newer unrelated traffic hid the quiet zone's match")
}

func TestCloudflareCorrelationCapsMatchesAcrossSources(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	snapshot := filepath.Join(dir, "tarpit.db")
	telemetry, err := tarpit.OpenSQLiteTelemetryStore(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	const source = "203.0.113.7"
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID: "canary", SourceIP: source, TriggeredAt: now, Tier: core.TrapTierInternal,
	}); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.RecordTelemetry(ctx, tarpit.TelemetryRecord{
		ID: "tarpit", SourceIP: source, RecordedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := telemetry.Close(); err != nil {
		t.Fatal(err)
	}
	var facts []core.Fact
	for zone := range 6 {
		for event := range 1000 {
			facts = append(facts, core.NewFact(cloudflare.SecurityEventsCollectorID, "edge", cloudflare.FactSecurityEvent,
				fmt.Sprintf("%d-%d", zone, event),
				map[string]any{"zone_id": fmt.Sprint(zone), "source_ip": source, "event_at": now.Format(time.RFC3339Nano)}))
		}
	}
	matches, err := correlateCloudflareEvents(ctx, st, core.CloudflareSecurityEvents{TarpitSnapshotPath: snapshot}, newAuditRound(), facts)
	if err != nil || len(matches) != cloudflareCorrelationBudget {
		t.Fatalf("expected exactly %d matches, got %d, %v", cloudflareCorrelationBudget, len(matches), err)
	}
	canaries := make(map[string]bool)
	tarpitsByZone := make(map[string]int)
	for _, match := range matches {
		if edgeFactString(match, "matched_kind") == "canary" {
			canaries[edgeFactString(match, "edge_event_id")] = true
		} else {
			tarpitsByZone[edgeFactString(match, "zone_id")]++
		}
	}
	if len(canaries) != len(facts) || len(tarpitsByZone) != 6 {
		t.Fatalf("expected every event to have a canary match and every zone to have tarpit matches, got %d events and %v", len(canaries), tarpitsByZone)
	}
}
