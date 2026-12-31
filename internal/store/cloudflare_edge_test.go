package store

import (
	"context"
	"testing"
	"time"
)

func TestCloudflareEdgeAggregatesDeduplicateAndPrune(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 30, 0, 0, time.UTC)
	zone := CloudflareZoneStatus{ZoneID: "z1", ZoneName: "example.org", Plan: "Free"}
	ev1 := CloudflareEdgeEvent{
		RayID: "ray1", ClientIP: "203.0.113.7", Country: "DE", At: now.Add(-20 * time.Minute),
		Action: "block", Bucket: "blocked", Source: "firewallManaged", Path: "/wp-login.php", RuleID: "r1",
	}
	ev2 := CloudflareEdgeEvent{
		RayID: "ray2", ClientIP: "203.0.113.8", Country: "US", At: now.Add(-2 * time.Hour),
		Action: "managed_challenge", Bucket: "challenged", Source: "firewallCustom", Path: "/admin", RuleID: "r2",
	}
	ev3 := CloudflareEdgeEvent{
		RayID: "ray3", ClientIP: "203.0.113.9", Country: "DE", At: now.Add(-50 * time.Hour),
		Action: "log", Bucket: "logged", Source: "waf", Path: "/api", RuleID: "r3",
	}

	if err := st.RecordCloudflareEdgeBatch(ctx, zone, []CloudflareEdgeEvent{ev1, ev2, ev3}, true, now); err != nil {
		t.Fatal(err)
	}
	// Repeating the same batch must not double-count any event.
	if err := st.RecordCloudflareEdgeBatch(ctx, zone, []CloudflareEdgeEvent{ev1, ev2, ev3}, false, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	sum24, err := st.CloudflareEdgeSummary(ctx, "z1", now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if sum24.Stopped != 2 || sum24.Blocked != 1 || sum24.Challenged != 1 || sum24.Logged != 0 || !sum24.Capped {
		t.Fatalf("24h summary = %+v", sum24)
	}
	if sum24.Hours[23] != 1 || sum24.Hours[21] != 1 {
		t.Fatalf("24h hours buckets = %v", sum24.Hours)
	}

	sum7d, err := st.CloudflareEdgeSummary(ctx, "z1", now.Add(-7*24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if sum7d.Stopped != 2 || sum7d.Logged != 1 || len(sum7d.Countries) != 2 || sum7d.Countries[0].Key != "DE" || sum7d.Countries[0].Count != 2 {
		t.Fatalf("7d summary = %+v", sum7d)
	}

	// Recording an error keeps last_read_at and aggregates intact.
	if err := st.RecordCloudflareZoneError(ctx, zone, "permission", "HTTP 403", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	zones, err := st.ListCloudflareZones(ctx)
	if err != nil || len(zones) != 1 || zones[0].LastWhy != "permission" || zones[0].LastReadAt.IsZero() {
		t.Fatalf("zones after error = %+v, err=%v", zones, err)
	}

	// A site without attacks has records as well, from the time that the first reading covers.
	quiet := CloudflareZoneStatus{ZoneID: "z2", ZoneName: "example.net", Since: now.Add(-23 * time.Hour)}
	if err := st.RecordCloudflareEdgeBatch(ctx, quiet, nil, false, now); err != nil {
		t.Fatal(err)
	}
	zones, err = st.ListCloudflareZones(ctx)
	if err != nil || len(zones) != 2 || !zones[0].Since.Equal(quiet.Since.Truncate(time.Hour)) {
		t.Fatalf("quiet zone = %+v, err=%v", zones, err)
	}

	// Retention pruning removes aged rows.
	if _, err := st.PruneRetention(ctx, 90, now.Add(95*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, err := st.CloudflareEdgeSummary(ctx, "z1", now.Add(-7*24*time.Hour), now)
	if err != nil || after.Stopped != 0 || after.Logged != 0 {
		t.Fatalf("after prune = %+v, err=%v", after, err)
	}
	zones, err = st.ListCloudflareZones(ctx)
	if err != nil || len(zones) != 0 {
		t.Fatalf("zones after prune = %+v, err=%v", zones, err)
	}
}
