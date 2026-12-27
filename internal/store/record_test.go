package store

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestPruneRetentionPreservesRecordHistory(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	old := now.Add(-120 * 24 * time.Hour)
	recent := now.Add(-5 * 24 * time.Hour)

	if _, err := st.UpsertFact(ctx, core.Fact{
		TargetID: "host-01", Collector: "ssh", Kind: "host.meta", Key: "meta",
		CollectedAt: old, Data: map[string]any{"hostname": "host-01", "os_id": "ubuntu"},
	}); err != nil {
		t.Fatal(err)
	}

	f := core.Finding{
		RuleID: "zt02.public_database", Module: "zt", Title: "open port", Severity: core.RiskHigh,
		Asset:  core.Asset{ID: "host-01:6379", Host: "host-01", Scope: core.AssetScopeHost},
		Status: core.StatusFixed, FirstSeenAt: old, LastSeenAt: old,
	}
	f.EnsureFingerprint("6379")
	if _, err := st.UpsertScanFindings(ctx, []core.Finding{f}, old); err != nil {
		t.Fatal(err)
	}
	if err := st.TransitionFindingStatus(ctx, f.Fingerprint, core.StatusFixed, nil); err != nil {
		t.Fatal(err)
	}

	if err := st.SeeOwner(ctx, core.Owner{Address: "192.0.2.5", How: core.OwnerByKey, LastSeen: old}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []core.TrapTriggerEvent{
		// Old attacker that will be fully pruned -> preserved in Caught.
		{ID: "old-a", TrapID: "t1", TokenID: "k1", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "198.51.100.10", TriggeredAt: old},
		// Old hit from owner -> excluded.
		{ID: "old-own", TrapID: "t1", TokenID: "k1", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "192.0.2.5", TriggeredAt: old},
		// Attacker with both old and recent hit -> not double-counted when old hit is pruned.
		{ID: "old-b", TrapID: "t2", TokenID: "k2", Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, SourceIP: "203.0.113.20", TriggeredAt: old},
		{ID: "new-b", TrapID: "t2", TokenID: "k2", Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, SourceIP: "203.0.113.20", TriggeredAt: recent},
		// Self-test and scanner noise -> excluded.
		{ID: "old-st", TrapID: "t1", TokenID: "k1", Tier: core.TrapTierInternal, Kind: core.TrapEventSelfTest, SelfTest: true, SourceIP: "198.51.100.99", TriggeredAt: old},
		{ID: "old-pub", TrapID: "t1", TokenID: "k1", Tier: core.TrapTierInternal, Kind: core.TrapEventPublicLeak, PublicScanner: true, SourceIP: "198.51.100.98", TriggeredAt: old},
	} {
		if err := st.RecordTrapEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	// Prune twice to verify idempotency.
	for range 2 {
		if _, err := st.PruneRetention(ctx, 90, now); err != nil {
			t.Fatal(err)
		}
	}

	hist, err := st.RecordHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !hist.Audited || hist.Fixed != 1 || hist.Caught != 1 || hist.Since.Format("2006-01-02") != old.Format("2006-01-02") {
		t.Fatalf("RecordHistory = %+v, want audited=true fixed=1 caught=1 since=%s", hist, old.Format("2006-01-02"))
	}
}
