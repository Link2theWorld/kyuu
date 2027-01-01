package app

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

type recordingEdge struct {
	mu      sync.Mutex
	blocked []string
	down    bool
}

func (*recordingEdge) Name() string  { return "recording_edge" }
func (*recordingEdge) Enabled() bool { return true }
func (e *recordingEdge) MitigateIP(_ context.Context, spec containment.BlockIPSpec) (containment.DriverReceipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.down {
		return containment.DriverReceipt{}, errors.New("no route to host")
	}
	e.blocked = append(e.blocked, spec.CanonicalIP())
	return containment.DriverReceipt{Metadata: map[string]string{"rule_id": spec.CanonicalIP()}}, nil
}
func (e *recordingEdge) RevokeIP(_ context.Context, spec containment.BlockIPSpec, _ containment.DriverReceipt) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if i := slices.Index(e.blocked, spec.CanonicalIP()); i >= 0 {
		e.blocked = slices.Delete(e.blocked, i, i+1)
	}
	return nil
}

// Connecting Cloudflare is all it takes for the attacks that the audits find there to be blocked there, after a question
// or, in automatic mode, without one. The owner, the servers, private networks, Cloudflare and search engines never are.
func TestAuditsBlockAtCloudflareAndSpareTheRest(t *testing.T) {
	t.Setenv(tarpit.EnvTarpitCrawlerRanges, filepath.Join(t.TempDir(), "missing.json")) // the built-in list still counts
	ctx := context.Background()
	for mode, want := range map[string]core.EnforcementStatus{"": core.EnforcementPending, core.EnforcementModeAuto: core.EnforcementActive} {
		cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "198.51.100.7", SSHUser: "kyuu-ro"})
		cfg.Cloudflare.WAF = core.CloudflareWAF{Enabled: true, ZoneID: "zone-1"}
		cfg.Enforcement = core.EnforcementConfig{}
		if !cfg.EnforcementEnabled() || cfg.EnforcementMode() != core.EnforcementModeApproveOnly {
			t.Fatalf("Cloudflare alone: enabled %v, mode %s", cfg.EnforcementEnabled(), cfg.EnforcementMode())
		}
		cfg.Enforcement.Mode, cfg.Enforcement.AllowCIDRs = mode, []string{"198.51.100.32/28"}
		edge := &recordingEdge{}
		rt, err := newEnforcementRuntime(GlobalOptions{}, &cfg, enforcementOptions{NoNotify: true, Edge: edge})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		if rt.crawlers == nil {
			t.Error("nobody hears about the file that cannot be read")
		}
		var facts []core.Fact
		seen := func(ip, zone string, ago time.Duration) {
			facts = append(facts, core.NewFact(cloudflare.SecurityEventsCollectorID, "", cloudflareCorrelationKind, ip+zone, map[string]any{
				"source_ip": ip, "zone_id": zone, "event_at": time.Now().Add(-ago).UTC().Format(time.RFC3339Nano), "matched_kind": "canary", "attack": true,
			}))
		}
		seen("203.0.113.50", "zone-1", time.Hour)
		for _, spared := range []string{
			"198.51.100.7", "198.51.100.40", "10.0.0.5", "104.16.0.1", "66.249.66.1", "157.55.39.10", "116.179.32.10", "2001:4860:4801:10::1",
		} {
			seen(spared, "zone-1", time.Hour)
		}
		seen("203.0.113.51", "zone-2", time.Hour)
		seen("203.0.113.52", "zone-1", 48*time.Hour)
		if _, err := rt.store.UpsertFacts(ctx, facts); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if rep, err := rt.sweep(ctx); err != nil || len(rep.Errors) > 0 {
				t.Fatal(err, rep.Errors)
			}
		}
		recs, err := rt.store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
		if err != nil || len(recs) != 1 || recs[0].Subject != "203.0.113.50" || recs[0].Status != want {
			t.Errorf("mode %q: %+v, %v", mode, recs, err)
		}
		if (want == core.EnforcementActive) != slices.Equal(edge.blocked, []string{"203.0.113.50"}) {
			t.Errorf("mode %q sent %v to Cloudflare", mode, edge.blocked)
		}
	}
}

// An address is blocked at Cloudflare for an intrusion, once. What anybody can touch, a scanner of the provider or an address
// that was only claimed is no reason. What failed is tried again, and what a person took back stays away.
func TestIntrusionsAreBlockedOnceAtCloudflare(t *testing.T) {
	ctx, now := context.Background(), time.Now().UTC()
	cfg := enforceTestConfig(t, t.TempDir(), core.TargetConfig{ID: "web-1", Type: core.TargetTypeSSH, Host: "198.51.100.7", SSHUser: "kyuu-ro"})
	cfg.Cloudflare.WAF = core.CloudflareWAF{Enabled: true, ZoneID: "zone-1"}
	edge := &recordingEdge{down: true}
	rt, err := newEnforcementRuntime(GlobalOptions{Now: func() time.Time { return now }}, &cfg, enforcementOptions{NoNotify: true, Edge: edge})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	touch := func(ip string, ev core.TrapTriggerEvent) core.TrapTriggerEvent {
		t.Helper()
		ev.ID, ev.SourceIP, ev.TriggeredAt = "hit-"+ip+string(ev.Tier)+now.Format(time.RFC3339), ip, now
		if err := rt.store.RecordTrapEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	audit := func(ips ...string) (blocked []string) {
		t.Helper()
		var facts []core.Fact
		for _, ip := range ips {
			facts = append(facts, core.NewFact(cloudflare.SecurityEventsCollectorID, "edge", cloudflare.FactSecurityEvent, ip+now.String(), map[string]any{
				"source_ip": ip, "zone_id": "zone-1", "event_at": now.Add(time.Second).Format(time.RFC3339Nano),
			}))
		}
		matches, err := correlateCloudflareEvents(ctx, rt.store, core.CloudflareSecurityEvents{}, newAuditRound(), facts)
		if err != nil || len(matches) < len(ips) {
			t.Fatalf("%d matches of %d addresses: %v", len(matches), len(ips), err)
		}
		if _, err := rt.store.UpsertFacts(ctx, matches); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		if _, err := rt.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		return slices.Clone(edge.blocked)
	}
	records := func() []core.EnforcementRecord {
		t.Helper()
		recs, err := rt.store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return recs
	}

	used := core.TrapTriggerEvent{Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceVerified: true}
	touch("203.0.113.50", used)
	touch("203.0.113.51", core.TrapTriggerEvent{Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, SourceVerified: true})
	touch("203.0.113.52", core.TrapTriggerEvent{Tier: core.TrapTierInternal, Kind: core.TrapEventPublicLeak, PublicScanner: true, SourceVerified: true})
	touch("203.0.113.53", core.TrapTriggerEvent{Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion})
	audit("203.0.113.50", "203.0.113.51", "203.0.113.52", "203.0.113.53")
	if recs := records(); len(recs) != 1 || recs[0].Subject != "203.0.113.50" || recs[0].Status != core.EnforcementFailed {
		t.Fatalf("while Cloudflare is away: %+v", recs)
	}
	edge.down, now = false, now.Add(2*time.Hour)
	if got := audit(); !slices.Equal(got, []string{"203.0.113.50"}) {
		t.Fatalf("once Cloudflare is back: %v", got)
	}

	// The block for the decoy comes first, and Cloudflare sees the address after it.
	const client = "2001:db8:5::/64"
	now = now.Add(time.Minute)
	alert := core.IntrusionAlert{Severity: core.RiskIntrusion, Trap: core.IssuedTrap{TargetID: "web-1"}, Event: touch("2001:db8:5::7", used)}
	if _, err := rt.processIntrusion(ctx, alert); err != nil {
		t.Fatal(err)
	}
	if got := audit("2001:db8:5::7"); !slices.Equal(got, []string{"203.0.113.50", client}) {
		t.Fatalf("blocked at Cloudflare: %v", got)
	}
	// An older version blocked it twice. One undo lets go of both.
	twin := records()[0]
	twin.ID, twin.Key, twin.TargetID = "enf_twin", "block_source||"+client, ""
	if err := rt.store.PutEnforcementRecord(ctx, twin); err != nil {
		t.Fatal(err)
	}
	edge.blocked = append(edge.blocked, client)
	if _, err := rt.enforcer.Rollback(ctx, records()[0].ID, "web:loopback", core.EndedMistake); err != nil {
		t.Fatal(err)
	}
	n := len(records())
	touch("2001:db8:5::8", used)
	if got := audit("2001:db8:5::7", "2001:db8:5::8"); !slices.Equal(got, []string{"203.0.113.50"}) || len(records()) != n {
		t.Fatalf("after the undo: %v, %+v", got, records())
	}
}
