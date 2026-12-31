package app

import (
	"context"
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
}

func (*recordingEdge) Name() string  { return "recording_edge" }
func (*recordingEdge) Enabled() bool { return true }
func (e *recordingEdge) MitigateIP(_ context.Context, spec containment.BlockIPSpec) (containment.DriverReceipt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blocked = append(e.blocked, spec.CanonicalIP())
	return containment.DriverReceipt{Metadata: map[string]string{"rule_id": spec.CanonicalIP()}}, nil
}
func (*recordingEdge) RevokeIP(context.Context, containment.BlockIPSpec, containment.DriverReceipt) error {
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
				"source_ip": ip, "zone_id": zone, "event_at": time.Now().Add(-ago).UTC().Format(time.RFC3339Nano), "matched_kind": "canary",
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
