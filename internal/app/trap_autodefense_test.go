package app

import (
	"context"
	"maps"
	"path/filepath"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Anybody can find a decoy on the outside, also by accident. KYUU asks before it blocks whoever touched one, even when it
// blocks on its own otherwise.
func TestADecoyOnTheOutsideOnlyAsks(t *testing.T) {
	runners := &recordingHotDeployRunners{}
	lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
		o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: filepath.Join(t.TempDir(), "waf")}
		o.Policy.WAFBackend = "local_nginx"
		o.Config.Targets[0].Type = "local"
		o.HotDeployOptions = HotDeployOptions{
			LocalCommandRunner: recordingFWRunner{parent: runners}, LocalWAFRunner: recordingWAFRunner{parent: runners}, LocalFirewallBackend: "nftables",
		}
	})
	outside := func(source string) anomaly.AnomalyEvent {
		ev, ok := anomaly.FromTrapEvent(core.TrapTriggerEvent{
			ID: "use-" + source, TokenID: "token", Kind: core.TrapEventExternalValueUsed, Tier: core.TrapTierExternal,
			TriggeredAt: lab.clock(), SourceIP: source, SourceVerified: true, Host: "host-01", RoutePath: "/v1/chat/completions",
			Headers: map[string]string{core.InferenceEventHeader: core.InferenceStageUsed},
		}, nil)
		if !ok {
			t.Fatal("the use of a decoy key is no anomaly")
		}
		return ev
	}
	scan := func(source string) anomaly.AnomalyEvent {
		return anomaly.AnomalyEvent{
			ID: "scan-" + source, ObservedAt: lab.clock(), Source: anomaly.SourceAccessLog, Category: anomaly.CategoryAIPentestAgent,
			Severity: core.RiskHigh, Confidence: 95, SourceIP: source, SourceVerified: true, TargetID: "host-01", Path: "/.env",
			Signals: []string{"secret_path_enumeration"},
		}
	}
	for name, tc := range map[string]struct {
		events []anomaly.AnomalyEvent
		want   map[string]int
	}{
		"decoy":          {[]anomaly.AnomalyEvent{outside("198.51.100.44")}, map[string]int{"pending_approval": 2}},
		"decoy and scan": {[]anomaly.AnomalyEvent{outside("198.51.100.45"), scan("198.51.100.45")}, map[string]int{"applied": 2}},
	} {
		rec, err := lab.svc.SubmitAndWait(context.Background(), tc.events...)
		if err != nil || rec.Result == nil {
			t.Fatalf("%s: %+v %v", name, rec, err)
		}
		if !maps.Equal(rec.Result.ActionStatuses, tc.want) {
			t.Errorf("%s: %v, want %v", name, rec.Result.ActionStatuses, tc.want)
		}
	}
}
