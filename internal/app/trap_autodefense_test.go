package app

import (
	"context"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// usedOutside is the use of a key that anybody can find on the outside.
func usedOutside(t *testing.T, at time.Time, source string) anomaly.AnomalyEvent {
	t.Helper()
	ev, ok := anomaly.FromTrapEvent(core.TrapTriggerEvent{
		ID: "use-" + source, TokenID: "token", Kind: core.TrapEventExternalValueUsed, Tier: core.TrapTierExternal,
		TriggeredAt: at, SourceIP: source, SourceVerified: true, Host: "host-01", RoutePath: "/v1/chat/completions",
		Headers: map[string]string{core.InferenceEventHeader: core.InferenceStageUsed},
	}, nil)
	if !ok {
		t.Fatal("the use of a decoy key is no anomaly")
	}
	return ev
}

func scanOf(at time.Time, source, path string) anomaly.AnomalyEvent {
	return anomaly.AnomalyEvent{
		ID: "scan-" + source, ObservedAt: at, Source: anomaly.SourceAccessLog, Category: anomaly.CategoryAIPentestAgent,
		Severity: core.RiskHigh, Confidence: 95, SourceIP: source, SourceVerified: true, TargetID: "host-01", Path: path,
		Signals: []string{"secret_path_enumeration"},
	}
}

// Anybody can find a decoy on the outside, also by accident. KYUU asks before it blocks whoever touched one, even when it
// blocks on its own otherwise.
func TestADecoyOnTheOutsideOnlyAsks(t *testing.T) {
	lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
		o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: filepath.Join(t.TempDir(), "waf")}
		o.Policy.WAFBackend = "local_nginx"
		o.Config.Targets[0].Type = "local"
		o.HotDeployOptions = HotDeployOptions{
			Host: &recordingHostChannel{available: map[string]bool{o.Config.Targets[0].ID: true}}, LocalWAFRunner: testAppLocalWAFRunner{},
		}
	})
	outside := func(source string) anomaly.AnomalyEvent { return usedOutside(t, lab.clock(), source) }
	scan := func(source string) anomaly.AnomalyEvent { return scanOf(lab.clock(), source, "/.env") }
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

// A source touched a decoy on the outside, and a person is asked about it. Then it attacks.
func TestAnAttackAfterADecoyIsBlocked(t *testing.T) {
	ctx := context.Background()
	host := &recordingHostChannel{}
	dir := filepath.Join(t.TempDir(), "waf")
	lab := newWakeLab(t, core.AutoDefenseModeAuto, func(o *AutoDefenseServiceConfig) {
		o.Config.Enforcement.LocalWAF = core.LocalWAFConfig{Enabled: true, Engine: "nginx", SnippetDir: dir}
		o.Policy.WAFBackend = "local_nginx"
		o.Config.Targets[0].Type = "local"
		host.available = map[string]bool{o.Config.Targets[0].ID: true}
		o.HotDeployOptions = HotDeployOptions{Host: host, LocalWAFRunner: testAppLocalWAFRunner{}}
	})
	actions := func() []core.EnforcementRecord {
		t.Helper()
		recs, err := lab.st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(recs, func(a, b core.EnforcementRecord) int { return strings.Compare(a.Kind, b.Kind) })
		return recs
	}
	if rec, err := lab.svc.SubmitAndWait(ctx, usedOutside(t, lab.clock(), "198.51.100.44")); err != nil || rec.Result == nil {
		t.Fatalf("%+v %v", rec, err)
	}
	asked := actions()
	if len(asked) != 2 || asked[0].Status != core.EnforcementPending || asked[1].Status != core.EnforcementPending {
		t.Fatalf("%+v", asked)
	}
	lab.mu.Lock()
	lab.now = lab.now.Add(10 * time.Minute)
	lab.mu.Unlock()
	rec, err := lab.svc.SubmitAndWait(ctx, scanOf(lab.clock(), "198.51.100.44", "/v1/chat/completions"))
	if err != nil || rec.Result == nil || !maps.Equal(rec.Result.ActionStatuses, map[string]int{"applied": 2}) {
		t.Fatalf("%+v %v", rec.Result, err)
	}
	now := actions()
	for i := range now {
		if len(now) != 2 || now[i].ID != asked[i].ID || now[i].Status != core.EnforcementActive || !now[i].Auto {
			t.Fatalf("%+v", now)
		}
	}
	rules, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if _, blocked := host.rules["host-01"][asked[0].ID]; err != nil || len(rules) != 1 || !blocked {
		t.Errorf("rules of nginx %v, of the firewall %v", rules, host.rules)
	}
}
