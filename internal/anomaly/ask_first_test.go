package anomaly

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The question about a decoy does not hold back the answer to an attack of the same source.
func TestAScanAfterADecoy(t *testing.T) {
	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	policy := DefaultWakePolicy()
	policy.Enabled, policy.Mode, policy.CoalesceWindow = true, core.AutoDefenseModeAuto, 0
	c, err := NewWakeController(WakeControllerConfig{
		Policy: policy, Clock: func() time.Time { return now },
		Handler: func(context.Context, AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			return WakeExecutionResult{FWActionsCount: 1}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop(context.Background()) })
	for i, tc := range []struct {
		source DetectionSource
		want   WakeDecisionStatus
	}{
		{SourceTrapExternal, DecisionExecuted},
		{SourceTrapExternal, DecisionSuppressedCooldown},
		{SourceAccessLog, DecisionExecuted},
		{SourceAccessLog, DecisionSuppressedCooldown},
		{SourceTrapExternal, DecisionSuppressedCooldown},
	} {
		now = now.Add(10 * time.Second)
		rec, err := c.SubmitAndWait(context.Background(), AnomalyEvent{
			ObservedAt: now, Source: tc.source, Category: CategoryAIPentestAgent, Severity: core.RiskHigh, Confidence: 95,
			SourceIP: "198.51.100.44", SourceVerified: true, TargetID: "host-01",
		})
		if err != nil || rec.Status != tc.want {
			t.Errorf("event %d (%s): %s, want %s (%s) %v", i, tc.source, rec.Status, tc.want, rec.Reason, err)
		}
	}
}
