package anomaly

import (
	"slices"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestFromTrapEvent_DecoyInferenceUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		tier  core.TrapTier
		kind  core.TrapEventKind
		stage string
		want  bool // the event is an anomaly
		used  bool // it carries the signal
	}{
		"prompt on an internal key":       {core.TrapTierInternal, core.TrapEventIntrusion, core.InferenceStageUsed, true, true},
		"key check with an internal key":  {core.TrapTierInternal, core.TrapEventIntrusion, core.InferenceStageProbe, true, false},
		"prompt on a per-source key":      {core.TrapTierExternal, core.TrapEventExternalValueUsed, core.InferenceStageUsed, true, true},
		"scanner prompt without a key":    {core.TrapTierExternal, core.TrapEventRecon, core.InferenceStageUsed, false, false},
		"scanner listing the open models": {core.TrapTierExternal, core.TrapEventRecon, core.InferenceStageProbe, false, false},
		"other internal decoy":            {core.TrapTierInternal, core.TrapEventIntrusion, "", true, false},
	} {
		ev := core.TrapTriggerEvent{ID: "evt-1", TrapID: "trap-1", TokenID: "tok-1", Tier: tc.tier, Kind: tc.kind, SourceIP: "198.51.100.7", SourceVerified: true, UserAgent: "python-httpx/0.27"}
		if tc.stage != "" {
			ev.Headers = map[string]string{core.InferenceEventHeader: tc.stage}
		}
		anom, ok := FromTrapEvent(ev, nil)
		if ok != tc.want || slices.Contains(anom.Signals, "decoy_inference_used") != tc.used {
			t.Errorf("%s: anomaly %v, signals %v", name, ok, anom.Signals)
		}
	}
}
