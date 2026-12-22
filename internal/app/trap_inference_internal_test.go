package app

import (
	"context"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestInferenceEventHook(t *testing.T) {
	enabled := &core.Config{Traps: core.TrapsConfig{InferenceDecoy: core.InferenceDecoyConfig{Enabled: true}}}
	if inferenceEventHook(context.Background(), &core.Config{}, &AutoDefenseService{}) != nil || inferenceEventHook(context.Background(), enabled, nil) != nil {
		t.Error("the receiver gets an event hook while the service or auto-defense is off")
	}
	if inferenceEventHook(context.Background(), enabled, &AutoDefenseService{}) == nil {
		t.Error("no event hook")
	}
	for name, tc := range map[string]struct {
		kind  core.TrapEventKind
		stage string
		want  bool
	}{
		"prompt with a per-source key":   {core.TrapEventExternalValueUsed, core.InferenceStageUsed, true},
		"check of a per-source key":      {core.TrapEventExternalValueUsed, core.InferenceStageProbe, false},
		"prompt without a key":           {core.TrapEventRecon, core.InferenceStageUsed, false},
		"internal key, sent as an alert": {core.TrapEventIntrusion, core.InferenceStageUsed, false},
		"per-source value elsewhere":     {core.TrapEventExternalValueUsed, "", false},
	} {
		ev := core.TrapTriggerEvent{Kind: tc.kind, Headers: map[string]string{core.InferenceEventHeader: tc.stage}}
		if got := isPerSourceInferenceUse(ev); got != tc.want {
			t.Errorf("%s = %v", name, got)
		}
	}
}
