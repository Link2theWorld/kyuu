package target_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// Ports that time out say nothing about a host. Ports that refuse show it is up with nothing open.
func TestL0ReportsExposureOnlyForHostsThatAnswer(t *testing.T) {
	for name, probe := range map[string]struct {
		err      error
		answered bool
	}{
		"no answer": {errors.New("i/o timeout"), false},
		"refused":   {nil, true},
	} {
		for _, host := range []string{"203.0.113.10", "203.0.113.0/30"} {
			c := target.NewL0Collector()
			c.TCP = target.TCPProberFunc(func(context.Context, string, int) (target.TCPProbeResult, error) {
				return target.TCPProbeResult{}, probe.err
			})
			facts, err := c.Collect(context.Background(), core.TargetConfig{ID: "edge", Host: host})
			if err != nil {
				t.Fatal(err)
			}
			eval := core.NewEvalContext(facts, nil, time.Now())
			if got := len(eval.FactsOfKind(target.FactExternalExposure)) > 0; got != probe.answered {
				t.Errorf("%s, %s: exposure reported %v, want %v", name, host, got, probe.answered)
			}
			for _, f := range eval.FactsOfKind(target.FactCDNExposure) {
				if _, got := f.Data["direct_origin_exposed"]; got != probe.answered {
					t.Errorf("%s, %s: origin exposure in %v, want it only for a host that answered", name, host, f.Data)
				}
			}
		}
	}
}
