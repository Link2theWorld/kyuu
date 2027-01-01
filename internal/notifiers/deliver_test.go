package notifiers

import (
	"context"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// A channel that never answers keeps no other one from the message, and nobody who waits for the result.
func TestAHangingChannelHoldsUpNoOther(t *testing.T) {
	within := deliverWithin
	t.Cleanup(func() { deliverWithin = within })
	deliverWithin = 100 * time.Millisecond

	told := make(chan struct{}, 1)
	began := time.Now()
	hangs := func(ctx context.Context, _ core.NotificationEvent) error { <-ctx.Done(); return ctx.Err() }
	d := Dispatcher{Notifiers: []core.Notifier{
		core.NotifierFunc{PluginID: "hangs", Fn: hangs},
		core.NotifierFunc{PluginID: "hangs-too", Fn: hangs},
		core.NotifierFunc{PluginID: "works", Fn: func(context.Context, core.NotificationEvent) error {
			if time.Since(began) >= deliverWithin {
				t.Error("the channel that works got the message late")
			}
			told <- struct{}{}
			return nil
		}},
	}}
	sent, err := d.Deliver(t.Context(), core.NotificationEvent{Kind: core.NotifyIntrusionAlert})
	if len(told) != 1 || len(sent) != 1 || err == nil || time.Since(began) > 10*deliverWithin {
		t.Errorf("%d told, %d sent, %v, after %v", len(told), len(sent), err, time.Since(began))
	}
}
