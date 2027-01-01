package traps

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	alertTimeout = 2 * time.Minute  // for one try
	unsentAfter  = 20 * time.Minute // longer than all alertRetries take: whoever sent the alert has given up or ended
	lateAfter    = time.Hour
	lastTry      = 3 * time.Second // for a channel that does not answer while KYUU ends
)

// alertRetries is how long a channel that did not take an alert rests before each further try.
var alertRetries = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute}

// alertSender keeps track of the alerts on their way.
type alertSender struct {
	mu      sync.Mutex // no alert starts while Close begins to wait
	sending sync.WaitGroup
	ending  chan struct{}
	over    chan struct{} // what is still on its way is given up
	retries []time.Duration
}

func (s *alertSender) ended() bool {
	select {
	case <-s.ending:
		return true
	default:
		return false
	}
}

// begin runs send in the background, unless the receiver has ended.
func (s *alertSender) begin(send func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended() {
		return false
	}
	s.sending.Go(send)
	return true
}

// Wait returns when the alerts so far are sent, or given up.
func (r *Receiver) Wait() { r.alerts.sending.Wait() }

// Close is for the end of KYUU: the alerts that wait for another try get it now, their last one. Those that nobody took stay
// in the store for SendUnsent of the next start.
func (r *Receiver) Close() {
	r.alerts.mu.Lock()
	if !r.alerts.ended() {
		close(r.alerts.ending)
		defer time.AfterFunc(lastTry, func() { close(r.alerts.over) }).Stop()
	}
	r.alerts.mu.Unlock()
	r.Wait()
}

// tell sends alert in the background: a slow answer would give the decoy away.
func (r *Receiver) tell(ctx context.Context, alert core.IntrusionAlert) {
	ctx = context.WithoutCancel(ctx)
	to := r.channels(alert)
	hold := func(tried time.Time) {
		if r.cfg.Store != nil && len(to) > 0 {
			_ = r.cfg.Store.HoldAlert(ctx, decoyOf(alert.Event), core.ClientKey(alert.Event.SourceIP), alert, tried)
		}
	}
	if !r.alerts.begin(func() {
		hold(r.now())
		explained := alert
		if r.cfg.Explain != nil {
			explained = r.cfg.Explain(ctx, alert)
		}
		if len(to) > 0 && !r.deliver(ctx, to, explained, r.alerts.retries) {
			r.repeats.forget(alert.Event)
			if r.alerts.ended() {
				hold(time.Time{}) // the next KYUU need not wait
			}
		}
	}) {
		hold(time.Time{})
	}
}

// SendUnsent tries once more to send the alerts that no channel took, also those from before KYUU started.
func (r *Receiver) SendUnsent(ctx context.Context) {
	if r.cfg.Store == nil || len(r.cfg.Notifiers) == 0 {
		return
	}
	ctx, now := context.WithoutCancel(ctx), r.now()
	alerts, err := r.cfg.Store.UnsentAlerts(ctx, now, unsentAfter)
	if err != nil {
		return // the next round comes soon
	}
	for _, alert := range alerts {
		if r.cfg.Handled != nil && r.cfg.Handled(alert) {
			_ = r.cfg.Store.DropAlert(ctx, decoyOf(alert.Event), core.ClientKey(alert.Event.SourceIP))
			continue
		}
		use, to := alert.Event, r.channels(alert)
		use.TriggeredAt = now
		if len(to) == 0 || !r.repeats.alert(use) {
			continue
		}
		r.alerts.begin(func() {
			if !r.deliver(ctx, to, alert, nil) {
				r.repeats.forget(use)
			}
		})
	}
}

func (r *Receiver) message(alert *core.IntrusionAlert) core.NotificationEvent {
	late := r.now().Sub(alert.Event.TriggeredAt) >= lateAfter
	return core.NotificationEvent{Kind: core.NotifyIntrusionAlert, MinimalDetail: r.cfg.MinimalDetail, Intrusion: alert, Late: late}
}

// channels returns the Notifiers that want to know of alert.
func (r *Receiver) channels(alert core.IntrusionAlert) []core.Notifier {
	return slices.DeleteFunc(slices.Clone(r.cfg.Notifiers), func(n core.Notifier) bool {
		if n == nil {
			return true
		}
		_, wanted := core.Says(n, r.message(&alert))
		return !wanted
	})
}

// deliver sends alert to each channel by itself, so that one that is broken neither delays nor repeats what the others get. It
// reports whether any took it.
func (r *Receiver) deliver(ctx context.Context, to []core.Notifier, alert core.IntrusionAlert, retries []time.Duration) bool {
	send := func(n core.Notifier) error {
		ctx, cancel := context.WithTimeout(ctx, alertTimeout)
		defer cancel()
		go func() {
			select {
			case <-ctx.Done():
			case <-r.alerts.over:
				cancel()
			}
		}()
		return n.Notify(ctx, r.message(&alert))
	}
	var took atomic.Bool
	var wg sync.WaitGroup
	for _, n := range to {
		wg.Go(func() {
			for i := 0; ; i++ {
				err := send(n)
				if err == nil {
					if !took.Swap(true) && r.cfg.Store != nil {
						_ = r.cfg.Store.DropAlert(ctx, decoyOf(alert.Event), core.ClientKey(alert.Event.SourceIP))
					}
					return
				}
				if i == 0 && r.cfg.OnNotSent != nil {
					r.cfg.OnNotSent(fmt.Errorf("%s: %w", n.ID(), err))
				}
				if i >= len(retries) || r.alerts.ended() {
					return
				}
				select {
				case <-time.After(retries[i]):
				case <-r.alerts.ending:
				}
			}
		})
	}
	wg.Wait()
	if r.cfg.Store != nil {
		r.cfg.Store.AlertsGetThrough(took.Load())
	}
	return took.Load()
}
