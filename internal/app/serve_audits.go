package app

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// serveAudits runs the audits of kyuu serve one at a time, beside its loop: a server that never answers
// holds up neither the blocks that expire nor the end of serve.
type serveAudits struct {
	ctx  context.Context
	run  func(context.Context) error
	now  func() time.Time
	done chan error // the loop reads the result of each audit and calls finish

	mu      sync.Mutex
	running bool
	again   bool      // another one follows the audit that runs
	asked   bool      // a person asked for that one
	began   time.Time // start of the latest audit
	state   dashboard.AuditState
}

// start begins an audit unless one runs.
func (a *serveAudits) start() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.launch()
}

// Request implements dashboard.Audits. An audit that runs may have read a server before the change
// that the next one has to see, so it does not count.
func (a *serveAudits) Request() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.Requested = true
	a.again, a.asked = a.running, a.running
	a.launch()
}

// refresh has an audit read everything after now. One that runs may have stood still while the computer slept.
func (a *serveAudits) refresh() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.again = a.again || a.running
	a.launch()
}

func (a *serveAudits) launch() {
	if a.running || a.ctx.Err() != nil {
		return
	}
	a.running, a.began = true, a.now()
	go func() { a.done <- a.run(a.ctx) }()
}

// stoppedAudit is the error of an audit that has no results. Others may have failed too, at a server or with a message.
type stoppedAudit struct {
	error
	noted bool // the store says so
}

func (e stoppedAudit) Unwrap() error { return e.error }

// finish records the end of an audit, whose outcome is in the store, and begins the one that was asked for meanwhile. When
// a full disk stopped the audit, the store may not even take a note of that.
func (a *serveAudits) finish(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.running = false
	if stopped := (stoppedAudit{}); errors.As(err, &stopped) {
		a.state = dashboard.AuditState{Last: a.state.Last}
		if !stopped.noted {
			a.state.Failed, a.state.FailedAt = cmp.Or(dashboard.FailureCode(err), "other"), a.now()
		}
	} else {
		a.state = dashboard.AuditState{Last: a.began}
	}
	a.state.Requested = a.asked
	if a.again {
		a.again, a.asked = false, false
		a.launch()
	}
}

// State implements dashboard.Audits.
func (a *serveAudits) State() dashboard.AuditState {
	a.mu.Lock()
	defer a.mu.Unlock()
	state := a.state
	state.Running = a.running
	return state
}

// works reports whether an audit runs.
func (a *serveAudits) works() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running
}

// wait returns when no audit runs or ctx is done. It is for the end of serve: no audit begins once the
// context of the audits is done.
func (a *serveAudits) wait(ctx context.Context) {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	if !running {
		return
	}
	select {
	case <-a.done:
	case <-ctx.Done():
	}
}
