package app

import (
	"context"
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
	again   bool      // asked for while an audit ran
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
	a.again = a.running
	a.launch()
}

func (a *serveAudits) launch() {
	if a.running || a.ctx.Err() != nil {
		return
	}
	a.running, a.began = true, a.now()
	if a.state.First == dashboard.AuditFailed {
		a.state.First = dashboard.AuditRunning
	}
	go func() { a.done <- a.run(a.ctx) }()
}

// finish records the end of an audit and begins the one that was asked for meanwhile.
func (a *serveAudits) finish(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.running = false
	a.state.Last = a.began
	if err == nil {
		a.state.First = ""
	} else if a.state.First == dashboard.AuditRunning {
		a.state.First = dashboard.AuditFailed
	}
	a.state.Requested = a.again
	if a.again {
		a.again = false
		a.launch()
	}
}

// State implements dashboard.Audits.
func (a *serveAudits) State() dashboard.AuditState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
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
