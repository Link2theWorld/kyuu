package app

import (
	"context"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// lateExplainer has the AI explain what the audits of kyuu serve found, beside them: no result waits for an AI.
type lateExplainer struct {
	ctx     context.Context
	ai      *llm.Explainer // nil without an AI
	st      *store.Store
	now     func() time.Time
	changed func()

	wg          sync.WaitGroup
	mu          sync.Mutex
	busy, again bool
}

// start begins with the findings that have no explanation yet. Those of an audit that ends meanwhile follow.
func (l *lateExplainer) start() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.ai.Enabled() || l.ctx.Err() != nil {
		return
	}
	if l.busy {
		l.again = true
		return
	}
	l.busy = true
	l.wg.Go(func() {
		for {
			l.round()
			l.mu.Lock()
			if !l.again {
				l.busy = false
				l.mu.Unlock()
				return
			}
			l.again = false
			l.mu.Unlock()
		}
	})
}

func (l *lateExplainer) round() {
	found, err := l.st.ListFindings(l.ctx, store.FindingFilter{ActiveOnly: true, SeenByRun: store.RunAudit})
	if err != nil {
		return // the next audit comes soon
	}
	said := false
	l.ai.Explain(l.ctx, found, l.now(), func(f core.Finding) {
		said = l.st.SetExplanation(l.ctx, f) == nil || said
	})
	if said {
		l.changed()
	}
}

// wait returns when nobody asks the AI any more, after the end of ctx.
func (l *lateExplainer) wait() {
	l.mu.Lock() // whoever begins now has seen the end of ctx
	l.mu.Unlock()
	l.wg.Wait()
}
