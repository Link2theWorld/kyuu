package app

import (
	"context"
	"errors"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
)

// honeypotsAtOnce is how many servers sum up their logs at the same time.
const honeypotsAtOnce = 8

// honeypotRound holds what the servers said about their honeypots during one audit. An audit never fails because of them.
type honeypotRound struct {
	readings []core.HoneypotReading
	keep     []string // servers whose last reading stays, because this round could not ask them
}

type decoyReader func(context.Context, core.TargetConfig) (core.HoneypotReading, error)

// startHoneypots asks the servers in the background. The function that it returns waits for the answers.
func startHoneypots(ctx context.Context, targets []core.TargetConfig, facts []core.Fact, round *auditRound, read decoyReader) func() honeypotRound {
	named := make(map[string]bool)
	for _, f := range facts {
		// A server with the scripts of an older KYUU says nothing about honeypots. Asking it would run the collector again.
		if f.Kind == collectors.FactHostMeta && f.Data[core.HostMetaDecoyLogs] == true {
			named[f.TargetID] = true
		}
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		out  honeypotRound
		busy = make(chan struct{}, honeypotsAtOnce)
	)
	for _, t := range targets {
		if round.failedKeys[t.ID] {
			out.keep = append(out.keep, t.ID)
		}
	}
	for _, t := range targets {
		if !named[t.ID] || round.failedKeys[t.ID] {
			continue
		}
		wg.Go(func() {
			busy <- struct{}{}
			defer func() { <-busy }()
			r, err := read(ctx, t)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				out.readings = append(out.readings, r)
			case !errors.Is(err, target.ErrNoDecoyList):
				out.keep = append(out.keep, t.ID)
			}
		})
	}
	return func() honeypotRound {
		wg.Wait()
		return out
	}
}

func (r honeypotRound) store(ctx context.Context, st *store.Store) error {
	return st.ReplaceHoneypots(ctx, r.readings, r.keep)
}

// newDecoyReader reads over SSH with the same key as the audit.
func newDecoyReader(g GlobalOptions, vault *security.Vault) decoyReader {
	col := target.NewEphemeralSSHCollector(vault)
	col.Now = g.nowUTC
	return func(ctx context.Context, t core.TargetConfig) (core.HoneypotReading, error) {
		t, err := withSSHKey(g, vault, t)
		if err != nil {
			return core.HoneypotReading{}, err
		}
		return col.Decoys(ctx, t)
	}
}
