package app

import (
	"context"
	"errors"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// resultStore answers from the stored results of the hosts in cfg. Its coverage counts a host without
// results as a failed source.
type resultStore struct {
	*store.Store
	cfg *core.Config
}

func (s resultStore) Coverage(ctx context.Context) (core.Coverage, error) {
	cov, err := s.Store.Coverage(ctx)
	if err != nil {
		return cov, err
	}
	facts, err := s.ListFacts(ctx, "", "")
	if err != nil {
		return cov, err
	}
	known := make(map[string]bool)
	for _, f := range facts {
		known[f.TargetID] = true
	}
	for _, f := range cov.FailedSources {
		if f.Kind == core.SourceKindTarget {
			known[f.ID] = true
		}
	}
	for _, t := range s.cfg.Targets {
		if !known[t.ID] {
			cov.FailedSources = append(cov.FailedSources, core.NewSourceFailure(core.SourceKindTarget, t.ID, "", errors.New("no audit results")))
		}
	}
	return cov, nil
}

// hostsRead counts the hosts in facts that the last audit read.
func hostsRead(facts []core.Fact, cov core.Coverage) int {
	read := make(map[string]bool)
	for _, f := range facts {
		if f.Kind == collectors.FactHostMeta {
			read[f.TargetID] = true
		}
	}
	for _, f := range cov.FailedSources {
		if f.Kind == core.SourceKindTarget {
			delete(read, f.ID)
		}
	}
	return len(read)
}

// coverageError is the error of a command whose answer comes from stored results.
func coverageError(audited bool, failed []core.SourceFailure) error {
	switch {
	case !audited:
		return errors.New("app: no audit results; run kyuu audit first")
	case len(failed) > 0:
		return &PartialAuditError{Failed: failed}
	}
	return nil
}
