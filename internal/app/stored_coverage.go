package app

import (
	"context"
	"errors"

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
	return cov.WithTargets(s.cfg.Targets, facts), nil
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
