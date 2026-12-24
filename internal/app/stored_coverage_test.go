package app

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func storedCoverage(t *testing.T, cfg *core.Config) core.Coverage {
	t.Helper()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cov, err := st.Coverage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return cov
}

// missingTarget is a directory target whose directory does not exist.
func missingTarget(t *testing.T, id string) core.TargetConfig {
	t.Helper()
	return core.TargetConfig{ID: id, Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")}
}

func TestAuditStoresWhatItCouldNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	partial := requirePartial(t, rep, err)
	if cov := storedCoverage(t, &cfg); !cov.Audited || !reflect.DeepEqual(cov.FailedSources, partial.Failed) {
		t.Fatalf("after a partial audit: %+v", cov)
	}

	cfg.Targets[1] = demoFixtureTarget(t, "host-02")
	savePartialAuditConfig(t, cfgPath, &cfg)
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true}); err != nil {
		t.Fatal(err)
	}
	if cov := storedCoverage(t, &cfg); !cov.Audited || len(cov.FailedSources) != 0 {
		t.Fatalf("after a full audit: %+v", cov)
	}
}

// Facts without the findings of the same audit would pass for a host without problems.
func TestAuditThatStopsHalfwayStoresNothing(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "test.broken", ModuleName: "test", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) {
			return nil, errors.New("broken rule")
		}})
	}
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true}); err == nil || !strings.Contains(err.Error(), "broken rule") {
		t.Fatalf("audit: %v", err)
	}
	if cov := storedCoverage(t, &cfg); cov.Audited {
		t.Errorf("stored: %+v", cov)
	}
	if _, err := RunShowList(context.Background(), g); err == nil {
		t.Error("the list of findings reports success")
	}
}
