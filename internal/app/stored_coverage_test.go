package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

func TestDefendThatStopsHalfwayStoresNothing(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	cfgPath, cfg := newPartialAuditConfig(t)
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "test.stop", ModuleName: "zerotrust", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) {
			stop()
			return nil, nil
		}})
	}
	if _, err := RunDefend(ctx, g, DefendOptions{Target: demoFixtureTarget(t, "host-01").FixturePath}); !errors.Is(err, context.Canceled) {
		t.Fatalf("defend: %v", err)
	}
	if cov := storedCoverage(t, &cfg); cov.Audited {
		t.Errorf("stored: %+v", cov)
	}
}

// Whoever reads the facts of a run must find its findings too.
func TestFactsAreStoredAfterTheFindings(t *testing.T) {
	host := demoFixtureTarget(t, "host-01")
	for name, run := range map[string]func(GlobalOptions) error{
		"audit": func(g GlobalOptions) error {
			_, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
			return err
		},
		"defend": func(g GlobalOptions) error {
			_, err := RunDefend(context.Background(), g, DefendOptions{Target: host.FixturePath})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfgPath, cfg := newPartialAuditConfig(t, host)
			savePartialAuditConfig(t, cfgPath, &cfg)
			db, err := sql.Open("sqlite", cfg.Storage.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			storedCoverage(t, &cfg) // creates the tables
			if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON facts BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
				t.Fatal(err)
			}
			if err := run(partialAuditGlobals(cfgPath, io.Discard)); err == nil || !strings.Contains(err.Error(), "disk full") {
				t.Fatalf("%s: %v", name, err)
			}
			var facts, findings int
			if err := db.QueryRow(`SELECT (SELECT COUNT(*) FROM facts), (SELECT COUNT(*) FROM findings)`).Scan(&facts, &findings); err != nil {
				t.Fatal(err)
			}
			if facts != 0 || findings == 0 {
				t.Errorf("stored %d facts and %d findings", facts, findings)
			}
		})
	}
}

// What an audit could not read is stored even when nothing else about the host changed.
func TestStoredCoverageFollowsTheUnreadParts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=ubuntu\n")
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "web-1", Type: core.TargetTypeLocal, LocalRoot: dir})
	savePartialAuditConfig(t, cfgPath, &cfg)
	for i, round := range []struct {
		firewall string
		want     []core.UnreadPart
	}{
		{"[ufw status verbose]\nStatus: inactive\n", nil},
		{"unread|nft list ruleset|Operation not permitted\n", []core.UnreadPart{{TargetID: "web-1", Part: "firewall: needs root (nft list ruleset)"}}},
		{"[ufw status verbose]\nStatus: inactive\n", nil},
	} {
		write("network/firewall.txt", round.firewall)
		if _, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, io.Discard), AuditOptions{NoNotify: true}); err != nil {
			t.Fatal(err)
		}
		if got := storedCoverage(t, &cfg).Unread; !reflect.DeepEqual(got, round.want) {
			t.Errorf("audit %d: stored %+v", i+1, got)
		}
	}
}

// A directory of kyuu.yaml that does not exist is part of what was not read.
func TestAuditNamesConfiguredPathsThatDoNotExist(t *testing.T) {
	host := demoFixtureTarget(t, "host-01")
	host.RepoPaths = []string{"/srv/wrong"}
	cfgPath, cfg := newPartialAuditConfig(t, host)
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	if _, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, &out), AuditOptions{NoNotify: true}); err != nil {
		t.Fatal(err)
	}
	want := core.UnreadPart{TargetID: "host-01", Part: "repo_paths: not found on the KYUU host (/srv/wrong)"}
	if !strings.Contains(out.String(), " Not read · "+want.TargetID+" · "+want.Part+"\n") {
		t.Errorf("output:\n%s", out.String())
	}
	if got := storedCoverage(t, &cfg).Unread; !slices.Contains(got, want) {
		t.Errorf("stored: %+v", got)
	}
}
