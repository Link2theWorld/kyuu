package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func teamSnapshotsDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "demo", "team_fixtures", "snapshots"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAuditHeaderCountsCollectedTargets(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), demoFixtureTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)

	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	if err != nil {
		t.Fatalf("full audit: %v", err)
	}
	if rep.TargetsScanned != 2 || !reflect.DeepEqual(rep.TargetIDs, []string{"host-01", "host-02"}) || !strings.Contains(out.String(), " KYUU · 2 hosts · 2026-06-01\n") {
		t.Fatalf("full audit: targets %d %v\n%s", rep.TargetsScanned, rep.TargetIDs, out.String())
	}

	cfg.Targets[1].FixturePath = filepath.Join(t.TempDir(), "missing")
	savePartialAuditConfig(t, cfgPath, &cfg)
	out.Reset()
	rep, err = RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
	requirePartial(t, rep, err)
	if rep.TargetsScanned != 1 || !reflect.DeepEqual(rep.TargetIDs, []string{"host-01"}) {
		t.Fatalf("partial audit: targets %d %v", rep.TargetsScanned, rep.TargetIDs)
	}
	if text := out.String(); !strings.Contains(text, " KYUU · 1 host · 2026-06-01\n") || !strings.Contains(text, " Source failed · target host-02 · ") {
		t.Fatalf("partial audit summary:\n%s", text)
	}
}

// The plan covers the hosts that were read, and names the others whether trap plan ran the audit or not.
func TestTrapPlanNamesHostsWithoutAPlan(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"), missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)

	for _, run := range []string{"runs the audit", "uses the stored results"} {
		out.Reset()
		res, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: filepath.Join(t.TempDir(), "bundle"), CallbackURL: "https://canary.example.com"})
		var partial *PartialAuditError
		if !errors.As(err, &partial) || res == nil {
			t.Fatalf("%s: %v\n%s", run, err, out.String())
		}
		if len(res.Bundle.Traps) == 0 || !reflect.DeepEqual(res.FailedSources, partial.Failed) {
			t.Fatalf("%s: %d decoys, failed sources %+v", run, len(res.Bundle.Traps), res.FailedSources)
		}
		if _, err := os.Stat(filepath.Join(res.OutputDir, "manifest.json")); err != nil {
			t.Errorf("%s: %v", run, err)
		}
		text := out.String()
		failed := strings.Index(text, " Source failed · target host-02 · collectors: stat fixture_path ")
		if failed < 0 || strings.Index(text, " Trap plan · ") < failed {
			t.Errorf("%s:\n%s", run, text)
		}
		if err := ui.ValidateCopy(text); err != nil {
			t.Errorf("%s: %v\n%s", run, err, text)
		}
	}
	hosts := map[string]int{}
	for _, f := range storedFindings(t, cfg.Storage.DBPath) {
		hosts[f.Asset.Host]++
	}
	if hosts["host-01"] == 0 || hosts["host-02"] != 0 {
		t.Fatalf("stored findings per host: %v", hosts)
	}
}

func TestTrapPlanSaysWhyNothingWasPlanned(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, missingTarget(t, "host-02"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	outDir := filepath.Join(t.TempDir(), "bundle")
	_, err := RunTrapPlan(context.Background(), partialAuditGlobals(cfgPath, io.Discard), TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || !strings.Contains(err.Error(), "no such file or directory") || strings.Contains(err.Error(), "run kyuu audit first") {
		t.Fatalf("trap plan: %v", err)
	}
	if _, err := os.Stat(outDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trap plan wrote %s: %v", outDir, err)
	}
}

func TestHasAuditSourcesMatchesBuiltSources(t *testing.T) {
	vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault.enc"), "audit-sources-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		set  func(*core.Config)
		want bool
	}{
		{"none", func(*core.Config) {}, false},
		{"blank offline path", func(c *core.Config) { c.OfflineFacts.Paths = []string{" "} }, false},
		{"target", func(c *core.Config) {
			c.Targets = []core.TargetConfig{{ID: "host-01", Type: core.TargetTypeFixture, FixturePath: "fixtures/host-01"}}
		}, true},
		{"ad domain", func(c *core.Config) { c.AD.Domains = []core.ADDomainConfig{{ID: "corp"}} }, true},
		{"offline facts", func(c *core.Config) { c.OfflineFacts.Paths = []string{"snapshots"} }, true},
		{"cloudflare", func(c *core.Config) { c.Cloudflare.Enabled, c.Cloudflare.ReadOnlyTokenVaultRef = true, "cf_ro" }, true},
		{"cloud account", func(c *core.Config) {
			c.Cloud.Accounts = []core.CloudAccountConfig{{ID: "hz", Provider: "hetzner", AccountID: "p1"}}
		}, true},
		{"org", func(c *core.Config) { c.Cloud.Orgs = []core.GitOrgConfig{{Provider: "github", Name: "example"}} }, true},
		{"idp", func(c *core.Config) { c.Cloud.IdPs = []core.IdPConfig{{Provider: "okta", OrgName: "example"}} }, true},
		{"k8s", func(c *core.Config) { c.K8s.Clusters = []core.K8sClusterConfig{{ID: "k3s"}} }, true},
		{"east-west", func(c *core.Config) { c.ZeroTrust.EastWest.Enabled = true }, true},
	} {
		cfg := core.DefaultConfig()
		tc.set(&cfg)
		if got := hasAuditSources(&cfg); got != tc.want {
			t.Errorf("%s: hasAuditSources = %v", tc.name, got)
		}
		src, err := buildV3Sources(&cfg, vault, nil, time.Now)
		if err != nil {
			t.Fatalf("%s: buildV3Sources: %v", tc.name, err)
		}
		if built := len(src.global) > 0 || len(cfg.Targets) > 0 || cfg.AD.Enabled(); built != tc.want {
			t.Errorf("%s: %d global sources built, hasAuditSources wants %v", tc.name, len(src.global), tc.want)
		}
	}
}

func TestServeOnceAuditsGlobalSources(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.OfflineFacts.Paths = []string{teamSnapshotsDir(t)}
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)

	if err := RunServe(context.Background(), g, ServeOptions{ListenAddr: "127.0.0.1:0", Once: true}); err != nil {
		t.Fatalf("serve --once: %v\n%s", err, out.String())
	}
	if len(storedFindings(t, cfg.Storage.DBPath)) == 0 {
		t.Fatalf("serve --once stored no findings from offline facts:\n%s", out.String())
	}
}

func TestServeOnceWithoutSourcesKeepsFindings(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, io.Discard)
	if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	before := storedFindings(t, cfg.Storage.DBPath)
	if len(before) == 0 {
		t.Fatal("audit stored no findings")
	}

	cfg.Targets = nil
	savePartialAuditConfig(t, cfgPath, &cfg)
	if err := RunServe(context.Background(), g, ServeOptions{ListenAddr: "127.0.0.1:0", Once: true}); err != nil {
		t.Fatalf("serve --once: %v", err)
	}
	for fp, f := range storedFindings(t, cfg.Storage.DBPath) {
		if was := before[fp].Status; f.Status != was {
			t.Errorf("%s %s: status %s, was %s", f.RuleID, f.ShortID(), f.Status, was)
		}
	}
}

func TestAuditFailsOnOfflineFactsDirWithoutSnapshots(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "host-01.json.gz"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.OfflineFacts.Paths = []string{dir}
	var out bytes.Buffer
	rep, err := RunAuditWithConfig(context.Background(), partialAuditGlobals(cfgPath, &out), &cfg, AuditOptions{NoNotify: true})
	partial := requirePartial(t, rep, err)
	if got := failedIDs(partial.Failed); len(got) != 1 || got[0] != dir || !strings.Contains(partial.Error(), "no .json files") {
		t.Errorf("error %v, want the directory without snapshots", partial)
	}
	if !strings.Contains(out.String(), "Source failed · offline facts "+dir) {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestServeAuditsGlobalSourcesPeriodically(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.OfflineFacts.Paths = []string{filepath.Join(t.TempDir(), "missing")}
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	savePartialAuditConfig(t, cfgPath, &cfg)
	out := &syncOutput{}
	g := partialAuditGlobals(cfgPath, out)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- RunServe(ctx, g, ServeOptions{ListenAddr: "127.0.0.1:0", Interval: "20ms"}) }()

	const line = " KYUU serve · source failed · offline facts "
	deadline := time.After(30 * time.Second)
	for strings.Count(out.String(), line) < 2 {
		select {
		case err := <-errCh:
			t.Fatalf("serve stopped: %v\n%s", err, out.String())
		case <-deadline:
			t.Fatalf("serve log misses two %q lines:\n%s", line, out.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("serve shutdown: %v", err)
	}
}

// The cloud snapshot alone bootstraps an audit, but its findings are on cloud accounts, which get no decoys.
func TestTrapPlanBootstrapsFromGlobalSources(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.OfflineFacts.Paths = []string{filepath.Join(teamSnapshotsDir(t), "01_hetzner_aws.json")}
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	outDir := filepath.Join(t.TempDir(), "bundle")

	_, err := RunTrapPlan(context.Background(), g, TrapPlanOptions{OutputDir: outDir, CallbackURL: "https://canary.example.com"})
	if err == nil || err.Error() != "app: no active findings on host targets available for trap placement" {
		t.Fatalf("trap plan: %v\n%s", err, out.String())
	}
	if len(storedFindings(t, cfg.Storage.DBPath)) == 0 {
		t.Fatalf("trap plan did not bootstrap an audit\n%s", out.String())
	}
	if _, err := os.Stat(outDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trap plan wrote %s: %v", outDir, err)
	}
}
