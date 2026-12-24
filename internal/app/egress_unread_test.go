package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func runEgressCase(t *testing.T, targets ...core.TargetConfig) (*EgressResult, *PartialAuditError, string) {
	t.Helper()
	cfgPath, cfg := newPartialAuditConfig(t, targets...)
	savePartialAuditConfig(t, cfgPath, &cfg)
	var out bytes.Buffer
	res, err := RunEgress(context.Background(), partialAuditGlobals(cfgPath, &out), EgressOptions{OutputDir: filepath.Join(t.TempDir(), "egress")})
	var partial *PartialAuditError
	if err != nil && !errors.As(err, &partial) {
		t.Fatalf("egress: %v", err)
	}
	if err := ui.ValidateCopy(out.String()); err != nil {
		t.Errorf("output: %v\n%s", err, out.String())
	}
	return res, partial, out.String()
}

func egressSnapshotTarget(t *testing.T) core.TargetConfig {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "demo", "team_fixtures", "saas-coolify-01"))
	if err != nil {
		t.Fatal(err)
	}
	return core.TargetConfig{ID: "saas-coolify-01", Type: core.TargetTypeFixture, FixturePath: dir}
}

// Outbound data comes from snapshot files only. A host without them used to print "0 findings" and
// exit 0.
func TestEgressNamesHostsWithoutOutboundData(t *testing.T) {
	res, partial, out := runEgressCase(t, demoFixtureTarget(t, "host-01"))
	if partial == nil || len(partial.Failed) != 1 || partial.Failed[0].Label() != "target host-01" {
		t.Fatalf("failed sources: %+v", partial)
	}
	if res == nil || len(res.FailedSources) != 1 {
		t.Fatalf("result: %+v", res)
	}
	if strings.Contains(out, "0 findings") || !strings.Contains(out, "window 1d · not assessed") ||
		!strings.Contains(out, " Source failed · target host-01 · outbound traffic not read: ") {
		t.Errorf("output:\n%s", out)
	}
}

func TestEgressContinuesPastFailedHosts(t *testing.T) {
	missing := core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")}
	res, partial, out := runEgressCase(t, missing, egressSnapshotTarget(t), demoFixtureTarget(t, "host-01"))
	if partial == nil || len(partial.Failed) != 2 || partial.Failed[0].Label() != "target host-02" || partial.Failed[1].Label() != "target host-01" {
		t.Fatalf("failed sources: %+v", partial)
	}
	if res == nil || len(res.Findings) == 0 || len(res.Targets) != 1 || res.Targets[0].TargetID != "saas-coolify-01" {
		t.Fatalf("result: %+v", res)
	}
	if !strings.Contains(out, " Source failed · target host-02 · collectors: stat fixture_path ") || !strings.Contains(out, " Outbound allowlist · saas-coolify-01 · ") {
		t.Errorf("output:\n%s", out)
	}
}

// A snapshot without outbound traffic was read; one that cannot be opened was not.
func TestEgressTellsQuietHostFromUnreadableSnapshot(t *testing.T) {
	host := demoFixtureTarget(t, "host-01")
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(host.FixturePath)); err != nil {
		t.Fatal(err)
	}
	host.FixturePath = dir
	ss := filepath.Join(dir, "ss.txt")
	if err := os.WriteFile(ss, []byte("Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, partial, out := runEgressCase(t, host); partial != nil || !strings.Contains(out, "0 findings") {
		t.Errorf("quiet host: %+v\n%s", partial, out)
	}

	if err := os.Chmod(ss, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(ss); err == nil {
		_ = f.Close()
		t.Skip("file permissions do not apply to this user")
	}
	if _, partial, out := runEgressCase(t, host); partial == nil || !strings.Contains(partial.Error(), "ss.txt: permission denied") {
		t.Errorf("unreadable snapshot: %+v\n%s", partial, out)
	}
}
