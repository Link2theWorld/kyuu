package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/target"
)

func TestLookProviderOnlyConfiguredTargets(t *testing.T) {
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var sshReqs []target.SSHExecRequest
	runner := target.SSHRunnerFunc(func(_ context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
		sshReqs = append(sshReqs, req)
		return target.SSHExecResult{Stdout: "===KYUU_LOOK:service===\nstate|active\naccount|root\n===KYUU_LOOK_END===\n"}, nil
	})
	cfg := &core.Config{Targets: []core.TargetConfig{
		{ID: "web-01", Type: core.TargetTypeSSH, Host: "192.0.2.40", SSHUser: "kyuu-ro"},
		{ID: "box-02", Type: core.TargetTypeLocal, Platform: "linux"},
		{ID: "fix-01", Type: core.TargetTypeFixture, FixturePath: "demo/fixtures/host-01"},
		{ID: "", Type: core.TargetTypeSSH, Host: "192.0.2.41"},
	}}
	p := newLookProvider(cfg, ledger, V4ProviderOptions{SSHRunner: runner}, time.Now)
	if p == nil {
		t.Fatal("newLookProvider returned nil for configured ssh/local targets")
	}
	if got := strings.Join(p.Servers(), ","); got != "box-02,web-01" {
		t.Fatalf("Servers() = %q, want box-02,web-01", got)
	}

	// Look goes over the configured target's endpoint, not whatever the caller typed into server.
	res, err := p.Look(context.Background(), "web-01", "service", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	lr, ok := res.(target.LookResult)
	if !ok || lr.Values[1].Value != "root" {
		t.Fatalf("look result = %+v (%T)", res, res)
	}
	if len(sshReqs) != 1 || sshReqs[0].Host != "192.0.2.40" || sshReqs[0].Command != "kyuu-look service nginx" {
		t.Fatalf("ssh requests = %+v", sshReqs)
	}

	for _, server := range []string{"WEB-01", " web-01", "web-01 ", "", "fix-01", "unknown", "192.0.2.40"} {
		if _, err := p.Look(context.Background(), server, "service", "nginx"); err == nil {
			t.Errorf("Look(server=%q) succeeded, want error", server)
		}
	}
	// Invalid look arg on a valid target is refused before SSH.
	if _, err := p.Look(context.Background(), "web-01", "file", "/proc/1/maps"); err == nil {
		t.Error("expected /proc look to be refused")
	}
	if len(sshReqs) != 1 {
		t.Fatalf("unexpected SSH calls for rejected targets: %d", len(sshReqs))
	}

	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("ledger entries = %d, want 1 (rejected looks are not appended)", len(entries))
	}
	e := entries[0]
	if e.Action != "agent.look" || e.Target != "web-01" || e.Details["look"] != "service" || e.Details["arg"] != "nginx" || len(e.Details) != 2 {
		t.Fatalf("ledger entry = %+v", e)
	}
	if _, err := p.Look(context.Background(), "web-01", "service", "sshd"); err != nil {
		t.Fatal(err)
	}
	entries, _ = ledger.List()
	if len(entries) != 2 {
		t.Fatalf("second successful look was not appended to ledger: %d", len(entries))
	}

	// No readable target -> nil provider so mission wiring leaves Providers.Look nil.
	for _, c := range []*core.Config{nil, {}, {Targets: []core.TargetConfig{{ID: "fix-01", Type: core.TargetTypeFixture}}}} {
		if np := newLookProvider(c, nil, V4ProviderOptions{}, nil); np != nil {
			t.Errorf("expected nil look provider for %+v", c)
		}
	}
}

func TestOnboardingShipsLookScript(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := WriteTargetOnboardingScripts(dir); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "scripts", "kyuu-look.sh"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "kyuu-look.sh"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("written kyuu-look.sh mismatch: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "kyuu-look.sh"))
	if err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("kyuu-look.sh not executable: %v %v", info, err)
	}
	embedded, err := readEmbeddedFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(embedded["scripts/kyuu-look.sh"], want) {
		t.Fatal("embedded seed kyuu-look.sh differs from repo copy")
	}
}
