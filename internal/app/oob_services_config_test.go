package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestInvalidOOBServicesRejectedByEgressAndForensics(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.Egress.OOBServices.Extra = []core.EgressOOBServiceEntry{{Name: "corp-capture", Kind: "oast", Domains: []string{"capture.example.net"}}}
	savePartialAuditConfig(t, cfgPath, &cfg)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(raw), "kind: oast", "kind: proxy", 1)
	if bad == string(raw) {
		t.Fatalf("saved config has no oob_services kind:\n%s", raw)
	}
	if err := os.WriteFile(cfgPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	g := partialAuditGlobals(cfgPath, io.Discard)

	const want = "egress.oob_services.extra[0]: kind \"proxy\""
	if _, err := RunEgress(context.Background(), g, EgressOptions{OutputDir: filepath.Join(t.TempDir(), "egress"), Quiet: true}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("RunEgress: %v", err)
	}
	_, err = RunForensicsCapture(context.Background(), g, ForensicsCaptureOptions{
		Target:         t.TempDir(),
		StateDir:       t.TempDir(),
		ExplicitConfig: true,
		Quiet:          true,
	})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("RunForensicsCapture: %v", err)
	}
}
