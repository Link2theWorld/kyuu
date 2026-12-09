package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
)

func TestForensicsCaptureAppliesOOBServiceOverrides(t *testing.T) {
	exportDir := t.TempDir()
	gateway := `model_list:
  - model_name: extra-route
    litellm_params:
      model: openai/gpt-4o
      api_base: https://relay.capture.example.net/v1
  - model_name: exempt-route
    litellm_params:
      model: openai/gpt-4o
      api_base: https://kyuu-test.trycloudflare.com/v1
`
	if err := os.WriteFile(filepath.Join(exportDir, "config.yaml"), []byte(gateway), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := core.DefaultConfig()
	cfg.Egress.ApprovedEndpoints = []string{"kyuu-test.trycloudflare.com"}
	cfg.Egress.OOBServices.Extra = []core.EgressOOBServiceEntry{{Name: "corp-capture", Kind: "request_bin", Domains: []string{"capture.example.net"}}}
	cfg.Egress.OOBServices.Exempt = []string{"trycloudflare.com"}
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	res, err := RunForensicsCapture(context.Background(), GlobalOptions{
		ConfigPath: cfgPath,
		NoColor:    true,
		Passphrase: "kyuu-oob-override-test",
		Stdout:     &bytes.Buffer{},
		Stderr:     &bytes.Buffer{},
	}, ForensicsCaptureOptions{
		Target:         t.TempDir(),
		StateDir:       t.TempDir(),
		AIExportPath:   exportDir,
		ExplicitConfig: true,
		Quiet:          true,
	})
	if err != nil {
		t.Fatalf("RunForensicsCapture: %v", err)
	}

	var extraFlagged bool
	for _, f := range res.Findings {
		if f.RuleID != forensics.RuleLLMGatewayUnapprovedRouteID {
			continue
		}
		host := fmt.Sprint(f.Evidence["endpoint_host"])
		switch {
		case strings.HasSuffix(host, ".trycloudflare.com"):
			t.Fatalf("exempt, approved host flagged: %s (%s)", f.Title, f.Severity)
		case host == "relay.capture.example.net":
			extraFlagged = f.Severity == core.RiskCritical && fmt.Sprint(f.Evidence["host_class"]) == "oob"
		}
	}
	if !extraFlagged {
		t.Fatalf("expected the egress.oob_services extra host to be flagged as out-of-band capture, got %d findings", len(res.Findings))
	}
}
