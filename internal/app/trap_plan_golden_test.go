package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/cryptotest"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// TestTrapPlanSingleHostGolden pins, byte for byte, what kyuu trap plan prints and writes for a single host:
// stdout, every file and directory of the bundle with its mode, and the TrapBundle JSON.
// The renderings were first produced by the code before bundles were split by host; since then deploy.sh,
// rollback.sh, the paths the decoys call, and the lines about the callback address have changed. They hold
// decoy values, so only their SHA-256 is kept here.
func TestTrapPlanSingleHostGolden(t *testing.T) {
	teamHost, err := filepath.Abs(filepath.Join("..", "..", "demo", "team_fixtures", "saas-coolify-01"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		target core.TargetConfig
		opts   TrapPlanOptions
		sha256 string
	}{
		{
			name:   "saas-coolify-01",
			target: core.TargetConfig{ID: "saas-coolify-01", Type: core.TargetTypeFixture, FixturePath: teamHost},
			opts:   TrapPlanOptions{CallbackURL: "https://canary.example.com"},
			sha256: "74537e99d3566d4543b38b5d37e4ffdb2f46cffb3c7dab88cb726ef6a8df3509",
		},
		{
			name:   "host-01-protocol-listener",
			target: demoFixtureTarget(t, "host-01"),
			opts:   TrapPlanOptions{CallbackMode: "protocol_listener", CallbackURL: "https://decoys.example.com"},
			sha256: "58407cb60c23655da493499c83a5abc4fa3e12f630b02028c6ccc86fad051e97",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, cfg := newPartialAuditConfig(t, tc.target)
			savePartialAuditConfig(t, cfgPath, &cfg)
			var out bytes.Buffer
			g := partialAuditGlobals(cfgPath, &out)
			if _, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
				t.Fatalf("audit: %v", err)
			}
			out.Reset()

			outDir := filepath.Join(t.TempDir(), "bundle")
			opts := tc.opts
			opts.OutputDir = outDir
			cryptotest.SetGlobalRandom(t, 20261209)
			res, err := RunTrapPlan(context.Background(), g, opts)
			if err != nil {
				t.Fatalf("trap plan: %v\n%s", err, out.String())
			}
			if len(res.Bundle.Hosts) != 0 {
				t.Fatalf("single-host bundle has %d host parts", len(res.Bundle.Hosts))
			}
			got := renderTrapPlanGolden(t, out.String(), outDir, res.Bundle)
			sum := sha256.Sum256([]byte(got))
			if hex.EncodeToString(sum[:]) != tc.sha256 {
				t.Fatalf("single-host trap plan output changed: sha256 %x, want %s\n%s", sum, tc.sha256, got)
			}
		})
	}
}

func renderTrapPlanGolden(t *testing.T, stdout, outDir string, bundle *core.TrapBundle) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("== stdout\n")
	b.WriteString(strings.ReplaceAll(stdout, outDir, "<bundle>"))
	b.WriteString(renderBundleTree(t, outDir))
	js, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b.WriteString("== bundle json\n")
	b.Write(js)
	b.WriteString("\n")
	return b.String()
}

// renderBundleTree lists every directory and file under dir with its mode, and each file's bytes.
func renderBundleTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			fmt.Fprintf(&b, "== dir %s %s\n", info.Mode().Perm(), filepath.ToSlash(rel))
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "== file %s %s %d bytes\n", info.Mode().Perm(), filepath.ToSlash(rel), len(data))
		b.Write(data)
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
