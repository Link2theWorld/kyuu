package traps

import (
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
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// TestPlanBundleSingleHostGolden pins, byte for byte, the bundle PlanBundle returns and writes to OutputDir
// for a single host, including a diff preview against an existing file. The rendering was first produced by
// the code before bundles were split by host; since then only deploy.sh and rollback.sh have changed. It holds
// decoy values, so only its SHA-256 is kept.
func TestPlanBundleSingleHostGolden(t *testing.T) {
	const wantSHA256 = "f54d92a1d619d6dd8a8a07cf0d302c44b3d2fdc478c0fb368437fcd35a59fe52"
	outDir := filepath.Join(t.TempDir(), "bundle")
	cryptotest.SetGlobalRandom(t, 20261209)
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Specs: []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "web-01", Host: "web-01", Location: "/srv/app/.env.prod.bak"},
			{PluginID: PluginIDFakeOpsDoc, TargetID: "web-01", Host: "web-01", Location: "/srv/app/OPS-DB-RECOVERY.md"},
			{PluginID: PluginIDProxyRoute, Tier: core.TrapTierExternal, TargetID: "web-01", Host: "web-01", Location: "/.env, /backup/"},
		},
		CallbackURL:   "https://canary.example.com",
		ExistingFiles: map[string]string{"/srv/app/.env.prod.bak": "APP_ENV=staging\nLEGACY_MARKER=keep\n"},
		OutputDir:     outDir,
		Now:           time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if len(bundle.Hosts) != 0 {
		t.Fatalf("single-host bundle has %d host parts", len(bundle.Hosts))
	}

	var b strings.Builder
	err = filepath.WalkDir(outDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(outDir, p)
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
	js, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b.WriteString("== bundle json\n")
	b.Write(js)
	b.WriteString("\n")
	got := b.String()

	sum := sha256.Sum256([]byte(got))
	if hex.EncodeToString(sum[:]) != wantSHA256 {
		t.Fatalf("single-host bundle changed: sha256 %x, want %s\n%s", sum, wantSHA256, got)
	}
}
