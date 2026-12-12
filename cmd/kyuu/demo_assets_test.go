package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestStandaloneDemoRetainsAssets(t *testing.T) {
	// Keep the binary and its working directory outside the checkout. Without
	// -trimpath, runtime.Caller can still find the source tree's demo assets.
	dir := t.TempDir()
	bin := filepath.Join(dir, "kyuu")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, name := range []string{"golden", "team"} {
		t.Run(name, func(t *testing.T) {
			work := filepath.Join(dir, name)
			args := []string{"demo", "--no-llm", "--work-dir", work}
			if name == "team" {
				args = append(args, "--team")
			}
			cmd := exec.Command(bin, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "KYUU_DEMO_FIXTURES_DIR=", "KYUU_DEMO_TEAM_FIXTURES_DIR=", "KYUU_INTEL_DIR=")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("demo: %v\n%s", err, out)
			}
			cfg, err := core.LoadConfig(filepath.Join(work, "kyuu.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Targets) == 0 {
				t.Fatal("demo saved no targets")
			}
			files := []string{filepath.Join(cfg.Storage.IntelDir, "osv_seed.json")}
			for _, target := range cfg.Targets {
				files = append(files, filepath.Join(target.FixturePath, "host_snapshot.json"))
			}
			for _, file := range files {
				if info, err := os.Stat(file); err != nil || info.Size() == 0 {
					t.Errorf("missing demo input after exit: %s (%v)", file, err)
				}
			}
		})
	}
}
