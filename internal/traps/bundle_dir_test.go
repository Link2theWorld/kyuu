package traps

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// dirTree lists every path under dir, with a file's content after "=".
func dirTree(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		line := filepath.ToSlash(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			line += "@"
		case d.IsDir():
			line += "/"
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(string(b), "#") && !strings.HasPrefix(string(b), "{") && !strings.HasPrefix(string(b), "---") {
				line += "=" + string(b)
			}
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func planToDir(t *testing.T, outDir string, specs []core.TrapSpec) (*core.TrapBundle, error) {
	t.Helper()
	return PlanBundle(context.Background(), PlanOptions{Specs: specs, CallbackURL: "https://canary.example.com", OutputDir: outDir})
}

func TestBundleDirReuseKeepsOnlyTheCurrentBundle(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "bundle")
	single := []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"}}
	multi := sameDecoyPathSpecs("/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md", "")
	if _, err := planToDir(t, outDir, multi); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(outDir, "NOTES.txt"), "mine\n")
	writeTestFile(t, filepath.Join(outDir, "review", "ok.txt"), "mine too\n")

	// Several hosts, then one: the host subdirectories go, the user's files stay.
	if _, err := planToDir(t, outDir, single); err != nil {
		t.Fatalf("single host over several: %v", err)
	}
	if got, want := dirTree(t, outDir), strings.Join([]string{
		"NOTES.txt=mine\n", "deploy.sh", "diff.patch", "manifest.json", "review/", "review/ok.txt=mine too\n", "rollback.sh",
	}, "\n"); got != want {
		t.Fatalf("after a single-host plan:\n%s\nwant:\n%s", got, want)
	}

	// One host on Windows: the sh scripts go.
	if _, err := planToDir(t, outDir, windowsSpecs("")); err != nil {
		t.Fatalf("Windows host over a POSIX host: %v", err)
	}
	if got, want := dirTree(t, outDir), strings.Join([]string{
		"NOTES.txt=mine\n", "deploy.ps1", "diff.patch", "manifest.json", "review/", "review/ok.txt=mine too\n", "rollback.ps1",
	}, "\n"); got != want {
		t.Fatalf("after a Windows plan:\n%s\nwant:\n%s", got, want)
	}

	// One host, then several: the top-level scripts and preview go.
	if _, err := planToDir(t, outDir, multi); err != nil {
		t.Fatalf("several hosts over one: %v", err)
	}
	got := dirTree(t, outDir)
	for _, line := range strings.Split(got, "\n") {
		if line == "deploy.ps1" || line == "rollback.ps1" || line == "diff.patch" {
			t.Fatalf("after a multi-host plan %s is left:\n%s", line, got)
		}
	}
	for _, kept := range []string{"NOTES.txt=mine\n", "review/ok.txt=mine too\n", "web-a/deploy.sh", "web-b/deploy.sh", "manifest.json"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("after a multi-host plan %s is missing:\n%s", kept, got)
		}
	}

	// Other hosts: the previous host subdirectories go.
	if _, err := planToDir(t, outDir, []core.TrapSpec{
		{PluginID: PluginIDFakeEnv, TargetID: "web-c", Location: "/srv/app/.env.prod.bak"},
		{PluginID: PluginIDFakeEnv, TargetID: "web-d", Location: "/srv/app/.env.prod.bak"},
	}); err != nil {
		t.Fatalf("other hosts: %v", err)
	}
	got = dirTree(t, outDir)
	if strings.Contains(got, "web-a") || strings.Contains(got, "web-b") || !strings.Contains(got, "web-c/deploy.sh") || !strings.Contains(got, "NOTES.txt=mine\n") {
		t.Fatalf("after planning other hosts:\n%s", got)
	}
}

func TestBundleDirRefusesWhatKYUUDidNotWrite(t *testing.T) {
	single := []core.TrapSpec{{PluginID: PluginIDFakeEnv, TargetID: "web-a", Location: "/srv/app/.env.prod.bak"}}
	multi := sameDecoyPathSpecs("/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md", "")
	cases := []struct {
		name    string
		setup   func(t *testing.T, dir string)
		specs   []core.TrapSpec
		wantErr string
	}{
		{"script without manifest", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "deploy.sh"), "#!/bin/sh\necho mine\n")
		}, single, "holds deploy.sh without a KYUU manifest.json"},
		{"files without manifest", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "files", "photo.jpg"), "mine\n")
		}, single, "holds files without a KYUU manifest.json"},
		{"manifest of another tool", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "manifest.json"), `{"name":"mine","traps":[]}`)
			writeTestFile(t, filepath.Join(dir, "diff.patch"), "mine\n")
		}, single, "is not a KYUU bundle manifest"},
		{"manifest not JSON", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "manifest.json"), "mine\n")
		}, single, "is not a KYUU bundle manifest"},
		{"user file in a host subdirectory", func(t *testing.T, dir string) {
			if _, err := planToDir(t, dir, multi); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(dir, "web-a", "mine.txt"), "mine\n")
		}, single, "was not written by KYUU"},
		{"manifest lists an unsafe host_dir", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "manifest.json"), `{"bundle_id":"bundle_0123456789abcdef","traps":[{"host_dir":"../outside"}]}`)
		}, single, "is not a bundle host directory"},
		{"symlink in place of a script", func(t *testing.T, dir string) {
			if _, err := planToDir(t, dir, single); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(dir, "..", "elsewhere.sh"), "mine\n")
			if err := os.Remove(filepath.Join(dir, "deploy.sh")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "..", "elsewhere.sh"), filepath.Join(dir, "deploy.sh")); err != nil {
				t.Fatal(err)
			}
		}, single, "is a symlink"},
		{"new host subdirectory of the user", func(t *testing.T, dir string) {
			writeTestFile(t, filepath.Join(dir, "web-b", "mine.txt"), "mine\n")
		}, multi, "web-b already exists and is not from the previous KYUU bundle"},
		{"KYUU host subdirectory the manifest does not list", func(t *testing.T, dir string) {
			if _, err := planToDir(t, dir, multi); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(dir, "web-a"), filepath.Join(dir, "web-z")); err != nil {
				t.Fatal(err)
			}
		}, single, "web-z holds KYUU deploy scripts that manifest.json does not list"},
		{"artifact name in another case", func(t *testing.T, dir string) {
			if _, err := planToDir(t, dir, multi); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(dir, "Files", "photo.jpg"), "mine\n")
		}, single, "Files was not written by KYUU"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bundle")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.setup(t, dir)
			before := dirTree(t, dir)
			_, err := planToDir(t, dir, tc.specs)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
			if after := dirTree(t, dir); after != before {
				t.Fatalf("a refused bundle changed %s:\nbefore:\n%s\nafter:\n%s", dir, before, after)
			}
		})
	}
}

func TestCheckBundleDirChangesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bundle")
	if _, err := planToDir(t, dir, sameDecoyPathSpecs("/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md", "")); err != nil {
		t.Fatal(err)
	}
	before := dirTree(t, dir)
	if err := CheckBundleDir(dir, nil); err != nil {
		t.Fatalf("CheckBundleDir over a previous bundle: %v", err)
	}
	if err := CheckBundleDir(dir, []string{"web-a", "web-c"}); err != nil {
		t.Fatalf("CheckBundleDir with new hosts: %v", err)
	}
	if after := dirTree(t, dir); after != before {
		t.Fatalf("CheckBundleDir changed %s", dir)
	}
	if err := CheckBundleDir(filepath.Join(dir, "missing"), []string{"web-a", "web-b"}); err != nil {
		t.Fatalf("CheckBundleDir on a new directory: %v", err)
	}
	writeTestFile(t, filepath.Join(dir, "web-c", "mine.txt"), "mine\n")
	if err := CheckBundleDir(dir, []string{"web-a", "web-c"}); err == nil || !strings.Contains(err.Error(), "web-c already exists") {
		t.Fatalf("CheckBundleDir with a user directory named for a new host: %v", err)
	}
	if err := CheckBundleDir(filepath.Join(dir, "manifest.json"), nil); err == nil || !strings.Contains(err.Error(), "is not a directory") {
		t.Fatalf("CheckBundleDir on a file: %v", err)
	}
}

// A host subdirectory whose name differs from an existing one only in case is that directory on a
// case-insensitive file system and another one elsewhere.
func TestBundleDirHostNamesInAnotherCase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bundle")
	if _, err := planToDir(t, dir, sameDecoyPathSpecs("/srv/app/.env.prod.bak", "/srv/app/OPS-DB-RECOVERY.md", "")); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "WEB-C", "mine.txt"), "mine\n")
	_, err := os.Lstat(filepath.Join(dir, "web-c"))
	caseInsensitive := err == nil

	// The previous bundle's web-a in another case is removed with it.
	if err := CheckBundleDir(dir, []string{"WEB-A", "web-b"}); err != nil {
		t.Fatalf("CheckBundleDir with a previous host in another case: %v", err)
	}
	// A user directory in another case is refused where it is the new host's directory.
	err = CheckBundleDir(dir, []string{"web-a", "web-c"})
	if caseInsensitive && (err == nil || !strings.Contains(err.Error(), "web-c already exists")) {
		t.Fatalf("CheckBundleDir over WEB-C on a case-insensitive file system: %v", err)
	}
	if !caseInsensitive && err != nil {
		t.Fatalf("CheckBundleDir beside WEB-C on a case-sensitive file system: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "WEB-C", "mine.txt")); err != nil || string(got) != "mine\n" {
		t.Fatalf("WEB-C/mine.txt: %q %v", got, err)
	}
}
