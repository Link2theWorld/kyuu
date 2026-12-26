package secrets

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The programs of a system, and what a package manager or an image brought, have examples of passwords in them.
func TestFilesThatPackagesBring(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"etc/shop/settings.py", "srv/shop/settings.py", "usr/local/shop/settings.py", "usr/share/nginx/html/settings.py", "var/lib/docker/volumes/shop/settings.py",
		"usr/bin/settings.py", "usr/lib/python3.11/settings.py", "usr/local/lib/python3.12/settings.py", "usr/share/doc/git/settings.py", "lib/settings.py", "snap/core/settings.py",
		"var/lib/docker/overlay2/a/diff/srv/settings.py", "home/ops/.local/share/containers/storage/overlay/a/settings.py", "home/ops/.cache/settings.py",
	} {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("DB_PASSWORD = \"kq8v2m1p9xTr\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	facts, err := NewScannerCollector().Collect(t.Context(), core.TargetConfig{ID: "local-01", Type: core.TargetTypeLocal, LocalRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range facts {
		if f.Kind == FactKindSecretMetadata {
			got = append(got, f.Data["location"].(string))
		}
	}
	slices.Sort(got)
	if want := []string{"/etc/shop/settings.py", "/srv/shop/settings.py", "/usr/local/shop/settings.py", "/usr/share/nginx/html/settings.py", "/var/lib/docker/volumes/shop/settings.py"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
