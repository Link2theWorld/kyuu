package upkeep

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Only the old folders of KYUU are forgotten: not a new one, not one that another program named, and not what a link shows.
func TestForgotten(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	for name, at := range map[string]time.Time{
		"kyuu-inference-old": old, "kyuu-bridge-old": old, "kyuu-inference-new": time.Now(), "kyuu-demo-work-old": old, "other-old": old,
	} {
		folder := filepath.Join(dir, name)
		file := filepath.Join(folder, "f")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{file, folder} {
			if err := os.Chtimes(path, at, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Chtimes(elsewhere, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "kyuu-bridge-link")); err != nil {
		t.Skip("no links here:", err)
	}
	var got []string
	for _, path := range Forgotten(dir, time.Now().Add(-24*time.Hour), "kyuu-inference-", "kyuu-bridge-") {
		got = append(got, filepath.Base(path))
	}
	if want := []string{"kyuu-bridge-old", "kyuu-inference-old"}; !slices.Equal(got, want) {
		t.Errorf("forgotten = %q, want %q", got, want)
	}
}
