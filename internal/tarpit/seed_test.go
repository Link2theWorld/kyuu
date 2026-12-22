package tarpit

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDeploymentSeedPersistence(t *testing.T) {
	for _, db := range []string{"", "  ", ":memory:", "file:x.db?mode=memory", "file::memory:?cache=shared"} {
		if p, ok := SeedPathForDB(db); ok {
			t.Errorf("SeedPathForDB(%q) = %q, want none", db, p)
		}
	}
	path, ok := SeedPathForDB(filepath.Join(t.TempDir(), "state", "tarpit.db"))
	if !ok {
		t.Fatal("no seed path for a database file")
	}
	first, created, err := LoadOrCreateSeed(path)
	if err != nil || !created || len(first) != 2*seedBytes {
		t.Fatalf("first start: %q %v %v", first, created, err)
	}
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("seed file mode: %v %v", fi.Mode(), err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	again, created, err := LoadOrCreateSeed(path)
	if err != nil || created || again != first {
		t.Errorf("second start: %q %v %v", again, created, err)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode after restart: %v", fi.Mode())
	}
	if got, err := ReadSeed(path); err != nil || got != first {
		t.Errorf("ReadSeed: %q %v", got, err)
	}

	// A damaged file is an error, not a new seed: a new one would orphan every issued token.
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateSeed(path); err == nil {
		t.Error("damaged seed file accepted")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "damaged" {
		t.Error("damaged seed file was replaced")
	}
	if a, b := RandomSeed(), RandomSeed(); a == b {
		t.Error("random seeds repeat")
	}
}
