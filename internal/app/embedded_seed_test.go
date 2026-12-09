package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedSeedMatchesRepoAssets(t *testing.T) {
	embedded, err := readEmbeddedFiles()
	if err != nil {
		t.Fatalf("read embedded seed: %v", err)
	}
	if len(embedded) == 0 {
		t.Fatal("embedded seed is empty")
	}
	for name, want := range embedded {
		got, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("embedded %s differs from the repository copy; run go generate ./internal/app", name)
		}
	}
}
