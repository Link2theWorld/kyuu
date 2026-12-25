package app

import (
	"bytes"
	"io/fs"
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

func TestEmbeddedTeamFixturesMatchRepo(t *testing.T) {
	unpacked := t.TempDir()
	if err := unpackEmbeddedTeamFixturesToDir(unpacked); err != nil {
		t.Fatal(err)
	}
	files := func(dir string) map[string]string {
		out := map[string]string{}
		err := fs.WalkDir(os.DirFS(dir), ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(filepath.Join(dir, name))
			out[name] = string(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	embedded, repo := files(unpacked), files(filepath.Join("..", "..", "demo", "team_fixtures"))
	for name := range repo {
		if embedded[name] != repo[name] {
			t.Errorf("embedded %s differs from the repository copy; run go generate ./internal/app", name)
		}
	}
	if len(embedded) != len(repo) {
		t.Errorf("%d embedded files, %d in the repository; run go generate ./internal/app", len(embedded), len(repo))
	}
}
