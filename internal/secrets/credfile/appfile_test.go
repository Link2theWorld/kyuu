package credfile_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

func TestAppFileClass(t *testing.T) {
	for file, want := range map[string]string{
		"/srv/.env": credfile.ClassDotenv, "/srv/.env.production": credfile.ClassDotenv, "/srv/.env~": credfile.ClassDotenv, "/srv/prod.env": credfile.ClassDotenv,
		"/srv/compose.yml": credfile.ClassComposeFile, "/srv/compose.prod.yaml": credfile.ClassComposeFile, "/srv/docker-compose-dev.yml": credfile.ClassComposeFile,
		"/srv/.env.example": "", "/srv/.env.sample": "", "/srv/docker-compose.template.yml": "", "/srv/config.yml": "", "/srv/environment": "",
	} {
		if got := credfile.AppFileClass(file); got != want {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
}

func TestRepositoryTracksAFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "shop")
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	long := strings.Repeat("very-long-directory/", 14) + ".env"
	for _, name := range []string{"deploy/.env", "deploy/.env.local", "x/deploy/.env", long} {
		file := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("DB_PASSWORD=x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q")
	git("add", "x/deploy/.env", long)
	check := func(name, within, want string, differs bool) {
		t.Helper()
		if got, other := credfile.Repository(filepath.Join(repo, filepath.FromSlash(name)), within); got != want || other != differs {
			t.Errorf("%s within %q: %q %v, want %q %v", name, within, got, other, want, differs)
		}
	}
	// The path of the file that is tracked ends like the one that is not.
	check("deploy/.env", "", "", false)
	check("x/deploy/.env", "", repo, false)
	check("x/deploy/.env", root, "", false)
	check(long, "", repo, false)
	git("remote", "add", "origin", "https://git.example.com/shop.git")
	check("x/deploy/.env", root, repo, false)
	git("add", "deploy/.env")
	check("deploy/.env", root, repo, false)
	check("deploy/.env.local", root, "", false)

	// People put the real values into the file on the server, and some tell git to overlook that.
	git("update-index", "--skip-worktree", "deploy/.env")
	check("deploy/.env", root, repo, true)
	if err := os.WriteFile(filepath.Join(repo, "x", "deploy", ".env"), []byte("DB_PASSWORD=y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("x/deploy/.env", root, repo, true)
}
