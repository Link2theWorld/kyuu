package credfile_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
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

// In the files of applications, short passwords count too, and docker compose reads a "$" in a Compose file.
func TestValuesOfApplicationFiles(t *testing.T) {
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	for class, lines := range map[string][][2]string{
		credfile.ClassDotenv: {
			{"MAX_TOKENS=128000", ""}, {"SESSION_COOKIE_AGE=1209600", ""},
			{"ALLOW_EMPTY_PASSWORD=no", ""}, {"MYSQL_RANDOM_ROOT_PASSWORD=yes", ""}, {"MYSQL_ALLOW_EMPTY_PASSWORD=1", ""},
			{"DB_PASSWORD=1", "inline"}, {"DB_PASSWORD=root", "inline"}, {"DB_PASSWORD=********", ""}, {"DB_PASSWORD=your_password", ""},
			{"DB_PASSWORD=/xK9mQ2vR7tL4", "inline"}, {"DB_PASSWORD=/run/secrets/db", "ref"},
			{"DB_PASSWORD=$ecret2024!", "inline"}, {"DB_PASSWORD='$ecret2024'", "inline"}, {"DB_PASSWORD=$DB_PASS", "ref"},
			{"DB_PASSWORD=${X:-root}", "inline"}, {"DB_PASSWORD=${X:-}", "ref"}, {"DB_PASSWORD=${X:-your_password}", "ref"},
			{"SPRING_DATASOURCE_URL=jdbc:mysql://db:3306/app?user=root&password=b", "inline"},
			{"ConnectionStrings__Default=Server=db;User Id=sa;Password=b;", "inline"},
			{"REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379", ""},
			{"DATABASE_URL=postgres://${DB_USER:-app}:${DB_PASSWORD:-app}@db/app", "inline"},
		},
		credfile.ClassComposeFile: {
			{"  POSTGRES_PASSWORD: $ecret2024!", "ref"}, {"  POSTGRES_PASSWORD: $$ecret2024!", "inline"}, {"  POSTGRES_PASSWORD: ${X:-root}", "inline"},
			{"  - DATABASE_URL=postgres://app:${DB_PASSWORD}@db/app", ""},
		},
	} {
		for _, line := range lines {
			cmd := shtest.Command(t.Context(), t, "/bin/sh", definitions+"\n"+`awk -v APP="$CLASS" -v MAXE=64 -v MAXK=160 -v SQ="'" "$CRED_AWK_LIB$CRED_AWK_KV"`)
			cmd.Env, cmd.Stdin = append(os.Environ(), "LC_ALL=C", "CLASS="+class), strings.NewReader(line[0]+"\n")
			out, err := cmd.CombinedOutput()
			got := ""
			if f := strings.Split(string(out), "|"); len(f) > 1 {
				got = f[1]
			}
			if err != nil || got != line[1] {
				t.Errorf("%s: %s: %q %v, want %q", class, line[0], out, err, line[1])
			}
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
