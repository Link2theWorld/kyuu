//go:build unix

package secrets_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// The collector finds the files of applications wherever people deploy them. It opens those that every account may read
// and those that a repository with a copy elsewhere tracks, and names the others.
func TestApplicationFilesOfAHost(t *testing.T) {
	const password = "kq8v2m1p9x"
	stripe := "sk_live_" + "51NabcDEFGHIJKLMNOPQRSTUV"
	env := "APP_NAME=shop\n# DB_PASSWORD=old\nexport DB_PASSWORD='" + password + "' # main\nDB_PASS=x1\nSTRIPE_KEY=\"" + stripe + "\"\nOPENAI_API_KEY=${OPENAI}\nMAIL_API_KEY=your_api_key_here\nLOG_LEVEL=info\n"
	compose := `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_USER: shop
      POSTGRES_PASSWORD: ` + password + `
      POSTGRES_PASSWORD_FILE: /run/secrets/db
  api:
    environment:
      - DATABASE_URL=postgres://shop:` + password + `@db/shop
      - "PGPASSWORD=` + password + `"
      - SESSION_SECRET=${SESSION_SECRET}
  cache:
    command: redis-server --requirepass ` + password + `
  queue:
    command: ["redis-server", "--requirepass", "` + password + `"]
`
	root := t.TempDir()
	write := func(file, text string, mode os.FileMode) {
		t.Helper()
		file = filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"etc/x", "home/shop/app", "home/open/app", "root/app", "srv/api", "opt/a/b/c/app", "var/www/shop", "www/wwwroot/shop", "data/coolify/applications/abc"} {
		write(dir+"/.env", env, 0o644)
	}
	write("srv/api/.env.example", env, 0o644)
	write("srv/api/node_modules/x/.env", env, 0o644)
	write("srv/closed/.env", env, 0o640)
	write("opt/shop/docker-compose.yml", compose, 0o644)
	write("opt/refs/compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n", 0o644)
	for _, dir := range []string{"home/shop", "root"} {
		if err := os.Chmod(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"/data/coolify/applications/abc/.env", "/home/open/app/.env", "/opt/a/b/c/app/.env", "/srv/api/.env", "/var/www/shop/.env", "/www/wwwroot/shop/.env",
	}
	for i := range want {
		want[i] = "static_env_token " + want[i] + " [3 4 5] [DB_PASSWORD DB_PASS STRIPE_KEY]"
	}
	want = append(want, "plaintext_compose_credential /opt/shop/docker-compose.yml [6 10 11 14 16] [POSTGRES_PASSWORD DATABASE_URL PGPASSWORD requirepass requirepass]")

	private := []string{"/home/shop/app/.env", "/root/app/.env", "/srv/closed/.env"}
	if _, err := exec.LookPath("git"); err == nil {
		git := func(dir string, args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", filepath.Join(root, dir)}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		for _, dir := range []string{"srv/pushed", "srv/local"} {
			write(dir+"/deploy/compose.yml", compose, 0o600)
			write(dir+"/deploy/.env", env, 0o600)
			git(dir, "init", "-q")
			git(dir, "add", "deploy/compose.yml")
		}
		for _, file := range []string{"deploy/skipped/.env", "deploy/open/.env"} {
			write("srv/pushed/"+file, "DB_PASSWORD=\n", 0o600)
			git("srv/pushed", "add", file)
		}
		git("srv/pushed", "update-index", "--skip-worktree", "deploy/skipped/.env")
		git("srv/pushed", "remote", "add", "origin", "https://git.example.com/shop.git")
		// With values that the repository does not have, a file is as private as its mode says.
		write("srv/pushed/deploy/skipped/.env", env, 0o600)
		write("srv/pushed/deploy/open/.env", env, 0o644)
		private = append(private, "/srv/pushed/deploy/skipped/.env")
		want = append(want, "in_git /srv/pushed/deploy/compose.yml [6 10 11 14 16] [POSTGRES_PASSWORD DATABASE_URL PGPASSWORD requirepass requirepass]",
			"in_git /srv/pushed/deploy/open/.env [3 4 5] [DB_PASSWORD DB_PASS STRIPE_KEY]", "static_env_token /srv/pushed/deploy/open/.env [3 4 5] [DB_PASSWORD DB_PASS STRIPE_KEY]")
	}

	script, err := filepath.Abs("../../scripts/kyuu-readonly-collect.sh")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/bin/sh", script, "--fixture-root", root).Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), password) || strings.Contains(string(out), stripe) {
		t.Fatal("the collector prints a value")
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, string(out))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range evaluateSecrets(t, facts, nil) {
		got = append(got, fmt.Sprintf("%s %s %v %v", strings.TrimPrefix(f.RuleID, "secrets."), f.Evidence["path"], f.Evidence["lines"], f.Evidence["item_names"]))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("findings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	var closed []string
	for _, f := range facts {
		if f.Kind == credfile.FactKindAppFile && f.Data["opened"] == false {
			closed = append(closed, f.Key)
		}
	}
	unread := fmt.Sprint(core.UnreadParts(facts))
	for _, file := range private {
		if !slices.Contains(closed, file) || !strings.Contains(unread, file) {
			t.Errorf("%s: closed files %v, not read %s", file, closed, unread)
		}
	}
}
