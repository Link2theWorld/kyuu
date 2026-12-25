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
  mysql:
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-u", "root", "-p` + password + `"]
  mariadb:
    healthcheck:
      test:
        - CMD-SHELL
        - /usr/bin/mariadb-admin ping --password=` + password + ` || exit 1
  valkey:
    healthcheck:
      test:
        - CMD
        - valkey-cli
        - -a
        - "` + password + `"
        - ping
  psql:
    healthcheck:
      test: ["CMD-SHELL", "PGPASSWORD=` + password + ` psql -U shop -c 'select 1'"]
  mongo:
    healthcheck:
      test: echo 'db.runCommand("ping").ok' | mongosh localhost:27017/test -u root -p ` + password + ` --quiet
  formatted:
    healthcheck:
      test:
        ["CMD", "mysqladmin", "ping", "-p` + password + `"]
  long:
    healthcheck:
      test:
        [
          "CMD",
          "redis-cli",
          "-a",
          "` + password + `",
        ]
  others:
    command: nginx -p ` + password + ` -a ` + password + `
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-p$$MYSQL_ROOT_PASSWORD", "-P", "3306", "--port=3306"]
  open:
    command: redis-server --requirepass "" --appendonly yes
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
	// .env counts before the default of a variable.
	for dir, own := range map[string]string{"none": "", "empty": "DB_PASSWORD=\n", "same": "export DB_PASSWORD='" + password + "' # main\n", "own": "DB_PASSWORD=lab-only-7Qx\n"} {
		write("opt/default/"+dir+"/compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD:-"+password+"}\n"+
			"      DATABASE_URL: postgres://${DB_USER:-shop}:${DB_PASSWORD:-"+password+"}@db/shop\n", 0o644)
		if dir != "none" {
			write("opt/default/"+dir+"/.env", own, 0o600)
		}
	}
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
	const inCompose = "docker-compose.yml [6 10 11 14 16 19 24 31 35 38 42 50] [POSTGRES_PASSWORD DATABASE_URL PGPASSWORD requirepass requirepass --password --password --pass PGPASSWORD --password --password --pass]"
	want = append(want, "plaintext_compose_credential /opt/shop/"+inCompose)
	for _, dir := range []string{"none", "empty", "same"} {
		want = append(want, "plaintext_compose_credential /opt/default/"+dir+"/compose.yml [4 5] [POSTGRES_PASSWORD DATABASE_URL]")
	}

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
		want = append(want, "in_git /srv/pushed/deploy/"+strings.Replace(inCompose, "docker-", "", 1),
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

// A directory can have a name in any language. What the output of the collector has no place for is listed as not read.
func TestNamesOfApplicationDirectories(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/x", "srv/网站/приложение", "srv/a|b", "srv/a\tb", "srv/\xcd\xf8"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			continue // macOS has no names that are not UTF-8
		}
		if err := os.WriteFile(filepath.Join(root, dir, ".env"), []byte("DB_PASSWORD=kq8v2m1p9x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("/bin/sh", "../../scripts/kyuu-readonly-collect.sh", "--fixture-root", root).Output()
	if err != nil {
		t.Fatal(err)
	}
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "h"}, string(out))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range evaluateSecrets(t, facts, nil) {
		got = append(got, fmt.Sprint(f.Evidence["path"]))
	}
	if strings.Join(got, " ") != "/srv/网站/приложение/.env" {
		t.Errorf("findings for %q", got)
	}
	if unread := fmt.Sprint(core.UnreadParts(facts)); !strings.Contains(unread, "a path with unusual characters (a .env or Compose file)") {
		t.Errorf("not read %s", unread)
	}
}

// Tools that deploy an application keep its .env file in one place, with a link to it in every release.
func TestLinksToApplicationFiles(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"etc/x", "etc/api", "srv/shop/shared", "srv/shop/releases/1", "srv/shop/releases/2", "opt/api", "opt/old"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"srv/shop/shared/.env", "etc/api/production"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("DB_PASSWORD=kq8v2m1p9x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range map[string]string{
		"srv/shop/releases/1/.env": "../../shared/.env", "srv/shop/releases/2/.env": "/srv/shop/shared/.env", "srv/shop/current": "releases/2",
		"opt/api/.env": "/etc/api/production", "opt/old/.env": "gone", "opt/old/loop.env": "loop.env", "opt/old/disk.env": "/dev/null",
	} {
		if err := os.Symlink(to, filepath.Join(root, from)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("/bin/sh", "../../scripts/kyuu-readonly-collect.sh", "--fixture-root", root).Output()
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(out), "===KYUU_SECTION:app_files===\n")
	section, _, _ = strings.Cut(section, "===")
	var got []string
	for _, line := range strings.Split(section, "\n") {
		if f := strings.Split(line, "|"); f[0] == "link" || f[0] == "file" || f[0] == "entry" {
			got = append(got, strings.Join(f[:3], " "))
		}
	}
	slices.Sort(got)
	want := []string{
		"entry /etc/api/production 1", "entry /srv/shop/shared/.env 1", "file /etc/api/production dotenv", "file /srv/shop/shared/.env dotenv",
		"link /opt/api/.env /etc/api/production", "link /srv/shop/releases/1/.env /srv/shop/shared/.env", "link /srv/shop/releases/2/.env /srv/shop/shared/.env",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
