//go:build unix

package secrets_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/scripts"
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

// appFiles returns the lines of the app_files section for a root directory, with what the collector knows of
// containers. It finds the programs in bin before those of the system.
func appFiles(t *testing.T, root, containers, bin string) []string {
	t.Helper()
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	if bin != "" {
		definitions = strings.Replace(definitions, "\nPATH=\"", "\nPATH=\""+bin+":", 1)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := shtest.Command(ctx, t, "/bin/sh", "set -- --fixture-root \"$ROOT\"\n"+definitions+"\nemit_app_files \"$ROOT\" \"$CONTAINERS\"")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ROOT=" + root, "CONTAINERS=" + containers}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// kinds returns the lines of the kinds that are asked for, in order.
func kinds(lines []string, want ...string) string {
	var out []string
	for _, line := range lines {
		if kind, _, _ := strings.Cut(line, "|"); slices.Contains(want, kind) {
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// A network drive whose server is gone holds up everybody who looks at it. Nothing on such a drive is touched, and those
// that answer are read.
func TestNetworkDrives(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"", "nas", "srv/nas", "srv/shop", "mnt/a b/deep", "mnt/disk", "opt/api", "var/www", "backup"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, ".env"), []byte("DB_PASSWORD=kq8v2m1p9x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mounts := "/dev/sda1 / ext4 rw 0 0\nnas.example.com:/a /nas nfs4 rw 0 0\nnas.example.com:/b /srv/nas fuse.sshfs rw 0 0\n" +
		"//nas.example.com/c /mnt/a\\040b cifs rw 0 0\n/dev/sdb1 /mnt/disk ext4 rw 0 0\nsystemd-1 /var/www autofs rw 0 0\nsystemd-1 /backup autofs rw 0 0\nnas.example.com:/d /backup nfs4 rw 0 0\nnas.example.com:/e /var/lib/nas nfs4 rw 0 0\n"
	if err := os.MkdirAll(filepath.Join(root, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/mounts"), []byte(mounts), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/lib/nas/api/.env", filepath.Join(root, "opt/api/nas.env")); err != nil {
		t.Fatal(err)
	}
	var files []string
	// Nothing ends a program that waits for some drives, such as the one at /nas here.
	bin := t.TempDir()
	timeout := "#!/bin/sh\nshift\ncase \"$*\" in *backup) exec \"$@\" ;; \"ls \"*/srv/nas) exit 124 ;; \"ls \"*) exec sleep 60 ;; *) exec \"$@\" ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "timeout"), []byte(timeout), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(filepath.Join(bin, "timeout"), "3", "true").Run(); err != nil { // macOS checks a new program first, for seconds
		t.Fatal(err)
	}
	lines := appFiles(t, root, "", bin)
	for _, line := range strings.Split(kinds(lines, "file"), "\n") {
		files = append(files, strings.Split(line, "|")[1])
	}
	if want := []string{"/.env", "/backup/.env", "/mnt/disk/.env", "/opt/api/.env", "/srv/shop/.env"}; !slices.Equal(files, want) || kinds(lines, "closed") != "" {
		t.Errorf("files %v, want %v\n%s", files, want, kinds(lines, "closed"))
	}
	want := "unread|/mnt/a b|its drive is not there\nunread|/nas|its drive is not there\nunread|/srv/nas|its drive is not there\nunread|/var/lib/nas|its drive is not there\nunread|/var/www|its drive is not there"
	if got := kinds(lines, "unread"); got != want {
		t.Errorf("not read\n%s\nwant\n%s", got, want)
	}
}

// The index of a repository names the files that every copy of it has.
func TestFilesOfARepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(file string) {
		t.Helper()
		file = filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("DB_PASSWORD=kq8v2m1p9x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", filepath.Join(root, dir)}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	deep := strings.Repeat("a-directory-with-a-name-that-is-longer-than-the-others/", 3) + ".env"
	tracked := map[string][]string{
		"srv/mono":     {".env", "shop/y.env", "old/shop/x.env", "api/compose.yml", deep, "skipped/.env", "changed/.env"},
		"srv/mono/own": {"prod.env"},
		"opt/pipe":     {".env"},
		"opt/closed":   {".env"},
		"opt/sha256":   {".env"},
		"opt/linked":   {".env"},
		"opt/split":    {".env"},
	}
	// echo would read the end of a line in the name.
	tracked[`opt/a\nb`] = []string{".env"}
	options := map[string][]string{"opt/sha256": {"--object-format=sha256"}, "opt/linked": {"--separate-git-dir", filepath.Join(root, "srv/linked.git")},
		`opt/a\nb`: {"--separate-git-dir", filepath.Join(root, "srv/b.git")}}
	for _, repo := range []string{"srv/mono", "srv/mono/own", "opt/pipe", "opt/closed", "opt/sha256", "opt/linked", "opt/split", `opt/a\nb`} {
		for _, file := range tracked[repo] {
			write(repo + "/" + file)
		}
		git(repo, append([]string{"init", "-q"}, options[repo]...)...)
		git(repo, append([]string{"add"}, tracked[repo]...)...)
		git(repo, "remote", "add", "origin", "https://git.example.com/x.git")
	}
	git("srv/mono", "update-index", "--skip-worktree", "skipped/.env")
	git("opt/split", "update-index", "--split-index")
	// Ten characters: the byte with the length of the path ends a line.
	write("srv/mono/shop/x.env")
	if err := os.WriteFile(filepath.Join(root, "srv/mono/changed/.env"), []byte("DB_PASSWORD=x3k9q7w2z8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(root, "opt/pipe/.git/index")
	if err := os.Rename(index, index+".kept"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(index, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "opt/closed/.git/config"), 0); err != nil {
		t.Fatal(err)
	}
	lines := appFiles(t, root, "", "")
	want := []string{
		"git|/srv/mono/.env|/srv/mono", "git|/srv/mono/" + deep + "|/srv/mono", "git|/srv/mono/api/compose.yml|/srv/mono", "git|/srv/mono/changed/.env|/srv/mono|differs",
		"git|/srv/mono/old/shop/x.env|/srv/mono", "git|/srv/mono/own/prod.env|/srv/mono/own", "git|/srv/mono/shop/y.env|/srv/mono", "git|/srv/mono/skipped/.env|/srv/mono|differs",
	}
	slices.Sort(want)
	if got := kinds(lines, "git"); got != strings.Join(want, "\n") {
		t.Errorf("lines\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
	unread := `unread|/opt/a\nb/.git|its repository is elsewhere` + "\nunread|/opt/closed/.git/config|cannot be read\nunread|/opt/linked/.git|its repository is elsewhere\n" +
		"unread|/opt/pipe/.git/index|cannot be read\nunread|/opt/sha256/.git/index|SHA-256\nunread|/opt/split/.git/index|it is in two files"
	if got := kinds(lines, "unread"); got != unread {
		t.Errorf("not read\n%s\nwant\n%s", got, unread)
	}
}

// An account chooses the names of its folders, also some that look like lines of the collector.
func TestFilesThatLookLikeOutput(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const odd = "/srv/a\nlink|/x|/etc"
	for _, dir := range []string{odd, "/opt/api", "/srv/shop/b\nc"} {
		if err := os.MkdirAll(root+dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if dir != "/opt/api" {
			if err := os.WriteFile(root+dir+"/.env", []byte("DB_PASSWORD=kq8v2m1p9x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for from, to := range map[string]string{"/opt/api/.env": odd + "/.env", "/opt/current": root + odd} {
		if err := os.Symlink(to, root+from); err != nil {
			t.Fatal(err)
		}
	}
	lines := appFiles(t, root, `{"Mounts":[{"Type":"bind","Source":"`+root+`/opt/current","Destination":"/app"}]}`, "")
	if got := strings.Join(lines, "\n"); got != "unread|a .env or Compose file|a path with unusual characters\nunread|a folder|a path with unusual characters" {
		t.Errorf("lines\n%s", got)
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

	// A container can have the directory of a release, through a link that stands for the current one.
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	mounts := `{"Mounts":[{"Type":"bind","Source":"` + real + `/srv/shop/current","Destination":"/app"},{"Type":"bind","Source":"` + real + `/opt/api","Destination":"/api"}]}`
	if links := kinds(appFiles(t, real, mounts, ""), "link"); !strings.Contains(links, "link|"+real+"/srv/shop/current|"+real+"/srv/shop/releases/2") || strings.Contains(links, real+"/opt/api|") {
		t.Errorf("links of containers\n%s", links)
	}
}
