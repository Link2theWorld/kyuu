//go:build linux

package remediation_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// place is a directory in which the commands of a plan run, with stand-ins for the programs that they call. The files
// of an application are in shop, and those of somebody else in other.
type place struct {
	*testing.T
	dir string
}

func newPlace(t *testing.T, files map[string]string) place {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := place{t, dir}
	files["other/shadow"] = "root:secret\n"
	files["bin/sudo"] = "#!/bin/sh\nexec \"$@\"\n"
	// The account that owns the files has a chance to act each time that another program runs.
	const turn = "#!/bin/sh\nPATH=/usr/bin:/bin\nif [ -e ../turn ]; then mv ../turn ../taken; sh -e ../taken; fi\n"
	// "docker compose config" with the variables that these files have.
	files["bin/docker"] = turn + `awk '
		BEGIN { while ((getline l < ".env") > 0) if (i = index(l, "=")) { v = substr(l, i + 1); gsub(/^\047|\047$/, "", v); value[substr(l, 1, i - 1)] = v } }
		{
			while (match($0, /[$][{][A-Za-z0-9_]+(:-[^}]*)?[}]/)) {
				n = split(substr($0, RSTART + 2, RLENGTH - 3), part, ":-")
				$0 = substr($0, 1, RSTART - 1) (value[part[1]] == "" && n > 1 ? part[2] : value[part[1]]) substr($0, RSTART + RLENGTH)
			}
			gsub(/[$][$]/, "$"); sub(/[ \t]+#.*/, "")
			print
		}' "$5"
	`
	files["bin/nginx"] = turn
	for name, text := range files {
		p.write(name, text)
	}
	return p
}

func (p place) write(name, text string) {
	p.Helper()
	file, mode := filepath.Join(p.dir, name), os.FileMode(0o644)
	if strings.HasPrefix(name, "bin/") {
		mode = 0o755
	} else if name == "other/shadow" {
		mode = 0o600
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		p.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), mode); err != nil {
		p.Fatal(err)
	}
}

// read returns the mode and the content of a file, or "" when there is none.
func (p place) read(name string) string {
	p.Helper()
	info, err := os.Lstat(filepath.Join(p.dir, name))
	if os.IsNotExist(err) {
		return ""
	}
	text, _ := os.ReadFile(filepath.Join(p.dir, name))
	return fmt.Sprintf("%v %s", info.Mode(), text)
}

// sh runs a line in the directory of the application.
func (p place) sh(line string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", append([]string{"-c", line, "kyuu"}, args...)...)
	cmd.Dir, cmd.Env = filepath.Join(p.dir, "shop"), []string{"LANG=C.UTF-8", "PATH=" + p.dir + "/bin:/usr/sbin:/usr/bin:/sbin:/bin", "OTHER=" + p.dir + "/other",
		"GIT_AUTHOR_NAME=x", "GIT_AUTHOR_EMAIL=x@example.com", "GIT_COMMITTER_NAME=x", "GIT_COMMITTER_EMAIL=x@example.com"}
	// What waits for a pipe is a child of the shell.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (p place) script(name string, args ...string) (string, error) {
	p.Helper()
	text, err := os.ReadFile("scripts/" + name)
	if err != nil {
		p.Fatal(err)
	}
	return p.sh(strings.TrimSpace(string(text)), args...)
}

// The passwords of a Compose file end up in the .env file, also those on command lines. What the command does not know
// how to change is named.
func TestMovePasswords(t *testing.T) {
	const pw = "kq8v2m1p9X"
	for name, c := range map[string]struct {
		lines, places     string
		want, env, output string
		own               string // the .env file before
	}{
		"health check below the variable": {
			lines:  "MYSQL_ROOT_PASSWORD: PW\ntest: [\"CMD\", \"mysqladmin\", \"ping\", \"-uroot\", \"-pPW\"]",
			places: "1:MYSQL_ROOT_PASSWORD 2:--password", env: "MYSQL_ROOT_PASSWORD",
			want: "MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD}\ntest: [\"CMD\", \"mysqladmin\", \"ping\", \"-uroot\", \"-p${MYSQL_ROOT_PASSWORD}\"]",
		},
		"health check above it": {
			lines:  "test: nc -p 3306 db && mariadb-admin ping --password=PW || exit 1\nMARIADB_ROOT_PASSWORD: 'PW'",
			places: "1:--password 2:MARIADB_ROOT_PASSWORD", env: "MARIADB_ROOT_PASSWORD",
			want: "test: nc -p 3306 db && mariadb-admin ping --password=${MARIADB_ROOT_PASSWORD} || exit 1\nMARIADB_ROOT_PASSWORD: '${MARIADB_ROOT_PASSWORD}'",
		},
		"variable of the shell": {
			lines:  "- POSTGRES_PASSWORD=PW\ntest: [\"CMD-SHELL\", \"PGPASSWORD=PW psql -U shop -c 'select 1'\"]",
			places: "1:POSTGRES_PASSWORD 2:PGPASSWORD", env: "POSTGRES_PASSWORD",
			want: "- POSTGRES_PASSWORD=${POSTGRES_PASSWORD}\ntest: [\"CMD-SHELL\", \"PGPASSWORD=${POSTGRES_PASSWORD} psql -U shop -c 'select 1'\"]",
		},
		"Redis": {
			lines:  "command: [\"redis-server\", \"--requirepass\", \"PW\"]\ntest: redis-cli -a PW ping | grep PONG",
			places: "1:requirepass 2:--pass", env: "REDIS_PASSWORD",
			want: "command: [\"redis-server\", \"--requirepass\", \"${REDIS_PASSWORD}\"]\ntest: redis-cli -a ${REDIS_PASSWORD} ping | grep PONG",
		},
		"a line for each word": {
			lines:  "- mysqladmin\n- -pPW\n- redis-cli\n- -a\n- \"PW\"\n- \"-p\"\n  \"PW\",",
			places: "2:--password 5:--pass 7:--password", env: "DB_PASSWORD",
			want: "- mysqladmin\n- -p${DB_PASSWORD}\n- redis-cli\n- -a\n- \"${DB_PASSWORD}\"\n- \"-p\"\n  \"${DB_PASSWORD}\",",
		},
		"MongoDB": {
			lines:  "test: echo 'db.runCommand(\"ping\").ok' | mongosh localhost:27017/test -u root -p PW --quiet",
			places: "1:--password", env: "DB_PASSWORD",
			want: "test: echo 'db.runCommand(\"ping\").ok' | mongosh localhost:27017/test -u root -p ${DB_PASSWORD} --quiet",
		},
		"somewhere else": {
			lines:  "ELASTIC_PASSWORD: PW\ntest: curl -u elastic:PW localhost\nELASTIC_USER: PW\n# PW",
			places: "1:ELASTIC_PASSWORD", env: "ELASTIC_PASSWORD",
			want: "ELASTIC_PASSWORD: ${ELASTIC_PASSWORD}\ntest: curl -u elastic:PW localhost\nELASTIC_USER: PW\n# PW",
			output: "Line 2 of compose.yaml has the value of ELASTIC_PASSWORD too. Write ${ELASTIC_PASSWORD} there before you commit the file.\n" +
				"Line 4 of compose.yaml has the value of ELASTIC_PASSWORD too. Write ${ELASTIC_PASSWORD} there before you commit the file.\n",
		},
		"default of a variable": {
			lines: "DB_PASSWORD: lab-only-7Qx\nPOSTGRES_PASSWORD: ${DB_PASSWORD:-PW}\n- URL=postgres://${DB_USER:-shop}:${DB_PASSWORD:-PW}@db/shop\n" +
				"test: redis-cli -a ${DB_PASSWORD:-PW} ping\nMYSQL_PASSWORD: PW\nx: http://x/?k=${DB_PASSWORD:-PW}",
			places: "1:DB_PASSWORD 2:POSTGRES_PASSWORD 3:URL 4:--pass 5:MYSQL_PASSWORD", env: "DB_PASSWORD='PW'\nDB_PASSWORD_2='lab-only-7Qx'\n",
			want: "DB_PASSWORD: ${DB_PASSWORD_2}\nPOSTGRES_PASSWORD: ${DB_PASSWORD}\n- URL=postgres://${DB_USER:-shop}:${DB_PASSWORD}@db/shop\n" +
				"test: redis-cli -a ${DB_PASSWORD} ping\nMYSQL_PASSWORD: ${DB_PASSWORD}\nx: http://x/?k=${DB_PASSWORD}",
		},
		"default that .env has as well": {
			lines:  "URL: jdbc:mysql://db/shop?user=shop&password=${DB_PASSWORD:-PW}&ssl=no",
			places: "1:URL", own: "DB_PASSWORD=PW\n", env: "DB_PASSWORD=PW\n",
			want: "URL: jdbc:mysql://db/shop?user=shop&password=${DB_PASSWORD}&ssl=no",
		},
		"default of an empty variable": {
			lines:  "POSTGRES_PASSWORD: \"${DB_PASSWORD:-PW}\"",
			places: "1:POSTGRES_PASSWORD", own: "DB_PASSWORD=\n", env: "DB_PASSWORD=\nDB_PASSWORD='PW'\n",
			want: "POSTGRES_PASSWORD: \"${DB_PASSWORD}\"",
		},
		"other characters, and no end of the last line": {
			lines:  "# " + gbk + "\nPOSTGRES_PASSWORD: PW # " + gbk + "\nx: /srv/" + gbk + "\ny: z\x00",
			places: "2:POSTGRES_PASSWORD", own: "# " + gbk + "\nMODE=" + gbk, env: "# " + gbk + "\nMODE=" + gbk + "\nPOSTGRES_PASSWORD='PW'\n",
			want: "# " + gbk + "\nPOSTGRES_PASSWORD: ${POSTGRES_PASSWORD} # " + gbk + "\nx: /srv/" + gbk + "\ny: z\x00",
		},
		"connection to a database": {
			lines:  "- \"ConnectionStrings__Shop=Server=db;User Id=sa;Password=PW;\"\nSPRING_DATASOURCE_URL: jdbc:mysql://db/shop?user=shop&password=PW",
			places: "1:ConnectionStrings__Shop 2:SPRING_DATASOURCE_URL",
			env:    "ConnectionStrings__Shop='Server=db;User Id=sa;Password=PW;'\nSPRING_DATASOURCE_URL='jdbc:mysql://db/shop?user=shop&password=PW'\n",
			want:   "- \"ConnectionStrings__Shop=${ConnectionStrings__Shop}\"\nSPRING_DATASOURCE_URL: ${SPRING_DATASOURCE_URL}",
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The end of a line, or none.
			fill := strings.NewReplacer("PW", pw, "PGPASSWORD", "PGPASSWORD", "\x00\n", "").Replace
			files := map[string]string{"shop/compose.yaml": fill(c.lines + "\n")}
			if c.own != "" {
				files["shop/.env"] = fill(c.own)
			}
			p := newPlace(t, files)
			move := func() (string, error) {
				return p.script("move-to-env.sh", p.dir+"/copies", p.dir+"/shop", p.dir+"/shop", "compose.yaml", c.places, "", p.dir+"/shop/compose.yaml")
			}
			out, err := move()
			if err != nil || out != c.output {
				t.Errorf("%v: %q, want %q", err, out, c.output)
			}
			if got, want := p.read("shop/compose.yaml"), "-rw-r--r-- "+fill(c.want+"\n"); got != want {
				t.Errorf("Compose file\n%s\nwant\n%s", got, want)
			}
			want := "-rw------- " + c.env + "='PW'\n"
			if strings.HasSuffix(c.env, "\n") {
				want = "-rw------- " + c.env
			}
			if c.own != "" {
				want = "-rw-r----- " + c.env
			}
			if got := p.read("shop/.env"); got != fill(want) {
				t.Errorf(".env file\n%s\nwant\n%s", got, fill(want))
			}
			before := p.read("shop/compose.yaml") + p.read("shop/.env")
			if out, err := move(); err != nil || out != "" || p.read("shop/compose.yaml")+p.read("shop/.env") != before {
				t.Errorf("a second time: %v %s", err, out)
			}
		})
	}

	// Somebody can have changed the file since the audit.
	p := newPlace(t, map[string]string{"shop/compose.yaml": "POSTGRES_USER: shop\nPOSTGRES_PASSWORD: " + pw + "\n"})
	before := p.read("shop/compose.yaml")
	out, err := p.script("move-to-env.sh", p.dir+"/copies", p.dir+"/shop", p.dir+"/shop", "compose.yaml", "1:POSTGRES_PASSWORD", "", p.dir+"/shop/compose.yaml")
	if err == nil || !strings.Contains(out, "Line 1 ") || p.read("shop/compose.yaml") != before || p.read("shop/.env") != "" {
		t.Errorf("another line: %v %s\n%s", err, out, p.read("shop/compose.yaml"))
	}
}

// Versions 2.21 to 2.38 of docker compose run git for a file that another one includes, and git runs what .env names.
// They also write what they fetch where .env says. The account that owns the files writes .env.
func TestNothingRunsForAComposeFile(t *testing.T) {
	p := newPlace(t, map[string]string{"shop/compose.yaml": "include: [git@example.com:base]\nDB_PASSWORD: lab-only-7Qx\n"})
	p.write("bin/git", "#!/bin/sh\n: > ../ran\n")
	p.write("bin/docker", `#!/bin/sh
		if command -v git >/dev/null; then git fetch; fi
		if [ "$COMPOSE_EXPERIMENTAL_OCI_REMOTE" != false ]; then : > ../fetched; fi
	`)
	out, err := p.script("move-to-env.sh", p.dir+"/copies", p.dir+"/shop", p.dir+"/shop", "compose.yaml", "2:DB_PASSWORD", "", p.dir+"/shop/compose.yaml")
	if err != nil || p.read("ran") != "" || p.read("fetched") != "" {
		t.Errorf("%v: %s, ran %q, fetched %q", err, out, p.read("ran"), p.read("fetched"))
	}
}

// The steps against a file in a repository, for a file that is alone in its directory and a .gitignore file whose last
// line has no end.
func TestTakeOutOfARepository(t *testing.T) {
	p := newPlace(t, map[string]string{"shop/x": ""})
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	const setup = `set -e
		git init -q --bare ../remote.git
		git clone -q ../remote.git ../work; cd ../work
		mkdir api; echo DB_PASSWORD=lab-only-7Qx > api/.env; printf 'x\nnode_modules' > .gitignore; git add .; git commit -q -m x; git push -q origin HEAD
		git clone -q ../remote.git ../server; echo DB_PASSWORD=lab-only-8Rz > ../server/api/.env; chmod 640 ../server/api/.env; chmod 644 api/.env`
	if out, err := p.sh(setup); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	plan := secretPlan(t, secretFinding("secrets.in_git", map[string]any{"path": "/srv/shop/api/.env", "repo_path": "/srv/shop", "file_class": "dotenv", "keys": []string{"DB_PASSWORD"}}), appServer())
	for i, dir := range []string{"work", "server"} {
		if out, err := p.sh("cd ../" + dir + " && " + plan.Before[i].Args["command"]); err != nil {
			t.Errorf("%s: %v: %s", dir, err, out)
		}
	}
	if out, err := p.sh("cd ../server && git ls-files && git check-ignore node_modules api/.env"); err != nil || out != ".gitignore\nnode_modules\napi/.env\n" {
		t.Errorf("%v: files of the repository and ignored ones:\n%s", err, out)
	}
	if got := p.read("work/api/.env") + p.read("server/api/.env"); got != "-rw-r--r-- DB_PASSWORD=lab-only-7Qx\n-rw-r----- DB_PASSWORD=lab-only-8Rz\n" {
		t.Errorf("the files:\n%s", got)
	}
}

// gbk is 文件 in the encoding of older panels and editors, which is not valid UTF-8.
const gbk = "\xce\xc4\xbc\xfe"

// Two websites that hand out the same file have their settings in one file. Both get the rule, and the undo leaves the
// file as it was to the last byte.
func TestHideFromTwoWebsitesOfOneFile(t *testing.T) {
	const settings = "a { # " + gbk + "\n  root shop\n}\n\nb {\n  root /srv/" + gbk + "\n}\nc {\n  root shop\n}"
	for _, server := range []string{"nginx", "caddy"} {
		p := newPlace(t, map[string]string{"shop/sites": settings, "bin/systemctl": "#!/bin/sh\n", "bin/caddy": "#!/bin/sh\n"})
		var sites []map[string]any
		for _, line := range []int{8, 1} {
			s := site(map[string]any{"server": server, "exe": p.dir + "/bin/" + server, "config_path": p.dir + "/shop/sites", "line": line})
			if server == "caddy" {
				s["main_config_path"] = "/etc/caddy/Caddyfile"
			}
			sites = append(sites, s)
		}
		plan := secretPlan(t, secretFinding("secrets.on_website", map[string]any{"path": "/srv/shop/.env", "keys": []string{"DB_PASSWORD"}, "websites": sites}), appServer())
		start := p.read("shop/sites")
		for _, turn := range []string{"first", "second"} {
			if out, err := p.sh(plan.Commands[0]); err != nil {
				t.Fatalf("%s: %v: %s", server, err, out)
			}
			var with []string
			for _, block := range strings.Split(p.read("shop/sites"), "\n}") {
				if strings.Count(block, "Added by KYUU") > 0 && strings.Count(block, "root") == 1 {
					with = append(with, strings.TrimSpace(block)[:1])
				}
			}
			if got := strings.Join(with, " "); got != "- c" { // the first block has the mode of the file before it
				t.Errorf("%s: %s time: the rule is in %q of\n%s", server, turn, got, p.read("shop/sites"))
			}
		}
		if out, err := p.sh(plan.Undo[0]); err != nil || p.read("shop/sites") != start {
			t.Errorf("%s: undo: %v: %s\n%s", server, err, out, p.read("shop/sites"))
		}
	}

	// Each argument is worked out from the file as it was, so the last of two for one file would win.
	p := newPlace(t, map[string]string{"shop/sites": settings})
	file := p.dir + "/shop/sites"
	out, err := p.script("hide-file.sh", "", "", p.dir+"/bin/nginx", "/etc/nginx.conf", "    location ~ /\\.env { return 404; }", "1:"+file, "8:"+file)
	if err == nil || !strings.Contains(out, "Nothing was changed.") || p.read("shop/sites") != "-rw-r--r-- "+settings {
		t.Errorf("one file in two arguments: %v: %s\n%s", err, out, p.read("shop/sites"))
	}
}

// Two websites have their settings in one file. The undo of one rule leaves the other.
func TestUndoTheRuleOfOneWebsite(t *testing.T) {
	for _, server := range []string{"nginx", "caddy"} {
		p := newPlace(t, map[string]string{"shop/sites": "a {\n  root a\n}\nb {\n  root b\n}\n", "bin/systemctl": "#!/bin/sh\n", "bin/caddy": "#!/bin/sh\n"})
		plan := func(file string, line int) core.RemediationPlan {
			conf := map[string]any{"server": server, "exe": p.dir + "/bin/" + server, "config_path": p.dir + "/shop/sites", "line": line}
			if server == "caddy" {
				conf["main_config_path"] = "/etc/caddy/Caddyfile"
			}
			return secretPlan(t, secretFinding("secrets.on_website", map[string]any{"path": file, "keys": []string{"DB_PASSWORD"}, "websites": []map[string]any{site(conf)}}), appServer())
		}
		b, a := plan("/srv/b/.env", 4), plan("/srv/a/.env", 1)
		start := p.read("shop/sites")
		var states []string
		for _, line := range []string{b.Commands[0], a.Commands[0], a.Undo[0], a.Undo[0], b.Undo[0]} {
			if out, err := p.sh(line); err != nil {
				t.Fatalf("%s: %v: %s", server, err, out)
			}
			states = append(states, p.read("shop/sites"))
		}
		if states[0] == start || states[1] == states[0] || states[2] != states[0] || states[3] != states[0] || states[4] != start {
			t.Errorf("%s: %s", server, strings.Join(states, "\n---\n"))
		}
	}
}

// Commands that run as root in a directory of another account change the files that are there, and no file that a link
// leads to.
func TestCommandsStayWithTheirFiles(t *testing.T) {
	const compose, env, site = "services:\n  db:\n    environment:\n      DB_PASSWORD: lab-only-7Qx\n", "MODE=production\n", "server {\n    listen 80;\n}\n"
	move := func(p place) (string, error) {
		return p.script("move-to-env.sh", p.dir+"/copies", p.dir+"/shop", p.dir+"/shop", "compose.yaml", "4:DB_PASSWORD", fmt.Sprint(os.Getgid()), p.dir+"/shop/compose.yaml")
	}
	hide := func(script string) func(p place) (string, error) {
		return func(p place) (string, error) {
			return p.script(script, "", "", p.dir+"/bin/nginx", "/etc/nginx.conf", "    location ~ /\\.env { return 404; }", "1:"+p.dir+"/shop/site.conf")
		}
	}
	mode := func(undo bool, owner int) func(p place) (string, error) {
		return func(p place) (string, error) {
			f := secretFinding("secrets.static_env_token", map[string]any{"path": p.dir + "/shop/.env", "mode": "0644", "owner_uid": owner, "group_name": fmt.Sprint(os.Getgid()),
				"used_by": []string{"api"}, "shared_group_name": fmt.Sprint(os.Getgid()), "world_accessible": true})
			plan := secretPlan(t, f, appServer())
			if undo {
				return p.sh(plan.Undo[0])
			}
			// As the page shows it in a note.
			return p.sh(strings.Join(strings.Fields(plan.Commands[0]), " "))
		}
	}
	t.Run("another owner", func(t *testing.T) {
		p := newPlace(t, map[string]string{"shop/.env": env})
		before := p.read("shop/.env")
		if out, err := mode(false, os.Getuid()+1)(p); err == nil || !strings.Contains(out, "another owner") || p.read("shop/.env") != before {
			t.Errorf("%v: %s\n%s", err, out, p.read("shop/.env"))
		}
	})
	for name, c := range map[string]struct {
		run    func(p place) (string, error)
		before func(p place) // the change that an undo takes back
		files  []string      // that it works on
	}{
		"move": {run: move, files: []string{".env", ".gitignore", "compose.yaml"}},
		"move back": {before: func(p place) { _, _ = move(p) }, files: []string{".env", ".gitignore", "compose.yaml"}, run: func(p place) (string, error) {
			return p.script("move-to-env-undo.sh", p.dir+"/copies", p.dir+"/shop", "compose.yaml")
		}},
		"hide":       {run: hide("hide-file.sh"), files: []string{"site.conf"}},
		"show again": {before: func(p place) { _, _ = hide("hide-file.sh")(p) }, run: hide("hide-file-undo.sh"), files: []string{"site.conf"}},
		"close":      {run: mode(false, os.Getuid()), files: []string{".env"}},
		"open again": {before: func(p place) { _, _ = mode(false, os.Getuid())(p) }, run: mode(true, os.Getuid()), files: []string{".env"}},
	} {
		start := func(t *testing.T) (place, string) {
			p := newPlace(t, map[string]string{"shop/compose.yaml": compose, "shop/.env": env, "shop/.gitignore": "node_modules\n", "shop/site.conf": site})
			if c.before != nil {
				c.before(p)
			}
			all := ""
			for _, f := range c.files {
				all += p.read("shop/" + f)
			}
			return p, all
		}
		t.Run(name, func(t *testing.T) {
			p, before := start(t)
			out, err := c.run(p)
			after := ""
			for _, f := range c.files {
				after += p.read("shop/" + f)
			}
			if err != nil || after == before {
				t.Fatalf("%v: %s\n%s", err, out, after)
			}
		})
		for _, file := range c.files {
			for how, replace := range map[string]string{
				"a link to a file":  "mv FILE ../kept; cp ../kept $OTHER/copy; ln -s $OTHER/copy FILE",
				"a link to nothing": "mv FILE ../kept; ln -s $OTHER/new FILE",
				"a second name":     "mv FILE ../kept; ln $OTHER/shadow FILE",
				"a pipe":            "mv FILE ../kept; mkfifo FILE",
				"a link on the way": "cd ..; mv shop $OTHER/shop; ln -s $OTHER/shop shop; cd $OTHER/shop",
			} {
				const list = "cd $OTHER; { ls -lR; find . -type f | sort | xargs cat; }"
				replace = "set -e; PATH=/usr/bin:/bin; " + strings.ReplaceAll(replace, "FILE", file) + "; { " + list + "; } > $OTHER/../listed"
				t.Run(name+"/"+file+"/"+how, func(t *testing.T) {
					p, _ := start(t)
					if out, err := p.sh(replace); err != nil {
						t.Fatalf("%v: %s", err, out)
					}
					if out, err := c.run(p); err == nil || out == "" {
						t.Errorf("no error: %s", out)
					}
					if out, err := p.sh("{ " + list + "; } | diff $OTHER/../listed -"); err != nil {
						t.Errorf("changed another file:\n%s", out)
					}
				})
				t.Run(name+"/"+file+"/"+how+" in between", func(t *testing.T) {
					p, _ := start(t)
					p.write("turn", replace)
					out, err := c.run(p)
					if p.read("taken") == "" {
						t.Skip("no other program runs in between")
					}
					if out, err := p.sh("{ " + list + "; } | diff $OTHER/../listed -"); err != nil {
						t.Errorf("changed another file:\n%s", out)
					}
					t.Logf("%v: %s", err, out)
				})
			}
		}
	}
}
