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
	const turn = "#!/bin/sh\nif [ -e ../turn ]; then mv ../turn ../taken; sh -e ../taken; fi\n"
	// "docker compose config" with the variables that these files have.
	files["bin/docker"] = turn + `awk '
		BEGIN { while ((getline l < ".env") > 0) if (i = index(l, "=")) { v = substr(l, i + 1); gsub(/^\047|\047$/, "", v); value[substr(l, 1, i - 1)] = v } }
		{
			while (match($0, /[$][{][A-Za-z0-9_]+[}]/)) $0 = substr($0, 1, RSTART - 1) value[substr($0, RSTART + 2, RLENGTH - 3)] substr($0, RSTART + RLENGTH)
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
	cmd.Dir, cmd.Env = filepath.Join(p.dir, "shop"), []string{"PATH=" + p.dir + "/bin:/usr/sbin:/usr/bin:/sbin:/bin", "OTHER=" + p.dir + "/other"}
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
