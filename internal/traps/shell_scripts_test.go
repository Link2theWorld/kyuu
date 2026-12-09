//go:build unix

package traps

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// posixShells lists the shells on this machine that run the generated scripts: sh, and dash and
// busybox sh when installed.
func posixShells(t *testing.T) [][]string {
	t.Helper()
	shells := [][]string{{"sh"}}
	if p, err := exec.LookPath("dash"); err == nil {
		shells = append(shells, []string{p})
	}
	if p, err := exec.LookPath("busybox"); err == nil {
		shells = append(shells, []string{p, "sh"})
	}
	return shells
}

// shellTestFiles plans a decoy .env in a home directory and a runbook in an application directory under root.
func shellTestFiles(t *testing.T, root string) []core.TrapBundleFile {
	t.Helper()
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Specs: []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "web-a", Host: "web-a", Location: filepath.Join(root, "home", "alice", ".env.prod.bak")},
			{PluginID: PluginIDFakeOpsDoc, TargetID: "web-a", Host: "web-a", Location: filepath.Join(root, "srv", "app", "OPS-DB-RECOVERY.md")},
		},
		CallbackURL: "https://canary.example.com",
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	if len(bundle.Files) != 2 {
		t.Fatalf("planned %d files", len(bundle.Files))
	}
	return bundle.Files
}

type shellRun struct {
	t     *testing.T
	shell []string
	work  string
	env   []string
}

// run runs script and returns its combined output and whether it exited 0.
func (r shellRun) run(script string) (string, bool) {
	r.t.Helper()
	args := append(append([]string(nil), r.shell[1:]...), filepath.Join(r.work, script))
	cmd := exec.Command(r.shell[0], args...)
	cmd.Dir = r.work
	cmd.Env = append(os.Environ(), r.env...)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		r.t.Fatalf("%s %s: %v", strings.Join(r.shell, " "), script, err)
	}
	return string(out), err == nil
}

func (r shellRun) mustRun(script string) string {
	r.t.Helper()
	out, ok := r.run(script)
	if !ok {
		r.t.Fatalf("%s %s failed:\n%s", strings.Join(r.shell, " "), script, out)
	}
	return out
}

func writeShellScripts(t *testing.T, work string, files []core.TrapBundleFile) {
	t.Helper()
	deploy, err := buildDeployScript("bundle_0000000000000000", files)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := buildRollbackScript("bundle_0000000000000000", files)
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{"deploy.sh": deploy, "rollback.sh": rollback} {
		if err := os.WriteFile(filepath.Join(work, name), []byte(script), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func fileOrAbsent(t *testing.T, p string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// leftoverTemps lists temporary decoy files left in the directories of files.
func leftoverTemps(t *testing.T, files []core.TrapBundleFile) []string {
	t.Helper()
	var left []string
	for _, f := range files {
		matches, err := filepath.Glob(filepath.Join(filepath.Dir(f.Path), ".kyuu-decoy.*"))
		if err != nil {
			t.Fatal(err)
		}
		left = append(left, matches...)
	}
	return left
}

func TestShellScriptsDeployAndRollBackRepeatedly(t *testing.T) {
	for _, shell := range posixShells(t) {
		t.Run(filepath.Base(strings.Join(shell, " ")), func(t *testing.T) {
			root := t.TempDir()
			work := t.TempDir()
			files := shellTestFiles(t, root)
			writeShellScripts(t, work, files)
			r := shellRun{t: t, shell: shell, work: work}
			for _, name := range []string{"deploy.sh", "rollback.sh"} {
				if out, err := exec.Command(shell[0], append(append([]string(nil), shell[1:]...), "-n", filepath.Join(work, name))...).CombinedOutput(); err != nil {
					t.Fatalf("%s -n %s: %v\n%s", shell[0], name, err, out)
				}
			}
			checkDecoys := func(step string) {
				t.Helper()
				for _, f := range files {
					got, ok := fileOrAbsent(t, f.Path)
					if !ok || got != deployedContent(f) {
						t.Fatalf("%s: %s is not its decoy (exists %v)", step, f.Path, ok)
					}
					info, err := os.Stat(f.Path)
					if err != nil {
						t.Fatal(err)
					}
					if want := map[string]os.FileMode{"0600": 0o600, "0640": 0o640}[f.Mode]; info.Mode().Perm() != want {
						t.Fatalf("%s: %s has mode %v, want %v", step, f.Path, info.Mode().Perm(), want)
					}
				}
				if left := leftoverTemps(t, files); len(left) > 0 {
					t.Fatalf("%s left temporary files: %v", step, left)
				}
			}

			// A host without the files: deploying twice places each decoy once and backs nothing up;
			// rolling back twice removes them.
			r.mustRun("deploy.sh")
			r.mustRun("deploy.sh")
			checkDecoys("second deploy")
			for _, f := range files {
				if _, ok := fileOrAbsent(t, f.Path+".kyuu.bak"); ok {
					t.Fatalf("deploy backed up %s, which did not exist before", f.Path)
				}
			}
			r.mustRun("rollback.sh")
			r.mustRun("rollback.sh")
			for _, f := range files {
				for _, p := range []string{f.Path, f.Path + ".kyuu.bak"} {
					if _, ok := fileOrAbsent(t, p); ok {
						t.Fatalf("rollback left %s", p)
					}
				}
			}

			// A file at a decoy path is kept as .kyuu.bak once; rolling back twice puts it back and keeps it.
			const original = "APP_ENV=staging\nLEGACY_MARKER=keep\n"
			if err := os.WriteFile(files[0].Path, []byte(original), 0o640); err != nil {
				t.Fatal(err)
			}
			r.mustRun("deploy.sh")
			r.mustRun("deploy.sh")
			checkDecoys("deploy over an existing file")
			if got, _ := fileOrAbsent(t, files[0].Path+".kyuu.bak"); got != original {
				t.Fatalf("backup of %s holds %q", files[0].Path, got)
			}
			r.mustRun("rollback.sh")
			r.mustRun("rollback.sh")
			if got, _ := fileOrAbsent(t, files[0].Path); got != original {
				t.Fatalf("rollback restored %q", got)
			}
			for _, p := range []string{files[0].Path + ".kyuu.bak", files[1].Path} {
				if _, ok := fileOrAbsent(t, p); ok {
					t.Fatalf("rollback left %s", p)
				}
			}

			// A decoy someone changed has no backup to restore and is no decoy, so rollback leaves it.
			r.mustRun("deploy.sh")
			if err := os.WriteFile(files[1].Path, []byte("edited\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			r.mustRun("rollback.sh")
			if got, _ := fileOrAbsent(t, files[1].Path); got != "edited\n" {
				t.Fatalf("rollback removed a file that no longer is the decoy: %q", got)
			}
		})
	}
}

func TestShellDeployStopsBeforeOverwritingABackup(t *testing.T) {
	for _, shell := range posixShells(t) {
		t.Run(filepath.Base(strings.Join(shell, " ")), func(t *testing.T) {
			root := t.TempDir()
			work := t.TempDir()
			files := shellTestFiles(t, root)
			writeShellScripts(t, work, files)
			r := shellRun{t: t, shell: shell, work: work}

			// The first deploy keeps A as the backup; then the decoy is changed to B and the runbook removed.
			const fileA, fileB = "APP_ENV=staging\n", "APP_ENV=changed-after-deploy\n"
			if err := os.MkdirAll(filepath.Dir(files[0].Path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(files[0].Path, []byte(fileA), 0o600); err != nil {
				t.Fatal(err)
			}
			r.mustRun("deploy.sh")
			if err := os.WriteFile(files[0].Path, []byte(fileB), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(files[1].Path); err != nil {
				t.Fatal(err)
			}

			// Deploying again stops, names the file and its backup, and changes nothing.
			out, ok := r.run("deploy.sh")
			want := "kyuu: " + files[0].Path + " is not this decoy and " + files[0].Path + ".kyuu.bak already exists\n"
			if ok || !strings.Contains(out, want) || !strings.Contains(out, "kyuu: nothing was changed\n") {
				t.Fatalf("deploy over a changed decoy with a backup: ok=%v\n%s", ok, out)
			}
			if got, _ := fileOrAbsent(t, files[0].Path); got != fileB {
				t.Fatalf("deploy replaced the changed file: %q", got)
			}
			if got, _ := fileOrAbsent(t, files[0].Path+".kyuu.bak"); got != fileA {
				t.Fatalf("deploy replaced the backup: %q", got)
			}
			if _, ok := fileOrAbsent(t, files[1].Path); ok {
				t.Fatal("deploy placed the runbook after finding the conflict")
			}
			if left := leftoverTemps(t, files); len(left) > 0 {
				t.Fatalf("deploy left temporary files: %v", left)
			}

			// A directory at a decoy path stops the deploy too.
			if err := os.Remove(files[0].Path + ".kyuu.bak"); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(files[0].Path); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(files[1].Path, 0o700); err != nil {
				t.Fatal(err)
			}
			out, ok = r.run("deploy.sh")
			if ok || !strings.Contains(out, "kyuu: "+files[1].Path+" is a directory\n") {
				t.Fatalf("deploy over a directory: ok=%v\n%s", ok, out)
			}
			if _, ok := fileOrAbsent(t, files[0].Path); ok {
				t.Fatal("deploy placed a decoy after finding a directory at a decoy path")
			}
		})
	}
}

// stubCommand writes an executable sh script named name into dir.
func stubCommand(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestShellDeployGivesDecoysTheDirectoryOwner(t *testing.T) {
	root := t.TempDir()
	work := t.TempDir()
	files := shellTestFiles(t, root)
	writeShellScripts(t, work, files)

	// Without stubs each decoy gets the owner of its directory, which here is the test user.
	r := shellRun{t: t, shell: []string{"sh"}, work: work}
	if out := r.mustRun("deploy.sh"); strings.Contains(out, "could not give") {
		t.Fatalf("deploy could not set owners:\n%s", out)
	}
	for _, f := range files {
		fi, err := os.Stat(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		di, err := os.Stat(filepath.Dir(f.Path))
		if err != nil {
			t.Fatal(err)
		}
		fs, ds := fi.Sys().(*syscall.Stat_t), di.Sys().(*syscall.Stat_t)
		if fs.Uid != ds.Uid || fs.Gid != ds.Gid {
			t.Fatalf("%s is owned by %d:%d, its directory by %d:%d", f.Path, fs.Uid, fs.Gid, ds.Uid, ds.Gid)
		}
	}
	r.mustRun("rollback.sh")

	// Another owner that chown may not give (not root): the deploy says so and goes on. chown runs
	// inside a private directory beside the decoy, never on a path another account can change.
	stubs := t.TempDir()
	chownLog := filepath.Join(work, "chown.log")
	stubCommand(t, stubs, "chown", `printf '%s|%s|%s\n' "$(pwd -P)" "$(ls -ldn . | cut -c1-10)" "$*" >> '`+chownLog+`'; exit 1`+"\n")
	stubCommand(t, stubs, "stat", "echo 4242:4343\n")
	r.env = []string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")}
	out := r.mustRun("deploy.sh")
	log, _ := fileOrAbsent(t, chownLog)
	calls := strings.Split(strings.TrimSpace(log), "\n")
	if len(calls) != len(files) {
		t.Fatalf("chown calls:\n%s", log)
	}
	for i, f := range files {
		dir, err := filepath.EvalSymlinks(filepath.Dir(f.Path))
		if err != nil {
			t.Fatal(err)
		}
		call := strings.SplitN(calls[i], "|", 3)
		if len(call) != 3 || filepath.Dir(call[0]) != dir || !strings.HasPrefix(filepath.Base(call[0]), ".kyuu-decoy.") ||
			call[1] != "drwx------" || call[2] != "-h 4242:4343 ./"+filepath.Base(f.Path) {
			t.Fatalf("chown call for %s: %s", f.Path, calls[i])
		}
		if !strings.Contains(out, "kyuu: could not give "+f.Path+" the owner of "+filepath.Dir(f.Path)+"\n") {
			t.Fatalf("deploy output:\n%s", out)
		}
		if got, _ := fileOrAbsent(t, f.Path); got != deployedContent(f) {
			t.Fatalf("%s is not its decoy", f.Path)
		}
	}
	if left := leftoverTemps(t, files); len(left) > 0 {
		t.Fatalf("deploy left temporary directories: %v", left)
	}
	r.mustRun("rollback.sh")

	// An owner that is not uid:gid is never passed on.
	for _, bad := range []string{"0:0;touch injected", "$(touch injected)", "1:2:3", ":0", "0:", "root:root", ""} {
		if err := os.Remove(chownLog); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		stubCommand(t, stubs, "stat", "printf '%s\\n' '"+strings.ReplaceAll(bad, "'", `'\''`)+"'\n")
		out := r.mustRun("deploy.sh")
		if log, ok := fileOrAbsent(t, chownLog); ok {
			t.Fatalf("owner %q reached chown: %s", bad, log)
		}
		if !strings.Contains(out, "kyuu: could not give "+files[0].Path+" the owner of ") {
			t.Fatalf("owner %q: %s", bad, out)
		}
		for _, dir := range []string{work, filepath.Dir(files[0].Path), filepath.Dir(files[1].Path)} {
			if _, ok := fileOrAbsent(t, filepath.Join(dir, "injected")); ok {
				t.Fatalf("owner %q ran a command", bad)
			}
		}
		r.mustRun("rollback.sh")
	}
}

// stubMvWithoutLinkOptions puts an mv in dir that has neither -T nor -h, like an mv that can only follow
// a link at its destination.
func stubMvWithoutLinkOptions(t *testing.T, dir string) {
	t.Helper()
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	stubCommand(t, dir, "mv", `for a in "$@"; do
	case $a in -T | -h) echo "mv: invalid option $a" >&2; exit 1 ;; esac
done
exec '`+mv+`' "$@"
`)
}

func TestShellScriptsLeaveLinksAlone(t *testing.T) {
	for _, shell := range posixShells(t) {
		for _, plainMv := range []bool{false, true} {
			name := filepath.Base(strings.Join(shell, " "))
			if plainMv {
				name += "-plain-mv"
			}
			t.Run(name, func(t *testing.T) {
				root := t.TempDir()
				work := t.TempDir()
				files := shellTestFiles(t, root)
				writeShellScripts(t, work, files)
				r := shellRun{t: t, shell: shell, work: work}
				if plainMv {
					stubs := t.TempDir()
					stubMvWithoutLinkOptions(t, stubs)
					r.env = []string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")}
				}

				// Links another account left at the decoy paths: one to a file, one to a directory.
				outside := t.TempDir()
				target := filepath.Join(outside, "target.txt")
				if err := os.WriteFile(target, []byte("keep\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				targetDir := filepath.Join(outside, "dir")
				if err := os.Mkdir(targetDir, 0o755); err != nil {
					t.Fatal(err)
				}
				links := map[string]string{files[0].Path: target, files[1].Path: targetDir}
				for p, to := range links {
					if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(to, p); err != nil {
						t.Fatal(err)
					}
				}
				outsideUnchanged := func(step string) {
					t.Helper()
					info, err := os.Stat(target)
					if err != nil {
						t.Fatal(err)
					}
					if got, _ := fileOrAbsent(t, target); got != "keep\n" || info.Mode().Perm() != 0o644 {
						t.Fatalf("%s changed %s: %q %v", step, target, got, info.Mode().Perm())
					}
					if entries, err := os.ReadDir(targetDir); err != nil || len(entries) != 0 {
						t.Fatalf("%s put something in %s: %v %v", step, targetDir, entries, err)
					}
				}
				isLink := func(p, to string) bool {
					got, err := os.Readlink(p)
					return err == nil && got == to
				}

				// Deploy keeps each link as the backup and places the decoy beside it, writing nothing through it.
				r.mustRun("deploy.sh")
				outsideUnchanged("deploy")
				for p, to := range links {
					if !isLink(p+".kyuu.bak", to) {
						t.Fatalf("backup of %s is not the link", p)
					}
				}
				for _, f := range files {
					info, err := os.Lstat(f.Path)
					if err != nil || !info.Mode().IsRegular() {
						t.Fatalf("decoy at %s: %v %v", f.Path, info, err)
					}
				}

				// Rollback puts the links back.
				r.mustRun("rollback.sh")
				outsideUnchanged("rollback")
				for p, to := range links {
					if !isLink(p, to) {
						t.Fatalf("rollback did not put the link back at %s", p)
					}
					if _, ok := fileOrAbsent(t, p+".kyuu.bak"); ok {
						t.Fatalf("rollback left %s.kyuu.bak", p)
					}
				}

				// A link to a directory put where a decoy was is left alone, with the backup.
				r.mustRun("deploy.sh")
				if err := os.Remove(files[1].Path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(targetDir, files[1].Path); err != nil {
					t.Fatal(err)
				}
				out := r.mustRun("rollback.sh")
				if !strings.Contains(out, "kyuu: "+files[1].Path+" is a directory or link; "+files[1].Path+".kyuu.bak was left in place\n") {
					t.Fatalf("rollback output:\n%s", out)
				}
				outsideUnchanged("rollback over a link")
				if !isLink(files[1].Path, targetDir) || !isLink(files[1].Path+".kyuu.bak", targetDir) {
					t.Fatalf("rollback changed the link at %s or its backup", files[1].Path)
				}
				if !isLink(files[0].Path, target) {
					t.Fatalf("rollback did not put the link back at %s", files[0].Path)
				}
			})
		}
	}
}

func TestShellScriptsHandleANameStartingWithADash(t *testing.T) {
	root := t.TempDir()
	work := t.TempDir()
	bundle, err := PlanBundle(context.Background(), PlanOptions{
		Specs: []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, TargetID: "web-a", Host: "web-a", Location: filepath.Join(root, "srv", "app", "-r.env")},
		},
		CallbackURL: "https://canary.example.com",
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	f := bundle.Files[0]
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Path, []byte("APP_ENV=staging\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeShellScripts(t, work, bundle.Files)
	r := shellRun{t: t, shell: []string{"sh"}, work: work}
	r.mustRun("deploy.sh")
	if got, _ := fileOrAbsent(t, f.Path); got != deployedContent(f) {
		t.Fatalf("%s is not its decoy", f.Path)
	}
	r.mustRun("rollback.sh")
	if got, _ := fileOrAbsent(t, f.Path); got != "APP_ENV=staging\n" {
		t.Fatalf("rollback restored %q", got)
	}
}

func TestShellDeployWithoutLinkSafeMvKeepsTheOwner(t *testing.T) {
	mktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for name, stub := range map[string]func(dir string){
		"mv without -T or -h": func(dir string) { stubMvWithoutLinkOptions(t, dir) },
		// Without a temporary directory there is no telling what mv does with a link.
		"no temporary directory": func(dir string) {
			stubCommand(t, dir, "mktemp", `[ "$*" = -d ] && exit 1
exec '`+mktemp+`' "$@"
`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			work := t.TempDir()
			files := shellTestFiles(t, root)
			writeShellScripts(t, work, files)
			stubs := t.TempDir()
			stub(stubs)
			chownLog := filepath.Join(work, "chown.log")
			stubCommand(t, stubs, "chown", `printf '%s\n' "$*" >> '`+chownLog+`'`+"\n")
			r := shellRun{t: t, shell: []string{"sh"}, work: work,
				env: []string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")}}

			out := r.mustRun("deploy.sh")
			if log, ok := fileOrAbsent(t, chownLog); ok {
				t.Fatalf("chown ran without a link-safe mv: %s", log)
			}
			for _, f := range files {
				if !strings.Contains(out, "kyuu: could not give "+f.Path+" the owner of "+filepath.Dir(f.Path)+"\n") {
					t.Fatalf("deploy output:\n%s", out)
				}
				if got, _ := fileOrAbsent(t, f.Path); got != deployedContent(f) {
					t.Fatalf("%s is not its decoy", f.Path)
				}
			}
			r.mustRun("rollback.sh")
			for _, f := range files {
				if _, ok := fileOrAbsent(t, f.Path); ok {
					t.Fatalf("rollback left %s", f.Path)
				}
			}
		})
	}
}

func TestShellDeployStopsWhenItsDirectoryChanges(t *testing.T) {
	mktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Fatal(err)
	}
	for name, prepare := range map[string]string{
		"open to others": "mkdir .kyuu-decoy.swapped && chmod 755 .kyuu-decoy.swapped",
		"not empty":      "mkdir .kyuu-decoy.swapped && : > .kyuu-decoy.swapped/x",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			work := t.TempDir()
			files := shellTestFiles(t, root)
			writeShellScripts(t, work, files)
			// mktemp hands the deploy a directory someone else could have put there.
			stubs := t.TempDir()
			stubCommand(t, stubs, "mktemp", `case "$*" in
*kyuu-decoy*) `+prepare+` && echo ./.kyuu-decoy.swapped ;;
*) exec '`+mktemp+`' "$@" ;;
esac
`)
			r := shellRun{t: t, shell: []string{"sh"}, work: work,
				env: []string{"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")}}
			out, ok := r.run("deploy.sh")
			if ok || !strings.Contains(out, "kyuu: the directory made for "+files[0].Path+" was changed; stopped\n") {
				t.Fatalf("deploy with a changed directory: ok=%v\n%s", ok, out)
			}
			for _, f := range files {
				if _, ok := fileOrAbsent(t, f.Path); ok {
					t.Fatalf("deploy placed %s", f.Path)
				}
			}
			if _, ok := fileOrAbsent(t, filepath.Join(filepath.Dir(files[0].Path), ".kyuu-decoy.swapped", filepath.Base(files[0].Path))); ok {
				t.Fatal("deploy wrote into the changed directory")
			}
		})
	}
}
