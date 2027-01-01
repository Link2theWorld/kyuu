package target_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/shtest"
)

// kyuu-target-init.sh runs as root, and the list says what it writes and deletes.
func TestOnboardingPlacesOnlyItsOwnFiles(t *testing.T) {
	raw, err := os.ReadFile("../../scripts/kyuu-target-init.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, part, begins := strings.Cut(string(raw), "\nplace_files() {")
	part, _, ends := strings.Cut(part, "\necho \"KYUU target onboarding complete")
	if !begins || !ends || strings.Count(part, "/etc/default") != 2 || !strings.HasSuffix(string(raw), "\nexit \"$pf_status\"\n") {
		t.Fatal("the script places files another way")
	}
	sum := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
	const decoy = "# Off-site copy\nREMOTE_USER=\"sync-1234567\"\nX=\"$(id)`id`\\n\"\n.\ntake /etc/passwd x\n"
	eachShell(t, func(t *testing.T, shell string) {
		root := t.TempDir()
		dir := filepath.Join(root, "default")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		script := "set -eu\numask 077\nFILE_LIST=$(cat \"$1\"; echo .)\nplace_files() {" + strings.NewReplacer("/etc/default", dir, "/etc/conf.d", root+"/conf.d").Replace(part) + "\nexit \"$pf_status\"\n"
		run := func(list string) int {
			t.Helper()
			file := filepath.Join(root, "list")
			if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := shtest.Command(t.Context(), t, shell, script)
			cmd.Args = append(cmd.Args, file)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if strings.Contains(string(out), "sync-1234567") {
				t.Errorf("the script says what is in the file: %s", out)
			}
			return cmd.ProcessState.ExitCode()
		}
		at := func(name string) string { return filepath.Join(dir, name) }
		write := func(name, text string) {
			t.Helper()
			if err := os.WriteFile(at(name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		is := func(name, want string) {
			t.Helper()
			if got, err := os.ReadFile(at(name)); err != nil || string(got) != want {
				t.Errorf("%s holds %q, %v", name, got, err)
			}
		}

		put := "KYUU-FILES/1\nput " + at("restic-mirror") + " 1759300000\n" + decoy
		for range 2 { // the second time after a connection that broke before the script could say so
			if code := run(put); code != 0 {
				t.Fatalf("exit %d", code)
			}
			is("restic-mirror", decoy)
		}
		if info, err := os.Stat(at("restic-mirror")); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("mode %v, %v", info.Mode(), err)
		}

		write("grub", "theirs\n")
		write("changed", "mine, and theirs\n")
		if err := os.Symlink(at("nowhere"), at("a-link")); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"grub", "a-link"} {
			if code := run("KYUU-FILES/1\nput " + at(name) + " 1759300000\n" + decoy); code != 5 {
				t.Errorf("%s: exit %d", name, code)
			}
		}
		// The page tells of a file that stays, unless KYUU never knew that it was there. The rest goes on in any case.
		if code := run("KYUU-FILES/1\ntake " + at("gone") + " " + sum("") + "\ndrop " + at("changed") + " " + sum("mine\n") + "\n"); code != 0 {
			t.Errorf("exit %d", code)
		}
		if code := run("KYUU-FILES/1\ntake " + at("changed") + " " + sum("mine\n") + "\ntake " + at("restic-mirror") + " " + sum(decoy) + "\nput " + at("nightly-copy") + " 1759300000\n" + decoy); code != 6 {
			t.Errorf("exit %d", code)
		}
		is("grub", "theirs\n")
		is("changed", "mine, and theirs\n")
		is("nightly-copy", decoy)
		for _, name := range []string{"nowhere", "restic-mirror"} {
			if _, err := os.Lstat(at(name)); err == nil {
				t.Errorf("%s is there", name)
			}
		}

		// The disk is full. Nothing of the file may stay, or the next run would take it for that of somebody else.
		list, whole := "KYUU-FILES/1\nput "+at("offsite-sync")+" 1759300000\n"+decoy, script
		script = "sed() { command sed \"$@\"; return 4; }\n" + whole
		if code := run(list); code != 3 {
			t.Errorf("exit %d on a full disk", code)
		}
		if _, err := os.Lstat(at("offsite-sync")); err == nil {
			t.Error("a part of the file stays")
		}
		if script = whole; run(list) != 0 {
			t.Error("the next run does not place the file")
		}

		victim := filepath.Join(root, "victim")
		if err := os.WriteFile(victim, []byte("theirs\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, list := range []string{
			"take " + victim + " " + sum("theirs\n") + "\n",
			"KYUU-FILES/1\ntake " + victim + " " + sum("theirs\n") + "\n",
			"KYUU-FILES/1\ntake " + dir + "/../victim " + sum("theirs\n") + "\n",
			"KYUU-FILES/1\nput " + dir + "/sub/name 1759300000\n" + decoy,
			"KYUU-FILES/1\nput " + dir + "/.. 1759300000\n" + decoy,
			"KYUU-FILES/1\nput " + dir + "/a-name -r\n" + decoy,
			"KYUU-FILES/1\nrun " + dir + "/a-name 1\n",
		} {
			if code := run(list); code != 4 {
				t.Errorf("exit %d for %q", code, list)
			}
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "theirs\n" {
			t.Errorf("the file outside: %q, %v", got, err)
		}
	})
}
