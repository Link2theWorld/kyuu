package containment

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keyFile writes an authorized_keys file that others may read, as useradd and cloud images do.
func keyFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func content(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sshd judges the owner, the mode and the SELinux label of the file. All of them stay when the file itself stays.
func TestKeyQuarantineKeepsTheFile(t *testing.T) {
	owner, _, _ := makeSSHKeyFixture("owner", "owner@laptop")
	implant, fp, _ := makeSSHKeyFixture("implant", "x")
	later, _, _ := makeSSHKeyFixture("later", "later@laptop")
	path := keyFile(t, "# keys", `no-pty,command="echo hi" `+owner, implant, "")
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	same := func(when string) {
		t.Helper()
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
			t.Errorf("%s the file is another one: %v %v", when, after, err)
		}
		if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 2 {
			t.Errorf("%s files are left behind: %v", when, left)
		}
	}

	if _, n, err := quarantineAuthorizedKeyFile(path, fp); err != nil || n != 1 {
		t.Fatalf("quarantine: %d %v", n, err)
	}
	same("after the quarantine")
	if got := content(t, path); !strings.Contains(got, "\n"+`no-pty,command="echo hi" `+owner+"\n") || strings.Contains(got, "\n"+implant) {
		t.Errorf("after the quarantine:\n%s", got)
	}
	if err := os.WriteFile(path, []byte(content(t, path)+later+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := restoreAuthorizedKeyFile(path, fp); err != nil {
		t.Fatal(err)
	}
	same("after the undo")
	want := "# keys\n" + `no-pty,command="echo hi" ` + owner + "\n" + implant + "\n" + later + "\n"
	if got := content(t, path); got != want {
		t.Errorf("after the undo:\n%s\nwant:\n%s", got, want)
	}
	if _, _, err := quarantineAuthorizedKeyFile(link, fp); err == nil || content(t, path) != want {
		t.Errorf("followed a link of the account: %v", err)
	}
}

func TestKeyQuarantineLeavesTheLastKey(t *testing.T) {
	line, fp, _ := makeSSHKeyFixture("only", "owner@laptop")
	path := keyFile(t, "# ssh-ed25519 AAAA an old one", line, "")
	before := content(t, path)
	if _, _, err := quarantineAuthorizedKeyFile(path, fp); !errors.Is(err, errLeftToPerson) || content(t, path) != before {
		t.Errorf("err %v, file:\n%s", err, content(t, path))
	}
}

func TestScriptsQuarantineOneKey(t *testing.T) {
	owner, _, _ := makeSSHKeyFixture("owner", "owner@laptop")
	implant, fp, _ := makeSSHKeyFixture("implant", "x")
	setup := func(t *testing.T, lines ...string) (*accountServer, string, []ActionSpec) {
		s := newAccountServer(t)
		s.write("home/deploy/.ssh/authorized_keys", strings.Join(lines, "\n")+"\n", 0o644)
		path := filepath.Join(s.dir, "home/deploy/.ssh/authorized_keys")
		return s, path, []ActionSpec{AccountQuarantineSpec{
			Username: "deploy", Operation: AccountOpQuarantineSSHKey, SSHKeyFingerprint: fp, AuthorizedKeysPath: path,
		}}
	}
	alone := func(t *testing.T, path string) {
		t.Helper()
		if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 1 {
			t.Errorf("files are left behind: %v", left)
		}
	}

	t.Run("and put it back", func(t *testing.T) {
		s, path, spec := setup(t, "# keys", owner, implant)
		before, _ := os.Stat(path)
		out, status := s.run("contain.sh", spec)
		after, _ := os.Stat(path)
		if status != 0 || !os.SameFile(before, after) || after.Mode() != before.Mode() {
			t.Errorf("status %d, the file is another one: %v\n%s", status, after, out)
		}
		if got := content(t, path); !strings.Contains(got, "\n"+owner+"\n") || strings.Contains(got, "\n"+implant) {
			t.Errorf("after contain.sh:\n%s", got)
		}
		later, _, _ := makeSSHKeyFixture("later", "later@laptop")
		s.write("home/deploy/.ssh/authorized_keys", content(t, path)+later+"\n", 0o644)
		out, status = s.run("rollback.sh", spec)
		if want := strings.Join([]string{"# keys", owner, implant, later, ""}, "\n"); status != 0 || content(t, path) != want {
			t.Errorf("status %d, after rollback.sh:\n%s\nwant:\n%s\n%s", status, content(t, path), want, out)
		}
		if after, _ = os.Stat(path); !os.SameFile(before, after) {
			t.Error("rollback.sh put another file there")
		}
		alone(t, path)
	})
	t.Run("last way in", func(t *testing.T) {
		s, path, spec := setup(t, implant)
		s.write("group", "sudo:x:27:deploy\n", 0o600)
		before := content(t, path)
		if out, status := s.run("contain.sh", spec); status != 1 || content(t, path) != before || !strings.Contains(out, "no other key") {
			t.Errorf("status %d, says:\n%s\nfile:\n%s", status, out, content(t, path))
		}
	})
	t.Run("disk full", func(t *testing.T) {
		s, path, spec := setup(t, owner, implant)
		before := content(t, path)
		// The first write stops halfway, as on a full disk.
		s.write("bin/dd", `#!/bin/sh
[ -e "$SERVER/full" ] && exec /bin/dd "$@"
: > "$SERVER/full"
/bin/dd "$@" bs=1 count=100
exit 1
`, 0o700)
		if out, status := s.run("contain.sh", spec); status != 1 || content(t, path) != before {
			t.Errorf("status %d, says:\n%s\nfile:\n%s", status, out, content(t, path))
		}
	})
}
