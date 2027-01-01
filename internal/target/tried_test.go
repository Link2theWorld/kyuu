package target_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/shtest"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/scripts"
)

// readJournal runs the real script with a journal that holds lines. The login of the script itself came from port 40022.
func readJournal(t *testing.T, shell string, since time.Time, oldest time.Time, lines ...string) (target.TriedLogins, error) {
	t.Helper()
	bin := t.TempDir()
	for name, text := range map[string]string{
		"journal": strings.Join(lines, "\n") + "\n",
		"oldest":  fmt.Sprintf("%d.000001 web kernel: Linux\n", oldest.Unix()),
		"timeout": "#!/bin/sh\nshift\nexec \"$@\"\n",
		"journalctl": `#!/bin/sh
case "$*" in
    *"_UID=0 _COMM=sshd _COMM=sshd-session"*) cat "` + bin + `/journal" ;;
    *MESSAGE_ID=*) ;;
    *_SYSTEMD_UNIT=*) grep sshd "` + bin + `/journal" ;;
    *_UID=0*) cat "` + bin + `/oldest" ;;
    *) echo "1.000001 web eve: a file of her own" ;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const path = `PATH="/usr/local/sbin:`
	if strings.Count(scripts.Look, path) != 1 {
		t.Fatal("the script sets PATH another way")
	}
	script := strings.Replace(scripts.Look, path, `PATH="`+bin+`:/usr/local/sbin:`, 1)
	col := target.NewEphemeralSSHCollector(nil)
	col.Runner = target.SSHRunnerFunc(func(ctx context.Context, req target.SSHExecRequest) (target.SSHExecResult, error) {
		cmd := shtest.Command(ctx, t, shell, script)
		cmd.Args = append(cmd.Args, strings.Fields(req.Command)[1:]...)
		cmd.Env = append(os.Environ(), "SUDO_USER=kyuu-ro", "KYUU_LOOK_PLAIN=1", "SSH_CONNECTION=192.0.2.50 40022 192.0.2.1 22")
		out, err := cmd.Output()
		return target.SSHExecResult{Stdout: string(out)}, err
	})
	return col.Tried(context.Background(), core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "192.0.2.1"}, since)
}

// Whoever logs in chooses the name in the log. None can name another address, hide the name of somebody else, or make the
// server send more than names of the one shape.
func TestTriedReadsNamesThatStrangersChose(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	line := func(ago time.Duration, text string) string {
		return fmt.Sprintf("%d.123456 web sshd[812]: %s", now.Add(-ago).Unix(), text)
	}
	own := line(0, "Accepted publickey for kyuu-ro from 192.0.2.50 port 40022 ssh2: ED25519 SHA256:x")
	eachShell(t, func(t *testing.T, shell string) {
		lines := []string{own,
			line(time.Minute, "Invalid user restic-4817301 from 203.0.113.9 port 51000"),
			line(2*time.Minute, "Invalid user restic-4817301 from 6.6.6.6 port 1 from 203.0.113.9 port 51001"),
			line(2*time.Minute, "Invalid user restic-4817301 x from 203.0.113.10 port 51001"),
			line(2*time.Minute, "Invalid user a|b-4817301 from 203.0.113.10 port 51001"),
			line(2*time.Minute, "Invalid user "+strings.Repeat("a", 40)+"4817301 from 203.0.113.10 port 51001"),
			line(2*time.Minute, "Invalid user hunter2 from 203.0.113.10 port 51001"),
			line(2*time.Minute, "Invalid user  from 203.0.113.10 port 51001"),
			line(3*time.Minute, "Invalid user borg-1234567 from fe80::5%eth0 port 51002"),
			line(4*time.Minute, "Invalid user restic-4817301 from 203.0.113.9 port 51003"),
			line(4*time.Minute, "Invalid user restic-4817301 from 2001:db8::9"),
			line(4*time.Minute, "Failed password for invalid user sync-7654321 from 203.0.113.10 port 51001 ssh2"),
		}
		// One address tries more names than KYUU keeps. That pushes out no other.
		for i := range 100 {
			lines = append(lines[:1:1], append([]string{line(time.Second, fmt.Sprintf("Invalid user root-%07d from 203.0.113.66 port 5", i))}, lines[1:]...)...)
		}
		got, err := readJournal(t, shell, now.Add(-time.Hour), now.Add(-2*time.Hour), lines...)
		if err != nil {
			t.Fatal(err)
		}
		if got.Now.Before(now) || got.Now.After(now.Add(time.Minute)) || !got.Cut || len(got.Rows) != 3+64 {
			t.Fatalf("now %v, cut %v, %d rows", got.Now, got.Cut, len(got.Rows))
		}
		seen := fmt.Sprint(got.Rows[:3])
		want := fmt.Sprint([]target.TriedLogin{
			{Name: "restic-4817301", Source: "203.0.113.9", Times: 2, First: now.Add(-4 * time.Minute), Last: now.Add(-time.Minute)},
			{Name: "borg-1234567", Source: "fe80::5", Times: 1, First: now.Add(-3 * time.Minute), Last: now.Add(-3 * time.Minute)},
			{Name: "restic-4817301", Source: "2001:db8::9", Times: 1, First: now.Add(-4 * time.Minute), Last: now.Add(-4 * time.Minute)},
		})
		if seen != want {
			t.Fatalf("got  %s\nwant %s", seen, want)
		}

		// Without its own login in the log the script does not say that nobody came: another one of the account is no proof.
		for name, journal := range map[string][]string{
			"empty":         {},
			"another login": {line(0, "Accepted publickey for kyuu-ro from 192.0.2.50 port 40021 ssh2: ED25519 SHA256:x"), lines[1]},
		} {
			if _, err := readJournal(t, shell, now.Add(-time.Hour), now, journal...); !errors.Is(err, target.ErrNoLoginLog) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if got, err := readJournal(t, shell, now.Add(-time.Hour), now.Add(-2*time.Hour), own); err != nil || got.Cut || got.Self != "192.0.2.50" || len(got.Rows) != 0 {
			t.Errorf("a quiet server: %+v, %v", got, err)
		}
		// Somebody made the server write so much that the login of another one is gone, and the journal does not say so.
		if got, err := readJournal(t, shell, now.Add(-time.Hour), now.Add(-time.Minute), own); err != nil || !got.Cut {
			t.Errorf("the older lines are gone: %+v, %v", got, err)
		}
		if got, err := readJournal(t, shell, now.Add(-20*24*time.Hour), now.Add(-30*24*time.Hour), own); err != nil || !got.Cut {
			t.Errorf("KYUU did not run for longer than the script looks back: %+v, %v", got, err)
		}
		flood := append([]string{own}, slices.Repeat([]string{line(time.Hour/2, "Connection closed by 203.0.113.9 port 51000 [preauth]")}, 5000)...)
		if got, err := readJournal(t, shell, now.Add(-time.Hour), now.Add(-2*time.Hour), flood...); err != nil || !got.Cut {
			t.Errorf("a flood: %+v, %v", got, err)
		}
	})
}

func TestTriedTakesNothingButATime(t *testing.T) {
	for _, arg := range []string{"", "-1", "0x10", "1e9", "17:22", "17 22", "017", "99999999999999999999"} {
		if err := (target.LookRequest{Look: "tried", Arg: arg}).Validate(); err == nil {
			t.Errorf("KYUU asks for %q", arg)
		}
	}
	eachShell(t, func(t *testing.T, shell string) {
		for _, arg := range []string{"", ":", ":22", "17:22:1", "1a", "/etc", "123456789012345678"} {
			cmd := shtest.Command(context.Background(), t, shell, scripts.Look)
			cmd.Args = append(cmd.Args, "tried", arg)
			cmd.Env = append(os.Environ(), "KYUU_LOOK_PLAIN=1")
			if out, err := cmd.Output(); err == nil || len(out) > 0 {
				t.Errorf("the script takes %q: %s", arg, out)
			}
		}
	})
	// A script that is older than this look explains its use.
	col := target.NewEphemeralSSHCollector(nil)
	col.Runner = target.SSHRunnerFunc(func(context.Context, target.SSHExecRequest) (target.SSHExecResult, error) {
		return target.SSHExecResult{Stderr: "Usage: kyuu-look.sh LOOK [ARGUMENT]\n", ExitCode: 2}, errors.New("exit status 2")
	})
	if _, err := col.Tried(context.Background(), core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "192.0.2.1"}, time.Now()); !errors.Is(err, target.ErrLookNotInstalled) {
		t.Errorf("an old script: %v", err)
	}
}
