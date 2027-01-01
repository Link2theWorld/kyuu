//go:build fixlab

package fixlab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestOnboarding answers the questions of kyuu init with the address of a server, and types the commands that it
// prints. The first audit then reads all of the server. When the server stops answering, every command says so and fails.
func TestOnboarding(t *testing.T) {
	for _, sys := range Systems {
		t.Run(sys.ID, func(t *testing.T) {
			l := openLab(t)
			t.Parallel()
			_, release := lockOneOf("target", targetsAtOnce())
			t.Cleanup(release)
			h := l.boot(t, sys, setup{})

			laptop := h.laptopTerminal()
			laptop.answers = map[*regexp.Regexp]string{
				regexp.MustCompile(`Target SSH host [^\n]*: `): h.v4,
				regexp.MustCompile(`(KYUU account|SSH private key|GitHub username|ntfy topic|Discord webhook|Language of messages|LLM API key|Ollama base|External view mode)[^\n]*: `): "",
			}
			// The lab has no internet, so nobody has read the advisories.
			read := func(out string) bool {
				rest := slices.DeleteFunc(strings.Split(out, "\n"), func(l string) bool { return strings.Contains(l, "run kyuu intel sync --inventory") })
				return !regexp.MustCompile(`Source failed|Not read|Not checked\s+- `).MatchString(strings.Join(rest, "\n"))
			}
			run := func(command string) string {
				t.Helper()
				out, status := laptop.typeCommand(command)
				if status != "0" {
					t.Fatalf("exit status %s of\n%s\n%s", status, command, out)
				}
				return out
			}
			run(fmt.Sprintf(`cd /lab/%s && eval "$(ssh-agent)" && ssh-add -q /lab/ops`, h.work))
			_, next, _ := strings.Cut(run("/lab/kyuu init --known-hosts known_hosts"), "Next steps")
			var commands []string
			for line := range strings.Lines(next) {
				if command, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "      "); ok {
					commands = append(commands, command)
				}
			}
			if len(commands) != 6 {
				t.Fatalf("kyuu init prints %d commands:\n%s", len(commands), next)
			}

			// "Replace root if you log in there as another user", and "As another user, put sudo before sh".
			asAdmin := strings.NewReplacer("root@", adminUser+"@", `"sh kyuu-target-init.sh`, `"sudo sh kyuu-target-init.sh`)
			fingerprint := regexp.MustCompile(`SHA256:\S+`)
			var recorded, own []string
			for i, command := range commands {
				command = asAdmin.Replace(command)
				t.Logf("%d. %s", i+1, command)
				switch i {
				case 3:
					recorded = fingerprint.FindAllString(run(command), -1)
				case 4:
					out, _ := h.terminal().typeCommand(command)
					own = fingerprint.FindAllString(out, -1)
				default:
					if out := run(command); i == 5 && (!read(out) || !strings.Contains(out, "KYUU · 1 host")) {
						t.Errorf("the first audit:\n%s", out)
					}
				}
			}
			if len(recorded) == 0 {
				t.Error("no fingerprints were recorded")
			}
			for _, f := range recorded {
				if !strings.Contains(strings.Join(own, " "), f) {
					t.Errorf("the server has no host key %s, only %q", f, own)
				}
			}

			defend := "/lab/kyuu defend " + h.v4
			if out := run(defend); !read(out) || !strings.Contains(out, "l1_ephemeral_ssh") {
				t.Errorf("%s:\n%s", defend, out)
			}

			h.hangUp()
			h.root("systemctl stop ssh.socket ssh.service sshd.service 2>/dev/null || true; pkill sshd || true")
			for _, c := range [][2]string{{commands[5], "Source failed"}, {"/lab/kyuu show", "Source failed"}, {defend, "Not checked"}} {
				if out, status := laptop.typeCommand(c[0]); status == "0" || !strings.Contains(out, c[1]) {
					t.Errorf("%s: a server that does not answer, status %s:\n%s", c[0], status, out)
				}
			}
		})
	}
}
