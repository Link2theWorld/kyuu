package remediation_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func testKeyLine(t *testing.T, comment string) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " " + comment
	return line, ssh.FingerprintSHA256(sp)
}

// TestOrphanKeyRemovalMatchesFingerprintNotComment runs the generated command against a real file:
// only the orphan key goes, even when other comments are regex metacharacters or reuse the orphan's comment.
func TestOrphanKeyRemovalMatchesFingerprintNotComment(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not available")
	}
	opLine, _ := testKeyLine(t, "ex-contractor@laptop")
	orphanLine, orphanFP := testKeyLine(t, "ex-contractor@laptop")
	wildLine, _ := testKeyLine(t, ".*")
	content := strings.Join([]string{
		"# operator keys",
		`command="/usr/bin/true",no-pty ` + opLine,
		orphanLine,
		wildLine,
		"",
	}, "\n")
	path := filepath.Join(t.TempDir(), "authorized_keys")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	f := core.Finding{
		RuleID:   "identity.orphan_ssh_key",
		Asset:    core.Asset{Type: "user", Name: "deploy", Host: "vps-01", Location: path},
		Evidence: map[string]any{"username": "deploy", "comment": "ex-contractor@laptop", "key_fingerprint": orphanFP, "authorized_keys_path": path},
	}
	out := remediation.AttachRemediations(nil, []core.Finding{f}, nil)
	if codes := noteCodes(out[0].Remediation); codes != "own_key,own_key_named" {
		t.Errorf("before = %s, want the check whether it is the key of the reader", codes)
	}
	cmds := out[0].Remediation.Commands
	if len(cmds) < 2 || strings.Contains(strings.Join(cmds, "\n"), "sed -i") {
		t.Fatalf("unexpected commands: %q", cmds)
	}
	for _, c := range cmds[:2] {
		run := exec.Command("sh", "-c", strings.TrimPrefix(c, "sudo "))
		if b, err := run.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, b)
		}
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), orphanLine) {
		t.Fatalf("orphan key still present:\n%s", got)
	}
	for _, keep := range []string{"# operator keys", opLine, wildLine} {
		if !strings.Contains(string(got), keep) {
			t.Fatalf("removed a line it should keep (%q):\n%s", keep, got)
		}
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", info.Mode().Perm())
	}
	if bak, err := os.ReadFile(path + ".bak"); err != nil || string(bak) != content {
		t.Fatalf("backup missing or altered: %v", err)
	}
}
