package collectors

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/scripts"
)

// A file in sshd_config.d overrides the settings of sshd_config that come after Include, and no others.
func TestSSHDDropInsOverrideWhatComesLater(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	_, body, _ := strings.Cut(scripts.ReadonlyCollect, "\nemit_sshd() {\n")
	body, _, ok := strings.Cut(body, "\n}\n")
	if !ok {
		t.Fatal("no emit_sshd in the collector")
	}
	const include = "Include /etc/ssh/sshd_config.d/*.conf\n"
	for config, want := range map[string]bool{
		include + "PasswordAuthentication yes\n":                          true,
		"#PasswordAuthentication yes\nPermitRootLogin no\n" + include:     true,
		"PasswordAuthentication no\n" + include:                           false,
		"  challengeresponseauthentication yes\n" + include:               false,
		"PermitRootLogin no\nMatch User web\n\tPasswordAuthentication no": false,
	} {
		file := filepath.Join(t.TempDir(), "sshd_config")
		if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		script := "sshd() { :; }\nemit_command() { echo 'challengeresponseauthentication no'; }\nemit_sshd() {\n" +
			strings.ReplaceAll(body, "/etc/ssh/sshd_config", file) + "\n}\nemit_sshd\n"
		out, err := exec.Command("sh", "-c", script).Output()
		if err != nil {
			t.Fatal(err)
		}
		s := parseSSHD(string(out))
		if s == nil || s.IncludeDir != want || s.data()["challenge_response"] != true {
			t.Errorf("%q: %+v, want include_dir %t\n%s", config, s, want, out)
		}
	}
}
