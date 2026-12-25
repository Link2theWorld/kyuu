//go:build unix

package collectors_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/scripts"
)

// runScript runs commands with the functions of the collector, in every shell that this machine has. proc takes the
// place of /proc.
func runScript(t *testing.T, proc, commands string, check func(t *testing.T, out string)) {
	definitions, _, ok := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	if !ok {
		t.Fatal("the functions are not in the script")
	}
	for _, shell := range []string{"sh", "dash", "bash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		t.Run(shell, func(t *testing.T) {
			out, err := exec.Command(shell, "-c", strings.ReplaceAll(definitions, "/proc/", proc+"/")+"\n"+commands).Output()
			if err != nil {
				t.Fatal(err)
			}
			check(t, string(out))
		})
	}
}

// writeTree writes files below dir. The text of one that starts with "-> " is what a symbolic link points to.
func writeTree(t *testing.T, dir string, files map[string]string) {
	for name, text := range files {
		path := filepath.Join(dir, name)
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		if to, link := strings.CutPrefix(text, "-> "); err == nil && link {
			err = os.Symlink(to, path)
		} else if err == nil {
			err = os.WriteFile(path, []byte(text), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The kernel passes the visitors of a published port on to the container, so only the connections inside it tell who
// they are.
func TestClientsOfContainers(t *testing.T) {
	const head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	const rest = " 00000000:00000000 00:00000000 00000000   999        0 71001 1 0000000000000000 100 0 0 10 0\n"
	proc := t.TempDir()
	writeTree(t, proc, map[string]string{
		"1/ns/net":  "-> net:[4026531840]",
		"70/ns/net": "-> net:[4026532001]",
		"70/net/tcp": head +
			"   0: 00000000:18EB 00000000:0000 0A" + rest + // listens on 6379
			"   1: 0B00007F:A2C5 00000000:0000 0A" + rest + // the DNS server of Docker
			"   2: 020011AC:18EB 096433C6:C6B2 01" + rest + // 198.51.100.9
			"   3: 020011AC:18EB 096433C6:C6B3 01" + rest + // the same visitor once more
			"   4: 020011AC:18EB 0A6433C6:C6B2 06" + rest + // gone already
			"   5: 020011AC:C350 076433C6:01BB 01" + rest, // the container is the visitor here
		"70/net/tcp6": head +
			"   0: 00000000000000000000000000000000:3FFB 00000000000000000000000000000000:0000 0A" + rest + // listens on 16379
			"   1: 0000000000000000FFFF0000020011AC:18EB 0000000000000000FFFF00000B6433C6:C6B2 01" + rest + // 198.51.100.11
			"   2: B80D01200000000000000000020011AC:18EB B80D0120000000000000000009000000:C6B2 01" + rest, // 2001:db8::9
		"71/ns/net":  "-> net:[4026531840]",
		"71/net/tcp": head + "   0: 00000000:1538 00000000:0000 0A" + rest,
	})
	runScript(t, proc, "emit_container_clients c1 70\nemit_container_clients c2 71\nemit_container_clients c3 72", func(t *testing.T, out string) {
		want := "clients c1 6379 198.51.100.9 0000:0000:0000:0000:0000:FFFF:C633:640B 2001:0DB8:0000:0000:0000:0000:0000:0009\nclients c1 41669\nclients c1 16379\n"
		if out != want {
			t.Errorf("got\n%swant\n%s", out, want)
		}
	})
}
