package collectors

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/scripts"
)

const liveSSOutput = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 244 0.0.0.0:5432 0.0.0.0:*\n"

// useSystemCommands makes localRunner find the given shell scripts, by name, instead of the system commands.
func useSystemCommands(t *testing.T, scripts map[string]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	saved := systemRunner
	t.Cleanup(func() { systemRunner = saved })
	systemRunner.dirs = []string{filepath.Join(dir, "missing"), dir}
}

func socketPorts(facts []core.Fact) []int {
	var ports []int
	for _, f := range facts {
		if f.Kind == FactHostSocket {
			ports = append(ports, f.Data["port"].(int))
		}
	}
	return ports
}

// Only a local target on / runs commands. A fixture on / and a snapshot root read files.
func TestOnlyLocalLiveRootRunsCommands(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	record := "echo \"$0 $*\" >> '" + ran + "'\n"
	useSystemCommands(t, map[string]string{
		"sh": "echo \"$0 $3 $4\" >> '" + ran + "'\ncat <<'OUT'\n===KYUU_META===\ncollector=2\n===KYUU_SECTION:listening_sockets===\n" + liveSSOutput +
			"===KYUU_SECTION:firewall===\n[iptables -S]\n-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n" +
			"===KYUU_SECTION:authorized_keys===\n[user=root path=/etc/ssh/keys/root attr=ia dir_attr=i]\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP77ie20nBdOCQBh5k9PC2fR0OkibfdCK49T3kAcIQEB a@example.com\n===KYUU_END===\nOUT\n",
		"lastlog": record, "rpm": record,
	})
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]core.TargetConfig{
		"fixture on /":  {Type: core.TargetTypeFixture, FixturePath: "/"},
		"fixture":       {Type: core.TargetTypeFixture, FixturePath: t.TempDir()},
		"snapshot root": {Type: core.TargetTypeLocal, LocalRoot: t.TempDir()},
	} {
		target.ID = "files"
		facts, err := CollectTarget(context.Background(), reg, target)
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(ran); !errors.Is(err, os.ErrNotExist) || len(socketPorts(facts)) > 0 {
			t.Errorf("%s: ran %s, ports %v", name, raw, socketPorts(facts))
		}
	}

	facts, err := CollectTarget(context.Background(), reg, core.TargetConfig{ID: "live", Type: core.TargetTypeLocal, LocalRoot: "/"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(ran)
	var keys []string
	for _, f := range facts {
		if f.Kind == FactHostSocket && f.Data["firewall_allowed"] != false {
			t.Errorf("the firewall blocks 5432: %v", f.Data)
		}
		if f.Kind == FactHostAuthKey {
			keys = append(keys, fmt.Sprint(f.Data["path"], " ", f.Data["file_attributes"], " ", f.Data["dir_attributes"]))
		}
	}
	if !reflect.DeepEqual(keys, []string{"/etc/ssh/keys/root ia i"}) {
		t.Errorf("keys: %v", keys)
	}
	if !strings.Contains(string(raw), "/sh kyuu-readonly-collect.sh --live\n") ||
		!reflect.DeepEqual(socketPorts(facts), []int{5432}) || core.SocketsUncollected(facts[0]) {
		t.Errorf("live root: ran %s, ports %v", raw, socketPorts(facts))
	}
}

func TestLocalRunnerLimits(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "not-for-children")
	useSystemCommands(t, map[string]string{
		"sh":      "/usr/bin/env\npwd\n",
		"lastlog": "exec sleep 30\n",
		"rpm":     "while :; do echo 0123456789; done\n",
	})
	run := func(r localRunner, argv ...string) (string, error) {
		out, err := r.run(context.Background(), argv[0], argv[1:]...)
		return string(out), err
	}

	out, err := run(systemRunner, liveCommand...)
	if err != nil || !strings.Contains(out, "LC_ALL=C\n") || !strings.HasSuffix(out, "\n/\n") || strings.Contains(out, "KYUU_PASSPHRASE") || strings.Contains(out, "HOME=") {
		t.Errorf("environment: %v\n%s", err, out)
	}
	for _, argv := range [][]string{{"ss", "-K"}, {"sh", "-c", "ss -tulnp"}, {"sh", "-c", scripts.ReadonlyCollect, "kyuu-readonly-collect.sh", "--live", "x"}, {"/bin/sh", "-c", scripts.ReadonlyCollect}, {"rpm", "-e", "bash"}, {"ufw", "disable"}, {"iptables", "-F"}} {
		if _, err := run(systemRunner, argv...); err == nil || !strings.Contains(err.Error(), "is not allowed") {
			t.Errorf("%q: %v", argv, err)
		}
	}
	// rpm is not in the fixed directories, even when the caller's PATH has it.
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "rpm"), []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)
	elsewhere := systemRunner
	elsewhere.dirs = []string{t.TempDir()}
	if out, err := run(elsewhere, rpmCommand...); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("rpm outside the fixed directories: %q %v", out, err)
	}

	short := systemRunner
	short.timeout = 100 * time.Millisecond
	start := time.Now()
	if _, err := run(short, "lastlog"); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("timeout: %v after %s", err, time.Since(start))
	}
	small := systemRunner
	small.maxOutput = 1000
	if out, err := run(small, rpmCommand...); err == nil || out != "" {
		t.Errorf("output limit: %d bytes, %v", len(out), err)
	}
}
