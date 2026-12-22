package collectors

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	liveSSOutput      = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 244 0.0.0.0:5432 0.0.0.0:*\n"
	liveNetstatOutput = "Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name\ntcp 0 0 0.0.0.0:5432 0.0.0.0:* LISTEN -\n"
)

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

func TestReadLiveSocketsTriesCommandsInOrder(t *testing.T) {
	all := []string{"ss -tulnp", "netstat -tulnpW", "netstat -tulnp", "netstat -an"}
	for name, tc := range map[string]struct {
		outputs map[string]string // commands that succeed
		calls   []string
		read    bool
	}{
		"ss":                      {map[string]string{"ss -tulnp": liveSSOutput}, all[:1], true},
		"no ss":                   {map[string]string{"netstat -tulnpW": liveNetstatOutput}, all[:2], true},
		"unknown ss output":       {map[string]string{"ss -tulnp": "usage: ss\n", "netstat -tulnpW": liveNetstatOutput}, all[:2], true},
		"netstat without -W":      {map[string]string{"netstat -tulnp": liveNetstatOutput}, all[:3], true},
		"netstat with only -an":   {map[string]string{"netstat -an": liveNetstatOutput}, all, true},
		"neither":                 {nil, all, false},
		"no output is understood": {map[string]string{"ss -tulnp": "", "netstat -an": "tcp4 0 0 *.5432 *.* LISTEN\n"}, all, false},
	} {
		var calls []string
		sockets, read := readLiveSockets(context.Background(), func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := strings.Join(append([]string{name}, args...), " ")
			calls = append(calls, cmd)
			if out, ok := tc.outputs[cmd]; ok {
				return []byte(out), nil
			}
			return nil, exec.ErrNotFound
		})
		if !reflect.DeepEqual(calls, tc.calls) {
			t.Errorf("%s: ran %q, want %q", name, calls, tc.calls)
		}
		if read != tc.read || tc.read != (len(sockets) == 1 && sockets[0].Port == 5432) {
			t.Errorf("%s: read = %v, sockets %+v", name, read, sockets)
		}
	}
}

func TestReadLiveFirewallPrefersTheActiveOne(t *testing.T) {
	const (
		ufwOn    = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo Action From\n-- ------ ----\n22/tcp ALLOW IN Anywhere\n"
		ufwOff   = "Status: inactive\n"
		dropAll  = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
		allowAll = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
	)
	for name, tc := range map[string]struct {
		ufw, iptables string // empty: the command fails
		calls         int
		known, open   bool
	}{
		"ufw blocks":                  {ufwOn, allowAll, 1, true, false},
		"ufw is off, iptables blocks": {ufwOff, dropAll, 2, true, false},
		"ufw is off, iptables allows": {ufwOff, allowAll, 2, true, true},
		"only iptables":               {"", dropAll, 2, true, false},
		"ufw is off, no iptables":     {ufwOff, "", 2, true, true},
		"neither":                     {"", "", 2, false, true},
	} {
		calls := 0
		fw := readLiveFirewall(context.Background(), func(_ context.Context, name string, _ ...string) ([]byte, error) {
			calls++
			out := map[string]string{"ufw": tc.ufw, "iptables": tc.iptables}[name]
			if out == "" {
				return nil, exec.ErrNotFound
			}
			return []byte(out), nil
		})
		if open := fw.AllowsPublicPort(5432, "tcp", "0.0.0.0", ""); calls != tc.calls || fw.Known != tc.known || open != tc.open {
			t.Errorf("%s: %d commands, known %v, 5432 open %v", name, calls, fw.Known, open)
		}
	}
}

// Only a local target on / runs commands. A fixture on / and a snapshot root read files.
func TestOnlyLocalLiveRootRunsCommands(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	record := "echo \"$0 $*\" >> '" + ran + "'\n"
	useSystemCommands(t, map[string]string{
		"ss": record + "cat <<'OUT'\n" + liveSSOutput + "OUT\n", "netstat": record, "lastlog": record, "rpm": record,
		"ufw": record + "echo 'Status: inactive'\n", "iptables": record + "printf '%s\\n' '-P INPUT DROP' '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT'\n",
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
	for _, f := range facts {
		if f.Kind == FactHostSocket && f.Data["firewall_allowed"] != false {
			t.Errorf("the firewall blocks 5432: %v", f.Data)
		}
	}
	if !strings.Contains(string(raw), "/ufw status verbose\n") || !strings.Contains(string(raw), "/iptables -S\n") {
		t.Errorf("live root ran %s, want the firewall commands", raw)
	}
	if !strings.Contains(string(raw), "/ss -tulnp\n") || strings.Contains(string(raw), "netstat") ||
		!reflect.DeepEqual(socketPorts(facts), []int{5432}) || core.SocketsUncollected(facts[0]) {
		t.Errorf("live root: ran %s, ports %v", raw, socketPorts(facts))
	}
}

func TestLocalRunnerLimits(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "not-for-children")
	useSystemCommands(t, map[string]string{
		"ss":      "/usr/bin/env\npwd\n",
		"lastlog": "exec sleep 30\n",
		"rpm":     "while :; do echo 0123456789; done\n",
	})
	run := func(r localRunner, argv ...string) (string, error) {
		out, err := r.run(context.Background(), argv[0], argv[1:]...)
		return string(out), err
	}

	out, err := run(systemRunner, "ss", "-tulnp")
	if err != nil || !strings.Contains(out, "LC_ALL=C\n") || !strings.HasSuffix(out, "\n/\n") || strings.Contains(out, "KYUU_PASSPHRASE") || strings.Contains(out, "HOME=") {
		t.Errorf("environment: %v\n%s", err, out)
	}
	for _, argv := range [][]string{{"ss"}, {"ss", "-tulnp", "-K"}, {"ss", "-K"}, {"sh", "-c", "ss -tulnp"}, {"/usr/bin/ss", "-tulnp"}, {"rpm", "-e", "bash"}, {"ufw", "disable"}, {"iptables", "-F"}} {
		if _, err := run(systemRunner, argv...); err == nil || !strings.Contains(err.Error(), "is not allowed") {
			t.Errorf("%q: %v", argv, err)
		}
	}
	// netstat is not in the fixed directories, even when the caller's PATH has it.
	path := t.TempDir()
	if err := os.WriteFile(filepath.Join(path, "netstat"), []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", path)
	if out, err := run(systemRunner, "netstat", "-an"); !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("netstat outside the fixed directories: %q %v", out, err)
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
