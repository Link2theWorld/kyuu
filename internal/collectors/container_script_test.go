//go:build unix

package collectors_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/scripts"
)

// scriptHost is a directory with what the collector finds on a host: files, processes, and programs in bin.
type scriptHost struct {
	*testing.T
	dir string
}

func newScriptHost(t *testing.T) scriptHost {
	dir, err := os.MkdirTemp("", "kyuu") // the name of a test has characters that a path of a server does not have
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return scriptHost{t, dir}
}

func (h scriptHost) write(file, text string) string {
	h.Helper()
	path, mode := filepath.Join(h.dir, file), os.FileMode(0o644)
	if strings.HasPrefix(file, "bin/") {
		mode, text = 0o755, "#!/bin/sh\n"+text
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		h.Fatal(err)
	}
	return path
}

func (h scriptHost) link(file, to string) {
	h.Helper()
	path := filepath.Join(h.dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.Fatal(err)
	}
	if err := os.Symlink(to, path); err != nil {
		h.Fatal(err)
	}
}

// expect calls a function of the collector in each shell there is, and compares what it prints. HOST in want is the
// directory of the host.
func (h scriptHost) expect(call, want string) {
	h.Helper()
	definitions, _, _ := strings.Cut(scripts.ReadonlyCollect, "\nis_root() {\n")
	definitions = strings.NewReplacer(`"/proc/`, `"$HOST/proc/`, `"/sys/`, `"$HOST/sys/`, " /proc/", ` "$HOST"/proc/`).Replace(definitions)
	want = strings.ReplaceAll(strings.TrimPrefix(want, "\n"), "HOST", h.dir)
	for _, shell := range []string{"/bin/sh", "/bin/dash", "/bin/bash"} {
		if _, err := os.Stat(shell); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, shell, "-c", definitions+"\nPATH=\"$HOST/bin:$PATH\"\n"+call)
		cmd.Env = []string{"LC_ALL=C", "HOST=" + h.dir, "HOME=/root"}
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		if cancel(); err != nil || string(out) != want {
			h.Errorf("%s, %s: %v\n%s\nwant\n%s", shell, call, err, out, want)
		}
	}
}

// What a container uses of its rights: devices, networks and programs in namespaces of their own.
func TestCollectorSeesWhatAContainerUses(t *testing.T) {
	h := newScriptHost(t)
	process := func(pid, name, pids, net string, open ...string) {
		h.write("proc/"+pid+"/comm", name+"\n")
		h.link("proc/"+pid+"/ns/pid", "pid:["+pids+"]")
		h.link("proc/"+pid+"/ns/net", "net:["+net+"]")
		for i, file := range append([]string{"/dev/null", "socket:[1]"}, open...) {
			h.link("proc/"+pid+"/fd/"+string(rune('0'+i)), file)
		}
	}
	group := func(pid, line string, pids ...string) {
		h.write("proc/"+pid+"/cgroup", line+"\n")
		_, path, _ := strings.Cut(line, "::")
		h.write("sys/fs/cgroup"+path+"/cgroup.procs", strings.Join(pids, "\n")+"\n")
	}
	process("1", "systemd", "1", "1")

	process("100", "app", "7", "7", "/dev/ttyUSB0", "/dev/pts/0", "/dev/snd/pcmC0D0p", "/dev/snd/pcmC0D0p")
	process("101", "worker", "7", "7", "/dev/net/tun")
	group("100", "0::/system.slice/docker-a1.scope", "100", "101", "199")
	h.write("proc/100/net/dev", "Inter-| Receive\n face |bytes\n    lo: 0\n  eth0: 0\n  tun0: 0\n   wg0: 0\n")
	h.expect("emit_container_uses a1 100", `
uses a1 /dev/ttyUSB0
uses a1 /dev/snd/pcmC0D0p
uses a1 /dev/net/tun
uses a1 net:tun0
uses a1 net:wg0
`)

	process("200", "sh", "8", "1", "anon_inode:bpf-map")
	process("201", "dockerd", "8", "1")
	group("200", "0::/docker/b2", "200", "201")
	h.write("proc/200/net/dev", "Inter-|\n face |\n  eth0: 0\n  wg9: 0\n") // the network of the host
	h.expect("emit_container_uses b2 200", "uses b2 ebpf\nuses b2 containers\n")

	process("300", "init", "9", "9")
	process("301", "nested", "10", "9")
	group("300", "0::/docker/c3", "300", "301")
	h.expect("emit_container_uses c3 300", "uses c3 containers\n")

	h.write("proc/400/comm", "app\n") // the rest is for root only
	h.expect("emit_container_uses d4 400", "uses d4 unread\n")
}

// The unit of a container comes from a label, which whoever makes the image or the container writes.
func TestCollectorAsksForTheServiceOfAContainer(t *testing.T) {
	h := newScriptHost(t)
	h.write("bin/podman", `cat "$HOST/label"`)
	h.write("bin/systemctl", `echo "$*" >> "$HOST/asked"; case "$*" in *" app.service") echo "FragmentPath=/run/systemd/generator/app.service"; echo "SourcePath=/etc/containers/systemd/app.container" ;; *" own@1.service") echo "FragmentPath=/etc/systemd/system/own@.service"; echo SourcePath= ;; esac`)
	for label, want := range map[string]string{
		"app.service": "service a1 app.service /etc/containers/systemd/app.container\n", "own@1.service": "service a1 own@1.service /etc/systemd/system/own@.service\n",
		"gone.service": "", "": "", "<no value>": "", "-Hroot@192.0.2.7.service": "", "-Mx app.service": "", "a b.service": "", "../x.service": "",
	} {
		h.write("label", label+"\n")
		h.write("asked", "")
		h.expect("emit_container_service a1", want)
		if raw, _ := os.ReadFile(filepath.Join(h.dir, "asked")); strings.Contains(string(raw), "-H") || strings.Contains(string(raw), "-M") || strings.Contains(string(raw), "..") {
			t.Errorf("%q: systemctl %s", label, raw)
		}
	}
}
