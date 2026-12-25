//go:build unix

package collectors_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
	want = strings.TrimPrefix(want, "\n")
	for _, shell := range []string{"/bin/sh", "/bin/dash", "/bin/bash"} {
		if _, err := os.Stat(shell); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, shell, "-c", definitions+"\nPATH=\"$HOST/bin:$PATH\"\n"+call)
		cmd.Env = []string{"LC_ALL=C", "HOST=" + h.dir, "HOME=/root"}
		cmd.WaitDelay = time.Second
		raw, err := cmd.CombinedOutput()
		cancel()
		if out := strings.ReplaceAll(string(raw), h.dir, "HOST"); err != nil || out != want {
			h.Errorf("%s, %s: %v\n%s\nwant\n%s", shell, strings.ReplaceAll(call, h.dir, "HOST"), err, out, want)
			return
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

// Where the master key of LiteLLM comes from. The settings file is in the container, which decides what is there.
func TestCollectorFindsTheKeyOfLiteLLM(t *testing.T) {
	h := newScriptHost(t)
	const model = "model_list:\n  - model_name: a # master_key: x\n    litellm_params:\n      master_key: other\n"
	for file, text := range map[string]string{
		"none.yaml": model + "litellm_settings:\n  master_key: other\n", "env.yaml": model + "general_settings:\n  master_key: os.environ/LITELLM_MASTER_KEY\n",
		"own.yaml": "general_settings: # x\n  database_url: x\n  \"master_key\": 'sk-own'  # sk-1234\n" + model, "example.yml": "general_settings:\n    master_key: \"sk-1234\"\n",
		"empty.yaml": "general_settings:\n  master_key:\n", "windows.yaml": "general_settings:\r\n  master_key: sk-1234\r\n",
	} {
		h.write("proc/100/root/app/"+file, text)
	}
	h.link("proc/100/cwd", "/app")
	if err := syscall.Mkfifo(filepath.Join(h.dir, "proc/100/root/app/pipe.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ args, want string }{
		{`["--config","/app/none.yaml","--port","4000"]`, "litellm a1 none /app/none.yaml\n"}, {`["--config=/app/env.yaml"]`, "litellm a1 env /app/env.yaml\n"},
		{`["--port","4000","-c","own.yaml"]`, "litellm a1 set /app/own.yaml\n"}, {`["--config","example.yml"]`, "litellm a1 default /app/example.yml\n"},
		{`["--config","/app/empty.yaml"]`, "litellm a1 none /app/empty.yaml\n"}, {`["--config","/app/windows.yaml"]`, "litellm a1 default /app/windows.yaml\n"},
		{`null`, "litellm a1 none\n"}, {`["--port","4000"]`, "litellm a1 none\n"},
		{`["-c","litellm --config /app/example.yml --port 4000"]`, "litellm a1 default /app/example.yml\n"},
		{`["-c","pip install x \u0026\u0026\nexec litellm \\\n  --config=\"/app/example.yml\"; exit"]`, "litellm a1 default /app/example.yml\n"},
		{`["--config","/app/pipe.yaml"]`, "litellm a1 unread /app/pipe.yaml\nunread|settings of LiteLLM in /app/pipe.yaml|not readable\n"},
		{`["--config","/app/gone.yaml"]`, "litellm a1 unread /app/gone.yaml\nunread|settings of LiteLLM in /app/gone.yaml|not readable\n"},
		{`["-c","litellm --config $CONFIG"]`, "litellm a1 unread\nunread|settings of LiteLLM|not found\n"},
	} {
		h.expect("emit_litellm_key a1 100 '"+tc.args+"'", tc.want)
	}
}

// The lines of Compose files that a fix needs, and the variables that only the shell had that started the containers.
func TestCollectorReadsComposeFiles(t *testing.T) {
	h := newScriptHost(t)
	labels := func(id, dir, files string, env ...string) string {
		out := "label " + id + " com.docker.compose.project.config_files=" + files + "\nlabel " + id + " com.docker.compose.project.working_dir=" + dir + "\n"
		if len(env) > 0 {
			out += "label " + id + " com.docker.compose.project.environment_file=" + env[0] + "\n"
		}
		return strings.ReplaceAll(out, "HOST", h.dir)
	}
	h.write("srv/shop/.env", "# TOKEN=x\nexport PORT=8080\nTAG = 1\nHOME=/home/shop\n")
	h.write("srv/shop/compose.yml", `# the shop
name: shop
services:
  web: # the site
    image: "shop:${TAG}"
    environment:
      - TOKEN
      - MODE=${MODE}
      - PRICE=5$$ 
    ports: ["${PORT}:80"]
    volumes:
      - ~/data:/data
    labels:
      note: ${NOTE:?}
  db:
    image: postgres:16
    privileged: true
`)
	const shop = `
compose|HOST/srv/shop/compose.yml|3||services:
compose|HOST/srv/shop/compose.yml|4|web|  web:
compose|HOST/srv/shop/compose.yml|5|web|    image: "shop:${TAG}"
compose|HOST/srv/shop/compose.yml|6|web|    environment:
unset|HOST/srv/shop/compose.yml|web|TOKEN|TOKEN
compose|HOST/srv/shop/compose.yml|7|web|      - TOKEN
unset|HOST/srv/shop/compose.yml|web|MODE|MODE
compose|HOST/srv/shop/compose.yml|8|web|      - MODE
compose|HOST/srv/shop/compose.yml|9|web|      - PRICE
compose|HOST/srv/shop/compose.yml|10|web|    ports: ["${PORT}:80"]
compose|HOST/srv/shop/compose.yml|11|web|    volumes:
unset|HOST/srv/shop/compose.yml|web|HOME|
compose|HOST/srv/shop/compose.yml|12|web|      - ~/data:/data
unset|HOST/srv/shop/compose.yml|web|NOTE|
compose|HOST/srv/shop/compose.yml|15|db|  db:
compose|HOST/srv/shop/compose.yml|16|db|    image: postgres:16
compose|HOST/srv/shop/compose.yml|17|db|    privileged: true
`
	// Two containers of the project, and a file that is not there.
	h.expect("emit_compose_files '"+labels("a1", "HOST/srv/shop", "HOST/srv/shop/compose.yml,HOST/srv/shop/more.yml")+labels("b2", "HOST/srv/shop", "HOST/srv/shop/compose.yml,HOST/srv/shop/more.yml")+"'",
		shop+"unread|HOST/srv/shop/more.yml|not readable\n")

	// A directory whose name looks like a label, and files with other names for the variables.
	small := "services:\n  web:\n    image: shop:${TAG}${MORE}\n"
	h.write("srv/my.project.d/compose.yml", small)
	h.write("srv/my.project.d/prod.env", "TAG=1\n")
	h.write("etc/more.env", "MORE=1\n")
	lines := strings.ReplaceAll(`
compose|DIR/compose.yml|1||services:
compose|DIR/compose.yml|2|web|  web:
compose|DIR/compose.yml|3|web|    image: shop:${TAG}${MORE}
`, "DIR", "HOST/srv/my.project.d")
	h.expect("emit_compose_files '"+labels("a1", "HOST/srv/my.project.d", "HOST/srv/my.project.d/compose.yml", "prod.env,HOST/etc/more.env")+"'", lines)

	// A pipe that nobody writes into would keep the audit waiting.
	for _, pipe := range []string{"srv/pipe/compose.yml", "srv/pipe/.env"} {
		if err := os.MkdirAll(filepath.Join(h.dir, "srv/pipe"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(h.dir, pipe), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	h.expect("emit_compose_files '"+labels("a1", "HOST/srv/pipe", "HOST/srv/pipe/compose.yml")+"'", "unread|HOST/srv/pipe/compose.yml|not readable\n")
}
