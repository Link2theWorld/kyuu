//go:build fixlab

package fixlab

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	adminUser     = "ops"
	adminPassword = "lab-only-ops"

	vaultPassphrase = "lab-only-pass"
	prompt          = "lab-prompt> "
)

// host is a server on the internet, set up the way the distribution and scripts/kyuu-target-init.sh leave it.
type host struct {
	t   *testing.T
	lab *lab
	sys System

	n      int // unique in the lab
	name   string
	work   string // directory of the administrator for this host, below /lab
	v4     string
	v6     string
	lan    string // address in the private network, "" without one
	gate   string // address in the private network of the machine that translates the public one, see translate
	tunnel string // address in the VPN of the administrator, "" without one
	rejoin func() // connects the laptop to the tunnel again
	login  string // address the administrator logs in to
	user   string // who logs in there
	key    string // with which key, or "" for want of one: with the password
	config string // lines for kyuu.yaml
	logs   func() // writes the files that the audit reads besides, anew for every audit
	cdn    bool   // the host has a site that Cloudflare fetches
	engine string // docker or podman, when a container of the host may use its ports
	local  bool   // kyuu runs on the host itself, not on the laptop
	// capture is the target of kyuu forensics capture with its options, when that looks for the problem in place of
	// kyuu audit, and bundle the last file that it wrote.
	capture, bundle string
	near            bool   // the laptop is in the private network of the host, too
	far             string // address on the internet that something on the host is connected to

	namespace string // of the setup, on a server with Kubernetes
	real      string // program that runs in place of its stand-in, with its version

	audits int
	term   *terminal
	second core.RemediationPlan // of another problem that the setup has besides its own
}

// startHost starts a server with the problem to come, and connects it to kyuu.
func (l *lab) startHost(t *testing.T, sys System, s setup) *host {
	t.Helper()
	h := l.boot(t, sys, s)
	if s.base != nil {
		s.base(h)
	}
	h.connect()
	h.laptop(fmt.Sprintf(`cd /lab/%s && ssh-keyscan -T 5 %s 2>/dev/null > known_hosts && test -s known_hosts`, h.work, h.v4))
	return h
}

// connect lets kyuu read the server.
func (h *host) connect() {
	h.t.Helper()
	for _, f := range []string{"kyuu-target-init.sh", "kyuu-readonly-collect.sh"} {
		h.docker("cp", "-q", filepath.Join(scriptsDir(), f), h.name+":/root/"+f)
	}
	h.root(fmt.Sprintf(`cd /root && sh kyuu-target-init.sh --pubkey '%s' >/dev/null && rm kyuu-target-init.sh kyuu-readonly-collect.sh`, h.lab.publicKey(h.t, "ro")))
}

// boot starts a server with an administrator who has a password and a key.
func (l *lab) boot(t *testing.T, sys System, s setup) *host {
	t.Helper()
	image, err := buildImage(sys.ID, sys.file, sys.base)
	if err != nil {
		t.Fatal(err)
	}
	n := int(hostSeq.Add(1))
	h := &host{t: t, lab: l, sys: sys, n: n, name: fmt.Sprintf("%s-%d", l.id, n), work: fmt.Sprintf("w%d", n), user: adminUser, key: "/lab/ops"}
	if err := os.Mkdir(filepath.Join(l.dir, h.work), 0o755); err != nil {
		t.Fatal(err)
	}
	// fsync and the like succeed at once. Nobody needs the files of a server after it, and all labs share the disk.
	noSync := "seccomp=" + filepath.Join("testdata", "no-sync.json")
	// The addresses stay the same when the host restarts, also while other labs start hosts.
	var at int
	for {
		var release func()
		at, release = lockOneOf("address", 200)
		t.Cleanup(release)
		h.v4, h.v6 = fmt.Sprintf("203.0.113.%d", 50+at), fmt.Sprintf("2001:db8:113::1:%x", 50+at)
		network := []string{"--network", wanName, "--ip", h.v4, "--ip6", h.v6}
		var err error
		if s.cloud {
			h.lan, h.v6 = fmt.Sprintf("10.77.1.%d", 50+at), ""
			network = []string{"--network", lanName, "--ip", h.lan}
			err = h.translate(image)
		}
		if err == nil {
			_, err = docker(nil, slices.Concat([]string{"run", "-d", "--name", h.name, "--hostname", "web"}, network, []string{
				"--privileged", "--security-opt", noSync, "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp",
				"-v", "/var/lib/docker", "-v", "/var/lib/containerd", "-v", "/var/lib/containers", image})...)
		}
		if err == nil {
			break
		}
		h.remove()
		if !strings.Contains(err.Error(), "Address already in use") { // by a server that FIXLAB_KEEP left behind
			t.Fatal(err)
		}
	}
	h.login = h.v4
	t.Cleanup(func() {
		if os.Getenv("FIXLAB_KEEP") != "" && t.Failed() {
			t.Logf("kept %s (administrator: %s, stranger: %s)", h.name, l.admin, l.outer)
			return
		}
		h.remove()
	})
	if s.private {
		h.lan = fmt.Sprintf("10.77.1.%d", 50+at)
		h.docker("network", "connect", "--ip", h.lan, lanName, h.name)
	}
	h.booted()

	h.root(fmt.Sprintf(`
		useradd -m -s /bin/bash %[1]s && echo '%[1]s:%[2]s' | chpasswd
		usermod -aG "$(getent group sudo >/dev/null && echo sudo || echo wheel)" %[1]s
		install -d -m 700 -o %[1]s -g %[1]s /home/%[1]s/.ssh
		echo '%[3]s' > /home/%[1]s/.ssh/authorized_keys
		echo 'PS1="%[4]s"' >> /home/%[1]s/.bashrc
		chown %[1]s:%[1]s /home/%[1]s/.ssh/authorized_keys && chmod 600 /home/%[1]s/.ssh/authorized_keys
		systemctl enable -q --now "$(test -e /usr/lib/systemd/system/sshd.service && echo sshd || echo ssh)"`,
		adminUser, adminPassword, l.publicKey(t, "ops"), prompt))
	return h
}

// publicKey returns one of the keys that newLab makes on the laptop.
func (l *lab) publicKey(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(l.dir, name+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// scriptsDir holds the scripts that connect a target. FIXLAB_SCRIPTS names those of another version.
func scriptsDir() string {
	if dir := os.Getenv("FIXLAB_SCRIPTS"); dir != "" {
		return dir
	}
	return filepath.Join("..", "..", "scripts")
}

// booted waits until systemd has started what is enabled, and points the default routes at the internet.
func (h *host) booted() {
	h.t.Helper()
	h.wait("the system to start", 60*time.Second, func() error {
		out, _ := docker(nil, "exec", h.name, "systemctl", "is-system-running")
		if s := strings.TrimSpace(out); s != "running" && s != "degraded" {
			return fmt.Errorf("state: %s", s)
		}
		return nil
	})
	if h.gate != "" {
		h.root("ip route replace default via " + h.gate)
		return
	}
	h.root(fmt.Sprintf("ip route replace default via %s; ip -6 route replace default via %s", h.lab.via4, h.lab.via6))
}

// translate starts the machine of a provider that has the public address of the host and passes everything on to the
// private one.
func (h *host) translate(image string) error {
	name := h.name + "-gate"
	if _, err := docker(nil, "run", "-d", "--name", name, "--network", wanName, "--ip", h.v4, "--cap-add", "NET_ADMIN",
		"--sysctl", "net.ipv4.ip_forward=1", image, "sleep", "infinity"); err != nil {
		return err
	}
	if _, err := docker(nil, "network", "connect", lanName, name); err != nil {
		return err
	}
	h.gate, _ = addresses(name, lanName)
	_, err := docker(nil, "exec", name, "sh", "-ec", fmt.Sprintf(`ip route replace default via %[1]s
		nft 'table ip cloud {
			chain in { type nat hook prerouting priority -100; ip daddr %[2]s dnat to %[3]s; }
			chain out { type nat hook postrouting priority 100; ip saddr %[3]s oifname eth0 snat to %[2]s; }
		}' `, h.lab.via4, h.v4, h.lan))
	return err
}

func (h *host) remove() { _, _ = docker(nil, "rm", "-fv", h.name, h.name+"-gate") }

// restart boots the host again. Rules and services that are not set up to survive a boot are gone.
func (h *host) restart() {
	h.t.Helper()
	h.hangUp()
	// "docker restart" keeps the file system mounted, and systemd 239 leaves it read-only at shutdown.
	h.docker("stop", "-t", "20", h.name)
	h.docker("start", h.name)
	h.booted()
	if h.rejoin != nil {
		h.rejoin()
	}
}

func (h *host) docker(args ...string) string {
	h.t.Helper()
	out, err := docker(nil, args...)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// root runs a script as root on the host, outside of any login.
func (h *host) root(script string) string {
	h.t.Helper()
	out, err := h.tryRoot(script)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *host) tryRoot(script string) (string, error) {
	return docker(strings.NewReader("umask 022\n"+script), "exec", "-i", h.name, "sh", "-e")
}

// laptop runs a script on the administrator's laptop.
func (h *host) laptop(script string) string {
	h.t.Helper()
	out, err := h.tryLaptop(script)
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *host) tryLaptop(script string) (string, error) {
	return docker(strings.NewReader("umask 022\n"+script), "exec", "-i", h.lab.admin, "sh", "-e")
}

// stranger runs a script on the machine of a stranger. $V4 and $V6 are the addresses of the host.
func (h *host) stranger(script string) (string, error) {
	return docker(strings.NewReader(script), "exec", "-i", "-e", "V4="+h.v4, "-e", "V6="+h.v6, h.lab.outer, "sh", "-e")
}

// neighbour runs a script on a machine in the private network of the host.
func (h *host) neighbour(script string) (string, error) {
	return docker(strings.NewReader(script), "exec", "-i", h.lab.inner, "sh", "-e")
}

// load brings a public image to the container engine of the host.
func (h *host) load(engine, name string) {
	h.t.Helper()
	file, err := savedImage(name)
	if err != nil {
		h.t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		h.t.Fatal(err)
	}
	defer f.Close()
	if _, err := docker(f, "exec", "-i", h.name, engine, "load", "-q"); err != nil {
		h.t.Fatal(err)
	}
}

// open reports whether a stranger can connect to a TCP port, over IPv4 or IPv6.
func (h *host) open(port int) error {
	out, _ := h.stranger(fmt.Sprintf(`
		nc -z -w2 "$V4" %[1]d && echo v4
		nc -z -w2 "$V6" %[1]d && echo v6
		true`, port))
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("port %d is closed to a stranger", port)
	}
	return nil
}

// Machines that try the ports of a host in reach.
const (
	fromStranger  = "stranger"  // over IPv4
	fromStranger6 = "stranger6" // over IPv6
	fromNeighbour = "neighbour"
	fromLaptop    = "laptop" // in the private network
	fromTunnel    = "tunnel"
	fromEdge      = "cloudflare"
	fromContainer = "container"
)

// reach tries the TCP ports of the host from every machine around it: "stranger 6379" is "open" or "closed". Next to
// the ports in use it tries one that is not.
func (h *host) reach() map[string]string {
	h.t.Helper()
	// The name server of Docker on 127.0.0.11 and containerd on 127.0.0.1 take another high port with every start.
	ports := strings.Fields(h.root(`{ ss -Hltn | awk '{ port = $4; sub(/.*:/, "", port) } $4 !~ /^127\./ || port + 0 < 32768 { print port }'; echo 9999; } | sort -un`))
	script := func(addr string) string {
		return fmt.Sprintf(`
			for p in %s; do
				( timeout 2 bash -c ": < /dev/tcp/%s/$p" 2>/dev/null && echo "$p open" || echo "$p closed" ) &
			done; wait`, strings.Join(ports, " "), addr)
	}
	out := map[string]string{}
	try := func(from, addr string, run func(script string) (string, error)) {
		if addr == "" {
			return
		}
		got, err := run(script(addr))
		if err != nil {
			h.t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
			port, state, _ := strings.Cut(line, " ")
			out[from+" "+port] = state
		}
	}
	try(fromStranger, h.v4, h.stranger)
	try(fromStranger6, h.v6, h.stranger)
	try(fromNeighbour, h.lan, h.neighbour)
	try(fromTunnel, h.tunnel, h.tryLaptop)
	if h.near {
		try(fromLaptop, h.lan, h.tryLaptop)
	}
	if h.engine != "" {
		// A program in a container knows the host by the gateway of its network.
		pid := strings.TrimSpace(h.root(h.engine + " ps -q | head -1 | xargs -r " + h.engine + " inspect -f '{{.State.Pid}}'"))
		inside := "nsenter -t " + pid + " -n "
		gateway := strings.Fields(h.root(inside + "ip route show default"))
		try(fromContainer, gateway[2], func(script string) (string, error) {
			return docker(strings.NewReader(script), append([]string{"exec", "-i", h.name}, strings.Fields(inside+"sh -e")...)...)
		})
	}
	if h.cdn {
		try(fromEdge, h.v4, func(script string) (string, error) {
			return docker(strings.NewReader(script), "exec", "-i", h.lab.edge, "sh", "-e")
		})
	}
	return out
}

// wait repeats check until it succeeds.
func (h *host) wait(what string, limit time.Duration, check func() error) {
	h.t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("waited %s for %s: %v", limit, what, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (h *host) sshArgs(addr string) []string {
	return []string{"-i", h.key, "-o", "UserKnownHostsFile=/lab/" + h.work + "/known_hosts", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=5", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3", h.user + "@" + addr}
}

// canLogin opens a new login of the administrator.
func (h *host) canLogin() error {
	if h.key == "" {
		_, err := h.tryLaptop(logInWithPassword(h.user, adminPassword, h.login))
		return err
	}
	_, err := docker(nil, append(append([]string{"exec", h.lab.admin, "ssh"}, h.sshArgs(h.login)...), "true")...)
	return err
}

// logInWithPassword is a script that succeeds when sshd takes the password. It asks for no more than a stranger can.
func logInWithPassword(user, password, addr string) string {
	return fmt.Sprintf(`sshpass -p '%s' ssh -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
		-o LogLevel=ERROR -o ConnectTimeout=5 -o NumberOfPasswordPrompts=1 %s@%s true`, password, user, addr)
}

/* ---------- The administrator's terminal ---------- */

// terminal is a login shell in which commands are typed, so sudo asks for the password and bash reads the text the
// way it reads what a person pastes.
type terminal struct {
	h     *host
	cmd   *exec.Cmd
	in    io.WriteCloser
	stop  context.CancelFunc
	ended chan struct{}

	answers  map[*regexp.Regexp]string // to questions besides those in questions
	mayClose bool                      // the commands can cut the connection

	mu  sync.Mutex
	out strings.Builder
}

func (t *terminal) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out.Write(p)
}

func (t *terminal) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.out.String()
}

// terminal returns the administrator's login on the host.
func (h *host) terminal() *terminal {
	h.t.Helper()
	if h.term == nil {
		program := append([]string{"ssh", "-tt"}, h.sshArgs(h.login)...)
		if h.key == "" {
			program = []string{"sshpass", "-p", adminPassword, "ssh", "-tt", "-o", "PubkeyAuthentication=no",
				"-o", "UserKnownHostsFile=/lab/" + h.work + "/known_hosts", h.user + "@" + h.login}
		}
		// A window has a size. Without one, and in a terminal as plain as this, some versions of bash crash at some commands.
		h.term = h.newTerminal("script", "-q", "-c", "stty rows 24 cols 80; exec '"+strings.Join(program, "' '")+"'", "/dev/null")
		h.t.Cleanup(h.hangUp)
	}
	return h.term
}

// typeOnHost types a command into the administrator's login on the host.
func (h *host) typeOnHost(command string) {
	h.t.Helper()
	if out, status := h.terminal().typeCommand(command); status != "0" {
		h.t.Fatalf("exit status %s of\n%s\n%s", status, command, out)
	}
}

// typeOnLaptop types a command into a terminal on the administrator's computer.
func (h *host) typeOnLaptop(command string) {
	h.t.Helper()
	if out, status := h.laptopTerminal().typeCommand(command); status != "0" {
		h.t.Fatalf("exit status %s of\n%s\n%s", status, command, out)
	}
}

// laptopTerminal opens a shell on the administrator's computer.
func (h *host) laptopTerminal() *terminal {
	h.t.Helper()
	t := h.newTerminal("script", "-q", "-c", "umask 022; exec env PS1='"+prompt+"' bash --norc", "/dev/null")
	h.t.Cleanup(func() { t.stop(); <-t.ended })
	return t
}

// newTerminal opens a terminal on the laptop that runs the given program.
func (h *host) newTerminal(program ...string) *terminal {
	h.t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	t := &terminal{h: h, stop: stop, ended: make(chan struct{})}
	t.cmd = exec.CommandContext(ctx, "docker", append([]string{"exec", "-i", "-e", "TERM=dumb", h.lab.admin}, program...)...)
	t.cmd.Stdout, t.cmd.Stderr = t, t
	in, err := t.cmd.StdinPipe()
	if err == nil {
		err = t.cmd.Start()
	}
	if err != nil {
		stop()
		h.t.Fatal(err)
	}
	t.in = in
	go func() { _ = t.cmd.Wait(); close(t.ended) }()
	t.wait(0, "")
	return t
}

func (h *host) hangUp() {
	if h.term != nil {
		h.term.stop()
		<-h.term.ended
		h.term = nil
	}
}

// questions are what programs ask the administrator for, with the answers.
var questions = map[*regexp.Regexp]string{
	regexp.MustCompile(`password for ` + adminUser + `:|'s password:`):                                 adminPassword,
	regexp.MustCompile(`\[sudo: authenticate\] Password:`):                                             adminPassword, // Ubuntu 26.04
	regexp.MustCompile(`continue connecting \(yes/no`):                                                 "yes",
	regexp.MustCompile(`Enter passphrase .*:|Enter same passphrase again:`):                            "",
	regexp.MustCompile(`[Vv]ault passphrase(, \d+ characters or more)?: |The same passphrase again: `): vaultPassphrase,
}

// wait reads the output from the given position up to the next prompt, and answers the questions of the programs.
func (t *terminal) wait(from int, typed string) string {
	t.h.t.Helper()
	deadline, asked := time.Now().Add(10*time.Minute), map[*regexp.Regexp]int{}
	for {
		out := t.text()[from:]
		if strings.HasSuffix(out, prompt) {
			return strings.TrimSuffix(out, prompt)
		}
		for _, known := range []map[*regexp.Regexp]string{questions, t.answers} {
			for question, answer := range known {
				n := len(question.FindAllString(out, -1))
				if n > asked[question] {
					_, _ = io.WriteString(t.in, answer+"\n")
				}
				if asked[question] = n; answer == adminPassword && n > 1 {
					t.h.t.Fatalf("the password is refused:\n%s", out)
				}
			}
		}
		select {
		case <-t.ended:
			if t.mayClose {
				return out
			}
			t.h.t.Fatalf("the terminal closed after %q:\n%s", typed, out)
		default:
		}
		if time.Now().After(deadline) {
			t.h.t.Fatalf("%q does not come back:\n%s", typed, out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var reStatus = regexp.MustCompile(`status:(\d+)`)

// typeCommand types a command and returns what it prints and its exit status, which is "" when the connection is cut.
func (t *terminal) typeCommand(command string) (string, string) {
	t.h.t.Helper()
	from := len(t.text())
	_, _ = io.WriteString(t.in, command+"\n")
	out := t.wait(from, command)
	from = len(t.text())
	_, _ = io.WriteString(t.in, "echo status:$?\n")
	m := reStatus.FindStringSubmatch(t.wait(from, command))
	if m == nil && t.mayClose {
		return out, ""
	}
	if m == nil {
		t.h.t.Fatalf("no exit status of %q", command)
	}
	return out, m[1]
}

/* ---------- kyuu on the administrator's laptop ---------- */

type report struct {
	Findings   []core.Finding `json:"findings"`
	BundlePath string         `json:"bundle_path"`
}

// audit runs kyuu audit the way the wizard sets it up, and returns the findings that are active.
func (h *host) audit() []core.Finding {
	h.t.Helper()
	h.audits++
	run, dir, target := h.tryLaptop, "/lab/", fmt.Sprintf("--host web=kyuu-ro@%s:22 --ssh-key /lab/ro --known-hosts known_hosts", h.login)
	if h.local {
		run, dir, target = h.tryRoot, "/var/lib/lab/", "--local-root /"
	}
	if h.audits == 1 {
		if h.local {
			h.root("mkdir " + dir)
			for _, f := range []string{"kyuu", h.work} {
				h.docker("cp", "-q", filepath.Join(h.lab.dir, f), h.name+":"+dir)
			}
		}
		if _, err := run(fmt.Sprintf(`cd %s%s && export KYUU_PASSPHRASE=%s
			../kyuu init --non-interactive %s`, dir, h.work, vaultPassphrase, target)); err != nil {
			h.t.Fatal(err)
		}
		if _, err := run(fmt.Sprintf("cat >> %s%s/kyuu.yaml <<'EOF'\n%sEOF", dir, h.work, h.config)); err != nil {
			h.t.Fatal(err)
		}
	}
	if h.logs != nil {
		h.logs()
	}
	name, command := fmt.Sprintf("audit-%d", h.audits), "audit --no-llm"
	if h.capture != "" {
		command = "forensics capture " + h.capture
	}
	_, err := run(fmt.Sprintf(`cd %s%s && export KYUU_PASSPHRASE=%s
		../kyuu %s --json > %s.json 2> %s.err`, dir, h.work, vaultPassphrase, command, name, name))
	if h.local {
		h.docker("cp", "-q", h.name+":"+dir+h.work+"/.", filepath.Join(h.lab.dir, h.work))
	}
	base := filepath.Join(h.lab.dir, h.work, name)
	msg, _ := os.ReadFile(base + ".err")
	if err != nil {
		h.t.Fatalf("kyuu %s: %v\n%s", command, err, msg)
	}
	raw, err := os.ReadFile(base + ".json")
	if err != nil {
		h.t.Fatal(err)
	}
	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		h.t.Fatalf("kyuu %s: %v\n%.2000s", command, err, raw)
	}
	h.bundle = r.BundlePath
	var active []core.Finding
	for _, f := range r.Findings {
		if f.Status != core.StatusFixed && f.Severity != core.RiskPass {
			active = append(active, f)
		}
	}
	return active
}

// facts returns what the last audit read.
func (h *host) facts() []core.Fact {
	h.t.Helper()
	if h.capture != "" {
		return h.captured()
	}
	db, err := store.Open(filepath.Join(h.lab.dir, h.work, ".kyuu", "kyuu.db"))
	if err != nil {
		h.t.Fatal(err)
	}
	defer db.Close()
	facts, err := db.ListFacts(context.Background(), "", "")
	if err != nil {
		h.t.Fatal(err)
	}
	return facts
}

/* ---------- The state that an undo has to restore ---------- */

const snapshotScript = `
cd /
find etc root home opt srv usr/local $(ls -d data www var/www 2>/dev/null) -xdev \( -path root/.cache -o -path www/wwwlogs -o -path etc/mtab -o -path etc/resolv.conf -o -path etc/hosts \
	-o -path etc/hostname -o -path etc/ld.so.cache -o -name .pwd.lock -o -name '.bash_history' -o -name .sudo_as_admin_successful -o -path 'etc/*-' \
	-o -path etc/ufw/user.rules -o -path etc/ufw/user6.rules -o -path etc/firewalld/zones \) -prune -o \( -type f -o -type l -o -type d \) -print |
	sort | while IFS= read -r f; do
		if [ -L "$f" ]; then printf 'file %s -> %s\n' "$f" "$(readlink "$f")"
		elif [ -d "$f" ]; then printf 'file %s %s\n' "$f" "$(stat -c '%a %U:%G' "$f")"
		else printf 'file %s %s %s\n' "$f" "$(stat -c '%a %U:%G' "$f")" "$(sha256sum < "$f" | cut -c1-16)"; fi
	done
lsattr -d /home/*/.ssh /home/*/.ssh/* 2>/dev/null | awk '{ gsub(/[^ia]/, "", $1); print "locked", $2, $1 }'
ss -Hltnup | grep -v '127\.0\.0\.11:' | awk '{ p = $7; sub(/^users:\(\("/, "", p); sub(/".*/, "", p); print "listen", $1, $5, p }' | sort -u
getent passwd | sed 's/^/user /'
getent group | sed 's/^/group /'
systemctl list-unit-files --no-legend --state=enabled,enabled-runtime,masked | awk '{ print "unit", $1, $2 }' | sort
systemctl list-units --no-legend --plain --all 'kyuu-*' | awk '{ print "running", $1, $3 }' | sort
if command -v ufw >/dev/null; then ufw status | sed '/^$/d; s/^/ufw /' | sort; ufw show added 2>/dev/null | sed 's/^/ufw-rule /' | sort; fi
if systemctl is-active -q firewalld; then for p in "" --permanent; do firewall-cmd $p --list-all-zones |
	awk -v p="firewalld $p" '/^[^ \t]/ { zone = $1; next } /^  [a-z-]+: ./ { for (i = 2; i <= NF; i++) print p, zone, $1, $i; next } { print p, zone, $0 }' | sort; done; fi
# Docker hands out the addresses of its containers anew after a restart.
if command -v nft >/dev/null; then nft -s list ruleset 2>/dev/null | grep -v -e '^# ' -e '127\.0\.0\.11' |
	sed -E 's/172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+/container/g; s/^/nft /' | sort; fi
if docker ps >/dev/null 2>&1; then docker ps -a --format 'container {{.Names}} {{.Image}} {{.Ports}} {{.State}}' | sort; fi
`

func (h *host) snapshot() []string {
	h.t.Helper()
	return strings.Split(strings.TrimSpace(h.root(snapshotScript)), "\n")
}

// changes lists what differs between two snapshots, without the paths that ignore matches.
func changes(before, after []string, ignore []string) []string {
	count := map[string]int{}
	for _, l := range before {
		count[l]--
	}
	for _, l := range after {
		count[l]++
	}
	var out []string
	for l, n := range count {
		if n == 0 || matchesAny(l, ignore) {
			continue
		}
		sign := "gone"
		if n > 0 {
			sign = "new"
		}
		out = append(out, sign+": "+l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][strings.Index(out[i], ":"):] < out[j][strings.Index(out[j], ":"):] })
	return out
}

func matchesAny(line string, patterns []string) bool {
	for _, p := range patterns {
		if regexp.MustCompile(p).MatchString(line) {
			return true
		}
	}
	return false
}
