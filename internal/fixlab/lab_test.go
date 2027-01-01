//go:build fixlab

package fixlab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const (
	wanName = "kyuu-fixlab"     // stands for the internet
	lanName = "kyuu-fixlab-lan" // a private network of the target

	strangerV4 = "198.51.100.77"
	strangerV6 = "2001:db8:77::77"
	otherV6    = "2001:db8:77::abcd" // another address that he can take
	adminV4    = "192.0.2.50"
	// Somebody else on the internet, on the same machine.
	shopV4 = "198.51.100.78"
	shopV6 = "2001:db8:77:1::78"
	// An address of Cloudflare, from core.CloudflareNetworks.
	cloudflareV4 = "173.245.48.10"
)

// lab holds the machines around the targets. Both networks have no way out of the computer that runs the lab.
type lab struct {
	id     string
	dir    string // /lab in the administrator's container
	client string // image of the machines around the targets
	admin  string // container of the administrator's laptop, where kyuu runs
	outer  string // container of a stranger on the internet, which is also the router of the target
	inner  string // container of a machine in the private network of the target
	edge   string // container of a machine of Cloudflare, see cloudflare
	via4   string
	via6   string
	wanIPs map[string]string

	edgeOnce sync.Once
	edgeErr  error

	registryOnce sync.Once
	registryAt   string // see registry
	registryErr  error

	nearOnce sync.Once
	nearAt   string // see nearby
	nearErr  error

	farOnce sync.Once
	farErr  error // see farAway
}

var (
	theLab  *lab
	labOnce sync.Once
	labErr  error
	hostSeq atomic.Int32
)

func openLab(t *testing.T) *lab {
	t.Helper()
	labOnce.Do(func() { theLab, labErr = newLab() })
	if labErr != nil {
		t.Fatal(labErr)
	}
	return theLab
}

func newLab() (*lab, error) {
	dir, err := os.MkdirTemp("", "kyuu-fixlab-")
	if err != nil {
		return nil, err
	}
	l := &lab{id: "kyuu-fixlab-" + strconv.Itoa(os.Getpid()), dir: dir}
	l.admin, l.outer, l.inner, l.edge = l.id+"-admin", l.id+"-outer", l.id+"-inner", l.id+"-edge"
	if l.client, err = buildImage("client", "client.Dockerfile", ""); err != nil {
		return l, err
	}
	if err := l.buildKyuu(); err != nil {
		return l, err
	}
	// Docker hands out the first addresses of each network. Those of the targets are fixed, see startHost.
	for name, options := range map[string]string{
		wanName: "--subnet 203.0.113.0/24 --ip-range 203.0.113.0/27 --ipv6 --subnet 2001:db8:113::/64 --ip-range 2001:db8:113::/112",
		lanName: "--subnet 10.77.0.0/16 --ip-range 10.77.0.0/24",
	} {
		args := append([]string{"network", "create", "--internal"}, strings.Fields(options)...)
		if _, err := docker(nil, append(args, name)...); err != nil && !strings.Contains(err.Error(), "already exists") {
			return l, err
		}
	}
	if _, err := docker(nil, "run", "-d", "--name", l.outer, "--hostname", "stranger", "--network", wanName, "--cap-add", "NET_ADMIN",
		"--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1", l.client, "sleep", "infinity"); err != nil {
		return l, err
	}
	if _, err := docker(nil, "run", "-d", "--name", l.admin, "--hostname", "laptop", "--network", wanName, "--cap-add", "NET_ADMIN",
		"--sysctl", "net.ipv6.ip_nonlocal_bind=1", "-v", dir+":/lab", l.client, "sleep", "infinity"); err != nil {
		return l, err
	}
	if _, err := docker(nil, "run", "-d", "--name", l.inner, "--hostname", "neighbour", "--network", lanName, l.client, "sleep", "infinity"); err != nil {
		return l, err
	}
	l.via4, l.via6 = addresses(l.outer, wanName)
	adminIP, _ := addresses(l.admin, wanName)
	for name, script := range map[string]string{
		l.outer: fmt.Sprintf(`ip addr add %[1]s/32 dev lo; ip -6 addr add %[2]s/128 dev lo; ip route add %[3]s via %[4]s
			ip route change 203.0.113.0/24 dev eth0 src %[1]s
			ip -6 route del 2001:db8:113::/64 dev eth0; ip -6 route add 2001:db8:113::/64 dev eth0 src %[2]s
			for a in %[5]s/32 %[6]s/128 %[7]s/128; do ip addr add $a dev lo; done`, strangerV4, strangerV6, adminV4, adminIP, shopV4, shopV6, otherV6),
		l.admin: fmt.Sprintf(`ip addr add %s/32 dev lo; ip route change 203.0.113.0/24 dev eth0 src %s
			cd /lab && for k in ops ro old; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$k"; done
			mkdir -p -m 700 /root/.ssh
			# A server gets the address of one that is gone.
			printf 'Host 203.0.113.*\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n' > /root/.ssh/config`,
			adminV4, adminV4),
	} {
		if _, err := docker(nil, "exec", name, "sh", "-ec", "umask 022\n"+script); err != nil {
			return l, err
		}
	}
	return l, nil
}

// cloudflare starts the machine that fetches pages from the target for Cloudflare.
func (l *lab) cloudflare() error {
	l.edgeOnce.Do(func() {
		if _, l.edgeErr = docker(nil, "run", "-d", "--name", l.edge, "--hostname", "edge", "--network", wanName, "--cap-add", "NET_ADMIN",
			l.client, "sleep", "infinity"); l.edgeErr != nil {
			return
		}
		ip, _ := addresses(l.edge, wanName)
		if _, l.edgeErr = docker(nil, "exec", l.edge, "sh", "-ec", fmt.Sprintf(
			"ip addr add %[1]s/32 dev lo; ip route change 203.0.113.0/24 dev eth0 src %[1]s", cloudflareV4)); l.edgeErr != nil {
			return
		}
		_, l.edgeErr = docker(nil, "exec", l.outer, "ip", "route", "add", cloudflareV4, "via", ip)
	})
	return l.edgeErr
}

// registry starts the machine that npm, pnpm, Yarn, Go and pip download from, and returns its address.
func (l *lab) registry() (string, error) {
	l.registryOnce.Do(func() {
		image, err := buildImage("registry", "registry.Dockerfile", "")
		if err == nil {
			_, err = docker(nil, "run", "-d", "--name", l.id+"-registry", "--hostname", "registry", "--network", wanName, image)
		}
		ip, _ := addresses(l.id+"-registry", wanName)
		l.registryAt, l.registryErr = ip+":4873", err
	})
	return l.registryAt, l.registryErr
}

// nearby connects the laptop to the private network of the targets, and returns its address there.
func (l *lab) nearby() (string, error) {
	l.nearOnce.Do(func() {
		_, l.nearErr = docker(nil, "network", "connect", lanName, l.admin)
		l.nearAt, _ = addresses(l.admin, lanName)
	})
	return l.nearAt, l.nearErr
}

// farAway starts machines on the internet that answer at every address next to that of the stranger, and write down
// what they hear.
func (l *lab) farAway(ports ...int) error {
	l.farOnce.Do(func() {
		if _, l.farErr = docker(nil, "exec", l.outer, "sh", "-ec", `
			ip route add local 198.51.100.0/24 dev lo
			ip -6 route add local 2001:db8:77::/64 dev lo`); l.farErr != nil {
			return
		}
		_, l.farErr = docker(nil, slices.Concat([]string{"exec", "-d", l.outer, "perl", "-MIO::Socket::IP", "-MIO::Select", "-e", `
			$SIG{CHLD} = "IGNORE";
			my $doors = IO::Select->new(map { IO::Socket::IP->new(LocalHost => "::", LocalPort => $_, Listen => 64, ReuseAddr => 1, V6Only => 0) or die } @ARGV);
			while (1) {
				for my $door ($doors->can_read) {
					my $visitor = $door->accept or next;
					next if fork;
					(my $here = $visitor->sockhost) =~ s/^::ffff://;
					open my $heard, ">>", "/tmp/heard-$here";
					$heard->autoflush;
					print $heard $_ while <$visitor>;
					exit;
				}
			}`}, strings.Fields(strings.Trim(fmt.Sprint(ports), "[]")))...)
	})
	return l.farErr
}

func (l *lab) close() {
	if l == nil {
		return
	}
	_, _ = docker(nil, "rm", "-fv", l.admin, l.outer, l.inner, l.edge, l.id+"-registry")
	// Another lab on this computer may still use the networks. Docker then refuses.
	_, _ = docker(nil, "network", "rm", wanName)
	_, _ = docker(nil, "network", "rm", lanName)
	_ = os.RemoveAll(l.dir)
}

// buildKyuu compiles kyuu for the containers. FIXLAB_KYUU names a binary to try in its place, such as a release.
func (l *lab) buildKyuu() error {
	out := filepath.Join(l.dir, "kyuu")
	if bin := os.Getenv("FIXLAB_KYUU"); bin != "" {
		raw, err := os.ReadFile(bin)
		if err != nil {
			return err
		}
		return os.WriteFile(out, raw, 0o755)
	}
	cmd := exec.Command("go", "build", "-o", out, "../../cmd/kyuu")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build kyuu: %w\n%s", err, msg)
	}
	return nil
}

// buildImage returns the image of a recipe in testdata/images, and builds it first when it is missing. Its name holds
// the digest of the recipe, so labs with different recipes do not get in the way of each other.
func buildImage(name, file, base string) (string, error) {
	raw, err := os.ReadFile(filepath.Join("testdata", "images", file))
	if err != nil {
		return "", err
	}
	image := fmt.Sprintf("kyuu-fixlab:%s-%.4x", name, sha256.Sum256(append(raw, base...)))
	defer lock("image-" + name)()
	if _, err := docker(nil, "image", "inspect", image); err == nil {
		return image, nil
	}
	args := []string{"build", "-q", "-t", image, "-f", filepath.Join("testdata", "images", file)}
	if base != "" {
		args = append(args, "--build-arg", "BASE="+base)
	}
	_, err = docker(nil, append(args, filepath.Join("testdata", "images"))...)
	return image, err
}

// savedImage returns a file with a public image, for the servers of the lab, which cannot download one.
func savedImage(name string) (string, error) {
	defer lock("saved-images")()
	dir := filepath.Join(os.TempDir(), "kyuu-fixlab-images")
	file := filepath.Join(dir, strings.NewReplacer("/", "_", ":", "_").Replace(name)+".tar")
	if _, err := os.Stat(file); err == nil {
		return file, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if _, err := docker(nil, "image", "inspect", name); err != nil {
		if _, err := docker(nil, "pull", "-q", name); err != nil {
			return "", err
		}
	}
	if _, err := docker(nil, "save", "-o", file+".part", name); err != nil {
		return "", err
	}
	return file, os.Rename(file+".part", file)
}

// addresses returns the addresses of a container in a network.
func addresses(container, network string) (v4, v6 string) {
	out, _ := docker(nil, "inspect", "-f", fmt.Sprintf(`{{with index .NetworkSettings.Networks %q}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}`, network), container)
	for _, f := range strings.Fields(out) {
		if a, err := netip.ParseAddr(f); err == nil && a.Is4() {
			v4 = f
		} else if err == nil {
			v6 = f
		}
	}
	return v4, v6
}

func docker(stdin io.Reader, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var out, msg bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &out, &msg
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("docker %s: %w\n%s%s", strings.Join(args, " "), err, out.String(), msg.String())
	}
	return out.String(), nil
}

// lock waits for a lock that every lab on this computer shares, and returns the function that gives it back.
func lock(name string) func() {
	_, release := lockOneOf(name, 1)
	return release
}

// lockOneOf waits for one of n locks, and returns which one it got.
func lockOneOf(name string, n int) (int, func()) {
	dir := filepath.Join(os.TempDir(), "kyuu-fixlab-locks")
	_ = os.MkdirAll(dir, 0o755)
	for {
		for i := range n {
			f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("%s-%d", name, i)), os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				panic(err)
			}
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				return i, func() { _ = f.Close() }
			}
			_ = f.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// targetsAtOnce is how many targets run on this computer at the same time, over all labs.
func targetsAtOnce() int {
	if n, err := strconv.Atoi(os.Getenv("FIXLAB_TARGETS")); err == nil && n > 0 {
		return n
	}
	return 2
}

// family is the package manager that the system shares with others: "apt" or "dnf".
func (s System) family() string {
	if s.file == "fedora.Dockerfile" {
		return "dnf"
	}
	return strings.TrimSuffix(s.file, ".Dockerfile")
}
