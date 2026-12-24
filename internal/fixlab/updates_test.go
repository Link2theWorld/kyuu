//go:build fixlab

package fixlab

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// The images have an old version of some programs below /opt/old, and a fixed one in the package source /opt/updates.
// testdata/advisories.json holds an advisory of the distribution for each, the way kyuu intel sync stores it.

func init() {
	changedNginx := func(h *host) {
		h.root(`sed -i 's/^http {/http {\n    add_header X-Shop open;/' /etc/nginx/nginx.conf`)
		if h.apt() {
			h.root("dpkg -i /opt/needrestart/*.deb >/dev/null") // part of Ubuntu Server
		}
	}
	shop := func(h *host) error {
		_, err := h.stranger(`curl -si --max-time 5 "http://$V4/" | grep -qi '^x-shop: open'`)
		return err
	}

	cache := func(h *host) error {
		_, err := h.stranger(redis.at(`"$V4"`))
		return err
	}

	outdated("openssh", loaded("sshd", "/sshd"), setup{
		name: "openssh", about: "OpenSSH on two ports, a mistake in sshd_config that sshd has not read yet",
		make: func(h *host) {
			h.root(`
				sed -i '1i Port 22\nPort 2222' /etc/ssh/sshd_config
				if systemctl is-active -q ssh.socket; then systemctl daemon-reload; systemctl restart ssh.socket; fi
				systemctl restart "$(test -e /usr/lib/systemd/system/sshd.service && echo sshd || echo ssh)"
				echo 'PermitRotLogin no' >> /etc/ssh/sshd_config`)
			h.wait("sshd to listen on both ports", 20*time.Second, func() error { return h.open(2222) })
		},
		withheld: "sshd_broken",
		resolve: func(h *host, n core.PlanNote) {
			if !strings.Contains(n.Args["error"], "PermitRotLogin") {
				h.t.Fatalf("the note does not name the mistake: %s", n.Text)
			}
			h.root("sed -i '/PermitRotLogin/d' /etc/ssh/sshd_config")
		},
	})
	outdated("nginx", loaded("nginx", "/usr/sbin/nginx"), setup{
		name: "nginx", about: "nginx with a changed nginx.conf (Rocky Linux 8: module stream 1.24)",
		make: changedNginx, works: shop,
	})
	outdated("nginx", loaded("nginx", "/usr/sbin/nginx"), setup{
		name: "no-security-source", about: "nginx, package sources without the security updates",
		skip: map[string]string{"dnf": "Red Hat systems have their updates in the sources that every package comes from"},
		make: func(h *host) {
			changedNginx(h)
			h.root("package-source /opt/old/nginx && echo 'deb [trusted=yes] file:/opt/old/nginx ./' > /etc/apt/sources.list.d/updates.list && apt-get update -qq")
		},
		works:    shop,
		withheld: "not_offered",
		resolve:  func(h *host, _ core.PlanNote) { h.updates() },
	})
	outdated("openssl", loaded("nginx", "/libssl.so"), setup{
		name: "openssl-hold", about: "OpenSSL held back with apt-mark hold, a package source that is gone",
		skip: map[string]string{"dnf": "Red Hat systems use dnf"},
		make: func(h *host) {
			changedNginx(h)
			h.root(`
				apt-mark hold $(dpkg-query -W -f '${source:Package} ${Package}\n' | awk '$1 == "openssl" { print $2 }') >/dev/null
				echo 'deb [trusted=yes] file:/opt/gone ./' > /etc/apt/sources.list.d/gone.list`)
		},
		works:    shop,
		withheld: "held_apt",
		resolve:  func(h *host, n core.PlanNote) { h.typeOnHost(n.Args["command"]) },
	})
	outdated("openssl", loaded("nginx", "/libssl.so"), setup{
		name: "openssl-exclude", about: "OpenSSL held back with excludepkgs, a package source that is gone",
		skip: map[string]string{"apt": "Debian and Ubuntu use apt"},
		make: func(h *host) {
			changedNginx(h)
			h.root(`
				echo 'excludepkgs=openssl*' >> /etc/dnf/dnf.conf
				printf '[gone]\nname=Gone\nbaseurl=file:///opt/gone\ngpgcheck=0\n' > /etc/yum.repos.d/gone.repo`)
		},
		works:    shop,
		withheld: "held_dnf",
		resolve:  func(h *host, _ core.PlanNote) { h.root("sed -i '/^excludepkgs/d' /etc/dnf/dnf.conf") },
	})
	outdated("glibc", loaded("nginx", "/libc[.-]"), setup{
		name: "glibc", about: "The C library, which every program uses", make: changedNginx, works: shop, after: restartServer,
	})
	outdated("docker", loaded("docker", "/dockerd"), setup{
		name: "docker", about: "Docker of the distribution, a container that does not start by itself", variant: "apt-containers",
		skip: map[string]string{"dnf": "Red Hat systems have no Docker of their own"},
		base: func(h *host) {
			h.root("apt-get purge -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null")
		},
		make: func(h *host) {
			h.root("systemctl enable -q --now docker")
			h.load("docker", redisImage)
			h.root(fmt.Sprintf("docker run -d --name cache --restart always -p 6379:6379 %[1]s && docker run -d --name jobs %[1]s", redisImage))
		},
		works: cache,
		after: func(h *host, plan core.RemediationPlan) {
			h.wait("the container to come back", time.Minute, func() error { return cache(h) })
			i := slices.IndexFunc(plan.After, func(n core.PlanNote) bool { return n.Code == "containers_start" })
			h.root("docker inspect -f '{{.State.Running}}' jobs | grep -qx false")
			h.typeOnHost(plan.After[i].Args["command"])
			h.root("docker inspect -f '{{.State.Running}}' jobs | grep -qx true")
		},
	})
	outdated("kernel", func(h *host) (string, error) { return h.tryRoot("uname -r") }, setup{
		name: "kernel", about: "Linux kernel (stand-in packages with the names of the real ones)", after: restartServer,
	})
}

// outdated adds a setup in which a host runs the old version of a program. runs tells the version that is running.
func outdated(program string, runs func(h *host) (string, error), s setup) {
	// Holes that are used in attacks have a rule of their own.
	s.template, s.rule, s.asset = remediation.TemplateNDAY01UpgradePackage, "nday.", ":pkg:"
	old, change := &sync.Map{}, s.make
	s.make = func(h *host) {
		h.advisories()
		h.updates()
		h.old(program)
		if change != nil {
			change(h)
		}
		if program != "kernel" {
			h.root("systemctl enable -q --now nginx && systemctl restart nginx")
		}
		version, err := runs(h)
		if err != nil {
			h.t.Fatal(err)
		}
		old.Store(h, version)
	}
	s.attack = func(h *host) error {
		version, err := runs(h)
		if before, _ := old.Load(h); err == nil && version != before {
			err = fmt.Errorf("the old version does not run anymore")
		}
		return err
	}
	setups = append(setups, s)
}

// restartServer does what the plan asks for when only a restart of the server ends the problem.
func restartServer(h *host, plan core.RemediationPlan) {
	if !slices.ContainsFunc(plan.After, func(n core.PlanNote) bool { return n.Code == "restart_server" }) {
		h.t.Fatalf("the plan does not ask for a restart: %+v", plan.After)
	}
	h.restart()
	h.wait("the administrator to log in after the restart", time.Minute, h.canLogin)
}

func (h *host) apt() bool { return h.sys.file == "apt.Dockerfile" }

// advisories gives the administrator what kyuu intel sync would fetch.
func (h *host) advisories() {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "advisories.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	dir := filepath.Join(h.lab.dir, h.work, ".kyuu", "intel")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osv_sync.json"), raw, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// updates adds the package source with the fixed versions.
func (h *host) updates() {
	h.t.Helper()
	if h.apt() {
		h.root("echo 'deb [trusted=yes] file:/opt/updates ./' > /etc/apt/sources.list.d/updates.list && apt-get update -qq")
		return
	}
	h.root(`printf '[updates]\nname=Updates\nbaseurl=file:///opt/updates\ngpgcheck=0\n' > /etc/yum.repos.d/updates.repo`)
}

// old puts the old version of a program in the place of the one that the image has.
func (h *host) old(program string) {
	h.t.Helper()
	if h.apt() {
		h.root("DEBIAN_FRONTEND=noninteractive dpkg -i /opt/old/" + program + "/*.deb >/dev/null")
	} else {
		// curl of the image asks for the OpenSSL that it was built with.
		h.root("rpm -U --oldpackage --nodeps --quiet /opt/old/" + program + "/*.rpm")
		if h.sys.ID == "rocky-8" && program == "nginx" {
			h.root(`printf '[nginx]\nname=nginx\nstream=1.24\nprofiles=\nstate=enabled\n' > /etc/dnf/modules.d/nginx.module`)
		}
	}
	if program == "kernel" {
		// Containers run the kernel of their host. This one runs the newest that was installed when it started.
		h.root(`
			mkdir /usr/local/lib/uname && mv /usr/bin/uname /usr/local/lib/uname/uname
			cat > /usr/bin/uname <<'EOF'
#!/bin/sh
[ "$*" = -r ] || exec /usr/local/lib/uname/uname "$@"
[ -e /run/kernel ] || { dpkg-query -W -f '${Package}\n' 'linux-image-[0-9]*' 2>/dev/null | sed 's/^linux-image-//'
	rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' kernel-core 2>/dev/null; } | sort -V | tail -n 1 > /run/kernel
cat /run/kernel
EOF
			chmod 0755 /usr/bin/uname`)
	}
}

// loaded tells which file with the given name the main process of a service has in memory, also when the disk has
// another one by now.
func loaded(service, file string) func(h *host) (string, error) {
	return func(h *host) (string, error) {
		unit := service
		if service == "sshd" && h.apt() {
			unit = "ssh"
		}
		return h.tryRoot(fmt.Sprintf(`
			for f in /proc/$(systemctl show -p MainPID --value %s)/map_files/*; do
				case "$(readlink "$f")" in *%s*) sha256sum < "$f"; exit 0;; esac
			done
			exit 1`, unit, file))
	}
}
