//go:build fixlab

package fixlab

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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

	cache := func(h *host) error { return redis.answers(h.stranger, `"$V4"`) }

	outdated("openssh", loaded("sshd", "/sshd"), setup{
		name: "openssh", about: "OpenSSH on two ports, a mistake in sshd_config that sshd has not read yet",
		make: func(h *host) {
			h.root(`
				sed -i '1i Port 22\nPort 2222' /etc/ssh/sshd_config
				if systemctl is-active -q ssh.socket; then systemctl daemon-reload; systemctl restart ssh.socket; fi
				systemctl restart ` + h.sshUnit() + `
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
		name: "openssl-exclude", about: "OpenSSL held back with excludepkgs, a package source that is gone, auditd",
		skip: map[string]string{"apt": "Debian and Ubuntu use apt"},
		make: func(h *host) {
			changedNginx(h)
			// auditd does not run in a container. This one also loads OpenSSL and does not let systemctl stop it.
			h.root(`
				echo 'excludepkgs=openssl*' >> /etc/dnf/dnf.conf
				printf '[gone]\nname=Gone\nbaseurl=file:///opt/gone\ngpgcheck=0\n' > /etc/yum.repos.d/gone.repo
				printf '[Unit]\nRefuseManualStop=yes\n[Service]\nEnvironment=LD_PRELOAD=%s\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' \
					"$(rpm -ql openssl-libs | grep -m 1 '/libcrypto\.so\.[13.]*$')" > /etc/systemd/system/auditd.service
				systemctl enable -q --now auditd`)
		},
		works:    shop,
		withheld: "held_dnf",
		resolve:  func(h *host, _ core.PlanNote) { h.root("sed -i '/^excludepkgs/d' /etc/dnf/dnf.conf") },
		after: func(h *host, plan core.RemediationPlan) {
			if !slices.ContainsFunc(plan.After, func(n core.PlanNote) bool {
				return n.Code == "restart_for" && strings.Contains(n.Args["services"], "auditd")
			}) {
				h.t.Fatalf("the plan does not say that auditd runs the old version: %+v", plan.After)
			}
		},
	})
	outdated("early", loaded("sshd", "/libcrypto.so"), setup{
		name: "early-release", about: "OpenSSL with the OpenSSH of an early release (Rocky Linux 8.5, 9.3), sshd rejects its settings after the first try", asset: "ssl",
		skip: map[string]string{"rocky-10": "The update of OpenSSL in Rocky Linux 10.0 brings OpenSSH along"},
		make: func(h *host) {
			changedNginx(h)
			h.root("systemctl restart " + h.sshUnit())
		},
		works: shop,
		before: func(h *host, plan core.RemediationPlan) {
			// The package manager changes the settings when it is done.
			hook := "/etc/apt/apt.conf.d/99lab"
			if h.apt() {
				h.root(`echo 'DPkg::Post-Invoke { "echo NoSuchOption yes >> /etc/ssh/sshd_config"; };' > ` + hook)
			} else {
				hook = "/usr/lib/python3*/site-packages/dnf-plugins/lab.py"
				h.root(`cat > "$(echo /usr/lib/python3*/site-packages/dnf-plugins)/lab.py" <<'EOF'
import dnf

class Lab(dnf.Plugin):
    name = "lab"

    def transaction(self):
        with open("/etc/ssh/sshd_config", "a") as f:
            f.write("NoSuchOption yes\n")
EOF`)
			}
			running := h.root("systemctl show -p MainPID --value nginx")
			out, status := h.terminal().typeCommand(plan.Commands[0])
			if status == "0" || !strings.Contains(out, "NoSuchOption") {
				h.t.Fatalf("exit status %s although sshd rejects its settings:\n%s", status, out)
			}
			if err := h.canLogin(); err != nil {
				h.t.Fatalf("the administrator is locked out: %v", err)
			}
			if h.root("systemctl show -p MainPID --value nginx") != running {
				h.t.Fatal("the services restarted although sshd rejects its settings")
			}
			h.root("rm " + hook + " && sed -i '/NoSuchOption/d' /etc/ssh/sshd_config")
		},
	})
	outdated("openssh", loaded("sshd", "/sshd"), setup{
		name: "sources-behind", about: "OpenSSH, package sources that get the fixed version later",
		skip: map[string]string{"apt": "apt tells what its sources have, see no-security-source"},
		make: func(h *host) { h.root("rm /etc/yum.repos.d/updates.repo") },
		before: func(h *host, plan core.RemediationPlan) {
			if out, status := h.terminal().typeCommand(plan.Commands[0]); status == "0" {
				h.t.Fatalf("exit status 0 although the sources do not have the fixed version:\n%s", out)
			}
			h.updates()
		},
	})
	// fixed replaces what the advisories say about OpenSSH: attackers use its hole, and a later version than the newest one
	// ends it, or none.
	fixed := func(h *host, version string) {
		events := []any{map[string]string{"introduced": "0"}}
		if version != "" {
			events = append(events, map[string]string{"fixed": version})
		}
		h.sync(func(vulnerability map[string]any) {
			for _, a := range vulnerability["affected"].([]any) {
				if a := a.(map[string]any); a["package"].(map[string]any)["name"] == "openssh" {
					a["ranges"] = []any{map[string]any{"type": "ECOSYSTEM", "events": events}}
				}
			}
		}, "CVE-2026-3497", "CVE-2026-106552")
	}
	outdated("", loaded("sshd", "/sshd"), setup{
		name: "openssh-unfixed", about: "OpenSSH, up to date, with a hole that attackers use and nobody has fixed yet, on a server that accepts passwords",
		skip:     map[string]string{"dnf": "Rocky Linux publishes a hole together with the fixed version"},
		make:     func(h *host) { fixed(h, "") },
		withheld: "no_fix_yet",
		resolve: func(h *host, _ core.PlanNote) {
			// The note points at another finding. Its commands must be there.
			found := h.audit()
			ours := found[slices.IndexFunc(found, func(f core.Finding) bool { return f.Remediation.TemplateID == remediation.TemplateNDAY01UpgradePackage })]
			if notes := ours.Remediation.Before; len(notes) != 2 || notes[1].Code != "tighten_login" {
				h.t.Fatalf("the notes are %+v", notes)
			}
			i := slices.IndexFunc(found, func(f core.Finding) bool { return f.Remediation.TemplateID == remediation.TemplateZT02SSHKeysOnly })
			if i < 0 {
				h.t.Fatalf("no finding about passwords in\n%s", list(found))
			}
			for _, c := range slices.Concat(found[i].Remediation.Commands, found[i].Remediation.Confirm) {
				h.typeOnHost(c)
			}
			// The fixed version comes out. It is the present one with another number and one more byte.
			fixed(h, strings.TrimSpace(h.root(`
				cd /opt/updates && v=$(dpkg-deb -f openssh-server_*.deb Version) && mkdir /opt/fixed
				for p in openssh-client openssh-server openssh-sftp-server; do
					dpkg-deb -R ${p}_*.deb /tmp/$p && sed -i "s/$v/$v+lab/" /tmp/$p/DEBIAN/control
					[ $p != openssh-server ] || echo >> /tmp/$p/usr/sbin/sshd
					dpkg-deb -b /tmp/$p /opt/fixed >/dev/null
				done
				package-source /opt/fixed
				echo 'deb [trusted=yes] file:/opt/fixed ./' > /etc/apt/sources.list.d/updates.list && apt-get update -qq
				echo "$v+lab"`)))
		},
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
		name: "kernel", about: "Linux kernel (stand-in packages with the names of the real ones), on a server that still has the collector of KYUU 0.7.1",
		unread: []string{core.AdvisoriesPart, core.KernelPart},
		make: func(h *host) {
			old, err := exec.Command("git", "show", "v0.7.1:scripts/kyuu-readonly-collect.sh").Output()
			file := filepath.Join(h.t.TempDir(), "kyuu-readonly-collect.sh")
			if err := cmp.Or(err, os.WriteFile(file, old, 0o755), os.RemoveAll(h.intel())); err != nil {
				h.t.Fatal(err)
			}
			h.docker("cp", "-q", file, h.name+":/usr/local/bin/")
		},
		reads: func(h *host) {
			h.connect()
			h.advisories()
		},
		after: restartServer,
	})
}

// outdated adds a setup in which a host runs the old version of a program. runs tells the version that is running.
func outdated(program string, runs func(h *host) (string, error), s setup) {
	// Holes that are used in attacks have a rule of their own.
	s.template, s.rule, s.asset = remediation.TemplateNDAY01UpgradePackage, "nday.", cmp.Or(s.asset, ":pkg:")
	old, change := &sync.Map{}, s.make
	s.make = func(h *host) {
		h.advisories()
		h.updates()
		if program != "" {
			h.old(program)
		}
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

// sshUnit is the service of sshd.
func (h *host) sshUnit() string {
	if h.apt() {
		return "ssh"
	}
	return "sshd"
}

// intel is the directory of the administrator for what kyuu intel sync fetches.
func (h *host) intel() string { return filepath.Join(h.lab.dir, h.work, ".kyuu", "intel") }

// advisories gives the administrator what kyuu intel sync would fetch.
func (h *host) advisories() {
	h.t.Helper()
	h.sync(nil)
}

// sync does so after change had each advisory, and with the CVE IDs of holes that attackers use.
func (h *host) sync(change func(vulnerability map[string]any), used ...string) {
	h.t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "advisories.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	var osv struct {
		SchemaVersion   string           `json:"schema_version"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &osv); err != nil {
		h.t.Fatal(err)
	}
	systems := map[string]bool{}
	for _, v := range osv.Vulnerabilities {
		if change != nil {
			change(v)
		}
		for _, a := range v["affected"].([]any) {
			systems[strings.TrimSuffix(a.(map[string]any)["package"].(map[string]any)["ecosystem"].(string), ":LTS")] = true
		}
	}
	kev := []map[string]string{{"cveID": "CVE-2026-123158"}} // of sshd, and Debian calls it unimportant
	for _, id := range used {
		kev = append(kev, map[string]string{"cveID": id})
	}
	if err := os.MkdirAll(h.intel(), 0o755); err != nil {
		h.t.Fatal(err)
	}
	for name, doc := range map[string]any{
		"osv_sync.json":  osv,
		"kev_sync.json":  map[string]any{"vulnerabilities": kev},
		"sync_meta.json": map[string]any{"entries": map[string]any{"osv": map[string]any{"synced_at": time.Now(), "count": len(osv.Vulnerabilities), "systems": systems}}},
	} {
		raw, err := json.Marshal(doc)
		if err != nil {
			h.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(h.intel(), name), raw, 0o644); err != nil {
			h.t.Fatal(err)
		}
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

// old puts the old version of a program in the place of the one that the image has. "early" stands for OpenSSL and OpenSSH.
func (h *host) old(program string) {
	h.t.Helper()
	if program == "early" {
		if h.apt() {
			h.old("openssl")
			h.old("openssh")
			return
		}
		h.root("rpm -e --nodeps openssl-fips-provider 2>/dev/null || true") // a package of its own since 9.6
	}
	if h.apt() {
		h.root("DEBIAN_FRONTEND=noninteractive dpkg -i /opt/old/" + program + "/*.deb >/dev/null")
	} else {
		// curl of the image asks for the OpenSSL that it was built with.
		h.root("rpm -U --force --nodeps --quiet /opt/old/" + program + "/*.rpm")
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
		if service == "sshd" {
			unit = h.sshUnit()
		}
		return h.tryRoot(fmt.Sprintf(`
			for f in /proc/$(systemctl show -p MainPID --value %s)/map_files/*; do
				case "$(readlink "$f")" in *%s*) sha256sum < "$f"; exit 0;; esac
			done
			exit 1`, unit, file))
	}
}
