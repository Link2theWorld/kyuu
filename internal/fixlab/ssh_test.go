//go:build fixlab

package fixlab

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

var (
	noUFW       = map[string]string{"dnf": "Red Hat systems use firewalld"}
	noFirewalld = map[string]string{"apt": "Debian and Ubuntu use ufw"}
)

func init() {
	ssh := func(s setup) {
		s.template, s.rule, s.asset = remediation.TemplateZT02SSHRestrictTailscale, "zt02.public_ssh", ":tcp:22"
		s.attack = func(h *host) error { return h.open(22) }
		s.closes = []string{fromStranger + " 22", fromStranger6 + " 22"}
		setups = append(setups, s)
	}

	// Without a tunnel there is nothing to run: the commands would lock the administrator out.
	ssh(setup{name: "ufw-port", about: "ufw allow 22/tcp, no tunnel", skip: noUFW, make: ufw("allow 22/tcp"), withheld: "need_tunnel"})
	ssh(setup{name: "ufw-openssh", about: "ufw allow OpenSSH, no tunnel", skip: noUFW, make: ufw("allow OpenSSH"), withheld: "need_tunnel"})
	ssh(setup{name: "firewalld", about: "firewalld, no tunnel", skip: noFirewalld, make: firewalld(), withheld: "need_tunnel"})
	ssh(setup{name: "open", about: "no firewall, no tunnel", make: func(*host) {}, withheld: "need_tunnel"})

	tunnel := func(s setup, firewall func(h *host)) {
		s.make = wireGuardLater(firewall)
		s.before = func(h *host, plan core.RemediationPlan) {
			h.login = h.tunnel
			if plan.Before[0].Code != "login_over_tunnel" || !strings.Contains(plan.Before[0].Text, h.login) {
				h.t.Fatalf("the plan does not say to log in over the tunnel: %+v", plan.Before)
			}
		}
		s.after = func(h *host, plan core.RemediationPlan) {
			i := slices.IndexFunc(plan.After, func(n core.PlanNote) bool { return n.Code == "kyuu_over_tunnel" })
			if i < 0 {
				h.t.Fatalf("the plan does not say where kyuu has to log in from now on: %+v", plan.After)
			}
			h.laptop(fmt.Sprintf("cd /lab/%s && grep -q 'host: %[2]s$' kyuu.yaml && sed -i 's/host: %[2]s$/host: %[3]s/' kyuu.yaml",
				h.work, plan.After[i].Args["old"], plan.After[i].Args["new"]))
		}
		ssh(s)
	}
	tunnel(setup{name: "tunnel-ufw", about: "ufw allow OpenSSH, WireGuard", skip: noUFW, variant: "ufw"}, ufw("allow OpenSSH"))
	tunnel(setup{name: "tunnel-ufw-limit", about: "ufw limit 22/tcp, WireGuard", skip: noUFW, variant: "ufw"}, ufw("limit 22/tcp"))
	tunnel(setup{name: "tunnel-ufw-range", about: "ufw allow 20:25/tcp, WireGuard", skip: noUFW, variant: "nft"}, ufw("allow 20:25/tcp"))
	tunnel(setup{name: "tunnel-firewalld", about: "firewalld, WireGuard", skip: noFirewalld, variant: "firewalld"}, firewalld())
	tunnel(setup{name: "tunnel-open", about: "no firewall, WireGuard", variant: "nft"}, func(*host) {})
}

func init() {
	keysOnly := func(s setup) {
		s.template, s.rule, s.asset = remediation.TemplateZT02SSHKeysOnly, "zt02.ssh_password_login", ":tcp:22"
		s.attack = func(h *host) error {
			_, err := h.stranger(logInWithPassword(h.user, adminPassword, "$V4"))
			return err
		}
		if s.before == nil {
			s.before = tryTheKey
		}
		setups = append(setups, s)
	}
	const reload = "\nsystemctl reload ssh 2>/dev/null || systemctl reload sshd\n"
	keysOnly(setup{name: "defaults", about: "sshd as installed"})
	keysOnly(setup{name: "cloud-init", about: "PasswordAuthentication yes in 50-cloud-init.conf", variant: "sshd_config.d",
		skip: map[string]string{"rocky-8": "sshd of Rocky Linux 8 reads no sshd_config.d"},
		make: func(h *host) {
			h.root(`echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/50-cloud-init.conf
				useradd -m -s /bin/bash web && echo 'web:lab-only-web' | chpasswd` + reload)
		},
		before: func(h *host, plan core.RemediationPlan) {
			tryTheKey(h, plan)
			if !slices.ContainsFunc(plan.Before, func(n core.PlanNote) bool { return n.Code == "loses_login" && n.Args["accounts"] == "web" }) {
				h.t.Fatalf("the plan does not say that web has no key: %+v", plan.Before)
			}
		}})
	keysOnly(setup{name: "no-include", about: "sshd_config without Include", variant: "sshd_config",
		make: func(h *host) { h.root("sed -i '/^Include/d' /etc/ssh/sshd_config" + reload) }})
	keysOnly(setup{name: "pam", about: "PasswordAuthentication no, and PAM still asks for the password", variant: "sshd_config",
		make: func(h *host) {
			h.root("sed -i '1i PasswordAuthentication no\\nChallengeResponseAuthentication yes' /etc/ssh/sshd_config" + reload)
		}})
	// The fix would turn off the code too, and then nobody gets in.
	keysOnly(setup{name: "key-and-code", about: "AuthenticationMethods: a key and a code, or the password", withheld: "auth_methods",
		make: func(h *host) {
			h.root("sed -i '1i AuthenticationMethods publickey,keyboard-interactive password' /etc/ssh/sshd_config\n" +
				"printf 'Match User kyuu-ro\\nAuthenticationMethods publickey\\n' >> /etc/ssh/sshd_config" + reload)
			h.key = ""
		}})
	keysOnly(setup{name: "unconfirmed", about: "sshd as installed, and nobody confirms the change", patient: true})
	keysOnly(setup{name: "root-only", about: "root logs in, sudo is not installed", base: rootOnly})
	keysOnly(setup{name: "no-key", about: "nobody has a key", withheld: "need_key",
		make: func(h *host) { h.root("rm /home/" + adminUser + "/.ssh/authorized_keys"); h.key = "" },
		resolve: func(h *host, n core.PlanNote) {
			defer lock(h.lab.id + "-laptop-key")() // all hosts of a lab share the laptop
			h.typeOnLaptop(n.Args["command"])
			h.key = "/root/.ssh/id_ed25519"
		}})
}

func init() {
	passwordRefused := func(h *host) error {
		if _, err := h.stranger(logInWithPassword(h.user, adminPassword, "$V4")); err == nil {
			return errors.New("sshd takes passwords again")
		}
		return nil
	}
	setups = append(setups, setup{
		template: remediation.TemplateKeepChange, name: "ssh-keys", about: "sshd takes keys only, and nobody confirmed that",
		rule: "fix.unconfirmed", asset: ":kyuu-undo-ssh-keys",
		make: func(h *host) {
			found := h.audit()
			i := slices.IndexFunc(found, func(f core.Finding) bool { return f.RuleID == "zt02.ssh_password_login" })
			if i < 0 {
				h.t.Fatalf("sshd takes passwords, and kyuu audit reports only:\n%s", list(found))
			}
			for _, c := range found[i].Remediation.Commands {
				if out, status := h.terminal().typeCommand(c); status != "0" {
					h.t.Fatalf("exit status %s of\n%s\n%s", status, c, out)
				}
			}
		},
		// What is left to end is the service that undoes the change.
		attack: func(h *host) error {
			_, err := h.tryRoot("ls /etc/systemd/system/kyuu-undo-ssh-keys.service")
			return err
		},
		works: passwordRefused,
	})
}

// rootOnly leaves root as the only account that logs in, the way many providers hand out a server.
func rootOnly(h *host) {
	h.user = "root"
	h.root(fmt.Sprintf(`
		install -d -m 700 /root/.ssh && mv /home/%[1]s/.ssh/authorized_keys /root/.ssh/authorized_keys && chown root:root /root/.ssh/authorized_keys
		echo 'PS1="%[3]s"' >> /root/.bashrc
		echo 'root:%[2]s' | chpasswd && userdel -r %[1]s 2>/dev/null
		sed -i '1i PermitRootLogin yes' /etc/ssh/sshd_config
		systemctl reload ssh 2>/dev/null || systemctl reload sshd
		if command -v apt-get >/dev/null; then SUDO_FORCE_REMOVE=yes apt-get purge -y -qq '^sudo' >/dev/null 2>&1; else rpm -e --nodeps sudo; fi
		! command -v sudo`, adminUser, adminPassword, prompt))
}

// tryTheKey types the command with which the plan has the administrator check the key.
func tryTheKey(h *host, plan core.RemediationPlan) {
	h.t.Helper()
	options, ok := strings.CutPrefix(plan.Before[0].Args["login"], "ssh ")
	if plan.Before[0].Code != "login_with_key" || !ok || !strings.HasSuffix(options, h.user+"@"+h.login) {
		h.t.Fatalf("the plan does not say to check the key: %+v", plan.Before)
	}
	h.laptop(fmt.Sprintf("ssh -i %s -o UserKnownHostsFile=/lab/%s/known_hosts -o BatchMode=yes %s true", h.key, h.work, options))
}

func tunnelAddress(h *host, end int) string { return fmt.Sprintf("10.9.%d.%d", h.n, end) }

// wireGuard connects the administrator's laptop to the host. The tunnel comes up at every boot.
func wireGuard(h *host) {
	h.tunnel = tunnelAddress(h, 1)
	dev := fmt.Sprintf("wg%d", h.n)
	h.laptop(fmt.Sprintf(`cd /lab/%s && umask 077 && wg genkey > wg-host && wg genkey > wg-laptop`, h.work))
	key := func(name, filter string) string {
		return strings.TrimSpace(h.laptop(fmt.Sprintf("cd /lab/%s && cat %s%s", h.work, name, filter)))
	}
	h.root(fmt.Sprintf(`
		install -d -m 700 /etc/wireguard
		printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' > /etc/wireguard/wg0.conf
		if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then ufw allow 51820/udp; fi
		if systemctl is-active -q firewalld; then firewall-cmd -q --add-port=51820/udp; firewall-cmd -q --permanent --add-port=51820/udp; fi
		systemctl enable -q --now wg-quick@wg0`,
		key("wg-host", ""), tunnelAddress(h, 1), key("wg-laptop", " | wg pubkey"), tunnelAddress(h, 2)))
	// The laptop notices a restart of the host after 15 seconds. This is what its owner does before that.
	h.rejoin = func() { h.laptop(fmt.Sprintf("ip link set %[1]s down && ip link set %[1]s up", dev)) }
	h.laptop(fmt.Sprintf(`ip link add %[1]s type wireguard && ip addr add %[2]s/24 dev %[1]s
		wg set %[1]s private-key /lab/%[3]s/wg-laptop peer '%[4]s' endpoint %[5]s:51820 allowed-ips %[6]s/32 persistent-keepalive 5 && ip link set %[1]s up`,
		dev, tunnelAddress(h, 2), h.work, key("wg-host", " | wg pubkey"), h.v4, tunnelAddress(h, 1)))
}
