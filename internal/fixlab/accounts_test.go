//go:build fixlab

package fixlab

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// adminGroup is the group whose members sudo gives every right.
const adminGroup = `"$(getent group sudo >/dev/null && echo sudo || echo wheel)"`

// Keys that nobody told kyuu about. It knows the one of the administrator, whose name is ops too.
func init() {
	orphan := func(s setup) {
		s.template, s.rule, s.variant = remediation.TemplateID01RemoveOrphanSSHKey, "identity.orphan_ssh_key_privileged", "authorized_keys"
		user, make := strings.TrimPrefix(s.asset, ":user:"), s.make
		s.make = func(h *host) { h.trust("ops"); make(h) }
		s.attack = func(h *host) error { return h.logIn(user, "/lab/old") }
		setups = append(setups, s)
	}
	orphan(setup{name: "next-to-admin", about: "a stranger's key, with options, next to that of the administrator", asset: ":user:ops",
		make: func(h *host) { h.addKey(`from="*",no-agent-forwarding old`, "ops", "/home/ops/.ssh/authorized_keys") }})
	orphan(setup{name: "root-only", about: "a stranger's key for root, on a server without sudo", asset: ":user:root", base: rootOnly,
		make: func(h *host) { h.addKey("old", "root", "/root/.ssh/authorized_keys") }})
	orphan(setup{name: "second-admin", about: "the only key of a second administrator, in /etc/ssh/authorized_keys", asset: ":user:alex",
		make: func(h *host) {
			h.sshd("AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/authorized_keys/%u")
			h.root("mkdir /etc/ssh/authorized_keys; useradd -m -s /bin/bash alex; usermod -aG " + adminGroup + " alex")
			h.addKey("old", "alex", "/etc/ssh/authorized_keys/alex")
		}})
	orphan(setup{name: "locked-file", about: "a stranger's key in a file that chattr locks, and an administrator without a key", asset: ":user:ops",
		make: func(h *host) {
			h.root("rm /home/ops/.ssh/authorized_keys")
			h.key = ""
			h.addKey("old", "ops", "/home/ops/.ssh/authorized_keys")
			h.root("chattr +ia /home/ops/.ssh/authorized_keys; chattr +i /home/ops/.ssh")
			// Docker cannot delete a locked file on every disk.
			h.t.Cleanup(func() { _, _ = h.tryRoot("chattr -i /home/ops/.ssh; chattr -ia /home/ops/.ssh/authorized_keys") })
		}})
	// Without this key nobody could administer the server.
	orphan(setup{name: "last-key", about: "the only key that lets an administrator in", asset: ":user:ops", withheld: "last_way_in",
		make: func(h *host) {
			h.sshd("PasswordAuthentication no")
			h.root("rm /home/ops/.ssh/authorized_keys")
			h.addKey("old", "ops", "/home/ops/.ssh/authorized_keys")
			h.key = "/lab/old"
		},
		resolve: func(h *host, n core.PlanNote) {
			defer lock(h.lab.id + "-laptop-key")() // all hosts of a lab share the laptop
			h.typeKyuu(`eval "$(ssh-agent)" && ssh-add -q /lab/old`, n.Args["command"])
			h.key = "/root/.ssh/id_ed25519"
		}})
}

// Accounts that sudo gives every right without asking for the password.
func init() {
	sudo := func(s setup) {
		s.template, s.rule = remediation.TemplateID02RevokeNopasswdSudo, "identity.nopasswd_sudo_legacy_account"
		user := strings.TrimPrefix(s.asset, ":user:")
		s.attack = func(h *host) error { _, err := h.tryRoot("runuser -u " + user + " -- sudo -kn true"); return err }
		if s.works == nil {
			s.works = canBecomeRoot
		}
		setups = append(setups, s)
	}
	// Without the rule ops has no right to use sudo, and somebody else has a rule in the same file.
	sudo(setup{name: "own-file", about: "/etc/sudoers.d/ops with rules for two accounts", asset: ":user:ops", variant: "sudoers.d",
		make: func(h *host) {
			h.root(`gpasswd -d ops ` + adminGroup + ` >/dev/null; useradd -m deploy
				printf 'ops ALL=(ALL) NOPASSWD:ALL\ndeploy ALL=(root) NOPASSWD: /usr/bin/systemctl --version\n' > /etc/sudoers.d/ops; chmod 440 /etc/sudoers.d/ops`)
		},
		works: func(h *host) error {
			if _, err := h.tryRoot("runuser -u deploy -- sudo -kn /usr/bin/systemctl --version"); err != nil {
				return err
			}
			return canBecomeRoot(h)
		}})
	sudo(setup{name: "end-of-sudoers", about: "a rule at the end of /etc/sudoers", asset: ":user:ops", variant: "sudoers",
		make: func(h *host) { h.root("echo 'ops ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers") }})
	sudo(setup{name: "group", about: "a rule for the group of the administrators", asset: ":user:ops", variant: "sudoers.d",
		make: func(h *host) {
			h.root(`echo '%'` + adminGroup + `' ALL=(ALL:ALL) NOPASSWD: ALL' > /etc/sudoers.d/admins; chmod 440 /etc/sudoers.d/admins`)
		}})
	sudo(setup{name: "service", about: "the account of a web application, without a password", asset: ":user:web", variant: "sudoers.d",
		make: func(h *host) {
			h.root(`useradd -r -s /usr/sbin/nologin web; echo 'web ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/web; chmod 440 /etc/sudoers.d/web`)
		}})
	// Nobody could become root any more.
	sudo(setup{name: "cloud-user", about: "the user of a cloud image, without a password", asset: ":user:ops", variant: "sudoers.d", withheld: "last_admin",
		make: func(h *host) {
			h.root("usermod -p '!' ops; echo 'ops ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-cloud-init-users; chmod 440 /etc/sudoers.d/90-cloud-init-users")
		},
		works: func(h *host) error {
			if canBecomeRoot(h) == nil {
				return nil
			}
			_, err := h.tryRoot("runuser -u ops -- sudo -kn true")
			return err
		},
		resolve: func(h *host, n core.PlanNote) {
			t := h.terminal()
			t.answers = map[*regexp.Regexp]string{regexp.MustCompile(`(?m)^New password: `): adminPassword, regexp.MustCompile(`Retype new password: `): adminPassword}
			if out, status := t.typeCommand(n.Args["command"]); status != "0" {
				h.t.Fatalf("exit status %s of\n%s\n%s", status, n.Args["command"], out)
			}
		}})
}

// canBecomeRoot reports whether sudo gives the administrator root for the password.
func canBecomeRoot(h *host) error {
	_, err := h.tryRoot(fmt.Sprintf("echo '%s' | runuser -u ops -- sudo -kS true", adminPassword))
	return err
}

// Accounts that nobody needs.
func init() {
	unused := func(s setup) {
		s.template, s.variant = remediation.TemplateID03DisableLegacyAccount, "usermod"
		setups = append(setups, s)
	}
	guess := func(user string) func(h *host) error {
		return func(h *host) error {
			_, err := h.stranger(logInWithPassword(user, "lab-only-test", "$V4"))
			return err
		}
	}
	addTest := `useradd -m -s /bin/bash test && echo 'test:lab-only-test' | chpasswd`
	unused(setup{name: "test-account", about: "a test account with a password", rule: "identity.legacy_account_naming", asset: ":user:test",
		make: func(h *host) { h.root(addTest) }, attack: guess("test")})
	unused(setup{name: "admin", about: "a test account with every right, next to the administrator", rule: "identity.legacy_account_naming", asset: ":user:test",
		make: func(h *host) { h.root(addTest + "; usermod -aG " + adminGroup + " test") }, attack: guess("test"),
		before: func(h *host, plan core.RemediationPlan) {
			if n := plan.Before[0]; n.Code != "other_admin" || !strings.HasSuffix(n.Args["login"], " ops@"+h.login) {
				h.t.Fatalf("the plan does not say to log in as ops: %+v", plan.Before)
			}
		}})
	unused(setup{name: "service", about: "a test account that runs a program", rule: "identity.legacy_account_naming", asset: ":user:test",
		make: func(h *host) {
			h.root(addTest + `
				printf '[Service]\nUser=test\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/app.service
				systemctl enable -q --now app
				echo '0 4 * * * test true' > /etc/cron.d/app`)
		},
		attack: guess("test"),
		works:  func(h *host) error { _, err := h.tryRoot("systemctl is-active app && pgrep -u test sleep"); return err },
		before: func(h *host, plan core.RemediationPlan) {
			if plan.Before[0].Code != "cron_stops" || plan.After[0].Code != "programs_stay" || plan.After[0].Args["programs"] != "sleep" {
				h.t.Fatalf("the plan does not say what uses the account: %+v %+v", plan.Before, plan.After)
			}
		}})
	unused(setup{name: "former-colleague", about: "an account with a key, not used for 100 days", rule: "identity.stale_account", asset: ":user:alex",
		skip: map[string]string{"ubuntu-26.04": noLastlog, "debian-13": noLastlog},
		make: func(h *host) {
			h.root("useradd -m -s /bin/bash alex; install -d -m 700 -o alex -g alex /home/alex/.ssh")
			h.addKey("old", "alex", "/home/alex/.ssh/authorized_keys")
			h.lastLogin("alex", 100*24*time.Hour)
		},
		attack: func(h *host) error { defer h.lastLogin("alex", 100*24*time.Hour); return h.logIn("alex", "/lab/old") }})
	// The key of ops is unknown, so the test account may be the one that the administrator uses.
	unused(setup{name: "no-admin-known", about: "a test account, and no administrator whose key is known", rule: "identity.legacy_account_naming", asset: ":user:test",
		withheld: "no_other_admin",
		make: func(h *host) {
			h.sshd("PasswordAuthentication no")
			h.addKey("old", "ops", "/home/ops/.ssh/authorized_keys")
			h.trust("old")
			h.root("sed -i '/ old$/d' /home/ops/.ssh/authorized_keys\n" + addTest)
		},
		resolve: func(h *host, _ core.PlanNote) {
			h.root("useradd -m -s /bin/bash alex; echo 'alex:lab-only-alex' | chpasswd; usermod -aG " + adminGroup + " alex; install -d -m 700 -o alex -g alex /home/alex/.ssh")
			h.addKey("old", "alex", "/home/alex/.ssh/authorized_keys")
		}})
}

const noLastlog = "no record of the last login"

// lastLogin makes the last login of an account look like that long ago.
func (h *host) lastLogin(user string, ago time.Duration) {
	h.t.Helper()
	h.root(fmt.Sprintf(`python3 - "$(id -u %s)" %d <<'EOF'
import os, platform, struct, sys
login = struct.Struct('<i32s256s' if platform.machine() == 'x86_64' else '<q32s256s')
with open('/var/log/lastlog', 'r+b' if os.path.exists('/var/log/lastlog') else 'w+b') as f:
    f.seek(int(sys.argv[1]) * login.size)
    f.write(login.pack(int(sys.argv[2]), b'pts/0', b'192.0.2.50'))
EOF
	# Fedora keeps them in a database, which takes over what such a file holds.
	if ! command -v lastlog >/dev/null && command -v lastlog2 >/dev/null; then lastlog2 --import /var/log/lastlog; rm /var/log/lastlog; fi`, user, time.Now().Add(-ago).Unix()))
}

// sshd puts a line in front of the settings of sshd, where it counts more than the others.
func (h *host) sshd(line string) {
	h.t.Helper()
	h.root("sed -i '1i " + line + "' /etc/ssh/sshd_config; systemctl reload ssh 2>/dev/null || systemctl reload sshd")
}

// addKey puts a key of the laptop, with options in front of its name if there are any, into a file of an account.
func (h *host) addKey(key, owner, file string) {
	h.t.Helper()
	fields := strings.Split(key, " ")
	name := fields[len(fields)-1]
	h.root(fmt.Sprintf("cat >> %[1]s <<'EOF'\n%[2]s\nEOF\nchown %[3]s: %[1]s && chmod 600 %[1]s",
		file, strings.TrimSuffix(key, name)+h.lab.publicKey(h.t, name), owner))
}

// logIn opens a login with a key of the laptop.
func (h *host) logIn(user, key string) error {
	_, err := h.tryLaptop(fmt.Sprintf("ssh -i %s -o UserKnownHostsFile=/lab/%s/known_hosts -o BatchMode=yes -o ConnectTimeout=5 %s@%s true", key, h.work, user, h.v4))
	return err
}

// trust tells kyuu that a key on the host is known, with the command that the first audit gives.
func (h *host) trust(key string) {
	h.t.Helper()
	for _, f := range h.audit() {
		for _, n := range f.Remediation.Before {
			if n.Code == "trust_key" && strings.HasSuffix(n.Args["key"], "("+key+")") {
				h.typeKyuu(n.Args["command"])
				return
			}
		}
	}
	h.t.Fatalf("the audit does not say how to trust the key %s", key)
}

// typeKyuu types commands into a terminal of the laptop, in the directory where kyuu was set up for this host.
func (h *host) typeKyuu(commands ...string) {
	h.t.Helper()
	t := h.laptopTerminal()
	for _, c := range slices.Concat([]string{"cd /lab/" + h.work + " && PATH=/lab:$PATH"}, commands) {
		if out, status := t.typeCommand(c); status != "0" {
			h.t.Fatalf("exit status %s of\n%s\n%s", status, c, out)
		}
	}
}
