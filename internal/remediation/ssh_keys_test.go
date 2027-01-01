package remediation_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func TestSSHKeysOnly(t *testing.T) {
	user := func(name string, uid int, groups ...string) core.Fact {
		return hostFact("host.user", name, map[string]any{"username": name, "uid": uid, "groups": groups, "interactive_shell": true, "has_password": true})
	}
	key := func(name string) core.Fact {
		return hostFact("host.authorized_key", name, map[string]any{"username": name, "path": "/home/" + name + "/.ssh/authorized_keys", "fingerprint": "SHA256:" + name})
	}
	sshd := func(more map[string]any) core.Fact {
		data := map[string]any{"ports": []int{22}, "password_auth": true, "pubkey_auth": true, "root_login": "without-password", "include_dir": true}
		for k, v := range more {
			data[k] = v
		}
		return hostFact("host.sshd", "web", data)
	}
	host := func(more ...core.Fact) []core.Fact {
		return append(sshHost("ubuntu", "", nil, networkFact("eth0 203.0.113.10/24")), more...)
	}
	for name, tc := range map[string]struct {
		facts   []core.Fact
		variant string
		want    []string // in this order
		undo    string
		notes   string
		text    string // in a note
	}{
		"settings of their own file": {
			facts: host(sshd(nil), user("ops", 1000, "sudo"), key("ops")), variant: "sshd_config.d",
			want: []string{
				"ExecStart=-/usr/bin/env rm -f /etc/ssh/sshd_config.d/00-kyuu.conf\nExecStart=-/usr/bin/env systemctl try-reload-or-restart ssh\n", "systemd-run",
				"PasswordAuthentication no\nKbdInteractiveAuthentication no\n", "| sudo tee /etc/ssh/sshd_config.d/00-kyuu.conf",
				"sudo sshd -t &&", "sudo sshd -T | grep -ix 'passwordauthentication no' &&", "sudo sshd -T | grep -ix 'kbdinteractiveauthentication no' &&",
				"sudo systemctl try-reload-or-restart ssh",
			},
			undo:  "sudo rm -f /etc/ssh/sshd_config.d/00-kyuu.conf &&\n  sudo systemctl try-reload-or-restart ssh",
			notes: "login_with_key", text: "ssh -o PasswordAuthentication=no ops@203.0.113.10",
		},
		"sshd_config without Include": {
			facts: host(sshd(map[string]any{"include_dir": false}), user("ops", 1000, "sudo"), key("ops")), variant: "sshd_config",
			want: []string{
				`/^# kyuu-begin/,/^# kyuu-end/d`, "systemd-run",
				"sudo sed -i '/^# kyuu-begin/,/^# kyuu-end/d' /etc/ssh/sshd_config &&",
				`sudo sed -i '1i # kyuu-begin\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n# kyuu-end' /etc/ssh/sshd_config &&`, "sudo sshd -t",
			},
			undo: "sudo sed -i '/^# kyuu-begin/,/^# kyuu-end/d' /etc/ssh/sshd_config &&", notes: "login_with_key",
		},
		// Before OpenSSH 8.7 this setting overrides KbdInteractiveAuthentication.
		"ChallengeResponseAuthentication": {
			facts: host(sshd(map[string]any{"include_dir": false, "challenge_response": true}), user("ops", 1000, "sudo"), key("ops")), variant: "sshd_config",
			want:  []string{`1i # kyuu-begin\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\n# kyuu-end'`},
			notes: "login_with_key",
		},
		"a key and a code, or a password": {
			facts: host(sshd(map[string]any{"authenticationmethods": "publickey,keyboard-interactive password"}), user("ops", 1000, "sudo"), key("ops")), notes: "auth_methods",
			text: "is publickey,keyboard-interactive password. Put publickey into every list",
		},
		"a key alone is one way in": {
			facts:   host(sshd(map[string]any{"authenticationmethods": "publickey password"}), user("ops", 1000, "sudo"), key("ops")),
			variant: "sshd_config.d", notes: "login_with_key",
		},
		"another port": {
			facts:   host(sshd(map[string]any{"ports": []int{2222}}), user("root", 0), key("root")),
			variant: "sshd_config.d", notes: "login_with_key", text: "ssh -p 2222 -o PasswordAuthentication=no root@203.0.113.10",
		},
		"accounts without a key": {
			facts:   host(sshd(nil), user("ops", 1000, "sudo"), key("ops"), user("ftp", 1001), user("web", 1002)),
			variant: "sshd_config.d", notes: "login_with_key,loses_login", text: "ftp, web",
		},
		"Match blocks": {
			facts:   host(sshd(map[string]any{"match_blocks": 2}), user("ops", 1000, "sudo"), key("ops")),
			variant: "sshd_config.d", notes: "login_with_key",
		},
		// Whoever logs in with a password now would be locked out.
		"no administrator has a key": {
			facts: host(sshd(nil), user("web", 1002), key("web"), user("ops", 1000, "sudo")), notes: "need_key",
			text: "[ -e ~/.ssh/id_ed25519 ] || ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 && ssh-copy-id -i ~/.ssh/id_ed25519.pub ops@203.0.113.10",
		},
		"root has a key and may not log in": {
			facts: host(sshd(map[string]any{"root_login": "no"}), user("root", 0), key("root"), user("ops", 1000, "sudo")), notes: "need_key", text: ".pub ops@203.0.113.10",
		},
		"keys turned off": {facts: host(sshd(map[string]any{"pubkey_auth": false}), user("ops", 1000, "sudo"), key("ops")), notes: "keys_off"},
		"no systemd": {
			facts: host(sshd(nil), user("ops", 1000, "sudo"), key("ops"), hostFact("host.services", "web", map[string]any{"init": "openrc"})), notes: "need_systemd",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := core.Finding{RuleID: "zt02.ssh_password_login", Asset: core.Asset{ID: "web:tcp:22", Host: "web", Name: "ssh"}}
			plan := remediation.AttachRemediations(nil, []core.Finding{f}, tc.facts)[0].Remediation
			if plan.TemplateID != remediation.TemplateZT02SSHKeysOnly || plan.Variant != tc.variant || noteCodes(plan) != tc.notes {
				t.Fatalf("%s %q with the notes %q, want %q with %q", plan.TemplateID, plan.Variant, noteCodes(plan), tc.variant, tc.notes)
			}
			commands := strings.Join(plan.Commands, "\n")
			if (commands == "") != (tc.variant == "") || (len(plan.Confirm) == 0) != (tc.variant == "") {
				t.Fatalf("commands %q, confirm %q", plan.Commands, plan.Confirm)
			}
			rest := commands
			for _, w := range tc.want {
				_, after, ok := strings.Cut(rest, w)
				if !ok {
					t.Fatalf("%q missing or out of order in\n%s", w, commands)
				}
				rest = after
			}
			if undo := strings.Join(plan.Undo, "\n"); !strings.Contains(undo, tc.undo) {
				t.Errorf("undo = %q, want %q", undo, tc.undo)
			}
			var text string
			for _, n := range append(plan.Before, plan.After...) {
				text += n.Text + "\n"
			}
			if !strings.Contains(text, tc.text) {
				t.Errorf("notes lack %q:\n%s", tc.text, text)
			}
		})
	}
}

// Whoever put an unknown key on the host would be the only one left who gets in, and the key of the audits is in the
// vault, where nobody can log in with it.
func TestKeysThatAreNoWayIn(t *testing.T) {
	login := core.Finding{RuleID: "zt02.ssh_password_login", Asset: core.Asset{ID: "web:tcp:22", Host: "web"}}
	unknown := core.Finding{RuleID: "identity.orphan_ssh_key_privileged", Asset: core.Asset{ID: "web:user:ops", Host: "web", Name: "ops"},
		Evidence: map[string]any{"username": "ops", "key_fingerprint": "SHA256:old", "unknown_fingerprints": []string{"SHA256:old"}}}
	elsewhere := unknown
	elsewhere.Asset.Host = "db"
	facts := sshHost("ubuntu", "", nil, networkFact("eth0 203.0.113.10/24"),
		hostFact("host.sshd", "web", map[string]any{"ports": []int{22}, "password_auth": true, "pubkey_auth": true, "root_login": "no", "include_dir": true}),
		person("ops", 1000, sudoer))
	for name, tc := range map[string]struct {
		key      core.Fact
		findings []core.Finding
		notes    string
	}{
		"unknown":                 {keyOf("ops", "old", "AAAAold", nil), []core.Finding{login, unknown}, "need_key"},
		"unknown on another host": {keyOf("ops", "old", "AAAAold", nil), []core.Finding{login, elsewhere}, "login_with_key"},
		"of the audits":           {keyOf("ops", "audit", "AAAAaudit", map[string]any{"comment": core.AuditKeyComment}), []core.Finding{login}, "need_key"},
	} {
		plan := remediation.AttachRemediations(nil, tc.findings, append(facts, tc.key))[0].Remediation
		if codes := noteCodes(plan); codes != tc.notes || (len(plan.Commands) == 0) != (tc.notes == "need_key") {
			t.Errorf("%s: notes %q, want %q, commands %q", name, codes, tc.notes, plan.Commands)
		}
	}
}

// Both fixes may wait for a confirmation at the same time. With one undo for the two, the second would replace the
// undo of the first and then stop, because the timer runs already.
func TestLoginFixesHaveAnUndoOfTheirOwn(t *testing.T) {
	facts := sshHost("ubuntu", "", nil, tailscale(),
		hostFact("host.sshd", "web", map[string]any{"ports": []int{22}, "password_auth": true, "pubkey_auth": true, "root_login": "no", "include_dir": true}),
		hostFact("host.user", "ops", map[string]any{"username": "ops", "uid": 1000, "groups": []string{"sudo"}, "interactive_shell": true, "has_password": true}),
		hostFact("host.authorized_key", "ops", map[string]any{"username": "ops", "path": "/home/ops/.ssh/authorized_keys", "fingerprint": "SHA256:ops"}))
	unit := regexp.MustCompile(`/etc/systemd/system/(kyuu-undo-[a-z0-9-]+)\.service`)
	seen := map[string]string{}
	for _, f := range remediation.AttachRemediations(nil, []core.Finding{sshFinding(), {RuleID: "zt02.ssh_password_login", Asset: core.Asset{ID: "web:tcp:22", Host: "web"}}}, facts) {
		plan := f.Remediation
		m := unit.FindStringSubmatch(strings.Join(plan.Commands, "\n"))
		if m == nil {
			t.Fatalf("%s installs no undo: %q", plan.TemplateID, plan.Commands)
		}
		if other, ok := seen[m[1]]; ok {
			t.Errorf("%s and %s share %s", other, plan.TemplateID, m[1])
		}
		seen[m[1]] = plan.TemplateID
		if len(plan.Confirm) != 1 || strings.Count(plan.Confirm[0], m[1]) != 3 {
			t.Errorf("%s: confirm = %q, want it to end %s", plan.TemplateID, plan.Confirm, m[1])
		}
	}
	if len(seen) != 2 {
		t.Errorf("undo services: %v", seen)
	}
}
