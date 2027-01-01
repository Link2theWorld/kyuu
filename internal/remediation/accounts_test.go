package remediation_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// person is a fact about an account with a login shell and a password. more overrides it.
func person(name string, uid int, more map[string]any) core.Fact {
	data := map[string]any{"username": name, "uid": uid, "shell": "/bin/bash", "groups": []string{name}, "interactive_shell": true, "has_password": true}
	maps.Copy(data, more)
	return hostFact("host.user", name, data)
}

// keyOf is a fact about a key in the file of an account. Its fingerprint is SHA256: and the name.
func keyOf(account, name, body string, more map[string]any) core.Fact {
	data := map[string]any{
		"username": account, "path": "/home/" + account + "/.ssh/authorized_keys", "fingerprint": "SHA256:" + name,
		"public_key": "ssh-ed25519 " + body + " " + name + "@example.com", "comment": name + "@example.com",
	}
	maps.Copy(data, more)
	return hostFact("host.authorized_key", account+name, data)
}

var (
	sudoer = map[string]any{"sudo_all": true}
	free   = map[string]any{"sudo_all": true, "nopasswd": true}
)

func with(a, b map[string]any) map[string]any {
	out := maps.Clone(a)
	maps.Copy(out, b)
	return out
}

type accountCase struct {
	facts    []core.Fact
	noSSHD   bool // the settings of sshd could not be read
	evidence map[string]any
	account  string   // ops if empty
	variant  string   // no commands if empty
	want     []string // parts of the commands, in this order
	absent   string
	undo     string // the whole command
	before   string // codes of the notes
	after    string
	texts    []string // parts of the notes
}

func (tc accountCase) run(t *testing.T, template, rule string) {
	t.Helper()
	if tc.account == "" {
		tc.account = "ops"
	}
	f := core.Finding{RuleID: rule, Asset: core.Asset{Type: "user", ID: "web:user:" + tc.account, Host: "web", Name: tc.account}, Evidence: with(map[string]any{"username": tc.account}, tc.evidence)}
	facts := append(sshHost("debian", "", nil, networkFact("eth0 203.0.113.10/24")), tc.facts...)
	if tc.noSSHD {
		facts = slices.DeleteFunc(facts, func(f core.Fact) bool { return f.Kind == "host.sshd" })
	}
	plan := remediation.AttachRemediations(nil, []core.Finding{f}, facts)[0].Remediation
	codes := func(notes []core.PlanNote) string { return noteCodes(core.RemediationPlan{Before: notes}) }
	if plan.TemplateID != template || plan.Variant != tc.variant || codes(plan.Before) != tc.before || codes(plan.After) != tc.after {
		t.Fatalf("%s %q with the notes %q and %q, want %q with %q and %q", plan.TemplateID, plan.Variant, codes(plan.Before), codes(plan.After), tc.variant, tc.before, tc.after)
	}
	for _, commands := range [][]string{plan.Commands, plan.Confirm, plan.Undo} {
		if (len(commands) == 0) != (tc.variant == "") {
			t.Fatalf("commands %q, confirm %q, undo %q", plan.Commands, plan.Confirm, plan.Undo)
		}
	}
	commands := strings.Join(plan.Commands, "\n")
	rest := commands
	for _, w := range tc.want {
		_, after, ok := strings.Cut(rest, w)
		if !ok {
			t.Fatalf("%q missing or out of order in\n%s", w, commands)
		}
		rest = after
	}
	if tc.absent != "" && strings.Contains(commands, tc.absent) {
		t.Errorf("%q in\n%s", tc.absent, commands)
	}
	if undo := strings.Join(plan.Undo, "\n"); undo != tc.undo {
		t.Errorf("undo\n%s\nwant\n%s", undo, tc.undo)
	}
	var text string
	for _, n := range append(plan.Before, plan.After...) {
		text += n.Text + "\n"
	}
	for _, w := range tc.texts {
		if !strings.Contains(text, w) {
			t.Errorf("the notes lack %q:\n%s", w, text)
		}
	}
}

func TestRemoveUnknownKey(t *testing.T) {
	unknown := func(names ...string) map[string]any {
		return map[string]any{"key_fingerprint": names[0], "all_key_fingerprints": names, "unknown_fingerprints": names}
	}
	const off = "sudo sed -i --follow-symlinks '/^[^#]/{/AAAAold.+x==/s/^/# kyuu /;}' '/home/ops/.ssh/authorized_keys'"
	const on = "sudo sed -i --follow-symlinks '/AAAAold.+x==/s/^# kyuu //' '/home/ops/.ssh/authorized_keys'"
	passwords := hostFact("host.sshd", "web", map[string]any{"ports": []int{22}, "password_auth": true, "pubkey_auth": true, "root_login": "no"})
	for name, tc := range map[string]accountCase{
		"next to the key of the administrator": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), variant: "authorized_keys",
			want: []string{"ExecStart=-/usr/bin/env sed -i --follow-symlinks ", "AAAAold", "systemd-run", off},
			undo: on, before: "own_keys,known_key,keys_stay", after: "key_used", absent: "AAAAops",
			texts: []string{"SHA256:old (old@example.com)", "kyuu init --non-interactive --trusted-key SHA256:old", "SHA256:ops (ops@example.com)", "grep -F -e SHA256:old"},
		},
		"two of them": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil), keyOf("ops", "old", "AAAAold/+x==", nil), keyOf("ops", "two", "AAAAtwo", map[string]any{"path": "/etc/ssh/keys/ops"})},
			evidence: unknown("SHA256:old", "SHA256:two"), variant: "authorized_keys",
			want: []string{off + " &&\n  sudo sed -i --follow-symlinks '/^[^#]/{/AAAAtwo/s/^/# kyuu /;}' '/etc/ssh/keys/ops'"},
			undo: on + " &&\n  sudo sed -i --follow-symlinks '/AAAAtwo/s/^# kyuu //' '/etc/ssh/keys/ops'", before: "own_keys,known_key,known_key,keys_stay", after: "key_used",
			texts: []string{"kyuu init --non-interactive --trusted-key SHA256:old\n", "kyuu init --non-interactive --trusted-key SHA256:two\n"},
		},
		"the only key of another account": {
			facts:    []core.Fact{person("root", 0, nil), keyOf("root", "ops", "AAAAops", nil), person("ops", 1000, map[string]any{"has_password": false}), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), variant: "authorized_keys", undo: on, before: "own_keys,known_key,keys_stay,loses_login", after: "key_used",
		},
		"in a file that nobody may change": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil), keyOf("ops", "old", "AAAAold/+x==", map[string]any{"file_attributes": "ia", "dir_attributes": "i"})},
			evidence: unknown("SHA256:old"), variant: "authorized_keys",
			want:   []string{"chattr -ia '/home/ops/.ssh/authorized_keys' &&\n  sudo chattr -i '/home/ops/.ssh' &&\n  " + off},
			undo:   on + " &&\n  sudo chattr +ia '/home/ops/.ssh/authorized_keys' &&\n  sudo chattr +i '/home/ops/.ssh'",
			before: "own_keys,known_key,keys_stay,locked_file", after: "key_used",
		},
		// sshd may stop taking passwords by another fix of the same report.
		"the administrator uses a password": {
			facts:    []core.Fact{passwords, person("ops", 1000, sudoer), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), variant: "authorized_keys", undo: on, before: "own_keys,known_key,logins_stay", after: "key_used",
			want: []string{"sudo sshd -T | grep -Eix '(password|kbdinteractive)authentication yes' &&\n  " + off},
		},
		// The administrator would be locked out.
		"nobody else gets in": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), before: "own_keys,known_key,last_way_in",
			texts: []string{"ssh-copy-id -i ~/.ssh/id_ed25519.pub ops@203.0.113.10 && kyuu init --non-interactive --trusted-key \"$(cat ~/.ssh/id_ed25519.pub)\""},
		},
		"the other administrator has an unknown key as well": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "old", "AAAAold/+x==", nil), person("alex", 1001, sudoer), keyOf("alex", "two", "AAAAtwo", nil)},
			evidence: with(unknown("SHA256:old"), map[string]any{"unknown_fingerprints": []string{"SHA256:old", "SHA256:two"}}), before: "own_keys,known_key,last_way_in",
		},
		"the other account is no administrator": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "old", "AAAAold/+x==", nil), person("web", 1001, nil), keyOf("web", "ops", "AAAAops", nil)},
			evidence: unknown("SHA256:old"), before: "own_keys,known_key,last_way_in",
		},
		"the other administrator has no password for sudo": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "old", "AAAAold/+x==", nil), person("alex", 1001, map[string]any{"sudo_all": true, "has_password": false}), keyOf("alex", "ops", "AAAAops", nil)},
			evidence: unknown("SHA256:old"), before: "own_keys,known_key,last_way_in",
		},
		"no systemd": {
			facts:    []core.Fact{hostFact("host.services", "web", map[string]any{"init": "openrc"}), person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), before: "need_systemd",
		},
		// Whether anybody else gets in is unknown.
		"no settings of sshd": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil), keyOf("ops", "old", "AAAAold/+x==", nil)},
			evidence: unknown("SHA256:old"), noSSHD: true, before: "sshd_unread", texts: []string{"sudo sshd -T"},
		},
		"the key is gone": {facts: []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil)}, evidence: unknown("SHA256:old"), before: "no_access"},
		"no key at all": {
			facts:    []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "old", "x/;id", nil)},
			evidence: unknown("SHA256:old"), before: "no_access",
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.run(t, remediation.TemplateID01RemoveOrphanSSHKey, "identity.orphan_ssh_key_privileged")
		})
	}
}

func TestAskForThePasswordAtSudo(t *testing.T) {
	last := hostFact("host.services", "web", map[string]any{"init": "systemd", "sudoers_dir": true})
	check := "sudo sh -c 'if runuser -u ops -- sudo -kn true 2>/dev/null; then exit 1; fi'"
	for name, tc := range map[string]accountCase{
		"file of its own": {
			facts: []core.Fact{last, person("ops", 1000, free)}, variant: "sudoers.d",
			want: []string{
				"ExecStart=-/usr/bin/env rm -f /etc/sudoers.d/zz-kyuu-ops\n", "systemd-run",
				"printf '%s' 'ops ALL=(ALL:ALL) PASSWD: ALL\n' | sudo tee /etc/sudoers.d/zz-kyuu-ops >/dev/null &&",
				"sudo chmod 440 /etc/sudoers.d/zz-kyuu-ops &&\n  sudo visudo -cf /etc/sudoers.d/zz-kyuu-ops &&\n  " + check,
			},
			undo: "sudo rm -f /etc/sudoers.d/zz-kyuu-ops", before: "sudo_asks,sudo_scripts", texts: []string{"sudo passwd ops"},
		},
		// sudo ignores files with a dot in the name.
		"dot in the name": {
			account: "first.last", facts: []core.Fact{last, person("first.last", 1000, free)}, variant: "sudoers.d",
			want: []string{"first.last ALL=(ALL:ALL)", "/etc/sudoers.d/zz-kyuu-first_last"}, undo: "sudo rm -f /etc/sudoers.d/zz-kyuu-first_last", before: "sudo_asks,sudo_scripts",
		},
		// A rule after the line that includes /etc/sudoers.d counts more than all files there.
		"end of /etc/sudoers": {
			facts: []core.Fact{person("ops", 1000, free)}, variant: "sudoers", absent: "/etc/sudoers.d",
			want: []string{
				"ExecStart=-/usr/bin/env sed -i ", "systemd-run",
				"sudo sed -i -e '$a ops ALL=(ALL:ALL) PASSWD: ALL # kyuu' -e '/^ops ALL=.* # kyuu/d' /etc/sudoers &&\n  sudo visudo -cf /etc/sudoers &&\n  " + check,
			},
			undo: "sudo sed -i '/^ops ALL=.* # kyuu/d' /etc/sudoers", before: "sudo_asks,sudo_scripts",
		},
		"account of a service": {
			account: "www-data", facts: []core.Fact{last, person("www-data", 33, with(free, map[string]any{"has_password": false, "interactive_shell": false}))},
			variant: "sudoers.d", undo: "sudo rm -f /etc/sudoers.d/zz-kyuu-www-data", before: "sudo_refused,sudo_scripts",
		},
		"no password, next to another administrator": {
			account: "deploy", facts: []core.Fact{last, person("deploy", 1001, with(free, map[string]any{"has_password": false})), person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil)},
			variant: "sudoers.d", undo: "sudo rm -f /etc/sudoers.d/zz-kyuu-deploy", before: "sudo_refused,sudo_scripts",
		},
		// Nobody could become root any more.
		"no password, the only administrator": {
			facts: []core.Fact{last, person("ops", 1000, with(free, map[string]any{"has_password": false})), keyOf("ops", "ops", "AAAAops", nil)}, before: "last_admin", texts: []string{"sudo passwd ops"},
		},
		"no systemd": {facts: []core.Fact{hostFact("host.services", "web", map[string]any{"init": "openrc"}), person("ops", 1000, free)}, before: "need_systemd"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.run(t, remediation.TemplateID02RevokeNopasswdSudo, "identity.nopasswd_sudo_legacy_account")
		})
	}
}

func TestDisableAccount(t *testing.T) {
	ops := []core.Fact{person("ops", 1000, sudoer), keyOf("ops", "ops", "AAAAops", nil)}
	and := func(facts ...core.Fact) []core.Fact { return append(facts, ops...) }
	for name, tc := range map[string]accountCase{
		"with a password": {
			facts: and(person("test", 1001, nil)), variant: "usermod",
			want: []string{"ExecStart=-/usr/bin/env usermod -U -e -1 -s /bin/bash test\n", "systemd-run", "sudo usermod -L -e 1 -s /usr/sbin/nologin test"},
			undo: "sudo usermod -U -e -1 -s /bin/bash test",
		},
		"without a password": {
			facts: and(person("test", 1001, map[string]any{"has_password": false, "expire_day": "30000", "shell": "/bin/sh"})), variant: "usermod",
			want: []string{"sudo usermod -e 1 -s /usr/sbin/nologin test"}, undo: "sudo usermod -e 30000 -s /bin/sh test",
		},
		"with an empty password": {
			facts: and(person("test", 1001, map[string]any{"has_password": false, "empty_password": true})), variant: "usermod",
			want: []string{"sudo usermod -L -e 1 -s /usr/sbin/nologin test"}, undo: "sudo usermod -e -1 -s /bin/bash test &&\n  sudo passwd -d test",
		},
		"in use by programs": {
			facts:   and(person("test", 1001, map[string]any{"cron_jobs": true, "user_services": true, "programs": []string{"node", "sshd"}})),
			variant: "usermod", undo: "sudo usermod -U -e -1 -s /bin/bash test", before: "cron_stops,user_services_stop", after: "programs_stay",
			texts: []string{"node, sshd", "sudo pkill -u test"},
		},
		"an administrator": {
			facts: and(person("test", 1001, sudoer)), variant: "usermod", undo: "sudo usermod -U -e -1 -s /bin/bash test", before: "other_admin", texts: []string{"ssh ops@203.0.113.10"},
		},
		// The command is for the computer of the person, and the name comes from the host.
		"the other administrator has a hostile name": {
			facts: []core.Fact{person("test", 1001, sudoer), person("x;id", 1002, sudoer), keyOf("x;id", "ops", "AAAAops", nil)}, variant: "usermod",
			undo: "sudo usermod -U -e -1 -s /bin/bash test", before: "other_admin", texts: []string{"ssh <user>@203.0.113.10"},
		},
		// Whoever administers the host would be locked out.
		"no other administrator": {facts: []core.Fact{person("test", 1001, sudoer), person("ops", 1000, sudoer)}, before: "no_other_admin"},
		"the other administrator has an unknown key": {
			facts: and(person("test", 1001, nil)), evidence: map[string]any{"unknown_fingerprints": []string{"SHA256:ops"}}, before: "no_other_admin",
		},
		"no settings of sshd":   {facts: and(person("test", 1001, nil)), noSSHD: true, before: "sshd_unread"},
		"no systemd":            {facts: and(person("test", 1001, nil), hostFact("host.services", "web", map[string]any{"init": "openrc"})), before: "need_systemd"},
		"the account is gone":   {facts: ops, before: "no_access"},
		"name with an option":   {account: "-x", facts: and(person("-x", 1001, nil)), before: "no_access"},
		"name with a command":   {account: "a$(id)", facts: and(person("a$(id)", 1001, nil)), before: "no_access"},
		"name with a semicolon": {account: "a;id", facts: and(person("a;id", 1001, nil)), before: "no_access"},
	} {
		if tc.account == "" {
			tc.account = "test"
		}
		t.Run(name, func(t *testing.T) {
			tc.run(t, remediation.TemplateID03DisableLegacyAccount, "identity.legacy_account_naming")
		})
	}
}
