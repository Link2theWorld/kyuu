package identity_test

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

// account is a fact about an account of the host web, with a login shell and in no group but its own. more overrides it.
func account(name string, more map[string]any) core.Fact {
	data := map[string]any{
		"username": name, "uid": 1000, "home": "/home/" + name, "shell": "/bin/bash", "groups": []string{name}, "interactive_shell": true,
	}
	maps.Copy(data, more)
	return core.NewFact("ssh", "web", "host.user", name, data)
}

func sshKey(user, fingerprint string) core.Fact {
	return core.NewFact("ssh", "web", "host.authorized_key", user+":"+fingerprint, map[string]any{
		"username": user, "path": "/home/" + user + "/.ssh/authorized_keys", "key_type": "ssh-ed25519", "fingerprint": fingerprint,
	})
}

// admin is an administrator with a key that kyuu knows.
var admin = []core.Fact{account("alex", map[string]any{"sudo_all": true, "has_password": true}), sshKey("alex", "SHA256:known")}

// sshd are the settings of sshd on the host web, which lets nobody in with a password unless more says so.
func sshd(more map[string]any) core.Fact {
	data := map[string]any{"ports": []int{22}, "password_auth": false, "match_blocks": 0, "match_open": 0, "pubkey_auth": true, "root_login": "prohibit-password"}
	maps.Copy(data, more)
	return core.NewFact("ssh", "web", "host.sshd", "web", data)
}

// judge returns the severity of each finding about the facts, by "rule account" without the prefix identity. sshd takes
// passwords unless the facts say otherwise.
func judge(t *testing.T, cfg core.Config, facts ...core.Fact) map[string]core.RiskLevel {
	t.Helper()
	cfg.Trust.TrustedSSHKeyFingerprints = []string{"SHA256:known"}
	if !slices.ContainsFunc(facts, func(f core.Fact) bool { return f.Kind == "host.sshd" }) {
		facts = append(facts, sshd(map[string]any{"password_auth": true}))
	}
	out := map[string]core.RiskLevel{}
	for _, r := range identity.DefaultRules() {
		found, err := r.Evaluate(context.Background(), core.NewEvalContext(facts, &cfg, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range found {
			out[strings.TrimPrefix(f.RuleID, "identity.")+" "+f.Asset.Name] = f.Severity
		}
	}
	return out
}

func TestSudoWithoutPassword(t *testing.T) {
	free := func(file string, more map[string]any) map[string]any {
		data := map[string]any{"nopasswd": true, "sudo_all": true, "sudoers_file": file, "has_password": true}
		maps.Copy(data, more)
		return data
	}
	for name, tc := range map[string]struct {
		account core.Fact
		want    core.RiskLevel
	}{
		"administrator":               {account("ops", free("/etc/sudoers.d/ops", nil)), core.RiskMedium},
		"default user of the cloud":   {account("ubuntu", free("/etc/sudoers.d/90-cloud-init-users", map[string]any{"has_password": false})), core.RiskLow},
		"test account":                {account("test", free("/etc/sudoers", nil)), core.RiskHigh},
		"unused account":              {account("ops", free("/etc/sudoers", map[string]any{"inactive_days": 70})), core.RiskHigh},
		"account of a service":        {account("www-data", free("/etc/sudoers.d/web", map[string]any{"interactive_shell": false, "shell": "/usr/sbin/nologin"})), core.RiskHigh},
		"sudo asks for the password":  {account("ops", map[string]any{"nopasswd": false, "sudo_all": true}), ""},
		"some commands without it":    {account("ops", map[string]any{"nopasswd": false, "sudo_all": false}), ""},
		"the account of kyuu":         {account("kyuu-ro", free("/etc/sudoers.d/kyuu-ro", nil)), ""},
		"root is in no need of sudo":  {account("root", free("/etc/sudoers", map[string]any{"uid": 0})), ""},
		"the rule of another account": {account("ops", map[string]any{"has_password": true}), ""},
	} {
		facts := append([]core.Fact{tc.account}, admin...)
		facts = append(facts,
			core.NewFact("ssh", "web", "host.sudoer", "limited", map[string]any{"file": "/etc/sudoers.d/deploy", "principal": "ops", "nopasswd": true, "commands": []string{"/usr/bin/systemctl reload nginx"}}),
			core.NewFact("ssh", "web", "host.sudoer", "nobody has this name", map[string]any{"file": "/etc/sudoers.d/gone", "principal": "gone", "nopasswd": true, "commands": []string{"ALL"}}))
		want := map[string]core.RiskLevel{}
		if tc.want != "" {
			want["nopasswd_sudo_legacy_account "+tc.account.Key] = tc.want
		}
		if got := judge(t, core.DefaultConfig(), facts...); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// Where only a key opens an account that has no password, there is nothing that sudo could ask for.
func TestSudoOfAnAccountThatOnlyAKeyOpens(t *testing.T) {
	const cloud = "/etc/sudoers.d/90-cloud-init-users"
	for name, tc := range map[string]struct {
		file string
		user map[string]any
		sshd map[string]any
		want core.RiskLevel
	}{
		"default user of the cloud":   {file: cloud},
		"another administrator":       {file: "/etc/sudoers.d/ops"},
		"it has a password":           {file: "/etc/sudoers.d/ops", user: map[string]any{"has_password": true}, want: core.RiskMedium},
		"its password was not read":   {file: cloud, user: map[string]any{"has_password": nil}, want: core.RiskLow},
		"sshd takes passwords":        {file: cloud, sshd: map[string]any{"password_auth": true}, want: core.RiskLow},
		"sshd takes them from some":   {file: cloud, sshd: map[string]any{"match_blocks": 1, "match_open": 1}, want: core.RiskLow},
		"settings of sshd not read":   {file: cloud, sshd: map[string]any{"password_auth": nil}, want: core.RiskLow},
		"nobody uses it":              {file: "/etc/sudoers.d/ops", user: map[string]any{"inactive_days": 70}, want: core.RiskHigh},
		"nobody uses that of a cloud": {file: cloud, user: map[string]any{"inactive_days": 70}, want: core.RiskLow},
	} {
		user := map[string]any{"nopasswd": true, "sudo_all": true, "sudoers_file": tc.file, "has_password": false}
		maps.Copy(user, tc.user)
		facts := append([]core.Fact{account("ops", user), sshd(tc.sshd)}, admin...)
		if got := judge(t, core.DefaultConfig(), facts...)["nopasswd_sudo_legacy_account ops"]; got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestAccountsNobodyNeeds(t *testing.T) {
	password := map[string]any{"has_password": true}
	with := func(more map[string]any) map[string]any {
		data := maps.Clone(password)
		maps.Copy(data, more)
		return data
	}
	unused := map[string]any{"has_password": true, "inactive_days": 100}
	for name, tc := range map[string]struct {
		facts []core.Fact
		alone bool // without another administrator
		want  string
	}{
		"test account":                       {facts: []core.Fact{account("test", password)}, want: "legacy_account_naming test"},
		"no password at all":                 {facts: []core.Fact{account("test", map[string]any{"has_password": false, "empty_password": true})}, want: "legacy_account_naming test"},
		"password not read":                  {facts: []core.Fact{account("test", nil)}, want: "legacy_account_naming test"},
		"used today":                         {facts: []core.Fact{account("test", with(map[string]any{"inactive_days": 0}))}, want: "legacy_account_naming test"},
		"password locked":                    {facts: []core.Fact{account("test", map[string]any{"has_password": false})}},
		"password locked, but a key":         {facts: []core.Fact{account("test", map[string]any{"has_password": false}), sshKey("test", "SHA256:known")}},
		"expired":                            {facts: []core.Fact{account("test", with(map[string]any{"expired": true}))}},
		"no login shell":                     {facts: []core.Fact{account("test", with(map[string]any{"interactive_shell": false, "shell": "/usr/sbin/nologin"}))}},
		"kyuu logs in with it":               {facts: []core.Fact{account("dev", password)}},
		"unused":                             {facts: []core.Fact{account("maria", unused)}, want: "stale_account maria"},
		"unused, with a key only":            {facts: []core.Fact{account("maria", map[string]any{"has_password": false, "inactive_days": 100}), sshKey("maria", "SHA256:known")}, want: "stale_account maria"},
		"unused test account with a key":     {facts: []core.Fact{account("test", map[string]any{"has_password": false, "inactive_days": 100}), sshKey("test", "SHA256:known")}, want: "stale_account test"},
		"unused, nobody can log in":          {facts: []core.Fact{account("maria", map[string]any{"has_password": false, "inactive_days": 100})}},
		"unused and expired":                 {facts: []core.Fact{account("maria", map[string]any{"has_password": true, "inactive_days": 100, "expired": true})}},
		"used last week":                     {facts: []core.Fact{account("maria", with(map[string]any{"inactive_days": 7}))}},
		"unused, the only administrator":     {facts: []core.Fact{account("maria", map[string]any{"has_password": true, "inactive_days": 100, "sudo_all": true})}, alone: true},
		"test, the only administrator":       {facts: []core.Fact{account("test", with(map[string]any{"sudo_all": true}))}, alone: true},
		"unused, one of two administrators":  {facts: []core.Fact{account("maria", map[string]any{"has_password": true, "inactive_days": 100, "sudo_all": true})}, want: "stale_account maria"},
		"another administrator cannot login": {facts: []core.Fact{account("test", with(map[string]any{"sudo_all": true})), account("old", map[string]any{"has_password": false, "sudo_all": true})}, alone: true},
	} {
		cfg := core.DefaultConfig()
		cfg.Targets = []core.TargetConfig{{ID: "web", SSHUser: "dev"}, {ID: "db", SSHUser: "test"}}
		facts := tc.facts
		if !tc.alone {
			facts = append(facts, admin...)
		}
		var got []string
		for finding := range judge(t, cfg, facts...) {
			got = append(got, finding)
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestNamesOfOldAccounts(t *testing.T) {
	for name, old := range map[string]bool{
		"test": true, "test1": true, "testuser": true, "qa-test": true, "backup_test": true, "dev_temp": true, "tmp": true, "staging": true, "backupuser": true,
		"contest": false, "latest": false, "template": false, "devops": false, "developer": false, "tempo": false, "backuppc": false, "devin": false, "udev": false,
	} {
		_, got := judge(t, core.DefaultConfig(), append(admin, account(name, map[string]any{"has_password": true}))...)["legacy_account_naming "+name]
		if got != old {
			t.Errorf("%s: reported %v, want %v", name, got, old)
		}
	}
}

// kyuu may log in with an account of a person. Its key there is not unknown, and with no other one there is nothing to register.
func TestTheKeyOfKyuuItself(t *testing.T) {
	own := sshKey("deploy", "SHA256:kyuu")
	facts := append(admin, account("deploy", map[string]any{"sudo_all": true, "has_password": true}), own)
	if got := judge(t, core.DefaultConfig(), facts...); len(got) != 1 {
		t.Fatalf("a key that nobody registered: got %v", got)
	}
	own.Data["used_by_kyuu"] = true
	if got := judge(t, core.DefaultConfig(), facts...); len(got) != 0 {
		t.Errorf("got %v, want nothing", got)
	}
	for _, r := range identity.DefaultRules() {
		found, err := r.Evaluate(context.Background(), core.NewEvalContext([]core.Fact{account("deploy", nil), own}, nil, time.Now()))
		if err != nil || len(found) > 0 {
			t.Errorf("without a registered key: %v %+v", err, found)
		}
	}
}

// A second key on the account that KYUU blocks with is somebody else's, whatever its command looks like.
func TestAnotherKeyOfTheWriteAccount(t *testing.T) {
	key := sshKey(core.DefaultEnforceSSHUser, "SHA256:other")
	key.Data["forced_command"] = "/usr/bin/sudo"
	if got := judge(t, core.DefaultConfig(), append(admin, account(core.DefaultEnforceSSHUser, nil), key)...); len(got) != 1 {
		t.Errorf("got %v, want the unknown key", got)
	}
}

func TestKeysThatOpenNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		option, value string
		want          int
	}{
		"key on root of a cloud image":         {"forced_command", `echo 'Please login as the user "ubuntu" rather than the user "root".';echo;sleep 10;exit 142`, 0},
		"the same with something behind it":    {"forced_command", `echo 'Please login as the user "ubuntu" rather than the user "root".';echo;sleep 10;/bin/sh`, 1},
		"another command":                      {"forced_command", "borg serve", 1},
		"past its end":                         {"expiry_time", "20261201", 0},
		"past its end, with a time of day":     {"expiry_time", "202612010900Z", 0},
		"not yet past its end":                 {"expiry_time", "20270101", 1},
		"an end that nobody knows how to read": {"expiry_time", "soon", 1},
	} {
		key := sshKey("root", "SHA256:other")
		key.Data[tc.option] = tc.value
		if got := judge(t, core.DefaultConfig(), append(admin, account("root", map[string]any{"uid": 0}), key)...); len(got) != tc.want {
			t.Errorf("%s: got %v, want %d", name, got, tc.want)
		}
	}
}

// A key on an account that a rule of its own lets run every command is as good as one of root.
func TestUnknownKeyOfAnAdministrator(t *testing.T) {
	for sudo, want := range map[bool]string{true: "orphan_ssh_key_privileged deploy", false: "orphan_ssh_key deploy"} {
		got := judge(t, core.DefaultConfig(), append(admin, account("deploy", map[string]any{"sudo_all": sudo, "has_password": true}), sshKey("deploy", "SHA256:unknown"))...)
		if _, ok := got[want]; !ok || len(got) != 1 {
			t.Errorf("sudo %v: got %v, want %s", sudo, got, want)
		}
	}
}
