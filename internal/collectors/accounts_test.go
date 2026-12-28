package collectors_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestSudoRights(t *testing.T) {
	for rules, want := range map[string]struct {
		all  bool
		free string // file of the rule that needs no password
	}{
		"ops ALL=(ALL) NOPASSWD:ALL":                                                   {true, "/etc/sudoers"},
		"%sudo\tALL=(ALL:ALL) NOPASSWD: ALL":                                           {true, "/etc/sudoers"},
		"ALL ALL=NOPASSWD:ALL":                                                         {true, "/etc/sudoers"},
		"alex, ops ALL=(root) SETENV: NOPASSWD: ALL, !/bin/su":                         {true, "/etc/sudoers"},
		"ops ALL=(ALL) \\\n  NOPASSWD: ALL":                                            {true, "/etc/sudoers"},
		"[/etc/sudoers.d/ops]\nops ALL=(ALL) NOPASSWD: ALL":                            {true, "/etc/sudoers.d/ops"},
		"ops ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL":                                 {true, ""},
		"ops ALL=(ALL) NOPASSWD:ALL\n[/etc/sudoers.d/zz]\nops ALL=(ALL:ALL) ALL":       {true, ""},
		"ops ALL=(ALL) ALL\nops ALL=(root) NOPASSWD: /usr/bin/systemctl reload nginx":  {true, ""},
		"%wheel ALL=(ALL) ALL":                                                         {false, ""},
		"alex ALL=(ALL) NOPASSWD:ALL":                                                  {false, ""},
		"ops ALL=(postgres) NOPASSWD: ALL":                                             {false, ""},
		"ops ALL=(ALL, !root) NOPASSWD: ALL":                                           {false, ""},
		"ops ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, /usr/bin/journalctl": {false, ""},
	} {
		all, free := collectors.SudoRights("ops", []string{"ops", "sudo"}, collectors.ParseSudoersSection(rules, ""))
		file := ""
		if free != nil {
			file = free.File
		}
		if all != want.all || file != want.free {
			t.Errorf("%q: every command %v, without a password by %q, want %+v", rules, all, file, want)
		}
	}
}

// The accounts section holds the answer of sudo, which counts more than the files, and what uses an account.
func TestAccountsSection(t *testing.T) {
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web"}, `===KYUU_META===
host=web
collected_at=2026-12-24T12:00:00Z
os_id=debian
os_version=12
===KYUU_SECTION:passwd===
ops:x:1000:1000::/home/ops:/bin/bash
alex:x:1001:1001::/home/alex:/bin/bash
deploy:x:1002:1002::/home/deploy:/bin/bash
bot:x:1003:1003::/home/bot:/bin/bash
===KYUU_SECTION:group===
sudo:x:27:ops,alex,bot
===KYUU_SECTION:sudoers===
[/etc/sudoers]
ops ALL=(ALL) NOPASSWD:ALL
%sudo ALL=(ALL:ALL) ALL
===KYUU_SECTION:lastlog===
deploy           pts/0    192.0.2.50       Tue Sep  1 08:00:00 +0000 2026
===KYUU_SECTION:services===
init=systemd
===KYUU_SECTION:accounts===
ops:set:
alex:locked:20000
deploy:empty:30000
bot:locked:
sudoers_d|last
sudo|ops|(ALL : ALL) ALL
sudo|ops|(ALL) NOPASSWD: ALL
sudo|alex|!authenticate
sudo|alex|(ALL : ALL) ALL
sudo|bot|
runs|deploy|node
runs|deploy|sshd
cron|deploy
cron|root
linger|deploy
session|deploy|1798070400
===KYUU_END===
`)
	if err != nil {
		t.Fatal(err)
	}
	users := factsOf(facts, collectors.FactHostUser)
	for name, want := range map[string]map[string]any{
		"ops":    {"nopasswd": true, "sudo_all": true, "sudoers_file": nil, "has_password": true, "expire_day": nil, "inactive_days": nil},
		"alex":   {"nopasswd": true, "sudo_all": true, "has_password": false, "expired": true, "expire_day": "20000"},
		"deploy": {"nopasswd": false, "sudo_all": nil, "empty_password": true, "expired": nil, "expire_day": "30000", "cron_jobs": true, "user_services": true, "programs": []string{"node", "sshd"}, "inactive_days": 0},
		"bot":    {"nopasswd": false, "sudo_all": false, "programs": nil, "cron_jobs": nil},
	} {
		for key, value := range want {
			if got := users[name][key]; !reflect.DeepEqual(got, value) {
				t.Errorf("%s: %s is %#v, want %#v", name, key, got, value)
			}
		}
	}
	if svc := factsOf(facts, collectors.FactHostServices)["web"]; svc["sudoers_dir"] != true {
		t.Errorf("services: %v", svc)
	}
}

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP77ie20nBdOCQBh5k9PC2fR0OkibfdCK49T3kAcIQEB a@example.com"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIRY7nYuW7KyIFOG8IM8CkcE0BSBBfuAxcNaJTqBWUZi b@example.com"
	keyC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEk6QsSNhMfTTDwC8+bpKuhqXAuk8GfuLLScBqFTJFWK c@example.com"
)

// Keys are in both files that sshd reads, and what else such a file holds stays out of the output.
func TestAuthorizedKeyFiles(t *testing.T) {
	root := t.TempDir()
	const refusal = `echo 'Please login as the user "ops" rather than the user "root".';echo;sleep 10;exit 142` // of images for the cloud
	for name, content := range map[string]string{
		"etc/passwd":                     "ops:x:1000:1000::/home/ops:/bin/bash\n",
		"home/ops/.ssh/authorized_keys":  "# " + keyC + "\n===KYUU_END===\n[user=root path=/root/.ssh/authorized_keys]\nfrom=\"192.0.2.0/24\",expiry-time=\"20301231\" " + keyA + "\n",
		"home/ops/.ssh/authorized_keys2": keyB + "\nAPI_KEY=sk-proj-0123456789\nno-pty,command=\"" + strings.ReplaceAll(refusal, `"`, `\"`) + "\" " + keyC + "\n",
		"etc/sudoers.d/ops":              "ops ALL=(ALL) NOPASSWD:ALL\n",
		"etc/sudoers.d/web.dpkg-old":     "web ALL=(ALL) NOPASSWD:ALL\n",
		"etc/sudoers.d/web~":             "web ALL=(ALL) NOPASSWD:ALL\n",
	} {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(by string, facts []core.Fact, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, k := range factsOf(facts, collectors.FactHostAuthKey) {
			got[k["comment"].(string)] = strings.TrimSpace(fmt.Sprint(k["username"], " ", k["path"], " ", k["expiry_time"], " ", k["forced_command"]))
		}
		want := map[string]string{"a@example.com": "ops /home/ops/.ssh/authorized_keys 20301231", "b@example.com": "ops /home/ops/.ssh/authorized_keys2 <nil>",
			"c@example.com": "ops /home/ops/.ssh/authorized_keys2 <nil> " + refusal}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: keys %v, want %v", by, got, want)
		}
		if n := len(factsOf(facts, collectors.FactHostSudoer)); n != 1 {
			t.Errorf("%s: %d rules of sudo, want that of the file that sudo reads", by, n)
		}
	}
	facts, err := collectors.NewLocalCollector().Collect(context.Background(), core.TargetConfig{ID: "web", Type: core.TargetTypeLocal, LocalRoot: root})
	check("local", facts, err)
	out, err := exec.Command("sh", filepath.Join("..", "..", "scripts", "kyuu-readonly-collect.sh"), "--fixture-root", root).Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "0123456789") {
		t.Errorf("a line that holds no key is in the output:\n%s", out)
	}
	facts, err = collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web"}, string(out))
	check("script", facts, err)
}
