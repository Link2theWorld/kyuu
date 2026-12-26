package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func TestCLI_InitJSONListsTheKeyAndTheNextSteps(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const passphrase = "init-cli-passphrase"
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	code, out, errOut := runCLI(t, "init", "--json", "--host", "192.0.2.10", "--config", cfgPath, "--passphrase", passphrase)
	if code != 0 {
		t.Fatalf("init --json exited %d: %s", code, errOut)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(out), &fields); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, key := range []string{
		"ConfigPath", "VaultPath", "LedgerPath", "TargetInitScriptPath", "CollectorScriptPath", "KnownHostsPath",
		"TargetsConfigured", "NotifiersConfigured", "ExternalViewMode",
		"SSHKeySource", "SSHPublicKeyPath", "SSHPublicKey", "NextSteps",
	} {
		if v, ok := fields[key]; !ok || v == "" || v == nil {
			t.Errorf("init --json: %s = %v", key, v)
		}
	}
	steps, _ := fields["NextSteps"].([]any)
	for _, s := range steps {
		step, _ := s.(map[string]any)
		if step["Title"] == "" || step["Command"] == "" || step["RunOn"] != "kyuu" && step["RunOn"] != "server" {
			t.Errorf("step %v", step)
		}
	}
	if len(steps) != 6 || steps[5].(map[string]any)["Command"] != "kyuu audit --config "+cfgPath {
		t.Errorf("steps %v, want 6 that end with the audit", steps)
	}
	if strings.Contains(out+errOut, "PRIVATE KEY") || strings.Contains(out+errOut, passphrase) {
		t.Errorf("init --json prints a secret:\n%s%s", out, errOut)
	}

	code, out, _ = runCLI(t, "init", "--json", "--config", filepath.Join(t.TempDir(), "kyuu.yaml"), "--passphrase", passphrase)
	if code != 0 || !strings.Contains(out, `"NextSteps": []`) {
		t.Errorf("init --json without targets exited %d:\n%s", code, out)
	}
}

func TestCLI_AuditWithoutSSHKeyNamesACommandThatAddsIt(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("KYUU_PASSPHRASE", "init-cli-passphrase")
	cfgPath := filepath.Join(t.TempDir(), "kyuu.yaml")
	// kyuu.yaml as earlier versions of kyuu init wrote it.
	if err := os.WriteFile(cfgPath, []byte(`targets:
  - id: host-01
    type: ssh
    host: 192.0.2.10
    ssh_user: kyuu-ro
    ssh_port: 22
    known_hosts_path: `+filepath.Join(t.TempDir(), "known_hosts")+`
serve:
  canary_hmac_vault_ref: canary_hmac_secret
storage:
  db_path: `+filepath.Join(filepath.Dir(cfgPath), "kyuu.db")+`
  vault_path: `+filepath.Join(filepath.Dir(cfgPath), "vault.enc")+`
  ledger_path: `+filepath.Join(filepath.Dir(cfgPath), "ledger.jsonl")+`
`), 0o600); err != nil {
		t.Fatal(err)
	}
	command := "kyuu init --ssh-key-only --config " + cfgPath
	code, _, errOut := runCLI(t, "audit", "--no-llm", "--config", cfgPath)
	if code != app.ExitRuntimeError || !strings.Contains(errOut, "run `"+command+"`") {
		t.Fatalf("audit exited %d, want %d and the command %s:\n%s", code, app.ExitRuntimeError, command, errOut)
	}
	code, out, errOut := runCLI(t, strings.Fields(command)[1:]...)
	if code != app.ExitOK || !strings.Contains(out, "kyuu-target-init.sh --pubkey 'ssh-ed25519 ") {
		t.Fatalf("%s exited %d:\n%s%s", command, code, out, errOut)
	}
	assertCleanCopy(t, "init --ssh-key-only", out)
	code, _, errOut = runCLI(t, "audit", "--no-llm", "--config", cfgPath)
	if code != app.ExitRuntimeError || strings.Contains(errOut, "no SSH key") || !strings.Contains(errOut, "ssh-keyscan") {
		t.Errorf("audit with a key exited %d, want the next missing step:\n%s", code, errOut)
	}
}

func TestCLI_InitRejectsAnUnusableSSHKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--non-interactive", "--host", "192.0.2.10", "--ssh-key", filepath.Join(dir, "none")}, app.ExitRuntimeError, "cannot be read"},
		{[]string{"--ssh-key-only", "--host", "192.0.2.10"}, app.ExitUsageError, "omit --host"},
	} {
		code, _, errOut := runCLI(t, append([]string{"init", "--config", cfgPath, "--passphrase", "init-cli-passphrase"}, tc.args...)...)
		if code != tc.code || !strings.Contains(errOut, tc.want) {
			t.Errorf("init %v exited %d, want %d with %q:\n%s", tc.args, code, tc.code, tc.want, errOut)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) > 0 {
		t.Errorf("init left files behind: %v", left)
	}
}
