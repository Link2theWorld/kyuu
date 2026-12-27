package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// initHome points the home directory at a temp dir, so kyuu init never reads the real ~/.ssh.
func initHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

func writeKeyFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testPublicKey returns the authorized_keys line of a private key, without a comment.
func testPublicKey(t *testing.T, privatePEM string) string {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(privatePEM))
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func encryptedSSHKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("key-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

// openTestVault opens the vault written by kyuu init next to cfgPath.
func openTestVault(t *testing.T, g GlobalOptions) *security.Vault {
	t.Helper()
	v, err := security.OpenVault(filepath.Join(filepath.Dir(g.ConfigPath), ".kyuu", "vault.enc"), g.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func vaultSecret(t *testing.T, g GlobalOptions, ref string) string {
	t.Helper()
	val, err := openTestVault(t, g).Get(ref)
	if err != nil {
		t.Fatalf("vault %s: %v", ref, err)
	}
	return val
}

func loadTestConfig(t *testing.T, g GlobalOptions) *core.Config {
	t.Helper()
	cfg, err := core.LoadConfig(g.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// assertNoPrivateKey fails when a line of the private key shows up in the outputs or in a file below dir.
func assertNoPrivateKey(t *testing.T, privatePEM, dir string, outputs ...string) {
	t.Helper()
	var keyLines []string
	for _, line := range strings.Split(privatePEM, "\n") {
		if len(line) >= 32 && !strings.HasPrefix(line, "-----") {
			keyLines = append(keyLines, line)
		}
	}
	if len(keyLines) == 0 {
		t.Fatalf("no key lines to look for in a PEM of %d bytes", len(privatePEM))
	}
	check := func(where, text string) {
		for _, line := range keyLines {
			if strings.Contains(text, line) {
				t.Errorf("%s contains the private key", where)
				return
			}
		}
	}
	for _, out := range outputs {
		check("output", out)
		if strings.Contains(out, "PRIVATE KEY") {
			t.Errorf("output contains a private key header:\n%s", out)
		}
	}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		check(path, string(raw))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// runInit runs kyuu init with the given answers and returns its output.
func runInit(t *testing.T, g GlobalOptions, opts InitOptions, answers ...string) (InitResult, string, error) {
	t.Helper()
	var out bytes.Buffer
	g.Stdout, g.Stderr = &out, &out
	if opts.NonInteractive = answers == nil; !opts.NonInteractive {
		g.Stdin = strings.NewReader(strings.Join(answers, "\n") + "\n")
	}
	res, err := RunInit(context.Background(), g, opts)
	if g.Passphrase != "" && strings.Contains(out.String(), g.Passphrase) {
		t.Errorf("init prints the vault passphrase:\n%s", out.String())
	}
	return res, out.String(), err
}

const (
	hostQuestion    = "Target SSH host"
	keyQuestion     = "Path to the SSH private key of the read-only account"
	accountQuestion = "KYUU account on"
)

// lastAnswers skips the questions after the SSH key: GitHub user, ntfy, Discord, LLM, external view.
func lastAnswers(answers ...string) []string {
	return append(answers, "", "", "", "none", "")
}

func TestInitWithHostStoresASSHKey(t *testing.T) {
	home := initHome(t)
	check := func(source, wantPEM string) {
		t.Helper()
		dir := t.TempDir()
		g := partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil)
		res, out, err := runInit(t, g, InitOptions{Hosts: []string{"192.0.2.10"}})
		if err != nil {
			t.Fatal(err)
		}
		cfg := loadTestConfig(t, g)
		if len(cfg.Targets) != 1 || cfg.Targets[0].PrivateKeyVaultRef != "ssh_private_key" {
			t.Fatalf("targets %+v, want private_key_vault_ref ssh_private_key", cfg.Targets)
		}
		stored := vaultSecret(t, g, "ssh_private_key")
		if wantPEM != "" && stored != wantPEM {
			t.Error("the vault holds another key")
		}
		pub := testPublicKey(t, stored) + " kyuu-control"
		if !strings.HasPrefix(pub, "ssh-ed25519 ") {
			t.Errorf("public key %q, want ed25519", pub)
		}
		pubPath := filepath.Join(dir, ".kyuu", "kyuu_ro.pub")
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != pub+"\n" {
			t.Errorf("kyuu_ro.pub = %q, want %q", raw, pub)
		}
		if res.SSHKeySource != source || res.SSHPublicKey != pub || res.SSHPublicKeyPath != pubPath {
			t.Errorf("result %+v, want source %s and the public key", res, source)
		}
		if !strings.Contains(out, pub) {
			t.Errorf("init output misses the public key:\n%s", out)
		}
		assertNoPrivateKey(t, stored, dir, out)
	}

	check(SSHKeyGenerated, "")
	key := testSSHKeyPEM(t)
	writeKeyFile(t, filepath.Join(home, ".ssh", "kyuu_ro_ed25519"), key)
	check(SSHKeyImported, key)
}

func TestInitWizardAsksForTheSSHKey(t *testing.T) {
	home := initHome(t)
	other := testSSHKeyPEM(t)
	writeKeyFile(t, filepath.Join(home, "other_key"), other)
	encrypted := writeKeyFile(t, filepath.Join(home, "encrypted"), encryptedSSHKeyPEM(t))
	defaultPath := filepath.Join(home, ".ssh", "kyuu_ro_ed25519")
	defaultKey := testSSHKeyPEM(t)
	pasted := strings.Split(strings.TrimSpace(testSSHKeyPEM(t)), "\n")

	for name, tc := range map[string]struct {
		file      string // content of the default key file, empty: no file
		opts      InitOptions
		answers   []string // up to the SSH key
		want      string   // key in the vault, empty: a generated one
		questions int
		output    []string
	}{
		"blank generates":            {"", InitOptions{}, []string{"192.0.2.10", ""}, "", 1, []string{"(blank to generate one)"}},
		"blank takes the default":    {defaultKey, InitOptions{}, []string{"192.0.2.10", ""}, defaultKey, 1, []string{"[~/.ssh/kyuu_ro_ed25519]"}},
		"path with a leading tilde":  {defaultKey, InitOptions{}, []string{"192.0.2.10", "~/other_key"}, other, 1, nil},
		"asks after --host":          {"", InitOptions{Hosts: []string{"192.0.2.10"}}, []string{"~/other_key"}, other, 1, nil},
		"asks after a bad --ssh-key": {"", InitOptions{Hosts: []string{"192.0.2.10"}, SSHKeyPath: encrypted}, []string{"~/other_key"}, other, 1, []string{"has a passphrase"}},
		"asks again":                 {"", InitOptions{}, []string{"192.0.2.10", "~/nope", encrypted, "~/other_key"}, other, 3, []string{"SSH key ~/nope cannot be read", "has a passphrase"}},
		"bad default":                {"not a key", InitOptions{}, []string{"192.0.2.10", "", ""}, "", 2, []string{"is not an SSH private key", "(blank to generate one)"}},
		"key pasted":                 {"", InitOptions{}, append(append([]string{"192.0.2.10"}, pasted...), "~/other_key"), other, 2, []string{"give the path of the key file"}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.file != "" {
				writeKeyFile(t, defaultPath, tc.file)
				defer os.Remove(defaultPath)
			}
			dir := t.TempDir()
			g := partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil)
			res, out, err := runInit(t, g, tc.opts, append(tc.answers, "alice", "", "", "none", "")...)
			if err != nil {
				t.Fatal(err)
			}
			cfg := loadTestConfig(t, g)
			if len(cfg.Targets) != 1 || cfg.Targets[0].PrivateKeyVaultRef != "ssh_private_key" {
				t.Fatalf("targets %+v, want private_key_vault_ref ssh_private_key", cfg.Targets)
			}
			stored := vaultSecret(t, g, "ssh_private_key")
			if tc.want != "" && stored != tc.want || tc.want == "" && res.SSHKeySource != SSHKeyGenerated {
				t.Errorf("the vault holds another key (source %s)", res.SSHKeySource)
			}
			if n := strings.Count(out, keyQuestion); n != tc.questions {
				t.Errorf("asked %d times for the key, want %d:\n%s", n, tc.questions, out)
			}
			for _, want := range tc.output {
				if !strings.Contains(out, want) {
					t.Errorf("output misses %q:\n%s", want, out)
				}
			}
			if len(cfg.Trust.GitHubUsers) != 1 || cfg.Trust.GitHubUsers[0] != "alice" {
				t.Errorf("the answers after the key moved: github_users %v", cfg.Trust.GitHubUsers)
			}
			assertNoPrivateKey(t, stored, dir, out)
			assertNoPrivateKey(t, strings.Join(pasted, "\n"), dir, out)
			if err := ui.ValidateCopy(out); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestInitWizardAsksForTheAccountAfterAnotherLogin(t *testing.T) {
	initHome(t)
	for _, tc := range []struct {
		answers             []string
		account, login, run string
	}{
		{[]string{"ubuntu@192.0.2.10", "", ""}, "kyuu-ro", "ubuntu@192.0.2.10:", `ssh -t ubuntu@192.0.2.10 "sudo sh kyuu-target-init.sh `},
		{[]string{"root@192.0.2.10", "root", ""}, "root", "root@192.0.2.10:", `ssh -t root@192.0.2.10 "sh kyuu-target-init.sh `},
	} {
		g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
		res, out, err := runInit(t, g, InitOptions{}, lastAnswers(tc.answers...)...)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(out, accountQuestion); n != 1 {
			t.Errorf("%v: asked %d times for the account:\n%s", tc.answers, n, out)
		}
		if got := loadTestConfig(t, g).Targets[0].SSHUser; got != tc.account {
			t.Errorf("%v: ssh_user %q, want %q", tc.answers, got, tc.account)
		}
		if !strings.HasSuffix(res.NextSteps[0].Command, " "+tc.login) || !strings.HasPrefix(res.NextSteps[1].Command, tc.run) {
			t.Errorf("%v: steps %+v", tc.answers, res.NextSteps[:2])
		}
	}

	// Not asked for kyuu-ro, nor when --host names the account.
	for _, tc := range []struct {
		opts    InitOptions
		answers []string
	}{
		{InitOptions{}, []string{"kyuu-ro@192.0.2.10", ""}},
		{InitOptions{Hosts: []string{"root@192.0.2.10"}}, []string{""}},
	} {
		_, out, err := runInit(t, partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil), tc.opts, lastAnswers(tc.answers...)...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, accountQuestion) {
			t.Errorf("%+v %v: asked for the account:\n%s", tc.opts, tc.answers, out)
		}
	}
}

func TestInitWithoutSSHTargetsSetsUpNoKey(t *testing.T) {
	initHome(t)
	fixture := demoFixtureTarget(t, "host-01").FixturePath
	for name, tc := range map[string]struct {
		opts    InitOptions
		answers []string
	}{
		"fixture":        {InitOptions{FixtureDirs: []string{fixture}}, nil},
		"fixture wizard": {InitOptions{FixtureDirs: []string{fixture}}, lastAnswers()},
		"local":          {InitOptions{LocalRoots: []string{fixture}}, nil},
		"local wizard":   {InitOptions{LocalRoots: []string{fixture}}, lastAnswers()},
		"host skipped":   {InitOptions{}, lastAnswers("")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			g := partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil)
			res, out, err := runInit(t, g, tc.opts, tc.answers...)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, keyQuestion) || strings.Contains(out, "SSH key") {
				t.Errorf("init asks for a key or mentions one:\n%s", out)
			}
			if res.SSHKeySource+res.SSHPublicKey+res.SSHPublicKeyPath != "" || openTestVault(t, g).Has("ssh_private_key") {
				t.Errorf("init set up a key: %+v", res)
			}
			if _, err := os.Stat(filepath.Join(dir, ".kyuu", "kyuu_ro.pub")); err == nil {
				t.Error("init wrote kyuu_ro.pub")
			}
			wantSteps := 1 // the first audit
			if name == "host skipped" {
				wantSteps = 0
			}
			if res.NextSteps == nil || len(res.NextSteps) != wantSteps || strings.Count(out, "Next steps") != wantSteps {
				t.Errorf("steps %+v, want %d:\n%s", res.NextSteps, wantSteps, out)
			}
		})
	}
}

func TestWindowsTargetsGetNoKeyFromInit(t *testing.T) {
	targets := []core.TargetConfig{{ID: "win-01", Type: core.TargetTypeSSH, Host: "192.0.2.20", Platform: "Windows"}}
	keys, err := planSSHKeys(nil, nil, targets, "", nil)
	if err != nil || len(keys) != 0 {
		t.Fatalf("keys %v, err %v, want none", keys, err)
	}
	keys, err = planSSHKeys(nil, nil, append(targets, core.TargetConfig{ID: "web-01", Type: core.TargetTypeSSH, Host: "192.0.2.10"}), "", nil)
	if err != nil || len(keys) != 1 || keys["web-01"].source != SSHKeyGenerated {
		t.Fatalf("keys %v, err %v, want a generated one for web-01", keys, err)
	}
}

func TestInitKeepsTheStoredSSHKey(t *testing.T) {
	home := initHome(t)
	inUse, other := testSSHKeyPEM(t), testSSHKeyPEM(t)
	inUsePath := writeKeyFile(t, filepath.Join(home, "in_use"), inUse)
	otherPath := writeKeyFile(t, filepath.Join(home, "other"), other)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	run := func(opts InitOptions, answers ...string) (InitResult, *core.Config) {
		t.Helper()
		res, _, err := runInit(t, g, opts, answers...)
		if err != nil {
			t.Fatal(err)
		}
		if vaultSecret(t, g, "ssh_private_key") != inUse {
			t.Fatal("init replaced the stored key")
		}
		return res, loadTestConfig(t, g)
	}
	run(InitOptions{Hosts: []string{"192.0.2.10"}, SSHKeyPath: inUsePath})

	// Again without --ssh-key: the targets use the stored key, not the default file.
	writeKeyFile(t, filepath.Join(home, ".ssh", "kyuu_ro_ed25519"), other)
	for _, answers := range [][]string{nil, lastAnswers("")} {
		res, cfg := run(InitOptions{Hosts: []string{"192.0.2.10", "192.0.2.11"}}, answers...)
		for _, target := range cfg.Targets {
			if target.PrivateKeyVaultRef != "ssh_private_key" {
				t.Errorf("target %s has private_key_vault_ref %q", target.ID, target.PrivateKeyVaultRef)
			}
		}
		if res.SSHKeySource != SSHKeyStored || res.SSHPublicKey != testPublicKey(t, inUse)+" kyuu-control" {
			t.Errorf("result %+v, want the stored key", res)
		}
	}

	// With another key: the targets use it, and the stored one stays. A second time stores no copy.
	for range 2 {
		_, cfg := run(InitOptions{Hosts: []string{"192.0.2.10"}, SSHKeyPath: otherPath})
		if ref := cfg.Targets[0].PrivateKeyVaultRef; ref != "ssh_private_key_2" || vaultSecret(t, g, ref) != other {
			t.Errorf("private_key_vault_ref %q does not name the key given with --ssh-key", ref)
		}
	}

	// A name chosen by the operator in kyuu.yaml stays too.
	cfg := loadTestConfig(t, g)
	cfg.Targets[0].PrivateKeyVaultRef = "web_key"
	savePartialAuditConfig(t, g.ConfigPath, cfg)
	if err := openTestVault(t, g).Set("web_key", other); err != nil {
		t.Fatal(err)
	}
	if _, cfg := run(InitOptions{Hosts: []string{"192.0.2.10"}}); cfg.Targets[0].PrivateKeyVaultRef != "web_key" {
		t.Errorf("private_key_vault_ref %q, want web_key", cfg.Targets[0].PrivateKeyVaultRef)
	}
}

func TestInitStoresTheGivenKeyWithoutAnSSHTarget(t *testing.T) {
	home := initHome(t)
	key := testSSHKeyPEM(t)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	if _, _, err := runInit(t, g, InitOptions{SSHKeyPath: writeKeyFile(t, filepath.Join(home, "key"), key)}); err != nil {
		t.Fatal(err)
	}
	if vaultSecret(t, g, "ssh_private_key") != key {
		t.Error("the vault holds another key")
	}
}

func TestInitWithAnUnusableStoredKey(t *testing.T) {
	initHome(t)
	g := partialAuditGlobals(filepath.Join(t.TempDir(), "kyuu.yaml"), nil)
	if _, _, err := runInit(t, g, InitOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := openTestVault(t, g).Set("ssh_private_key", "not a key"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runInit(t, g, InitOptions{Hosts: []string{"192.0.2.10"}}); err == nil || !strings.Contains(err.Error(), "vault key ssh_private_key is not an SSH private key") {
		t.Errorf("err = %v, want the stored key named", err)
	}
	if _, out, err := runInit(t, g, InitOptions{}, lastAnswers("192.0.2.10", "")...); err != nil || !strings.Contains(out, "vault key ssh_private_key is not an SSH private key") {
		t.Errorf("wizard: %v, want the stored key named:\n%s", err, out)
	}
	if ref := loadTestConfig(t, g).Targets[0].PrivateKeyVaultRef; ref != "ssh_private_key_2" || vaultSecret(t, g, "ssh_private_key") != "not a key" {
		t.Errorf("private_key_vault_ref %q, want a new key next to the stored value", ref)
	}
}

func TestInitRejectsUnusableSSHKeys(t *testing.T) {
	home := initHome(t)
	key := testSSHKeyPEM(t)
	for name, tc := range map[string]struct{ path, reason string }{
		"missing":    {filepath.Join(home, "missing"), "cannot be read: no such file"},
		"directory":  {home, "cannot be read"},
		"public key": {writeKeyFile(t, filepath.Join(home, "id.pub"), testPublicKey(t, key)+" me\n"), "is a public key"},
		"passphrase": {writeKeyFile(t, filepath.Join(home, "encrypted"), encryptedSSHKeyPEM(t)), "has a passphrase"},
		"no key":     {writeKeyFile(t, filepath.Join(home, "notes.txt"), "not a key\n"), "is not an SSH private key"},
		"truncated":  {writeKeyFile(t, filepath.Join(home, "cut"), key[:len(key)/2]), "is not an SSH private key"},
		"pasted":     {strings.TrimSpace(key), "give the path of the key file"},
	} {
		t.Run(name, func(t *testing.T) {
			// With the flag, and as the last answer the wizard gets.
			for mode, run := range map[string]func(GlobalOptions) (InitResult, string, error){
				"--ssh-key": func(g GlobalOptions) (InitResult, string, error) {
					return runInit(t, g, InitOptions{Hosts: []string{"192.0.2.10"}, SSHKeyPath: tc.path})
				},
				"wizard": func(g GlobalOptions) (InitResult, string, error) {
					return runInit(t, g, InitOptions{}, "192.0.2.10", tc.path)
				},
			} {
				dir := t.TempDir()
				_, out, err := run(partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil))
				if err == nil || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("%s: err = %v, want %q", mode, err, tc.reason)
				}
				if left, _ := os.ReadDir(dir); len(left) > 0 {
					t.Errorf("%s: init left files behind: %v", mode, left)
				}
				if err != nil {
					assertNoPrivateKey(t, key, dir, out, err.Error())
				}
			}
		})
	}
}

func TestInitNextStepsFillInRealValues(t *testing.T) {
	home := initHome(t)
	dir := filepath.Join(t.TempDir(), "my kyuu")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil)
	g.Program = "./kyuu"
	hosts := filepath.Join(home, "known", "hosts")
	res, out, err := runInit(t, g, InitOptions{
		Hosts:          []string{"192.0.2.10", "v6=[2001:db8::7]:2222", "ops=alice@web.example.com"},
		KnownHostsPath: hosts,
	})
	if err != nil {
		t.Fatal(err)
	}
	scripts := filepath.Join(dir, ".kyuu", "scripts")
	copied := "'" + filepath.Join(scripts, "kyuu-target-init.sh") + "' '" + filepath.Join(scripts, "kyuu-readonly-collect.sh") + "' '" + filepath.Join(scripts, "kyuu-look.sh") + "' "
	onboard := `kyuu-target-init.sh --pubkey '` + res.SSHPublicKey + `'"`
	record := func(portAndHost string) string {
		return "mkdir -p " + filepath.Dir(hosts) + " && ssh-keyscan -p " + portAndHost + " >> " + hosts
	}
	const fingerprints = `for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done`
	want := []InitStep{
		{Target: "host-01", RunOn: "kyuu", Command: "scp " + copied + "root@192.0.2.10:"},
		{Target: "v6", RunOn: "kyuu", Command: "scp -P 2222 " + copied + "'root@[2001:db8::7]:'"},
		{Target: "ops", RunOn: "kyuu", Command: "scp " + copied + "alice@web.example.com:"},
		{Target: "host-01", RunOn: "kyuu", Command: `ssh -t root@192.0.2.10 "sh ` + onboard},
		{Target: "v6", RunOn: "kyuu", Command: `ssh -t -p 2222 root@2001:db8::7 "sh ` + onboard},
		{Target: "ops", RunOn: "kyuu", Command: `ssh -t alice@web.example.com "sudo sh ` + onboard},
		{Target: "ops", RunOn: "kyuu", Command: `ssh alice@web.example.com "umask 077; mkdir -p .ssh; printf '\n%s\n' '` + res.SSHPublicKey + `' >> .ssh/authorized_keys"`},
		{Target: "host-01", RunOn: "kyuu", Command: record("22 192.0.2.10")},
		{Target: "v6", RunOn: "kyuu", Command: record("2222 2001:db8::7")},
		{Target: "ops", RunOn: "kyuu", Command: record("22 web.example.com")},
		{Target: "host-01", RunOn: "kyuu", Command: "ssh-keygen -l -F 192.0.2.10 -f " + hosts},
		{Target: "v6", RunOn: "kyuu", Command: "ssh-keygen -l -F '[2001:db8::7]:2222' -f " + hosts},
		{Target: "ops", RunOn: "kyuu", Command: "ssh-keygen -l -F web.example.com -f " + hosts},
		{Target: "host-01", RunOn: "server", Command: fingerprints},
		{Target: "v6", RunOn: "server", Command: fingerprints},
		{Target: "ops", RunOn: "server", Command: fingerprints},
		{RunOn: "kyuu", Command: "./kyuu audit --config '" + g.ConfigPath + "'"},
	}
	if len(res.NextSteps) != len(want) {
		t.Fatalf("%d steps, want %d: %+v", len(res.NextSteps), len(want), res.NextSteps)
	}
	for i, step := range res.NextSteps {
		if want[i].Title = step.Title; step != want[i] || step.Title == "" {
			t.Errorf("step %d:\n got %+v\nwant %+v", i, step, want[i])
		}
		if !strings.Contains(out, "      "+step.Command+"\n") {
			t.Errorf("output misses the command %s", step.Command)
		}
	}
	if n := strings.Count(out, fingerprints); n != 1 {
		t.Errorf("the command that is the same for every server appears %d times:\n%s", n, out)
	}
	if err := ui.ValidateCopy(out); err != nil {
		t.Error(err)
	}
}

// TestInitNextStepsRun runs the printed commands against stand-ins for ssh and scp that work on a
// local directory. The onboarding script only gets as far as --dry-run.
func TestInitNextStepsRun(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	home := initHome(t)
	server, bin := t.TempDir(), t.TempDir()
	for name, script := range map[string]string{
		"scp":         `while [ $# -gt 1 ]; do cp "$1" "$SERVER/" || exit 1; shift; done`,
		"ssh":         `for last; do :; done; cd "$SERVER" && exec sh -c "$last"`,
		"sudo":        `exec "$@"`,
		"ssh-keyscan": `echo "$3 ssh-ed25519 AAAA"`,
		"ssh-keygen":  `grep "^$3 " "$HOME/.ssh/known_hosts"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	res, _, err := runInit(t, partialAuditGlobals(filepath.Join(dir, "kyuu.yaml"), nil), InitOptions{Hosts: []string{"alice@192.0.2.10"}})
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for _, step := range res.NextSteps {
		if step.RunOn != StepOnKYUU || strings.HasPrefix(step.Command, "kyuu ") {
			continue
		}
		cmd := exec.Command(sh, "-c", step.Command)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "SERVER="+server, "HOME="+home)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", step.Command, err, out)
		}
		got.Write(out)
		if strings.HasPrefix(step.Command, "scp ") {
			script := filepath.Join(server, "kyuu-target-init.sh")
			if err := os.Rename(script, filepath.Join(server, "script.sh")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(script, []byte(`exec sh ./script.sh "$@" --dry-run`+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, want := range []string{
		`command="/usr/local/bin/kyuu-readonly-collect.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ` + res.SSHPublicKey + "\n",
		"192.0.2.10 ssh-ed25519 AAAA\n",
	} {
		if !strings.Contains(got.String(), want) {
			t.Errorf("the commands did not print %q:\n%s", want, got.String())
		}
	}
	raw, err := os.ReadFile(filepath.Join(server, ".ssh", "authorized_keys"))
	if err != nil || strings.TrimSpace(string(raw)) != res.SSHPublicKey {
		t.Errorf("authorized_keys of alice = %q (%v), want the public key", raw, err)
	}
}

func TestAuditWithoutSSHKeySaysHowToAddIt(t *testing.T) {
	initHome(t)
	audit := func(ref string, vaultExists bool) (*core.AuditReport, error, string) {
		t.Helper()
		cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "host-01", Type: core.TargetTypeSSH, Host: "192.0.2.10", PrivateKeyVaultRef: ref})
		savePartialAuditConfig(t, cfgPath, &cfg)
		g := partialAuditGlobals(cfgPath, io.Discard)
		g.Program = "./kyuu"
		if vaultExists {
			if _, err := OpenVaultIfNeeded(g, &cfg, true); err != nil {
				t.Fatal(err)
			}
		}
		rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true})
		return rep, err, "run `./kyuu init --ssh-key-only --config " + cfgPath + "`"
	}
	for _, vaultExists := range []bool{true, false} {
		rep, err, command := audit("", vaultExists)
		_ = requirePartial(t, rep, err)
		if len(rep.FailedSources) != 1 || rep.FailedSources[0].Error != "no SSH key: "+command {
			t.Errorf("vault %v: failed sources %+v, want %s", vaultExists, rep.FailedSources, command)
		}
	}
	// A name that is missing in the vault still stops the audit.
	if rep, err, command := audit("ssh_private_key", true); rep != nil || !errors.Is(err, security.ErrSecretNotFound) || !strings.HasSuffix(err.Error(), command) {
		t.Errorf("err = %v, want ErrSecretNotFound with %s", err, command)
	}
}

func TestInitSSHKeyOnlyRepairsAConfigWithoutKey(t *testing.T) {
	home := initHome(t)
	cfgPath, cfg := newPartialAuditConfig(t,
		core.TargetConfig{ID: "host-01", Type: core.TargetTypeSSH, Host: "127.0.0.1", SSHPort: 1, KnownHostsPath: filepath.Join(home, "hosts")},
		core.TargetConfig{ID: "win-01", Type: core.TargetTypeSSH, Host: "192.0.2.20", Platform: "windows"},
		core.TargetConfig{ID: "own-key", Type: core.TargetTypeSSH, Host: "192.0.2.30", PrivateKeyVaultRef: "own_key"},
	)
	savePartialAuditConfig(t, cfgPath, &cfg)
	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	g := partialAuditGlobals(cfgPath, nil)
	vault, err := OpenVaultIfNeeded(g, &cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("own_key", testSSHKeyPEM(t)); err != nil {
		t.Fatal(err)
	}
	res, out, err := runInit(t, g, InitOptions{SSHKeyOnly: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	key := vaultSecret(t, g, "ssh_private_key")
	if after, err := os.ReadFile(cfgPath); err != nil || !bytes.Equal(before, after) {
		t.Errorf("kyuu.yaml changed (%v):\n%s", err, after)
	}
	if res.SSHKeySource != SSHKeyGenerated || strings.Count(out, keyQuestion) != 1 {
		t.Errorf("result %+v, output:\n%s", res, out)
	}
	assertNoPrivateKey(t, key, filepath.Dir(cfgPath), out)
	wantWindows := `powershell.exe -ExecutionPolicy Bypass -File "$HOME\kyuu-target-init.ps1" -Access Standard -Transport ForceCommand -PublicKey "` + res.SSHPublicKey + `"`
	var windows []string
	for _, step := range res.NextSteps {
		if step.Target == "own-key" {
			t.Errorf("step for a target with its own key: %+v", step)
		}
		if step.Target == "win-01" && step.RunOn == StepOnServer {
			windows = append(windows, step.Command)
		}
	}
	if len(windows) != 1 || windows[0] != wantWindows {
		t.Errorf("commands on the Windows server %q, want %q", windows, wantWindows)
	}

	// The audit now gets past the key.
	rep, err := RunAudit(context.Background(), g, AuditOptions{NoNotify: true, Quiet: true})
	_ = requirePartial(t, rep, err)
	for _, f := range rep.FailedSources {
		if strings.Contains(f.Error, "no SSH key") {
			t.Errorf("target %s still misses the key: %s", f.ID, f.Error)
		}
	}

	// Again: same key, no question, one ledger entry.
	if res, out, err = runInit(t, g, InitOptions{SSHKeyOnly: true}, ""); err != nil || res.SSHKeySource != SSHKeyStored || strings.Contains(out, keyQuestion) {
		t.Errorf("second run: %v, %+v\n%s", err, res, out)
	}
	other := writeKeyFile(t, filepath.Join(home, "other"), testSSHKeyPEM(t))
	if _, _, err := runInit(t, g, InitOptions{SSHKeyOnly: true, SSHKeyPath: other}); err == nil || !strings.Contains(err.Error(), "`kyuu vault delete ssh_private_key") {
		t.Errorf("another key: %v, want how to remove the stored one", err)
	}
	if vaultSecret(t, g, "ssh_private_key") != key {
		t.Error("the stored key changed")
	}
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	added := 0
	for _, e := range entries {
		if e.Action == "config.ssh_key" {
			added++
		}
	}
	if added != 1 {
		t.Errorf("%d ledger entries for the key, want 1", added)
	}

	cfg.Targets = cfg.Targets[2:]
	savePartialAuditConfig(t, cfgPath, &cfg)
	if _, _, err := runInit(t, g, InitOptions{SSHKeyOnly: true}); err == nil || !strings.Contains(err.Error(), "no SSH target") {
		t.Errorf("without a target that needs a key: %v", err)
	}
}
