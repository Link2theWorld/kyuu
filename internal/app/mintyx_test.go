package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

// The key of a Mintyx pairing is known on its server, in its account. Everywhere else it is a stranger, like any other key.
func TestMintyxPairingKeyIsKnownOnlyWherePaired(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "LOCALAPPDATA"} {
		t.Setenv(name, home)
	}
	dir, err := os.UserConfigDir()
	if err != nil || os.Getenv("OS") == "Windows_NT" {
		dir = home
	}
	newKey := func() ssh.PublicKey {
		k, err := generateSSHKey()
		if err != nil {
			t.Fatal(err)
		}
		return k.public
	}
	line := func(k ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(k)) }
	host, otherHost, paired, stranger := newKey(), newKey(), newKey(), newKey()

	known := filepath.Join(home, "known_hosts")
	if err := os.WriteFile(known, []byte(knownhosts.Line([]string{"127.0.0.1:2222"}, host)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := core.TargetConfig{ID: "web", Type: core.TargetTypeSSH, Host: "127.0.0.1", SSHPort: 2222, KnownHostsPath: known}
	// The deployer may have reached the server at another address.
	note := func(hostKey ssh.PublicKey) string {
		raw, _ := json.Marshal(map[string]any{"servers": map[string]any{"concord 192.0.2.10:22": map[string]any{
			"hostKey": ssh.FingerprintSHA256(hostKey), "publicKey": line(paired),
		}}})
		return string(raw)
	}

	for _, tc := range []struct {
		name, note, account, shell string
		groups                     []string
		key                        ssh.PublicKey
		known                      bool
	}{
		{"paired", note(host), "mintyx-link", "/usr/sbin/nologin", nil, paired, true},
		{"another key", note(host), "mintyx-link", "/usr/sbin/nologin", nil, stranger, false},
		{"another server", note(otherHost), "mintyx-link", "/usr/sbin/nologin", nil, paired, false},
		{"another account", note(host), "ops", "/usr/sbin/nologin", nil, paired, false},
		{"the account got a shell", note(host), "mintyx-link", "/bin/bash", nil, paired, false},
		{"the account got rights", note(host), "mintyx-link", "/usr/sbin/nologin", []string{"docker"}, paired, false},
		{"damaged note", "{", "mintyx-link", "/usr/sbin/nologin", nil, paired, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.MkdirAll(filepath.Join(dir, "mintyx"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "mintyx", "myntra_pairings.json"), []byte(tc.note), 0o600); err != nil {
				t.Fatal(err)
			}
			facts, err := mintyxPairings(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			facts = append(facts,
				core.NewFact("ssh", "web", "host.user", tc.account, map[string]any{"username": tc.account, "uid": 996, "shell": tc.shell, "groups": tc.groups}),
				core.NewFact("ssh", "web", "host.authorized_key", "k", map[string]any{"username": tc.account, "public_key": line(tc.key), "fingerprint": ssh.FingerprintSHA256(tc.key)}),
			)
			cfg := &core.Config{Trust: core.TrustConfig{TrustedSSHKeyFingerprints: []string{"SHA256:mine"}}}
			reported := 0
			for _, r := range identity.DefaultRules() {
				if r.ID() != identity.RuleOrphanSSHKey && r.ID() != identity.RuleOrphanSSHKeyPrivileged {
					continue
				}
				found, err := r.Evaluate(context.Background(), core.NewEvalContext(facts, cfg, time.Now()))
				if err != nil {
					t.Fatal(err)
				}
				reported += len(found)
			}
			if (reported == 0) != tc.known {
				t.Errorf("reported %d times", reported)
			}
		})
	}
}
