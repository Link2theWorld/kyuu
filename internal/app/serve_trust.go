package app

import (
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/identity"
)

// trustDesk keeps the SSH keys that the person claims on the page, see dashboard.TrustDesk. serve sees the change of
// kyuu.yaml by itself and audits again.
type trustDesk struct{ *setupDesk }

// TrustedKeys reads kyuu.yaml: the running serve does not know yet what was claimed a moment ago. It does not take mu,
// which is held while Cloudflare answers, and the page would wait for it.
func (d *trustDesk) TrustedKeys() []string {
	cfg, err := core.LoadConfig(d.g.configFile())
	if err != nil {
		cfg = d.cfg
	}
	keys := append([]string{}, cfg.Trust.TrustedSSHKeyFingerprints...)
	for _, public := range cfg.Trust.TrustedSSHPublicKeys {
		if fingerprint, err := identity.ComputeSSHFingerprint(public); err == nil {
			keys = append(keys, fingerprint)
		}
	}
	return keys
}

func (d *trustDesk) TrustKey(fingerprint string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.trust(fingerprint)
}

// trust adds the fingerprints of keys to the trusted ones in kyuu.yaml, as kyuu init --trusted-key does. The caller holds mu.
func (d *setupDesk) trust(fingerprints ...string) error {
	if len(fingerprints) == 0 {
		return nil
	}
	file := d.g.configFile()
	cfg, err := core.LoadConfig(file)
	if err != nil {
		return err
	}
	for _, fingerprint := range fingerprints {
		cfg.Trust.TrustedSSHKeyFingerprints = appendUniqueString(cfg.Trust.TrustedSSHKeyFingerprints, fingerprint)
	}
	return core.SaveConfig(file, cfg)
}

// loginKeyFingerprint returns the fingerprint of the key in the file that the person logs in with, or "". It reads the
// private key only when there is no public one next to it, and keeps nothing of it.
func loginKeyFingerprint(file string) string {
	if file == "" {
		return ""
	}
	if raw, err := readFileLimit(strings.TrimSuffix(file, ".pub")+".pub", maxVaultValueBytes); err == nil {
		if public, _, _, _, err := ssh.ParseAuthorizedKey(raw); err == nil {
			return ssh.FingerprintSHA256(public)
		}
	}
	key, err := readSSHKey(file)
	if err != nil {
		return "" // it has a passphrase, or the login went another way
	}
	return ssh.FingerprintSHA256(key.public)
}
