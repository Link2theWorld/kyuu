package app

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// sshKeyVaultRef is the vault name of the key kyuu init sets up. kyuu audit uses it for SSH
	// targets without private_key_vault_ref.
	sshKeyVaultRef = "ssh_private_key"
	// defaultSSHKeyPath is the key file kyuu init takes when it exists.
	defaultSSHKeyPath = "~/.ssh/kyuu_ro_ed25519"
	sshPublicKeyFile  = "kyuu_ro.pub" // next to the vault
	sshKeyComment     = "kyuu-control"
)

// Origin of the SSH key of kyuu init (InitResult.SSHKeySource).
const (
	SSHKeyGenerated = "generated" // new pair, private key only in the vault
	SSHKeyImported  = "imported"  // copied from a file into the vault
	SSHKeyStored    = "stored"    // already in the vault
)

// Reasons why KYUU cannot use a key. They follow the name of the key in a message.
var (
	errSSHKeyPublic    = errors.New("is a public key, give the private key (the same name without .pub)")
	errSSHKeyEncrypted = errors.New("has a passphrase, KYUU needs a key without one")
	errSSHKeyInvalid   = errors.New("is not an SSH private key KYUU can use")
)

// sshKey is a private key KYUU logs in with.
type sshKey struct {
	source string // SSHKeyGenerated, SSHKeyImported or SSHKeyStored
	name   string // file of an imported key, vault name of a stored one
	pem    string
	public ssh.PublicKey
}

// authorizedKey returns the public key as an authorized_keys line.
func (k sshKey) authorizedKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.public))) + " " + sshKeyComment
}

func (k sshKey) samePair(other sshKey) bool {
	return bytes.Equal(k.public.Marshal(), other.public.Marshal())
}

func parseSSHKey(source, name, raw string) (sshKey, error) {
	signer, err := ssh.ParsePrivateKey([]byte(raw))
	if err == nil {
		return sshKey{source: source, name: name, pem: raw, public: signer.PublicKey()}, nil
	}
	var passphraseMissing *ssh.PassphraseMissingError
	block, _ := pem.Decode([]byte(raw))
	switch {
	case errors.As(err, &passphraseMissing), block != nil && block.Type == "ENCRYPTED PRIVATE KEY":
		return sshKey{}, errSSHKeyEncrypted
	case block != nil && strings.HasSuffix(block.Type, "PUBLIC KEY"):
		return sshKey{}, errSSHKeyPublic
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw)); err == nil {
		return sshKey{}, errSSHKeyPublic
	}
	return sshKey{}, errSSHKeyInvalid
}

// readSSHKey reads the private key file at path. Its errors name the path and never quote the content.
func readSSHKey(path string) (sshKey, error) {
	if strings.Contains(path, "-----BEGIN") || strings.ContainsAny(path, "\r\n") {
		return sshKey{}, errors.New("app: SSH key: give the path of the key file, not the key")
	}
	raw, err := readFileLimit(collectors.ExpandHome(path), maxVaultValueBytes)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return sshKey{}, fmt.Errorf("app: SSH key %s cannot be read: %w", path, err)
	}
	key, err := parseSSHKey(SSHKeyImported, path, string(raw))
	if err != nil {
		return sshKey{}, fmt.Errorf("app: SSH key %s %w", path, err)
	}
	return key, nil
}

func readFileLimit(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func generateSSHKey() (sshKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return sshKey{}, fmt.Errorf("app: generate SSH key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, sshKeyComment)
	if err != nil {
		return sshKey{}, fmt.Errorf("app: generate SSH key: %w", err)
	}
	return parseSSHKey(SSHKeyGenerated, "", string(pem.EncodeToMemory(block)))
}

func storedSSHKey(vault *security.Vault, ref string) (sshKey, error) {
	raw, err := vault.Get(ref)
	if err != nil {
		return sshKey{}, err
	}
	key, err := parseSSHKey(SSHKeyStored, ref, raw)
	if err != nil {
		return sshKey{}, fmt.Errorf("app: vault key %s %w", ref, err)
	}
	return key, nil
}

// storeSSHKey puts key into the vault and returns its name there. A different key stored as
// ssh_private_key stays, and key gets the next free name.
func storeSSHKey(vault *security.Vault, key sshKey) (string, error) {
	if key.source == SSHKeyStored {
		return key.name, nil
	}
	ref := sshKeyVaultRef
	for n := 2; vault.Has(ref); n++ {
		if have, err := storedSSHKey(vault, ref); err == nil && have.samePair(key) {
			return ref, nil
		}
		ref = fmt.Sprintf("%s_%d", sshKeyVaultRef, n)
	}
	return ref, vault.Set(ref, key.pem)
}

// writeSSHPublicKey writes the public key next to the vault and returns the path of the file.
func writeSSHPublicKey(vaultPath string, key sshKey) (string, error) {
	path := filepath.Join(filepath.Dir(vaultPath), sshPublicKeyFile)
	if err := os.WriteFile(path, []byte(key.authorizedKey()+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("app: write SSH public key: %w", err)
	}
	return path, nil
}

func isWindowsTarget(t core.TargetConfig) bool {
	platform, _ := core.NormalizePlatform(t.Platform)
	return platform == core.PlatformWindows
}

// planSSHKeys picks the key of each SSH target, by target ID, before anything is written: the one it
// has in the vault, or a new one for all of them. configured are the targets of the current kyuu.yaml.
// Windows targets get no key, kyuu-target-init.ps1 sets them up. Without a target, the key at path is
// returned under an empty ID.
func planSSHKeys(vault *security.Vault, configured, targets []core.TargetConfig, path string, w *initWizard) (map[string]sshKey, error) {
	keys := make(map[string]sshKey)
	var ids []string
	var storedErr error
	for _, t := range targets {
		if t.Type != core.TargetTypeSSH || isWindowsTarget(t) {
			continue
		}
		ids = append(ids, t.ID)
		if ref := storedSSHKeyRef(vault, configured, t); ref != "" && storedErr == nil {
			keys[t.ID], storedErr = storedSSHKey(vault, ref)
		}
	}
	if len(ids) == 0 {
		if path != "" { // for a target added to kyuu.yaml later
			key, err := readSSHKey(path)
			if err != nil {
				return nil, err
			}
			keys[""] = key
		}
		return keys, nil
	}
	if storedErr != nil && path == "" {
		if w == nil {
			return nil, fmt.Errorf("%w; choose another key with --ssh-key", storedErr)
		}
		w.sayError(storedErr)
	}
	key, err := chooseSSHKey(path, storedErr == nil && len(keys) > 0, w)
	if err != nil {
		return nil, err
	}
	if key != nil {
		for _, id := range ids {
			keys[id] = *key
		}
	}
	return keys, nil
}

// storedSSHKeyRef returns the vault name of the key target already has: the one kyuu.yaml names for
// the same host, else for another SSH target, else ssh_private_key. It is empty without a stored key.
func storedSSHKeyRef(vault *security.Vault, configured []core.TargetConfig, target core.TargetConfig) string {
	if vault == nil {
		return ""
	}
	other := ""
	for _, c := range configured {
		if c.Type != core.TargetTypeSSH || !vault.Has(c.PrivateKeyVaultRef) {
			continue
		}
		if c.Host == target.Host && c.SSHPort == target.SSHPort {
			return c.PrivateKeyVaultRef
		}
		other = firstNonEmpty(other, c.PrivateKeyVaultRef)
	}
	if other == "" && vault.Has(sshKeyVaultRef) {
		return sshKeyVaultRef
	}
	return other
}

// chooseSSHKey returns the key file at path, the default key file, or a new pair, and nil to keep the
// stored keys. w asks the operator, again after an unusable answer. Without w an unusable key is an
// error.
func chooseSSHKey(path string, haveStored bool, w *initWizard) (*sshKey, error) {
	var lastErr error
	if path != "" {
		key, err := readSSHKey(path)
		if err == nil {
			return &key, nil
		}
		if w == nil {
			return nil, err
		}
		w.sayError(err)
		lastErr = err
	}

	def, blank := "", "blank to generate one"
	if haveStored {
		blank = "blank to keep the stored one"
	} else if _, err := os.Stat(collectors.ExpandHome(defaultSSHKeyPath)); err == nil {
		def = defaultSSHKeyPath
	}
	for {
		answer := ""
		if w != nil {
			var ok bool
			if answer, ok = w.askSSHKeyPath(def, blank); !ok && lastErr != nil {
				return nil, lastErr
			}
		}
		if answer == "" {
			answer = def
		}
		if answer == "" {
			if haveStored {
				return nil, nil
			}
			key, err := generateSSHKey()
			return &key, err
		}
		key, err := readSSHKey(answer)
		if err == nil {
			return &key, nil
		}
		if w == nil {
			return nil, fmt.Errorf("%w; choose another key with --ssh-key", err)
		}
		w.sayError(err)
		lastErr = err
		if answer == def {
			def = ""
		}
	}
}

// usesDefaultSSHKey reports whether t logs in with ssh_private_key.
func usesDefaultSSHKey(t core.TargetConfig) bool {
	return t.Type == core.TargetTypeSSH && firstNonEmpty(t.PrivateKeyVaultRef, sshKeyVaultRef) == sshKeyVaultRef
}

// withSSHKey returns t with the vault name of its key filled in. Without that key in the vault, the
// error says how to add it.
func withSSHKey(g GlobalOptions, vault *security.Vault, t core.TargetConfig) (core.TargetConfig, error) {
	if !usesDefaultSSHKey(t) {
		return t, nil
	}
	if vault == nil || !vault.Has(sshKeyVaultRef) {
		err := errors.New("no SSH key")
		if t.PrivateKeyVaultRef != "" {
			err = fmt.Errorf("%w: %q", security.ErrSecretNotFound, sshKeyVaultRef)
		}
		return t, fmt.Errorf("%w: run `%s`", err, g.commandLine("init", "--ssh-key-only"))
	}
	t.PrivateKeyVaultRef = sshKeyVaultRef
	return t, nil
}

// runInitSSHKey gives the SSH targets of the current kyuu.yaml that have no key one, stored as
// ssh_private_key. kyuu.yaml stays as it is.
func runInitSSHKey(g GlobalOptions, opts InitOptions, w *initWizard) (InitResult, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return InitResult{}, err
	}
	var targets []core.TargetConfig
	for _, t := range cfg.Targets {
		if usesDefaultSSHKey(t) {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return InitResult{}, fmt.Errorf("app: no SSH target in %s needs a key", g.configFile())
	}

	vault, err := openExistingVault(g, cfg)
	if err != nil {
		return InitResult{}, err
	}
	var key sshKey
	if vault != nil && vault.Has(sshKeyVaultRef) {
		if key, err = storedSSHKey(vault, sshKeyVaultRef); err != nil {
			return InitResult{}, fmt.Errorf("%w; remove it with `%s`", err, g.commandLine("vault", "delete", sshKeyVaultRef))
		}
		if opts.SSHKeyPath != "" {
			given, err := readSSHKey(opts.SSHKeyPath)
			if err != nil {
				return InitResult{}, err
			}
			if !given.samePair(key) {
				return InitResult{}, fmt.Errorf("app: the vault has another %s; remove it with `%s`", sshKeyVaultRef, g.commandLine("vault", "delete", sshKeyVaultRef))
			}
		}
	} else {
		chosen, err := chooseSSHKey(opts.SSHKeyPath, false, w)
		if err != nil {
			return InitResult{}, err
		}
		key = *chosen
		if vault == nil {
			if vault, err = OpenVaultIfNeeded(g, cfg, true); err != nil {
				return InitResult{}, err
			}
		}
		if err := vault.Set(sshKeyVaultRef, key.pem); err != nil {
			return InitResult{}, err
		}
	}

	if key.source != SSHKeyStored {
		ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
		if err != nil {
			return InitResult{}, err
		}
		if _, err := ledger.Append("config.ssh_key", "operator", g.configFile(), map[string]string{"source": key.source}); err != nil {
			return InitResult{}, err
		}
	}

	res := newInitResult(g.configFile(), cfg)
	keys := make(map[string]sshKey, len(targets))
	for _, t := range targets {
		keys[t.ID] = key
		res.KnownHostsPath = firstNonEmpty(res.KnownHostsPath, t.KnownHostsPath)
	}
	if err := res.prepareOnboarding(g, cfg, keys, nil, opts.WriteTargetScriptDir); err != nil {
		return InitResult{}, err
	}

	out := g.stdout()
	_, _ = fmt.Fprintf(out, " SSH key ready\n")
	_, _ = fmt.Fprintf(out, "   Encrypted vault %s\n", res.VaultPath)
	_, _ = fmt.Fprintf(out, "   Target script   %s\n", res.TargetInitScriptPath)
	res.printSSHKey(out)
	printInitSteps(out, res.NextSteps)
	return res, nil
}
