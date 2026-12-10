package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"golang.org/x/term"

	"github.com/Link2theWorld/kyuu/internal/security"
)

// maxVaultValueBytes bounds one secret read for kyuu vault set (PEM keys and certificates fit easily).
const maxVaultValueBytes = 1 << 20

var vaultKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// ValidateVaultKey checks a *_vault_ref name.
func ValidateVaultKey(key string) error {
	if !vaultKeyPattern.MatchString(key) {
		return fmt.Errorf("app: vault key %q must be 1-128 letters, digits, '.', '_' or '-'", key)
	}
	return nil
}

// ReadVaultSecret reads one secret value: hidden from a terminal, otherwise all of r. One trailing
// newline is removed; other bytes are kept as given.
func ReadVaultSecret(r io.Reader, prompt io.Writer, key string) (string, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprintf(prompt, "Value for %s: ", key)
		raw, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(prompt)
		if err != nil {
			return "", fmt.Errorf("app: read value: %w", err)
		}
		return checkVaultValue(raw)
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxVaultValueBytes+1))
	if err != nil {
		return "", fmt.Errorf("app: read value: %w", err)
	}
	if len(raw) > maxVaultValueBytes {
		return "", fmt.Errorf("app: value is larger than %d bytes", maxVaultValueBytes)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	raw = bytes.TrimSuffix(raw, []byte("\r"))
	return checkVaultValue(raw)
}

func checkVaultValue(raw []byte) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", errors.New("app: value is empty")
	}
	return string(raw), nil
}

// RunVaultSet unlocks the vault (creating it when it does not exist yet), then stores the value
// readValue returns under key.
func RunVaultSet(g GlobalOptions, key string, readValue func() (string, error)) error {
	if err := ValidateVaultKey(key); err != nil {
		return err
	}
	v, err := openVaultForCommand(g, true)
	if err != nil {
		return err
	}
	value, err := readValue()
	if err != nil {
		return err
	}
	if value == "" {
		return errors.New("app: value is empty")
	}
	return v.Set(key, value)
}

// RunVaultList returns the stored key names, sorted. Values are never read out.
func RunVaultList(g GlobalOptions) ([]string, error) {
	v, err := openVaultForCommand(g, false)
	if err != nil {
		return nil, err
	}
	return v.ListKeys(), nil
}

// RunVaultDelete removes key from the vault.
func RunVaultDelete(g GlobalOptions, key string) error {
	if err := ValidateVaultKey(key); err != nil {
		return err
	}
	v, err := openVaultForCommand(g, false)
	if err != nil {
		return err
	}
	return v.Delete(key)
}

func openVaultForCommand(g GlobalOptions, create bool) (*security.Vault, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	effCfg := *cfg
	effCfg.ApplyDefaults()
	path := strings.TrimSpace(effCfg.Storage.VaultPath)
	if !create {
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("app: no vault at %s (run kyuu init or kyuu vault set first)", path)
		}
	}
	return OpenVaultIfNeeded(g, &effCfg, true)
}
