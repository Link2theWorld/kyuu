package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	vaultFormatVersion = 1
	vaultKDFArgon2id   = "argon2id"
	aes256KeyBytes     = 32
	vaultSaltBytes     = 16
	gcmNonceBytes      = 12
)

var (
	// ErrEmptyPassphrase is returned when initializing or unlocking a Vault without a master passphrase.
	ErrEmptyPassphrase = errors.New("security: master passphrase cannot be empty")
	// ErrVaultDecryptFailed indicates an incorrect master passphrase or tampered ciphertext/header.
	ErrVaultDecryptFailed = errors.New("security: vault authentication failed (wrong passphrase or tampered file)")
	// ErrSecretNotFound is returned when a requested credential key is absent from the Vault.
	ErrSecretNotFound = errors.New("security: secret key not found in vault")
	// ErrCorruptedVault indicates malformed vault envelope parameters.
	ErrCorruptedVault = errors.New("security: corrupted or unsupported vault envelope")
)

// Argon2Params defines Argon2id key derivation parameters persisted in the authenticated vault header.
type Argon2Params struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// DefaultArgon2Params returns hardened OWASP-aligned Argon2id parameters within KYUU's lightweight RAM budget.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Time:      2,
		MemoryKiB: 32 * 1024, // 32 MiB
		Threads:   2,
	}
}

func (p Argon2Params) validate() error {
	if p.Time < 1 || p.Time > 64 {
		return fmt.Errorf("%w: invalid argon2 time %d", ErrCorruptedVault, p.Time)
	}
	if p.MemoryKiB < 8*1024 || p.MemoryKiB > 512*1024 {
		return fmt.Errorf("%w: invalid argon2 memory_kib %d", ErrCorruptedVault, p.MemoryKiB)
	}
	if p.Threads < 1 || p.Threads > 32 {
		return fmt.Errorf("%w: invalid argon2 threads %d", ErrCorruptedVault, p.Threads)
	}
	return nil
}

// VaultOption customizes Vault creation behavior.
type VaultOption func(*Vault)

// WithArgon2Params overrides Argon2id parameters when creating or re-encrypting a Vault.
func WithArgon2Params(params Argon2Params) VaultOption {
	return func(v *Vault) {
		v.params = params
	}
}

type vaultEnvelope struct {
	Version    int          `json:"version"`
	KDF        string       `json:"kdf"`
	KDFParams  Argon2Params `json:"kdf_params"`
	Salt       string       `json:"salt"`
	Nonce      string       `json:"nonce"`
	Ciphertext string       `json:"ciphertext"`
}

func (e vaultEnvelope) aadBytes() []byte {
	return []byte(fmt.Sprintf("kyuu-vault:v%d:%s:t=%d,m=%d,p=%d:salt=%s",
		e.Version, e.KDF, e.KDFParams.Time, e.KDFParams.MemoryKiB, e.KDFParams.Threads, e.Salt))
}

// DeriveKeyArgon2id derives a 256-bit AES key from passphrase and salt using Argon2id.
func DeriveKeyArgon2id(passphrase string, salt []byte, params Argon2Params) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if len(salt) < vaultSaltBytes {
		return nil, fmt.Errorf("%w: salt too short", ErrCorruptedVault)
	}
	if err := params.validate(); err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(passphrase), salt, params.Time, params.MemoryKiB, params.Threads, aes256KeyBytes), nil
}

// EncryptAES256GCM encrypts plaintext with a 32-byte key and optional AAD, returning nonce || ciphertext.
func EncryptAES256GCM(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != aes256KeyBytes {
		return nil, fmt.Errorf("security: AES-256 requires %d-byte key, got %d", aes256KeyBytes, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// DecryptAES256GCM decrypts nonce || ciphertext produced by EncryptAES256GCM.
func DecryptAES256GCM(key, blob, aad []byte) ([]byte, error) {
	if len(key) != aes256KeyBytes {
		return nil, fmt.Errorf("security: AES-256 requires %d-byte key, got %d", aes256KeyBytes, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, ErrVaultDecryptFailed
	}
	nonce := blob[:gcm.NonceSize()]
	ciphertext := blob[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrVaultDecryptFailed
	}
	return pt, nil
}

// Vault provides an AES-256-GCM encrypted credential store backed by Argon2id key derivation.
// Plaintext secrets exist only in memory while unlocked and are never written unencrypted to disk.
type Vault struct {
	mu         sync.RWMutex
	path       string
	passphrase string
	params     Argon2Params
	salt       []byte
	derivedKey []byte
	secrets    map[string]string
}

// OpenVault loads and unlocks an existing encrypted vault at path, or initializes a new encrypted vault
// ready to persist to path when it does not yet exist.
func OpenVault(path, passphrase string, opts ...VaultOption) (*Vault, error) {
	if passphrase == "" {
		return nil, ErrEmptyPassphrase
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("security: vault path cannot be empty")
	}

	v := &Vault{
		path:       path,
		passphrase: passphrase,
		params:     DefaultArgon2Params(),
		secrets:    make(map[string]string),
	}
	for _, opt := range opts {
		opt(v)
	}
	if err := v.params.validate(); err != nil {
		return nil, err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			salt := make([]byte, vaultSaltBytes)
			if _, err := io.ReadFull(rand.Reader, salt); err != nil {
				return nil, err
			}
			key, err := DeriveKeyArgon2id(passphrase, salt, v.params)
			if err != nil {
				return nil, err
			}
			v.salt = salt
			v.derivedKey = key
			return v, nil
		}
		return nil, err
	}

	if err := v.loadFromBytes(raw); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) loadFromBytes(raw []byte) error {
	var env vaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: invalid json", ErrCorruptedVault)
	}
	if env.Version != vaultFormatVersion || env.KDF != vaultKDFArgon2id {
		return fmt.Errorf("%w: unsupported version=%d kdf=%q", ErrCorruptedVault, env.Version, env.KDF)
	}
	if err := env.KDFParams.validate(); err != nil {
		return err
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < vaultSaltBytes {
		return fmt.Errorf("%w: invalid salt", ErrCorruptedVault)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != gcmNonceBytes {
		return fmt.Errorf("%w: invalid nonce", ErrCorruptedVault)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return fmt.Errorf("%w: invalid ciphertext", ErrCorruptedVault)
	}

	key := v.derivedKey
	if key == nil || !bytes.Equal(salt, v.salt) || env.KDFParams != v.params {
		if key, err = DeriveKeyArgon2id(v.passphrase, salt, env.KDFParams); err != nil {
			return err
		}
	}
	blob := make([]byte, 0, len(nonce)+len(ciphertext))
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)

	plaintext, err := DecryptAES256GCM(key, blob, env.aadBytes())
	if err != nil {
		return ErrVaultDecryptFailed
	}

	secrets := make(map[string]string)
	if err := json.Unmarshal(plaintext, &secrets); err != nil {
		return ErrCorruptedVault
	}

	v.params = env.KDFParams
	v.salt = salt
	v.derivedKey = key
	v.secrets = secrets
	return nil
}

// Save atomically encrypts and persists all secrets to disk with a fresh random 96-bit GCM nonce and 0600 mode.
func (v *Vault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.saveLocked()
}

// refreshLocked takes over what others stored since this vault was opened. Several parts of kyuu serve, and commands
// that run beside it, keep one file open.
func (v *Vault) refreshLocked() error {
	raw, err := os.ReadFile(v.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return v.loadFromBytes(raw)
}

func (v *Vault) saveLocked() error {
	pt, err := json.Marshal(v.secrets)
	if err != nil {
		return err
	}
	saltB64 := base64.StdEncoding.EncodeToString(v.salt)
	env := vaultEnvelope{
		Version:   vaultFormatVersion,
		KDF:       vaultKDFArgon2id,
		KDFParams: v.params,
		Salt:      saltB64,
	}

	sealedBlob, err := EncryptAES256GCM(v.derivedKey, pt, env.aadBytes())
	if err != nil {
		return err
	}
	env.Nonce = base64.StdEncoding.EncodeToString(sealedBlob[:gcmNonceBytes])
	env.Ciphertext = base64.StdEncoding.EncodeToString(sealedBlob[gcmNonceBytes:])

	encoded, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(v.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, v.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Set stores or updates a credential under key and atomically persists the encrypted vault to disk.
func (v *Vault) Set(key, value string) error {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return errors.New("security: secret key name cannot be empty")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.refreshLocked(); err != nil {
		return err
	}
	v.secrets[trimmed] = value
	return v.saveLocked()
}

// Get retrieves a decrypted credential by key.
func (v *Vault) Get(key string) (string, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	val, ok := v.secrets[strings.TrimSpace(key)]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrSecretNotFound, key)
	}
	return val, nil
}

// Has reports whether key exists in the vault.
func (v *Vault) Has(key string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	_, ok := v.secrets[strings.TrimSpace(key)]
	return ok
}

// Delete removes a credential key and persists the updated encrypted vault.
func (v *Vault) Delete(key string) error {
	trimmed := strings.TrimSpace(key)
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.refreshLocked(); err != nil {
		return err
	}
	if _, ok := v.secrets[trimmed]; !ok {
		return fmt.Errorf("%w: %q", ErrSecretNotFound, key)
	}
	delete(v.secrets, trimmed)
	return v.saveLocked()
}

// ListKeys returns all stored credential reference keys in sorted order (never returning values).
func (v *Vault) ListKeys() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	keys := make([]string, 0, len(v.secrets))
	for k := range v.secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// EncryptBlob encrypts arbitrary sensitive bytes (such as LLM placeholder redaction maps) using the vault's AES-256-GCM key.
func (v *Vault) EncryptBlob(plaintext, aad []byte) ([]byte, error) {
	v.mu.RLock()
	key := append([]byte(nil), v.derivedKey...)
	v.mu.RUnlock()
	return EncryptAES256GCM(key, plaintext, aad)
}

// DecryptBlob decrypts bytes previously sealed with EncryptBlob.
func (v *Vault) DecryptBlob(blob, aad []byte) ([]byte, error) {
	v.mu.RLock()
	key := append([]byte(nil), v.derivedKey...)
	v.mu.RUnlock()
	return DecryptAES256GCM(key, blob, aad)
}
