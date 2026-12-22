package tarpit

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// seedFileSuffix is appended to the telemetry database path to name the deployment seed file.
	seedFileSuffix = ".seed"
	seedBytes      = 32
	maxSeedFile    = 256
)

// RandomSeed returns a new random deployment seed (256 bits, hex).
func RandomSeed() string {
	b := make([]byte, seedBytes)
	_, _ = rand.Read(b) // crypto/rand.Read does not return an error.
	return hex.EncodeToString(b)
}

// SeedPathForDB returns the seed file path next to the telemetry database, or false when dbPath is empty,
// in memory, or a SQLite URI.
func SeedPathForDB(dbPath string) (string, bool) {
	p := strings.TrimSpace(dbPath)
	if p == "" || strings.Contains(p, ":memory:") || strings.Contains(p, "mode=memory") || strings.HasPrefix(p, "file:") {
		return "", false
	}
	return p + seedFileSuffix, true
}

// LoadOrCreateSeed reads the deployment seed at path, or creates it with mode 0600 on first start.
// A file that exists but does not hold a seed is an error: replacing it would orphan every cursor and
// tracking value issued so far.
func LoadOrCreateSeed(path string) (seed string, created bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", false, fmt.Errorf("tarpit: mkdir %s: %w", filepath.Dir(path), err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		seed, err := ReadSeed(path)
		if err != nil {
			return "", false, err
		}
		if fi, statErr := os.Stat(path); statErr == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return "", false, fmt.Errorf("tarpit: restrict seed file: %w", err)
			}
		}
		return seed, false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("tarpit: create seed file: %w", err)
	}
	seed = RandomSeed()
	_, err = f.WriteString(seed + "\n")
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return "", false, fmt.Errorf("tarpit: write seed file: %w", err)
	}
	return seed, true, nil
}

// ReadSeed reads a deployment seed file without changing it.
func ReadSeed(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("tarpit: read seed file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("tarpit: seed file %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("tarpit: read seed file: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxSeedFile))
	if err != nil {
		return "", fmt.Errorf("tarpit: read seed file: %w", err)
	}
	seed := strings.TrimSpace(string(raw))
	if b, err := hex.DecodeString(seed); err != nil || len(b) != seedBytes {
		return "", fmt.Errorf("tarpit: seed file %s does not hold a %d-character hex seed", path, seedBytes*2)
	}
	return seed, nil
}
