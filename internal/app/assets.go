package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func candidateRepoRoots() []string {
	seen := make(map[string]bool)
	var roots []string
	add := func(p string) {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			abs = filepath.Clean(trimmed)
		}
		if seen[abs] {
			return
		}
		seen[abs] = true
		roots = append(roots, abs)
	}
	addWithAncestors := func(start string, depth int) {
		cur := strings.TrimSpace(start)
		if cur == "" {
			return
		}
		if abs, err := filepath.Abs(cur); err == nil {
			cur = abs
		}
		for i := 0; i <= depth; i++ {
			add(cur)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	if wd, err := os.Getwd(); err == nil {
		addWithAncestors(wd, 4)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		addWithAncestors(filepath.Dir(exe), 3)
		if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
			addWithAncestors(filepath.Dir(resolved), 3)
		}
	}
	if _, callerFile, _, ok := runtime.Caller(0); ok && filepath.IsAbs(callerFile) {
		addWithAncestors(filepath.Dir(callerFile), 3)
	}
	add("/usr/share/kyuu")
	return roots
}

//go:generate go run gen_embedded_seed.go

func unpackEmbeddedSeedToTemp() (string, func(), error) {
	raw, err := base64.StdEncoding.DecodeString(embeddedSeedTarGzBase64)
	if err != nil {
		return "", nil, fmt.Errorf("app: decode embedded seed archive: %w", err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return "", nil, fmt.Errorf("app: gunzip embedded seed archive: %w", err)
	}
	defer gz.Close()

	tmpDir, err := os.MkdirTemp("", "kyuu-assets-*")
	if err != nil {
		return "", nil, fmt.Errorf("app: create temp assets dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			cleanup()
			return "", nil, fmt.Errorf("app: read embedded seed tar: %w", err)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			continue
		}
		dest := filepath.Join(tmpDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			cleanup()
			return "", nil, err
		}
		content, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			cleanup()
			return "", nil, err
		}
		mode := os.FileMode(0o600)
		if strings.HasSuffix(dest, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(dest, content, mode); err != nil {
			cleanup()
			return "", nil, err
		}
	}
	return tmpDir, cleanup, nil
}

func readEmbeddedFiles() (map[string][]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(embeddedSeedTarGzBase64)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	files := make(map[string][]byte)
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			return nil, err
		}
		files[hdr.Name] = data
	}
	return files, nil
}

// ResolveIntelDir locates the offline OSV/KEV/EPSS intelligence directory,
// falling back to embedded seed data when run outside the repository.
func ResolveIntelDir(cfg *core.Config) (string, func(), error) {
	noop := func() {}
	check := func(dir string) bool {
		if strings.TrimSpace(dir) == "" {
			return false
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		_, err = os.Stat(filepath.Join(dir, "osv_seed.json"))
		return err == nil
	}

	if cfg != nil && check(cfg.Storage.IntelDir) {
		return strings.TrimSpace(cfg.Storage.IntelDir), noop, nil
	}
	if envDir := strings.TrimSpace(os.Getenv("KYUU_INTEL_DIR")); check(envDir) {
		return envDir, noop, nil
	}
	for _, root := range candidateRepoRoots() {
		for _, rel := range []string{filepath.Join("demo", "intel"), "intel"} {
			cand := filepath.Join(root, rel)
			if check(cand) {
				return cand, noop, nil
			}
		}
	}

	tmpDir, cleanup, err := unpackEmbeddedSeedToTemp()
	if err != nil {
		return "", noop, err
	}
	return filepath.Join(tmpDir, "demo", "intel"), cleanup, nil
}

// ResolveDemoFixturesDir locates the 3-host golden fixture bundle,
// falling back to embedded seed data when run as a standalone binary.
func ResolveDemoFixturesDir() (string, func(), error) {
	noop := func() {}
	check := func(dir string) bool {
		if strings.TrimSpace(dir) == "" {
			return false
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		_, err = os.Stat(filepath.Join(dir, "manifest.json"))
		return err == nil
	}

	if envDir := strings.TrimSpace(os.Getenv("KYUU_DEMO_FIXTURES_DIR")); check(envDir) {
		return envDir, noop, nil
	}
	for _, root := range candidateRepoRoots() {
		cand := filepath.Join(root, "demo", "fixtures")
		if check(cand) {
			return cand, noop, nil
		}
	}

	tmpDir, cleanup, err := unpackEmbeddedSeedToTemp()
	if err != nil {
		return "", noop, err
	}
	return filepath.Join(tmpDir, "demo", "fixtures"), cleanup, nil
}

// LoadOnboardingScripts loads kyuu-target-init.sh and kyuu-readonly-collect.sh from disk or embedded fallback.
func LoadOnboardingScripts() (targetInit []byte, readonlyCollect []byte, err error) {
	tryDir := func(dir string) ([]byte, []byte, bool) {
		if strings.TrimSpace(dir) == "" {
			return nil, nil, false
		}
		initBytes, err1 := os.ReadFile(filepath.Join(dir, "kyuu-target-init.sh"))
		colBytes, err2 := os.ReadFile(filepath.Join(dir, "kyuu-readonly-collect.sh"))
		if err1 == nil && err2 == nil && len(initBytes) > 0 && len(colBytes) > 0 {
			return initBytes, colBytes, true
		}
		return nil, nil, false
	}

	if envDir := strings.TrimSpace(os.Getenv("KYUU_SCRIPTS_DIR")); envDir != "" {
		if a, b, ok := tryDir(envDir); ok {
			return a, b, nil
		}
	}
	for _, root := range candidateRepoRoots() {
		if a, b, ok := tryDir(filepath.Join(root, "scripts")); ok {
			return a, b, nil
		}
	}

	embedded, err := readEmbeddedFiles()
	if err != nil {
		return nil, nil, fmt.Errorf("app: load onboarding scripts: %w", err)
	}
	initBytes := embedded["scripts/kyuu-target-init.sh"]
	colBytes := embedded["scripts/kyuu-readonly-collect.sh"]
	if len(initBytes) == 0 || len(colBytes) == 0 {
		return nil, nil, errors.New("app: embedded onboarding scripts missing")
	}
	return initBytes, colBytes, nil
}

// ResolveDemoComposePath resolves demo/docker-compose.yml relative to repo roots.
func ResolveDemoComposePath() string {
	for _, root := range candidateRepoRoots() {
		cand := filepath.Join(root, "demo", "docker-compose.yml")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return filepath.Join("demo", "docker-compose.yml")
}
