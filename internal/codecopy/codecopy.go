// Package codecopy makes the copy of a source folder that an AI may read. Files that hold passwords and keys stay out of
// it, and lines where a secret can be recognized lose it: a password that neither its name nor its form gives away stays.
// The AI never gets the path of the original.
package codecopy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

const (
	maxFile  = 512 << 10
	maxTotal = 40 << 20
	maxFiles = 8000
	maxSeen  = 200_000 // entries looked at, for a folder that is no project
	masked   = "[KYUU left out a secret here]"
)

var (
	// ErrNotProject says that the folder is not one to hand to an AI.
	ErrNotProject = errors.New("not a folder with source code")

	skipDirs = []string{"node_modules", "vendor", "venv", "dist", "build", "target", "__pycache__", "bower_components", "Pods", "DerivedData"}
	keepDots = []string{".github", ".gitlab", ".circleci", ".gitlab-ci.yml", ".dockerignore", ".gitignore"}

	secretName = regexp.MustCompile(`(?i)(^\.?env($|[._-])|\.env$|\.(pem|key|p8|p12|pfx|jks|keystore|kdbx?|ppk|ovpn|asc|gpg|tfstate|tfvars|sqlite3?|db|sql|dump|bak|log|har)(\.|$)|^id_(rsa|dsa|ecdsa|ed25519)|credential|^secrets?(\.|$)|service[-_]?account.*\.json$|kubeconfig|^(htpasswd|shadow|vault|kyuu\.yaml|netrc|npmrc|pypirc)|wp-config\.php$)`)
	privateKey = []byte("PRIVATE KEY-----")
	// In the code of a program a secret has more forms than in its settings. A line too many does no harm here: the AI
	// still learns that there is a secret in it.
	inCode  = regexp.MustCompile("(?i)(passw(or)?d|passphrase|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key|credential|bearer|authorization)[\\w-]*[\"'`\\]]*\\s*(:=|=>|\\|\\||\\?\\?|[:=(,]|\\s)\\s*(\\w+\\s*\\(\\s*)?[bru]?[\"'`][^\"'`\\s]{6,}[\"'`]")
	random  = regexp.MustCompile("[\"'`=: ]([A-Za-z0-9+/_.-]{32,}={0,2})([\"'`,;\\s]|$)")
	digits  = regexp.MustCompile(`[0-9].*[0-9].*[0-9]`)
	comment = regexp.MustCompile(`(?m)^[ \t]*(#+|//+|--|;+|\*+|/\*+|<!--)[ \t]*`)
)

// Copy is a folder that is deleted with Close.
type Copy struct {
	Dir     string
	Files   int
	LeftOut int  // files that may hold secrets, or are no source code
	Masked  int  // lines that lost a secret
	Cut     bool // the project has more than fits
}

// Close deletes the copy.
func (c *Copy) Close() error { return os.RemoveAll(c.Dir) }

// Make copies the source code in folder.
func Make(ctx context.Context, folder string) (*Copy, error) {
	root, err := Check(folder)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "kyuu-code-*") // 0700
	if err != nil {
		return nil, err
	}
	c := &Copy{Dir: dir}
	if err := c.fill(ctx, root); err != nil {
		_ = c.Close()
		return nil, err
	}
	if c.Files == 0 {
		_ = c.Close()
		return nil, ErrNotProject
	}
	return c, nil
}

// Check returns the folder without links in its path. It refuses the folders that hold a person's whole life or a whole system.
func Check(folder string) (string, error) {
	if !filepath.IsAbs(folder) {
		return "", fmt.Errorf("%w: the path has to be absolute", ErrNotProject)
	}
	root, err := filepath.EvalSymlinks(filepath.Clean(folder))
	if err != nil {
		return "", err
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || filepath.Dir(root) == root {
		return "", ErrNotProject
	}
	if home, err := os.UserHomeDir(); err == nil {
		if home, err = filepath.EvalSymlinks(home); err == nil {
			rel, err := filepath.Rel(root, home)
			above := err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
			rel, err = filepath.Rel(home, root)
			hidden := err == nil && strings.HasPrefix(rel, ".") && rel != "." && !strings.HasPrefix(rel, "..")
			if above || hidden || slices.Contains([]string{"Desktop", "Documents", "Downloads", "Library"}, rel) {
				return "", ErrNotProject
			}
		}
	}
	return root, nil
}

func (c *Copy) fill(ctx context.Context, root string) error {
	seen, total := 0, 0
	// Opened below root, so that a link cannot lead out of it while KYUU reads.
	in, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer in.Close()
	return fs.WalkDir(in.FS(), ".", func(name string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || name == "." { // a folder that cannot be read is left out
			return nil
		}
		base := e.Name()
		dotted := strings.HasPrefix(base, ".") && !slices.Contains(keepDots, base)
		if e.IsDir() {
			if dotted || slices.Contains(skipDirs, base) {
				return fs.SkipDir
			}
			return nil
		}
		if seen++; seen > maxSeen || c.Files >= maxFiles || total >= maxTotal {
			c.Cut = true
			return fs.SkipAll
		}
		if !e.Type().IsRegular() || dotted || secretName.MatchString(base) {
			c.LeftOut++
			return nil
		}
		if info, err := e.Info(); err != nil || info.Size() > maxFile {
			c.LeftOut++
			return nil
		}
		raw, err := in.ReadFile(name)
		if err != nil || len(raw) > maxFile || bytes.IndexByte(raw, 0) >= 0 || bytes.Contains(raw, privateKey) {
			c.LeftOut++
			return nil
		}
		text, lines := mask(name, raw)
		c.Masked += lines
		to := filepath.Join(c.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		total += len(text)
		c.Files++
		return os.WriteFile(to, text, 0o600)
	})
}

// mask replaces the lines that hold a secret, also those that are commented out.
func mask(name string, raw []byte) ([]byte, int) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	hit := map[int]bool{}
	for _, version := range []string{text, comment.ReplaceAllString(text, "")} {
		for _, h := range secrets.ScanContent(name, core.AssetScope(""), []byte(version), 0) {
			hit[h.Line-1] = true
		}
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if inCode.MatchString(line) || looksRandom(line) {
			hit[i] = true
		}
	}
	if len(hit) == 0 {
		return []byte(text), 0
	}
	for i := range hit {
		if i >= 0 && i < len(lines) {
			lines[i] = masked
		}
	}
	return []byte(strings.Join(lines, "\n")), len(hit)
}

// looksRandom reports whether line holds a long word of letters of both kinds and digits, as keys are.
func looksRandom(line string) bool {
	for _, m := range random.FindAllStringSubmatch(line, 8) {
		if w := m[1]; digits.MatchString(w) && strings.ToLower(w) != w && strings.ToUpper(w) != w && strings.Count(w, "/") < 3 {
			return true
		}
	}
	return false
}
