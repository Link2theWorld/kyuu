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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

const (
	maxFile  = 512 << 10
	maxTotal = 40 << 20
	maxFiles = 8000
	maxSeen  = 200_000 // entries looked at, for a folder that is no project
)

// A line that lost a secret. The number tells one from the other when a draft goes back.
func masked(n int) string { return fmt.Sprintf("[KYUU left out secret %d here]", n) }

var maskedLine = regexp.MustCompile(`\[KYUU left out secret \d+ here\]`)

var (
	// ErrNotProject says that the folder is not one to hand to an AI.
	ErrNotProject = errors.New("not a folder with source code")

	skipDirs = []string{"node_modules", "vendor", "venv", "dist", "build", "target", "__pycache__", "bower_components", "Pods", "DerivedData"}
	keepDots = []string{".github", ".gitlab", ".circleci", ".gitlab-ci.yml", ".dockerignore", ".gitignore"}

	secretName = regexp.MustCompile(`(?i)(^\.?env($|[._-])|\.env$|\.(pem|key|p8|p12|pfx|jks|keystore|kdbx?|ppk|ovpn|asc|gpg|tfstate|tfvars|sqlite3?|db|sql|dump|bak|log|har)(\.|$)|^id_(rsa|dsa|ecdsa|ed25519)|credential|^secrets?(\.|$)|service[-_]?account.*\.json$|kubeconfig|^(htpasswd|shadow|vault|kyuu\.yaml|netrc|npmrc|pypirc)|wp-config\.php$)`)
	privateKey = []byte("PRIVATE KEY-----")
	// In the code of a program a secret has more forms than in its settings. A line too many does no harm here: the AI
	// still learns that there is a secret in it.
	// The same names in short, in XML and in one string with the address of a database come after it. The last group is the
	// value, which holdsPair looks at.
	pairs = []*regexp.Regexp{
		regexp.MustCompile("(?i)(passw(or)?d|passphrase|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key|credential|bearer|authorization)[\\w-]*[\"'`\\]]*\\s*(:=|=>|\\|\\||\\?\\?|[:=(,]|\\s)\\s*(\\w+\\s*\\(\\s*)?[bru]?([\"'`][^\"'`\\s]{6,}[\"'`])"),
		regexp.MustCompile("(?i)(?:^|[^a-z])(?:[a-z0-9_-]*[_-])?(?:db|sql|my|mysql|smtp|mail|email|ftp|redis|mongo|user|admin|root|app)?(?:pass|passw|psw)[\"'`\\])]*\\s*(?:=>|:=|[:=,])\\s*([\"'`]?[^\\s\"'`]{4,}[\"'`]?)"),
		regexp.MustCompile(`(?i)(?:passw(?:or)?d|passwd|pwd|pass|secret|token|api[-_]?key)[\w-]*["']\s+value\s*=\s*(["'][^"']{4,}["'])`),
		regexp.MustCompile(`(?i)<[\w:-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[-_]?key)[\w-]*>\s*([^<\s]{4,})\s*</`),
	}
	// A call or an address that takes a password, with a text in it.
	login = regexp.MustCompile(`(?i)\b(mysqli?_p?connect|mysqli_real_connect|new\s+(mysqli|pdo)|pg_p?connect|ftp_login|imap_open|ldap_bind|ssh2_auth_password|pymysql\.connect|psycopg2?\.connect)\s*\(.*["'][^"'$]*["']|[;"'?&](password|pwd)\s*=\s*[^;"'&\s{$<%]{4,}|["'][\w.-]+:[^\s:@"'/{$]{4,}@(tcp|unix)\(|https?://[^\s"'<>]*(hook|/bot\d)[^\s"'<>]*[a-z0-9_-]{20,}`)
	// Values that are no secret: words of a language, and what a program puts there when it runs.
	noValue  = regexp.MustCompile("(?i)^([\"'`]?(true|false|null|nil|none|undefined|required|optional|string|text|boolean|password|passwd|passed|pass)[\"'`,;)]*$|[\"'`]?(\\$\\{|\\{\\{|<%|%[a-z(]|\\$[a-z_]+[\"'`]?$)|[$<{@%*]|[\\w.]+\\(|(process|os|env|config|cfg|this|self|req|request|form|props|settings|app|import|params|input|options|opts)[.\\[])")
	settings = regexp.MustCompile(`(?i)(^|/)[^./]*$|\.(ya?ml|ini|conf|cfg|cnf|config|properties|toml|txt|xml)$`)
	random   = regexp.MustCompile("[\"'`=: ]([A-Za-z0-9+/_.-]{32,}={0,2})([\"'`,;\\s]|$)")
	digits   = regexp.MustCompile(`[0-9].*[0-9].*[0-9]`)
	comment  = regexp.MustCompile(`(?m)^[ \t]*(#+|//+|--|;+|\*+|/\*+|<!--)[ \t]*`)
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
	dir, err := os.MkdirTemp("", fmt.Sprintf("kyuu-code-%d-*", os.Getpid())) // 0700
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

// Sweep deletes the copies of runs of KYUU that were killed.
func Sweep() {
	left, _ := filepath.Glob(filepath.Join(os.TempDir(), "kyuu-code-*"))
	for _, dir := range left {
		pid, _, _ := strings.Cut(strings.TrimPrefix(filepath.Base(dir), "kyuu-code-"), "-")
		if n, err := strconv.Atoi(pid); err != nil || !alive(n) {
			_ = os.RemoveAll(dir)
		}
	}
}

func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil || runtime.GOOS == "windows" {
		return err == nil
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, os.ErrPermission)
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
	if home, err := os.UserHomeDir(); err == nil && tooWide(root, home) {
		return "", ErrNotProject
	}
	return root, nil
}

// tooWide reports whether root is home, a folder above it, one of its hidden folders, or one that holds everything. It
// asks the disk and not the names: on a Mac ~/documents and ~/Documents are the same.
func tooWide(root, home string) bool {
	is := func(a, b string) bool {
		x, errX := os.Stat(a)
		y, errY := os.Stat(b)
		return errX == nil && errY == nil && os.SameFile(x, y)
	}
	for at := home; ; at = filepath.Dir(at) {
		if is(root, at) {
			return true
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	for _, all := range []string{"Desktop", "Documents", "Downloads", "Library"} {
		if is(root, filepath.Join(home, all)) {
			return true
		}
	}
	for at := root; filepath.Dir(at) != at; at = filepath.Dir(at) {
		if strings.HasPrefix(filepath.Base(at), ".") && is(filepath.Dir(at), home) {
			return true
		}
	}
	return false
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
		if holdsPair(name, line) || looksRandom(line) {
			hit[i] = true
		}
	}
	if len(hit) == 0 {
		return []byte(text), 0
	}
	n := 0
	for i := range lines {
		if hit[i] {
			n++
			lines[i] = masked(n)
		}
	}
	return []byte(strings.Join(lines, "\n")), n
}

// holdsPair reports whether line gives a password its value. In the code of a program a value without quotes is a name.
func holdsPair(name, line string) bool {
	for _, form := range pairs {
		for _, m := range form.FindAllStringSubmatch(line, 8) {
			if value := m[len(m)-1]; !noValue.MatchString(value) && (strings.ContainsAny(value[:1], "\"'`") || settings.MatchString(name)) {
				return true
			}
		}
	}
	return login.MatchString(line)
}

var (
	// What every visitor of a site can read is no secret, however random it looks: the hash of a file, the mark by which a
	// search engine knows the owner, and the address of a picture.
	public  = regexp.MustCompile(`(?i)sha(256|384|512)-[a-z0-9+/=]+|[\w-]*(site-verification|msvalidate\.01|domain-verification)["'][^>]*`)
	address = regexp.MustCompile("(?i)https?://[^\\s\"'`<>)]+")
	keyed   = regexp.MustCompile(`(?i)token|key|sig|secret|pass|pwd|auth|hook|credential|bearer|/bot\d|@`)
)

func withoutPublic(line string) string {
	return address.ReplaceAllStringFunc(public.ReplaceAllString(line, " "), func(at string) string {
		if keyed.MatchString(at) {
			return at
		}
		return " "
	})
}

// looksRandom reports whether line holds a long word of letters of both kinds and digits, as keys are.
func looksRandom(line string) bool {
	for _, m := range random.FindAllStringSubmatch(withoutPublic(line), 8) {
		if w := m[1]; digits.MatchString(w) && strings.ToLower(w) != w && strings.ToUpper(w) != w && strings.Count(w, "/") < 3 {
			return true
		}
	}
	return false
}
