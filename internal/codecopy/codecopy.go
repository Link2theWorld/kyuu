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

// Parts of the forms below.
const (
	named  = "(?:passw(?:or)?d|passphrase|passwd|pwd|secret|mnemonic|(?:seed|recovery)[-_]?phrase)[\\w-]*[\"'`\\])]*"
	orElse = `\|\||\?\?|\?:|\bor\b`
	fours  = `[a-z]{4}(?:[ \x{a0}][a-z]{4}){3}`

	connects = `\b(?:mysqli?_p?connect|mysqli_real_connect|new\s+\\?(?:mysqli|pdo)|(?:pg|oci|odbc)_p?connect|ftp_login|imap_open|ldap_bind|ssh2_auth_password|(?:pymysql|pymssql|mysqldb|psycopg2?)\.connect)\s*\(`
	signsIn  = `(?:(?:->|::|\.)(?:login|auth)|\b(?:smtp\.(?:plainauth|start)|yagmail\.smtp)|\b(?:PasswordAuthentication|NetworkCredential|\w*basic_?auth))\s*\(`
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
	// The same names in short, in XML and in one string with the address of a database come after it. The last group is the
	// value, which holdsPair looks at.
	pairs = []*regexp.Regexp{
		regexp.MustCompile("(?i)(passw(or)?d|passphrase|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth[-_]?key|credential|bearer|authorization)[\\w-]*[\"'`\\]]*\\s*(:=|=>|\\|\\||\\?\\?|[:=(,]|\\s)\\s*(\\w+\\s*\\(\\s*)?[bru]?([\"'`][^\"'`\\s]{6,}[\"'`])"),
		// With spaces, as Google shows the passwords that it makes for programs, or with a quote.
		regexp.MustCompile("(?i)" + named + "\\s*(?::=|=>|" + orElse + "|[:=])\\s*(?:\\w+\\s*\\(\\s*)?[a-z@$]{0,2}(" + quoted(4) + ")"),
		regexp.MustCompile("(?i)" + named + "\\s*[(,]\\s*(?:\\w+\\s*\\(\\s*)?[a-z@$]{0,2}(" + quoted(6) + ")"),
		regexp.MustCompile("(?i)(?:pass|psw|pw|secret)[\\w-]*[\"'`\\])]*\\s*[!=]==?\\s*(" + quoted(4) + ")"),
		// What a program takes when a setting is not there.
		regexp.MustCompile("(?i)(?:pass|psw|pwd|secret|token|api[-_]?key)[\\w-]*[\"'`\\])]*(?:\\s*(?:=>|:=|[:=])[^,;]*?)?\\s*(?:" + orElse + "|\\(\\s*[\"'][^\"']*[\"']\\s*,)\\s*(" + quoted(4) + ")"),
		regexp.MustCompile("(?i)(?:^|[^a-z])(?:[a-z0-9_-]*[_-])?(?:db|sql|my|mysql|smtp|mail|email|ftp|redis|mongo|user|admin|root|app)?(?:pass|passw|psw|pw|mima)[\"'`\\])]*\\s*(?:=>|:=|[:=,])\\s*(" + quoted(4) + "|[\"'`]?[^\\s\"'`]{4,64})"),
		regexp.MustCompile(`(?i)^\s*(?:export\s+)?[\w.-]*(?:pass|passw|psw|pw)\s*[:=]\s*(\S[^#]{4,64}?)\s*(?:#|$)`),
		regexp.MustCompile(`(?i)(?:passw(?:or)?d|passwd|pwd|pass|secret|token|api[-_]?key)[\w-]*["']\s+value\s*=\s*(["'][^"']{4,}["'])`),
		regexp.MustCompile(`(?i)<[\w:-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[-_]?key)[\w-]*>\s*([^<\s][^<]{3,})</`),
	}
	// A call that takes a password, with a text in it. Those of the second kind often take a function instead.
	login = regexp.MustCompile(`(?i)` + connects + `.*(["'][^"'$]*["']|'[^']+')|` + signsIn + `(?:[^{"']|""|'')*["'][^"']|\bgetConnection\s*\([^{,]*,[^{]*["'][^"']|\bauth\s*=\s*\(\s*["'][^"']`)
	calls = regexp.MustCompile(`(?i)` + connects + `|` + signsIn + `|\bgetConnection\s*\(`)
	// The end of a line after which the value of a password comes.
	waits = regexp.MustCompile("(?i)(?:pass|psw|pw|secret|mnemonic|phrase|token|api[-_]?key)[\\w-]*[\"'`\\])]*\\s*(?::=|=>|" + orElse + "|[:=(,])(?:[^\"'`,;]*(?:" + orElse + "|\\((?:\\s*[\"'][^\"']*[\"']\\s*,)?))?\\s*$")
	// What its form gives away: a password in an address, in a header or in a command, and the address of a webhook.
	forms = []*regexp.Regexp{
		regexp.MustCompile("(?i)[;\"'?&](password|pwd)\\s*=\\s*[^;\"'&\\s{$<%]{4,}|[\"'][\\w.-]+:[^\\s:@\"'/{$]{4,}@(tcp|unix)\\(|[a-z]://[^\\s\"'`<>:@/]*:[^\\s\"'`<>@${][^\\s\"'`<>@]*@|[?&;]([\\w-]*(token|secret|sign|signature)|(api_?|access_?)?key)=[\\w.%-]{16,}"),
		regexp.MustCompile("(?i)authorization[\"'`\\]]*\\s*(=>|[:=,])\\s*[\"'`]?(basic|bearer|token)\\s+[^\\s\"'`$<{%]{6,}|[\"'`]x-[a-z-]*(key|token)\\s*:\\s*[^\\s\"'`$<{%]{8,}"),
		// A page about hooks is none: its address has words where a webhook has a key.
		regexp.MustCompile(`(?i)https?:/[^\s"'<>]*((webhook|[/._]hooks?[/.?]|/bot\d)[^\s"'<>]*[a-z0-9_-]{20,}|hook[^\s"'<>]*([a-z0-9_]{16,}|[0-9a-f]{8}-[0-9a-f]{4}-))`),
		regexp.MustCompile(`\bsshpass\s+-p\s*["']?[^\s"'$]|\bmysql(dump|admin)?\s(.*\s)?-p["']?[^\s"'$]|\b(curl|lftp|wget)\s(.*\s)?-u\s*["']?[^\s"':,$]+[:,][^\s"'$]`),
	}
	// The password that Google makes for a program, with spaces as its page shows them.
	google = regexp.MustCompile("[\"'`]" + fours + "[\"'`]|[:=：]\\s*" + fours + `\s*($|-->|\*/)`)
	// In a comment or a text a password stands without quotes.
	remark = regexp.MustCompile(`(?:^|[^:])//|/\*|<!--|^\s*(?:\*|#|--|;)`)
	prose  = regexp.MustCompile(`(?i)\.(md|mdx|markdown|rst|adoc|txt)$`)
	note   = regexp.MustCompile("(?i)(?:passw(?:or)?d|passwd|passphrase|pwd|\\bpass|\\bpw|(密码|密碼|口令|授权码|授權碼|パスワード|비밀번호|암호))\\s*[:=：]\\s*[\"'`*]*([!-~]{5,})")
	// One of these is in every line that the forms above match, but for that of Google. Most lines have none.
	hints = strings.Fields("pass psw pw mima secret token key credential bearer auth sign mnemonic phrase login connect mysql pdo smtp imap_open ldap_bind :// @tcp( @unix( curl lftp wget 密码 密碼 口令 授权码 授權碼 パスワード 비밀번호 암호")
	// Values that are no secret: words of a language, and what a program puts there when it runs.
	noValue  = regexp.MustCompile("(?i)^([\"'`]?(true|false|null|nil|none|undefined|required|optional|string|text|boolean|password|passwd|passed|pass)[\"'`,;)]*$|[\"'`]?(\\$\\{|\\{\\{|<%|%[a-z(]|\\$[a-z_]+[\"'`]?$)|[$<{@%*]|[\\w.]+\\(|(process|os|env|config|cfg|this|self|req|request|form|props|settings|app|import|params|input|options|opts)[.\\[])")
	settings = regexp.MustCompile(`(?i)(^|/)[^./]*$|\.(ya?ml|ini|conf|cfg|cnf|config|properties|toml|txt|xml|sh|bash|zsh|bat|cmd)$`)
	random   = regexp.MustCompile("[\"'`=: ]([A-Za-z0-9+/_.-]{32,}={0,2})([\"'`,;\\s]|$)")
	digits   = regexp.MustCompile(`[0-9].*[0-9].*[0-9]`)
	digit    = regexp.MustCompile(`[0-9]`)
	comment  = regexp.MustCompile(`(?m)^[ \t]*(#+|//+|--|;+|\*+|/\*+|<!--)[ \t]*`)
)

// quoted matches a text of at least n letters in quotes, which can have spaces and the other quotes in it.
func quoted(n int) string {
	return strings.ReplaceAll("\"(?:[^\"\\\\]|\\\\.){n,}\"|'(?:[^'\\\\]|\\\\.){n,}'|`[^`]{n,}`", "n", strconv.Itoa(n))
}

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

// Make copies the source code in folder, without the folders with a name in skip.
func Make(ctx context.Context, folder string, skip ...string) (*Copy, error) {
	root, err := Check(folder)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", fmt.Sprintf("kyuu-code-%d-*", os.Getpid())) // 0700
	if err != nil {
		return nil, err
	}
	c := &Copy{Dir: dir}
	if err := c.fill(ctx, root, skip); err != nil {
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

// themesFirst lists the themes of WordPress before its plugins, which can be more than fits.
type themesFirst struct{ fs.FS }

func (f themesFirst) ReadDir(name string) ([]fs.DirEntry, error) {
	list, err := fs.ReadDir(f.FS, name)
	called := func(name string) int {
		return slices.IndexFunc(list, func(e fs.DirEntry) bool { return e.IsDir() && e.Name() == name })
	}
	if i := called("themes"); i > 0 && called("plugins") >= 0 {
		themes := list[i]
		list = slices.Insert(slices.Delete(list, i, i+1), 0, themes)
	}
	return list, err
}

func (c *Copy) fill(ctx context.Context, root string, skip []string) error {
	seen, total := 0, 0
	// Opened below root, so that a link cannot lead out of it while KYUU reads.
	in, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer in.Close()
	return fs.WalkDir(themesFirst{in.FS()}, ".", func(name string, e fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || name == "." { // a folder that cannot be read is left out
			return nil
		}
		base := e.Name()
		dotted := strings.HasPrefix(base, ".") && !slices.Contains(keepDots, base)
		if e.IsDir() {
			if dotted || slices.Contains(skipDirs, base) || slices.Contains(skip, base) {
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
		if !hinted(line) {
			continue
		}
		// The value of a password can stand below its name, and the end of a call below its beginning.
		for j := i + 1; j < min(i+4, len(lines)); j++ {
			at, next := waits.FindStringIndex(line), strings.TrimSpace(lines[j])
			if at == nil || settings.MatchString(name) && !strings.HasPrefix(next, `"`) && !strings.HasPrefix(next, "'") { // the next setting
				break
			}
			if line = line[at[0]:] + " " + next; holdsPair(name, line) {
				hit[j] = true
				break
			}
		}
		if end := callEnds(lines, i); end > i && login.MatchString(strings.Join(lines[i:end+1], " ")) {
			for j := i; j <= end; j++ {
				hit[j] = true
			}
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

// callEnds returns the line where a call that takes a password and begins on line i is closed, a few lines below at most.
func callEnds(lines []string, i int) int {
	at := calls.FindStringIndex(lines[i])
	if at == nil {
		return i
	}
	last := min(i+9, len(lines)-1)
	open, quote := 0, byte(0)
	for j, from := i, at[1]-1; j <= last; j, from = j+1, 0 {
		for k := from; k < len(lines[j]); k++ {
			switch c := lines[j][k]; {
			case c == '\\':
				k++
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"', c == '\'':
				quote = c
			case c == '(':
				open++
			case c == ')':
				if open--; open == 0 {
					return j
				}
			}
		}
	}
	return last
}

func hinted(line string) bool {
	line = strings.ToLower(line)
	return slices.ContainsFunc(hints, func(hint string) bool { return strings.Contains(line, hint) })
}

// holdsPair reports whether line gives a password its value. In the code of a program a value without quotes is a name.
func holdsPair(name, line string) bool {
	if google.MatchString(line) {
		return true
	}
	if !hinted(line) {
		return false
	}
	loose := settings.MatchString(name)
	for _, form := range pairs {
		for rest := line; ; {
			m := form.FindStringSubmatchIndex(rest)
			if m == nil {
				break
			}
			value := strings.TrimSpace(rest[m[len(m)-2]:m[len(m)-1]])
			if !noValue.MatchString(value) && (strings.ContainsAny(value[:1], "\"'`") || loose) {
				return true
			}
			rest = rest[m[len(m)-2]:] // the next name can be in what looks like the value
		}
	}
	return login.MatchString(line) || slices.ContainsFunc(forms, func(form *regexp.Regexp) bool { return form.MatchString(line) }) || noted(name, line)
}

// noted reports whether a comment or a text tells a password.
func noted(name, line string) bool {
	text := prose.MatchString(name)
	if at := remark.FindStringIndex(line); at != nil && !text {
		line = line[at[0]:]
	} else if !text {
		return false
	}
	for _, m := range note.FindAllStringSubmatch(line, -1) {
		has := digit.MatchString(m[2])
		if (!text || m[1] != "" || has) && (!noValue.MatchString(m[2]) || has && strings.ContainsAny(m[2][:1], "@$*%")) {
			return true
		}
	}
	return false
}

var (
	// What every visitor of a site can read is no secret, however random it looks: the hash of a file, the mark by which a
	// search engine knows the owner, the address of a picture, and the name of a file that a page shows.
	public  = regexp.MustCompile(`(?i)sha(256|384|512)-[a-z0-9+/=]+|[\w-]*(site-verification|msvalidate\.01|domain-verification)["'][^>]*`)
	address = regexp.MustCompile("(?i)https?://[^\\s\"'`<>)]+")
	webFile = regexp.MustCompile(`(?i)\.(jpe?g|png|gif|webp|avif|svg|ico|bmp|css|m?js|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|html?)$`)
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
	for _, m := range random.FindAllStringSubmatch(withoutPublic(line), -1) {
		w := m[1]
		if webFile.MatchString(w) { // a folder can still have a key for its name
			w = w[:strings.LastIndexByte(w, '/')+1]
			if !slices.ContainsFunc(strings.Split(w, "/"), func(part string) bool { return len(part) >= 20 }) {
				continue
			}
		}
		if digits.MatchString(w) && strings.ToLower(w) != w && strings.ToUpper(w) != w && strings.Count(w, "/") < 3 {
			return true
		}
	}
	return false
}
