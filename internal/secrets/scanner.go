package secrets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

const (
	// CollectorIDScanner is the plugin ID for KYUU's read-only static credential scanner.
	CollectorIDScanner = "secrets.scanner"
	// FactKindSecretMetadata is the canonical Fact.Kind emitted for static secret metadata (zero raw values).
	FactKindSecretMetadata = "secret.metadata"

	maxScanFileBytes = 2 << 20 // 2 MiB
)

// Secret kind identifiers (metadata only — never raw values).
const (
	KindDatabasePassword      = "database_password"
	KindDatabaseConnectionURI = "database_connection_uri"
	KindLongLivedJWTSecret    = "long_lived_jwt_secret"
	KindLongLivedAPIToken     = "long_lived_api_token"
	KindAWSAccessKey          = "aws_access_key"
	KindAWSSecretKey          = "aws_secret_key"
	KindGitHubToken           = "github_token"
	KindSlackToken            = "slack_token"
	KindStripeAPIKey          = "stripe_api_key"
	KindAIAPIKey              = "ai_api_key"
	KindPEMPrivateKey         = "pem_private_key"
	KindStaticSecret          = "static_secret"
)

// SecretHit holds strictly non-sensitive metadata for a detected static secret.
// Raw secret values are hashed in-flight and never stored on this struct.
type SecretHit struct {
	Location         string          `json:"location"`
	Line             int             `json:"line"`
	KeyName          string          `json:"key_name"`
	SecretKind       string          `json:"secret_kind"`
	Scope            core.AssetScope `json:"scope"`
	ValueSHA256      string          `json:"value_sha256"`
	EstimatedAgeDays int             `json:"estimated_age_days"`
}

type tokenPattern struct {
	kind    string
	keyHint string
	re      *regexp.Regexp
}

var (
	pemBeginPattern = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----`)
	pemEndPattern   = regexp.MustCompile(`-----END ([A-Z0-9 ]*)PRIVATE KEY-----`)
	// pemText and pemLine match the text of a key behind its header, and on a line of its own.
	pemText = regexp.MustCompile(`PRIVATE KEY-----.*[A-Za-z0-9+/=]{32}`)
	pemLine = regexp.MustCompile("^[\"'`+>\\s-]*[A-Za-z0-9+/=]{32,}(?:\\\\[nr])*[\"'`+,;)\\\\\\s]*$")
	// pemBody matches what the lines between the header and the end can be, in quotes or with other signs around them.
	pemBody = regexp.MustCompile(`^\W*(?:[A-Za-z0-9+/]*={0,2}(?:\\[nr])*|(?:Proc-Type|DEK-Info): .*)\W*$`)

	dbConnURIPattern = regexp.MustCompile(`(?i)\b((?:postgres|postgresql|mysql|mariadb|mongodb|mongodb\+srv|redis|rediss|amqp|amqps)://([^/\s:@'"` + "`" + `]+):([^@\s/'"` + "`" + `]+)@[^\s'"` + "`" + `]+)`)

	highConfidenceTokenPatterns = []tokenPattern{
		{
			kind:    KindAWSAccessKey,
			keyHint: "AWS_ACCESS_KEY_ID",
			re:      regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`),
		},
		{
			kind:    KindGitHubToken,
			keyHint: "GITHUB_TOKEN",
			re:      regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		},
		{
			kind:    KindSlackToken,
			keyHint: "SLACK_TOKEN",
			re:      regexp.MustCompile(`\b(xox[baprs]-[A-Za-z0-9-]{10,})\b`),
		},
		{
			kind:    KindSlackToken,
			keyHint: "SLACK_WEBHOOK_URL",
			re:      regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,})`),
		},
		{
			kind:    KindStripeAPIKey,
			keyHint: "STRIPE_SECRET_KEY",
			re:      regexp.MustCompile(`\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b`),
		},
		{
			kind:    KindAIAPIKey,
			keyHint: "API_KEY",
			re:      regexp.MustCompile(`\b(sk-(?:live|proj|ant)-[A-Za-z0-9_-]{16,})\b`),
		},
	}

	dotenvKVPattern = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$`)
	yamlKVPattern   = regexp.MustCompile(`^\s*(?:-\s*)?['"]?([A-Za-z_][A-Za-z0-9_.-]*)['"]?\s*[:=]\s*(.+?)\s*$`)

	// translations matches the files with the texts of an application in other languages.
	translations = regexp.MustCompile(`(?i)(^|/)((locales?|i18n|l10n|langs?|languages?|translations?|intl|[^/]+\.lproj)/|messages/[a-z]{2}([-_][a-z]{2,4})?\.json$)`)
	// sampleURI matches an address whose host or port is still to be filled in.
	sampleURI = regexp.MustCompile(`@(?:(?i:host|hostname|server|your[-_][^:/]*)|[<{\[][^:/]*)(?:[:/]|$)|:(?i:port|dbport|db_port)(?:/|$)|:(?:PASSWORD|PASSWD|PASS|PWD)@`)
	// sampleValue matches what a sample file has in place of a secret.
	sampleValue = regexp.MustCompile(`(?i)^(your[-_ ].*|.*[-_ ]here|x+)$`)

	// exampleToken matches the keys of documents: ghp_xxxxxxxx, AKIAIOSFODNN7EXAMPLE.
	exampleToken = regexp.MustCompile(`(?i:x{8})|EXAMPLE(?:KEY)?$`)

	secretNameEnd = regexp.MustCompile(`(?i)(passw(or)?d|passphrase|secret|token|key)s?$`)
	secretWord    = regexp.MustCompile(`(?i)\b(passw(or)?d|passphrase|secret|token|key)s?\b`)
	eastAsianText = regexp.MustCompile(`[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}]`)
	// quotedAndComment matches a value in quotes with a comment behind it.
	quotedAndComment = regexp.MustCompile(`^(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')(?:[\s,;)}\]]*(?://|/\*)|[\s,;)}\]]+#)`)
)

// HashSecretValue computes the lowercase 64-char SHA-256 hex digest of a raw secret value.
func HashSecretValue(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ClassifyPathScope determines whether a file belongs to AssetScopeRepo (SARIF-exportable)
// or AssetScopeHost (runtime host configuration, excluded from SARIF).
func ClassifyPathScope(virtualPath string, repoPaths []string) core.AssetScope {
	clean := filepath.ToSlash(strings.TrimSpace(virtualPath))
	base := strings.ToLower(filepath.Base(clean))

	// Runtime .env files hold host/deployment secrets and must never export to SARIF (golden-08).
	if isDotEnvFilename(base) {
		return core.AssetScopeHost
	}

	// Compose, Dockerfile, and CI pipeline files are repository artifacts (golden-04).
	if IsComposeFilename(base) || strings.HasPrefix(base, "dockerfile") ||
		strings.Contains(clean, "/.github/workflows/") || strings.HasSuffix(clean, ".gitlab-ci.yml") {
		return core.AssetScopeRepo
	}

	for _, rp := range repoPaths {
		normRepo := strings.TrimRight(filepath.ToSlash(strings.TrimSpace(rp)), "/")
		if normRepo != "" && (clean == normRepo || strings.HasPrefix(clean, normRepo+"/")) {
			return core.AssetScopeRepo
		}
	}

	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rb", ".java", ".rs", ".php", ".cs":
		return core.AssetScopeRepo
	}
	if strings.Contains(clean, "/apps/") || strings.Contains(clean, "/repo/") || strings.Contains(clean, "/src/") {
		return core.AssetScopeRepo
	}
	return core.AssetScopeHost
}

// IsComposeFilename reports whether base or path refers to a Docker Compose configuration file.
func IsComposeFilename(pathOrBase string) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(pathOrBase)))
	switch {
	case base == "compose.yml", base == "compose.yaml",
		base == "docker-compose.yml", base == "docker-compose.yaml":
		return true
	case strings.HasPrefix(base, "docker-compose.") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		return true
	case strings.HasPrefix(base, "compose.") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")):
		return true
	default:
		return false
	}
}

func isDotEnvFilename(pathOrBase string) bool {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(pathOrBase)))
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}

// ScanContent scans file bytes in memory and emits only hashed SecretHit metadata (zero raw secrets retained).
func ScanContent(location string, scope core.AssetScope, content []byte, estimatedAgeDays int) []SecretHit {
	if len(content) == 0 || bytes.IndexByte(content, 0) >= 0 {
		return nil
	}
	if !scope.Valid() {
		scope = ClassifyPathScope(location, nil)
	}
	if estimatedAgeDays < 0 {
		estimatedAgeDays = 0
	}

	lines := strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")
	source := sourceFile{language: languageOf(location), lines: lines}
	texts := translations.MatchString(location)
	yaml := strings.HasSuffix(location, ".yml") || strings.HasSuffix(location, ".yaml")
	var hits []SecretHit

	inPEM := false
	pemStartLine := 0
	pemKeyName := "PRIVATE_KEY"
	var pemBuf strings.Builder
	closePEM := func() {
		hits = append(hits, SecretHit{
			Location:         location,
			Line:             pemStartLine,
			KeyName:          pemKeyName,
			SecretKind:       KindPEMPrivateKey,
			Scope:            scope,
			ValueSHA256:      HashSecretValue(strings.TrimSpace(pemBuf.String())),
			EstimatedAgeDays: estimatedAgeDays,
		})
		pemBuf.Reset()
		inPEM = false
	}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(rawLine)

		// 1. Multi-line PEM private key block tracking. A key that was cut off ends where other text begins.
		if inPEM {
			ends := pemEndPattern.MatchString(trimmed)
			if ends || pemBody.MatchString(trimmed) {
				pemBuf.WriteString(trimmed)
				pemBuf.WriteByte('\n')
				if ends {
					closePEM()
				}
				continue
			}
			closePEM()
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		if pemBeginPattern.MatchString(trimmed) {
			if !keyFollows(lines[idx:]) {
				continue
			}
			inPEM = true
			pemStartLine = lineNo
			pemKeyName = "PRIVATE_KEY"
			if k, _, ok := parseKeyValueLine(rawLine); ok && k != "" {
				pemKeyName = k
			}
			pemBuf.Reset()
			pemBuf.WriteString(trimmed)
			pemBuf.WriteByte('\n')
			if pemEndPattern.MatchString(trimmed) {
				closePEM()
			}
			continue
		}

		keyName, rawVal, hasKV := parseKeyValueLine(rawLine)
		matchedOnLine := false

		// 2. Database connection URI with embedded user:password@host credentials.
		scanTarget := rawLine
		if hasKV && rawVal != "" {
			scanTarget = rawVal
		}
		if m := dbConnURIPattern.FindStringSubmatch(scanTarget); len(m) == 4 {
			fullURI := m[1]
			embeddedPass := m[3]
			if !holdsNoSecret(location, keyName, embeddedPass) && !sampleURI.MatchString(fullURI) {
				kName := keyName
				if kName == "" {
					kName = "DATABASE_URL"
				}
				hits = append(hits, SecretHit{
					Location:         location,
					Line:             lineNo,
					KeyName:          kName,
					SecretKind:       KindDatabaseConnectionURI,
					Scope:            scope,
					ValueSHA256:      HashSecretValue(fullURI),
					EstimatedAgeDays: estimatedAgeDays,
				})
				matchedOnLine = true
			}
		}
		if matchedOnLine {
			continue
		}

		// 3. High-confidence vendor/cloud token patterns (AWS AKIA, GitHub ghp_, Slack xoxb-, Stripe sk_live_).
		for _, tp := range highConfidenceTokenPatterns {
			m := tp.re.FindStringSubmatch(scanTarget)
			if len(m) < 2 {
				continue
			}
			tok := m[1]
			if holdsNoSecret(location, keyName, tok) {
				continue
			}
			kName := keyName
			if kName == "" {
				kName = tp.keyHint
			}
			hits = append(hits, SecretHit{
				Location:         location,
				Line:             lineNo,
				KeyName:          kName,
				SecretKind:       tp.kind,
				Scope:            scope,
				ValueSHA256:      HashSecretValue(tok),
				EstimatedAgeDays: estimatedAgeDays,
			})
			matchedOnLine = true
			break
		}
		if matchedOnLine {
			continue
		}

		// 4. Key-value credential assignments in Compose, .env, CI YAML, or config files.
		if !hasKV || texts || yaml && yamlLink.MatchString(rawLine) {
			continue
		}
		kind, isSecret := classifySensitiveKeyName(keyName, rawVal)
		if !isSecret || openName(keyName, kind) || holdsNoSecret(location, keyName, rawVal) || isStockText(location, keyName, rawVal) {
			continue
		}
		if source.holdsCredential(idx, location, keyName, rawVal) {
			hits = append(hits, SecretHit{
				Location:         location,
				Line:             lineNo,
				KeyName:          keyName,
				SecretKind:       kind,
				Scope:            scope,
				ValueSHA256:      HashSecretValue(rawVal),
				EstimatedAgeDays: estimatedAgeDays,
			})
		}
	}

	// Flush unclosed PEM header if encountered at EOF.
	if inPEM {
		closePEM()
	}

	return hits
}

// keyFollows reports whether the header of a private key on the first line has a key behind it. A program that looks for
// keys has the header alone.
func keyFollows(lines []string) bool {
	if pemText.MatchString(lines[0]) {
		return true
	}
	// An encrypted key has two more headers and an empty line first.
	for _, line := range lines[1:min(len(lines), 6)] {
		if pemEndPattern.MatchString(line) {
			return false
		}
		if pemLine.MatchString(line) {
			return true
		}
	}
	return false
}

func parseKeyValueLine(line string) (key, val string, ok bool) {
	if m := dotenvKVPattern.FindStringSubmatch(line); len(m) == 3 {
		v := cleanScalarValue(m[2])
		return strings.TrimSpace(m[1]), v, true
	}
	if m := yamlKVPattern.FindStringSubmatch(line); len(m) == 3 {
		k := strings.TrimSpace(m[1])
		// Reject URL schemes like "https://..." matching yamlKVPattern.
		if strings.EqualFold(k, "http") || strings.EqualFold(k, "https") {
			return "", "", false
		}
		v := cleanScalarValue(m[2])
		return k, v, true
	}
	return "", "", false
}

func cleanScalarValue(raw string) string {
	s := strings.TrimSpace(raw)
	if m := quotedAndComment.FindStringSubmatch(s); m != nil {
		return m[1] + m[2]
	}
	// A JSON member ("KEY": "value",) ends with a comma after the closing quote; drop it
	// so the fingerprint covers the value alone and matches the same value in a .env file.
	if t := strings.TrimSpace(strings.TrimSuffix(s, ",")); t != s && len(t) >= 2 &&
		(t[0] == '"' && t[len(t)-1] == '"' || t[0] == '\'' && t[len(t)-1] == '\'') {
		s = t
	}
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	if isCommentOnly(s) {
		return ""
	}
	// Strip inline trailing YAML/dotenv comments on unquoted values ("value # comment").
	if idx := strings.Index(s, " #"); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	// A comma set apart by a space ("text ,") separates list items and is not part of the value.
	if t := strings.TrimSuffix(s, ","); t != s && strings.TrimSpace(t) != t {
		s = strings.TrimSpace(t)
	}
	return strings.Trim(s, `"'`)
}

// isCommentOnly reports whether an unquoted value is an inline comment ("# note", "; note").
// "#text" without a space is a literal value in shell and .properties files.
func isCommentOnly(s string) bool {
	if s == "" || (s[0] != '#' && s[0] != ';') {
		return false
	}
	return len(s) == 1 || s[1] == ' ' || s[1] == '\t'
}

// stockAssignments are {key, value} pairs that operating system packages ship unchanged:
// prompts, sample values, and fields whose name only looks like a credential. Any other
// value under the same key is reported.
var stockAssignments = map[[2]string]bool{
	// openssl.cnf: the sample value of the CMP demo section.
	{"secret", "pass:insta"}: true,
	// Perl Config_heavy.pl: build probes for the pw_passwd and gr_passwd struct fields.
	{"d_grpasswd", "define"}: true,
	{"d_pwpasswd", "define"}: true,
	// Debian and Ubuntu: pam-auth-update profile type, lintian override, adduser source.
	{"Password-Type", "Primary"}:                        true,
	{"base-passwd", "no-debconf-config"}:                true,
	{"disabled-password", "> sub { $ask_passwd = 0 },"}: true,
	{"PASSWD", "for (;;) {"}:                            true,
	// authselect: login screen template that turns password sign-in on or off.
	{"enable-password-authentication", `{if "with-smartcard-required":false|true}`}: true,
	// Perl standard library: Pod::Simple::PullParser, User::grent, User::pwent.
	{"max_token", "> 400,"}: true,
	{"passwd", "> '$',"}:    true,
	// Python standard library: anonymous FTP login, docstring, .pypirc lookup.
	{"passwd", "passwd + 'anonymous@"}:              true,
	{"passwd", "geheim$parole')"}:                   true,
	{"password", "config.get(server, 'password'),"}: true,
}

// isText reports whether a value is a text for people or a piece of a program. Such a value names a password itself, as
// in `password: "Enter your password"`, or its key is not the name of one, as in `passwordHint: "At least 8 characters"`.
func isText(key, val string) bool {
	val, _, _ = strings.Cut(val, " // ") // a comment can be in any language
	return eastAsianText.MatchString(val) || strings.Contains(val, " ") && (!secretNameEnd.MatchString(key) || secretWord.MatchString(val))
}

// isStockText reports whether an assignment is text shipped by the operating system.
func isStockText(location, key, val string) bool {
	// nsswitch.conf names the user database "passwd" and lists the services that provide it.
	if key == "passwd" && strings.HasPrefix(filepath.Base(location), "nsswitch.conf") {
		return true
	}
	return stockAssignments[[2]string{key, val}]
}

func isPlaceholderOrReference(val string) bool {
	s := strings.TrimSpace(val)
	if len(s) < 6 || sampleValue.MatchString(s) || !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		return true
	}
	lower := strings.ToLower(s)
	switch lower {
	case "true", "false", "null", "none", "nil", "empty", "disabled", "enabled", "localhost":
		return true
	}
	// A part that a command or a variable fills in is not written here either.
	if strings.HasPrefix(s, "$") || strings.Contains(s, "$(") || strings.Contains(s, "${") || strings.Count(s, "`") > 1 ||
		strings.HasPrefix(s, "{{") || strings.HasPrefix(s, "<") ||
		strings.HasPrefix(s, "[REDACTED") || strings.HasPrefix(s, "/run/secrets/") ||
		strings.HasPrefix(s, "os.environ/") {
		return true
	}
	return fillIn.MatchString(s) || fieldType.MatchString(s) && !fieldValue.MatchString(s) || credfile.IsPath(s) || keyFile.MatchString(s) || place.MatchString(s) && !credfile.IsRandom(s)
}

func isExampleVendorToken(tok string) bool {
	return exampleToken.MatchString(tok) || strings.Contains(tok, "0000000000000000")
}

func classifySensitiveKeyName(keyName, val string) (string, bool) {
	if isSecretID(keyName, val) {
		return KindStaticSecret, true
	}
	kind, ok := kindByName(keyName, val)
	if !ok || namesNoSecret(keyName, val) {
		return "", false
	}
	return kind, true
}

func kindByName(keyName, val string) (string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(keyName))
	if upper == "" {
		return "", false
	}
	// Exclude non-secret metadata fields.
	for _, safeSuf := range []string{
		"_USER", "_USERNAME", "_HOST", "_PORT", "_NAME", "_DB", "_DATABASE",
		"_PATH", "_FILE", "_DIR", "_URL_PATH", "_VAULT_REF", "_REF", "_MODE",
		"_ENABLED", "_TIMEOUT", "_INTERVAL", "_VERSION", "_SHA256", "_HASH", "_FINGERPRINT",
	} {
		if strings.HasSuffix(upper, safeSuf) {
			return "", false
		}
	}
	switch upper {
	case "USER", "USERNAME", "POSTGRES_USER", "MYSQL_USER", "DB_USER", "APP_NAME", "NODE_ENV":
		return "", false
	}

	if upper == "AWS_SECRET_ACCESS_KEY" || strings.HasSuffix(upper, "_AWS_SECRET_ACCESS_KEY") {
		return KindAWSSecretKey, true
	}

	// LLM provider and gateway keys (OPENAI_API_KEY, LITELLM_MASTER_KEY, ...): matched by
	// name; classified as AI keys only when the value has a provider key prefix.
	if credfile.IsKnownLLMKeyName(upper) {
		if hasAIKeyPrefix(val) {
			return KindAIAPIKey, true
		}
		return KindLongLivedAPIToken, true
	}

	// Database password variables.
	if upper == "POSTGRES_PASSWORD" || upper == "MYSQL_PASSWORD" || upper == "MYSQL_ROOT_PASSWORD" ||
		upper == "MARIADB_PASSWORD" || upper == "MONGO_INITDB_ROOT_PASSWORD" || upper == "REDIS_PASSWORD" ||
		upper == "DB_PASSWORD" || upper == "DB_PASS" || upper == "DATABASE_PASSWORD" {
		return KindDatabasePassword, true
	}

	// JWT / session signing secrets.
	if strings.Contains(upper, "JWT") && (strings.Contains(upper, "SECRET") || strings.Contains(upper, "KEY") || strings.Contains(upper, "TOKEN")) {
		return KindLongLivedJWTSecret, true
	}
	if upper == "SESSION_SECRET" || upper == "NEXTAUTH_SECRET" || upper == "COOKIE_SECRET" {
		return KindLongLivedJWTSecret, true
	}

	// Long-lived API / admin / webhook / signing tokens.
	if strings.HasSuffix(upper, "_TOKEN") || upper == "API_TOKEN" || upper == "AUTH_TOKEN" ||
		strings.HasSuffix(upper, "_API_KEY") || strings.HasSuffix(upper, "_APIKEY") || upper == "API_KEY" ||
		strings.HasSuffix(upper, "_SECRET_KEY") || strings.HasSuffix(upper, "_CLIENT_SECRET") ||
		strings.HasSuffix(upper, "_WEBHOOK_SECRET") || strings.HasSuffix(upper, "_SIGNING_SECRET") {
		return KindLongLivedAPIToken, true
	}

	// Generic password / secret fields.
	if strings.Contains(upper, "PASSWORD") || strings.Contains(upper, "PASSWD") {
		if len(val) >= 6 {
			return KindDatabasePassword, true
		}
	}
	if strings.HasSuffix(upper, "_SECRET") || upper == "SECRET" || strings.Contains(upper, "PRIVATE_KEY") {
		if len(val) >= 8 {
			return KindStaticSecret, true
		}
	}
	return "", false
}

// aiKeyPrefixes are value prefixes of LLM provider and gateway keys.
var aiKeyPrefixes = []string{"sk-", "AIza", "gsk_", "xai-", "hf_", "r8_", "pplx-", "nvapi-", "fw_", "csk-"}

func hasAIKeyPrefix(val string) bool {
	v := strings.TrimSpace(val)
	for _, p := range aiKeyPrefixes {
		if len(v) > len(p) && strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

// ScannerCollector implements a read-only core.Collector scanning target files for static credentials
// while guaranteeing zero plaintext secret material is ever stored in emitted core.Fact items.
type ScannerCollector struct {
	Now func() time.Time
}

// NewScannerCollector creates a read-only static secret ScannerCollector.
func NewScannerCollector() *ScannerCollector {
	return &ScannerCollector{
		Now: func() time.Time { return time.Now().UTC() },
	}
}

func (c *ScannerCollector) ID() string { return CollectorIDScanner }

// Collect scans configured target directories/files in read-only mode. It emits secret.app_file facts for the .env and
// Compose files, and secret.metadata facts for what it finds in other files of a repository and in those that every
// account of a host may read.
func (c *ScannerCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	now := time.Now().UTC()
	if c != nil && c.Now != nil {
		now = c.Now().UTC()
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = "local"
	}

	type scanRoot struct {
		diskPath    string
		stripPrefix string
		// setting names the list of kyuu.yaml that a repository comes from. It is on the computer that runs KYUU.
		setting string
	}

	var roots []scanRoot
	fixtureAges := make(map[string]int)
	credRoot, credMode := "", ""

	switch target.Type {
	case core.TargetTypeFixture:
		if target.FixturePath != "" {
			credRoot, credMode = target.FixturePath, "fixture"
			fixtureAges = loadFixtureAgeHints(filepath.Join(target.FixturePath, "host_snapshot.json"))
			for _, sub := range []string{"data", "apps"} {
				cand := filepath.Join(target.FixturePath, sub)
				if info, err := os.Stat(cand); err == nil && info.IsDir() {
					roots = append(roots, scanRoot{
						diskPath:    cand,
						stripPrefix: filepath.Clean(target.FixturePath),
					})
				}
			}
		}
	case core.TargetTypeLocal, "":
		if target.LocalRoot != "" {
			credRoot, credMode = target.LocalRoot, "local"
			roots = append(roots, scanRoot{
				diskPath:    target.LocalRoot,
				stripPrefix: filepath.Clean(target.LocalRoot),
			})
		}
	}

	for _, cp := range target.ComposePaths {
		if strings.TrimSpace(cp) != "" {
			roots = append(roots, scanRoot{diskPath: cp, setting: "compose_paths"})
		}
	}
	for _, rp := range target.RepoPaths {
		if strings.TrimSpace(rp) != "" {
			roots = append(roots, scanRoot{diskPath: rp, setting: "repo_paths"})
		}
	}

	var facts []core.Fact
	seen := make(map[string]bool)

	// Well-known credential files (AI tools, cloud CLIs, kubeconfig, git, SSH keys, LLM
	// gateway configs) are described by credfile as metadata-only facts; the generic
	// scan below skips them.
	var cred credfile.Result
	if credRoot != "" {
		cred = credfile.Discover(ctx, credRoot)
	}
	// The collector of a running system describes these files and those of applications, with the programs that need them.
	live := (target.Type == core.TargetTypeLocal || target.Type == "") && target.LocalRoot == "/" && runtime.GOOS == "linux"
	if !live {
		facts = append(facts, credfile.BuildFacts(CollectorIDScanner, targetID, credMode, cred.Files, now)...)
	}

	unread := map[string][]string{}
	// On a host, what is closed to the account of KYUU is closed to others as well. A repository has it for everybody.
	note := func(root scanRoot, path string, err error) {
		if root.setting != "" && errors.Is(err, fs.ErrPermission) {
			unread[root.setting] = append(unread[root.setting], path)
		}
	}

	processFile := func(diskFile string, root scanRoot) {
		stripPrefix, repository := root.stripPrefix, root.setting != ""
		if cred.IsHandled(diskFile) {
			return
		}
		info, err := os.Stat(diskFile)
		if err != nil {
			note(root, diskFile, err)
			return
		}
		if info.IsDir() || info.Size() <= 0 || info.Size() > maxScanFileBytes {
			return
		}
		virtualLoc := filepath.ToSlash(diskFile)
		if stripPrefix != "" {
			rel, relErr := filepath.Rel(stripPrefix, diskFile)
			if relErr == nil && !strings.HasPrefix(rel, "..") {
				virtualLoc = "/" + filepath.ToSlash(rel)
			}
		}
		if shouldSkipPath(virtualLoc) {
			return
		}
		class := credfile.AppFileClass(virtualLoc)
		if class != "" && live && !repository {
			return
		}

		raw, readErr := os.ReadFile(diskFile)
		if readErr != nil {
			note(root, diskFile, readErr)
			return
		}

		ageDays := 0
		if !info.ModTime().IsZero() && now.After(info.ModTime()) {
			ageDays = int(now.Sub(info.ModTime()).Hours() / 24)
		}

		scope := core.AssetScopeRepo
		if !repository || isDotEnvFilename(virtualLoc) {
			scope = ClassifyPathScope(virtualLoc, target.RepoPaths)
		}

		hits := ScanContent(virtualLoc, scope, raw, ageDays)
		var file credfile.FileRecord
		base := stripPrefix
		if repository {
			base = ""
		}
		if class != "" || !repository {
			var ok bool
			if file, ok = credfile.AppFile(diskFile, virtualLoc, base); !ok {
				return
			}
		}
		if class != "" {
			for _, h := range hits {
				file.Entries = append(file.Entries, credfile.Entry{
					KeyName: h.KeyName, Line: h.Line, Status: credfile.StatusInline, ValueKind: credfile.ValueKindOf(h.SecretKind),
				})
			}
			if dir, differs := credfile.Repository(diskFile, base); dir != "" {
				file.Repo, file.RepoDiffers = strings.TrimSuffix(virtualLoc, filepath.ToSlash(strings.TrimPrefix(diskFile, dir))), differs
			}
			data := credfile.AppFileData(file, now)
			data["in_repository"] = repository
			for _, h := range hits {
				if hint := fixtureAges[h.Location+"|"+h.KeyName]; hint > 0 {
					data["estimated_age_days"] = hint
				}
			}
			facts = append(facts, core.NewFact(CollectorIDScanner, targetID, credfile.FactKindAppFile, file.Path, data))
			return
		}
		if !repository && !file.WorldAccessible() {
			return
		}
		for _, h := range hits {
			if hintedAge, ok := fixtureAges[h.Location+"|"+h.KeyName]; ok {
				h.EstimatedAgeDays = hintedAge
			}
			dedup := h.Location + "|" + h.KeyName + "|" + h.ValueSHA256 + "|" + string(h.Scope) + "|" + intToStr(h.Line)
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			data := map[string]any{
				"location":           h.Location,
				"line":               h.Line,
				"key_name":           h.KeyName,
				"secret_kind":        h.SecretKind,
				"scope":              string(h.Scope),
				"value_sha256":       h.ValueSHA256,
				"estimated_age_days": h.EstimatedAgeDays,
				"in_repository":      repository,
			}
			if !repository {
				// Without /proc, as on a Mac, a command cannot look at a file that it has opened.
				data["owner_uid"], data["path_is_fixed"] = file.UID, file.PathIsFixed() || runtime.GOOS != "linux"
			}
			factKey := h.Location + ":" + intToStr(h.Line) + ":" + h.KeyName
			facts = append(facts, core.NewFact(CollectorIDScanner, targetID, FactKindSecretMetadata, factKey, data))
		}
	}

	for _, root := range roots {
		if ctx.Err() != nil {
			return facts, ctx.Err()
		}
		info, err := os.Stat(root.diskPath)
		if err != nil {
			note(root, root.diskPath, err)
			continue
		}
		if !info.IsDir() {
			processFile(root.diskPath, root)
			continue
		}
		wholeHost := root.setting == "" && root.stripPrefix != "" && hasSystem(root.diskPath)
		_ = filepath.WalkDir(root.diskPath, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				note(root, path, walkErr)
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if d.IsDir() {
				name := d.Name()
				switch name {
				case ".git", "node_modules", "vendor", "site-packages", "dist-packages", ".kyuu", "proc", "sys", "dev":
					return filepath.SkipDir
				case "mod": // Go keeps the modules that it downloaded in pkg/mod
					if _, err := os.Stat(filepath.Join(path, "cache", "download")); err == nil {
						return filepath.SkipDir
					}
				}
				if rel, err := filepath.Rel(root.diskPath, path); err == nil && wholeHost && installed("/"+filepath.ToSlash(rel)) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			processFile(path, root)
			return nil
		})
	}

	var parts []string
	for _, setting := range []string{"compose_paths", "repo_paths"} {
		const most = 10
		if paths := unread[setting]; len(paths) > most {
			unread[setting] = append(paths[:most:most], fmt.Sprintf("%d more", len(paths)-most))
		}
		if len(unread[setting]) > 0 {
			parts = append(parts, fmt.Sprintf("%s: permission denied on the KYUU host (%s)", setting, strings.Join(unread[setting], ", ")))
		}
	}
	if len(parts) > 0 {
		facts = append(facts, core.NewFact(CollectorIDScanner, targetID, core.FactKindUnread, targetID, map[string]any{core.HostMetaUnread: parts}))
	}
	return facts, nil
}

// hasSystem reports whether a directory is the root of a whole system.
func hasSystem(dir string) bool {
	return !slices.ContainsFunc([]string{"etc", "usr"}, func(sub string) bool {
		info, err := os.Stat(filepath.Join(dir, sub))
		return err != nil || !info.IsDir()
	})
}

// installed reports whether a directory of a host has what packages, images and package managers put there. The passwords
// in it are those of examples and of the names of settings, and nobody would change them there.
func installed(dir string) bool {
	parent, name := path.Split(dir)
	switch parent {
	case "/":
		return strings.HasPrefix(name, "lib") || slices.Contains([]string{"bin", "sbin", "boot", "run", "snap"}, name)
	case "/usr/":
		return name != "local" && name != "share"
	case "/usr/share/":
		return name != "nginx" && name != "caddy" // they have websites
	case "/var/", "/var/lib/":
		return slices.Contains([]string{"cache", "dpkg", "rpm", "containerd", "snapd", "flatpak"}, name)
	case "/var/lib/docker/":
		return name != "volumes"
	}
	return name == "overlay" && strings.HasSuffix(parent, "/containers/storage/") ||
		strings.HasPrefix(name, "python") && strings.HasSuffix(parent, "/lib/") ||
		slices.Contains([]string{".cache", ".cargo", ".npm", ".nvm", ".pyenv", ".rustup"}, name)
}

func shouldSkipPath(virtualLoc string) bool {
	lower := strings.ToLower(filepath.ToSlash(virtualLoc))
	base := filepath.Base(lower)
	switch base {
	case "host_snapshot.json", "collector_output.txt", "external_view.json", "manifest.json",
		"passwd", "group", "shadow", "authorized_keys", "known_hosts", "lastlog.txt", "auth.log",
		"go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock":
		return true
	}
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".tar", ".gz", ".db", ".sqlite", ".enc"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func loadFixtureAgeHints(snapshotPath string) map[string]int {
	hints := make(map[string]int)
	raw, err := os.ReadFile(snapshotPath)
	if err != nil {
		return hints
	}
	var snap struct {
		StaticSecretMetadata []struct {
			Location         string `json:"location"`
			KeyName          string `json:"key_name"`
			EstimatedAgeDays int    `json:"estimated_age_days"`
		} `json:"static_secret_metadata"`
	}
	if json.Unmarshal(raw, &snap) != nil {
		return hints
	}
	for _, item := range snap.StaticSecretMetadata {
		if item.Location != "" && item.KeyName != "" && item.EstimatedAgeDays > 0 {
			hints[item.Location+"|"+item.KeyName] = item.EstimatedAgeDays
		}
	}
	return hints
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		digits[i] = '-'
	}
	return string(digits[i:])
}
