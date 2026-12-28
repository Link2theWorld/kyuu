package ci

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets"
)

// secretFile says what a file of the repository is for. That tells a secret from a value that only looks like one.
type secretFile struct {
	lines    []string
	sample   bool // others copy it and fill it in, or it is documentation
	docs     bool
	test     bool
	manifest bool // names packages and versions
	texts    bool // of an application in another language
	source   bool
	sealed   bool // for a cluster, which alone can open it
	// ofServices has the passwords of the databases that a pipeline starts for its tests and throws away.
	ofServices map[string]bool
}

var (
	docFile      = regexp.MustCompile(`(?i)\.(md|mdx|rst|adoc)$`)
	sampleFile   = regexp.MustCompile(`(?i)((^|/)_?(examples?|samples?)/.*|(example|sample|[-_.]template|\.dist|\.tmpl|\.tpl)[^/]*|(openapi|swagger)[^/]*\.(json|ya?ml))$`)
	testFile     = regexp.MustCompile(`(?i)(^|/)((tests?|__tests__|specs?|testdata|fixtures|__mocks__|e2e|cypress)/|test_[^/]*\.py$|conftest\.py$|[^/]*[._](test|spec)\.[a-z]+$|(?-i:[a-z0-9]Tests?\.(java|kt|cs|swift|php|scala|groovy))$)`)
	pipelineFile = regexp.MustCompile(`(?i)(^|/)(\.(github|gitea|forgejo)/workflows/[^/]+|\.circleci/[^/]+|\.gitlab-ci|bitbucket-pipelines|azure-pipelines[^/]*|\.drone|\.woodpecker(/[^/]+)?|\.travis)\.ya?ml$`)
	manifestFile = regexp.MustCompile(`(?i)(^|/)(package\.json|composer\.json|requirements[^/]*\.(txt|in)|pyproject\.toml|pipfile|cargo\.toml|pubspec\.ya?ml|[^/]*[-.]lock(\.json|\.ya?ml)?)$`)
	textFile     = regexp.MustCompile(`(?i)(^|/)((i18n|messages|translations?|strings|locales?)([-_.][a-z-]+)?|(ar|cs|da|de|en|es|fi|fr|it|ja|ko|nl|pl|pt|ru|sv|tr|uk|vi|zh)([-_][a-z]{2,4})?)\.(json|ya?ml|properties|xml|php|js|ts)$`)
	// otherSource are languages whose values stand in quotes, apart from those of isProgrammingSourceFile.
	otherSource = regexp.MustCompile(`(?i)\.(mjs|cjs|mts|cts|vue|svelte|astro|kts?|swift|dart|exs?|scala|groovy|gradle|c|cc|cpp|h|hpp|m|lua|pl|pm|r|clj|zig|tf|tfvars|hcl|sql|graphql|gql|prisma|proto|css|scss|html?)$`)
)

func newSecretFile(relPath, content string, lines []string) secretFile {
	f := secretFile{
		lines: lines, docs: docFile.MatchString(relPath), test: testFile.MatchString(relPath), manifest: manifestFile.MatchString(relPath),
		texts: textFile.MatchString(relPath), source: isProgrammingSourceFile(relPath) || otherSource.MatchString(relPath),
	}
	f.sample = f.docs || sampleFile.MatchString(relPath)
	f.sealed = strings.Contains(content, "kind: SealedSecret")
	if pipelineFile.MatchString(relPath) {
		f.ofServices = map[string]bool{}
		var doc any
		if yaml.Unmarshal([]byte(content), &doc) == nil {
			findServicePasswords(doc, false, f.ofServices)
		}
		for _, m := range startedDatabase.FindAllStringSubmatch(content, -1) {
			f.ofServices[m[1]] = true
		}
	}
	return f
}

var (
	databasePassword = regexp.MustCompile(`^(POSTGRES|MYSQL(_ROOT)?|MARIADB(_ROOT)?|MONGO_INITDB_ROOT)_PASSWORD$`)
	// startedDatabase matches how a step of a pipeline starts one itself: docker run -e POSTGRES_PASSWORD=postgres.
	startedDatabase = regexp.MustCompile(`(?:-e|--env)[ =]["']?(?:POSTGRES|MYSQL(?:_ROOT)?|MARIADB(?:_ROOT)?|MONGO_INITDB_ROOT)_PASSWORD=([^\s"']+)`)
	databaseImage   = regexp.MustCompile(`(postg|pgvector|timescale|mysql|mariadb|mongo)[^/]*$`)
)

// findServicePasswords collects the passwords of the databases that run beside the jobs of a pipeline. GitHub and most
// others have them at the service, GitLab at the job.
func findServicePasswords(node any, inService bool, out map[string]bool) {
	switch n := node.(type) {
	case []any:
		for _, item := range n {
			findServicePasswords(item, inService, out)
		}
	case map[string]any:
		services, _ := n["services"].([]any)
		besideDatabase := slices.ContainsFunc(services, func(s any) bool {
			if m, ok := s.(map[string]any); ok {
				s = m["name"]
			}
			image, _ := s.(string)
			return databaseImage.MatchString(core.ImageRepository(image))
		})
		for key, value := range n {
			settings, _ := value.(map[string]any)
			if inService && (key == "env" || key == "environment" || key == "variables") || besideDatabase && key == "variables" {
				for name, password := range settings {
					if databasePassword.MatchString(name) {
						out[fmt.Sprint(password)] = true
					}
				}
			}
			findServicePasswords(value, inService || key == "services" || key == "docker", out)
		}
	}
}

// tokenOrLink matches what the scanner finds wherever it stands in a line.
var tokenOrLink = regexp.MustCompile("[A-Za-z+]+://[^\\s'\"`]+|[A-Za-z0-9_-]+")

// value returns what the scanner took for a secret, or "" when it is not in the line as it stands.
func (f secretFile) value(h secrets.SecretHit) string {
	if h.Line < 1 || h.Line > len(f.lines) || len(f.lines[h.Line-1]) > 4096 {
		return ""
	}
	line := strings.TrimSpace(f.lines[h.Line-1])
	found := tokenOrLink.FindAllString(line, -1)
	for i := 1; i < len(line); i++ {
		if !strings.ContainsRune("=: \t\"'", rune(line[i-1])) {
			continue
		}
		rest := strings.TrimSpace(line[i:])
		bare, _, _ := strings.Cut(rest, " #")
		bare = strings.TrimSpace(bare)
		double, _, _ := strings.Cut(rest, `"`)
		single, _, _ := strings.Cut(rest, "'")
		found = append(found, rest, double, single, bare, strings.Trim(bare, `"'`), strings.TrimSpace(strings.TrimSuffix(bare, ",")))
	}
	for _, v := range found {
		if v != "" && secrets.HashSecretValue(v) == h.ValueSHA256 {
			return v
		}
	}
	return ""
}

var (
	filler = regexp.MustCompile(`(^|[-_])(\.\.\.|…)|(\.\.\.|…)$|[xX]{8}|\*{6}`)
	// yours matches a token that says whose it should be: xoxb-your-bot-token.
	yours = regexp.MustCompile(`(?i)(^|[-_ ])your[-_ ]`)
	// encrypted or kept elsewhere: SOPS, Jasypt, Ansible Vault, CloudFormation, secret managers, and what a build fills in.
	keptElsewhere = regexp.MustCompile(`^(ENC[\[(]|!(vault|Ref|Sub|GetAtt|ImportValue|reference|env|secret)\b|(op|aws-ssm|gcp-sm|azure-kv|ref\+[a-z]+)://|(vault|ssm|secretsmanager):[a-z/]|arn:aws|projects/[^/]+/secrets/|@Microsoft\.KeyVault|` +
		`\{[A-Z][A-Z0-9_]+\}$|%env\(|%[A-Z][A-Z0-9_]+%$|@[A-Za-z][\w.]+@$|__\w+__$|#\{[^}]+\}#?$|%\(\w+\)s$)`)
	sampleWords = regexp.MustCompile(`(?i)^((passw(or)?d|passphrase|pass|pwd|secret|token|key|api|db|database|postgres(ql)?|mysql|mariadb|mongo(db)?|redis|root|admin|username|user|` +
		`my|your|the|super|change|me|it|this|here|in|for|to|with|a|production|development|dev|local|testing|tests?|example|sample|demo|dummy|fake|foo|bar|baz|some|insert|replace|value|random|string|long|` +
		`generate|runner|app|ci|jwt|session|auth|access|client|sk|xoxb|abc|[0-9]|12|123|1234|12345|123456|12345678)[-_. ]?)+$`)
	forTests = regexp.MustCompile(`(?i)test|dummy|fake|example|sample|placeholder`)
	// structure is where a value goes on: password: {type: string}.
	structure = regexp.MustCompile(`^[{\[]\s*(["'}\]]|\w+\s*:)`)
	prose     = regexp.MustCompile(`(?i)^[a-z][a-z']* (.* )?(at|the|is|are|must|be|of|for|to|with|and|or|your|an?|in|from|by|not|if|on|see|least) `)
	// expression is a piece of a program in documentation, where source files stand without quotes too.
	expression  = regexp.MustCompile(`^((process\.env|os\.environ|import\.meta\.env|config|settings|env|self|this|props|req|params|form|var|local|data|options|opts|args)[.\[]|new [A-Z]|[A-Za-z_][\w.]*\()`)
	version     = regexp.MustCompile(`^([~^=<>! ]*v?\d+(\.(\d+|x|\*))*([-+][\w.+-]+)?[ |,]*)+$|^(workspace|npm|file|link|git|github|git\+https?|git\+ssh|https?):`)
	envVariable = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)
	words       = regexp.MustCompile(`^[a-z]+([-_.][a-z]+)*$`)
	pagePath    = regexp.MustCompile(`^[.~]{0,2}(/[a-z:{}._-]+)+/?$`)
	// numbers are the address of a machine, or what an object is called in LDAP and ASN.1.
	numbers  = regexp.MustCompile(`^\d+(\.\d+){3,}(:\d+)?$`)
	keyLines = regexp.MustCompile(`[A-Za-z0-9+/=]{40}`)
)

// holdsNoSecret reports a hit whose value is written to be read: a filler, a name, a key for browsers, or a password that
// opens nothing but a sample or a test.
func (f secretFile) holdsNoSecret(h secrets.SecretHit) bool {
	if h.SecretKind == secrets.KindPEMPrivateKey {
		return !f.hasKeyBelow(h.Line)
	}
	val := f.value(h)
	if val == "" {
		return false
	}
	password, host := val, ""
	if h.SecretKind == secrets.KindDatabaseConnectionURI {
		// Not by url.Parse, which refuses the port of mongodb://username:password@host:port/database.
		_, rest, _ := strings.Cut(val, "://")
		rest, _, _ = strings.Cut(rest, "/")
		at := strings.LastIndexByte(rest, '@')
		_, password, _ = strings.Cut(rest[:max(at, 0)], ":")
		host, _, _ = strings.Cut(rest[at+1:], ":")
	}
	switch {
	case filler.MatchString(password):
		return true
	case f.sample && sampleWords.MatchString(password), f.test && !isElsewhere(host) && sampleWords.MatchString(password):
		return true
	case !isElsewhere(host) && (f.ofServices[password] || f.ofServices != nil && sampleWords.MatchString(password) && forTests.MatchString(password)):
		return true
	case isHighConfidencePatternSecretKind(h.SecretKind):
		return h.SecretKind != secrets.KindDatabaseConnectionURI && yours.MatchString(val)
	}
	key := splitWords(h.KeyName)
	switch {
	case f.sealed && strings.HasPrefix(val, "Ag"), structure.MatchString(val), numbers.MatchString(val):
		return true
	case f.texts, keptElsewhere.MatchString(val), isForBrowsers(h.KeyName, val), leadsToAPage(val), tellsAbout(key, val):
		return true
	case f.manifest && (version.MatchString(val) || strings.Contains(val, " ")): // of a package, or a script
		return true
	case f.docs && (prose.MatchString(val) || expression.MatchString(val)):
		return true
	case f.source:
		rhs, _ := extractSourceAssignmentRHS(f.lines[h.Line-1])
		return rhs != "" && !strings.ContainsRune("\"'`", rune(rhs[0])) || isOwnName(key, val)
	}
	return false
}

// hasKeyBelow tells a private key from a program or a text that names its first line.
func (f secretFile) hasKeyBelow(line int) bool {
	body := strings.Join(f.lines[max(line-1, 0):min(line+6, len(f.lines))], "\n")
	if _, after, ok := strings.Cut(body, "PRIVATE KEY-----"); ok {
		body = after
	}
	body, _, _ = strings.Cut(body, "-----END")
	return keyLines.MatchString(strings.ReplaceAll(body, `\n`, "\n")) && !filler.MatchString(body)
}

// isElsewhere reports whether a host is another machine than the one that asks, and not a container beside it.
func isElsewhere(host string) bool {
	return strings.Contains(host, ".") && !strings.HasPrefix(host, "127.")
}

// splitWords returns the parts of a name in lower case: adminPasswordKey and ADMIN_PASSWORD_KEY have the same.
func splitWords(name string) []string {
	var spaced strings.Builder
	runes := []rune(name)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(runes[i-1]) || i+1 < len(runes) && unicode.IsUpper(runes[i-1]) && unicode.IsLower(runes[i+1])) {
			spaced.WriteByte(' ')
		}
		spaced.WriteRune(unicode.ToLower(r))
	}
	return strings.FieldsFunc(spaced.String(), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// isForBrowsers reports a key that every visitor of a website gets, by what its maker says about it.
func isForBrowsers(name, val string) bool {
	for _, prefix := range []string{"pk_live_", "pk_test_", "pk.eyJ", "phc_", "sb_publishable_"} { // Stripe, Mapbox, PostHog, Supabase
		if strings.HasPrefix(val, prefix) {
			return true
		}
	}
	if parts := strings.Split(val, "."); len(parts) == 3 {
		claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		return strings.Contains(string(claims), `"role":"anon"`) // the older ones of Supabase
	}
	name = strings.ToUpper(name)
	return strings.HasPrefix(val, "AIza") && (strings.Contains(name, "FIREBASE") || strings.Contains(name, "MAPS")) &&
		slices.ContainsFunc([]string{"PUBLIC_", "VITE_", "REACT_APP_", "VUE_APP_"}, func(mark string) bool { return strings.Contains(name, mark) })
}

// leadsToAPage reports a link or a path without anything secret in it: PASSWORD_RESET_URL=https://example.com/reset.
func leadsToAPage(val string) bool {
	if pagePath.MatchString(val) {
		return true
	}
	u, err := url.Parse(val)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		!slices.ContainsFunc(strings.Split(u.Path, "/"), func(part string) bool { return len(part) >= 16 && strings.ContainsAny(part, "0123456789") })
}

// tellsAbout reports a setting that says something about a password and does not hold it.
func tellsAbout(key []string, val string) bool {
	if len(key) == 0 {
		return false
	}
	switch last := key[len(key)-1]; last {
	case "name", "ref", "file", "path", "field", "column", "label", "length", "policy", "expiry", "expiration", "ttl", "lifetime",
		"type", "format", "pattern", "regex", "hasher", "hashers", "algorithm", "encoder", "encoding", "validator", "validators", "strategy", "provider":
		return true
	case "key": // of an entry in a Secret of Kubernetes
		return len(key) > 1 && key[len(key)-2] == "password" && words.MatchString(val)
	}
	return strings.Join(key, "_") == "update_password" && (val == "always" || val == "on_create") // of Ansible
}

// isOwnName reports a value that names the field, header, or variable that the key stands for: ACCESS_TOKEN = "access_token".
// One with the word secret stays a secret, since some people do use such a value.
func isOwnName(key []string, val string) bool {
	has := func(list []string, any ...string) bool {
		return slices.ContainsFunc(any, func(w string) bool { return slices.Contains(list, w) })
	}
	name := splitWords(val)
	if len(name) > 0 && name[0] == "x" { // of a header
		name = name[1:]
	}
	if val == "Authorization" {
		return true
	}
	if envVariable.MatchString(val) {
		return has(key, "env") || !has(name, "secret", "my", "your", "super") && !slices.ContainsFunc(key, func(w string) bool { return !slices.Contains(name, w) })
	}
	if len(name) == 0 || slices.ContainsFunc(name, func(w string) bool { return !slices.Contains(key, w) }) {
		return false
	}
	return has(key, "grant", "method", "type", "field", "param", "input", "header", "column") || len(name) > 1 && !has(name, "secret")
}
