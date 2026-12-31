package secrets

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// numberPattern matches a long number or a list of numbers, such as bytes([18, 52, ...]).
	numberPattern = regexp.MustCompile(`^(?:=\s*)?(?:0[xX][0-9A-Fa-f]{8}|[0-9]{6})|[\[({](?:\s*(?:0[xX][0-9A-Fa-f]+|[0-9]+)\s*,){2}`)
	// lookupCall matches the start of a call whose first argument says which value to get, and prompts and labels.
	lookupCall = regexp.MustCompile(`(?i)\b(?:\w*env\w*|get\w*|fetch\w*|pop|find\w*|look\w*|read\w*|load\w*|ask\w*|prompt\w*|\w*input|question|require\w*|param\w*|query\w*|header\w*|cookie\w*|property|config|setting|option\w*|flag\w*|var|label|message|describe|title|\w*column|\w+(?:field|error|exception)|form\w*|(?:env|p?flags?|viper|config|cfg|conf|settings?|errors?)\.\w+)\(\s*$`)
	// lookupTail matches a further argument of such a call when the first one is not the name of an environment variable.
	lookupTail = regexp.MustCompile(`\b(?i:get\w*|fetch\w*|find\w*|look\w*|read\w*|load\w*|query\w*|option\w*)\(\s*(?:[\w.]+|["'][a-z][\w./-]*["'])\s*,\s*$`)
	// attribute matches what stands before the type, the label or another property of a field.
	attribute = regexp.MustCompile(`(?i)(?:\b|_)(?:type|kind|name|id|label|placeholder|title|description|help(?:_text|text)?|message|error|autocomplete|format|dest|metavar|alias)["']?\s*[:=]\s*$`)
	// envDefault matches what stands before the default of an environment variable.
	envDefault = regexp.MustCompile(`["'][A-Z][A-Z0-9_]*["']\s*,\s*$`)
	verb       = regexp.MustCompile(`%[-+0-9.]*[a-z]`)
	nameOnly   = regexp.MustCompile(`^[A-Za-z_][\w.:/-]*$`)
	heredoc    = regexp.MustCompile("^<<<?[-~]?[\"'`]?([A-Za-z_][A-Za-z0-9_]*)")
)

// language says how a source file writes strings and comments. Text outside of strings is a name, a type or a call.
type language struct {
	comments []string
	multi    []string // delimiters of strings that go over several lines
	quotes   string
	heredocs bool // <<END opens a string that goes on to the line END
	python   bool
}

func languageOf(location string) *language {
	switch strings.ToLower(filepath.Ext(location)) {
	case ".py":
		return &language{comments: []string{"#"}, multi: []string{`"""`, `'''`}, quotes: `"'`, python: true}
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".go", ".dart":
		return &language{comments: []string{"//"}, multi: []string{"`", `"""`, `'''`}, quotes: "\"'`"}
	case ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle", ".cs", ".swift", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp":
		return &language{comments: []string{"//"}, multi: []string{`"""`}, quotes: `"'`}
	case ".rb", ".ex", ".exs":
		return &language{comments: []string{"#"}, multi: []string{`"""`}, quotes: `"'`, heredocs: true}
	case ".php", ".tf", ".hcl", ".tfvars", ".graphql", ".gql":
		return &language{comments: []string{"#", "//"}, multi: []string{`"""`}, quotes: `"'`, heredocs: true}
	}
	return nil
}

// sourceFile finds the strings of a file when the first name of a secret turns up.
type sourceFile struct {
	*language
	lines []string
	split []sourceLine
}

// holdsCredential reports whether the assignment on a line contains a value that can be the credential.
func (f *sourceFile) holdsCredential(line int, location, key, val string) bool {
	if f.language != nil && f.split == nil {
		if f.split = f.splitLines(f.lines); f.split == nil {
			f.language = nil // plain text
		}
	}
	if f.language == nil {
		return !isText(key, val)
	}
	return (f.python || !isText(key, val)) && f.split[line].holdsCredential(location, key, val)
}

// sourceLine is one line of a source file.
type sourceLine struct {
	inString bool     // the line starts inside a multi-line string or comment
	literals []string // string literals on the line, without names and prompts
}

// splitLines finds the string literals on every line. It returns nil when a string is still
// open at the end of the file, and the file is then scanned as plain text.
func (l *language) splitLines(lines []string) []sourceLine {
	out := make([]sourceLine, len(lines))
	quote := "" // delimiter of the open string
	end := ""   // the line that closes the open heredoc
	for n, line := range lines {
		out[n].inString = quote != "" || end != ""
		if end != "" {
			if strings.TrimRight(strings.TrimSpace(line), ";,)") == end {
				end = ""
			}
			continue
		}
		opened, start := 0, 0
		add := func(end, next int) {
			if quote != "*/" && !isNameLiteral(line[:opened], line[start:end], line[next:]) {
				out[n].literals = append(out[n].literals, line[start:end])
			}
		}
		for i := 0; i < len(line); {
			switch c := line[i]; {
			case quote != "" && quote != "*/" && c == '\\':
				i += 2
			case quote != "" && strings.HasPrefix(line[i:], quote):
				add(i, i+len(quote))
				i += len(quote)
				quote = ""
			case quote != "":
				i++
			case (c == '#' || c == '/') && slices.ContainsFunc(l.comments, func(s string) bool { return strings.HasPrefix(line[i:], s) }):
				i = len(line)
			case c == '/' && slices.Contains(l.comments, "//") && strings.HasPrefix(line[i:], "/*"):
				quote = "*/"
				i += len(quote)
			case strings.IndexByte(l.quotes, c) >= 0:
				quote = string(c)
				if at := slices.IndexFunc(l.multi, func(s string) bool { return strings.HasPrefix(line[i:], s) }); at >= 0 {
					quote = l.multi[at]
				}
				opened = i
				i += len(quote)
				start = i
			case c == '<' && l.heredocs && heredoc.MatchString(line[i:]):
				end = heredoc.FindStringSubmatch(line[i:])[1]
				i += len(end)
			default:
				i++
			}
		}
		if quote != "" {
			add(len(line), len(line))
			if !slices.Contains(l.multi, quote) && quote != "*/" && !strings.HasSuffix(line, `\`) {
				quote = ""
			}
		}
	}
	if quote != "" || end != "" {
		return nil
	}
	return out
}

// isNameLiteral reports whether the literal between before and after is a dict key
// ('password': x), a lookup key (config['password'], getenv("DB_PASSWORD")), a label or a prompt.
func isNameLiteral(before, literal, after string) bool {
	unprefixed := strings.TrimRight(before, "rRbBuUfF")
	start, after := strings.TrimSpace(unprefixed), strings.TrimSpace(after)
	if strings.HasPrefix(after, "=>") || strings.HasPrefix(after, ":") && (start == "" || strings.ContainsAny(start[len(start)-1:], "{,")) {
		return true
	}
	if start == "" {
		return false
	}
	if strings.HasSuffix(unprefixed, "getpass(") || lookupCall.MatchString(before) || attribute.MatchString(unprefixed) {
		return true
	}
	if nameOnly.MatchString(literal) && secretNameEnd.MatchString(literal) && lookupTail.MatchString(before) {
		return true
	}
	// {"password", false} in a table and get(form, "password") repeat the name.
	if key := strings.FieldsFunc(before, func(r rune) bool { return strings.ContainsRune(" \t:=", r) }); len(key) > 1 && strings.ContainsAny(start[len(start)-1:], "({,") &&
		plainName(literal) == plainName(key[0]) && !envDefault.MatchString(before) {
		return true
	}
	if verb.MatchString(literal) && (strings.HasSuffix(before, "f(") || strings.HasSuffix(before, "format(") || strings.HasPrefix(after, "%")) {
		return true
	}
	// f"{user}" and $"{user}" are filled in.
	if strings.Contains(literal, "{") && (strings.HasSuffix(strings.ToLower(before), "f") || strings.HasSuffix(before, "$")) {
		return true
	}
	object, isIndex := strings.CutSuffix(unprefixed, "[")
	if !isIndex || object == "" {
		return false
	}
	c := object[len(object)-1]
	return c == '_' || c == ']' || c == ')' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// plainName writes "db_password" and DbPassword alike.
func plainName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "", `"`, "", "'", "").Replace(name))
}

// holdsCredential reports whether an assignment contains a literal that can be the credential.
// Unquoted text in source code is a name, an attribute, or a call.
func (l sourceLine) holdsCredential(location, key, val string) bool {
	if numberPattern.MatchString(val) {
		return true
	}
	if l.inString {
		return !isText(key, val)
	}
	for _, lit := range l.literals {
		// kindJWTSecret = "jwt_secret". JWT_SECRET_KEY = "jwt-secret-key" is a secret, and a weak one.
		if strings.ContainsAny(lit, "_-.") && strings.Contains(plainName(key), plainName(lit)) &&
			!(strings.Contains(lit, "-") && plainName(key) == plainName(lit) && strings.Contains(plainName(key), "secret")) {
			continue
		}
		if holdsNoSecret(location, key, lit) || isText(key, lit) {
			continue
		}
		if _, ok := classifySensitiveKeyName(key, lit); ok {
			return true
		}
	}
	return false
}
