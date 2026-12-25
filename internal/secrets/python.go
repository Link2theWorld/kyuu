package secrets

import (
	"regexp"
	"strings"
)

// pythonNumberPattern matches a numeric literal or a list of them, such as bytes([18, 52, ...]).
var pythonNumberPattern = regexp.MustCompile(`^[0-9]|[\[(]\s*(?:0[xX][0-9A-Fa-f]+|[0-9]+)\s*,`)

// pythonLine is one line of a Python source file.
type pythonLine struct {
	inString bool     // the line starts inside a multi-line string
	literals []string // string literals on the line, without names and prompts
}

// splitPython finds the string literals on every line. It returns nil when a string is still
// open at the end of the file, and the file is then scanned as plain text.
func splitPython(lines []string) []pythonLine {
	out := make([]pythonLine, len(lines))
	quote := "" // delimiter of the open string
	for n, line := range lines {
		out[n].inString = quote != ""
		opened, start := 0, 0
		add := func(end, next int) {
			if !isPythonNameLiteral(line[:opened], line[next:]) {
				out[n].literals = append(out[n].literals, line[start:end])
			}
		}
		for i := 0; i < len(line); {
			switch c := line[i]; {
			case quote != "" && c == '\\':
				i += 2
			case quote != "" && strings.HasPrefix(line[i:], quote):
				add(i, i+len(quote))
				i += len(quote)
				quote = ""
			case quote != "":
				i++
			case c == '#':
				i = len(line)
			case c == '"' || c == '\'':
				quote = string(c)
				if triple := strings.Repeat(quote, 3); strings.HasPrefix(line[i:], triple) {
					quote = triple
				}
				opened = i
				i += len(quote)
				start = i
			default:
				i++
			}
		}
		if quote != "" {
			add(len(line), len(line))
			if len(quote) == 1 && !strings.HasSuffix(line, `\`) {
				quote = ""
			}
		}
	}
	if quote != "" {
		return nil
	}
	return out
}

// isPythonNameLiteral reports whether the literal between before and after is a dict key
// ('password': x), a lookup key (config['password']), or a getpass prompt.
func isPythonNameLiteral(before, after string) bool {
	before = strings.TrimRight(before, "rRbBuUfF")
	if strings.TrimSpace(before) == "" {
		return strings.HasPrefix(strings.TrimSpace(after), ":")
	}
	if strings.HasSuffix(before, "getpass(") {
		return true
	}
	object, isIndex := strings.CutSuffix(before, "[")
	if !isIndex || object == "" {
		return false
	}
	c := object[len(object)-1]
	return c == '_' || c == ']' || c == ')' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// holdsCredential reports whether an assignment contains a literal that can be the credential.
// Unquoted text in Python code is a name, an attribute, or a call.
func (l pythonLine) holdsCredential(key, val string) bool {
	if pythonNumberPattern.MatchString(val) {
		return true
	}
	if l.inString {
		return !isText(key, val)
	}
	for _, lit := range l.literals {
		if isPlaceholderOrReference(lit) || isText(key, lit) {
			continue
		}
		if _, ok := classifySensitiveKeyName(key, lit); ok {
			return true
		}
	}
	return false
}
