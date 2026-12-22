package decoyinference

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strings"
)

// maxNestedJSON bounds how deep JSON inside JSON strings (tool arguments) is rewritten.
const maxNestedJSON = 3

const redactedPrefix = "[REDACTED:sha256:"

// secretMark replaces a secret with its SHA-256 fingerprint.
func secretMark(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return redactedPrefix + hex.EncodeToString(sum[:8]) + "]"
}

// secretRule matches a secret at a fixed literal. Rules are tried only where their literal occurs, so the
// time stays linear in the size of a hostile body.
type secretRule struct {
	literal string // lower case
	// word requires that the literal does not continue a longer word.
	word bool
	// find returns the secret in v, which starts at the literal.
	find func(v string) (from, to int, ok bool)
}

// anchored finds the first set capture group of re, which is anchored at the literal.
func anchored(expr string) func(string) (int, int, bool) {
	re := regexp.MustCompile(expr)
	return func(v string) (int, int, bool) {
		for size := 256; ; size *= 8 {
			window := clip(v, size)
			loc := re.FindStringSubmatchIndex(window)
			if loc == nil {
				return 0, 0, false
			}
			// A match that reaches the end of the window can go on behind it.
			if loc[1] == len(window) && len(window) < len(v) {
				continue
			}
			for g := 2; g+1 < len(loc); g += 2 {
				if loc[g] >= 0 && loc[g+1] > loc[g] {
					return loc[g], loc[g+1], true
				}
			}
			return 0, 0, false
		}
	}
}

func privateKeyBlock(v string) (int, int, bool) {
	head := clip(v, 80)
	if !strings.Contains(head, "PRIVATE KEY") {
		return 0, 0, false
	}
	end := strings.Index(v[len("-----begin "):], "-----END ")
	if end < 0 {
		return 0, len(v), true // a cut key
	}
	end += len("-----begin ") + len("-----END ")
	if tail := strings.Index(v[end:], "-----"); tail >= 0 {
		return 0, end + tail + len("-----"), true
	}
	return 0, len(v), true
}

// assignedValue finds the value in NAME=value, "name": "value", name => 'value', and similar forms. v starts
// inside the name.
func assignedValue(v string) (int, int, bool) {
	i := 0
	for i < len(v) && i < 64 && (isWordByte(v[i]) || v[i] == '-') {
		i++
	}
	if i < len(v) && (v[i] == '"' || v[i] == '\'' || v[i] == ']') {
		i++
	}
	i = skipBlanks(v, i)
	switch {
	case strings.HasPrefix(v[i:], "=>") || strings.HasPrefix(v[i:], ":="):
		i += 2
	case i < len(v) && (v[i] == '=' || v[i] == ':'):
		i++
	default:
		return 0, 0, false
	}
	return valueAt(v, skipBlanks(v, i))
}

func skipBlanks(v string, i int) int {
	for n := 0; n < 16 && i < len(v) && (v[i] == ' ' || v[i] == '\t'); n++ {
		i++
	}
	return i
}

// valueAt returns the quoted or bare value at i. Short numbers and literals are not secrets.
func valueAt(v string, i int) (int, int, bool) {
	if i >= len(v) {
		return 0, 0, false
	}
	if q := v[i]; q == '"' || q == '\'' {
		for j := i + 1; j < len(v) && v[j] != '\n'; j++ {
			if v[j] == '\\' {
				j++
				continue
			}
			if v[j] == q {
				return i + 1, j, j > i+1
			}
		}
		i++ // no closing quote: take the bare value
	}
	j := i
	for j < len(v) && strings.IndexByte(" \t\r\n\"',;&|)}]", v[j]) < 0 {
		j++
	}
	switch value := v[i:j]; {
	case value == "", value == "true", value == "false", value == "null", value == "None", value == "nil":
		return 0, 0, false
	case len(value) <= 6 && strings.Trim(value, "0123456789") == "":
		return 0, 0, false
	}
	return i, j, true
}

// optionValue finds the value of a command-line option written with a space.
func optionValue(v string) (int, int, bool) {
	i := 0
	for i < len(v) && i < 48 && (isWordByte(v[i]) || v[i] == '-') {
		i++
	}
	if i >= len(v) || v[i] != ' ' {
		return assignedValue(v)
	}
	return valueAt(v, skipBlanks(v, i))
}

// secretRules are indexed by the first byte of their literal in secretIndex.
var secretRules = func() []secretRule {
	rules := []secretRule{
		{"-----begin ", false, privateKeyBlock},
		{"://", false, anchored(`^://[^\s:/@"'<>]*:([^\s/@"'<>]+)@`)},
		{"authorization", false, anchored(`(?i)^authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest|negotiate|ntlm)\s+)?([^\s"',;]+)`)},
		{"bearer ", true, anchored(`(?i)^bearer\s+([A-Za-z0-9._~+/=-]{8,})`)},
		{"cookie", false, anchored(`(?i)^cookie["']?\s*:\s*["']?([^\r\n"']+)`)},
		{"identified by", true, anchored(`(?i)^identified by\s+["']([^"'\r\n]+)["']`)},
		{" -u ", false, anchored(`^ -u\s+["']?[^\s:"']+:([^\s"']+)`)},
		{" --user ", false, anchored(`^ --user\s+["']?[^\s:"']+:([^\s"']+)`)},
		{"sshpass", true, anchored(`^sshpass\s+-p\s*["']?([^\s"']+)`)},
		{" -p", false, anchored(`^ -p([^\s"'0-9:/-][^\s"']{3,})`)}, // mysql -pSECRET
		{"--pass", false, optionValue},
		{"--token", false, optionValue},
		{"--secret", false, optionValue},
		{"--api-key", false, optionValue},
		{"--access-key", false, optionValue},
		{"-password", false, optionValue},
		{"$", false, anchored(`^(\$(?:1|2[abxy]?|5|6|7|y|gy|argon2id?|argon2i|apr1)\$[^\s:"']{8,})`)},
		{"eyj", true, anchored(`^(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?)`)},
		{"sg.", true, anchored(`^(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`)},
		{"aiza", true, anchored(`^(AIza[A-Za-z0-9_-]{30,})`)},
		{"ya29.", true, anchored(`^(ya29\.[A-Za-z0-9_-]{16,})`)},
	}
	for _, word := range []string{"password", "passwd", "passphrase", "pwd", "secret", "api_key", "api-key", "apikey", "access_key", "access-key",
		"accesskey", "private_key", "private-key", "auth_key", "credential", "token", "db_pass", "userpass"} {
		rules = append(rules, secretRule{word, false, assignedValue})
	}
	for _, prefix := range []string{"sk-", "sk_", "pk-", "pk_", "rk-", "rk_"} {
		rules = append(rules, secretRule{prefix, true, anchored(`^([spr]k[-_][A-Za-z0-9_-]{12,})`)})
	}
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "hf_", "npm_", "pypi-", "dop_v1_", "whsec_"} {
		rules = append(rules, secretRule{prefix, true, anchored(`^([A-Za-z0-9_-]+[A-Za-z0-9+/=_-]{16,})`)})
	}
	for _, prefix := range []string{"akia", "asia", "aroa", "aida"} {
		rules = append(rules, secretRule{prefix, true, anchored(`^((?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,20})(?:[^A-Za-z0-9]|$)`)})
	}
	return rules
}()

var secretIndex = func() (index [256][]*secretRule) {
	for i := range secretRules {
		c := secretRules[i].literal[0]
		index[c] = append(index[c], &secretRules[i])
		if c >= 'a' && c <= 'z' {
			index[c-32] = append(index[c-32], &secretRules[i])
		}
	}
	return index
}()

// hasFoldPrefix reports whether v starts with the lower-case ASCII literal, ignoring case.
func hasFoldPrefix(v, literal string) bool {
	if len(v) < len(literal) {
		return false
	}
	for i := 0; i < len(literal); i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c != literal[i] {
			return false
		}
	}
	return true
}

var secretFieldRe = regexp.MustCompile(`(?i)(?:password|passwd|passphrase|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|authorization|cookie)|(?:^|[_-])token$|[a-z]Token$`)

// bodyScanner walks a request body once: it replaces secrets and collects the hosts mentioned.
type bodyScanner struct {
	redact     bool // replace secrets (capture full)
	hosts      *hostSet
	redactions int
}

// scan returns the body with secrets replaced. A body that is not one JSON document is handled as text.
func (s *bodyScanner) scan(body []byte) []byte {
	if out, ok := s.rewriteJSON(body, 0); ok {
		return out
	}
	return []byte(s.text("", strings.ToValidUTF8(string(body), "\uFFFD"), maxNestedJSON))
}

type jsonFrame struct {
	object bool
	key    string
	isKey  bool // the next token is an object key
	n      int
}

// rewriteJSON copies one JSON document, passing every string through s.text. Order and numbers are kept.
func (s *bodyScanner) rewriteJSON(body []byte, depth int) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	str := func(v string) {
		_ = enc.Encode(v)
		out.Truncate(out.Len() - 1) // Encode adds a line feed
	}
	var stack []jsonFrame
	before := func() {
		if len(stack) == 0 {
			return
		}
		f := &stack[len(stack)-1]
		if f.object && !f.isKey {
			out.WriteByte(':')
			return
		}
		if f.n > 0 {
			out.WriteByte(',')
		}
		f.n++
	}
	after := func() {
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].isKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				before()
				out.WriteByte(byte(v))
				stack = append(stack, jsonFrame{object: v == '{', isKey: v == '{'})
				continue
			default:
				out.WriteByte(byte(v))
				stack = stack[:len(stack)-1]
				after()
			}
		case string:
			before()
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].isKey {
				f := &stack[len(stack)-1]
				f.key, f.isKey = v, false
				str(s.text("", v, maxNestedJSON))
				continue
			}
			key := ""
			if len(stack) > 0 {
				key = stack[len(stack)-1].key
			}
			str(s.text(key, v, depth))
			after()
		case json.Number:
			before()
			out.WriteString(v.String())
			after()
		case bool:
			before()
			if v {
				out.WriteString("true")
			} else {
				out.WriteString("false")
			}
			after()
		case nil:
			before()
			out.WriteString("null")
			after()
		}
		if len(stack) == 0 {
			// Anything but white space after the document makes the body text, not JSON.
			if _, err := dec.Token(); err != io.EOF {
				return nil, false
			}
			return out.Bytes(), true
		}
	}
}

// text handles one string value: hosts are collected from the original, then secrets are replaced.
func (s *bodyScanner) text(key, v string, depth int) string {
	if v == "" {
		return v
	}
	if strings.HasPrefix(v, "data:") && len(v) > 1024 {
		if head, _, ok := strings.Cut(v[:256], ","); ok && strings.HasSuffix(head, ";base64") {
			if !s.redact {
				return v
			}
			// An inline file is stored as its type and fingerprint only.
			return head + "," + secretMark(v)
		}
	}
	if depth < maxNestedJSON {
		if t := strings.TrimSpace(v); len(t) > 1 && (t[0] == '{' || t[0] == '[') {
			if out, ok := s.rewriteJSON([]byte(t), depth+1); ok {
				return string(out)
			}
		}
	}
	if s.hosts != nil {
		s.hosts.collect(v)
	}
	if !s.redact {
		return v
	}
	if key != "" && secretFieldRe.MatchString(key) && !strings.HasPrefix(v, redactedPrefix) {
		s.redactions++
		return secretMark(v)
	}
	out, n := redactText(v)
	s.redactions += n
	return out
}

// redactText replaces the secrets found in v and returns how many it replaced.
func redactText(v string) (string, int) {
	var b strings.Builder
	n, last := 0, 0
	for i := 0; i < len(v); {
		next := i + 1
		for _, rule := range secretIndex[v[i]] {
			if !hasFoldPrefix(v[i:], rule.literal) || (rule.word && i > 0 && isWordByte(v[i-1])) {
				continue
			}
			from, to, ok := rule.find(v[i:])
			if !ok || strings.HasPrefix(v[i+from:], "[REDACTED") {
				continue
			}
			b.WriteString(v[last : i+from])
			b.WriteString(secretMark(v[i+from : i+to]))
			last, next = i+to, i+to
			n++
			break
		}
		i = next
	}
	if n > 0 {
		b.WriteString(v[last:])
		v = b.String()
	}
	out, more := redactHighEntropy(v)
	return out, n + more
}

const minSecretRun = 32

// redactHighEntropy replaces long unbroken runs that look random: hex of 32 digits or more, and mixed
// letters and digits with an entropy that words, paths, and identifiers do not reach.
func redactHighEntropy(v string) (string, int) {
	var b strings.Builder
	n, last := 0, 0
	for i := 0; i < len(v); {
		if !isSecretByte(v[i]) {
			i++
			continue
		}
		j := i
		for j < len(v) && isSecretByte(v[j]) {
			j++
		}
		if run := v[i:j]; len(run) >= minSecretRun && looksRandom(run) {
			b.WriteString(v[last:i])
			b.WriteString(secretMark(run))
			last = j
			n++
		}
		i = j
	}
	if n == 0 {
		return v, 0
	}
	b.WriteString(v[last:])
	return b.String(), n
}

func isSecretByte(c byte) bool {
	return isASCIILetter(c) || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '_' || c == '-' || c == '='
}

func looksRandom(run string) bool {
	var counts [256]int
	var lower, upper, digit, slash, dash, hexDigits int
	for i := 0; i < len(run); i++ {
		c := run[i]
		counts[c]++
		switch {
		case c >= 'a' && c <= 'z':
			lower++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= '0' && c <= '9':
			digit++
		case c == '/':
			slash++
		case c == '-' || c == '_':
			dash++
		}
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hexDigits++
		}
	}
	if hexDigits == len(run) {
		return digit > 0 && digit < len(run)
	}
	// A path has a slash every few characters and an identifier a dash or underscore; random base64 has one
	// of each in 64 characters.
	if slash*10 > len(run) || dash*8 > len(run) {
		return false
	}
	if lower == 0 || upper == 0 || digit == 0 {
		return false
	}
	entropy := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(len(run))
			entropy -= p * math.Log2(p)
		}
	}
	// Random base64 of 32 characters has about 4.5 bits per character; long words and paths stay below 4.
	return entropy >= 4.0
}
