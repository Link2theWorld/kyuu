package tarpit

import (
	"regexp"
	"strings"
)

// maxPayloadBytes bounds the text searched for payload markers.
const maxPayloadBytes = 64 * 1024

var (
	// rePayloadSpace matches what SQL and shells read as a space: white space, and the comments that replace it.
	rePayloadSpace = regexp.MustCompile(`(?:\s|/\*[^*]{0,64}\*/)+`)
	// reTautology matches a quote that ends a string and a condition after it, as in ' or '1'='1.
	reTautology = regexp.MustCompile(`['"]\)*\s*(?:or|and|\|\|)\s*(?:true\b|false\b|[^&\s]{1,32}\s*(?:=|<|>|like\b|is\b|in\s*\())`)
	reUnion     = regexp.MustCompile(`\bunion(?: all| distinct)?[ (]+select\b`)
)

// payloadForms returns the texts a server may read out of raw: as sent, and decoded once and twice. An access log holds
// the encoded form, in which the words of "1 union select 2" are not separated by spaces.
func payloadForms(raw string) []string {
	if len(raw) > maxPayloadBytes {
		raw = raw[:maxPayloadBytes]
	}
	text := strings.ToLower(raw)
	forms := []string{text}
	for range 2 {
		next, changed := decodePercent(strings.ReplaceAll(text, "+", " "))
		if !changed && next == text {
			break
		}
		text = strings.ToLower(next)
		forms = append(forms, text)
	}
	for i, form := range forms {
		if strings.ContainsAny(form, " \t\r\n") || strings.Contains(form, "/*") {
			forms[i] = rePayloadSpace.ReplaceAllString(form, " ")
		}
	}
	return forms
}

func containsAny(text string, markers []string) bool {
	for _, m := range markers {
		if strings.Contains(text, m) {
			return true
		}
	}
	return false
}

var fuzzMarkers = []string{"../", "..%2f", "..\\", "${jndi:", "{{7*7}}", "<script", "__proto__", ";cat /etc/passwd"}

// ContainsFuzzMarkers reports whether raw contains common parameter-fuzzing or injection probe patterns.
func ContainsFuzzMarkers(raw string) bool {
	for _, text := range payloadForms(raw) {
		if containsAny(text, fuzzMarkers) || reTautology.MatchString(text) || reUnion.MatchString(text) {
			return true
		}
	}
	return false
}

var exploitMarkers = []string{
	// Cloud metadata / SSRF
	"169.254.169.254", "169.254.170.2", "metadata.google.internal", "100.100.100.200",
	// Log4Shell / JNDI / Shellshock / SSTI / XXE
	"${jndi:", "() { :;};", "<!entity ", "php://filter", "php://input", "expect://",
	// LFI / secret file reads
	"/etc/passwd", "/etc/shadow", "/proc/self/environ", "/proc/self/cmdline",
	"..%252f", "..%c0%af",
	// RCE / command injection / reverse shell / webshell
	";id;", ";whoami", "|sh", "| sh", "|bash", "| bash", "/bin/sh", "/bin/bash",
	"/dev/tcp/", "pty.spawn", "eval(base64_decode", "system($_", "passthru($_",
	// SQLi extraction / blind timing
	"information_schema", "waitfor delay", "pg_sleep(", "sleep(", "benchmark(",
}

// ContainsExploitMarkers reports whether raw contains high-confidence active exploitation payloads
// (SSRF metadata probing, RCE/shell command injection, LFI, SQLi timing/schema extraction, XXE, webshells).
func ContainsExploitMarkers(raw string) bool {
	for _, text := range payloadForms(raw) {
		if containsAny(text, exploitMarkers) || reUnion.MatchString(text) {
			return true
		}
		// A download counts when the text pipes or chains it.
		if (strings.Contains(text, "curl ") || strings.Contains(text, "wget ")) && (strings.ContainsAny(text, "|;`") || strings.Contains(text, "$(")) {
			return true
		}
	}
	return false
}

// textFields are parameters in which people type words.
var textFields = map[string]bool{
	"q": true, "query": true, "s": true, "search": true, "keyword": true, "keywords": true, "kw": true, "k": true, "term": true,
	"text": true, "wd": true, "word": true, "title": true, "subject": true, "message": true, "comment": true,
	"question": true, "prompt": true,
}

// rePayloadSyntax matches what a payload needs and a question about it does not: the end of the string it is put into, a
// comment that cuts off the rest, a path out of the directory, a template or a script that runs.
var rePayloadSyntax = regexp.MustCompile(`['"]\)*\s*(?:union|and|or|\|\||;|\)|,|#)|--(?:\s|$)|/\*|\.\./|\.\.\\|\$\{|\{\{|\$\(|</script|<!|on(?:error|load)\s*=|` +
	`(?:alert|eval|system|exec|passthru|base64_decode)\(|/dev/tcp|php://|^\s*[|;&` + "`" + `]|;\s*(?:id|whoami|cat|curl|wget|nc|ls|ping|bash|sh)\b|` +
	`select\s+(?:\d|null|@@|concat|char\(|group_concat)|^\s*(?:https?|gopher|file|dict|ftp)://`)

// typedPayload returns a key of the text when the only payload markers of a query sit in fields where people type words, and
// read like words, as in a search for "/etc/passwd". The key is 0 for a query without markers and for one with a payload.
func typedPayload(query string) uint64 {
	key := uint64(0)
	pairs := strings.Split(query, "&")
	if len(pairs) > maxQueryPairs {
		return 0
	}
	for _, pair := range pairs {
		name, value, _ := strings.Cut(pair, "=")
		if !ContainsExploitMarkers(pair) && !ContainsFuzzMarkers(pair) {
			continue
		}
		if !textFields[strings.ToLower(name)] {
			return 0
		}
		for _, text := range payloadForms(value) {
			if rePayloadSyntax.MatchString(text) {
				return 0
			}
		}
		key = markerHash(value)
	}
	return key
}

// QueryPayload describes the payload markers in the query of a request.
type QueryPayload struct {
	Fuzz, Exploit bool
	// Typed is a key of text that only mentions what a payload contains. Fuzz and Exploit are false then.
	Typed uint64
}

// InspectQuery looks for payload markers in the query of an access log.
func InspectQuery(query string) QueryPayload {
	p := QueryPayload{Fuzz: ContainsFuzzMarkers(query), Exploit: ContainsExploitMarkers(query)}
	if p.Fuzz || p.Exploit {
		if p.Typed = typedPayload(query); p.Typed != 0 {
			p.Fuzz, p.Exploit = false, false
		}
	}
	return p
}
