package app

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
)

// What a visitor sends to a page in PHP.
const visitor = `\$_(get|post|request|cookie|server)\b`

var (
	// The host in an address, also in one that a browser puts right: with backslashes, a name before an @, or one slash.
	hostIn = regexp.MustCompile("(?i)(?:(?:https?|wss?|ftp):[/\\\\]*|(?:[\"'`(]|=\\s*[\"']?\\s*)[/\\\\]{2,})([^/\\\\\\s\"'`<>()?#,;]*)")
	// Names that stand in every page about these things and load nothing.
	plainHosts = []string{"schema.org", "www.schema.org", "www.w3.org", "ogp.me", "www.sitemaps.org"}
	escaped    = regexp.MustCompile(`(?i)\\u\{?([0-9a-f]{2,6})\}?|\\x([0-9a-f]{2})|\\(/)`)
	// What runs in the browser of a visitor or on the server, or loads something that does.
	active = regexp.MustCompile(`(?i)<script[^>]*|<(iframe|object|embed|base|form|link)\b|\bsrcdoc\b|\bhttp-equiv\b|\bon[a-z]{4,}\s*=|javascript:|data:text/html|` +
		`\b(fetch|eval|atob|importscripts|sendbeacon|xmlhttprequest|websocket|eventsource|fromcharcode|document\.(write|cookie)|localstorage|base64_decode|shell_exec|passthru|proc_open|popen|system|exec|spawn|execsync|child_process|subprocess|unserialize|__import__|constructor|` +
		`execfile(sync)?|spawnsync|(exec|spawn)[lv]p?e?|posix_spawnp?|pcntl_exec|call_user_func(_array)?|create_function|(instance|class|module)_(eval|exec)|open3|importlib|(pickle|marshal)\.loads?|runin(new|this)?context|processbuilder|process\.start|create_subprocess_(exec|shell))\b|\b(from\s+(pickle|marshal)\s+import|import\s+(pickle|marshal))\b|` +
		`\b(new\s+)?Function\s*\(\s*["'` + "`" + `]|(?-i:\bFunction\(|\bnew\s+Function\s*\()|\bset(timeout|interval)\s*\(\s*["'` + "`" + `]|\bcreateelement\s*\(\s*["'` + "`" + `]script\b|\bimport\s*\(|` +
		`\b(include(_once)?|require_once)\s*\(?\s*["'$]|\brequire\s*(\(?\s*\$|["'])|\b(include|require)(_once)?\b[^;]*\$_(get|post|request|cookie)\b|` +
		// A function whose name comes from elsewhere, or is put together or called as a text.
		visitor + `\s*\[[^\]]*\]\s*\(|(\$\w+|\b(assert|array_map))\s*\(\s*` + visitor + `|\b(array_(filter|walk|reduce)|u[ak]?sort)\s*\([^;]*,\s*` + visitor + `|\bgetattr\s*\(\s*(os|builtins|__builtins__)\b|\b(window|globalthis|document)\s*\[|` +
		`\[\s*["'][^"'\]]*["']\s*\+\s*["']|(^|[^\w$\s\])])\s*\(\s*["'][^()]*["']\s*\)\s*\(|\b(public_)?send\s*\(?\s*(params\b|["'][^"']*["']\s*\+\s*["'])|\bopen\s*\(?\s*["']\|`)
	// In PHP and Ruby a text in these quotes is a command. Within another text they are around the names of a table, unless
	// code goes on in there.
	command   = regexp.MustCompile("(?i)(^|[=(;{\\[&|)]|<<|<%-?|(^|[\\s=(;{])[@!]|[\\s)\\]\"]\\?([^`]*:)?|([\"')\\]]|\\$\\w+)\\s*[.,]|\\b(echo|print|puts|return|else|php)\\b)\\s*`\\s*[^`\\s;,)]|%x[({\\[<|!/]")
	inQuotes  = regexp.MustCompile(`"([^"\\<{;]|\\.)*"|'([^'\\<{;]|\\.)*'`)
	shellFile = regexp.MustCompile(`(?i)\.(php|phtml|rb|erb|haml|slim)$`)
	// The link of a page to its own address, to other languages and to its icon loads nothing that runs.
	plainTag = regexp.MustCompile(`(?i)^<script.*application/ld\+json|^<link$`)
	loads    = regexp.MustCompile(`(?i)rel\s*=\s*\{?["']?[^"'>]*(stylesheet|preload|modulepreload|import)`)

	// Words of active that people write too. In a sentence, where a zero byte stands for the word, they run nothing. Ruby
	// calls without a sign, and Python gives a function another name without one, so there is no telling.
	plainWord = regexp.MustCompile(`(?i)^(fetch|spawn|system|constructor)$`)
	sentence  = regexp.MustCompile(`(["'>“「（]|[:,]\s+)\x00(\s*|-)[\p{L}\p{N}]|[\p{L}\p{N}](\s*|-)\x00([.,!?:]?(\s+[\p{L}\p{N}&|–—·•+-]|\s*$|["'<’)”」）])|[\p{L}“”、。，-])`)
	statement = regexp.MustCompile(`(?i)(^|[^\p{L}\p{N}])(return|default|await|yield|typeof|void|case|else|do|then|echo|print|php|import|function|alias)\s+\x00|,\s*\x00\s+as\s+[\w$]`)
	noTelling = regexp.MustCompile(`(?i)\.(rb|erb|haml|slim|py)$`)
)

// plainText undoes what hides an address from the eye: the escapes of HTML, of JavaScript and of addresses.
func plainText(text string) string {
	text = html.UnescapeString(text)
	text = escaped.ReplaceAllStringFunc(text, func(x string) string {
		if x == `\/` {
			return "/"
		}
		n, err := strconv.ParseUint(strings.Trim(x[2:], "{}"), 16, 21)
		if err != nil {
			return x
		}
		return string(rune(n))
	})
	if un, err := url.PathUnescape(text); err == nil {
		text = un
	}
	return text
}

func hostsIn(line string) []string {
	var out []string
	for _, text := range []string{line, plainText(line)} {
		for _, m := range hostIn.FindAllStringSubmatch(text, -1) {
			host := strings.ToLower(m[1][strings.LastIndexByte(m[1], '@')+1:])
			if name, port, ok := strings.Cut(host, ":"); ok && strings.Trim(port, "0123456789") == "" {
				host = name
			}
			if host = strings.TrimSuffix(host, "."); !slices.Contains(out, host) {
				out = append(out, host)
			}
		}
	}
	return out
}

// activeIn looks at the first of lines. Those after it say whether a call goes on there; the ones of the kind gone are not
// in the same version of the file.
func activeIn(file string, lines []codecopy.Line, gone string) []string {
	line := lines[0].Text
	text := strings.ReplaceAll(plainText(line), "\x00", " ")
	for _, l := range lines[1:] {
		if next := strings.TrimSpace(l.Text); l.Kind != gone && next != "" {
			if strings.ContainsAny(next[:1], "([`.?/") {
				text += "\n" + next[:1]
			}
			break
		}
	}
	var out []string
	for _, at := range active.FindAllStringIndex(text, -1) {
		x := strings.ToLower(strings.TrimSpace(text[at[0]:at[1]]))
		if plainWord.MatchString(x) && !noTelling.MatchString(file) {
			if around := text[:at[0]] + "\x00" + text[at[1]:]; sentence.MatchString(around) && !statement.MatchString(around) {
				continue
			}
		}
		if !plainTag.MatchString(x) || x == "<link" && loads.MatchString(line) {
			out = append(out, x)
		}
	}
	if shellFile.MatchString(file) && command.MatchString(inQuotes.ReplaceAllString(text, `""`)) {
		out = append(out, "`")
	}
	return out
}

// lookFirst says why a person should look at a change before the others. Such a file is not chosen until they do.
func lookFirst(c codecopy.Change, site string) []string {
	site = strings.TrimPrefix(site, "www.")
	had, ran := map[string]bool{}, map[string]int{}
	for i, l := range c.Lines {
		if l.Kind == "+" {
			continue
		}
		for _, h := range hostsIn(l.Text) {
			had[h] = true
		}
		if l.Kind == "-" {
			for _, x := range activeIn(c.File, c.Lines[i:], "+") {
				ran[x]++
			}
		}
	}
	var outside, runs bool
	for i, l := range c.Lines {
		if l.Kind != "+" {
			continue
		}
		for _, h := range hostsIn(l.Text) {
			outside = outside || h != site && !strings.HasSuffix(h, "."+site) && !had[h] && !slices.Contains(plainHosts, h)
		}
		for _, x := range activeIn(c.File, c.Lines[i:], "-") {
			ran[x]--
			runs = runs || ran[x] < 0
		}
	}
	var out []string
	for _, x := range []struct {
		why string
		is  bool
	}{{"outside", outside}, {"runs", runs}, {"builds", c.Builds}, {"hidden", c.Hidden}, {"secret", c.Secret}, {"removes", c.Removed > siteMuchGone}, {"cut", c.Cut}} {
		if x.is {
			out = append(out, x.why)
		}
	}
	return out
}
