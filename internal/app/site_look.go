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

var (
	// The host in an address, also in one that a browser puts right: with backslashes, a name before an @, or one slash.
	hostIn = regexp.MustCompile("(?i)(?:(?:https?|wss?|ftp):[/\\\\]*|(?:[\"'`(]|=\\s*[\"']?\\s*)[/\\\\]{2,})([^/\\\\\\s\"'`<>()?#,;]*)")
	// Names that stand in every page about these things and load nothing.
	plainHosts = []string{"schema.org", "www.schema.org", "www.w3.org", "ogp.me", "www.sitemaps.org"}
	escaped    = regexp.MustCompile(`(?i)\\u\{?([0-9a-f]{2,6})\}?|\\x([0-9a-f]{2})|\\(/)`)
	// What runs in the browser of a visitor or on the server, or loads something that does.
	active = regexp.MustCompile(`(?i)<script[^>]*|<(iframe|object|embed|base|form|link)\b|\bsrcdoc\b|\bhttp-equiv\b|\bon[a-z]{4,}\s*=|javascript:|data:text/html|` +
		`\b(fetch|eval|atob|importscripts|sendbeacon|xmlhttprequest|websocket|eventsource|fromcharcode|document\.(write|cookie)|localstorage|base64_decode|shell_exec|passthru|proc_open|popen|system|exec|spawn|execsync|child_process|subprocess|unserialize|__import__|constructor)\b|\b(new\s+)?Function\s*\(\s*["'` + "`" + `]|\bimport\s*\(|\binclude\s*\(?\s*["'$]`)
	// The link of a page to its own address, to other languages and to its icon loads nothing that runs.
	plainTag = regexp.MustCompile(`(?i)^<script.*application/ld\+json|^<link$`)
	loads    = regexp.MustCompile(`(?i)rel\s*=\s*\{?["']?[^"'>]*(stylesheet|preload|modulepreload|import)`)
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

func activeIn(line string) []string {
	var out []string
	for _, x := range active.FindAllString(plainText(line), -1) {
		if x = strings.ToLower(strings.TrimSpace(x)); !plainTag.MatchString(x) || x == "<link" && loads.MatchString(line) {
			out = append(out, x)
		}
	}
	return out
}

// lookFirst says why a person should look at a change before the others. Such a file is not chosen until they do.
func lookFirst(c codecopy.Change, site string) []string {
	site = strings.TrimPrefix(site, "www.")
	had, ran := map[string]bool{}, map[string]int{}
	for _, l := range c.Lines {
		if l.Kind == "+" {
			continue
		}
		for _, h := range hostsIn(l.Text) {
			had[h] = true
		}
		if l.Kind == "-" {
			for _, x := range activeIn(l.Text) {
				ran[x]++
			}
		}
	}
	var outside, runs bool
	for _, l := range c.Lines {
		if l.Kind != "+" {
			continue
		}
		for _, h := range hostsIn(l.Text) {
			outside = outside || h != site && !strings.HasSuffix(h, "."+site) && !had[h] && !slices.Contains(plainHosts, h)
		}
		for _, x := range activeIn(l.Text) {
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
