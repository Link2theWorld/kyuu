package target

import (
	"html"
	"regexp"
	"sort"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// maxErrorPageBytes is the read limit for responses checked for debug output. Django's DEBUG notice is at the
// end of its 404 page, past the 8 KiB used for the 404 comparison.
const maxErrorPageBytes = 64 << 10

const (
	errorDebugPage      = "debug_page"
	errorStackTrace     = "stack_trace"
	errorVersionBanner  = "version_banner"
	errorPathDisclosure = "path_disclosure"

	maxErrorPagePaths = 3
	// One frame-like line can occur in prose; two in one error response is a trace.
	minStackFrames = 2
)

// errorPageSignal describes what one error response discloses.
type errorPageSignal struct {
	probe       string // nonexistent_path, nonexistent_api_path, landing_page, malformed_query
	status      int
	kind        string
	framework   string
	interactive bool // an interactive console is part of the page
	frames      int
	paths       []string
	probes      []string
}

func (s errorPageSignal) data() map[string]any {
	paths, probes := s.paths, s.probes
	if paths == nil {
		paths = []string{}
	}
	if probes == nil {
		probes = []string{s.probe}
	}
	return map[string]any{
		"disclosure":          s.kind,
		"framework":           s.framework,
		"interactive_console": s.interactive,
		"http_status":         s.status,
		"stack_frame_count":   s.frames,
		"file_path_examples":  paths,
		"probes":              probes,
	}
}

type debugPageSignature struct {
	framework string
	kind      string
	// Every group must match; a group matches when any of its strings is present (lower case).
	groups [][]string
}

// debugPageSignatures need two or more independent markers, so prose that mentions a framework does not match.
var debugPageSignatures = []debugPageSignature{
	{"werkzeug", errorDebugPage, [][]string{{"werkzeug debugger", "werkzeug.debug"}, {"evalex", "__debugger__"}}},
	{"django", errorDebugPage, [][]string{{"seeing this error because you have"}, {"debug = true"}}},
	{"django", errorDebugPage, [][]string{{"django version:"}, {"exception type:", "using the urlconf defined in"}}},
	{"laravel", errorDebugPage, [][]string{{"ignition"}, {"laravel", `illuminate\\`, `illuminate\`}, {"window.ignite", "window.data", "flareapp.io", "ignite("}}},
	{"symfony", errorDebugPage, [][]string{{"symfony exception"}, {"exception-summary", "trace-details", "stack trace"}}},
	{"rails", errorDebugPage, [][]string{{"rails.root:"}, {"action controller: exception caught", "application trace", "routing error", "full trace"}}},
	{"aspnet_core", errorDebugPage, [][]string{{"an unhandled exception occurred while processing the request"}, {"headers"}, {"cookies"}}},
	{"aspnet", errorDebugPage, [][]string{{"server error in '"}, {"' application"}, {"stack trace:", "source error:"}}},
	{"aspnet", errorVersionBanner, [][]string{{"server error in '"}, {"' application"}, {"microsoft .net framework version:"}}},
}

var (
	scriptStyleRe = regexp.MustCompile(`(?is)<(?:script|style)\b[^>]{0,500}>.*?</(?:script|style)>`)
	htmlTagRe     = regexp.MustCompile(`<[^<>]{0,500}>`)

	nodeFrameRe   = regexp.MustCompile(`\bat [^\r\n]{0,160}?((?:/|[A-Za-z]:\\)[^\s():<>"']{1,200}\.(?:[cm]?js|tsx?|jsx)):[0-9]{1,6}:[0-9]{1,6}`)
	pythonFrameRe = regexp.MustCompile(`File "([^"\r\n]{1,200}\.py)", line [0-9]{1,6}`)
	javaFrameRe   = regexp.MustCompile(`\bat [\w$.]{3,160}\((?:[\w$]{1,80}\.(?:java|kt|scala|groovy):[0-9]{1,6}|Native Method|Unknown Source)\)`)
	phpFrameRe    = regexp.MustCompile(`(?:#[0-9]{1,3}|\bin|\bat)\s+((?:/|[A-Za-z]:\\)[^\s():<>"']{1,200}\.php)(?:\([0-9]{1,6}\)|:[0-9]{1,6}|\s+on line\s+[0-9]{1,6})`)
	rubyFrameRe   = regexp.MustCompile("(/[^\\s():<>\"']{1,200}\\.rb):[0-9]{1,6}:in [`']")
	dotnetFrameRe = regexp.MustCompile(`\bat [^\r\n]{3,300}? in ((?:/|[A-Za-z]:\\)[^:\r\n<>"]{1,200}\.(?:cs|vb|cshtml|fs)):line [0-9]{1,6}`)
	goFrameRe     = regexp.MustCompile(`(/[^\s():<>"']{1,200}\.go):[0-9]{1,6}`)

	serverPathRe = regexp.MustCompile(`((?:/(?:var/www|usr/src|usr/local|srv|home/[^/\s"'<>]{1,40}|Users/[^/\s"'<>]{1,40})/|[A-Za-z]:\\)[^\s"'<>():]{1,160}\.(?:php|py|rb|jsp|java|cs|cshtml|aspx?|go|[cm]?js|ts))\b`)
)

type frameMatcher struct {
	framework string
	re        *regexp.Regexp
	minimum   int
	requires  string // lower-case text that must also be present
}

var frameMatchers = []frameMatcher{
	{"java", javaFrameRe, minStackFrames, ""},
	{"node", nodeFrameRe, minStackFrames, ""},
	{"python", pythonFrameRe, 1, "traceback (most recent call last)"},
	{"php", phpFrameRe, 1, ""},
	{"ruby", rubyFrameRe, minStackFrames, ""},
	{"dotnet", dotnetFrameRe, 1, ""},
	{"go", goFrameRe, 1, "goroutine "},
}

// classifyErrorPage inspects an error response for debug output. Responses below 400 are ordinary content.
func classifyErrorPage(status int, body []byte) (errorPageSignal, bool) {
	if status < 400 || len(body) == 0 {
		return errorPageSignal{}, false
	}
	if len(body) > maxErrorPageBytes {
		body = body[:maxErrorPageBytes]
	}
	raw := html.UnescapeString(string(body))
	visible := scriptStyleRe.ReplaceAllString(string(body), " ")
	visible = html.UnescapeString(htmlTagRe.ReplaceAllString(visible, " "))
	visible = strings.ReplaceAll(visible, "\u00a0", " ")
	visible = strings.NewReplacer(`\n`, "\n", `\/`, "/", `\\`, `\`, `\"`, `"`).Replace(visible) // traces inside JSON strings
	lowerRaw := strings.ToLower(raw)
	lower := lowerRaw + "\n" + strings.ToLower(strings.Join(strings.Fields(visible), " "))

	sig := errorPageSignal{status: status}
	addPaths := func(re *regexp.Regexp) int {
		matches := re.FindAllStringSubmatch(visible, 64)
		for _, m := range matches {
			if len(m) > 1 && m[1] != "" && len(sig.paths) < maxErrorPagePaths {
				sig.paths = appendUniqueStr(sig.paths, displaySourcePath(m[1]))
			}
		}
		return len(matches)
	}

	for _, fm := range frameMatchers {
		if fm.requires != "" && !strings.Contains(lower, fm.requires) {
			continue
		}
		if len(fm.re.FindAllStringIndex(visible, fm.minimum)) < fm.minimum {
			continue
		}
		sig.kind, sig.framework = errorStackTrace, fm.framework
		sig.frames = addPaths(fm.re)
		break
	}
	if sig.kind == errorStackTrace {
		sig.framework = traceFramework(sig.framework, lower)
	}
	for _, d := range debugPageSignatures {
		if d.kind == errorVersionBanner && sig.kind != "" {
			continue
		}
		if matchesAll(lower, d.groups) {
			sig.kind, sig.framework = d.kind, d.framework
			sig.interactive = d.framework == "werkzeug" && strings.Contains(strings.ReplaceAll(lower, " ", ""), "evalex=true")
			break
		}
	}
	if sig.kind == "" && addPaths(serverPathRe) > 0 {
		sig.kind, sig.framework = errorPathDisclosure, "unknown"
	}
	return sig, sig.kind != ""
}

// traceFramework narrows a language to the framework named by the trace.
func traceFramework(language, lower string) string {
	for _, m := range []struct{ language, marker, framework string }{
		{"java", "whitelabel error page", "spring"},
		{"java", "org.springframework", "spring"},
		{"node", "node_modules/express/", "express"},
		{"php", "vendor/laravel/", "laravel"},
		{"php", "vendor/symfony/", "symfony"},
		{"python", "site-packages/django/", "django"},
		{"python", "site-packages/flask/", "flask"},
		{"python", "site-packages/starlette/", "starlette"},
		{"ruby", "actionpack", "rails"},
	} {
		if m.language == language && strings.Contains(lower, m.marker) {
			return m.framework
		}
	}
	return language
}

func matchesAll(lower string, groups [][]string) bool {
	for _, g := range groups {
		if !containsAny(lower, g) {
			return false
		}
	}
	return true
}

func hasDebugPage(pages []errorPageSignal) bool {
	for _, p := range pages {
		if p.kind == errorDebugPage || p.kind == errorStackTrace {
			return true
		}
	}
	return false
}

// mergeErrorPages joins signals of the same kind and framework seen on several requests.
func mergeErrorPages(pages []errorPageSignal) []errorPageSignal {
	var out []errorPageSignal
	index := make(map[string]int)
	for _, p := range pages {
		key := p.kind + "|" + p.framework
		i, dup := index[key]
		if !dup {
			index[key] = len(out)
			p.probes = []string{p.probe}
			out = append(out, p)
			continue
		}
		out[i].probes = appendUniqueStr(out[i].probes, p.probe)
		out[i].interactive = out[i].interactive || p.interactive
		if p.frames > out[i].frames {
			out[i].frames = p.frames
		}
		for _, fp := range p.paths {
			if len(out[i].paths) < maxErrorPagePaths {
				out[i].paths = appendUniqueStr(out[i].paths, fp)
			}
		}
	}
	for i := range out {
		sort.Strings(out[i].probes)
		out[i].framework = core.SanitizeUntrustedText(out[i].framework, 40)
	}
	return out
}

// errorProbes holds the two nonexistent-path responses shared by the 404 comparison and the debug page check.
type errorProbes struct {
	root, api boundedHTTPResponse
}

func errorPagesFromProbes(p errorProbes) []errorPageSignal {
	var out []errorPageSignal
	for _, item := range []struct {
		probe string
		resp  boundedHTTPResponse
	}{{"nonexistent_path", p.root}, {"nonexistent_api_path", p.api}} {
		if !item.resp.ok {
			continue
		}
		if sig, found := classifyErrorPage(item.resp.status, item.resp.body); found {
			sig.probe = item.probe
			out = append(out, sig)
		}
	}
	return out
}
