package core

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Fact source kinds recorded in SourceFailure.Kind.
const (
	SourceKindTarget     = "target"
	SourceKindTrust      = "trust"
	SourceKindOffline    = "offline"
	SourceKindCloudflare = "cloudflare"
	SourceKindCloud      = "cloud"
	SourceKindOrg        = "org"
	SourceKindIdP        = "idp"
	SourceKindK8s        = "k8s"
	SourceKindEastWest   = "eastwest"
	SourceKindAD         = "ad"
	SourceKindCallback   = "callback"
	SourceKindLog        = "log"
	SourceKindTarpit     = "tarpit"
	SourceKindIntel      = "intel"
	SourceKindPath       = "path"
	SourceKindAudit      = "audit" // an audit that stopped before it stored its results
)

const maxSourceErrorRunes = 320

var sourceKindLabels = map[string]string{
	SourceKindTarget:     "target",
	SourceKindTrust:      "trusted keys",
	SourceKindOffline:    "offline facts",
	SourceKindCloudflare: "cloudflare",
	SourceKindCloud:      "cloud",
	SourceKindOrg:        "org",
	SourceKindIdP:        "idp",
	"idp_sign_in_logs":   "idp sign-in logs",
	"idp_apps":           "idp applications",
	SourceKindK8s:        "k8s",
	SourceKindEastWest:   "east-west",
	SourceKindAD:         "ad domain",
	SourceKindCallback:   "callback",
	SourceKindLog:        "log",
	SourceKindTarpit:     "tarpit snapshot",
	SourceKindIntel:      "vulnerability intelligence",
	SourceKindPath:       "path",
	SourceKindAudit:      "audit",
}

// urlQueryPattern matches a URL followed by its query string.
var urlQueryPattern = regexp.MustCompile(`((?i:[a-z][a-z0-9+.-]*)://[^\s"'?#]+)\?[^\s"'#]*`)

// SourceFailure is a fact source that could not be collected during an audit.
type SourceFailure struct {
	Kind      string `json:"kind" yaml:"kind"`
	ID        string `json:"id" yaml:"id"`
	Collector string `json:"collector,omitempty" yaml:"collector,omitempty"`
	Error     string `json:"error" yaml:"error"`
}

// NewSourceFailure records err for one source. The error text passes through SourceErrorText.
func NewSourceFailure(kind, id, collector string, err error) SourceFailure {
	msg := "unknown error"
	if err != nil {
		msg = err.Error()
	}
	return SourceFailure{
		Kind:      kind,
		ID:        oneLineText(id, 128),
		Collector: oneLineText(collector, 64),
		Error:     SourceErrorText(msg),
	}
}

// Label names the source, for example "target web-2" or "ad domain corp".
func (f SourceFailure) Label() string {
	name := sourceKindLabels[f.Kind]
	if name == "" {
		name = oneLineText(f.Kind, 32)
	}
	id := oneLineText(f.ID, 128)
	if id == "" || id == name || f.Kind == SourceKindTrust {
		return name
	}
	return name + " " + id
}

// SourceErrorText reduces collector error text to one line: control and format characters become
// spaces, URL query strings and secret values are removed, and a text over 320 runes loses its middle,
// because the cause of an error comes last.
func SourceErrorText(s string) string {
	out := oneLineText(s, 0)
	out = urlQueryPattern.ReplaceAllString(out, "$1")
	out = redactSecretPatternsInString(out)
	runes := []rune(out)
	if len(runes) <= maxSourceErrorRunes {
		return out
	}
	const head = maxSourceErrorRunes / 2
	return string(runes[:head]) + "…" + string(runes[len(runes)-(maxSourceErrorRunes-head-1):])
}

// oneLineText replaces control, format, and space characters with single spaces and caps the
// result at maxRunes runes (no cap when maxRunes <= 0).
func oneLineText(s string, maxRunes int) string {
	var b strings.Builder
	pendingSpace := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			pendingSpace = true
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		b.WriteRune(r)
	}
	return truncateRunes(b.String(), maxRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
}
