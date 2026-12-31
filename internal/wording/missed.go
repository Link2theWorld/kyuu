package wording

import (
	"regexp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// missReasons finds the reason in the English text of an error. The first match counts: a known_hosts
// file that does not exist is about the identity of the server.
var missReasons = []struct {
	why  string
	text *regexp.Regexp
}{
	{"no_results", regexp.MustCompile("^" + core.ErrNoResults.Error() + "$")},
	{"ports", regexp.MustCompile("^" + core.ErrSocketsNotRead.Error() + "$")},
	{"disk", regexp.MustCompile(`(?i)disk is full|no space left on device`)},
	{"file", regexp.MustCompile(`(?i)unable to open database file|readonly database|disk I/O error`)},
	{"host_key_changed", regexp.MustCompile(`host key mismatch|revoked in known_hosts`)},
	{"host_key", regexp.MustCompile(`unknown ssh host|known_hosts`)},
	{"no_key", regexp.MustCompile(`no SSH key`)},
	{"collector", regexp.MustCompile(`runs only the audit collector`)},
	{"login", regexp.MustCompile(`(?i)unable to authenticate|authentication failed|invalid credentials|(status|HTTP) 401`)},
	{"permission", regexp.MustCompile(`(?i)permission denied|not permitted|insufficient access|(status|HTTP) 403`)},
	{"not_found", regexp.MustCompile(`(?i)no such file|not a directory`)},
	{"empty", regexp.MustCompile(`no host data|no \.json files`)},
	{"log_format", regexp.MustCompile(`no line has a request`)},
	{"log_long", regexp.MustCompile(`log is too long`)},
	{"log_fast", regexp.MustCompile(`log grows faster than`)},
	{"unreachable", regexp.MustCompile(`(?i)connection refused|connection reset|timeout|timed out|deadline exceeded|no route to host|network is unreachable|no such host|host is down|no answer from|no address for|handshake failed: EOF`)},
}

// MissReason says why a source was not read. The console has copy for it under "w:".
func MissReason(text string) string {
	for _, r := range missReasons {
		if r.text.MatchString(text) {
			return r.why
		}
	}
	return "other"
}

// unreached finds how a connection failed, in the words of Go and of ssh.
var unreached = []struct {
	how  string
	text *regexp.Regexp
}{
	{"no_name", regexp.MustCompile(`(?i)no such host|no address for|could not resolve hostname`)},
	{"refused", regexp.MustCompile(`(?i)connection refused`)},
	{"no_route", regexp.MustCompile(`(?i)no route to host|network is unreachable|host is down`)},
	{"timeout", regexp.MustCompile(`(?i)timeout|timed out|deadline exceeded|no answer from`)},
	{"closed", regexp.MustCompile(`(?i)connection reset|connection closed|closed by remote host|handshake failed: EOF`)},
}

// Unreached says how a connection failed, or returns "". The console has copy for it under "w:" as well.
func Unreached(text string) string {
	for _, r := range unreached {
		if r.text.MatchString(text) {
			return r.how
		}
	}
	return ""
}

// UnreadPart names a part of a server that was not read. The console has copy for it under "u:".
func UnreadPart(text string) string {
	name, _, _ := strings.Cut(text, ": ")
	switch {
	case strings.HasPrefix(name, "services, "):
		return "services"
	case name == "inside the host":
		return "inside"
	case name == core.AppFilesPart:
		return "files"
	case name == core.KernelPart:
		return "kernel"
	case name == "compose_paths" || name == "container ports":
		return "containers"
	case name == "proxy_config_paths" || name == core.WebServersPart:
		return "proxy"
	}
	return name
}

// Failure names a source that was not read, and why. In English it is the error.
func (l Lang) Failure(f core.SourceFailure) string {
	if l == English {
		return f.Label() + " · " + f.Error
	}
	name, why := f.ID, f.Error
	if f.Kind != core.SourceKindTarget {
		name = Join(firstNonEmpty(l.Console("k:"+f.Kind, nil), l.Console("k:other", nil)), f.ID)
	}
	how := ""
	if code := MissReason(f.Error); code != "other" {
		why = l.Console("w:"+code, nil)
		if code == "unreachable" {
			how = l.Console("w:"+Unreached(f.Error), nil)
		}
	}
	return Join(name, why, how)
}

// Unread names a part of a server that was not read.
func (l Lang) Unread(u core.UnreadPart) string {
	part := u.Part
	if l != English {
		part = firstNonEmpty(l.Console("u:"+UnreadPart(u.Part), nil), l.Console("u:other", nil))
	}
	return u.TargetID + " · " + part
}
