package dashboard

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// HomeMiss is a source other than a server that the last audit could not read. The page has copy for
// the kind under "k:" and for the reason under "w:".
type HomeMiss struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Why  string `json:"why"`
}

// addMissed notes what the last audit did not read: on the servers, and in Missed for other sources.
func (h *HomeResponse) addMissed(cov core.Coverage, facts []core.Fact) {
	server := func(target string) *HomeServer {
		id := serverID(target)
		i := slices.IndexFunc(h.Servers, func(s HomeServer) bool { return s.ID == id })
		if i < 0 {
			i = len(h.Servers)
			h.Servers = append(h.Servers, HomeServer{ID: id, Open: []HomePort{}, Inside: []HomePort{}, Apps: []string{}, Unread: []string{}})
		}
		return &h.Servers[i]
	}
	for _, f := range cov.FailedSources {
		why := missReason(f.Error)
		switch f.Kind {
		case core.SourceKindAudit:
			h.Audit = AuditFailed
		case core.SourceKindTarget:
			server(f.ID).Why = why
		case core.SourceKindTrust:
			h.Missed = append(h.Missed, HomeMiss{Kind: f.Kind, ID: "GitHub", Why: why})
		default:
			h.Missed = append(h.Missed, HomeMiss{Kind: f.Kind, ID: escapeUntrustedField(f.ID, 128), Why: why})
		}
	}
	for _, u := range cov.Unread {
		if u.Private() {
			continue
		}
		s, part := server(u.TargetID), unreadPart(u.Part)
		if !slices.Contains(s.Unread, part) {
			s.Unread = append(s.Unread, part)
		}
		s.Setup = s.Setup || setupReads(u.Part) && slices.ContainsFunc(facts, func(f core.Fact) bool {
			return f.TargetID == u.TargetID && f.Kind == "host.meta" && f.Collector == "ssh"
		})
		s.Sync = s.Sync || strings.HasSuffix(u.Part, "run kyuu intel sync --inventory")
	}
	slices.SortFunc(h.Servers, func(a, b HomeServer) int { return cmp.Compare(a.ID, b.ID) })
}

// serverID spells the ID of a target as the asset graph and the page do.
func serverID(target string) string {
	return escapeUntrustedField(strings.ReplaceAll(strings.TrimSpace(target), " ", "_"), 64)
}

// missReasons finds the reason in the English text of an error. The first match counts: a known_hosts
// file that does not exist is about the identity of the server.
var missReasons = []struct {
	why  string
	text *regexp.Regexp
}{
	{"no_results", regexp.MustCompile("^" + core.ErrNoResults.Error() + "$")},
	{"ports", regexp.MustCompile("^" + core.ErrSocketsNotRead.Error() + "$")},
	{"host_key_changed", regexp.MustCompile(`host key mismatch|revoked in known_hosts`)},
	{"host_key", regexp.MustCompile(`unknown ssh host|known_hosts`)},
	{"no_key", regexp.MustCompile(`no SSH key`)},
	{"login", regexp.MustCompile(`(?i)unable to authenticate|authentication failed|invalid credentials|(status|HTTP) 401`)},
	{"permission", regexp.MustCompile(`(?i)permission denied|not permitted|insufficient access|(status|HTTP) 403`)},
	{"not_found", regexp.MustCompile(`(?i)no such file|not a directory`)},
	{"empty", regexp.MustCompile(`no host data|no \.json files`)},
	{"log_format", regexp.MustCompile(`no line has a request`)},
	{"log_long", regexp.MustCompile(`log is too long`)},
	{"log_fast", regexp.MustCompile(`log grows faster than`)},
	{"unreachable", regexp.MustCompile(`(?i)connection refused|connection reset|timeout|timed out|deadline exceeded|no route to host|network is unreachable|no such host|host is down|no answer from|no address for|handshake failed: EOF`)},
}

// FailureCode says why something failed, for the copy under "w:". It returns "" for a reason that has none.
func FailureCode(err error) string {
	if code := missReason(err.Error()); code != "other" {
		return code
	}
	return ""
}

func missReason(text string) string {
	for _, r := range missReasons {
		if r.text.MatchString(text) {
			return r.why
		}
	}
	return "other"
}

// setupReads reports whether a part is readable once the setup of kyuu init has run on the server. It installs the
// newest collector and lets it run as root. The paths from kyuu.yaml are read without root.
func setupReads(text string) bool {
	part, why, _ := strings.Cut(text, ": ")
	return strings.Contains(why, "kyuu-target-init.sh") || strings.HasPrefix(why, "needs root") && !strings.HasSuffix(part, "_paths")
}

// unreadPart names a part of a server that was not read. The page has copy for it under "u:".
func unreadPart(text string) string {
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
