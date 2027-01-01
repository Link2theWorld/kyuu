package dashboard

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

// HomeMiss is a source other than a server that the last audit could not read. The page has copy for
// the kind under "k:" and for the reason under "w:".
type HomeMiss struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Why  string `json:"why"`
}

// HomeGap says why a part of a server was not read. The page has copy for Why under "g:". About is a system.
type HomeGap struct {
	Part  string `json:"part"`
	Why   string `json:"why"`
	About string `json:"about,omitempty"`
}

// gapOf reads the reason of an unread part. ok is false for one that the page has no copy for.
func gapOf(text string) (_ HomeGap, ok bool) {
	part, why, _ := strings.Cut(text, ": ")
	g := HomeGap{Part: wording.UnreadPart(text)}
	switch {
	case strings.HasPrefix(why, "needs root"):
		g.Why = "root"
	case strings.Contains(why, "kyuu-target-init.sh"):
		g.Why = "older"
	case part == core.AdvisoriesPart && strings.HasPrefix(why, "none for "):
		about, _, ended := strings.Cut(strings.TrimPrefix(why, "none for "), " since ")
		g.Why, g.About = "no_data", escapeUntrustedField(about, 80)
		if ended {
			g.Why = "ended"
		} else if strings.Contains(about, "the programs of this host") {
			g.Why, g.About = "no_system", ""
		}
	case part == core.AdvisoriesPart && strings.HasPrefix(why, "not compared with"):
		g.Why = "pending"
	}
	return g, g.Why != ""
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
		why := wording.MissReason(f.Error)
		switch f.Kind {
		case core.SourceKindAudit:
			h.Audit, h.AuditWhy = AuditFailed, why
		case core.SourceKindTarget:
			s := server(f.ID)
			if s.Why = why; why == "unreachable" {
				s.How = wording.Unreached(f.Error)
			}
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
		s, part := server(u.TargetID), wording.UnreadPart(u.Part)
		if !slices.Contains(s.Unread, part) {
			s.Unread = append(s.Unread, part)
		}
		if g, ok := gapOf(u.Part); ok && !slices.Contains(s.Gaps, g) {
			s.Gaps = append(s.Gaps, g)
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

// FailureCode says why something failed, for the copy under "w:". It returns "" for a reason that has none.
func FailureCode(err error) string {
	if code := wording.MissReason(err.Error()); code != "other" {
		return code
	}
	return ""
}

// setupReads reports whether a part is readable once the setup of kyuu init has run on the server. It installs the
// newest collector and lets it run as root. The paths from kyuu.yaml are read without root.
func setupReads(text string) bool {
	part, why, _ := strings.Cut(text, ": ")
	return strings.Contains(why, "kyuu-target-init.sh") || strings.HasPrefix(why, "needs root") && !strings.HasSuffix(part, "_paths")
}
