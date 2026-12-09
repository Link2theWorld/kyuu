package identity

import (
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// PivotPathInput holds deterministic facts linking host SSH exposure, an orphan key,
// user inactivity/login history, and group/sudo privileges into an AttackPath (PRD Module 2).
type PivotPathInput struct {
	HostID          string
	SSHBindAddress  string
	SSHPort         int
	SSHReachability core.ReachabilityLevel
	KeyComment      string
	KeyFingerprint  string
	Username        string
	UID             int
	InactiveDays    *int
	HistoryDays     *int
	LastLoginAt     string
	Groups          []string
	NopasswdSudo    bool
}

// BuildPivotAttackPath deterministically links "host SSH exposure -> orphan key -> account -> privilege -> blast radius"
// matching PRD Module 2 and demo/fixtures/manifest.json golden-03-orphan-key-deploy-old.
func BuildPivotAttackPath(in PivotPathInput) []string {
	var hops []string

	// Hop 1: Host SSH exposure plane.
	hostID := strings.TrimSpace(in.HostID)
	if hostID == "" {
		hostID = "host"
	}
	port := in.SSHPort
	if port <= 0 {
		port = 22
	}
	reach := in.SSHReachability
	if !reach.Valid() {
		reach = core.ReachLocalOnly
	}
	if strings.TrimSpace(in.SSHBindAddress) != "" {
		hops = append(hops, fmt.Sprintf("%s SSH %s:%d (%s)", hostID, in.SSHBindAddress, port, reach))
	} else {
		hops = append(hops, fmt.Sprintf("%s SSH port %d (%s)", hostID, port, reach))
	}

	// Hop 2: Orphan authorized_keys entry.
	keyLabel := strings.TrimSpace(in.KeyComment)
	if keyLabel == "" {
		keyLabel = strings.TrimSpace(in.KeyFingerprint)
	}
	if keyLabel == "" {
		keyLabel = "unregistered-key"
	}
	hops = append(hops, fmt.Sprintf("orphan authorized_keys entry (%s)", keyLabel))

	// Hop 3: Target account & inactivity / login history span.
	switch {
	case in.InactiveDays != nil:
		hops = append(hops, fmt.Sprintf("account %s (inactive %d d)", in.Username, *in.InactiveDays))
	case strings.TrimSpace(in.LastLoginAt) == "" && in.HistoryDays != nil && *in.HistoryDays > 0 && *in.HistoryDays < 90:
		hops = append(hops, fmt.Sprintf("account %s (Last login: unknown · history %d d)", in.Username, *in.HistoryDays))
	default:
		hops = append(hops, fmt.Sprintf("account %s", in.Username))
	}

	// Hop 4 & 5: Privilege escalation vector and resulting compromise.
	switch {
	case in.UID == 0 || in.Username == "root":
		hops = append(hops, "uid 0 (direct root)")
		hops = append(hops, fmt.Sprintf("root compromise on %s", hostID))
	case containsGroup(in.Groups, "docker"):
		hops = append(hops, "group docker (root-equivalent)")
		hops = append(hops, fmt.Sprintf("root compromise on %s", hostID))
	case in.NopasswdSudo:
		hops = append(hops, "sudo NOPASSWD (passwordless root escalation)")
		hops = append(hops, fmt.Sprintf("root compromise on %s", hostID))
	case containsAnyGroup(in.Groups, "sudo", "wheel", "admin"):
		grp := firstMatchingGroup(in.Groups, "sudo", "wheel", "admin")
		hops = append(hops, fmt.Sprintf("group %s (privileged sudoer)", grp))
		hops = append(hops, fmt.Sprintf("root compromise on %s", hostID))
	default:
		hops = append(hops, fmt.Sprintf("interactive shell access on %s", hostID))
	}

	return hops
}

// FormatLoginHistoryLabel formats factual login-history data gaps per PRD 11.9
// (e.g. "Last login: unknown · history 12 d").
func FormatLoginHistoryLabel(lastLoginAt string, inactiveDays *int, historyDays *int) string {
	trimmedLogin := strings.TrimSpace(lastLoginAt)
	if (trimmedLogin == "" || strings.EqualFold(trimmedLogin, "never") || strings.EqualFold(trimmedLogin, "unknown")) && inactiveDays == nil {
		if historyDays != nil && *historyDays > 0 {
			return fmt.Sprintf("Last login: unknown · history %d d", *historyDays)
		}
		return "Last login: unknown"
	}
	if inactiveDays != nil {
		return fmt.Sprintf("Last login: %d d ago", *inactiveDays)
	}
	return fmt.Sprintf("Last login: %s", trimmedLogin)
}

func containsGroup(groups []string, target string) bool {
	for _, g := range groups {
		if strings.EqualFold(strings.TrimSpace(g), target) {
			return true
		}
	}
	return false
}

func containsAnyGroup(groups []string, targets ...string) bool {
	return firstMatchingGroup(groups, targets...) != ""
}

func firstMatchingGroup(groups []string, targets ...string) string {
	for _, t := range targets {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(g), t) {
				return strings.TrimSpace(g)
			}
		}
	}
	return ""
}
