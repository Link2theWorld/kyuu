package collectors

import (
	"strconv"
	"strings"
)

// Windows DACL evaluation for collected access control lists ("A,<sid>,<mask>;D,...").
// Only what the rules need: can a set of principals read a file, and can an unprivileged
// principal change what a service or scheduled task runs.

// Access mask bits (file and directory objects).
const (
	winFileReadData     uint32 = 0x00000001 // FILE_READ_DATA / FILE_LIST_DIRECTORY
	winFileWriteData    uint32 = 0x00000002 // FILE_WRITE_DATA / FILE_ADD_FILE
	winFileAppendData   uint32 = 0x00000004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
	winFileDeleteChild  uint32 = 0x00000040 // FILE_DELETE_CHILD
	winDelete           uint32 = 0x00010000
	winWriteDAC         uint32 = 0x00040000
	winWriteOwner       uint32 = 0x00080000
	winGenericAll       uint32 = 0x10000000
	winGenericExecute   uint32 = 0x20000000
	winGenericWrite     uint32 = 0x40000000
	winGenericRead      uint32 = 0x80000000
	winFileGenericRead  uint32 = 0x00120089
	winFileGenericWrite uint32 = 0x00120116
	winFileGenericExec  uint32 = 0x001200A0
	winFileAllAccess    uint32 = 0x001F01FF
)

// Well-known SIDs.
const (
	sidEveryone           = "S-1-1-0"
	sidLocal              = "S-1-2-0"
	sidConsoleLogon       = "S-1-2-1"
	sidCreatorOwner       = "S-1-3-0"
	sidNetwork            = "S-1-5-2"
	sidBatch              = "S-1-5-3"
	sidInteractive        = "S-1-5-4"
	sidService            = "S-1-5-6"
	sidAnonymous          = "S-1-5-7"
	sidAuthenticatedUsers = "S-1-5-11"
	sidRemoteInteractive  = "S-1-5-14"
	sidThisOrganization   = "S-1-5-15"
	sidLocalSystem        = "S-1-5-18"
	sidLocalService       = "S-1-5-19"
	sidNetworkService     = "S-1-5-20"
	sidLocalAccount       = "S-1-5-113"
	sidAdministrators     = "S-1-5-32-544"
	sidUsers              = "S-1-5-32-545"
	sidGuests             = "S-1-5-32-546"
	sidRemoteDesktopUsers = "S-1-5-32-555"
	sidRemoteMgmtUsers    = "S-1-5-32-580"
	sidTrustedInstaller   = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

// winGenericUserSIDs are groups every interactive local user belongs to. Their access is
// the "other" digit of the mode synthesized for credential files.
var winGenericUserSIDs = map[string]bool{
	sidEveryone: true, sidLocal: true, sidConsoleLogon: true, sidInteractive: true,
	sidAuthenticatedUsers: true, sidThisOrganization: true, sidLocalAccount: true, sidUsers: true,
}

// winUnprivilegedGroupSIDs are groups that grant nothing administrative.
var winUnprivilegedGroupSIDs = map[string]bool{
	sidEveryone: true, sidLocal: true, sidConsoleLogon: true, sidNetwork: true, sidBatch: true,
	sidInteractive: true, sidAnonymous: true, sidAuthenticatedUsers: true, sidRemoteInteractive: true,
	sidThisOrganization: true, sidLocalAccount: true, sidUsers: true, sidGuests: true,
	sidRemoteDesktopUsers: true, sidRemoteMgmtUsers: true,
}

// winSIDNames are display names for well-known SIDs (English, locale independent).
var winSIDNames = map[string]string{
	sidEveryone: "Everyone", sidLocal: "LOCAL", sidConsoleLogon: "CONSOLE LOGON", sidCreatorOwner: "CREATOR OWNER",
	sidNetwork: "NETWORK", sidBatch: "BATCH", sidInteractive: "INTERACTIVE", sidService: "SERVICE",
	sidAnonymous: "ANONYMOUS LOGON", sidAuthenticatedUsers: "Authenticated Users",
	sidRemoteInteractive: "REMOTE INTERACTIVE LOGON", sidThisOrganization: "This Organization",
	sidLocalSystem: "SYSTEM", sidLocalService: "LOCAL SERVICE", sidNetworkService: "NETWORK SERVICE",
	sidLocalAccount: "Local account", sidAdministrators: "Administrators", sidUsers: "Users",
	sidGuests: "Guests", sidRemoteDesktopUsers: "Remote Desktop Users",
	sidRemoteMgmtUsers: "Remote Management Users", sidTrustedInstaller: "TrustedInstaller",
}

type winACE struct {
	deny bool
	sid  string
	mask uint32
}

type winACL struct {
	path  string
	kind  string // file, dir, missing
	state string // ok, denied, error, unavailable
	owner string
	aces  []winACE
}

// known reports whether the ACL was read.
func (a *winACL) known() bool {
	return a != nil && a.state == "ok" && a.kind != "missing"
}

// isWindowsSID accepts S-1-<authority>-<sub>... with at most 15 sub-authorities.
func isWindowsSID(s string) bool {
	if !strings.HasPrefix(s, "S-1-") || len(s) > 184 {
		return false
	}
	parts := strings.Split(s[4:], "-")
	if len(parts) < 1 || len(parts) > 16 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 12 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func normalizeSID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if isWindowsSID(s) {
		return s
	}
	return ""
}

// parseWinACEs parses "A,<sid>,<hex mask>;D,<sid>,<hex mask>" in DACL order. Malformed
// entries are dropped; at most 64 entries are kept.
func parseWinACEs(s string) []winACE {
	var out []winACE
	for _, item := range strings.Split(s, ";") {
		parts := strings.Split(strings.TrimSpace(item), ",")
		if len(parts) != 3 {
			continue
		}
		var deny bool
		switch parts[0] {
		case "A":
		case "D":
			deny = true
		default:
			continue
		}
		sid := normalizeSID(parts[1])
		mask, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 16, 32)
		if sid == "" || err != nil {
			continue
		}
		out = append(out, winACE{deny: deny, sid: sid, mask: expandGenericRights(uint32(mask))})
		if len(out) >= 64 {
			break
		}
	}
	return out
}

// expandGenericRights maps GENERIC_* bits to the file-specific rights they grant.
func expandGenericRights(m uint32) uint32 {
	if m&winGenericRead != 0 {
		m |= winFileGenericRead
	}
	if m&winGenericWrite != 0 {
		m |= winFileGenericWrite
	}
	if m&winGenericExecute != 0 {
		m |= winFileGenericExec
	}
	if m&winGenericAll != 0 {
		m |= winFileAllAccess
	}
	return m
}

// grantedBits returns which of the wanted bits the DACL grants to a principal holding sids,
// walking entries in order: a deny entry removes bits not yet granted.
func (a *winACL) grantedBits(sids map[string]bool, want uint32) uint32 {
	var granted, denied uint32
	for _, e := range a.aces {
		if !sids[e.sid] {
			continue
		}
		bits := e.mask & want &^ granted &^ denied
		if e.deny {
			denied |= bits
		} else {
			granted |= bits
		}
	}
	return granted
}

// aceSIDs returns the distinct SIDs of allow entries, in order.
func (a *winACL) aceSIDs() []string {
	seen := make(map[string]bool)
	var out []string
	for _, e := range a.aces {
		if e.deny || seen[e.sid] {
			continue
		}
		seen[e.sid] = true
		out = append(out, e.sid)
	}
	return out
}

// permDigit returns the octal permission digit (r=4, w=2) a principal holds.
func (a *winACL) permDigit(sids map[string]bool) uint32 {
	g := a.grantedBits(sids, winFileReadData|winFileWriteData)
	var d uint32
	if g&winFileReadData != 0 {
		d |= 4
	}
	if g&winFileWriteData != 0 {
		d |= 2
	}
	return d
}

// winGenericUserSet returns the generic user groups as a principal set.
func winGenericUserSet() map[string]bool {
	m := make(map[string]bool, len(winGenericUserSIDs))
	for s := range winGenericUserSIDs {
		m[s] = true
	}
	return m
}

// winUserSet returns the principal set of a local user: its SID plus the generic groups
// and its known local group memberships.
func winUserSet(userSID string, groups []string) map[string]bool {
	m := winGenericUserSet()
	if userSID != "" {
		m[userSID] = true
	}
	for _, g := range groups {
		if g != "" {
			m[g] = true
		}
	}
	return m
}

// localRID returns the relative identifier of a SID issued by the machine domain, or -1.
func localRID(sid, machineSID string) int {
	if machineSID == "" || !strings.HasPrefix(sid, machineSID+"-") {
		return -1
	}
	n, err := strconv.Atoi(sid[len(machineSID)+1:])
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// isDomainGenericGroupSID reports the generic groups with RIDs 513-515 (Domain Users,
// Domain Guests, Domain Computers, and the machine's own "None" group).
func isDomainGenericGroupSID(sid string) bool {
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return false
	}
	return strings.HasSuffix(sid, "-513") || strings.HasSuffix(sid, "-514") || strings.HasSuffix(sid, "-515")
}
