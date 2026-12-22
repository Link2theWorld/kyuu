package collectors

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// IsExternalViewEnabled reports whether any optional external reachability verification mode
// was explicitly enabled in ExternalViewConfig. Defaults strictly to false (ExternalViewNone).
func IsExternalViewEnabled(cfg core.ExternalViewConfig) bool {
	return cfg.ShodanEnabled() || cfg.ExternalProbeEnabled()
}

// CanonicalEcosystem maps OS ID and version ID from /etc/os-release to an OSV ecosystem string.
func CanonicalEcosystem(osID, osVersion string) string {
	id := strings.ToLower(strings.TrimSpace(osID))
	ver := strings.TrimSpace(osVersion)
	switch id {
	case "debian":
		major := strings.SplitN(ver, ".", 2)[0]
		if major != "" && major != "unknown" {
			return "Debian:" + major
		}
		return "Debian"
	case "ubuntu":
		if ver != "" && ver != "unknown" {
			// Keep major.minor (e.g. 24.04) if point release like 24.04.1 is passed.
			parts := strings.Split(ver, ".")
			if len(parts) >= 2 {
				return "Ubuntu:" + parts[0] + "." + parts[1]
			}
			return "Ubuntu:" + ver
		}
		return "Ubuntu"
	case "alpine":
		if ver != "" && ver != "unknown" {
			parts := strings.Split(ver, ".")
			if len(parts) >= 2 {
				return "Alpine:v" + parts[0] + "." + parts[1]
			}
			return "Alpine:v" + ver
		}
		return "Alpine"
	case "rocky":
		major := strings.SplitN(ver, ".", 2)[0]
		if major != "" && major != "unknown" {
			return "Rocky Linux:" + major
		}
		return "Rocky Linux"
	case "rhel", "centos", "almalinux":
		major := strings.SplitN(ver, ".", 2)[0]
		title := strings.ToUpper(id[:1]) + id[1:]
		if id == "rhel" {
			title = "Red Hat"
		}
		if major != "" && major != "unknown" {
			return title + ":" + major
		}
		return title
	default:
		if id == "" || id == "unknown" {
			return ""
		}
		if ver != "" && ver != "unknown" {
			return id + ":" + ver
		}
		return id
	}
}

// OSRelease holds parsed /etc/os-release metadata.
type OSRelease struct {
	ID         string
	VersionID  string
	Codename   string
	PrettyName string
	Ecosystem  string
}

// ParseOSRelease parses key=value lines from /etc/os-release.
func ParseOSRelease(content string) OSRelease {
	var out OSRelease
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			out.ID = v
		case "VERSION_ID":
			out.VersionID = v
		case "VERSION_CODENAME":
			out.Codename = v
		case "PRETTY_NAME":
			out.PrettyName = v
		}
	}
	out.Ecosystem = CanonicalEcosystem(out.ID, out.VersionID)
	return out
}

// PasswdEntry represents a parsed user record from /etc/passwd.
type PasswdEntry struct {
	Username string
	UID      int
	GID      int
	Home     string
	Shell    string
}

// IsInteractiveShell reports whether shell allows interactive command login.
func IsInteractiveShell(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return false
	}
	base := filepath.Base(s)
	switch base {
	case "nologin", "false", "sync", "halt", "shutdown", "true":
		return false
	}
	if strings.Contains(s, "nologin") || strings.HasSuffix(s, "/false") {
		return false
	}
	return true
}

// ParsePasswd parses /etc/passwd lines into PasswdEntry records.
func ParsePasswd(content string) []PasswdEntry {
	var entries []PasswdEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		entries = append(entries, PasswdEntry{
			Username: parts[0],
			UID:      uid,
			GID:      gid,
			Home:     parts[5],
			Shell:    parts[6],
		})
	}
	return entries
}

// GroupInfo holds parsed /etc/group mappings.
type GroupInfo struct {
	GIDToName   map[int]string
	UserToGroup map[string][]string
}

// ParseGroups parses /etc/group lines into GID lookup and supplementary group memberships.
func ParseGroups(content string) GroupInfo {
	info := GroupInfo{
		GIDToName:   make(map[int]string),
		UserToGroup: make(map[string][]string),
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gname := strings.TrimSpace(parts[0])
		gid, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if err == nil && gname != "" {
			info.GIDToName[gid] = gname
		}
		if parts[3] != "" {
			for _, member := range strings.Split(parts[3], ",") {
				m := strings.TrimSpace(member)
				if m != "" {
					info.UserToGroup[m] = appendUniqueString(info.UserToGroup[m], gname)
				}
			}
		}
	}
	return info
}

// ResolveUserGroups combines primary GID group and supplementary /etc/group memberships.
func ResolveUserGroups(user PasswdEntry, groups GroupInfo) []string {
	var out []string
	if primary, ok := groups.GIDToName[user.GID]; ok && primary != "" {
		out = appendUniqueString(out, primary)
	}
	for _, g := range groups.UserToGroup[user.Username] {
		out = appendUniqueString(out, g)
	}
	if len(out) == 0 && user.Username != "" {
		out = []string{user.Username}
	}
	return out
}

// SudoerEntry represents a parsed sudoers rule.
type SudoerEntry struct {
	File      string
	Principal string
	NoPasswd  bool
	Commands  []string
}

// ParseSudoersSection parses multi-file sudoers output with [/etc/sudoers...] section markers.
func ParseSudoersSection(content, defaultFile string) []SudoerEntry {
	curFile := defaultFile
	if curFile == "" {
		curFile = "/etc/sudoers"
	}
	var out []SudoerEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curFile = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if strings.HasPrefix(line, "Defaults") ||
			strings.HasPrefix(line, "User_Alias") ||
			strings.HasPrefix(line, "Runas_Alias") ||
			strings.HasPrefix(line, "Host_Alias") ||
			strings.HasPrefix(line, "Cmnd_Alias") ||
			strings.HasPrefix(line, "@include") {
			continue
		}
		entry, ok := parseSudoerRuleLine(curFile, line)
		if ok {
			out = append(out, entry)
		}
	}
	return out
}

func parseSudoerRuleLine(file, line string) (SudoerEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return SudoerEntry{}, false
	}
	principal := fields[0]
	rest := strings.TrimSpace(line[len(principal):])
	eqIdx := strings.Index(rest, "=")
	if eqIdx < 0 {
		return SudoerEntry{}, false
	}
	rhs := strings.TrimSpace(rest[eqIdx+1:])
	// Strip optional (runas) prefix
	if strings.HasPrefix(rhs, "(") {
		if closeIdx := strings.Index(rhs, ")"); closeIdx >= 0 {
			rhs = strings.TrimSpace(rhs[closeIdx+1:])
		}
	}
	nopasswd := false
	for {
		upper := strings.ToUpper(rhs)
		if strings.HasPrefix(upper, "NOPASSWD:") {
			nopasswd = true
			rhs = strings.TrimSpace(rhs[len("NOPASSWD:"):])
		} else if strings.HasPrefix(upper, "PASSWD:") {
			nopasswd = false
			rhs = strings.TrimSpace(rhs[len("PASSWD:"):])
		} else if strings.HasPrefix(upper, "SETENV:") {
			rhs = strings.TrimSpace(rhs[len("SETENV:"):])
		} else if strings.HasPrefix(upper, "NOEXEC:") {
			rhs = strings.TrimSpace(rhs[len("NOEXEC:"):])
		} else {
			break
		}
	}
	if rhs == "" {
		return SudoerEntry{}, false
	}
	var cmds []string
	for _, c := range strings.Split(rhs, ",") {
		tc := strings.TrimSpace(c)
		if tc != "" {
			cmds = append(cmds, tc)
		}
	}
	return SudoerEntry{
		File:      file,
		Principal: principal,
		NoPasswd:  nopasswd,
		Commands:  cmds,
	}, true
}

// UserHasNoPasswdSudo checks whether username or any of their groups has a NOPASSWD sudoer entry.
func UserHasNoPasswdSudo(username string, userGroups []string, sudoers []SudoerEntry) bool {
	groupSet := make(map[string]bool, len(userGroups))
	for _, g := range userGroups {
		groupSet[g] = true
	}
	for _, s := range sudoers {
		if !s.NoPasswd {
			continue
		}
		if s.Principal == username || s.Principal == "ALL" {
			return true
		}
		if strings.HasPrefix(s.Principal, "%") {
			g := strings.TrimPrefix(s.Principal, "%")
			if groupSet[g] {
				return true
			}
		}
	}
	return false
}

// AuthorizedKeyEntry represents a parsed SSH authorized_keys entry.
type AuthorizedKeyEntry struct {
	Username      string
	Path          string
	KeyType       string
	PublicKey     string
	Fingerprint   string
	Comment       string
	ForcedCommand string
}

var knownSSHKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ssh-dss":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// ParseAuthorizedKeysSection parses collector_output.txt authorized_keys blocks with [user=... path=...] headers.
func ParseAuthorizedKeysSection(content string) []AuthorizedKeyEntry {
	var curUser, curPath string
	var out []AuthorizedKeyEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inner := line[1 : len(line)-1]
			curUser, curPath = "", ""
			for _, tok := range strings.Fields(inner) {
				k, v, ok := strings.Cut(tok, "=")
				if !ok {
					continue
				}
				switch k {
				case "user":
					curUser = v
				case "path":
					curPath = v
				}
			}
			continue
		}
		if entry, ok := ParseAuthorizedKeyLine(curUser, curPath, line); ok {
			out = append(out, entry)
		}
	}
	return out
}

// ParseAuthorizedKeysFile parses a single user's authorized_keys file.
func ParseAuthorizedKeysFile(username, displayPath, content string) []AuthorizedKeyEntry {
	var out []AuthorizedKeyEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if entry, ok := ParseAuthorizedKeyLine(username, displayPath, line); ok {
			out = append(out, entry)
		}
	}
	return out
}

// ParseAuthorizedKeyLine parses a single OpenSSH authorized_keys line (including leading command="..." options).
func ParseAuthorizedKeyLine(username, displayPath, line string) (AuthorizedKeyEntry, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return AuthorizedKeyEntry{}, false
	}

	tokens := splitAuthorizedKeyTokens(trimmed)
	if len(tokens) < 2 {
		return AuthorizedKeyEntry{}, false
	}

	keyIdx := -1
	for i, tok := range tokens {
		if knownSSHKeyTypes[tok] || strings.HasPrefix(tok, "ssh-") || strings.HasPrefix(tok, "ecdsa-") || strings.HasPrefix(tok, "sk-") {
			if i+1 < len(tokens) {
				keyIdx = i
				break
			}
		}
	}
	if keyIdx < 0 || keyIdx+1 >= len(tokens) {
		return AuthorizedKeyEntry{}, false
	}

	var forcedCmd string
	if keyIdx > 0 {
		optsRaw := strings.Join(tokens[:keyIdx], " ")
		forcedCmd = extractForcedCommandOption(optsRaw)
	}

	keyType := tokens[keyIdx]
	keyBlob := tokens[keyIdx+1]
	comment := ""
	if keyIdx+2 < len(tokens) {
		comment = strings.Join(tokens[keyIdx+2:], " ")
	}

	pubKeyLine := keyType + " " + keyBlob
	if comment != "" {
		pubKeyLine += " " + comment
	}

	fp := ComputeSSHKeyFingerprint(keyType, keyBlob, pubKeyLine)

	return AuthorizedKeyEntry{
		Username:      username,
		Path:          displayPath,
		KeyType:       keyType,
		PublicKey:     pubKeyLine,
		Fingerprint:   fp,
		Comment:       comment,
		ForcedCommand: forcedCmd,
	}, true
}

// ComputeSSHKeyFingerprint computes the OpenSSH SHA256:... fingerprint for a public key.
func ComputeSSHKeyFingerprint(keyType, keyBlob, fullLine string) string {
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(fullLine)); err == nil && pub != nil {
		return ssh.FingerprintSHA256(pub)
	}
	if raw, err := base64.StdEncoding.DecodeString(keyBlob); err == nil && len(raw) > 0 {
		sum := sha256.Sum256(raw)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(keyType + " " + keyBlob)))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func splitAuthorizedKeyTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			cur.WriteByte(ch)
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func extractForcedCommandOption(opts string) string {
	inQuote := false
	escaped := false
	start := 0
	var parts []string
	for i := 0; i < len(opts); i++ {
		ch := opts[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if ch == ',' && !inQuote {
			parts = append(parts, opts[start:i])
			start = i + 1
		}
	}
	parts = append(parts, opts[start:])
	for _, p := range parts {
		tp := strings.TrimSpace(p)
		if len(tp) >= 8 && strings.EqualFold(tp[:8], "command=") {
			val := strings.TrimSpace(tp[8:])
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = strings.ReplaceAll(val[1:len(val)-1], `\"`, `"`)
			}
			return val
		}
	}
	return ""
}

// LastlogSummary holds parsed user login timestamps and observed login history window.
type LastlogSummary struct {
	EarliestObservedAt string
	HistoryDays        int
	HasHistoryDays     bool
	LastLoginByUser    map[string]time.Time
}

var lastlogLayouts = []string{
	time.RFC3339,
	"Mon Jan _2 15:04:05 -0700 2006",
	"Mon Jan _2 15:04:05 MST 2006",
	"Mon Jan 2 15:04:05 2006",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05",
}

// ParseLastlog parses either collector_output.txt compact lastlog lines or Linux `lastlog` command output.
func ParseLastlog(content string, refTime time.Time) LastlogSummary {
	out := LastlogSummary{
		LastLoginByUser: make(map[string]time.Time),
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Username") {
			continue
		}
		if strings.HasPrefix(line, "history_earliest=") || strings.HasPrefix(line, "auth_log_earliest=") {
			_, val, _ := strings.Cut(line, "=")
			val = strings.TrimSpace(val)
			if val != "" {
				out.EarliestObservedAt = val
				if ts, ok := parseFlexibleTimestamp(val); ok && !refTime.IsZero() && !out.HasHistoryDays {
					days := int(refTime.Sub(ts).Hours() / 24)
					if days < 0 {
						days = 0
					}
					out.HistoryDays = days
					out.HasHistoryDays = true
				}
			}
			continue
		}
		if strings.HasPrefix(line, "history_days=") {
			_, val, _ := strings.Cut(line, "=")
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
				out.HistoryDays = n
				out.HasHistoryDays = true
			}
			continue
		}
		if strings.Contains(line, "**Never logged in**") {
			continue
		}

		// Tab-separated compact format: user \t port \t from \t timestamp/NEVER
		if strings.Contains(line, "\t") {
			parts := strings.Split(line, "\t")
			if len(parts) >= 4 {
				uname := strings.TrimSpace(parts[0])
				tsRaw := strings.TrimSpace(parts[3])
				if tsRaw == "" || strings.EqualFold(tsRaw, "NEVER") {
					continue
				}
				if ts, ok := parseFlexibleTimestamp(tsRaw); ok && uname != "" {
					out.LastLoginByUser[uname] = ts.UTC()
				}
			}
			continue
		}

		// Standard Linux lastlog table line: alice pts/0 198.51.100.42 Tue Dec  8 08:10:00 +0000 2026
		fields := strings.Fields(line)
		if len(fields) >= 6 {
			uname := fields[0]
			for startIdx := 1; startIdx <= 3 && startIdx < len(fields); startIdx++ {
				candidate := strings.Join(fields[startIdx:], " ")
				if ts, ok := parseFlexibleTimestamp(candidate); ok {
					out.LastLoginByUser[uname] = ts.UTC()
					break
				}
			}
		}
	}
	return out
}

// ParseAuthLogEarliest extracts the earliest RFC3339 timestamp from auth.log lines.
func ParseAuthLogEarliest(content string) string {
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		first := strings.Fields(line)[0]
		if _, ok := parseFlexibleTimestamp(first); ok {
			return first
		}
	}
	return ""
}

func parseFlexibleTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range lastlogLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// PackageEntry represents an installed OS package from dpkg, apk, or rpm.
type PackageEntry struct {
	Name          string
	Source        string
	Version       string
	Ecosystem     string
	Manager       string
	Running       bool
	ListeningPort int
}

// ParseDpkgStatus parses /var/lib/dpkg/status for installed packages.
func ParseDpkgStatus(content, ecosystem string) []PackageEntry {
	var out []PackageEntry
	var pkg, ver, src string
	installed := false

	flush := func() {
		if installed && pkg != "" && ver != "" {
			if src == "" {
				src = pkg
			}
			out = append(out, PackageEntry{
				Name:      pkg,
				Source:    src,
				Version:   ver,
				Ecosystem: ecosystem,
				Manager:   "dpkg",
			})
		}
		pkg, ver, src = "", "", ""
		installed = false
	}

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			pkg = v
		case "Status":
			fields := strings.Fields(v)
			installed = len(fields) > 0 && fields[len(fields)-1] == "installed"
		case "Source":
			if v != "" {
				src = strings.Fields(v)[0]
			}
		case "Version":
			ver = v
		}
	}
	flush()
	return out
}

// ParseApkInstalled parses /lib/apk/db/installed for Alpine packages.
func ParseApkInstalled(content, ecosystem string) []PackageEntry {
	var out []PackageEntry
	var pkg, ver, src string

	flush := func() {
		if pkg != "" && ver != "" {
			if src == "" {
				src = pkg
			}
			out = append(out, PackageEntry{
				Name:      pkg,
				Source:    src,
				Version:   ver,
				Ecosystem: ecosystem,
				Manager:   "apk",
			})
		}
		pkg, ver, src = "", "", ""
	}

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush()
			continue
		}
		if len(line) >= 2 && line[1] == ':' {
			val := strings.TrimSpace(line[2:])
			switch line[0] {
			case 'P':
				pkg = val
			case 'V':
				ver = val
			case 'o':
				src = val
			}
		}
	}
	flush()
	return out
}

// ParsePackagesSection parses ===KYUU_SECTION:packages=== output from kyuu-readonly-collect.sh.
func ParsePackagesSection(content, fallbackEcosystem string) []PackageEntry {
	manager := "dpkg"
	ecosystem := fallbackEcosystem
	var osID, osVer string
	var out []PackageEntry

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "manager=") {
			for _, tok := range strings.Fields(line) {
				k, v, ok := strings.Cut(tok, "=")
				if !ok {
					continue
				}
				switch k {
				case "manager":
					manager = v
				case "ecosystem":
					ecosystem = v
				case "os_id":
					osID = v
				case "os_version":
					osVer = v
				}
			}
			if ecosystem == "" && osID != "" {
				ecosystem = CanonicalEcosystem(osID, osVer)
			}
			continue
		}

		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ver := strings.TrimSpace(parts[1])
		if manager == "rpm" {
			ver = strings.TrimPrefix(ver, "0:")
			ver = strings.TrimPrefix(ver, "(none):")
		}
		src := name
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			src = strings.Fields(strings.TrimSpace(parts[3]))[0]
		}
		if name != "" && ver != "" {
			out = append(out, PackageEntry{
				Name:      name,
				Source:    src,
				Version:   ver,
				Ecosystem: ecosystem,
				Manager:   manager,
			})
		}
	}
	return out
}

// SocketEntry represents a parsed listening TCP/UDP socket.
type SocketEntry struct {
	Proto            string
	BindAddress      string
	Interface        string
	Port             int
	Process          string
	Service          string
	Package          string
	Version          string
	AuthEnabled      bool
	HasAuthInfo      bool
	Tunnel           string
	FirewallAllowed  bool
	ExternalVerified bool
}

// ParseListeningSockets parses `ss -tulnp`, `netstat -tulnp`, or `netstat -an` table output, or
// kyuu-readonly-collect.sh TSV lines.
func ParseListeningSockets(content string) []SocketEntry {
	out, _ := parseListeningSockets(content)
	return out
}

// parseListeningSockets also reports whether content shows the sockets of the host: it has a socket,
// or a table without one in which every TCP and UDP row was understood.
func parseListeningSockets(content string) (out []SocketEntry, collected bool) {
	seen := make(map[string]bool)
	table, unread := false, false

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Netid") || strings.HasPrefix(line, "Proto") {
			table = true
			continue
		}

		var entry SocketEntry
		var ok bool
		fields := strings.Fields(line)
		switch {
		case strings.Contains(line, "\t"):
			entry, ok = parseCompactSocketLine(line)
		case len(fields) >= 5 && isDecimal(fields[1]) && isDecimal(fields[2]):
			entry, ok = parseNetstatSocketLine(fields)
		default:
			entry, ok = parseSSSocketLine(line)
		}
		if !ok {
			proto := strings.ToLower(fields[0])
			unread = unread || strings.HasPrefix(proto, "tcp") || strings.HasPrefix(proto, "udp")
			continue
		}
		table = true
		if entry.Port <= 0 {
			continue
		}
		key := fmt.Sprintf("%s:%s:%d:%s", entry.Proto, entry.BindAddress, entry.Port, entry.Process)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, entry)
	}
	return out, len(out) > 0 || table && !unread
}

// The socket line parsers return an entry without a port for a socket that is not listening.

func parseCompactSocketLine(line string) (SocketEntry, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 3 {
		return SocketEntry{}, false
	}
	proto := strings.ToLower(strings.TrimSpace(parts[0]))
	state := strings.ToUpper(strings.TrimSpace(parts[1]))
	if proto == "tcp" && state != "LISTEN" {
		return SocketEntry{}, true
	}
	host, iface, port, ok := splitBindAddrPort(strings.TrimSpace(parts[2]))
	if !ok {
		return SocketEntry{}, false
	}
	proc := ""
	if len(parts) >= 4 {
		proc = strings.TrimSpace(parts[3])
	}
	entry := SocketEntry{
		Proto:       proto,
		BindAddress: host,
		Interface:   iface,
		Port:        port,
		Process:     proc,
	}
	for i := 4; i < len(parts); i++ {
		for _, tok := range strings.Fields(parts[i]) {
			k, v, hasEq := strings.Cut(tok, "=")
			if !hasEq {
				continue
			}
			switch k {
			case "service":
				entry.Service = v
			case "package":
				entry.Package = v
			case "version":
				entry.Version = v
			case "iface", "interface":
				entry.Interface = v
			case "tunnel":
				entry.Tunnel = normalizeTunnelKind(v)
			case "auth":
				entry.HasAuthInfo = true
				entry.AuthEnabled = !(v == "none" || v == "no" || v == "false" || v == "off" || v == "0")
			}
		}
	}
	inferSocketServiceAndTunnel(&entry)
	return entry, true
}

func parseSSSocketLine(line string) (SocketEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return SocketEntry{}, false
	}
	proto := strings.ToLower(fields[0])
	if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
		return SocketEntry{}, false
	}
	baseProto := "tcp"
	if strings.HasPrefix(proto, "udp") {
		baseProto = "udp"
	}
	state := strings.ToUpper(fields[1])
	if baseProto == "tcp" && state != "LISTEN" {
		return SocketEntry{}, true
	}
	localField := fields[4]
	host, iface, port, ok := splitBindAddrPort(localField)
	if !ok {
		return SocketEntry{}, false
	}
	rest := ""
	if len(fields) > 5 {
		rest = strings.Join(fields[5:], " ")
	}
	proc, cmdHint := extractSSProcess(rest)
	entry := SocketEntry{
		Proto:       baseProto,
		BindAddress: host,
		Interface:   iface,
		Port:        port,
		Process:     proc,
	}
	if strings.Contains(strings.ToLower(cmdHint), "jenkins") {
		entry.Service = "jenkins"
	}
	inferSocketServiceAndTunnel(&entry)
	return entry, true
}

// parseNetstatSocketLine parses a net-tools or busybox row: Proto, Recv-Q, Send-Q, Local Address,
// Foreign Address, State (empty for an unconnected UDP socket), PID/Program name (with -p).
func parseNetstatSocketLine(fields []string) (SocketEntry, bool) {
	var baseProto string
	switch proto := strings.ToLower(fields[0]); {
	case strings.HasPrefix(proto, "tcp"):
		baseProto = "tcp"
	case strings.HasPrefix(proto, "udp"):
		baseProto = "udp"
	default:
		return SocketEntry{}, false
	}
	rest := fields[5:]
	state := ""
	if len(rest) > 0 && rest[0] != "-" && !strings.Contains(rest[0], "/") {
		state = strings.ToUpper(rest[0])
		rest = rest[1:]
	}
	if baseProto == "tcp" && state != "LISTEN" || baseProto == "udp" && state != "" {
		return SocketEntry{}, true
	}
	host, iface, port, ok := splitBindAddrPort(fields[3])
	if !ok {
		return SocketEntry{}, false
	}
	entry := SocketEntry{
		Proto:       baseProto,
		BindAddress: host,
		Interface:   iface,
		Port:        port,
	}
	if len(rest) > 0 {
		// A process that sets its own title shows as "812/postgres: master".
		_, prog, _ := strings.Cut(rest[0], "/")
		entry.Process = strings.TrimSuffix(prog, ":")
	}
	inferSocketServiceAndTunnel(&entry)
	return entry, true
}

func isDecimal(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

func extractSSProcess(s string) (proc, cmd string) {
	idx := strings.Index(s, `users:(("`)
	if idx >= 0 {
		sub := s[idx+len(`users:(("`):]
		if end := strings.Index(sub, `"`); end >= 0 {
			proc = sub[:end]
		}
	}
	if cmdIdx := strings.Index(s, `cmd="`); cmdIdx >= 0 {
		sub := s[cmdIdx+len(`cmd="`):]
		if end := strings.Index(sub, `"`); end >= 0 {
			cmd = sub[:end]
		}
	}
	return proc, cmd
}

func splitBindAddrPort(addrPort string) (host, iface string, port int, ok bool) {
	s := strings.TrimSpace(addrPort)
	if s == "" {
		return "", "", 0, false
	}
	lastColon := strings.LastIndex(s, ":")
	if lastColon < 0 {
		return "", "", 0, false
	}
	hostPart := s[:lastColon]
	portPart := s[lastColon+1:]
	p, err := strconv.Atoi(portPart)
	if err != nil || p <= 0 {
		return "", "", 0, false
	}
	hostPart = strings.TrimPrefix(hostPart, "[")
	hostPart = strings.TrimSuffix(hostPart, "]")
	if pct := strings.Index(hostPart, "%"); pct >= 0 {
		iface = hostPart[pct+1:]
		hostPart = hostPart[:pct]
	}
	if hostPart == "*" || hostPart == "" {
		hostPart = "0.0.0.0"
	}
	return hostPart, iface, p, true
}

func normalizeTunnelKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tailscale", "tailscaled", "tailscale0":
		return "tailscale"
	case "wireguard", "wg", "wg0":
		return "wireguard"
	case "cloudflare_tunnel", "cloudflared", "cloudflare":
		return "cloudflare_tunnel"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func inferSocketServiceAndTunnel(s *SocketEntry) {
	if s.Service == "" {
		switch s.Process {
		case "sshd":
			s.Service = "ssh"
		case "redis-server":
			s.Service = "redis"
		case "grafana-server":
			s.Service = "grafana"
		case "postgres":
			s.Service = "postgresql"
		case "nginx":
			s.Service = "nginx"
		case "caddy":
			s.Service = "caddy"
		case "traefik":
			s.Service = "traefik"
		case "coolify":
			s.Service = "coolify-panel"
		default:
			if svc, ok := core.AIServiceForProcess(s.Process, s.Port); ok {
				s.Service = svc.Slug
			}
		}
	}
	if s.Tunnel == "" {
		if strings.HasPrefix(s.Interface, "tailscale") || IsTailscaleIP(s.BindAddress) {
			s.Tunnel = "tailscale"
			if s.Interface == "" {
				s.Interface = "tailscale0"
			}
		} else if strings.HasPrefix(s.Interface, "wg") {
			s.Tunnel = "wireguard"
		}
	}
}

// IsTailscaleIP reports whether ipStr falls inside Tailscale's CGNAT range 100.64.0.0/10 or fd7a:115c:a1e0::/48.
func IsTailscaleIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 100 && (ip4[1]&0xc0) == 64
	}
	return strings.HasPrefix(strings.ToLower(ipStr), "fd7a:115c:a1e0:")
}

// IsLoopbackBind reports whether addr is loopback (127.0.0.0/8, ::1, localhost).
func IsLoopbackBind(addr string) bool {
	trimmed := strings.TrimSpace(strings.Trim(addr, "[]"))
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

// IsWildcardBind reports whether addr binds all interfaces (0.0.0.0, ::, *).
func IsWildcardBind(addr string) bool {
	trimmed := strings.TrimSpace(strings.Trim(addr, "[]"))
	return trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "*" || trimmed == "0:0:0:0:0:0:0:0"
}

// FirewallRule represents a parsed inbound firewall rule from UFW or iptables.
type FirewallRule struct {
	Port      int // 0 means any port
	Proto     string
	Interface string // empty means any interface
	Allow     bool
}

// FirewallPolicy represents the parsed inbound host firewall policy.
type FirewallPolicy struct {
	Known          bool
	Active         bool
	DefaultAllowIn bool
	InboundRules   []FirewallRule
}

// ParseFirewall parses UFW status output, compact collector firewall lines, or iptables -S output.
func ParseFirewall(content string) FirewallPolicy {
	var pol FirewallPolicy
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "To ") || strings.HasPrefix(line, "--") {
			continue
		}
		lower := strings.ToLower(line)
		// Compact header: backend=ufw status=active default_incoming=deny default_outgoing=allow
		if strings.HasPrefix(lower, "backend=") {
			pol.Known = true
			pol.Active = strings.Contains(lower, "status=active")
			pol.DefaultAllowIn = strings.Contains(lower, "default_incoming=allow")
			continue
		}
		if strings.HasPrefix(lower, "status:") {
			pol.Known = true
			pol.Active = strings.Contains(lower, "active") && !strings.Contains(lower, "inactive")
			continue
		}
		if strings.HasPrefix(lower, "default:") {
			pol.Known = true
			pol.DefaultAllowIn = strings.Contains(lower, "allow (incoming)")
			continue
		}
		// iptables -S lines
		if strings.HasPrefix(line, "-P INPUT ") {
			pol.Known = true
			pol.Active = true
			pol.DefaultAllowIn = strings.Contains(strings.ToUpper(line), "ACCEPT")
			continue
		}
		if strings.HasPrefix(line, "-A INPUT ") {
			pol.Known = true
			pol.Active = true
			if r, ok := parseIptablesInputRule(line); ok {
				pol.InboundRules = append(pol.InboundRules, r)
			}
			continue
		}
		// UFW rule lines: "22/tcp ALLOW IN Anywhere" or "Anywhere on tailscale0 ALLOW IN Anywhere"
		if strings.Contains(line, "ALLOW") || strings.Contains(line, "DENY") || strings.Contains(line, "REJECT") {
			if r, ok := parseUFWRuleLine(line); ok {
				pol.InboundRules = append(pol.InboundRules, r)
			}
		}
	}
	return pol
}

func parseUFWRuleLine(line string) (FirewallRule, bool) {
	upper := strings.ToUpper(line)
	allow := strings.Contains(upper, "ALLOW")
	var actionIdx int
	for _, kw := range []string{"ALLOW", "DENY", "REJECT"} {
		if idx := strings.Index(upper, kw); idx >= 0 {
			actionIdx = idx
			break
		}
	}
	if actionIdx <= 0 {
		return FirewallRule{}, false
	}
	lhs := strings.TrimSpace(line[:actionIdx])
	var iface string
	if onIdx := strings.Index(strings.ToLower(lhs), " on "); onIdx >= 0 {
		iface = strings.Fields(strings.TrimSpace(lhs[onIdx+4:]))[0]
		lhs = strings.TrimSpace(lhs[:onIdx])
	}
	if strings.EqualFold(lhs, "Anywhere") || strings.EqualFold(lhs, "Anywhere (v6)") {
		return FirewallRule{Port: 0, Interface: iface, Allow: allow}, true
	}
	portPart, protoPart, hasProto := strings.Cut(lhs, "/")
	portPart = strings.Fields(portPart)[0]
	p, err := strconv.Atoi(portPart)
	if err != nil || p <= 0 {
		return FirewallRule{}, false
	}
	proto := ""
	if hasProto {
		proto = strings.ToLower(strings.Fields(protoPart)[0])
	}
	return FirewallRule{
		Port:      p,
		Proto:     proto,
		Interface: iface,
		Allow:     allow,
	}, true
}

func parseIptablesInputRule(line string) (FirewallRule, bool) {
	fields := strings.Fields(line)
	var r FirewallRule
	hasAction := false
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "-p":
			if i+1 < len(fields) {
				r.Proto = strings.ToLower(fields[i+1])
				i++
			}
		case "--dport":
			if i+1 < len(fields) {
				if p, err := strconv.Atoi(fields[i+1]); err == nil {
					r.Port = p
				}
				i++
			}
		case "-i":
			if i+1 < len(fields) {
				r.Interface = fields[i+1]
				i++
			}
		case "-j":
			if i+1 < len(fields) {
				target := strings.ToUpper(fields[i+1])
				if target == "ACCEPT" {
					r.Allow = true
					hasAction = true
				} else if target == "DROP" || target == "REJECT" {
					r.Allow = false
					hasAction = true
				}
				i++
			}
		}
	}
	return r, hasAction
}

// AllowsPublicPort reports whether the parsed firewall policy permits public internet ingress to port/proto.
func (p FirewallPolicy) AllowsPublicPort(port int, proto, bindAddr, iface string) bool {
	if IsLoopbackBind(bindAddr) || IsTailscaleIP(bindAddr) || strings.HasPrefix(iface, "tailscale") || strings.HasPrefix(iface, "wg") {
		return false
	}
	if !p.Known || !p.Active {
		return true
	}
	for _, r := range p.InboundRules {
		// Rules restricted to a tunnel/loopback interface do NOT open public internet ingress.
		if r.Interface != "" && (r.Interface == "lo" || strings.HasPrefix(r.Interface, "tailscale") || strings.HasPrefix(r.Interface, "wg") || strings.HasPrefix(r.Interface, "docker")) {
			continue
		}
		if r.Port != 0 && r.Port != port {
			continue
		}
		if r.Proto != "" && proto != "" && !strings.EqualFold(r.Proto, proto) {
			continue
		}
		return r.Allow
	}
	return p.DefaultAllowIn
}

// TunnelEntry represents a parsed zero-trust mesh or tunnel interface/daemon.
type TunnelEntry struct {
	Kind      string
	Interface string
	Addresses []string
	Process   string
	Upstream  string
	Hostname  string
	Active    bool
}

// ParseTunnels parses tunnel lines from network/tunnels.txt or ===KYUU_SECTION:tunnels===.
func ParseTunnels(content string) []TunnelEntry {
	var out []TunnelEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.EqualFold(line, "none") {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(line, "\t", " "))
		if len(fields) == 0 {
			continue
		}
		kindRaw := strings.TrimSuffix(fields[0], ":")
		entry := TunnelEntry{
			Kind:   normalizeTunnelKind(kindRaw),
			Active: true,
		}
		for _, tok := range fields[1:] {
			if tok == "active" {
				entry.Active = true
				continue
			}
			if tok == "inactive" || tok == "stopped" {
				entry.Active = false
				continue
			}
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			switch k {
			case "interface", "iface":
				entry.Interface = v
			case "ipv4", "ipv6", "address", "addr":
				if v != "" && v != "none" {
					if !strings.Contains(v, "/") && net.ParseIP(v) != nil {
						if net.ParseIP(v).To4() != nil {
							v += "/32"
						} else {
							v += "/128"
						}
					}
					entry.Addresses = appendUniqueString(entry.Addresses, v)
				}
			case "process":
				entry.Process = v
			case "binary":
				if entry.Process == "" {
					entry.Process = filepath.Base(v)
				}
			case "upstream":
				entry.Upstream = v
			case "hostname":
				entry.Hostname = v
			case "status":
				entry.Active = (v == "active" || v == "running" || v == "up")
			}
		}
		if entry.Process == "" {
			switch entry.Kind {
			case "tailscale":
				entry.Process = "tailscaled"
			case "cloudflare_tunnel":
				entry.Process = "cloudflared"
			}
		}
		out = append(out, entry)
	}
	return out
}

// ParseInterfaces parses `ip -o addr` lines (such as network/interfaces.txt) into IP -> interface name.
func ParseInterfaces(content string) map[string]string {
	ipToIface := make(map[string]string)
	for _, rawLine := range strings.Split(content, "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) < 4 {
			continue
		}
		iface := strings.TrimSuffix(fields[1], ":")
		for i := 2; i+1 < len(fields); i++ {
			if fields[i] == "inet" || fields[i] == "inet6" {
				ipPart := strings.SplitN(fields[i+1], "/", 2)[0]
				if ipPart != "" {
					ipToIface[ipPart] = iface
				}
			}
		}
	}
	return ipToIface
}

// EnvSecretMeta represents a secret metadata line from ===KYUU_SECTION:env_metadata===.
type EnvSecretMeta struct {
	Location   string
	Line       int
	KeyName    string
	SecretKind string
	Scope      string
	SHA256     string
}

// ParseEnvMetadataSection parses redacted `path:line:KEY:sha256=HEX` lines from kyuu-readonly-collect.sh.
func ParseEnvMetadataSection(content string) []EnvSecretMeta {
	var out []EnvSecretMeta
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.EqualFold(line, "none") {
			continue
		}
		// Format: /path/.env:6:JWT_SIGNING_SECRET:sha256=b451...
		shaIdx := strings.LastIndex(line, ":sha256=")
		if shaIdx <= 0 {
			continue
		}
		digest := strings.TrimSpace(line[shaIdx+len(":sha256="):])
		prefix := line[:shaIdx]
		lastColon := strings.LastIndex(prefix, ":")
		if lastColon <= 0 {
			continue
		}
		keyName := strings.TrimSpace(prefix[lastColon+1:])
		pathAndLine := prefix[:lastColon]
		lineColon := strings.LastIndex(pathAndLine, ":")
		if lineColon <= 0 {
			continue
		}
		loc := strings.TrimSpace(pathAndLine[:lineColon])
		lineNo, err := strconv.Atoi(strings.TrimSpace(pathAndLine[lineColon+1:]))
		if err != nil || loc == "" || keyName == "" || digest == "" {
			continue
		}
		kind, isSecret := classifyEnvKeySecretKind(keyName)
		if !isSecret {
			continue
		}
		scope := "host"
		if !strings.HasSuffix(filepath.Base(loc), ".env") && !strings.Contains(filepath.Base(loc), ".env.") {
			scope = "repo"
		}
		out = append(out, EnvSecretMeta{
			Location:   loc,
			Line:       lineNo,
			KeyName:    keyName,
			SecretKind: kind,
			Scope:      scope,
			SHA256:     digest,
		})
	}
	return out
}

func classifyEnvKeySecretKind(keyName string) (string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(keyName))
	if credfile.IsKnownLLMKeyName(upper) {
		return "ai_api_key", true
	}
	switch {
	case strings.Contains(upper, "JWT") && (strings.Contains(upper, "SECRET") || strings.Contains(upper, "KEY") || strings.Contains(upper, "TOKEN")):
		return "long_lived_jwt_secret", true
	case strings.Contains(upper, "TOKEN") || strings.Contains(upper, "API_KEY") || strings.Contains(upper, "APIKEY"):
		return "long_lived_api_token", true
	case strings.Contains(upper, "ACCESS_KEY") || strings.Contains(upper, "SECRET_KEY"):
		return "cloud_access_key", true
	case strings.Contains(upper, "PASSWORD") || strings.Contains(upper, "PASSWD") || strings.HasSuffix(upper, "_PASS"):
		return "database_password", true
	case strings.HasSuffix(upper, "_URL") || strings.HasSuffix(upper, "_URI") || strings.HasSuffix(upper, "_DSN"):
		if strings.Contains(upper, "DB") || strings.Contains(upper, "DATABASE") || strings.Contains(upper, "REDIS") || strings.Contains(upper, "POSTGRES") || strings.Contains(upper, "MONGO") {
			return "database_connection_url", true
		}
		return "", false
	case strings.Contains(upper, "SECRET") || strings.Contains(upper, "PRIVATE_KEY"):
		return "static_secret", true
	default:
		return "", false
	}
}

// EnrichSocketsAndPackages links sockets with installed packages, tunnels, and firewall policy.
func EnrichSocketsAndPackages(sockets []SocketEntry, packages []PackageEntry, tunnels []TunnelEntry, fw FirewallPolicy, ipToIface map[string]string) ([]SocketEntry, []PackageEntry) {
	pkgsByName := make(map[string]int, len(packages))
	for i, p := range packages {
		pkgsByName[p.Name] = i
	}

	// Build tunnel upstream port map (e.g. cloudflared upstream http://127.0.0.1:8000 -> port 8000)
	tunnelByHostPort := make(map[string]string)
	for _, t := range tunnels {
		if !t.Active || t.Upstream == "" {
			continue
		}
		up := strings.TrimPrefix(strings.TrimPrefix(t.Upstream, "http://"), "https://")
		up = strings.SplitN(up, "/", 2)[0]
		tunnelByHostPort[up] = t.Kind
	}

	for i := range sockets {
		s := &sockets[i]
		if s.Interface == "" && ipToIface != nil {
			if iface, ok := ipToIface[s.BindAddress]; ok {
				s.Interface = iface
			}
		}
		if s.Tunnel == "" {
			hp := fmt.Sprintf("%s:%d", s.BindAddress, s.Port)
			if tk, ok := tunnelByHostPort[hp]; ok {
				s.Tunnel = tk
			}
		}
		inferSocketServiceAndTunnel(s)
		s.FirewallAllowed = fw.AllowsPublicPort(s.Port, s.Proto, s.BindAddress, s.Interface)

		// Link socket to installed package
		if s.Package == "" {
			s.Package = matchPackageNameForSocket(*s, packages)
		}
		if idx, ok := pkgsByName[s.Package]; ok {
			if s.Version == "" {
				s.Version = packages[idx].Version
			}
			packages[idx].Running = true
			if packages[idx].ListeningPort == 0 || IsWildcardBind(s.BindAddress) {
				packages[idx].ListeningPort = s.Port
			}
		}
	}

	return sockets, packages
}

func matchPackageNameForSocket(s SocketEntry, packages []PackageEntry) string {
	candidates := []string{s.Service, s.Process}
	switch s.Process {
	case "sshd":
		candidates = append(candidates, "openssh-server", "openssh")
	case "redis-server":
		candidates = append(candidates, "redis-server", "redis")
	case "grafana-server":
		candidates = append(candidates, "grafana")
	case "postgres":
		candidates = append(candidates, "postgresql-15", "postgresql-16", "postgresql-14", "postgresql")
	case "nginx":
		candidates = append(candidates, "nginx")
	case "java":
		if s.Service != "" {
			candidates = append([]string{s.Service}, candidates...)
		}
	}
	pkgNames := make(map[string]string, len(packages)*2)
	var sortedPkgs []string
	for _, p := range packages {
		pkgNames[p.Name] = p.Name
		sortedPkgs = append(sortedPkgs, p.Name)
		if p.Source != "" && pkgNames[p.Source] == "" {
			pkgNames[p.Source] = p.Name
		}
	}
	sort.Strings(sortedPkgs)
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if exact, ok := pkgNames[c]; ok {
			return exact
		}
		for _, pn := range sortedPkgs {
			if strings.HasPrefix(pn, c+"-") {
				return pn
			}
		}
	}
	return ""
}

// HashSHA256Hex returns the lowercase 64-character SHA-256 hex digest of s.
func HashSHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func appendUniqueString(slice []string, val string) []string {
	for _, item := range slice {
		if item == val {
			return slice
		}
	}
	return append(slice, val)
}
