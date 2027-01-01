package collectors

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/hostfw"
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
	case "fedora":
		if ver != "" && ver != "unknown" {
			return "Fedora:" + ver
		}
		return "Fedora"
	case "rhel", "centos", "almalinux":
		major := strings.SplitN(ver, ".", 2)[0]
		title := map[string]string{"rhel": "Red Hat", "centos": "CentOS", "almalinux": "AlmaLinux"}[id]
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

// SudoerEntry is a rule of sudo. A line that asks for the password for some of its commands only makes one entry for
// those and one for the others.
type SudoerEntry struct {
	File      string
	Principal string
	// AsRoot is true when the commands run as root, or as anybody.
	AsRoot   bool
	NoPasswd bool
	Commands []string
}

// ParseSudoersSection parses multi-file sudoers output with [/etc/sudoers...] section markers.
func ParseSudoersSection(content, defaultFile string) []SudoerEntry {
	curFile := defaultFile
	if curFile == "" {
		curFile = "/etc/sudoers"
	}
	var out []SudoerEntry
	start := "" // of a rule that goes on in the next line
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(start + " " + rawLine)
		start = ""
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rule, more := strings.CutSuffix(line, "\\"); more {
			start = rule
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
		out = append(out, parseSudoerRule(curFile, line, false)...)
	}
	return out
}

// sudoTag matches a tag in front of a command, such as NOPASSWD:
var sudoTag = regexp.MustCompile(`^[A-Z_]+:`)

// parseSudoerRule parses "ops ALL=(ALL) NOPASSWD: ALL". free tells whether commands without a tag need no password.
func parseSudoerRule(file, line string, free bool) []SudoerEntry {
	who, what, ok := strings.Cut(line, "=")
	users := strings.Fields(who)
	if !ok || len(users) < 2 {
		return nil
	}
	users = strings.FieldsFunc(strings.Join(users[:len(users)-1], ""), func(r rune) bool { return r == ',' })
	what, asRoot := strings.TrimSpace(what), true
	if runas, rest, ok := strings.Cut(what, ")"); ok && strings.HasPrefix(runas, "(") {
		names, _, _ := strings.Cut(runas[1:], ":")
		list := strings.FieldsFunc(names, func(r rune) bool { return r == ',' || r == ' ' })
		asRoot = (slices.Contains(list, "ALL") || slices.Contains(list, "root")) && !slices.Contains(list, "!root")
		what = strings.TrimSpace(rest)
	}
	what, _, _ = strings.Cut(what, "#")
	commands := map[bool][]string{}
	for _, c := range strings.Split(strings.ReplaceAll(what, `\,`, "_"), ",") {
		c = strings.TrimSpace(c)
		for tag := sudoTag.FindString(c); tag != ""; tag = sudoTag.FindString(c) {
			// A tag counts for the commands after it too.
			if tag == "NOPASSWD:" || tag == "PASSWD:" {
				free = tag == "NOPASSWD:"
			}
			c = strings.TrimSpace(c[len(tag):])
		}
		if c = sudoCommand(c); c != "" {
			commands[free] = append(commands[free], c)
		}
	}
	var out []SudoerEntry
	for _, user := range users {
		for _, free := range []bool{false, true} {
			if len(commands[free]) > 0 {
				out = append(out, SudoerEntry{File: file, Principal: user, AsRoot: asRoot, NoPasswd: free, Commands: commands[free]})
			}
		}
	}
	return out
}

var (
	sudoOptionRe  = regexp.MustCompile(`^--[a-z][a-z-]*`)
	sudoServiceRe = regexp.MustCompile(`/(systemctl|service|journalctl)$`)
	sudoUnitRe    = regexp.MustCompile(`^[A-Za-z0-9_.@*-]+$`)
)

// sudoCommand returns a command of a sudo rule. An argument can be a password: only names of options are kept, and the
// arguments of programs that start services. sudo_rule in the collector script does the same.
func sudoCommand(cmd string) string {
	var out []string
	for i, w := range strings.Fields(cmd) {
		if i > 0 && w != "*" && w != `""` {
			option := sudoOptionRe.FindString(w)
			if option != "" {
				w = option
			} else if !sudoServiceRe.MatchString(out[0]) || !sudoUnitRe.MatchString(w) {
				w = "..."
			}
		}
		if w != "..." || out[len(out)-1] != w {
			out = append(out, w)
		}
	}
	return strings.Join(out, " ")
}

// SudoRights tells whether sudo lets an account run every command as root, and the rule that spares it the password
// for that, or nil. The last rule that matches counts.
func SudoRights(username string, groups []string, rules []SudoerEntry) (all bool, free *SudoerEntry) {
	for i, r := range rules {
		group, isGroup := strings.CutPrefix(r.Principal, "%")
		if r.Principal != username && r.Principal != "ALL" && (!isGroup || !slices.Contains(groups, group)) {
			continue
		}
		if !r.AsRoot || !slices.Contains(r.Commands, "ALL") {
			continue
		}
		all, free = true, nil
		if r.NoPasswd {
			free = &rules[i]
		}
	}
	return all, free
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
	ExpiryTime    string // as sshd reads it: YYYYMMDD[HHMM[SS]][Z]
	// Attributes of the file and of its directory: i for immutable, a for append only.
	Attributes, DirAttributes string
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
	var file AuthorizedKeyEntry
	var out []AuthorizedKeyEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			file = AuthorizedKeyEntry{}
			for _, tok := range strings.Fields(line[1 : len(line)-1]) {
				switch k, v, _ := strings.Cut(tok, "="); k {
				case "user":
					file.Username = v
				case "path":
					file.Path = v
				case "attr":
					file.Attributes = v
				case "dir_attr":
					file.DirAttributes = v
				}
			}
			continue
		}
		if entry, ok := ParseAuthorizedKeyLine(file.Username, file.Path, line); ok {
			entry.Attributes, entry.DirAttributes = file.Attributes, file.DirAttributes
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

	var forcedCmd, expiry string
	if keyIdx > 0 {
		optsRaw := strings.Join(tokens[:keyIdx], " ")
		forcedCmd = authorizedKeyOption(optsRaw, "command")
		expiry = authorizedKeyOption(optsRaw, "expiry-time")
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
		ExpiryTime:    expiry,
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

// authorizedKeyOption returns the value of an option of a key, or "".
func authorizedKeyOption(opts, name string) string {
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
		if key, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(key, name) {
			val = strings.TrimSpace(val)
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
	SourceVersion string // "" when it is Version
	Version       string
	Ecosystem     string
	Manager       string
	Module        string // module stream of an rpm, "nginx:1.24"
	ThirdParty    bool   // an rpm that somebody else than the distribution built
	vendor        string
	Held          bool   // the administrator excluded it from updates
	Offered       string // newer source version that the package sources of the host have
	Services      []string
	Running       bool
	ListeningPort int
}

// ParseDpkgStatus parses /var/lib/dpkg/status for installed packages.
func ParseDpkgStatus(content, ecosystem string) []PackageEntry {
	var out []PackageEntry
	var pkg, ver, src, srcVer string
	installed, held := false, false

	flush := func() {
		if installed && pkg != "" && ver != "" {
			if src == "" {
				src = pkg
			}
			out = append(out, PackageEntry{
				Name:          pkg,
				Source:        src,
				SourceVersion: srcVer,
				Version:       ver,
				Ecosystem:     ecosystem,
				Manager:       "dpkg",
				Held:          held,
			})
		}
		pkg, ver, src, srcVer = "", "", "", ""
		installed, held = false, false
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
			held = len(fields) > 0 && fields[0] == "hold"
		case "Source":
			src, srcVer, _ = strings.Cut(v, " ")
			srcVer = strings.Trim(srcVer, "()")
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

		// name, version, architecture, source, then the source version and "hold" (dpkg) or the module and the vendor (rpm)
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		column := func(i int) string {
			if i < len(parts) && parts[i] != "(none)" {
				return parts[i]
			}
			return ""
		}
		p := PackageEntry{Name: parts[0], Version: parts[1], Ecosystem: ecosystem, Manager: manager}
		if manager == "rpm" {
			p.Version = strings.TrimPrefix(strings.TrimPrefix(p.Version, "0:"), "(none):")
			p.Source, p.SourceVersion = splitSourceRPM(column(3))
			if module := strings.SplitN(column(4), ":", 3); len(module) > 1 {
				p.Module = module[0] + ":" + module[1]
			}
			p.vendor = column(5)
		} else {
			p.Source, _, _ = strings.Cut(column(3), " ")
			p.SourceVersion = column(4)
			p.Held = column(5) == "hold"
		}
		if p.Source == "" {
			p.Source = p.Name
		}
		if p.Name != "" && p.Version != "" {
			out = append(out, p)
		}
	}
	// The C library is always the one of the distribution.
	if i := slices.IndexFunc(out, func(p PackageEntry) bool { return p.Name == "glibc" }); i >= 0 {
		for j := range out {
			out[j].ThirdParty = out[j].vendor != "" && builder(out[j].vendor) != builder(out[i].vendor)
		}
	}
	return out
}

// builder returns who built an rpm. The packages of Rocky Linux name "Rocky", the later ones "Rocky Enterprise Software
// Foundation", and AlmaLinux 8 has some of CloudLinux, the company that started it.
func builder(vendor string) string {
	name, _, _ := strings.Cut(vendor, " ")
	switch {
	case name == "CloudLinux":
		return "AlmaLinux"
	case strings.HasPrefix(vendor, "Fedora Copr"): // anybody can build there
		return "Fedora Copr"
	}
	return name
}

// splitSourceRPM returns the name and the version of the package that a source rpm holds, such as openssh and
// 8.7p1-38.el9 for openssh-8.7p1-38.el9.src.rpm.
func splitSourceRPM(file string) (name, version string) {
	file = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(file, ".rpm"), ".src"), ".nosrc")
	release := strings.LastIndexByte(file, '-')
	if release < 0 {
		return "", ""
	}
	v := strings.LastIndexByte(file[:release], '-')
	if v < 0 {
		return "", ""
	}
	return file[:v], file[v+1:]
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

	PID        int
	Unit       string // systemd unit of the process
	SocketUnit string // systemd socket unit that listens for it
	Exe        string
	ConfigPath string
	Program    string // script, archive or class that a runtime such as Java runs
	Container  string // container the port belongs to
	Published  bool   // the kernel forwards the port to the container
	Clients    []ClientConn
	// ClientsRead is true when the audit saw who is connected, nobody included.
	ClientsRead bool
	// ServiceGuess is true when only the number of the port speaks for Service.
	ServiceGuess bool
	// ContainerPort is the port inside the container that the port leads to.
	ContainerPort int

	// BehindNAT is true when the internet reaches BindAddress, a private one, under a public one.
	BehindNAT bool

	FirewallRule    string   // rule that accepts or refuses an internet address
	FirewallCertain bool     // false when a match KYUU does not model decides
	FirewallLimited []string // sources and interfaces other rules accept the port from
	FirewallSpecs   []string // front end rules that cover the port
	DNAT            string   // address the port is forwarded to
	PrivateClosed   bool     // the socket is on a private address and no machine in that network reaches it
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

	for _, line := range socketRows(content) {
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

var ssRow = regexp.MustCompile(`^(tcp|udp)\s+(LISTEN|UNCONN)\s+\d+\s+\d+\s+\S+:\d+\s`)

// socketRows returns the lines of ss or netstat. ss prints the names of programs as they are, and those can hold line
// breaks and tabs.
func socketRows(content string) []string {
	var rows []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if n := len(rows) - 1; n >= 0 && strings.Contains(rows[n], "users:((") && !strings.HasSuffix(rows[n], "))") && !ssRow.MatchString(line) {
			rows[n] += "_" + line
			continue
		}
		rows = append(rows, line)
	}
	for i, row := range rows {
		if socket, users, ok := strings.Cut(row, "users:(("); ok {
			rows[i] = socket + "users:((" + strings.ReplaceAll(users, "\t", "_")
		}
	}
	return rows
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
	proc, pid, cmdHint := extractSSProcess(rest)
	entry := SocketEntry{
		Proto:       baseProto,
		BindAddress: host,
		Interface:   iface,
		Port:        port,
		Process:     proc,
		PID:         pid,
	}
	for _, word := range strings.Fields(cmdHint) {
		if _, ok := core.ServiceNamed(path.Base(word)); ok {
			entry.Program = path.Base(word)
			break
		}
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
		pid, prog, _ := strings.Cut(rest[0], "/")
		entry.PID, _ = strconv.Atoi(pid)
		entry.Process = strings.TrimSuffix(prog, ":")
	}
	inferSocketServiceAndTunnel(&entry)
	return entry, true
}

func isDecimal(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// extractSSProcess returns the process that holds a socket. systemd counts only when no other
// process holds the socket it opened.
func extractSSProcess(s string) (proc string, pid int, cmd string) {
	for _, u := range core.SocketUsers(s) {
		if proc == "" || proc == "systemd" && u.Name != "systemd" {
			proc, pid = u.Name, u.PID
		}
	}
	if cmdIdx := strings.Index(s, `cmd="`); cmdIdx >= 0 {
		sub := s[cmdIdx+len(`cmd="`):]
		if end := strings.Index(sub, `"`); end >= 0 {
			cmd = sub[:end]
		}
	}
	return proc, pid, cmd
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

// identifyService names the service behind a socket from what is known about its program so far. image is the image of
// its container, or "".
func identifyService(s *SocketEntry, image string) {
	if s.Service != "" && !s.ServiceGuess && image == "" {
		return
	}
	l := core.Listener{
		Process: s.Process, Unit: s.Unit, Exe: s.Exe, Program: s.Program, Package: s.Package,
		Image: image, Proto: s.Proto, Port: cmp.Or(s.ContainerPort, s.Port),
	}
	if s.Published {
		l.Process = "" // the one of the container engine
	}
	if svc, guess, ok := core.FindService(l); ok || s.ServiceGuess {
		s.Service, s.ServiceGuess = svc.Slug, guess
	}
}

func inferSocketServiceAndTunnel(s *SocketEntry) {
	identifyService(s, "")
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

// EnrichSocketsAndPackages links sockets with installed packages, tunnels, and firewall policy.
func EnrichSocketsAndPackages(sockets []SocketEntry, packages []PackageEntry, tunnels []TunnelEntry, fw *hostfw.Ruleset, uplinks []string, ipToIface map[string]string) ([]SocketEntry, []PackageEntry) {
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
		socketFirewall(s, fw, uplinks)

		// Link socket to installed package. A container brings its own version.
		if s.Container != "" {
			continue
		}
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

// matchPackageNameForSocket returns the installed package that a listening program comes from, or "".
func matchPackageNameForSocket(s SocketEntry, packages []PackageEntry) string {
	sorted := slices.SortedFunc(slices.Values(packages), func(a, b PackageEntry) int { return strings.Compare(a.Name, b.Name) })
	find := func(match func(p PackageEntry) bool) string {
		if i := slices.IndexFunc(sorted, match); i >= 0 {
			return sorted[i].Name
		}
		return ""
	}
	programs := []string{s.Process, s.Service}
	if s.ServiceGuess {
		programs = programs[:1]
	}
	programs = slices.DeleteFunc(programs, func(n string) bool { return n == "" })
	for _, n := range programs {
		if name := find(func(p PackageEntry) bool { return p.Name == n }); name != "" {
			return name
		}
	}
	for _, n := range programs {
		if name := find(func(p PackageEntry) bool { return p.Source == n }); name != "" {
			return name
		}
	}
	if svc, ok := core.ServiceNamed(s.Service); ok && !s.ServiceGuess {
		if name := find(func(p PackageEntry) bool { got, _ := core.ServiceNamed(p.Name); return got.Slug == svc.Slug }); name != "" {
			return name
		}
	}
	for _, n := range programs {
		if name := find(func(p PackageEntry) bool { return strings.HasPrefix(p.Name, n+"-") }); name != "" {
			return name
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
