package forensics

import (
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
)

// sectionHostArtifacts is the collector section with web scripts, probe files, database log settings,
// tunnel tool files and resolver names.
const sectionHostArtifacts = "host_artifacts"

// Fact kinds of the host_artifacts section.
const (
	FactForensicHostArtifactScan = "forensics.host_artifact_scan"
	FactForensicWebScript        = "forensics.web_script"
	FactForensicNamedArtifact    = "forensics.named_artifact"
	FactForensicDatabaseLog      = "forensics.database_log_setting"
	FactForensicResolvedName     = "forensics.resolved_name"
)

// Status of one host artifact check.
const (
	HostCheckAssessed    = "assessed"
	HostCheckPartial     = "partial"
	HostCheckNotAssessed = "not_assessed"
)

// Named artifact kinds.
const (
	NamedProbeFile    = "probe_file"
	NamedProbeAccount = "probe_account"
	NamedToolFile     = "tool_file"
)

// Bounds on what is kept from the section. The full script listing stays in the raw evidence section.
const (
	maxHostWebRoots     = 48
	maxHostWebScripts   = 200
	maxHostNamed        = 200
	maxHostDBSettings   = 64
	maxHostNames        = 256
	maxHostFileRecords  = 20000
	maxHostNameRecords  = 5000
	maxHostArtifactPath = 512
)

// HostArtifacts is the parsed host_artifacts section. A nil pointer in Snapshot means that the
// collector did not run it: Not assessed.
type HostArtifacts struct {
	WebScripts     string   `json:"web_scripts"`
	ProbeAndTools  string   `json:"probe_and_tool_files"`
	DatabaseLogs   string   `json:"database_logs"`
	ResolverNames  string   `json:"resolver_names"`
	Limits         []string `json:"limits,omitempty"`
	ScriptsListed  int      `json:"scripts_listed"`
	ScriptsRead    int      `json:"scripts_read"`
	NamesSkipped   int      `json:"names_skipped,omitempty"`
	ConfigsDenied  int      `json:"configs_denied,omitempty"`
	WebServerUsers []string `json:"web_server_users,omitempty"`

	Roots    []WebRoot            `json:"roots,omitempty"`
	Scripts  []WebScript          `json:"scripts,omitempty"`
	Named    []NamedArtifact      `json:"named,omitempty"`
	Database []DatabaseLogSetting `json:"database,omitempty"`
	Names    []ResolvedName       `json:"names,omitempty"`
}

// WebRoot is one directory that a web server publishes, or a common default.
type WebRoot struct {
	Path    string `json:"path"`
	Source  string `json:"source"`
	Owner   string `json:"owner,omitempty"`
	Status  string `json:"status"`
	Files   int    `json:"files"`
	deploys []int64
}

// WebScript is a script file in a web root that has at least one signal. The rest of the listing is not kept.
type WebScript struct {
	Path        string    `json:"path"`
	Root        string    `json:"root"`
	Owner       string    `json:"owner"`
	Mode        string    `json:"mode"`
	Size        int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256,omitempty"`
	ModifiedAt  time.Time `json:"modified_at"`
	ChangedAt   time.Time `json:"changed_at"`
	ContentRead bool      `json:"content_read"`
	Markers     []string  `json:"markers,omitempty"`
	Signals     []string  `json:"signals,omitempty"`
	Score       int       `json:"score"`
	// CommandContent is set when the content passes request input to a command, evaluates it, or is a
	// database log.
	CommandContent bool `json:"command_content,omitempty"`
}

// NamedArtifact is a file or account recognized by its name.
type NamedArtifact struct {
	Kind       string    `json:"kind"`
	Path       string    `json:"path"`
	Tool       string    `json:"tool,omitempty"`
	Owner      string    `json:"owner,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Size       int64     `json:"size_bytes,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	ModifiedAt time.Time `json:"modified_at"`
	ChangedAt  time.Time `json:"changed_at"`
}

// DatabaseLogSetting is one MySQL or MariaDB log setting from a config file or a process command line.
type DatabaseLogSetting struct {
	Source string `json:"source"`
	Line   int    `json:"line,omitempty"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// ResolvedName maps an address to a model API name from /etc/hosts or the resolver cache. Other names
// are not kept.
type ResolvedName struct {
	Address string `json:"address"`
	Host    string `json:"host"`
	Source  string `json:"source"`
	// Shared is set when the same address was also resolved for a name that is not a model API.
	Shared bool `json:"shared,omitempty"`
}

func (h *HostArtifacts) clone() *HostArtifacts {
	if h == nil {
		return nil
	}
	cp := *h
	cp.Limits = append([]string(nil), h.Limits...)
	cp.WebServerUsers = append([]string(nil), h.WebServerUsers...)
	cp.Roots = append([]WebRoot(nil), h.Roots...)
	cp.Scripts = append([]WebScript(nil), h.Scripts...)
	cp.Named = append([]NamedArtifact(nil), h.Named...)
	cp.Database = append([]DatabaseLogSetting(nil), h.Database...)
	cp.Names = append([]ResolvedName(nil), h.Names...)
	return &cp
}

type webFile struct {
	WebScript
	mtime, ctime int64
	rel          []string // directories below the root, lower case
	base         string
	location     string
	weight       int
}

func hostText(s string, n int) string { return core.SanitizeUntrustedText(strings.TrimSpace(s), n) }

func hostHash(s string) string {
	if s = strings.ToLower(strings.TrimSpace(s)); isHexSHA256(s) {
		return s
	}
	return ""
}

func hostInt(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func hostTime(sec int64) time.Time {
	if sec <= 0 || sec > 1<<40 {
		return time.Time{}
	}
	return time.Unix(sec, 0).UTC()
}

// parseHostArtifactsSection parses the section and scores the script listing. It returns nil when the
// section is missing, and the raw text to keep as evidence with unrelated resolver names removed.
func parseHostArtifactsSection(block string, processes []ProcessRecord) (*HostArtifacts, string) {
	if !strings.Contains(block, "HA_SCAN\t") {
		return nil, block
	}
	models, _ := egress.DefaultModelAPIMatcher()
	h := &HostArtifacts{}
	var (
		raw           strings.Builder
		files         []webFile
		names         []ResolvedName
		otherNames    = make(map[string]bool)
		scanned       bool
		ended         bool
		incomplete    bool
		namedStatus   = HostCheckNotAssessed
		dbRead, dbDen int
		cacheRead     bool
	)
	for _, line := range strings.Split(block, "\n") {
		parts := strings.Split(line, "\t")
		kv := parseTabKV(parts[1:])
		keep := true
		switch parts[0] {
		case "HA_SCAN":
			scanned = kv["stat"] != "none"
			h.ConfigsDenied = int(hostInt(kv["configs_denied"]))
			incomplete = incomplete || h.ConfigsDenied > 0 || kv["containers_denied"] == "1"
		case "HA_ROOT":
			if len(h.Roots) >= maxHostWebRoots {
				incomplete = true
				break
			}
			root := WebRoot{
				Path:   hostText(kv["path"], maxHostArtifactPath),
				Source: hostText(kv["source"], 256),
				Owner:  hostText(kv["owner"], 64),
				Status: hostText(kv["status"], 16),
				Files:  int(hostInt(kv["files"])),
			}
			for _, d := range strings.Split(kv["deploy_times"], ",") {
				if t := hostInt(d); t > 0 && len(root.deploys) < 16 {
					root.deploys = append(root.deploys, t)
				}
			}
			h.NamesSkipped += int(hostInt(kv["skipped_names"]))
			incomplete = incomplete || (root.Status != "ok" && root.Status != "covered")
			h.Roots = append(h.Roots, root)
		case "HA_FILE":
			if len(files) >= maxHostFileRecords {
				incomplete = true
				break
			}
			if f, ok := parseWebFile(kv); ok {
				files = append(files, f)
			}
		case "HA_NAMED":
			if a, ok := parseNamedArtifact(kv); ok && len(h.Named) < maxHostNamed {
				h.Named = append(h.Named, a)
			}
		case "HA_NAMED_STATE":
			namedStatus = HostCheckAssessed
			if kv["status"] != "ok" {
				namedStatus = HostCheckPartial
			}
		case "HA_ACCOUNT":
			if len(h.Named) < maxHostNamed && kv["name"] != "" {
				h.Named = append(h.Named, NamedArtifact{Kind: NamedProbeAccount, Path: hostText(kv["name"], 64)})
			}
		case "HA_DBCONF":
			if kv["status"] == "ok" {
				dbRead++
			} else {
				dbDen++
			}
		case "HA_DBLOG":
			if len(h.Database) < maxHostDBSettings {
				h.Database = append(h.Database, DatabaseLogSetting{
					Source: hostText(kv["path"], 256),
					Line:   int(hostInt(kv["line"])),
					Name:   hostText(kv["key"], 32),
					Value:  hostText(SanitizeRawForensicText(kv["value"]), maxHostArtifactPath),
				})
			}
		case "HA_NAME":
			host := normalizeAIHost(kv["host"])
			addr := normalizeAIHost(kv["addr"])
			if _, ok := models.Lookup(host); ok {
				if len(names) < maxHostNames {
					names = append(names, ResolvedName{Address: hostText(addr, 64), Host: hostText(host, 253), Source: hostText(kv["source"], 32)})
				}
				break
			}
			keep = false
			if len(otherNames) < maxHostNameRecords {
				otherNames[addr] = true
			}
		case "HA_NAME_STATE":
			cacheRead = kv["resolver_cache"] == "read"
		case "HA_LIMIT":
			h.Limits = appendUniqueStr(h.Limits, hostText(kv["name"], 16))
		case "HA_END":
			ended = true
			for _, l := range strings.Split(kv["limits"], ",") {
				if l = hostText(l, 16); l != "" && l != "none" {
					h.Limits = appendUniqueStr(h.Limits, l)
				}
			}
		}
		if keep && line != "" {
			raw.WriteString(line)
			raw.WriteByte('\n')
		}
	}

	for _, p := range processes {
		h.Database = append(h.Database, databaseLogArgs(p)...)
	}
	if len(h.Database) > maxHostDBSettings {
		h.Database = h.Database[:maxHostDBSettings]
	}
	for i := range names {
		names[i].Shared = otherNames[names[i].Address]
	}
	h.Names = names

	h.ScriptsListed = len(files)
	for _, f := range files {
		if f.ContentRead {
			h.ScriptsRead++
		}
	}
	webUsers := webServerUsers(processes)
	h.WebServerUsers = sortedStringSet(webUsers)
	h.Scripts = scoreWebScripts(files, h.Roots, webUsers)

	status := func(ok, partial bool) string {
		switch {
		case !ok:
			return HostCheckNotAssessed
		case partial || !ended:
			return HostCheckPartial
		default:
			return HostCheckAssessed
		}
	}
	h.WebScripts = status(scanned, incomplete || len(h.Limits) > 0)
	h.ProbeAndTools = status(namedStatus != HostCheckNotAssessed, namedStatus == HostCheckPartial)
	h.DatabaseLogs = status(ended && (dbRead > 0 || dbDen == 0), dbDen > 0)
	h.ResolverNames = status(cacheRead, false)
	return h, raw.String()
}

func parseWebFile(kv map[string]string) (webFile, bool) {
	p := kv["path"]
	if !strings.HasPrefix(p, "/") {
		return webFile{}, false
	}
	f := webFile{mtime: hostInt(kv["mtime"]), ctime: hostInt(kv["ctime"])}
	f.WebScript = WebScript{
		Path:       hostText(p, maxHostArtifactPath),
		Owner:      hostText(kv["owner"], 64),
		Mode:       hostText(kv["mode"], 8),
		Size:       hostInt(kv["size"]),
		SHA256:     hostHash(kv["sha256"]),
		ModifiedAt: hostTime(f.mtime),
		ChangedAt:  hostTime(f.ctime),
	}
	if f.Owner == "UNKNOWN" || f.Owner == "" {
		f.Owner = "uid " + hostText(kv["uid"], 16)
	}
	f.base = strings.ToLower(path.Base(p))
	if m := kv["markers"]; m != "" && m != "unread" {
		f.ContentRead = true
		family := scriptFamily(f.base)
		for _, name := range strings.Split(m, ",") {
			if hostMarkers[name] != "" && (hostMarkers[name] == family || hostMarkers[name] == "any") {
				f.Markers = appendUniqueStr(f.Markers, name)
			}
		}
	}
	return f, true
}

func parseNamedArtifact(kv map[string]string) (NamedArtifact, bool) {
	p := kv["path"]
	a := NamedArtifact{
		Path:       hostText(p, maxHostArtifactPath),
		Owner:      hostText(kv["owner"], 64),
		Mode:       hostText(kv["mode"], 8),
		Size:       hostInt(kv["size"]),
		SHA256:     hostHash(kv["sha256"]),
		ModifiedAt: hostTime(hostInt(kv["mtime"])),
		ChangedAt:  hostTime(hostInt(kv["ctime"])),
	}
	if !strings.HasPrefix(p, "/") {
		return a, false
	}
	if strings.HasPrefix(strings.ToLower(path.Base(p)), "artex-probe-") {
		a.Kind = NamedProbeFile
		return a, true
	}
	if m, ok := egress.MatchTunnelTool(egress.ToolObservation{File: p}); ok && kv["kind"] == "file" {
		a.Kind, a.Tool = NamedToolFile, m.Tool.Name
		return a, true
	}
	return a, false
}

var databaseLogArgRe = regexp.MustCompile(`--(?:loose[-_])?(general[-_]log[-_]file|slow[-_]query[-_]log[-_]file)[=\s]\s*(\S+)`)

// databaseLogArgs reads log file settings from a database server command line.
func databaseLogArgs(p ProcessRecord) []DatabaseLogSetting {
	switch canonicalProcessName(p) {
	case "mysqld", "mariadbd", "mysqld_safe", "mariadbd-safe":
	default:
		return nil
	}
	var out []DatabaseLogSetting
	for _, m := range databaseLogArgRe.FindAllStringSubmatch(p.Args, 4) {
		out = append(out, DatabaseLogSetting{
			Source: "process:" + strconv.Itoa(p.PID),
			Name:   strings.ReplaceAll(m[1], "-", "_"),
			Value:  hostText(strings.Trim(m[2], `"'`), maxHostArtifactPath),
		})
	}
	return out
}

func sortedStringSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Facts
// ---------------------------------------------------------------------------

func toFactData(v any) map[string]any {
	out := make(map[string]any)
	b, err := json.Marshal(v)
	if err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func fromFactData[T any](d map[string]any) (T, bool) {
	var v T
	b, err := json.Marshal(d)
	if err != nil {
		return v, false
	}
	return v, json.Unmarshal(b, &v) == nil
}

// addHostArtifactFacts emits the scan status for every snapshot. Without the section every check is
// not_assessed.
func addHostArtifactFacts(h *HostArtifacts, add func(kind, key string, data map[string]any)) {
	if h == nil {
		data := toFactData(newUnassessedHostArtifacts())
		data["collected"] = false
		add(FactForensicHostArtifactScan, "scan", data)
		return
	}
	scan := *h
	scan.Scripts, scan.Named, scan.Database, scan.Names = nil, nil, nil, nil
	data := toFactData(scan)
	data["collected"] = true
	add(FactForensicHostArtifactScan, "scan", data)
	for _, s := range h.Scripts {
		add(FactForensicWebScript, s.Path, toFactData(s))
	}
	for _, a := range h.Named {
		add(FactForensicNamedArtifact, a.Kind+":"+a.Path, toFactData(a))
	}
	for _, d := range h.Database {
		add(FactForensicDatabaseLog, d.Source+":"+d.Name, toFactData(d))
	}
	for _, n := range h.Names {
		add(FactForensicResolvedName, n.Address+":"+n.Host, toFactData(n))
	}
}

func (s *Snapshot) addHostArtifactFact(f core.Fact) {
	if f.Kind == FactForensicHostArtifactScan {
		if !mapBool(f.Data, "collected") {
			return
		}
		if h, ok := fromFactData[HostArtifacts](f.Data); ok {
			if prev := s.HostArtifacts; prev != nil {
				h.Scripts, h.Named, h.Database, h.Names = prev.Scripts, prev.Named, prev.Database, prev.Names
			}
			s.HostArtifacts = &h
		}
		return
	}
	if s.HostArtifacts == nil {
		s.HostArtifacts = newUnassessedHostArtifacts()
	}
	h := s.HostArtifacts
	switch f.Kind {
	case FactForensicWebScript:
		if v, ok := fromFactData[WebScript](f.Data); ok {
			h.Scripts = append(h.Scripts, v)
		}
	case FactForensicNamedArtifact:
		if v, ok := fromFactData[NamedArtifact](f.Data); ok {
			h.Named = append(h.Named, v)
		}
	case FactForensicDatabaseLog:
		if v, ok := fromFactData[DatabaseLogSetting](f.Data); ok {
			h.Database = append(h.Database, v)
		}
	case FactForensicResolvedName:
		if v, ok := fromFactData[ResolvedName](f.Data); ok {
			h.Names = append(h.Names, v)
		}
	}
}

// HostCheck is the status of one host artifact check.
type HostCheck struct {
	Check  string `json:"check"`
	Status string `json:"status"`
}

// Label returns the status as display text.
func (c HostCheck) Label() string {
	switch c.Status {
	case HostCheckAssessed:
		return "Assessed"
	case HostCheckPartial:
		return "Partly assessed"
	default:
		return "Not assessed"
	}
}

// HostArtifactCoverage lists the host artifact checks and their status in display order.
func (s Snapshot) HostArtifactCoverage() []HostCheck {
	h := s.HostArtifacts
	if h == nil {
		h = newUnassessedHostArtifacts()
	}
	return []HostCheck{
		{"web scripts", h.WebScripts},
		{"probe and tool files", h.ProbeAndTools},
		{"database log settings", h.DatabaseLogs},
		{"resolver names", h.ResolverNames},
	}
}

func newUnassessedHostArtifacts() *HostArtifacts {
	return &HostArtifacts{
		WebScripts: HostCheckNotAssessed, ProbeAndTools: HostCheckNotAssessed,
		DatabaseLogs: HostCheckNotAssessed, ResolverNames: HostCheckNotAssessed,
	}
}
