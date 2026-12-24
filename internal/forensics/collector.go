package forensics

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// ModuleName identifies the DFIR & forensics module across core.Finding and core.Fact entries.
const ModuleName = "forensics"

// Canonical Fact Kind identifiers emitted by the forensics collector.
const (
	FactForensicMeta          = "forensics.meta"
	FactForensicProcess       = "forensics.process"
	FactForensicSocket        = "forensics.socket"
	FactForensicNeighbor      = "forensics.neighbor"
	FactForensicKernelModule  = "forensics.kernel_module"
	FactForensicEBPFProgram   = "forensics.ebpf_program"
	FactForensicPersistence   = "forensics.persistence"
	FactForensicContainerDiff = "forensics.container_diff"
	FactForensicAuthEvent     = "forensics.auth_event"
	FactForensicFileTimestamp = "forensics.file_timestamp"
	FactForensicAIService     = "forensics.ai_service_artifact"
)

// Canonical forensic section names emitted by scripts/kyuu-forensic-collect.sh.
var CanonicalSectionNames = []string{
	"meta",
	"processes",
	"network_sockets",
	"kernel_ebpf",
	"persistence",
	"container_diffs",
	"auth_timeline",
	sectionHostArtifacts,
	"ai_services",
}

// ErrMalformedForensicStream indicates missing KYUU forensic sentinel markers in collector output.
var ErrMalformedForensicStream = errors.New("forensics: malformed forensic stream (missing ===KYUU_FORENSIC:meta===)")

// ErrCollectorOnlyLogin is the failure of a login that runs the audit collector whatever the command is, as the one of
// kyuu init does.
var ErrCollectorOnlyLogin = errors.New("forensics: this login runs only the audit collector, use one with a shell: user@host with --ssh-key")

//go:embed collect_script.sh
var embeddedCollectorScript string

// CollectorScript returns the embedded POSIX read-only kyuu-forensic-collect.sh script
// so agentless SSH collectors can stream it over stdin (`sh -s`) with zero target disk writes.
func CollectorScript() string {
	return embeddedCollectorScript
}

// CollectorScriptReader returns an io.Reader over the embedded kyuu-forensic-collect.sh script.
func CollectorScriptReader() io.Reader {
	return strings.NewReader(embeddedCollectorScript)
}

// HostForensicMeta captures volatile host & collection metadata for chain-of-custody tracking.
type HostForensicMeta struct {
	Hostname         string    `json:"hostname"`
	BootID           string    `json:"boot_id"`
	Uname            string    `json:"uname"`
	OSID             string    `json:"os_id,omitempty"`
	OSVersion        string    `json:"os_version,omitempty"`
	CollectorVersion string    `json:"collector_version"`
	StartedAt        time.Time `json:"started_at"`
	CompletedAt      time.Time `json:"completed_at"`
}

// ProcessRecord captures a single process entry with resolved /proc/<pid>/exe metadata.
type ProcessRecord struct {
	PID            int      `json:"pid"`
	PPID           int      `json:"ppid"`
	UID            int      `json:"uid"`
	User           string   `json:"user"`
	StartTime      string   `json:"start_time,omitempty"`
	Elapsed        string   `json:"elapsed,omitempty"`
	Comm           string   `json:"comm"`
	Args           string   `json:"args"`
	ExePath        string   `json:"exe_path"`
	Flags          []string `json:"flags,omitempty"`
	Deleted        bool     `json:"deleted"`
	Memfd          bool     `json:"memfd"`
	Replaced       bool     `json:"replaced,omitempty"` // an update put another file at ExePath while the program ran
	SuspiciousPath bool     `json:"suspicious_path"`
	SHA256         string   `json:"sha256,omitempty"`
}

// SocketProcessLink correlates an active or listening network socket with its owning process.
type SocketProcessLink struct {
	Proto       string `json:"proto"`
	State       string `json:"state"`
	LocalAddr   string `json:"local_addr"`
	LocalPort   int    `json:"local_port"`
	RemoteAddr  string `json:"remote_addr"`
	RemotePort  int    `json:"remote_port"`
	PID         int    `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	ExePath     string `json:"exe_path,omitempty"`
	User        string `json:"user,omitempty"`
}

// NeighborEntry represents an ARP / IP neighbor cache entry on the target host.
type NeighborEntry struct {
	IPAddress string `json:"ip_address"`
	Device    string `json:"device,omitempty"`
	MAC       string `json:"mac,omitempty"`
	State     string `json:"state,omitempty"`
}

// KernelModuleRecord captures a loaded Linux kernel module from /proc/modules or lsmod.
type KernelModuleRecord struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	UsedBy    int    `json:"used_by,omitempty"`
	Flags     string `json:"flags,omitempty"`
}

// EBPFProgramRecord captures a loaded eBPF program reported by `bpftool prog show`.
type EBPFProgramRecord struct {
	ID       int    `json:"id"`
	ProgType string `json:"prog_type"`
	Name     string `json:"name,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Raw      string `json:"raw,omitempty"`
}

// PersistenceItem captures an inspected host persistence mechanism or SUID/SGID anomaly.
type PersistenceItem struct {
	Kind       string     `json:"kind"` // "ld_so_preload", "cron", "systemd_unit", "sshd_config", "shell_profile", "suid_sgid"
	Path       string     `json:"path"`
	Entry      string     `json:"entry,omitempty"`
	SHA256     string     `json:"sha256,omitempty"`
	Mode       string     `json:"mode,omitempty"`
	Owner      string     `json:"owner,omitempty"`
	Line       int        `json:"line,omitempty"`
	ModifiedAt *time.Time `json:"modified_at,omitempty"`
	Suspicious bool       `json:"suspicious"`
	Reason     string     `json:"reason,omitempty"`
}

// AuthEvent captures a security-relevant authentication, sudo, or account mutation log event.
type AuthEvent struct {
	Timestamp time.Time `json:"timestamp"`
	RawTime   string    `json:"raw_time,omitempty"`
	EventType string    `json:"event_type"` // "ssh_accepted", "ssh_failed", "sudo_exec", "user_mgmt", "login_record"
	User      string    `json:"user,omitempty"`
	Target    string    `json:"target,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	Command   string    `json:"command,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Success   bool      `json:"success"`
}

// FileTimestamp captures MACB (mtime/ctime) metadata for critical identity and persistence files.
type FileTimestamp struct {
	Path  string    `json:"path"`
	MTime time.Time `json:"mtime"`
	CTime time.Time `json:"ctime"`
	Mode  string    `json:"mode,omitempty"`
	UID   int       `json:"uid"`
	GID   int       `json:"gid"`
	Size  int64     `json:"size_bytes"`
}

// Snapshot holds the complete structured and raw-sanitized forensic snapshot for a single host.
type Snapshot struct {
	TargetID       string               `json:"target_id"`
	Meta           HostForensicMeta     `json:"meta"`
	Processes      []ProcessRecord      `json:"processes,omitempty"`
	Sockets        []SocketProcessLink  `json:"sockets,omitempty"`
	Neighbors      []NeighborEntry      `json:"neighbors,omitempty"`
	KernelModules  []KernelModuleRecord `json:"kernel_modules,omitempty"`
	EBPFPrograms   []EBPFProgramRecord  `json:"ebpf_programs,omitempty"`
	Persistence    []PersistenceItem    `json:"persistence,omitempty"`
	ContainerDiffs []ContainerDiffItem  `json:"container_diffs,omitempty"`
	AuthEvents     []AuthEvent          `json:"auth_events,omitempty"`
	FileTimestamps []FileTimestamp      `json:"file_timestamps,omitempty"`
	AIServices     []AIServiceArtifact  `json:"ai_services,omitempty"`
	HostArtifacts  *HostArtifacts       `json:"host_artifacts,omitempty"`
	RawSections    map[string]string    `json:"raw_sections,omitempty"`

	// Unread lists the parts of the host that the collector returned nothing for.
	Unread []string `json:"unread,omitempty"`
	// EndedIn names the section in which the collector output broke off.
	EndedIn string `json:"ended_in,omitempty"`
}

// SanitizedCopy returns a deep-sanitized copy of Snapshot without raw section blobs, suitable for snapshot.json.
func (s Snapshot) SanitizedCopy() Snapshot {
	cp := s
	cp.RawSections = nil
	cp.Processes = make([]ProcessRecord, len(s.Processes))
	for i, p := range s.Processes {
		p.Args = SanitizeRawForensicText(p.Args)
		p.ExePath = SanitizeRawForensicText(p.ExePath)
		if len(p.Flags) > 0 {
			p.Flags = append([]string(nil), p.Flags...)
		}
		cp.Processes[i] = p
	}
	cp.Persistence = make([]PersistenceItem, len(s.Persistence))
	for i, item := range s.Persistence {
		item.Entry = SanitizeRawForensicText(item.Entry)
		cp.Persistence[i] = item
	}
	cp.AuthEvents = make([]AuthEvent, len(s.AuthEvents))
	for i, ev := range s.AuthEvents {
		ev.Command = SanitizeRawForensicText(ev.Command)
		ev.Detail = SanitizeRawForensicText(ev.Detail)
		cp.AuthEvents[i] = ev
	}
	cp.Sockets = append([]SocketProcessLink(nil), s.Sockets...)
	cp.Neighbors = append([]NeighborEntry(nil), s.Neighbors...)
	cp.KernelModules = append([]KernelModuleRecord(nil), s.KernelModules...)
	cp.EBPFPrograms = append([]EBPFProgramRecord(nil), s.EBPFPrograms...)
	cp.ContainerDiffs = append([]ContainerDiffItem(nil), s.ContainerDiffs...)
	cp.FileTimestamps = append([]FileTimestamp(nil), s.FileTimestamps...)
	cp.HostArtifacts = s.HostArtifacts.clone()
	cp.Unread = append([]string(nil), s.Unread...)
	if len(s.AIServices) > 0 {
		cp.AIServices = make([]AIServiceArtifact, len(s.AIServices))
		for i, a := range s.AIServices {
			cp.AIServices[i] = a.sanitized()
		}
	}
	return cp
}

// StreamRunner abstracts read-only script execution (e.g. over ephemeral SSH or local fixture).
type StreamRunner interface {
	RunForensicScript(ctx context.Context, target core.TargetConfig, script string) (string, error)
}

// ForensicCollector implements core.Collector for DFIR snapshot acquisition.
type ForensicCollector struct {
	CollectorID string
	Runner      StreamRunner
	HTTPClient  *http.Client
	// AIPolicy supplies the out-of-band capture hosts used while parsing the ai_services section.
	AIPolicy AIServicePolicy
}

// NewForensicCollector returns a read-only ForensicCollector.
func NewForensicCollector(runner StreamRunner, httpClient *http.Client) *ForensicCollector {
	return &ForensicCollector{
		CollectorID: ModuleName,
		Runner:      runner,
		HTTPClient:  httpClient,
		AIPolicy:    DefaultAIServicePolicy(),
	}
}

// ID returns the collector plugin identifier ("forensics").
func (c *ForensicCollector) ID() string {
	if strings.TrimSpace(c.CollectorID) != "" {
		return c.CollectorID
	}
	return ModuleName
}

// Collect implements core.Collector, returning sanitized forensic core.Facts.
func (c *ForensicCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	_, facts, err := c.CollectSnapshot(ctx, target)
	return facts, err
}

// CollectSnapshot runs the read-only forensic collection script (via Runner or --fixture-root)
// and enriches optional Docker Socket Proxy container diffs.
func (c *ForensicCollector) CollectSnapshot(ctx context.Context, target core.TargetConfig) (Snapshot, []core.Fact, error) {
	var rawOut string
	var err error

	switch {
	case c.Runner != nil:
		rawOut, err = c.Runner.RunForensicScript(ctx, target, CollectorScript())
	case strings.TrimSpace(target.FixturePath) != "":
		rawOut, err = runEmbeddedScriptOnFixture(ctx, target.FixturePath)
	case target.Type == core.TargetTypeLocal:
		root := strings.TrimSpace(target.LocalRoot)
		if root != "" && root != "/" {
			rawOut, err = runEmbeddedScriptOnFixture(ctx, root)
		} else {
			rawOut, err = runEmbeddedScriptLive(ctx)
		}
	default:
		return Snapshot{}, nil, errors.New("forensics: no StreamRunner or FixturePath configured for target")
	}
	if err != nil {
		return Snapshot{}, nil, err
	}

	snap, _, err := ParseForensicStreamWithPolicy(target.ID, rawOut, c.AIPolicy)
	if err != nil {
		return Snapshot{}, nil, err
	}

	if err := snap.AddContainerDiffs(ctx, c.HTTPClient, target.DockerProxyURL); err != nil {
		return Snapshot{}, nil, err
	}

	facts := SnapshotToFacts(c.ID(), snap.TargetID, snap)
	return snap, facts, nil
}

// CollectFromFixture executes the embedded kyuu-forensic-collect.sh script against fixtureRoot
// via `/bin/sh -s -- --fixture-root <dir>` (zero temporary script files written) and parses the result.
func CollectFromFixture(ctx context.Context, targetID, fixtureRoot string) (Snapshot, []core.Fact, error) {
	return CollectFromFixtureWithPolicy(ctx, targetID, fixtureRoot, DefaultAIServicePolicy())
}

// CollectFromFixtureWithPolicy is CollectFromFixture with the out-of-band capture hosts of policy.
func CollectFromFixtureWithPolicy(ctx context.Context, targetID, fixtureRoot string, policy AIServicePolicy) (Snapshot, []core.Fact, error) {
	if strings.TrimSpace(fixtureRoot) == "" {
		return Snapshot{}, nil, errors.New("forensics: fixtureRoot cannot be empty")
	}
	raw, err := runEmbeddedScriptOnFixture(ctx, fixtureRoot)
	if err != nil {
		return Snapshot{}, nil, err
	}
	return ParseForensicStreamWithPolicy(targetID, raw, policy)
}

func runEmbeddedScriptOnFixture(ctx context.Context, fixtureRoot string, extraArgs ...string) (string, error) {
	args := append([]string{"-s", "--", "--fixture-root", fixtureRoot}, extraArgs...)
	cmd := exec.CommandContext(ctx, "/bin/sh", args...)
	cmd.Stdin = CollectorScriptReader()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("forensics: collect script failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func runEmbeddedScriptLive(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-s")
	cmd.Stdin = CollectorScriptReader()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("forensics: live collect script failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

var (
	rawPEMBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rawPEMHeadRe  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rawURICredsRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)`)
	rawTokenRe    = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,})\b`)
	rawBearerRe   = regexp.MustCompile(`(?i)(\bBearer\s+)([^\s"';]+)`)
	rawCLIFlagRe  = regexp.MustCompile(`(?i)(--(?:password|passwd|secret|token|auth|key|keyfile|api-key|apikey|access-key|private-key)(?:\s+|=))([^\s"';]+)`)
	// frpc and frps take the tunnel token as "-t <token>" or "--token".
	rawFRPTokenRe = regexp.MustCompile(`(\bfrp[cs](?:\.exe)?\s(?:[^\n]*?\s)?-t[\s=]+)([^\s"';]+)`)
	rawKVSecretRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9_.-]+_pwd|[a-z0-9_.-]*(?:password|passwd|secret|api_key|api-key|apikey|access_token|auth_token|private_key|secret_key|client_secret|db_pass))\s*[:=]\s*)(['"]?[^\s"';#\[]\S*)`)
)

func shortDigestHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// SanitizeRawForensicText enforces a Go-side second-layer defense ensuring no inline secret values,
// private keys, URI passwords, or API tokens survive in parsed records or raw evidence artifacts.
func SanitizeRawForensicText(s string) string {
	if s == "" {
		return ""
	}
	out := rawPEMBlockRe.ReplaceAllStringFunc(s, func(m string) string {
		return "[REDACTED:sha256:" + shortDigestHex(m) + "]"
	})
	if rawPEMHeadRe.MatchString(out) {
		out = rawPEMHeadRe.ReplaceAllString(out, "[REDACTED:private_key_header]")
	}
	out = rawURICredsRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := rawURICredsRe.FindStringSubmatch(m)
		if len(parts) == 4 && !strings.HasPrefix(parts[2], "[REDACTED") {
			return parts[1] + "[REDACTED:sha256:" + shortDigestHex(parts[2]) + "]" + parts[3]
		}
		return m
	})
	out = rawTokenRe.ReplaceAllStringFunc(out, func(m string) string {
		return "[REDACTED:sha256:" + shortDigestHex(m) + "]"
	})
	out = rawBearerRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := rawBearerRe.FindStringSubmatch(m)
		if len(parts) == 3 && !strings.HasPrefix(parts[2], "[REDACTED") {
			return parts[1] + "[REDACTED:sha256:" + shortDigestHex(parts[2]) + "]"
		}
		return m
	})
	out = rawCLIFlagRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := rawCLIFlagRe.FindStringSubmatch(m)
		if len(parts) == 3 && !strings.HasPrefix(parts[2], "[REDACTED") {
			return parts[1] + "[REDACTED:sha256:" + shortDigestHex(parts[2]) + "]"
		}
		return m
	})
	out = rawFRPTokenRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := rawFRPTokenRe.FindStringSubmatch(m)
		if len(parts) == 3 && !strings.HasPrefix(parts[2], "[REDACTED") {
			return parts[1] + "[REDACTED:sha256:" + shortDigestHex(parts[2]) + "]"
		}
		return m
	})
	out = rawKVSecretRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := rawKVSecretRe.FindStringSubmatch(m)
		if len(parts) != 3 || strings.HasPrefix(parts[2], "[REDACTED") {
			return m
		}
		lhsLower := strings.ToLower(strings.TrimSpace(parts[1]))
		for _, safePrefix := range []string{"password_auth", "permit_empty_passwords", "nopasswd", "secret_type", "secret_kind", "secret_hash"} {
			if strings.HasPrefix(lhsLower, safePrefix) {
				return m
			}
		}
		return parts[1] + "[REDACTED:sha256:" + shortDigestHex(parts[2]) + "]"
	})
	return out
}

// SplitForensicSections splits a ===KYUU_FORENSIC:<section>=== stream into sanitized section strings.
func SplitForensicSections(raw string) map[string]string {
	sections := make(map[string]string)
	var curName string
	var buf strings.Builder

	flush := func() {
		if curName != "" {
			sections[curName] = SanitizeRawForensicText(buf.String())
		}
		buf.Reset()
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "===KYUU_FORENSIC:end===" {
			flush()
			curName = ""
			break
		}
		if strings.HasPrefix(trimmed, "===KYUU_FORENSIC:") && strings.HasSuffix(trimmed, "===") {
			flush()
			curName = strings.TrimSuffix(strings.TrimPrefix(trimmed, "===KYUU_FORENSIC:"), "===")
			continue
		}
		if curName != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections
}

// ParseForensicStream parses a `===KYUU_FORENSIC:<section>===` stream into a typed Snapshot and canonical []core.Fact.
func ParseForensicStream(targetID string, raw string) (Snapshot, []core.Fact, error) {
	return ParseForensicStreamWithPolicy(targetID, raw, DefaultAIServicePolicy())
}

// ParseForensicStreamWithPolicy is ParseForensicStream with the out-of-band capture hosts of policy
// applied to the ai_services section.
func ParseForensicStreamWithPolicy(targetID string, raw string, policy AIServicePolicy) (Snapshot, []core.Fact, error) {
	if !strings.Contains(raw, "===KYUU_FORENSIC:meta===") {
		if strings.Contains(raw, "===KYUU_META===") {
			return Snapshot{}, nil, ErrCollectorOnlyLogin
		}
		return Snapshot{}, nil, ErrMalformedForensicStream
	}

	// The ai_services section can carry encoded database copies; cut it out before generic
	// section handling so the copies are decoded only for read-only analysis and never stored.
	aiBlock, rest, aiFound := cutRawForensicSection(raw, "ai_services")
	sections := SplitForensicSections(rest)
	var aiArtifacts []AIServiceArtifact
	if aiFound {
		aiArtifacts, sections["ai_services"] = parseAIServicesSection(aiBlock, policy)
	}
	meta := parseMetaSection(sections["meta"], sections["meta_end"])

	resolvedTargetID := strings.TrimSpace(targetID)
	if resolvedTargetID == "" {
		resolvedTargetID = meta.Hostname
	}
	if resolvedTargetID == "" {
		resolvedTargetID = "unknown-target"
	}

	processes := parseProcessesSection(sections["processes"])
	procByPID := make(map[int]ProcessRecord, len(processes))
	for _, p := range processes {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
	}

	sockets, neighbors := parseNetworkSocketsSection(sections["network_sockets"], procByPID)
	kmods, ebpfProgs := parseKernelEBPFSection(sections["kernel_ebpf"])
	persistence := parsePersistenceSection(sections["persistence"])
	containerDiffs := parseContainerDiffsSection(sections["container_diffs"])
	authEvents, fileTimestamps := parseAuthTimelineSection(sections["auth_timeline"], meta.StartedAt)

	var hostArtifacts *HostArtifacts
	if block, ok := sections[sectionHostArtifacts]; ok {
		hostArtifacts, sections[sectionHostArtifacts] = parseHostArtifactsSection(block, processes)
	}

	// Normalize RawSections map to canonical section keys (merging meta_end into meta).
	rawSections := make(map[string]string, len(CanonicalSectionNames))
	for _, secName := range CanonicalSectionNames {
		if content, ok := sections[secName]; ok {
			if secName == "meta" && strings.TrimSpace(sections["meta_end"]) != "" {
				content = strings.TrimRight(content, "\n") + "\n" + strings.TrimSpace(sections["meta_end"]) + "\n"
			}
			rawSections[secName] = content
		}
	}

	snap := Snapshot{
		TargetID:       resolvedTargetID,
		Meta:           meta,
		Processes:      processes,
		Sockets:        sockets,
		Neighbors:      neighbors,
		KernelModules:  kmods,
		EBPFPrograms:   ebpfProgs,
		Persistence:    persistence,
		ContainerDiffs: containerDiffs,
		AuthEvents:     authEvents,
		FileTimestamps: fileTimestamps,
		AIServices:     aiArtifacts,
		HostArtifacts:  hostArtifacts,
		RawSections:    rawSections,
		EndedIn:        endedIn(raw),
	}
	snap.Unread = UnreadParts(snap)

	facts := SnapshotToFacts(ModuleName, resolvedTargetID, snap)
	return snap, facts, nil
}

// endedIn returns the last section of a stream without an end marker.
func endedIn(raw string) string {
	last := ""
	for line := range strings.Lines(raw) {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), "===KYUU_FORENSIC:")
		if !ok {
			continue
		}
		if name = strings.TrimSuffix(name, "==="); name == "end" {
			return ""
		}
		last = name
	}
	return core.SanitizeUntrustedText(last, 32)
}

// UnreadParts names the volatile parts that a snapshot has no data on. A running host always has processes
// and connections, and a host that people log in to has a login log.
func UnreadParts(s Snapshot) []string {
	const kernelThreads = 2
	var parts []string
	noPath := 0
	for _, p := range s.Processes {
		if p.ExePath == "unknown" && p.PID != kernelThreads && p.PPID != kernelThreads {
			noPath++
		}
	}
	switch {
	case len(s.Processes) == 0:
		parts = append(parts, "processes: no output")
	case noPath > 0:
		parts = append(parts, fmt.Sprintf("programs: path not readable for %d of %d processes", noPath, len(s.Processes)))
	}
	if !hasLines(s.RawSections["network_sockets"], "[connections]") {
		parts = append(parts, "connections: no output")
	}
	if !hasLines(s.RawSections["auth_timeline"], "[auth_events]") {
		parts = append(parts, "login log: no output")
	}
	return parts
}

// hasLines reports whether a section has data under marker, which also covers the lines before any marker.
func hasLines(section, marker string) bool {
	current := marker
	for line := range strings.Lines(section) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			current = line
		case line != "" && current == marker:
			return true
		}
	}
	return false
}

// Empty reports whether the snapshot has no data from the host.
func (s Snapshot) Empty() bool {
	h := s.HostArtifacts
	return len(s.Processes)+len(s.Sockets)+len(s.Neighbors)+len(s.KernelModules)+len(s.EBPFPrograms)+len(s.Persistence)+
		len(s.ContainerDiffs)+len(s.AuthEvents)+len(s.FileTimestamps)+len(s.AIServices) == 0 &&
		(h == nil || h.ScriptsListed+len(h.Named)+len(h.Database)+len(h.Names) == 0)
}

func parseMetaSection(metaBlock, metaEndBlock string) HostForensicMeta {
	kv := parseKVLines(metaBlock)
	endKV := parseKVLines(metaEndBlock)
	for k, v := range endKV {
		kv[k] = v
	}

	now := time.Now().UTC()
	startedAt := now
	if ts, ok := parseUTCOrFlexibleTime(kv["started_at"], now.Year()); ok {
		startedAt = ts.UTC()
	}
	completedAt := startedAt
	if ts, ok := parseUTCOrFlexibleTime(kv["completed_at"], startedAt.Year()); ok {
		completedAt = ts.UTC()
	}
	if completedAt.Before(startedAt) {
		completedAt = startedAt
	}

	ver := kv["collector_version"]
	if ver == "" {
		ver = "1.0.0"
	}
	host := core.SanitizeUntrustedText(kv["hostname"], 128)
	if host == "" {
		host = "unknown"
	}
	bootID := core.SanitizeUntrustedText(kv["boot_id"], 128)
	if bootID == "" {
		bootID = "unavailable"
	}

	return HostForensicMeta{
		Hostname:         host,
		BootID:           bootID,
		Uname:            core.SanitizeUntrustedText(kv["uname"], 256),
		OSID:             core.SanitizeUntrustedText(kv["os_id"], 64),
		OSVersion:        core.SanitizeUntrustedText(kv["os_version"], 64),
		CollectorVersion: core.SanitizeUntrustedText(ver, 64),
		StartedAt:        startedAt,
		CompletedAt:      completedAt,
	}
}

func parseProcessesSection(block string) []ProcessRecord {
	var out []ProcessRecord
	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "PROC\t") {
			rec, ok := parseStructuredProcLine(line)
			if ok {
				out = append(out, rec)
			}
			continue
		}
		// Fallback for plain `ps` lines: PID PPID UID USER ETIME COMM ARGS...
		fields := strings.Fields(line)
		if len(fields) >= 6 {
			pid, err1 := strconv.Atoi(fields[0])
			ppid, err2 := strconv.Atoi(fields[1])
			if err1 == nil && err2 == nil && pid > 0 {
				uid, _ := strconv.Atoi(fields[2])
				user := core.SanitizeUntrustedText(fields[3], 64)
				etime := core.SanitizeUntrustedText(fields[4], 64)
				comm := core.SanitizeUntrustedText(fields[5], 128)
				args := comm
				if len(fields) > 6 {
					args = SanitizeRawForensicText(strings.Join(fields[6:], " "))
				}
				rec := ProcessRecord{
					PID:     pid,
					PPID:    ppid,
					UID:     uid,
					User:    user,
					Elapsed: etime,
					Comm:    comm,
					Args:    core.SanitizeUntrustedText(args, 512),
					ExePath: firstTokenPath(args),
				}
				enrichProcessFlags(&rec)
				out = append(out, rec)
			}
		}
	}
	return out
}

func parseStructuredProcLine(line string) (ProcessRecord, bool) {
	parts := strings.Split(line, "\t")
	if len(parts) < 2 || parts[0] != "PROC" {
		return ProcessRecord{}, false
	}
	kv := make(map[string]string, len(parts)-1)
	for _, part := range parts[1:] {
		if k, v, ok := strings.Cut(part, "="); ok {
			kv[k] = v
		}
	}
	pid, err := strconv.Atoi(strings.TrimSpace(kv["pid"]))
	if err != nil || pid <= 0 {
		return ProcessRecord{}, false
	}
	ppid, _ := strconv.Atoi(strings.TrimSpace(kv["ppid"]))
	uid, _ := strconv.Atoi(strings.TrimSpace(kv["uid"]))

	var flags []string
	if rawFlags := strings.TrimSpace(kv["flags"]); rawFlags != "" && rawFlags != "none" {
		for _, f := range strings.Split(rawFlags, ",") {
			if tf := strings.TrimSpace(f); tf != "" && tf != "none" {
				flags = appendUniqueStr(flags, tf)
			}
		}
	}

	hashVal := strings.TrimSpace(kv["sha256"])
	if hashVal == "none" || hashVal == "unreadable" || hashVal == "unavailable" {
		hashVal = ""
	}

	rec := ProcessRecord{
		PID:       pid,
		PPID:      ppid,
		UID:       uid,
		User:      core.SanitizeUntrustedText(kv["user"], 64),
		StartTime: core.SanitizeUntrustedText(kv["start"], 64),
		Elapsed:   core.SanitizeUntrustedText(kv["etime"], 64),
		Comm:      core.SanitizeUntrustedText(kv["comm"], 128),
		Args:      core.SanitizeUntrustedText(SanitizeRawForensicText(kv["args"]), 512),
		ExePath:   core.SanitizeUntrustedText(SanitizeRawForensicText(kv["exe"]), 256),
		Flags:     flags,
		SHA256:    core.SanitizeUntrustedText(hashVal, 64),
	}
	enrichProcessFlags(&rec)
	return rec, true
}

// dataDirs hold no installed programs, so a program that was started there is not one that an update replaced.
var dataDirs = []string{"/tmp/", "/var/tmp/", "/dev/", "/run/", "/var/run/", "/proc/", "/sys/", "/var/log/", "/var/spool/", "/var/cache/"}

func enrichProcessFlags(rec *ProcessRecord) {
	inDataDir := slices.ContainsFunc(dataDirs, func(dir string) bool { return strings.HasPrefix(rec.ExePath, dir) })
	if slices.Contains(rec.Flags, "replaced") && !inDataDir {
		rec.Replaced = true
		rec.ExePath = strings.TrimSuffix(rec.ExePath, " (deleted)")
	}
	exeLower := strings.ToLower(strings.TrimSpace(rec.ExePath))
	if strings.Contains(exeLower, "(deleted)") {
		rec.Deleted = true
		rec.Flags = appendUniqueStr(rec.Flags, "deleted")
	}
	if strings.HasPrefix(exeLower, "memfd:") || strings.HasPrefix(exeLower, "/memfd:") || strings.Contains(exeLower, "memfd:") {
		rec.Memfd = true
		rec.Flags = appendUniqueStr(rec.Flags, "memfd")
	}
	cleanExe := strings.TrimSpace(strings.TrimSuffix(exeLower, "(deleted)"))
	switch {
	case strings.HasPrefix(cleanExe, "/tmp/"):
		rec.SuspiciousPath = true
		rec.Flags = appendUniqueStr(rec.Flags, "tmp_exec")
	case strings.HasPrefix(cleanExe, "/var/tmp/"):
		rec.SuspiciousPath = true
		rec.Flags = appendUniqueStr(rec.Flags, "var_tmp_exec")
	case strings.HasPrefix(cleanExe, "/dev/shm/"):
		rec.SuspiciousPath = true
		rec.Flags = appendUniqueStr(rec.Flags, "dev_shm_exec")
	}
	for _, f := range rec.Flags {
		switch f {
		case "deleted":
			rec.Deleted = true
		case "memfd":
			rec.Memfd = true
		case "tmp_exec", "var_tmp_exec", "dev_shm_exec":
			rec.SuspiciousPath = true
		}
	}
	if rec.Deleted || rec.Memfd {
		rec.SuspiciousPath = true
	}
}

var (
	ssUsersProcRe = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	ssPidOnlyRe   = regexp.MustCompile(`pid=(\d+)`)
)

func parseNetworkSocketsSection(block string, procByPID map[int]ProcessRecord) ([]SocketProcessLink, []NeighborEntry) {
	var sockets []SocketProcessLink
	var neighbors []NeighborEntry
	mode := "connections"

	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[connections]":
			mode = "connections"
			continue
		case "[neighbors]":
			mode = "neighbors"
			continue
		}
		if mode == "neighbors" {
			if nb, ok := parseNeighborLine(line); ok {
				neighbors = append(neighbors, nb)
			}
			continue
		}
		if sock, ok := parseSocketLine(line, procByPID); ok {
			sockets = append(sockets, sock)
		}
	}
	return sockets, neighbors
}

func parseSocketLine(line string, procByPID map[int]ProcessRecord) (SocketProcessLink, bool) {
	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "netid ") || strings.HasPrefix(lower, "proto ") || strings.HasPrefix(lower, "active internet") {
		return SocketProcessLink{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return SocketProcessLink{}, false
	}

	var proto, state, localTok, remoteTok, procRest string
	f0Lower := strings.ToLower(fields[0])

	switch {
	case strings.HasPrefix(f0Lower, "tcp") || strings.HasPrefix(f0Lower, "udp"):
		proto = normalizeProto(f0Lower)
		// Could be `ss -tupna`: tcp ESTAB 0 0 local remote [users:...]
		// Or `netstat -tupna`: tcp 0 0 local remote ESTABLISHED 1234/prog
		if isDigits(fields[1]) && isDigits(fields[2]) {
			// netstat layout
			localTok = fields[3]
			remoteTok = fields[4]
			if len(fields) >= 6 {
				if strings.Contains(fields[5], "/") || fields[5] == "-" {
					state = "UNCONN"
					procRest = strings.Join(fields[5:], " ")
				} else {
					state = strings.ToUpper(fields[5])
					if len(fields) >= 7 {
						procRest = strings.Join(fields[6:], " ")
					}
				}
			}
		} else if len(fields) >= 6 && isDigits(fields[2]) && isDigits(fields[3]) {
			// ss layout
			state = strings.ToUpper(fields[1])
			localTok = fields[4]
			remoteTok = fields[5]
			if len(fields) >= 7 {
				procRest = strings.Join(fields[6:], " ")
			}
		} else {
			return SocketProcessLink{}, false
		}
	case isSSStateToken(fields[0]) && len(fields) >= 5 && isDigits(fields[1]) && isDigits(fields[2]):
		// `ss -tuna` without Netid column: ESTAB 0 0 local remote users:...
		proto = "tcp"
		state = strings.ToUpper(fields[0])
		localTok = fields[3]
		remoteTok = fields[4]
		if len(fields) >= 6 {
			procRest = strings.Join(fields[5:], " ")
		}
	default:
		return SocketProcessLink{}, false
	}

	lAddr, lPort, ok1 := splitHostPortToken(localTok)
	rAddr, rPort, ok2 := splitHostPortToken(remoteTok)
	if !ok1 || !ok2 {
		return SocketProcessLink{}, false
	}

	pid, pname := parseSocketOwner(procRest)
	var exePath, user string
	if pid > 0 {
		if proc, exists := procByPID[pid]; exists {
			if pname == "" {
				pname = proc.Comm
			}
			exePath = proc.ExePath
			user = proc.User
		}
	}

	return SocketProcessLink{
		Proto:       proto,
		State:       state,
		LocalAddr:   lAddr,
		LocalPort:   lPort,
		RemoteAddr:  rAddr,
		RemotePort:  rPort,
		PID:         pid,
		ProcessName: core.SanitizeUntrustedText(pname, 128),
		ExePath:     core.SanitizeUntrustedText(exePath, 256),
		User:        core.SanitizeUntrustedText(user, 64),
	}, true
}

func parseSocketOwner(rest string) (int, string) {
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "-" {
		return 0, ""
	}
	if m := ssUsersProcRe.FindStringSubmatch(rest); len(m) == 3 {
		pid, _ := strconv.Atoi(m[2])
		return pid, m[1]
	}
	if m := ssPidOnlyRe.FindStringSubmatch(rest); len(m) == 2 {
		pid, _ := strconv.Atoi(m[1])
		return pid, ""
	}
	// netstat `4112/nc` or `4112/nginx: worker`
	first := strings.Fields(rest)[0]
	if pidStr, prog, ok := strings.Cut(first, "/"); ok && isDigits(pidStr) {
		pid, _ := strconv.Atoi(pidStr)
		return pid, strings.TrimSuffix(prog, ":")
	}
	return 0, ""
}

func parseNeighborLine(line string) (NeighborEntry, bool) {
	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "ip address") {
		return NeighborEntry{}, false
	}
	fields := strings.Fields(line)
	if len(fields) < 3 {
		return NeighborEntry{}, false
	}
	// `ip neigh` format: 10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
	if len(fields) >= 4 && fields[1] == "dev" {
		nb := NeighborEntry{
			IPAddress: core.SanitizeUntrustedText(fields[0], 64),
			Device:    core.SanitizeUntrustedText(fields[2], 32),
			State:     core.SanitizeUntrustedText(fields[len(fields)-1], 32),
		}
		for i := 3; i+1 < len(fields); i++ {
			if fields[i] == "lladdr" {
				nb.MAC = core.SanitizeUntrustedText(fields[i+1], 32)
				break
			}
		}
		return nb, true
	}
	// `/proc/net/arp` format: 10.0.0.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0
	if len(fields) >= 6 && strings.HasPrefix(fields[1], "0x") {
		return NeighborEntry{
			IPAddress: core.SanitizeUntrustedText(fields[0], 64),
			MAC:       core.SanitizeUntrustedText(fields[3], 32),
			Device:    core.SanitizeUntrustedText(fields[5], 32),
			State:     "ARP",
		}, true
	}
	return NeighborEntry{}, false
}

func parseKernelEBPFSection(block string) ([]KernelModuleRecord, []EBPFProgramRecord) {
	var kmods []KernelModuleRecord
	var ebpf []EBPFProgramRecord
	mode := "kernel_modules"

	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[kernel_modules]":
			mode = "kernel_modules"
			continue
		case "[ebpf_programs]":
			mode = "ebpf_programs"
			continue
		}
		if mode == "kernel_modules" {
			fields := strings.Fields(line)
			if len(fields) < 2 || strings.EqualFold(fields[0], "Module") {
				continue
			}
			sz, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				continue
			}
			var used int
			if len(fields) >= 3 {
				used, _ = strconv.Atoi(fields[2])
			}
			var flags string
			if len(fields) >= 5 {
				flags = core.SanitizeUntrustedText(fields[4], 64)
			}
			kmods = append(kmods, KernelModuleRecord{
				Name:      core.SanitizeUntrustedText(fields[0], 128),
				SizeBytes: sz,
				UsedBy:    used,
				Flags:     flags,
			})
			continue
		}

		// bpftool prog show line: `12: kprobe  name hide_pid  tag a1b2c3d4e5f60718  gpl`
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.HasSuffix(fields[0], ":") {
			idStr := strings.TrimSuffix(fields[0], ":")
			id, err := strconv.Atoi(idStr)
			if err != nil {
				continue
			}
			rec := EBPFProgramRecord{
				ID:       id,
				ProgType: core.SanitizeUntrustedText(fields[1], 64),
				Raw:      core.SanitizeUntrustedText(line, 256),
			}
			for i := 2; i+1 < len(fields); i++ {
				switch fields[i] {
				case "name":
					rec.Name = core.SanitizeUntrustedText(fields[i+1], 128)
				case "tag":
					rec.Tag = core.SanitizeUntrustedText(fields[i+1], 64)
				}
			}
			ebpf = append(ebpf, rec)
		}
	}
	return kmods, ebpf
}

func parsePersistenceSection(block string) []PersistenceItem {
	var out []PersistenceItem
	mode := ""
	unitHashes := make(map[string]string)
	unitMTimes := make(map[string]*time.Time)
	cronHashes := make(map[string]string)
	profileHashes := make(map[string]string)
	var preloadFileHash string

	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			mode = strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			continue
		}

		if strings.Contains(line, "\t") {
			parts := strings.Split(line, "\t")
			tag := parts[0]
			kv := parseTabKV(parts[1:])
			p := core.SanitizeUntrustedText(kv["path"], 256)
			entry := core.SanitizeUntrustedText(SanitizeRawForensicText(kv["entry"]), 512)

			switch tag {
			case "PRELOAD_FILE":
				preloadFileHash = core.SanitizeUntrustedText(kv["sha256"], 64)
			case "PRELOAD_ENTRY":
				if entry != "" {
					out = append(out, PersistenceItem{
						Kind:       "ld_so_preload",
						Path:       defaultStr(p, "/etc/ld.so.preload"),
						Entry:      entry,
						SHA256:     preloadFileHash,
						Suspicious: true,
						Reason:     "non-empty /etc/ld.so.preload dynamic linker hook (T1574.006)",
					})
				}
			case "CRON_FILE":
				cronHashes[p] = core.SanitizeUntrustedText(kv["sha256"], 64)
			case "CRON_ENTRY":
				susp, reason := classifyPersistenceCommand("cron", entry)
				out = append(out, PersistenceItem{
					Kind:       "cron",
					Path:       p,
					Entry:      entry,
					SHA256:     cronHashes[p],
					Suspicious: susp,
					Reason:     reason,
				})
			case "SYSTEMD_UNIT":
				unitHashes[p] = core.SanitizeUntrustedText(kv["sha256"], 64)
				if sec, err := strconv.ParseInt(strings.TrimSpace(kv["mtime"]), 10, 64); err == nil && sec > 0 {
					ts := time.Unix(sec, 0).UTC()
					unitMTimes[p] = &ts
				}
			case "SYSTEMD_DIRECTIVE":
				susp, reason := classifyPersistenceCommand("systemd_unit", entry)
				out = append(out, PersistenceItem{
					Kind:       "systemd_unit",
					Path:       p,
					Entry:      entry,
					SHA256:     unitHashes[p],
					ModifiedAt: unitMTimes[p],
					Suspicious: susp,
					Reason:     reason,
				})
			case "SSHD_DIRECTIVE":
				susp, reason := classifySSHDirective(entry)
				out = append(out, PersistenceItem{
					Kind:       "sshd_config",
					Path:       defaultStr(p, "/etc/ssh/sshd_config"),
					Entry:      entry,
					Suspicious: susp,
					Reason:     reason,
				})
			case "PROFILE_FILE":
				profileHashes[p] = core.SanitizeUntrustedText(kv["sha256"], 64)
			case "PROFILE_ANOMALY":
				ln, _ := strconv.Atoi(kv["line"])
				susp, reason := classifyShellProfileEntry(entry)
				out = append(out, PersistenceItem{
					Kind:       "shell_profile",
					Path:       p,
					Entry:      entry,
					Line:       ln,
					SHA256:     profileHashes[p],
					Suspicious: susp,
					Reason:     reason,
				})
			case "SUID_FILE":
				susp, reason := classifySUIDPath(p)
				out = append(out, PersistenceItem{
					Kind:       "suid_sgid",
					Path:       p,
					Mode:       core.SanitizeUntrustedText(kv["mode"], 32),
					Owner:      core.SanitizeUntrustedText(kv["owner"], 64),
					SHA256:     core.SanitizeUntrustedText(kv["sha256"], 64),
					Suspicious: susp,
					Reason:     reason,
				})
			}
			continue
		}

		// Plain-line fallback inside [ld_so_preload] or [cron]
		switch mode {
		case "ld_so_preload":
			out = append(out, PersistenceItem{
				Kind:       "ld_so_preload",
				Path:       "/etc/ld.so.preload",
				Entry:      core.SanitizeUntrustedText(SanitizeRawForensicText(line), 512),
				SHA256:     preloadFileHash,
				Suspicious: true,
				Reason:     "non-empty /etc/ld.so.preload dynamic linker hook (T1574.006)",
			})
		case "cron":
			safeEntry := core.SanitizeUntrustedText(SanitizeRawForensicText(line), 512)
			susp, reason := classifyPersistenceCommand("cron", safeEntry)
			out = append(out, PersistenceItem{
				Kind:       "cron",
				Path:       "/etc/crontab",
				Entry:      safeEntry,
				Suspicious: susp,
				Reason:     reason,
			})
		}
	}
	return out
}

func classifyPersistenceCommand(kind, entry string) (bool, string) {
	lower := strings.ToLower(entry)
	switch {
	case (strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ")) &&
		(strings.Contains(lower, "| sh") || strings.Contains(lower, "|sh") ||
			strings.Contains(lower, "| bash") || strings.Contains(lower, "|bash") ||
			strings.Contains(lower, "| dash") || strings.Contains(lower, "|dash")):
		return true, fmt.Sprintf("%s downloads and pipes remote payload directly into shell", kind)
	case strings.Contains(lower, "base64 -d") || strings.Contains(lower, "base64 --decode"):
		return true, fmt.Sprintf("%s executes base64-decoded payload", kind)
	case strings.Contains(lower, "/dev/shm/") || strings.Contains(lower, "/tmp/") || strings.Contains(lower, "/var/tmp/"):
		return true, fmt.Sprintf("%s executes payload from volatile world-writable path (/tmp, /var/tmp, or /dev/shm)", kind)
	case strings.Contains(lower, "/dev/tcp/") || strings.Contains(lower, "nc -e") || strings.Contains(lower, "ncat -e") ||
		strings.Contains(lower, "bash -i") || strings.Contains(lower, "socat "):
		return true, fmt.Sprintf("%s spawns interactive reverse shell or raw socket relay", kind)
	case strings.Contains(lower, "ld_preload="):
		return true, fmt.Sprintf("%s injects LD_PRELOAD shared library", kind)
	default:
		return false, ""
	}
}

func classifySSHDirective(entry string) (bool, string) {
	fields := strings.Fields(entry)
	if len(fields) < 2 {
		return false, ""
	}
	directive := strings.ToLower(fields[0])
	val := fields[1]
	valLower := strings.ToLower(val)
	if directive == "authorizedkeyscommand" && valLower != "none" {
		if strings.HasPrefix(valLower, "/tmp/") || strings.HasPrefix(valLower, "/var/tmp/") || strings.HasPrefix(valLower, "/dev/shm/") {
			return true, "sshd AuthorizedKeysCommand points to volatile world-writable directory"
		}
		return true, "sshd AuthorizedKeysCommand configured — verify binary integrity and ownership"
	}
	return false, ""
}

func classifyShellProfileEntry(entry string) (bool, string) {
	lower := strings.ToLower(entry)
	if strings.Contains(lower, "ld_preload") {
		return true, "shell profile injects LD_PRELOAD hook"
	}
	if susp, reason := classifyPersistenceCommand("shell_profile", entry); susp {
		return true, reason
	}
	if strings.Contains(lower, "alias sudo=") || strings.Contains(lower, "nc ") || strings.Contains(lower, "ncat ") {
		return true, "shell profile contains credential hijack or network relay command"
	}
	return false, ""
}

func classifySUIDPath(p string) (bool, string) {
	lower := strings.ToLower(p)
	switch {
	case strings.HasPrefix(lower, "/tmp/"), strings.HasPrefix(lower, "/var/tmp/"), strings.HasPrefix(lower, "/dev/shm/"):
		return true, "SUID/SGID privilege-escalation binary planted in volatile world-writable directory"
	case strings.HasPrefix(lower, "/opt/"), strings.HasPrefix(lower, "/usr/local/bin/"):
		return true, "non-standard SUID/SGID binary in local/opt directory"
	default:
		return false, ""
	}
}

func parseContainerDiffsSection(block string) []ContainerDiffItem {
	if strings.TrimSpace(block) == "" {
		return nil
	}
	var out []ContainerDiffItem
	var curContainer, curFormat string
	var buf strings.Builder

	flushBlock := func() {
		payload := strings.TrimSpace(buf.String())
		buf.Reset()
		if payload == "" {
			return
		}
		cid := curContainer
		if cid == "" {
			cid = "container"
		}
		if curFormat == "docker_changes_json" || strings.HasPrefix(payload, "[") {
			if items, err := ParseDockerChangesJSON(cid, cid, "", []byte(payload)); err == nil {
				out = append(out, items...)
				return
			}
		}
		out = append(out, ParseDockerDiffText(cid, cid, "", payload)...)
	}

	for _, rawLine := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "[container=") && strings.HasSuffix(trimmed, "]") {
			flushBlock()
			curContainer = ""
			curFormat = ""
			inner := strings.TrimSuffix(strings.TrimPrefix(trimmed, "["), "]")
			for _, tok := range strings.Fields(inner) {
				if k, v, ok := strings.Cut(tok, "="); ok {
					switch k {
					case "container":
						curContainer = v
					case "format":
						curFormat = v
					}
				}
			}
			continue
		}
		buf.WriteString(rawLine)
		buf.WriteByte('\n')
	}
	flushBlock()
	return out
}

var (
	sshAcceptedRe = regexp.MustCompile(`sshd(?:\[\d+\])?:\s+Accepted\s+\S+\s+for\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)`)
	sshFailedRe   = regexp.MustCompile(`sshd(?:\[\d+\])?:\s+Failed\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([0-9a-fA-F:.]+)`)
	sshInvalidRe  = regexp.MustCompile(`sshd(?:\[\d+\])?:\s+Invalid user\s+(\S+)\s+from\s+([0-9a-fA-F:.]+)`)
	sudoExecRe    = regexp.MustCompile(`sudo(?:\[\d+\])?:\s+(\S+)\s*:\s*.*?\bUSER=(\S+)\s*;\s*COMMAND=(.+)$`)
	userMgmtRe    = regexp.MustCompile(`(useradd|usermod|userdel|groupadd|passwd|chpasswd)(?:\[\d+\])?:\s+(.+)$`)
	nameFieldRe   = regexp.MustCompile(`name=([A-Za-z0-9_.-]+)`)
	syslogTsRe    = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+`)
)

func parseAuthTimelineSection(block string, refTime time.Time) ([]AuthEvent, []FileTimestamp) {
	if refTime.IsZero() {
		refTime = time.Now().UTC()
	}
	var events []AuthEvent
	var timestamps []FileTimestamp
	seenPaths := make(map[string]int)
	mode := "auth_events"

	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "[auth_events]":
			mode = "auth_events"
			continue
		case "[last_logins]":
			mode = "last_logins"
			continue
		case "[file_timestamps]":
			mode = "file_timestamps"
			continue
		}

		if strings.HasPrefix(line, "MACB\t") || mode == "file_timestamps" {
			if ft, ok := parseMACBLine(line); ok {
				if idx, dup := seenPaths[ft.Path]; dup {
					timestamps[idx] = ft
				} else {
					seenPaths[ft.Path] = len(timestamps)
					timestamps = append(timestamps, ft)
				}
			}
			continue
		}

		if mode == "auth_events" {
			if ev, ok := parseAuthEventLine(line, refTime); ok {
				events = append(events, ev)
			}
		}
	}
	return events, timestamps
}

func parseAuthEventLine(line string, refTime time.Time) (AuthEvent, bool) {
	ts, rawTs := extractLogTimestamp(line, refTime)
	safeLine := SanitizeRawForensicText(line)

	if m := sshAcceptedRe.FindStringSubmatch(safeLine); len(m) == 3 {
		return AuthEvent{
			Timestamp: ts,
			RawTime:   rawTs,
			EventType: "ssh_accepted",
			User:      core.SanitizeUntrustedText(m[1], 64),
			SourceIP:  core.SanitizeUntrustedText(m[2], 64),
			Detail:    core.SanitizeUntrustedText(safeLine, 300),
			Success:   true,
		}, true
	}
	if m := sshFailedRe.FindStringSubmatch(safeLine); len(m) == 3 {
		return AuthEvent{
			Timestamp: ts,
			RawTime:   rawTs,
			EventType: "ssh_failed",
			User:      core.SanitizeUntrustedText(m[1], 64),
			SourceIP:  core.SanitizeUntrustedText(m[2], 64),
			Detail:    core.SanitizeUntrustedText(safeLine, 300),
			Success:   false,
		}, true
	}
	if m := sshInvalidRe.FindStringSubmatch(safeLine); len(m) == 3 {
		return AuthEvent{
			Timestamp: ts,
			RawTime:   rawTs,
			EventType: "ssh_failed",
			User:      core.SanitizeUntrustedText(m[1], 64),
			SourceIP:  core.SanitizeUntrustedText(m[2], 64),
			Detail:    core.SanitizeUntrustedText(safeLine, 300),
			Success:   false,
		}, true
	}
	if m := sudoExecRe.FindStringSubmatch(safeLine); len(m) == 4 {
		return AuthEvent{
			Timestamp: ts,
			RawTime:   rawTs,
			EventType: "sudo_exec",
			User:      core.SanitizeUntrustedText(m[1], 64),
			Target:    core.SanitizeUntrustedText(m[2], 64),
			Command:   core.SanitizeUntrustedText(strings.TrimSpace(m[3]), 300),
			Detail:    core.SanitizeUntrustedText(safeLine, 300),
			Success:   true,
		}, true
	}
	if m := userMgmtRe.FindStringSubmatch(safeLine); len(m) == 3 {
		user := ""
		if nm := nameFieldRe.FindStringSubmatch(m[2]); len(nm) == 2 {
			user = nm[1]
		}
		return AuthEvent{
			Timestamp: ts,
			RawTime:   rawTs,
			EventType: "user_mgmt",
			User:      core.SanitizeUntrustedText(user, 64),
			Command:   core.SanitizeUntrustedText(m[1], 32),
			Detail:    core.SanitizeUntrustedText(strings.TrimSpace(m[2]), 300),
			Success:   true,
		}, true
	}
	return AuthEvent{}, false
}

func extractLogTimestamp(line string, refTime time.Time) (time.Time, string) {
	fields := strings.Fields(line)
	if len(fields) > 0 {
		if ts, ok := parseUTCOrFlexibleTime(fields[0], refTime.Year()); ok {
			return ts.UTC(), fields[0]
		}
	}
	if m := syslogTsRe.FindStringSubmatch(line); len(m) == 2 {
		rawTs := m[1]
		if parsed, err := time.Parse("Jan _2 15:04:05", rawTs); err == nil {
			candidate := time.Date(refTime.UTC().Year(), parsed.Month(), parsed.Day(), parsed.Hour(), parsed.Minute(), parsed.Second(), 0, time.UTC)
			if candidate.After(refTime.UTC().Add(24 * time.Hour)) {
				candidate = candidate.AddDate(-1, 0, 0)
			}
			return candidate, rawTs
		}
	}
	return refTime.UTC(), ""
}

func parseMACBLine(line string) (FileTimestamp, bool) {
	if !strings.HasPrefix(line, "MACB\t") {
		return FileTimestamp{}, false
	}
	kv := parseTabKV(strings.Split(line, "\t")[1:])
	p := core.SanitizeUntrustedText(kv["path"], 256)
	if p == "" {
		return FileTimestamp{}, false
	}
	mSec, err1 := strconv.ParseInt(strings.TrimSpace(kv["mtime"]), 10, 64)
	cSec, err2 := strconv.ParseInt(strings.TrimSpace(kv["ctime"]), 10, 64)
	if err1 != nil && err2 != nil {
		return FileTimestamp{}, false
	}
	if err1 != nil {
		mSec = cSec
	}
	if err2 != nil {
		cSec = mSec
	}
	uid, _ := strconv.Atoi(strings.TrimSpace(kv["uid"]))
	gid, _ := strconv.Atoi(strings.TrimSpace(kv["gid"]))
	sz, _ := strconv.ParseInt(strings.TrimSpace(kv["size"]), 10, 64)

	return FileTimestamp{
		Path:  p,
		MTime: time.Unix(mSec, 0).UTC(),
		CTime: time.Unix(cSec, 0).UTC(),
		Mode:  core.SanitizeUntrustedText(kv["mode"], 32),
		UID:   uid,
		GID:   gid,
		Size:  sz,
	}, true
}

// SnapshotToFacts converts a structured forensic Snapshot into canonical core.Fact records
// with deterministic IDs and core.SanitizeEvidence protection.
func SnapshotToFacts(collectorID, targetID string, snap Snapshot) []core.Fact {
	cid := strings.TrimSpace(collectorID)
	if cid == "" {
		cid = ModuleName
	}
	tid := strings.TrimSpace(targetID)
	if tid == "" {
		tid = snap.TargetID
	}
	if tid == "" {
		tid = snap.Meta.Hostname
	}
	collectedAt := snap.Meta.CompletedAt.UTC()
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	}

	var facts []core.Fact
	addFact := func(kind, key string, data map[string]any) {
		f := core.NewFact(cid, tid, kind, key, data)
		f.CollectedAt = collectedAt
		facts = append(facts, f)
	}

	addFact(FactForensicMeta, snap.Meta.Hostname, map[string]any{
		"hostname":          snap.Meta.Hostname,
		"boot_id":           snap.Meta.BootID,
		"uname":             snap.Meta.Uname,
		"os_id":             snap.Meta.OSID,
		"os_version":        snap.Meta.OSVersion,
		"collector_version": snap.Meta.CollectorVersion,
		"started_at":        snap.Meta.StartedAt.UTC().Format(time.RFC3339),
		"completed_at":      snap.Meta.CompletedAt.UTC().Format(time.RFC3339),
	})

	for _, p := range snap.Processes {
		addFact(FactForensicProcess, fmt.Sprintf("pid:%d", p.PID), map[string]any{
			"pid":             p.PID,
			"ppid":            p.PPID,
			"uid":             p.UID,
			"user":            p.User,
			"start_time":      p.StartTime,
			"elapsed":         p.Elapsed,
			"comm":            p.Comm,
			"args":            p.Args,
			"exe_path":        p.ExePath,
			"flags":           p.Flags,
			"deleted":         p.Deleted,
			"memfd":           p.Memfd,
			"replaced":        p.Replaced,
			"suspicious_path": p.SuspiciousPath,
			"exe_sha256":      p.SHA256,
		})
	}

	for i, s := range snap.Sockets {
		key := fmt.Sprintf("%s:%s:%d->%s:%d:%d:%d", s.Proto, s.LocalAddr, s.LocalPort, s.RemoteAddr, s.RemotePort, s.PID, i)
		addFact(FactForensicSocket, key, map[string]any{
			"proto":        s.Proto,
			"state":        s.State,
			"local_addr":   s.LocalAddr,
			"local_port":   s.LocalPort,
			"remote_addr":  s.RemoteAddr,
			"remote_port":  s.RemotePort,
			"pid":          s.PID,
			"process_name": s.ProcessName,
			"exe_path":     s.ExePath,
			"user":         s.User,
		})
	}

	for _, nb := range snap.Neighbors {
		addFact(FactForensicNeighbor, nb.IPAddress+":"+nb.Device, map[string]any{
			"ip_address": nb.IPAddress,
			"device":     nb.Device,
			"mac":        nb.MAC,
			"state":      nb.State,
		})
	}

	for _, km := range snap.KernelModules {
		addFact(FactForensicKernelModule, km.Name, map[string]any{
			"name":       km.Name,
			"size_bytes": km.SizeBytes,
			"used_by":    km.UsedBy,
			"flags":      km.Flags,
		})
	}

	for _, prog := range snap.EBPFPrograms {
		addFact(FactForensicEBPFProgram, fmt.Sprintf("ebpf:%d", prog.ID), map[string]any{
			"prog_id":   prog.ID,
			"prog_type": prog.ProgType,
			"prog_name": prog.Name,
			"tag":       prog.Tag,
			"raw":       prog.Raw,
		})
	}

	for i, item := range snap.Persistence {
		modStr := ""
		if item.ModifiedAt != nil {
			modStr = item.ModifiedAt.UTC().Format(time.RFC3339)
		}
		key := fmt.Sprintf("%s:%s:%d", item.Kind, item.Path, i)
		addFact(FactForensicPersistence, key, map[string]any{
			"persistence_kind": item.Kind,
			"file_path":        item.Path,
			"entry":            item.Entry,
			"file_sha256":      item.SHA256,
			"mode":             item.Mode,
			"owner":            item.Owner,
			"file_line":        item.Line,
			"modified_at":      modStr,
			"suspicious":       item.Suspicious,
			"reason":           item.Reason,
		})
	}

	for i, diff := range snap.ContainerDiffs {
		key := fmt.Sprintf("%s:%s:%d", diff.ContainerID, diff.Path, i)
		addFact(FactForensicContainerDiff, key, map[string]any{
			"container_id":   diff.ContainerID,
			"container_name": diff.ContainerName,
			"image":          diff.Image,
			"change_kind":    diff.Kind,
			"change_type":    diff.ChangeType,
			"file_path":      diff.Path,
			"category":       diff.Category,
			"suspicious":     diff.Suspicious,
			"severity":       string(diff.Severity),
			"reason":         diff.Reason,
		})
	}

	for i, ev := range snap.AuthEvents {
		key := fmt.Sprintf("%s:%s:%d", ev.EventType, ev.Timestamp.UTC().Format(time.RFC3339), i)
		addFact(FactForensicAuthEvent, key, map[string]any{
			"timestamp":  ev.Timestamp.UTC().Format(time.RFC3339),
			"event_type": ev.EventType,
			"user":       ev.User,
			"target":     ev.Target,
			"source_ip":  ev.SourceIP,
			"command":    ev.Command,
			"detail":     ev.Detail,
			"success":    ev.Success,
		})
	}

	for _, ft := range snap.FileTimestamps {
		addFact(FactForensicFileTimestamp, ft.Path, map[string]any{
			"file_path":  ft.Path,
			"mtime":      ft.MTime.UTC().Format(time.RFC3339),
			"ctime":      ft.CTime.UTC().Format(time.RFC3339),
			"mode":       ft.Mode,
			"uid":        ft.UID,
			"gid":        ft.GID,
			"size_bytes": ft.Size,
		})
	}

	for i, a := range snap.AIServices {
		addFact(FactForensicAIService, aiArtifactFactKey(i, a), aiArtifactFactData(a))
	}

	addHostArtifactFacts(snap.HostArtifacts, addFact)

	return facts
}

// SnapshotFromFacts reconstructs a forensic Snapshot from canonical `forensics.*` core.Facts
// so core.Rule evaluations over EvalContext operate with full parity against AnalyzeSnapshot.
func SnapshotFromFacts(targetID string, facts []core.Fact) Snapshot {
	snap := Snapshot{TargetID: targetID}
	for _, f := range facts {
		if targetID != "" && f.TargetID != "" && f.TargetID != targetID {
			continue
		}
		if snap.TargetID == "" && f.TargetID != "" {
			snap.TargetID = f.TargetID
		}
		d := f.Data
		switch f.Kind {
		case FactForensicMeta:
			snap.Meta.Hostname = mapStr(d, "hostname")
			snap.Meta.BootID = mapStr(d, "boot_id")
			snap.Meta.Uname = mapStr(d, "uname")
			snap.Meta.OSID = mapStr(d, "os_id")
			snap.Meta.OSVersion = mapStr(d, "os_version")
			snap.Meta.CollectorVersion = mapStr(d, "collector_version")
			if ts, ok := parseUTCOrFlexibleTime(mapStr(d, "started_at"), time.Now().UTC().Year()); ok {
				snap.Meta.StartedAt = ts
			}
			if ts, ok := parseUTCOrFlexibleTime(mapStr(d, "completed_at"), time.Now().UTC().Year()); ok {
				snap.Meta.CompletedAt = ts
			}
		case FactForensicProcess:
			rec := ProcessRecord{
				PID:            mapInt(d, "pid"),
				PPID:           mapInt(d, "ppid"),
				UID:            mapInt(d, "uid"),
				User:           mapStr(d, "user"),
				StartTime:      mapStr(d, "start_time"),
				Elapsed:        mapStr(d, "elapsed"),
				Comm:           mapStr(d, "comm"),
				Args:           mapStr(d, "args"),
				ExePath:        mapStr(d, "exe_path"),
				Flags:          mapStrSlice(d, "flags"),
				Deleted:        mapBool(d, "deleted"),
				Memfd:          mapBool(d, "memfd"),
				SuspiciousPath: mapBool(d, "suspicious_path"),
				SHA256:         mapStr(d, "exe_sha256"),
			}
			enrichProcessFlags(&rec)
			snap.Processes = append(snap.Processes, rec)
		case FactForensicSocket:
			snap.Sockets = append(snap.Sockets, SocketProcessLink{
				Proto:       mapStr(d, "proto"),
				State:       mapStr(d, "state"),
				LocalAddr:   mapStr(d, "local_addr"),
				LocalPort:   mapInt(d, "local_port"),
				RemoteAddr:  mapStr(d, "remote_addr"),
				RemotePort:  mapInt(d, "remote_port"),
				PID:         mapInt(d, "pid"),
				ProcessName: mapStr(d, "process_name"),
				ExePath:     mapStr(d, "exe_path"),
				User:        mapStr(d, "user"),
			})
		case FactForensicPersistence:
			var modPtr *time.Time
			if ts, ok := parseUTCOrFlexibleTime(mapStr(d, "modified_at"), time.Now().UTC().Year()); ok {
				modPtr = &ts
			}
			snap.Persistence = append(snap.Persistence, PersistenceItem{
				Kind:       mapStr(d, "persistence_kind"),
				Path:       mapStr(d, "file_path"),
				Entry:      mapStr(d, "entry"),
				SHA256:     mapStr(d, "file_sha256"),
				Mode:       mapStr(d, "mode"),
				Owner:      mapStr(d, "owner"),
				Line:       mapInt(d, "file_line"),
				ModifiedAt: modPtr,
				Suspicious: mapBool(d, "suspicious"),
				Reason:     mapStr(d, "reason"),
			})
		case FactForensicContainerDiff:
			sev := core.RiskLevel(mapStr(d, "severity"))
			if !sev.Valid() {
				sev = core.RiskHigh
			}
			snap.ContainerDiffs = append(snap.ContainerDiffs, ContainerDiffItem{
				ContainerID:   mapStr(d, "container_id"),
				ContainerName: mapStr(d, "container_name"),
				Image:         mapStr(d, "image"),
				Kind:          mapInt(d, "change_kind"),
				ChangeType:    mapStr(d, "change_type"),
				Path:          mapStr(d, "file_path"),
				Category:      mapStr(d, "category"),
				Suspicious:    mapBool(d, "suspicious"),
				Severity:      sev,
				Reason:        mapStr(d, "reason"),
			})
		case FactForensicAuthEvent:
			ts, _ := parseUTCOrFlexibleTime(mapStr(d, "timestamp"), time.Now().UTC().Year())
			snap.AuthEvents = append(snap.AuthEvents, AuthEvent{
				Timestamp: ts.UTC(),
				EventType: mapStr(d, "event_type"),
				User:      mapStr(d, "user"),
				Target:    mapStr(d, "target"),
				SourceIP:  mapStr(d, "source_ip"),
				Command:   mapStr(d, "command"),
				Detail:    mapStr(d, "detail"),
				Success:   mapBool(d, "success"),
			})
		case FactForensicFileTimestamp:
			mt, _ := parseUTCOrFlexibleTime(mapStr(d, "mtime"), time.Now().UTC().Year())
			ct, _ := parseUTCOrFlexibleTime(mapStr(d, "ctime"), time.Now().UTC().Year())
			snap.FileTimestamps = append(snap.FileTimestamps, FileTimestamp{
				Path:  mapStr(d, "file_path"),
				MTime: mt.UTC(),
				CTime: ct.UTC(),
				Mode:  mapStr(d, "mode"),
				UID:   mapInt(d, "uid"),
				GID:   mapInt(d, "gid"),
				Size:  int64(mapInt(d, "size_bytes")),
			})
		case FactForensicAIService:
			snap.AIServices = append(snap.AIServices, aiArtifactFromFactData(d))
		case FactForensicHostArtifactScan, FactForensicWebScript, FactForensicNamedArtifact,
			FactForensicDatabaseLog, FactForensicResolvedName:
			snap.addHostArtifactFact(f)
		}
	}
	return snap
}

func parseKVLines(block string) map[string]string {
	out := make(map[string]string)
	for _, rawLine := range strings.Split(block, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func parseTabKV(parts []string) map[string]string {
	out := make(map[string]string, len(parts))
	for _, p := range parts {
		if k, v, ok := strings.Cut(p, "="); ok {
			out[strings.TrimSpace(k)] = v
		}
	}
	return out
}

func parseUTCOrFlexibleTime(s string, defaultYear int) (time.Time, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || trimmed == "unknown" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05-0700",
		"2006-01-02 15:04:05",
		time.ANSIC,
	}
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			if ts.Year() == 0 && defaultYear > 0 {
				ts = ts.AddDate(defaultYear, 0, 0)
			}
			return ts.UTC(), true
		}
	}
	if sec, err := strconv.ParseInt(trimmed, 10, 64); err == nil && sec > 0 {
		return time.Unix(sec, 0).UTC(), true
	}
	return time.Time{}, false
}

func splitHostPortToken(tok string) (string, int, bool) {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return "", 0, false
	}
	// Handle [::1]:443 or [::ffff:10.0.0.1]:22 or 10.0.0.1%eth0:443 or *:22 or 0.0.0.0:*
	lastColon := strings.LastIndex(trimmed, ":")
	if lastColon <= 0 {
		return "", 0, false
	}
	hostPart := trimmed[:lastColon]
	portPart := trimmed[lastColon+1:]

	if strings.HasPrefix(hostPart, "[") && strings.HasSuffix(hostPart, "]") {
		hostPart = strings.TrimSuffix(strings.TrimPrefix(hostPart, "["), "]")
	}
	if idx := strings.Index(hostPart, "%"); idx > 0 {
		hostPart = hostPart[:idx]
	}
	hostPart = strings.TrimPrefix(hostPart, "::ffff:")
	if hostPart == "*" || hostPart == "" {
		hostPart = "0.0.0.0"
	}
	if portPart == "*" {
		return hostPart, 0, true
	}
	port, err := strconv.Atoi(portPart)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	return hostPart, port, true
}

func normalizeProto(p string) string {
	switch {
	case strings.HasPrefix(p, "tcp"):
		return "tcp"
	case strings.HasPrefix(p, "udp"):
		return "udp"
	default:
		return p
	}
}

func isSSStateToken(s string) bool {
	switch strings.ToUpper(s) {
	case "ESTAB", "ESTABLISHED", "LISTEN", "SYN-SENT", "SYN_SENT", "SYN-RECV", "TIME-WAIT", "CLOSE-WAIT", "UNCONN", "FIN-WAIT-1", "FIN-WAIT-2":
		return true
	default:
		return false
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func firstTokenPath(args string) string {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return "unknown"
	}
	if strings.HasPrefix(fields[0], "/") {
		return path.Clean(fields[0])
	}
	return fields[0]
}

func appendUniqueStr(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

func defaultStr(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	default:
		return ""
	}
}

func mapInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(v)
		return n
	default:
		return 0
	}
}

func mapBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	switch v := m[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	default:
		return false
	}
}

func mapStrSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
