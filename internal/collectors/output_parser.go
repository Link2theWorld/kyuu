package collectors

import (
	"errors"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
)

// ErrMalformedCollectorOutput indicates missing KYUU sentinel markers in SSH/script output.
var ErrMalformedCollectorOutput = errors.New("collectors: malformed collector output (missing ===KYUU_META===)")

// CollectorOutputParser parses ===KYUU_SECTION:...=== output produced by scripts/kyuu-readonly-collect.sh.
type CollectorOutputParser struct {
	CollectorID string
}

// ParseCollectorOutput parses structured stdout from kyuu-readonly-collect.sh into canonical core.Facts.
func ParseCollectorOutput(collectorID string, target core.TargetConfig, raw string) ([]core.Fact, error) {
	p := CollectorOutputParser{CollectorID: collectorID}
	return p.Parse(target, raw)
}

// ParseSSHOutput parses what a login on target printed. The script installed on the host can be older
// than this program; host.meta then lists the sections it does not print.
func ParseSSHOutput(collectorID string, target core.TargetConfig, raw string) ([]core.Fact, error) {
	facts, err := ParseCollectorOutput(collectorID, target, raw)
	if err == nil {
		noteOldCollector(facts, raw)
	}
	return facts, err
}

// Parse converts raw section-delimited output into canonical core.Facts.
func (p CollectorOutputParser) Parse(target core.TargetConfig, raw string) ([]core.Fact, error) {
	cid := p.CollectorID
	if cid == "" {
		cid = "ssh"
	}
	if !strings.Contains(raw, "===KYUU_META===") {
		return nil, ErrMalformedCollectorOutput
	}
	if isWindowsCollectorOutput(raw) {
		return parseWindowsCollectorOutput(cid, target, raw)
	}

	sections, odd := splitCollectorSections(raw)
	metaKV := parseKeyValueLines(sections["META"])

	targetID := target.ID
	hostname := metaKV["host"]
	if targetID == "" {
		targetID = hostname
	}
	if hostname == "" {
		hostname = targetID
	}

	osID := metaKV["os_id"]
	osVer := metaKV["os_version"]
	ecosystem := CanonicalEcosystem(osID, osVer)

	collectedAt := time.Now().UTC()
	if ts, ok := parseFlexibleTimestamp(metaKV["collected_at"]); ok {
		collectedAt = ts
	}

	passwdEntries := ParsePasswd(sections["passwd"])
	groupInfo := ParseGroups(sections["group"])
	sudoers := ParseSudoersSection(sections["sudoers"], "/etc/sudoers")
	authKeys := ParseAuthorizedKeysSection(sections["authorized_keys"])
	lastlog := ParseLastlog(sections["lastlog"], collectedAt)
	packages := ParsePackagesSection(sections["packages"], ecosystem)
	if len(packages) > 0 && ecosystem == "" && packages[0].Ecosystem != "" {
		ecosystem = packages[0].Ecosystem
	}
	live := parseLiveSections(sections, daysSinceEpoch(collectedAt))
	live.Unread = append(live.Unread, odd...)
	live.Network.Address, live.Network.NAT = target.Host, live.natAddress(target)
	live.addLogins(&lastlog)
	_, hasSocketSection := sections["listening_sockets"]
	var sockets []SocketEntry
	sockets, packages = live.enrich(packages, live.Tunnels, nil)
	proxyRoutes := ParseProxyConfigsSection(sections["proxy_configs"])

	var histDaysPtr *int
	if lastlog.HasHistoryDays {
		v := lastlog.HistoryDays
		histDaysPtr = &v
	}

	var facts []core.Fact
	meta := buildHostMetaFact(
		cid, targetID, hostname, target.PublicIP, osID, osVer, ecosystem, histDaysPtr, lastlog.EarliestObservedAt, collectedAt,
	)
	if hasSocketSection && !live.SocketsRead {
		meta.Data[core.HostMetaSocketsUncollected] = true
	}
	if v := metaKV["collector"]; v != "" {
		meta.Data["collector_version"] = v
	}
	liveFacts := buildLiveFacts(cid, targetID, &live, &meta, collectedAt)
	facts = append(facts, meta)
	facts = append(facts, liveFacts...)

	// Index authorized keys by user to recognize forced-command-only accounts (like kyuu-ro).
	keysByUser := make(map[string][]AuthorizedKeyEntry)
	for _, k := range authKeys {
		keysByUser[k.Username] = append(keysByUser[k.Username], k)
	}

	for _, u := range passwdEntries {
		groups := ResolveUserGroups(u, groupInfo)
		interactive := IsInteractiveShell(u.Shell)
		forcedOnly := isForcedCommandOnlyUser(u.Username, keysByUser[u.Username])
		if forcedOnly {
			interactive = false
		}

		var lastLoginVal any
		var inactivePtr *int
		if ts, ok := lastlog.LastLoginByUser[u.Username]; ok {
			lastLoginVal = ts.UTC().Format(time.RFC3339)
			days := int(collectedAt.Sub(ts).Hours() / 24)
			if days < 0 {
				days = 0
			}
			inactivePtr = &days
		}

		userFact := buildHostUserFact(
			cid, targetID, u.Username, u.UID, u.GID, u.Home, u.Shell, groups,
			interactive, forcedOnly, lastLoginVal, inactivePtr, histDaysPtr, collectedAt,
		)
		live.describeAccount(&userFact, u.Username, groups, sudoers)
		facts = append(facts, userFact)
	}

	for _, k := range authKeys {
		facts = append(facts, buildAuthorizedKeyFact(cid, targetID, k, collectedAt))
	}
	for i, s := range sudoers {
		facts = append(facts, buildSudoerFact(cid, targetID, i, s, collectedAt))
	}
	for _, pkg := range packages {
		facts = append(facts, buildPackageFact(cid, targetID, pkg, collectedAt))
	}
	for _, sock := range sockets {
		facts = append(facts, buildSocketFact(cid, targetID, sock, collectedAt))
	}
	for _, tun := range live.Tunnels {
		facts = append(facts, buildTunnelFact(cid, targetID, tun, collectedAt))
	}
	for _, c := range live.Containers {
		facts = append(facts, buildContainerRuntimeFact(cid, targetID, c, collectedAt))
	}
	if live.ContainersRead {
		facts = append(facts, buildContainerInventoryFact(cid, targetID, "collector", len(live.Containers), collectedAt))
	}
	for i, route := range proxyRoutes {
		facts = append(facts, buildProxyRouteFact(cid, targetID, i, route, collectedAt))
	}
	// Credential file metadata computed on the host (key names and fingerprints only).
	credFiles, scanMode := credfile.ParseRecords(sections[credfile.SectionName])
	live.addReaders(credFiles, passwdEntries, groupInfo)
	facts = append(facts, credfile.BuildFacts(cid, targetID, scanMode, credFiles, collectedAt)...)
	facts = append(facts, live.appFileFacts(cid, targetID, passwdEntries, groupInfo, collectedAt)...)

	return facts, nil
}

func isForcedCommandOnlyUser(username string, keys []AuthorizedKeyEntry) bool {
	if len(keys) == 0 {
		return username == "kyuu-ro"
	}
	for _, k := range keys {
		if strings.TrimSpace(k.ForcedCommand) == "" {
			return false
		}
	}
	return true
}

// splitCollectorSections returns the sections of the output, and the ones that cannot be trusted. Every account of a host
// chooses names that the collector prints, and one that passes for a marker begins a section or ends the output.
func splitCollectorSections(raw string) (map[string]string, []UnreadItem) {
	sections := make(map[string]string)
	var odd []UnreadItem
	var curName string
	var buf strings.Builder

	flush := func() {
		if _, twice := sections[curName]; twice {
			odd = append(odd, UnreadItem{Section: curName, What: "the first one counts", Reason: "printed more than once"})
		} else if curName != "" {
			sections[curName] = buf.String()
		}
		buf.Reset()
	}

	lines := strings.Split(raw, "\n")
	for i, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "===KYUU_META===" {
			flush()
			curName = "META"
			continue
		}
		if trimmed == "===KYUU_END===" {
			if strings.TrimSpace(strings.Join(lines[i+1:], "")) != "" {
				odd = append(odd, UnreadItem{Section: "rest of the output", What: trimmed, Reason: "stands after the end"})
			}
			break
		}
		if strings.HasPrefix(trimmed, "===KYUU_SECTION:") && strings.HasSuffix(trimmed, "===") {
			flush()
			curName = strings.TrimSuffix(strings.TrimPrefix(trimmed, "===KYUU_SECTION:"), "===")
			continue
		}
		if curName != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections, odd
}

func parseKeyValueLines(block string) map[string]string {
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
