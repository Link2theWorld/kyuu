package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Analysis window bounds (24 hours to 7 days).
const (
	MinAnalysisWindow     = 24 * time.Hour
	MaxAnalysisWindow     = 7 * 24 * time.Hour
	DefaultAnalysisWindow = 24 * time.Hour
)

// NormalizeWindow clamps non-positive durations to 24h and enforces the 24h–7d analysis window bounds.
func NormalizeWindow(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultAnalysisWindow
	}
	if d < MinAnalysisWindow {
		return MinAnalysisWindow
	}
	if d > MaxAnalysisWindow {
		return MaxAnalysisWindow
	}
	return d
}

// TimedSnapshot pairs a raw `ss` or `conntrack` command output with its capture timestamp.
type TimedSnapshot struct {
	CapturedAt time.Time
	Raw        string
}

// OutboundConnectionEvent represents a single parsed socket, conntrack flow, or proxy egress entry.
type OutboundConnectionEvent struct {
	Timestamp time.Time     `json:"timestamp"`
	SrcIP     string        `json:"src_ip,omitempty"`
	SrcPort   int           `json:"src_port,omitempty"`
	DstIP     string        `json:"dst_ip"`
	DstPort   int           `json:"dst_port"`
	Domain    string        `json:"domain,omitempty"`
	URLPath   string        `json:"url_path,omitempty"`
	Proto     string        `json:"proto"`
	State     string        `json:"state,omitempty"`
	Container string        `json:"container,omitempty"`
	Process   string        `json:"process,omitempty"`
	PID       int           `json:"pid,omitempty"`
	Duration  time.Duration `json:"duration,omitempty"`
	Count     int           `json:"count,omitempty"`
	Source    string        `json:"source"`
}

// DNSResolutionEvent captures a single internal DNS query/answer observation.
type DNSResolutionEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	ClientIP    string    `json:"client_ip,omitempty"`
	Container   string    `json:"container,omitempty"`
	Domain      string    `json:"domain"`
	RecordType  string    `json:"record_type,omitempty"`
	ResolvedIPs []string  `json:"resolved_ips,omitempty"`

	// fromProxy is true when a proxy named the address and no name was looked up.
	fromProxy bool
}

// DestinationRecord aggregates outbound activity over an analysis window by destination and workload.
type DestinationRecord struct {
	TargetID           string        `json:"target_id"`
	IP                 string        `json:"ip"`
	Domain             string        `json:"domain,omitempty"`
	Port               int           `json:"port"`
	Proto              string        `json:"proto"`
	Container          string        `json:"container,omitempty"`
	Process            string        `json:"process,omitempty"`
	ConnectionCount    int           `json:"connection_count"`
	MaxDuration        time.Duration `json:"max_duration"`
	MaxDurationSeconds int64         `json:"max_duration_seconds"`
	HadPriorDNS        bool          `json:"had_prior_dns"`
	IsPublicIP         bool          `json:"is_public_ip"`
	ObservedEndpoints  []string      `json:"observed_endpoints,omitempty"`
	FirstSeen          time.Time     `json:"first_seen"`
	LastSeen           time.Time     `json:"last_seen"`
	Sources            []string      `json:"sources,omitempty"`
}

// OutboundInput supplies raw snapshots and DNS/proxy logs to AnalyzeOutbound.
type OutboundInput struct {
	SSSnapshots        []TimedSnapshot
	ConntrackSnapshots []TimedSnapshot
	DNSAndProxyLogs    string
	DockerNetworkJSON  []byte
}

// AnalysisOptions configures windowing and container IP resolution for AnalyzeOutbound.
type AnalysisOptions struct {
	TargetID        string
	Now             time.Time
	Window          time.Duration // if 0, defaults to 24h; honors explicit durations (typically 24h..7d)
	ContainerIPs    map[string]string
	IncludeLoopback bool
}

// ConnectionsSnapshotProvider fetches read-only socket, conntrack, and DNS/proxy logs for a target.
type ConnectionsSnapshotProvider interface {
	ReadConnectionsSnapshot(ctx context.Context, target core.TargetConfig) (OutboundInput, error)
}

// ConnectionsCollector collects active outbound connections and DNS logs into `egress.connection` and `egress.dns` facts.
type ConnectionsCollector struct {
	Provider ConnectionsSnapshotProvider
	Window   time.Duration
	Now      func() time.Time
}

// NewConnectionsCollector creates a read-only outbound connection and DNS log collector.
func NewConnectionsCollector(provider ConnectionsSnapshotProvider, window time.Duration) *ConnectionsCollector {
	return &ConnectionsCollector{
		Provider: provider,
		Window:   NormalizeWindow(window),
	}
}

func (c *ConnectionsCollector) ID() string { return CollectorConnectionsID }

func (c *ConnectionsCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}

	var input OutboundInput
	var err error
	if c.Provider != nil {
		input, err = c.Provider.ReadConnectionsSnapshot(ctx, target)
		if err != nil {
			return nil, err
		}
	} else {
		baseDir := strings.TrimSpace(target.FixturePath)
		if baseDir == "" {
			baseDir = strings.TrimSpace(target.LocalRoot)
		}
		if baseDir == "" {
			return nil, nil
		}
		if input, err = readOutboundInputFromDir(baseDir, now); err != nil {
			return nil, err
		}
	}

	win := c.Window
	if win <= 0 {
		win = DefaultAnalysisWindow
	}
	records, dnsEvents := AnalyzeOutbound(input, AnalysisOptions{
		TargetID: target.ID,
		Now:      now,
		Window:   win,
	})
	return BuildOutboundFacts(c.ID(), target.ID, records, dnsEvents, now), nil
}

func readOutboundInputFromDir(dir string, now time.Time) (OutboundInput, error) {
	var in OutboundInput
	timed := func(names []string) ([]TimedSnapshot, error) {
		var out []TimedSnapshot
		for _, name := range names {
			raw, err := readFirstFile(dir, []string{name})
			if err != nil {
				return nil, err
			}
			if len(bytes.TrimSpace(raw)) > 0 {
				out = append(out, TimedSnapshot{CapturedAt: now, Raw: string(raw)})
			}
		}
		return out, nil
	}
	var err error
	if in.SSSnapshots, err = timed(ssFiles); err != nil {
		return OutboundInput{}, err
	}
	if in.ConntrackSnapshots, err = timed(conntrackFiles); err != nil {
		return OutboundInput{}, err
	}
	logs, err := timed(outboundLogFiles)
	if err != nil {
		return OutboundInput{}, err
	}
	parts := make([]string, 0, len(logs))
	for _, l := range logs {
		parts = append(parts, l.Raw)
	}
	in.DNSAndProxyLogs = strings.Join(parts, "\n")
	in.DockerNetworkJSON, err = readFirstFile(dir, dockerNetworkFiles)
	return in, err
}

// BuildOutboundFacts converts aggregated destination records and unique DNS resolutions into `egress.connection` and `egress.dns` facts.
func BuildOutboundFacts(collectorID, targetID string, records []DestinationRecord, dnsEvents []DNSResolutionEvent, collectedAt time.Time) []core.Fact {
	if collectorID == "" {
		collectorID = CollectorConnectionsID
	}
	if collectedAt.IsZero() {
		collectedAt = time.Now().UTC()
	} else {
		collectedAt = collectedAt.UTC()
	}

	// Without a log of the lookups nobody knows whether the address of a connection came from one.
	lookups := slices.ContainsFunc(dnsEvents, func(ev DNSResolutionEvent) bool { return !ev.fromProxy })
	facts := make([]core.Fact, 0, len(records)+len(dnsEvents))
	for _, rec := range records {
		endpoints := rec.ObservedEndpoints
		if endpoints == nil {
			endpoints = []string{}
		}
		sources := rec.Sources
		if sources == nil {
			sources = []string{}
		}
		key := fmt.Sprintf("%s:%s:%s:%d:%s:%s", rec.Proto, rec.IP, rec.Domain, rec.Port, rec.Container, rec.Process)
		data := map[string]any{
			"ip":                   rec.IP,
			"domain":               rec.Domain,
			"port":                 rec.Port,
			"proto":                rec.Proto,
			"container":            rec.Container,
			"process":              rec.Process,
			"connection_count":     rec.ConnectionCount,
			"max_duration_seconds": rec.MaxDurationSeconds,
			"is_public_ip":         rec.IsPublicIP,
			"observed_endpoints":   endpoints,
			"first_seen":           rec.FirstSeen.UTC().Format(time.RFC3339),
			"last_seen":            rec.LastSeen.UTC().Format(time.RFC3339),
			"sources":              sources,
		}
		if lookups || rec.HadPriorDNS {
			data["had_prior_dns"] = rec.HadPriorDNS
		}
		f := core.NewFact(collectorID, targetID, FactEgressConnection, key, data)
		f.CollectedAt = collectedAt
		facts = append(facts, f)
	}

	// Emit deduplicated DNS domain observations for newly-registered-domain / allowlist correlation.
	type dnsAgg struct {
		domain      string
		containers  []string
		resolvedIPs []string
		firstSeen   time.Time
		lastSeen    time.Time
	}
	byDomain := make(map[string]*dnsAgg)
	for _, ev := range dnsEvents {
		dom := normalizeDomain(ev.Domain)
		if dom == "" {
			continue
		}
		agg, ok := byDomain[dom]
		if !ok {
			agg = &dnsAgg{domain: dom, firstSeen: ev.Timestamp, lastSeen: ev.Timestamp}
			byDomain[dom] = agg
		}
		if ev.Container != "" {
			agg.containers = appendUnique(agg.containers, ev.Container)
		}
		for _, ip := range ev.ResolvedIPs {
			if norm := normalizeIP(ip); norm != "" {
				agg.resolvedIPs = appendUnique(agg.resolvedIPs, norm)
			}
		}
		if !ev.Timestamp.IsZero() && (agg.firstSeen.IsZero() || ev.Timestamp.Before(agg.firstSeen)) {
			agg.firstSeen = ev.Timestamp
		}
		if !ev.Timestamp.IsZero() && ev.Timestamp.After(agg.lastSeen) {
			agg.lastSeen = ev.Timestamp
		}
	}

	domains := make([]string, 0, len(byDomain))
	for d := range byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, dom := range domains {
		agg := byDomain[dom]
		containers := agg.containers
		if containers == nil {
			containers = []string{}
		}
		ips := agg.resolvedIPs
		if ips == nil {
			ips = []string{}
		}
		sort.Strings(containers)
		sort.Strings(ips)
		data := map[string]any{
			"domain":       agg.domain,
			"containers":   containers,
			"resolved_ips": ips,
			"first_seen":   agg.firstSeen.UTC().Format(time.RFC3339),
			"last_seen":    agg.lastSeen.UTC().Format(time.RFC3339),
		}
		f := core.NewFact(collectorID, targetID, FactEgressDNS, agg.domain, data)
		f.CollectedAt = collectedAt
		facts = append(facts, f)
	}

	return facts
}

var (
	ssProcRe       = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)
	ssDurationRe   = regexp.MustCompile(`\bduration=([0-9]+(?:\.[0-9]+)?(?:ms|s|m|h))`)
	dnsmasqQueryRe = regexp.MustCompile(`query\[([A-Z0-9]+)\]\s+([^\s]+)\s+from\s+([^\s]+)`)
	dnsmasqReplyRe = regexp.MustCompile(`reply\s+([^\s]+)\s+is\s+([^\s]+)`)
)

// firstOutboundPort is where the ports begin that Linux gives to the connections a machine opens.
const firstOutboundPort = 32768

// ssDoor is a port on which the host, or one of its containers, waits for others.
type ssDoor struct {
	container, proto string
	port             int
}

// ParseSSSnapshot parses read-only `ss -tunp` / `ss -tunap` snapshot output into connection events. The connections
// that other machines opened, such as logins over SSH, are inbound: they end at a port on which the host listens. Where
// the snapshot shows no listening ports, the number of the port tells them apart.
func ParseSSSnapshot(raw string, observedAt time.Time) (outbound, inbound []OutboundConnectionEvent) {
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}

	var events []OutboundConnectionEvent
	doors, listed := map[ssDoor]bool{}, map[string]bool{}
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "netid ") || strings.HasPrefix(lower, "state ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		proto := "tcp"
		stateIdx := 0
		switch strings.ToLower(fields[0]) {
		case "tcp", "tcp4", "tcp6":
			proto = "tcp"
			stateIdx = 1
		case "udp", "udp4", "udp6":
			proto = "udp"
			stateIdx = 1
		default:
			stateIdx = 0
		}
		if len(fields) < stateIdx+5 {
			continue
		}

		state := strings.ToUpper(fields[stateIdx])
		container := extractInlineKV(line, "container")
		if state == "LISTEN" {
			if _, port, ok := splitHostPortSpec(fields[stateIdx+3]); ok {
				doors[ssDoor{container, proto, port}], listed[container] = true, true
			}
		}
		if state == "LISTEN" || state == "UNCONN" {
			// Skip inbound listening sockets or unconnected UDP binds with wildcard peer.
			peerCheck := fields[stateIdx+4]
			if state == "LISTEN" || strings.HasSuffix(peerCheck, ":*") || strings.HasPrefix(peerCheck, "0.0.0.0:") || strings.HasPrefix(peerCheck, "[::]:") || strings.HasPrefix(peerCheck, "*:") {
				continue
			}
		}

		localSpec := fields[stateIdx+3]
		peerSpec := fields[stateIdx+4]
		srcIP, srcPort, okSrc := splitHostPortSpec(localSpec)
		dstIP, dstPort, okDst := splitHostPortSpec(peerSpec)
		if !okDst || dstIP == "" || dstPort <= 0 || isWildcardPeerIP(dstIP) {
			continue
		}
		if !okSrc {
			srcIP = ""
			srcPort = 0
		}

		// The children of a program inherit its connections, so the program that opened one is the oldest of them.
		proc := ""
		pid := 0
		for _, m := range ssProcRe.FindAllStringSubmatch(line, -1) {
			if id, _ := strconv.Atoi(m[2]); pid == 0 || id < pid {
				proc, pid = m[1], id
			}
		}
		var dur time.Duration
		if m := ssDurationRe.FindStringSubmatch(line); len(m) == 2 {
			dur, _ = time.ParseDuration(m[1])
		}

		events = append(events, OutboundConnectionEvent{
			Timestamp: observedAt,
			SrcIP:     srcIP,
			SrcPort:   srcPort,
			DstIP:     dstIP,
			DstPort:   dstPort,
			Proto:     proto,
			State:     state,
			Container: container,
			Process:   proc,
			PID:       pid,
			Duration:  dur,
			Count:     1,
			Source:    "ss",
		})
	}
	for _, ev := range events {
		theirs := ev.SrcPort > 0 && ev.SrcPort < firstOutboundPort
		if listed[ev.Container] {
			theirs = doors[ssDoor{ev.Container, ev.Proto, ev.SrcPort}]
		}
		if theirs {
			inbound = append(inbound, ev)
		} else {
			outbound = append(outbound, ev)
		}
	}
	return outbound, inbound
}

// ParseConntrackSnapshot parses read-only `conntrack -L` or `/proc/net/nf_conntrack` entries.
func ParseConntrackSnapshot(raw string, observedAt time.Time) []OutboundConnectionEvent {
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}

	var events []OutboundConnectionEvent
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		proto := ""
		state := ""
		for i := 0; i < len(fields) && i < 6; i++ {
			fl := strings.ToLower(fields[i])
			if fl == "tcp" || fl == "udp" {
				proto = fl
			}
			fu := strings.ToUpper(fields[i])
			switch fu {
			case "ESTABLISHED", "SYN_SENT", "SYN_RECV", "TIME_WAIT", "CLOSE_WAIT", "FIN_WAIT":
				state = fu
			}
		}
		if proto == "" {
			continue
		}

		// Take ONLY the first (original initiator direction) tuple of src/dst/sport/dport.
		var srcIP, dstIP, container, process string
		var srcPort, dstPort int
		var dur time.Duration
		ts := observedAt

		for _, tok := range fields {
			eq := strings.IndexByte(tok, '=')
			if eq <= 0 {
				continue
			}
			k := strings.ToLower(tok[:eq])
			v := tok[eq+1:]
			switch k {
			case "src":
				if srcIP == "" {
					srcIP = normalizeIP(v)
				}
			case "dst":
				if dstIP == "" {
					dstIP = normalizeIP(v)
				}
			case "sport":
				if srcPort == 0 {
					srcPort, _ = strconv.Atoi(v)
				}
			case "dport":
				if dstPort == 0 {
					dstPort, _ = strconv.Atoi(v)
				}
			case "delta-time":
				if secs, err := strconv.ParseInt(v, 10, 64); err == nil && secs > 0 {
					dur = time.Duration(secs) * time.Second
				}
			case "duration":
				if d, err := parseFlexibleDuration(v); err == nil {
					dur = d
				}
			case "container":
				container = strings.Trim(v, `"`)
			case "process", "comm":
				process = strings.Trim(v, `"`)
			case "timestamp", "time":
				if parsed, ok := parseLogTimestamp(strings.Trim(v, `"`), observedAt); ok {
					ts = parsed
				}
			}
		}

		if dstIP == "" || dstPort <= 0 || isWildcardPeerIP(dstIP) {
			continue
		}

		events = append(events, OutboundConnectionEvent{
			Timestamp: ts,
			SrcIP:     srcIP,
			SrcPort:   srcPort,
			DstIP:     dstIP,
			DstPort:   dstPort,
			Proto:     proto,
			State:     state,
			Container: container,
			Process:   process,
			Duration:  dur,
			Count:     1,
			Source:    "conntrack",
		})
	}
	return events
}

// ParseDNSAndProxyLogs parses internal DNS logs (JSONL, dnsmasq, key-value) and egress proxy logs (JSONL, Squid, CONNECT).
func ParseDNSAndProxyLogs(raw string, referenceNow time.Time) ([]DNSResolutionEvent, []OutboundConnectionEvent) {
	if referenceNow.IsZero() {
		referenceNow = time.Now().UTC()
	} else {
		referenceNow = referenceNow.UTC()
	}

	var dnsOut []DNSResolutionEvent
	var connOut []OutboundConnectionEvent

	// Track pending dnsmasq query domain -> (clientIP, qtype, timestamp) so consecutive `reply` lines attach cleanly.
	type pendingQuery struct {
		clientIP string
		qtype    string
		ts       time.Time
	}
	pendingDNS := make(map[string]pendingQuery)
	pendingIdx := make(map[string]int)

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// 1. Structured JSONL entry
		if strings.HasPrefix(line, "{") && strings.HasSuffix(line, "}") {
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err == nil {
				if dEv, cEv := parseJSONLogObject(obj, referenceNow); dEv != nil || cEv != nil {
					if dEv != nil {
						dnsOut = append(dnsOut, *dEv)
					}
					if cEv != nil {
						connOut = append(connOut, *cEv)
					}
					continue
				}
			}
		}

		// 2. dnsmasq `query[A] domain from clientIP` and `reply domain is ip`
		if m := dnsmasqQueryRe.FindStringSubmatch(line); len(m) == 4 {
			ts := extractLeadingTimestamp(line, referenceNow)
			dom := normalizeDomain(m[2])
			clientIP := normalizeIP(m[3])
			if dom != "" {
				pendingDNS[dom] = pendingQuery{clientIP: clientIP, qtype: m[1], ts: ts}
				dnsOut = append(dnsOut, DNSResolutionEvent{
					Timestamp:  ts,
					ClientIP:   clientIP,
					Container:  extractInlineKV(line, "container"),
					Domain:     dom,
					RecordType: m[1],
				})
				pendingIdx[dom] = len(dnsOut) - 1
			}
			continue
		}
		if m := dnsmasqReplyRe.FindStringSubmatch(line); len(m) == 3 {
			dom := normalizeDomain(m[1])
			ansIP := normalizeIP(m[2])
			if dom != "" && ansIP != "" {
				if idx, ok := pendingIdx[dom]; ok && idx < len(dnsOut) {
					dnsOut[idx].ResolvedIPs = appendUnique(dnsOut[idx].ResolvedIPs, ansIP)
				} else {
					pq := pendingDNS[dom]
					ts := pq.ts
					if ts.IsZero() {
						ts = extractLeadingTimestamp(line, referenceNow)
					}
					dnsOut = append(dnsOut, DNSResolutionEvent{
						Timestamp:   ts,
						ClientIP:    pq.clientIP,
						Domain:      dom,
						RecordType:  pq.qtype,
						ResolvedIPs: []string{ansIP},
					})
					pendingIdx[dom] = len(dnsOut) - 1
				}
			}
			continue
		}

		// 3. Squid native proxy access log:
		// `<epoch.ms> <elapsed_ms> <client_ip> <code/status> <bytes> <method> <url_or_host:port> <user> <hier/dst_ip> <mime>`
		if cEv, ok := parseSquidProxyLine(line, referenceNow); ok {
			connOut = append(connOut, cEv)
			continue
		}

		// 4. Key-value DNS or proxy egress log line
		if dEv, cEv := parseKeyValueLogLine(line, referenceNow); dEv != nil || cEv != nil {
			if dEv != nil {
				dnsOut = append(dnsOut, *dEv)
			}
			if cEv != nil {
				connOut = append(connOut, *cEv)
			}
		}
	}

	return dnsOut, connOut
}

func parseJSONLogObject(obj map[string]any, fallbackNow time.Time) (*DNSResolutionEvent, *OutboundConnectionEvent) {
	ts := fallbackNow
	for _, tk := range []string{"timestamp", "ts", "time", "@timestamp"} {
		if rawTS := strings.TrimSpace(strVal(obj[tk])); rawTS != "" {
			if parsed, ok := parseLogTimestamp(rawTS, fallbackNow); ok {
				ts = parsed
				break
			}
		}
	}

	kind := strings.ToLower(strings.TrimSpace(strVal(obj["type"])))
	if kind == "" {
		kind = strings.ToLower(strings.TrimSpace(strVal(obj["event_type"])))
	}

	domain := normalizeDomain(firstNonEmptyStr(obj, "domain", "query", "qname", "host", "sni"))
	clientIP := normalizeIP(firstNonEmptyStr(obj, "client_ip", "src_ip", "source_ip", "src"))
	container := strings.TrimSpace(firstNonEmptyStr(obj, "container", "container_name"))
	process := strings.TrimSpace(firstNonEmptyStr(obj, "process", "comm"))

	var resolvedIPs []string
	for _, rk := range []string{"resolved_ips", "answers", "ips", "answer_ips"} {
		for _, ipStr := range strSlice(obj[rk]) {
			if nip := normalizeIP(ipStr); nip != "" {
				resolvedIPs = appendUnique(resolvedIPs, nip)
			}
		}
	}
	if ans := normalizeIP(strVal(obj["answer"])); ans != "" {
		resolvedIPs = appendUnique(resolvedIPs, ans)
	}

	dstIP := normalizeIP(firstNonEmptyStr(obj, "dst_ip", "dest_ip", "ip", "peer_ip", "dst"))
	dstPort := intVal(obj["dst_port"])
	if dstPort == 0 {
		dstPort = intVal(obj["port"])
	}

	isPureDNS := kind == "dns" || (domain != "" && dstPort == 0 && (len(resolvedIPs) > 0 || strVal(obj["qtype"]) != "" || strVal(obj["query"]) != ""))
	if isPureDNS {
		return &DNSResolutionEvent{
			Timestamp:   ts,
			ClientIP:    clientIP,
			Container:   container,
			Domain:      domain,
			RecordType:  firstNonEmptyStr(obj, "qtype", "record_type"),
			ResolvedIPs: resolvedIPs,
		}, nil
	}

	rawURL := strings.TrimSpace(strVal(obj["url"]))
	urlHost, urlPort, urlEndpoint := sanitizeEndpointFromURL(rawURL)
	if domain == "" && urlHost != "" && net.ParseIP(urlHost) == nil {
		domain = normalizeDomain(urlHost)
	}
	if dstIP == "" && urlHost != "" && net.ParseIP(urlHost) != nil {
		dstIP = normalizeIP(urlHost)
	}
	if dstPort == 0 && urlPort > 0 {
		dstPort = urlPort
	}
	if dstIP == "" && len(resolvedIPs) > 0 {
		dstIP = resolvedIPs[0]
	}

	if dstIP == "" && domain == "" {
		return nil, nil
	}
	if dstPort <= 0 {
		dstPort = 443
	}
	proto := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(obj, "proto", "protocol")))
	if proto == "" {
		proto = "tcp"
	}

	var dur time.Duration
	if sec, ok := floatValOk(obj["duration_sec"]); ok && sec > 0 {
		dur = time.Duration(sec * float64(time.Second))
	} else if ms, ok := floatValOk(obj["duration_ms"]); ok && ms > 0 {
		dur = time.Duration(ms * float64(time.Millisecond))
	} else if rawDur := strings.TrimSpace(strVal(obj["duration"])); rawDur != "" {
		dur, _ = parseFlexibleDuration(rawDur)
	}

	cnt := intVal(obj["count"])
	if cnt <= 0 {
		cnt = 1
	}

	var dEv *DNSResolutionEvent
	if domain != "" && dstIP != "" {
		dEv = &DNSResolutionEvent{
			Timestamp:   ts,
			ClientIP:    clientIP,
			Container:   container,
			Domain:      domain,
			ResolvedIPs: []string{dstIP},
			fromProxy:   true,
		}
	}

	return dEv, &OutboundConnectionEvent{
		Timestamp: ts,
		SrcIP:     clientIP,
		SrcPort:   intVal(obj["src_port"]),
		DstIP:     dstIP,
		DstPort:   dstPort,
		Domain:    domain,
		URLPath:   urlEndpoint,
		Proto:     proto,
		Container: container,
		Process:   process,
		Duration:  dur,
		Count:     cnt,
		Source:    "proxy_log",
	}
}

func parseSquidProxyLine(line string, fallbackNow time.Time) (OutboundConnectionEvent, bool) {
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return OutboundConnectionEvent{}, false
	}
	epochFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || epochFloat < 1_000_000_000 {
		return OutboundConnectionEvent{}, false
	}
	durMS, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || durMS < 0 {
		return OutboundConnectionEvent{}, false
	}
	clientIP := normalizeIP(fields[2])
	method := strings.ToUpper(fields[5])
	target := fields[6]
	hier := fields[8]

	sec := int64(epochFloat)
	nsec := int64((epochFloat - float64(sec)) * 1e9)
	ts := time.Unix(sec, nsec).UTC()
	if ts.IsZero() {
		ts = fallbackNow
	}

	dstIP := ""
	if slash := strings.IndexByte(hier, '/'); slash >= 0 && slash+1 < len(hier) {
		cand := hier[slash+1:]
		if cand != "-" {
			dstIP = normalizeIP(cand)
		}
	}

	domain := ""
	dstPort := 443
	endpoint := ""

	if method == "CONNECT" {
		h, p, ok := splitHostPortSpec(target)
		if ok {
			if net.ParseIP(h) != nil {
				if dstIP == "" {
					dstIP = normalizeIP(h)
				}
			} else {
				domain = normalizeDomain(h)
			}
			if p > 0 {
				dstPort = p
			}
		}
	} else {
		uHost, uPort, uEnd := sanitizeEndpointFromURL(target)
		endpoint = uEnd
		if uPort > 0 {
			dstPort = uPort
		}
		if uHost != "" {
			if net.ParseIP(uHost) != nil {
				if dstIP == "" {
					dstIP = normalizeIP(uHost)
				}
			} else {
				domain = normalizeDomain(uHost)
			}
		}
	}

	if dstIP == "" && domain == "" {
		return OutboundConnectionEvent{}, false
	}

	return OutboundConnectionEvent{
		Timestamp: ts,
		SrcIP:     clientIP,
		DstIP:     dstIP,
		DstPort:   dstPort,
		Domain:    domain,
		URLPath:   endpoint,
		Proto:     "tcp",
		State:     "PROXY_" + method,
		Duration:  time.Duration(durMS) * time.Millisecond,
		Count:     1,
		Source:    "proxy_log",
	}, true
}

func parseKeyValueLogLine(line string, fallbackNow time.Time) (*DNSResolutionEvent, *OutboundConnectionEvent) {
	ts := extractLeadingTimestamp(line, fallbackNow)
	kv := make(map[string]string)
	for _, tok := range strings.Fields(line) {
		if eq := strings.IndexByte(tok, '='); eq > 0 {
			k := strings.ToLower(tok[:eq])
			v := strings.Trim(tok[eq+1:], `",;`)
			kv[k] = v
		}
	}
	if len(kv) == 0 {
		return nil, nil
	}

	if q := normalizeDomain(firstNonEmptyMap(kv, "query", "qname", "dns_query")); q != "" {
		var ips []string
		for _, part := range strings.Split(firstNonEmptyMap(kv, "answer", "answers", "resolved_ip", "ip"), ",") {
			if nip := normalizeIP(part); nip != "" {
				ips = appendUnique(ips, nip)
			}
		}
		return &DNSResolutionEvent{
			Timestamp:   ts,
			ClientIP:    normalizeIP(firstNonEmptyMap(kv, "client", "client_ip", "src")),
			Container:   firstNonEmptyMap(kv, "container", "container_name"),
			Domain:      q,
			RecordType:  firstNonEmptyMap(kv, "qtype", "type"),
			ResolvedIPs: ips,
		}, nil
	}

	dstSpec := firstNonEmptyMap(kv, "dst", "dst_ip", "peer")
	hostSpec := firstNonEmptyMap(kv, "host", "domain", "sni")
	rawURL := kv["url"]

	dstIP := ""
	dstPort := 0
	if dstSpec != "" {
		if h, p, ok := splitHostPortSpec(dstSpec); ok {
			dstIP = normalizeIP(h)
			dstPort = p
		} else {
			dstIP = normalizeIP(dstSpec)
		}
	}
	if pStr := firstNonEmptyMap(kv, "dport", "port", "dst_port"); pStr != "" && dstPort == 0 {
		dstPort, _ = strconv.Atoi(pStr)
	}

	domain := ""
	if hostSpec != "" {
		if h, p, ok := splitHostPortSpec(hostSpec); ok {
			if net.ParseIP(h) == nil {
				domain = normalizeDomain(h)
			} else if dstIP == "" {
				dstIP = normalizeIP(h)
			}
			if dstPort == 0 && p > 0 {
				dstPort = p
			}
		} else if net.ParseIP(hostSpec) == nil {
			domain = normalizeDomain(hostSpec)
		}
	}

	uHost, uPort, uEndpoint := sanitizeEndpointFromURL(rawURL)
	if domain == "" && uHost != "" && net.ParseIP(uHost) == nil {
		domain = normalizeDomain(uHost)
	}
	if dstPort == 0 && uPort > 0 {
		dstPort = uPort
	}
	if dstIP == "" && domain == "" {
		return nil, nil
	}
	if dstPort == 0 {
		dstPort = 443
	}

	proto := strings.ToLower(firstNonEmptyMap(kv, "proto", "protocol"))
	if proto == "" {
		proto = "tcp"
	}
	var dur time.Duration
	if dStr := firstNonEmptyMap(kv, "duration", "elapsed"); dStr != "" {
		dur, _ = parseFlexibleDuration(dStr)
	}
	cnt := 1
	if cStr := kv["count"]; cStr != "" {
		if parsed, err := strconv.Atoi(cStr); err == nil && parsed > 0 {
			cnt = parsed
		}
	}

	return nil, &OutboundConnectionEvent{
		Timestamp: ts,
		SrcIP:     normalizeIP(firstNonEmptyMap(kv, "src", "src_ip", "client")),
		DstIP:     dstIP,
		DstPort:   dstPort,
		Domain:    domain,
		URLPath:   uEndpoint,
		Proto:     proto,
		Container: firstNonEmptyMap(kv, "container", "container_name"),
		Process:   firstNonEmptyMap(kv, "process", "comm"),
		Duration:  dur,
		Count:     cnt,
		Source:    "proxy_log",
	}
}

// AnalyzeOutbound parses all provided snapshots and logs, filters to `[Now - Window, Now]`,
// correlates DNS resolutions with outbound connections, and produces sorted DestinationRecords.
func AnalyzeOutbound(input OutboundInput, opts AnalysisOptions) ([]DestinationRecord, []DNSResolutionEvent) {
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}
	win := opts.Window
	if win <= 0 {
		win = DefaultAnalysisWindow
	}
	cutoff := now.Add(-win)

	containerMap := make(map[string]string, len(opts.ContainerIPs))
	for ip, name := range opts.ContainerIPs {
		if nip := normalizeIP(ip); nip != "" && name != "" {
			containerMap[nip] = name
		}
	}
	if len(input.DockerNetworkJSON) > 0 {
		if nets, err := ParseDockerNetworks(input.DockerNetworkJSON); err == nil {
			for ip, name := range ExtractContainerIPMap(nets) {
				if _, exists := containerMap[ip]; !exists {
					containerMap[ip] = name
				}
			}
		}
	}

	var allConns []OutboundConnectionEvent
	own := map[string]bool{} // addresses of the host, which conntrack names as the destination of what comes in
	for _, snap := range input.SSSnapshots {
		ts := snap.CapturedAt.UTC()
		if snap.CapturedAt.IsZero() {
			ts = now
		}
		outbound, inbound := ParseSSSnapshot(snap.Raw, ts)
		for _, c := range slices.Concat(outbound, inbound) {
			own[c.SrcIP] = true
		}
		allConns = append(allConns, outbound...)
	}
	for _, snap := range input.ConntrackSnapshots {
		ts := snap.CapturedAt.UTC()
		if snap.CapturedAt.IsZero() {
			ts = now
		}
		allConns = append(allConns, ParseConntrackSnapshot(snap.Raw, ts)...)
	}

	rawDNS, logConns := ParseDNSAndProxyLogs(input.DNSAndProxyLogs, now)
	allConns = append(allConns, logConns...)

	// Filter DNS resolutions within [cutoff, now] and build lookup tables for prior-DNS correlation.
	var windowDNS []DNSResolutionEvent
	ipResolutions := make(map[string][]dnsObservation)

	for _, ev := range rawDNS {
		ts := ev.Timestamp.UTC()
		if ev.Timestamp.IsZero() {
			ts = now
		}
		if ts.Before(cutoff) || ts.After(now.Add(5*time.Minute)) {
			continue
		}
		if ev.Container == "" && ev.ClientIP != "" {
			ev.Container = containerMap[ev.ClientIP]
		}
		ev.Timestamp = ts
		windowDNS = append(windowDNS, ev)

		for _, ip := range ev.ResolvedIPs {
			nip := normalizeIP(ip)
			if nip == "" {
				continue
			}
			ipResolutions[nip] = append(ipResolutions[nip], dnsObservation{
				domain:    ev.Domain,
				clientIP:  ev.ClientIP,
				container: ev.Container,
				ts:        ts,
			})
		}
	}

	// Step 1: Collapse repeated polling of the exact same live 4-tuple `(proto, srcIP, srcPort, dstIP, dstPort)`
	// across periodic `ss`/`conntrack` snapshots into a single logical session while tracking its observed lifespan.
	type sessionKey struct {
		proto   string
		srcIP   string
		srcPort int
		dstIP   string
		dstPort int
	}
	type logicalSession struct {
		ev        OutboundConnectionEvent
		firstSeen time.Time
		lastSeen  time.Time
	}

	tupleSessions := make(map[sessionKey]*logicalSession)
	var discreteSessions []logicalSession

	for _, ev := range allConns {
		ts := ev.Timestamp.UTC()
		if ev.Timestamp.IsZero() {
			ts = now
		}
		if ts.Before(cutoff) || ts.After(now.Add(5*time.Minute)) {
			continue
		}
		ev.Timestamp = ts

		if ev.DstIP != "" && (own[ev.DstIP] || !opts.IncludeLoopback && IsLoopbackIP(ev.DstIP)) {
			continue
		}
		if ev.Container == "" && ev.SrcIP != "" {
			ev.Container = containerMap[ev.SrcIP]
		}
		if ev.Proto == "" {
			ev.Proto = "tcp"
		}

		if ev.SrcPort > 0 && (ev.Source == "ss" || ev.Source == "conntrack") {
			sk := sessionKey{
				proto:   ev.Proto,
				srcIP:   ev.SrcIP,
				srcPort: ev.SrcPort,
				dstIP:   ev.DstIP,
				dstPort: ev.DstPort,
			}
			if existing, ok := tupleSessions[sk]; ok {
				if ts.Before(existing.firstSeen) {
					existing.firstSeen = ts
				}
				if ts.After(existing.lastSeen) {
					existing.lastSeen = ts
				}
				if ev.Duration > existing.ev.Duration {
					existing.ev.Duration = ev.Duration
				}
				if existing.ev.Container == "" && ev.Container != "" {
					existing.ev.Container = ev.Container
				}
				if existing.ev.Process == "" && ev.Process != "" {
					existing.ev.Process = ev.Process
				}
				continue
			}
			tupleSessions[sk] = &logicalSession{
				ev:        ev,
				firstSeen: ts,
				lastSeen:  ts,
			}
		} else {
			discreteSessions = append(discreteSessions, logicalSession{
				ev:        ev,
				firstSeen: ts,
				lastSeen:  ts,
			})
		}
	}

	for _, s := range tupleSessions {
		span := s.lastSeen.Sub(s.firstSeen)
		if span > s.ev.Duration {
			s.ev.Duration = span
		}
		discreteSessions = append(discreteSessions, *s)
	}

	// Step 2: Correlate each session with prior DNS resolutions and aggregate by destination + workload.
	type destAggKey struct {
		ip        string
		domain    string
		port      int
		proto     string
		container string
		process   string
	}

	aggMap := make(map[destAggKey]*DestinationRecord)

	for _, sess := range discreteSessions {
		ev := sess.ev
		hadPriorDNS := false
		resolvedDomain := normalizeDomain(ev.Domain)
		if resolvedDomain != "" {
			hadPriorDNS = true
		} else if ev.DstIP != "" {
			if dom, ok := matchPriorDNS(ipResolutions[ev.DstIP], ev.Container, ev.SrcIP, sess.firstSeen); ok {
				resolvedDomain = dom
				hadPriorDNS = true
			}
		}

		ak := destAggKey{
			ip:        ev.DstIP,
			domain:    resolvedDomain,
			port:      ev.DstPort,
			proto:     ev.Proto,
			container: ev.Container,
			process:   ev.Process,
		}
		rec, exists := aggMap[ak]
		if !exists {
			rec = &DestinationRecord{
				TargetID:   opts.TargetID,
				IP:         ev.DstIP,
				Domain:     resolvedDomain,
				Port:       ev.DstPort,
				Proto:      ev.Proto,
				Container:  ev.Container,
				Process:    ev.Process,
				IsPublicIP: IsPublicRoutableIP(ev.DstIP),
				FirstSeen:  sess.firstSeen,
				LastSeen:   sess.lastSeen,
			}
			aggMap[ak] = rec
		}

		cnt := ev.Count
		if cnt <= 0 {
			cnt = 1
		}
		rec.ConnectionCount += cnt
		if ev.Duration > rec.MaxDuration {
			rec.MaxDuration = ev.Duration
			rec.MaxDurationSeconds = int64(ev.Duration.Round(time.Second) / time.Second)
		}
		if hadPriorDNS {
			rec.HadPriorDNS = true
		}
		if ev.URLPath != "" {
			rec.ObservedEndpoints = appendUnique(rec.ObservedEndpoints, ev.URLPath)
		}
		if sess.firstSeen.Before(rec.FirstSeen) {
			rec.FirstSeen = sess.firstSeen
		}
		if sess.lastSeen.After(rec.LastSeen) {
			rec.LastSeen = sess.lastSeen
		}
		if ev.Source != "" {
			rec.Sources = appendUnique(rec.Sources, ev.Source)
		}
	}

	out := make([]DestinationRecord, 0, len(aggMap))
	for _, rec := range aggMap {
		sort.Strings(rec.ObservedEndpoints)
		sort.Strings(rec.Sources)
		out = append(out, *rec)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ConnectionCount != out[j].ConnectionCount {
			return out[i].ConnectionCount > out[j].ConnectionCount
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Container < out[j].Container
	})

	return out, windowDNS
}

type dnsObservation struct {
	domain    string
	clientIP  string
	container string
	ts        time.Time
}

func matchPriorDNS(candidates []dnsObservation, container, srcIP string, connTime time.Time) (string, bool) {
	// Prefer an exact workload match (same container or client IP) resolved at or before connTime (+2s clock skew tolerance).
	skewAllowance := connTime.Add(2 * time.Second)
	var bestDomain string
	var bestTime time.Time
	foundWorkload := false

	for _, c := range candidates {
		if c.ts.After(skewAllowance) {
			continue
		}
		workloadMatch := (container != "" && c.container == container) || (srcIP != "" && c.clientIP == srcIP)
		if workloadMatch {
			if !foundWorkload || c.ts.After(bestTime) {
				foundWorkload = true
				bestDomain = c.domain
				bestTime = c.ts
			}
		} else if !foundWorkload && c.container == "" && c.clientIP == "" {
			// Host-wide DNS cache entry without per-client attribution.
			if bestDomain == "" || c.ts.After(bestTime) {
				bestDomain = c.domain
				bestTime = c.ts
			}
		}
	}
	if bestDomain != "" {
		return bestDomain, true
	}
	return "", false
}

// IsLoopbackIP reports whether ipStr is a loopback IPv4 or IPv6 address.
func IsLoopbackIP(ipStr string) bool {
	addr, err := netip.ParseAddr(normalizeIP(ipStr))
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

// IsPublicRoutableIP reports whether ipStr is a globally routable public IPv4 or IPv6 address
// (excluding RFC1918 private, loopback, link-local, multicast, unspecified, RFC6598 CGNAT/Tailscale,
// IPv6 ULA, and documentation/benchmark special blocks ONLY when non-public — note: RFC 5737 TEST-NET
// ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 ARE treated as public so unit tests and
// examples using safe documentation public IPs evaluate identically to real internet public IPs).
func IsPublicRoutableIP(ipStr string) bool {
	norm := normalizeIP(ipStr)
	if norm == "" {
		return false
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Exclude CGNAT / Tailscale 100.64.0.0/10.
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return false
		}
		if b[0] == 0 || b[0] >= 224 {
			return false
		}
	}
	return true
}

func isWildcardPeerIP(ipStr string) bool {
	s := strings.TrimSpace(ipStr)
	return s == "*" || s == "0.0.0.0" || s == "::"
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || s == "-" {
		return ""
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if pct := strings.IndexByte(s, '%'); pct > 0 {
		s = s[:pct]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func normalizeDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" || s == "-" {
		return ""
	}
	if net.ParseIP(s) != nil {
		return ""
	}
	return s
}

func splitHostPortSpec(spec string) (string, int, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || s == "*:*" || strings.HasSuffix(s, ":*") {
		return "", 0, false
	}
	if strings.HasPrefix(s, "[") {
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return "", 0, false
		}
		p, err := strconv.Atoi(pStr)
		if err != nil {
			return "", 0, false
		}
		return normalizeIPOrHost(h), p, true
	}

	// Linux `ss` sometimes formats IPv4-mapped IPv6 without brackets as `::ffff:198.51.100.9:443`
	// or IPv6 as `2001:db8::1:443`. Split on the final colon and verify port is numeric.
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon <= 0 || lastColon == len(s)-1 {
		return "", 0, false
	}
	hostPart := s[:lastColon]
	portPart := s[lastColon+1:]
	port, err := strconv.Atoi(portPart)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	if pct := strings.IndexByte(hostPart, '%'); pct > 0 {
		hostPart = hostPart[:pct]
	}
	return normalizeIPOrHost(hostPart), port, true
}

func normalizeIPOrHost(h string) string {
	if nip := normalizeIP(h); nip != "" {
		return nip
	}
	return normalizeDomain(h)
}

func sanitizeEndpointFromURL(raw string) (host string, port int, endpoint string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", 0, ""
	}
	// Strip userinfo and query strings so embedded credentials or presigned tokens never enter facts.
	host = u.Hostname()
	if pStr := u.Port(); pStr != "" {
		port, _ = strconv.Atoi(pStr)
	} else if strings.EqualFold(u.Scheme, "http") {
		port = 80
	} else {
		port = 443
	}
	cleanPath := strings.TrimSpace(u.EscapedPath())
	segments := strings.Split(strings.Trim(cleanPath, "/"), "/")
	if len(segments) > 0 && segments[0] != "" {
		// Retain only host + top-level bucket/prefix segment (never full secret object tokens).
		endpoint = strings.ToLower(host) + "/" + core.SanitizeUntrustedText(segments[0], 64)
	} else {
		endpoint = strings.ToLower(host)
	}
	return host, port, endpoint
}

func extractInlineKV(line, key string) string {
	prefix := strings.ToLower(key) + "="
	for _, tok := range strings.Fields(line) {
		if strings.HasPrefix(strings.ToLower(tok), prefix) {
			return strings.Trim(tok[len(prefix):], `",;`)
		}
	}
	return ""
}

func extractLeadingTimestamp(line string, fallback time.Time) time.Time {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return fallback
	}
	if ts, ok := parseLogTimestamp(fields[0], fallback); ok {
		return ts
	}
	// Syslog 3-token prefix: `Dec  8 10:15:00`
	if len(fields) >= 3 {
		candidate := fmt.Sprintf("%d %s %s %s", fallback.Year(), fields[0], fields[1], fields[2])
		if t, err := time.Parse("2006 Jan 2 15:04:05", candidate); err == nil {
			return t.UTC()
		}
	}
	return fallback
}

func parseLogTimestamp(raw string, fallback time.Time) (time.Time, bool) {
	s := strings.Trim(raw, "[]\"',")
	if s == "" {
		return fallback, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 1_000_000_000 && f < 99_999_999_999 {
		sec := int64(f)
		nsec := int64((f - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	}
	return fallback, false
}

func parseFlexibleDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(secs * float64(time.Second)), nil
	}
	return time.ParseDuration(s)
}

func firstNonEmptyStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(strVal(m[k])); v != "" {
			return v
		}
	}
	return ""
}

func firstNonEmptyMap(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func floatValOk(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		return tv, true
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case json.Number:
		f, err := tv.Float64()
		if err == nil {
			return f, true
		}
	}
	return 0, false
}
