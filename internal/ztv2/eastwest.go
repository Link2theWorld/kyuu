package ztv2

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

const (
	// CollectorIDEastWest is the plugin ID for the opt-in ZT-04 passive TCP-handshake probe collector.
	CollectorIDEastWest = "ztv2.eastwest_probe"

	// FactKindZT04EastWestProbe records the TCP three-way handshake outcome from an edge/test node
	// to an internal database or internal API port (strictly zero payload bytes sent, zero auth attempted).
	FactKindZT04EastWestProbe = "zt04.eastwest_probe"

	// RuleZT04EastWestUnsegmented flags internal DB or internal API ports reachable from edge/test nodes.
	RuleZT04EastWestUnsegmented = "zt04.eastwest_unsegmented_service"
)

// EastWestTarget defines one internal database or internal API port checked during an opt-in ZT-04 probe.
type EastWestTarget struct {
	Host    string `json:"host" yaml:"host"`
	Port    int    `json:"port" yaml:"port"`
	Service string `json:"service,omitempty" yaml:"service,omitempty"`
	Kind    string `json:"kind,omitempty" yaml:"kind,omitempty"` // "database" or "internal_api"
}

// EastWestProbeConfig configures the ZT-04 TCP-handshake-only east-west segmentation check.
// Enabled defaults strictly to false and performs zero probes unless opted in.
type EastWestProbeConfig struct {
	Enabled     bool
	SourceNode  string
	Targets     []EastWestTarget
	Timeout     time.Duration
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
}

// EastWestProbeCollector performs opt-in TCP-handshake-only connectivity checks from edge/test nodes
// to production databases and internal APIs. It immediately closes established sockets without sending
// a single byte or attempting authentication.
type EastWestProbeCollector struct {
	cfg EastWestProbeConfig
}

// NewEastWestProbeCollector constructs an EastWestProbeCollector (disabled by default unless cfg.Enabled == true).
func NewEastWestProbeCollector(cfg EastWestProbeConfig) *EastWestProbeCollector {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.DialContext == nil {
		dialer := &net.Dialer{Timeout: cfg.Timeout}
		cfg.DialContext = dialer.DialContext
	}
	return &EastWestProbeCollector{cfg: cfg}
}

func (c *EastWestProbeCollector) ID() string { return CollectorIDEastWest }

// Collect executes TCP three-way handshake checks ONLY when c.cfg.Enabled is explicitly true.
// When disabled (the default), Collect returns (nil, nil) without performing any network calls,
// ensuring ZT-04 evaluates to ZTNotAssessed ("Not assessed").
func (c *EastWestProbeCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if !c.cfg.Enabled {
		return nil, nil
	}
	if len(c.cfg.Targets) == 0 {
		return nil, nil
	}

	sourceNode := strings.TrimSpace(c.cfg.SourceNode)
	if sourceNode == "" {
		sourceNode = strings.TrimSpace(target.ID)
	}
	if sourceNode == "" {
		sourceNode = "edge-probe"
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = sourceNode
	}

	var facts []core.Fact
	for _, t := range c.cfg.Targets {
		host := strings.TrimSpace(t.Host)
		if host == "" || t.Port <= 0 || t.Port > 65535 {
			continue
		}
		kind := classifyEastWestTargetKind(t.Kind, t.Service, t.Port)
		svc := strings.TrimSpace(t.Service)
		if svc == "" {
			svc = defaultServiceNameForPort(t.Port, kind)
		}

		addr := net.JoinHostPort(host, strconv.Itoa(t.Port))
		probeCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
		start := time.Now()
		conn, err := c.cfg.DialContext(probeCtx, "tcp", addr)
		data := map[string]any{
			"source_node": sourceNode,
			"target_host": host,
			"target_port": t.Port,
			"target_kind": kind,
			"service":     svc,
			"reachable":   false,
			"latency_ms":  int(time.Since(start).Milliseconds()),
		}
		if err == nil && conn != nil {
			data["reachable"] = true
			for key, end := range map[string]net.Addr{"source_address": conn.LocalAddr(), "target_address": conn.RemoteAddr()} {
				if a, ok := end.(*net.TCPAddr); ok {
					data[key] = a.AddrPort().Addr().Unmap().WithZone("").String()
				}
			}
			// Immediately close the TCP socket after handshake: send ZERO bytes, read ZERO bytes, attempt ZERO auth.
			_ = conn.Close()
		}
		cancel()

		factKey := fmt.Sprintf("%s->%s:%d", sourceNode, host, t.Port)
		facts = append(facts, core.NewFact(c.ID(), targetID, FactKindZT04EastWestProbe, factKey, data))
	}

	return facts, nil
}

func classifyEastWestTargetKind(explicitKind, service string, port int) string {
	lk := strings.ToLower(strings.TrimSpace(explicitKind))
	if lk == "database" || lk == "db" {
		return "database"
	}
	if lk == "internal_api" || lk == "api" {
		return "internal_api"
	}
	ls := strings.ToLower(strings.TrimSpace(service))
	switch port {
	case 3306, 5432, 6379, 27017, 9200, 9042, 1433, 5672:
		return "database"
	}
	for _, kw := range []string{"postgres", "mysql", "mariadb", "redis", "mongo", "elastic", "cassandra", "db"} {
		if strings.Contains(ls, kw) {
			return "database"
		}
	}
	return "internal_api"
}

func defaultServiceNameForPort(port int, kind string) string {
	switch port {
	case 5432:
		return "postgresql"
	case 3306:
		return "mysql"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	case 9200:
		return "elasticsearch"
	default:
		if kind == "database" {
			return fmt.Sprintf("database-%d", port)
		}
		return fmt.Sprintf("internal-api-%d", port)
	}
}

func evaluateZT04EastWestRules(eval core.EvalContext) ([]core.Finding, error) {
	now := evalNow(eval)
	var findings []core.Finding
	seen := make(map[string]bool)

	for _, f := range eval.FactsOfKind(FactKindZT04EastWestProbe) {
		reachable, ok := boolVal(f.Data, "reachable")
		if !ok || !reachable {
			continue
		}
		sourceNode := strings.TrimSpace(strVal(f.Data, "source_node"))
		if sourceNode == "" {
			sourceNode = f.TargetID
		}
		targetHost := strings.TrimSpace(strVal(f.Data, "target_host"))
		targetPort, ok := intVal(f.Data, "target_port")
		if !ok || targetHost == "" || targetPort <= 0 {
			continue
		}
		svc := strings.TrimSpace(strVal(f.Data, "service"))
		kind := classifyEastWestTargetKind(strVal(f.Data, "target_kind"), svc, targetPort)
		if svc == "" {
			svc = defaultServiceNameForPort(targetPort, kind)
		}

		dedup := fmt.Sprintf("%s->%s:%d", sourceNode, targetHost, targetPort)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true

		severity := core.RiskHigh
		impact := core.ImpactServiceCompromise
		if kind == "database" {
			severity = core.RiskCritical
			impact = core.ImpactDataExposure
		}

		// The host that has the port refuses the machine that tried it, so the finding is about that host if it was audited.
		sourceAddr, targetAddr := strVal(f.Data, "source_address"), strVal(f.Data, "target_address")
		owner := hostWithAddress(eval, targetAddr)
		if owner == "" {
			owner = sourceNode
		}

		assetID := fmt.Sprintf("%s:eastwest:%s:%d", sourceNode, targetHost, targetPort)
		finding := core.Finding{
			RuleID:   RuleZT04EastWestUnsegmented,
			Module:   ModuleID,
			Title:    fmt.Sprintf("%s %s:%d reachable from %s", svc, targetHost, targetPort, sourceNode),
			Severity: severity,
			Impact:   impact,
			Asset: core.Asset{
				Type:     "internal_endpoint",
				ID:       assetID,
				Name:     svc,
				Host:     owner,
				Location: fmt.Sprintf("%s:%d", targetHost, targetPort),
				Scope:    core.AssetScopeHost,
			},
			Reachability: core.Reachability{
				Level:    core.ReachInternalOnly,
				Verified: true,
				Sources:  []string{"eastwest_tcp_handshake"},
			},
			AttackPath: []string{
				fmt.Sprintf("compromised edge or test node %s", sourceNode),
				fmt.Sprintf("unsegmented east-west TCP access to %s:%d (%s)", targetHost, targetPort, svc),
				fmt.Sprintf("lateral movement to %s", kind),
			},
			Remediation: core.RemediationPlan{
				TemplateID: remediation.TemplateZT04SegmentNetwork,
				Params: map[string]string{
					"source_node": sourceNode,
					"target_host": targetHost,
					"target_port": strconv.Itoa(targetPort),
					"service":     svc,
				},
			},
			Explanation: fmt.Sprintf("%s (%s:%d) accepted a TCP connection from %s. zero_trust.east_west.targets lists it as a port that %[4]s should not reach.",
				svc, targetHost, targetPort, sourceNode),
			Status:      core.StatusNew,
			FirstSeenAt: now,
			LastSeenAt:  now,
		}
		finding.SetEvidence(map[string]any{
			"zt_law":      string(core.LawZT04),
			"source_node": sourceNode,
			"target_host": targetHost,
			"target_port": targetPort,
			"target_kind": kind,
			"service":     svc,
			"reachable":   true,

			"source_address": sourceAddr,
			"target_address": targetAddr,
		})
		finding.EnsureFingerprint(dedup)
		findings = append(findings, finding)
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Asset.ID < findings[j].Asset.ID
	})
	return findings, nil
}

// hostWithAddress returns the audited host that has an address, or "" when none has it. Private networks repeat, so an
// address that several hosts have names none of them.
func hostWithAddress(eval core.EvalContext, addr string) string {
	var hosts []string
	for _, f := range eval.FactsOfKind(collectors.FactHostNetwork) {
		if addr != "" && slices.ContainsFunc(strSliceVal(f.Data, "addresses"), func(a string) bool {
			_, at, _ := strings.Cut(a, " ") // eth0 10.0.0.5/24
			ip, _, _ := strings.Cut(at, "/")
			return ip == addr
		}) {
			hosts = append(hosts, f.TargetID)
		}
	}
	for _, f := range eval.FactsOfKind(collectors.FactHostMeta) {
		if addr != "" && strVal(f.Data, "public_ip") == addr {
			hosts = append(hosts, f.TargetID)
		}
	}
	if slices.Sort(hosts); len(slices.Compact(hosts)) == 1 {
		return hosts[0]
	}
	return ""
}
