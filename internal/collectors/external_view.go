package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const maxExternalViewResponseBytes = 2 << 20 // 2 MiB bound

// DefaultExternalProbePorts are standard candidate ports checked when user-operated direct TCP probing is enabled without an explicit list.
var DefaultExternalProbePorts = []int{22, 80, 443, 1234, 2375, 3000, 3306, 4000, 5432, 6274, 6277, 6379, 8000, 8080, 9000, 11434, 27017}

// ExternalViewCollector performs optional external reachability verification via Shodan InternetDB
// and/or a user-operated External Probe. It is STRICTLY skipped when ExternalView is disabled (ExternalViewNone).
type ExternalViewCollector struct {
	Config      *core.Config
	Vault       *security.Vault
	HTTPClient  *http.Client
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	ProbePorts  []int
	Now         func() time.Time
}

// NewExternalViewCollector creates an ExternalViewCollector bound to cfg and optional vault.
func NewExternalViewCollector(cfg *core.Config, vault *security.Vault) *ExternalViewCollector {
	return &ExternalViewCollector{
		Config: cfg,
		Vault:  vault,
		Now:    func() time.Time { return time.Now().UTC() },
	}
}

// ID returns the collector plugin identifier.
func (c *ExternalViewCollector) ID() string { return "external_view" }

// Collect queries Shodan InternetDB and/or External Probe ONLY when explicitly enabled in Config.ExternalView.
func (c *ExternalViewCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if c.Config == nil || !IsExternalViewEnabled(c.Config.ExternalView) {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	publicIP := resolveTargetPublicIP(target)
	if publicIP == "" {
		return nil, nil
	}

	evCfg := c.Config.ExternalView
	timeout := time.Duration(evCfg.ProbeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}

	var facts []core.Fact
	if evCfg.ShodanEnabled() {
		ports, err := c.queryShodanInternetDB(ctx, evCfg, publicIP, timeout)
		if err != nil {
			return nil, err
		}
		facts = append(facts, buildExternalExposureFact(
			c.ID(), target.ID, publicIP, string(core.ExternalViewShodanInternetDB), ports, now.Format(time.RFC3339), now,
		))
	}

	if evCfg.ExternalProbeEnabled() {
		ports, checkedAt, err := c.queryExternalProbe(ctx, evCfg, publicIP, timeout, now)
		if err != nil {
			return nil, err
		}
		facts = append(facts, buildExternalExposureFact(
			c.ID(), target.ID, publicIP, string(core.ExternalViewExternalProbe), ports, checkedAt, now,
		))
	}

	return facts, nil
}

func resolveTargetPublicIP(target core.TargetConfig) string {
	if ip := strings.TrimSpace(target.PublicIP); ip != "" {
		return ip
	}
	host := strings.TrimSpace(target.Host)
	if parsed := net.ParseIP(host); parsed != nil && !parsed.IsLoopback() && !parsed.IsPrivate() && !IsTailscaleIP(host) {
		return host
	}
	return ""
}

type shodanInternetDBResponse struct {
	IP    string `json:"ip"`
	Ports []int  `json:"ports"`
}

func (c *ExternalViewCollector) queryShodanInternetDB(ctx context.Context, cfg core.ExternalViewConfig, publicIP string, timeout time.Duration) ([]int, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.ShodanBaseURL), "/")
	if base == "" {
		base = "https://internetdb.shodan.io"
	}
	endpoint := base + "/" + url.PathEscape(publicIP)

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("collectors: shodan internetdb query failed: %w", err)
	}
	defer resp.Body.Close()

	// Shodan InternetDB returns 404 when an IP has zero indexed open ports.
	if resp.StatusCode == http.StatusNotFound {
		return []int{}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("collectors: shodan internetdb returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxExternalViewResponseBytes))
	if err != nil {
		return nil, err
	}
	var parsed shodanInternetDBResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("collectors: decode shodan internetdb json: %w", err)
	}
	ports := normalizePortList(parsed.Ports)
	return ports, nil
}

type probeEndpointResponse struct {
	OpenTCPPorts []int  `json:"open_tcp_ports"`
	OpenPorts    []int  `json:"open_ports"`
	Ports        []int  `json:"ports"`
	CheckedAt    string `json:"checked_at"`
}

func (c *ExternalViewCollector) queryExternalProbe(ctx context.Context, cfg core.ExternalViewConfig, publicIP string, timeout time.Duration, now time.Time) ([]int, string, error) {
	ep := strings.TrimSpace(cfg.ProbeEndpoint)
	if strings.HasPrefix(ep, "http://") || strings.HasPrefix(ep, "https://") {
		ports, checkedAt, err := c.queryHTTPProbeEndpoint(ctx, cfg, ep, publicIP, timeout)
		if err != nil {
			return nil, "", err
		}
		if checkedAt == "" {
			checkedAt = now.Format(time.RFC3339)
		}
		return ports, checkedAt, nil
	}

	// Harmless passive TCP handshake check (connect and close immediately — zero bytes sent).
	portsToCheck := c.ProbePorts
	if len(portsToCheck) == 0 {
		portsToCheck = DefaultExternalProbePorts
	}
	// All at the same time: a firewall that drops the packets lets each port wait for the whole timeout.
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	isOpen := make([]bool, len(portsToCheck))
	var dials sync.WaitGroup
	for i, port := range portsToCheck {
		if port <= 0 || port > 65535 {
			continue
		}
		dials.Go(func() {
			conn, err := c.dialProbe(dialCtx, net.JoinHostPort(publicIP, strconv.Itoa(port)), timeout)
			if err == nil && conn != nil {
				_ = conn.Close()
				isOpen[i] = true
			}
		})
	}
	dials.Wait()
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	var open []int
	for i, port := range portsToCheck {
		if isOpen[i] {
			open = append(open, port)
		}
	}
	return normalizePortList(open), now.Format(time.RFC3339), nil
}

func (c *ExternalViewCollector) queryHTTPProbeEndpoint(ctx context.Context, cfg core.ExternalViewConfig, endpoint, publicIP string, timeout time.Duration) ([]int, string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, "", fmt.Errorf("collectors: invalid probe_endpoint %q: %w", endpoint, err)
	}
	q := u.Query()
	q.Set("ip", publicIP)
	if len(c.ProbePorts) > 0 {
		strs := make([]string, 0, len(c.ProbePorts))
		for _, p := range c.ProbePorts {
			strs = append(strs, strconv.Itoa(p))
		}
		q.Set("ports", strings.Join(strs, ","))
	}
	u.RawQuery = q.Encode()

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")

	if ref := strings.TrimSpace(cfg.ProbeAuthVaultRef); ref != "" {
		if c.Vault == nil {
			return nil, "", ErrVaultRequired
		}
		tok, vErr := c.Vault.Get(ref)
		if vErr != nil {
			return nil, "", fmt.Errorf("collectors: load probe_auth_vault_ref %q: %w", ref, vErr)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(tok))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("collectors: external probe GET failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("collectors: external probe returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxExternalViewResponseBytes))
	if err != nil {
		return nil, "", err
	}
	var parsed probeEndpointResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, "", fmt.Errorf("collectors: decode external probe json: %w", err)
	}
	rawPorts := parsed.OpenTCPPorts
	if len(rawPorts) == 0 {
		rawPorts = parsed.OpenPorts
	}
	if len(rawPorts) == 0 {
		rawPorts = parsed.Ports
	}
	return normalizePortList(rawPorts), parsed.CheckedAt, nil
}

func (c *ExternalViewCollector) dialProbe(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func normalizePortList(ports []int) []int {
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}
