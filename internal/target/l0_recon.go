package target

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Canonical Fact.Kind constants emitted by L0Collector (compatible with collectors, nday, and zerotrust ZT-02).
const (
	L0CollectorID = core.CollectorTargetL0

	FactHostMeta         = collectors.FactHostMeta         // "host.meta"
	FactListeningSocket  = collectors.FactHostSocket       // "host.socket"
	FactExternalExposure = collectors.FactExternalExposure // "external.exposure"
	FactServiceBanner    = "service.banner"
	FactDNSPosture       = "dns.posture"
	FactTLSCertificate   = "tls.certificate"
	FactCTSubdomains     = "tls.ct_subdomains"
	FactCDNExposure      = "external.cdn_exposure"
)

const (
	// MaxL0OpTimeout enforces the strict <= 3s per-operation timeout bound on all L0 network operations.
	MaxL0OpTimeout     = 3 * time.Second
	DefaultL0OpTimeout = 2500 * time.Millisecond

	DefaultL0Concurrency = 8
	MaxL0Concurrency     = 32

	maxPassiveBannerBytes = 512
	maxCTResponseBytes    = 2 << 20 // 2 MiB safety bound for CT JSON
	defaultCTBaseURL      = "https://crt.sh"
)

// DefaultHighRiskPorts lists the high-risk blue-team TCP ports passively checked at L0, including the default
// ports of self-hosted AI infrastructure (LM Studio 1234, LiteLLM 4000, MCP Inspector 6274/6277, vLLM 8000, Ollama 11434).
var DefaultHighRiskPorts = []int{22, 80, 443, 1234, 2375, 2379, 3000, 3306, 4000, 5432, 6274, 6277, 6379, 8000, 8080, 8443, 9000, 9200, 11434, 27017}

// DNSResolver abstracts read-only DNS lookups (*net.Resolver satisfies DNSResolver natively).
type DNSResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupNS(ctx context.Context, host string) ([]*net.NS, error)
	LookupMX(ctx context.Context, host string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// TLSDialer performs a passive TLS handshake to inspect the peer certificate chain and negotiated TLS state.
type TLSDialer interface {
	DialTLS(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error)
}

// TLSDialerFunc adapts a function into a TLSDialer.
type TLSDialerFunc func(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error)

func (f TLSDialerFunc) DialTLS(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error) {
	return f(ctx, addr, serverName)
}

// TCPProbeResult captures passive TCP handshake reachability and any server-initiated greeting banner.
type TCPProbeResult struct {
	Open   bool
	Banner string
}

// TCPProber performs a safe TCP handshake check and optional server-first passive banner read (zero exploit/fuzz bytes sent).
// A refused connection is Open false; no answer is an error.
type TCPProber interface {
	ProbeTCP(ctx context.Context, host string, port int) (TCPProbeResult, error)
}

// TCPProberFunc adapts a function into a TCPProber.
type TCPProberFunc func(ctx context.Context, host string, port int) (TCPProbeResult, error)

func (f TCPProberFunc) ProbeTCP(ctx context.Context, host string, port int) (TCPProbeResult, error) {
	return f(ctx, host, port)
}

// HTTPDoer executes passive HTTP HEAD/GET requests without following open redirects (*http.Client satisfies HTTPDoer).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// HTTPDoerFunc adapts a function into an HTTPDoer.
type HTTPDoerFunc func(req *http.Request) (*http.Response, error)

func (f HTTPDoerFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}

// L0Collector performs zero-credential external blue-team surface reconnaissance on
// KindDomain, KindURL, KindIP, KindCIDR, and the host portion of KindSSH.
type L0Collector struct {
	DNS               DNSResolver
	TLS               TLSDialer
	TCP               TCPProber
	HTTP              HTTPDoer
	Ports             []int
	OpTimeout         time.Duration
	Concurrency       int
	EnableCTDiscovery    bool
	VersionProbe         bool // GET the version endpoints of recognized self-hosted AI services
	DisableAIReconProbes bool // disable bounded AI recon surface probes (bare-IP TLS leak, metadata, 404 diff)
	ProbeBareIPTLS       bool // also probe bare primary IP without SNI when scanning a domain target
	DisableWebExposure   bool // disable the bundle, source map, runtime config, and error page checks
	// ConfiguredTargets lists the user's other targets. A bundle on another host is fetched only when that
	// host is one of them; otherwise it is recorded and never requested.
	ConfiguredTargets []core.TargetConfig
	CTBaseURL            string
	CTSubdomainFunc   func(ctx context.Context, domain string) ([]string, error)
	Now               func() time.Time
}

// NewL0Collector returns an L0Collector configured with safe bounded defaults (<= 3s per-op timeout, concurrency 8, CT discovery off).
func NewL0Collector() *L0Collector {
	return &L0Collector{
		OpTimeout:         DefaultL0OpTimeout,
		Concurrency:       DefaultL0Concurrency,
		EnableCTDiscovery: false,
		CTBaseURL:         defaultCTBaseURL,
		Now:               func() time.Time { return time.Now().UTC() },
	}
}

// ID returns the collector plugin identifier.
func (c *L0Collector) ID() string { return L0CollectorID }

// Collect satisfies core.Collector by resolving TargetConfig.Host and running L0 external recon.
func (c *L0Collector) Collect(ctx context.Context, tc core.TargetConfig) ([]core.Fact, error) {
	if tc.Type == core.TargetTypeFixture || tc.Type == core.TargetTypeLocal {
		return nil, nil
	}
	rawHost := strings.TrimSpace(tc.Host)
	if rawHost == "" {
		rawHost = strings.TrimSpace(tc.PublicIP)
	}
	if rawHost == "" {
		return nil, nil
	}
	spec, err := Resolve(rawHost)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(tc.ID) != "" {
		spec.TargetID = strings.TrimSpace(tc.ID)
	}
	if strings.TrimSpace(tc.Name) != "" {
		spec.Name = strings.TrimSpace(tc.Name)
	}
	if tc.SSHPort > 0 && spec.Port == 0 {
		spec.Port = tc.SSHPort
	}
	return c.CollectSpec(ctx, spec)
}

// CollectSpec runs zero-credential L0 external surface inspection on spec.
func (c *L0Collector) CollectSpec(ctx context.Context, spec Spec) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch spec.Kind {
	case KindDomain, KindURL, KindIP, KindCIDR, KindSSH:
	default:
		return nil, nil
	}

	targetID := strings.TrimSpace(spec.TargetID)
	if targetID == "" {
		targetID = spec.Slug()
	}
	now := c.nowUTC()
	opTimeout := c.effectiveOpTimeout()
	dns := c.effectiveDNS(opTimeout)
	tlsDialer := c.effectiveTLS(opTimeout)
	tcpProber := c.effectiveTCP(opTimeout)
	httpDoer := c.effectiveHTTP(opTimeout)

	var facts []core.Fact

	// CIDR multi-host bounded sweep (strictly capped to MaxCIDRHosts = 64).
	if spec.Kind == KindCIDR {
		hosts := spec.Hosts()
		if len(hosts) > MaxCIDRHosts {
			hosts = hosts[:MaxCIDRHosts]
		}
		ports := c.candidatePorts(spec)
		anyAnswered := false
		for _, hostIP := range hosts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			hostTargetID := targetID
			if len(hosts) > 1 {
				hostTargetID = fmt.Sprintf("%s:%s", targetID, hostIP)
			}
			isPriv := false
			if addr, err := netip.ParseAddr(hostIP); err == nil {
				isPriv = isPrivateAddr(addr)
			}
			hostFacts, answered := c.collectHostPortsAndTLS(ctx, hostTargetID, hostIP, hostIP, "", ports, "", 0, isPriv, nil, "", tcpProber, tlsDialer, httpDoer, opTimeout, now, nil)
			facts = append(facts, hostFacts...)
			anyAnswered = anyAnswered || answered
		}
		if !anyAnswered {
			facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactHostMeta, targetID, map[string]any{
				"host_id": targetID, "hostname": core.SanitizeUntrustedText(spec.Raw, 253), "public_ip": "", "os_id": "unknown", "ecosystem": "",
				core.HostMetaUnreached: fmt.Sprintf("no answer from any of %d addresses on %d ports", len(hosts), len(ports)),
			}), now))
		}
		return facts, nil
	}

	host := strings.TrimSpace(spec.Host)
	if host == "" {
		return nil, nil
	}

	// 1. DNS Posture (for domain names in KindDomain, KindURL, or KindSSH).
	var resolvedIPv4 []string
	var resolvedIPv6 []string
	var cnameTarget, unreached string
	_, hostIsLiteralIP := netip.ParseAddr(host)
	isDomainHost := hostIsLiteralIP != nil

	if isDomainHost {
		dnsFact, v4, v6, cname, addrErr := c.collectDNSPosture(ctx, dns, targetID, host, opTimeout, now)
		if len(v4)+len(v6) == 0 {
			unreached = "no address for " + host
			if addrErr != nil {
				unreached += ": " + addrErr.Error()
			}
		}
		facts = append(facts, dnsFact)
		resolvedIPv4 = v4
		resolvedIPv6 = v6
		cnameTarget = cname
	} else if spec.IP != "" {
		if addr, err := netip.ParseAddr(spec.IP); err == nil {
			if addr.Is4() {
				resolvedIPv4 = []string{addr.String()}
			} else {
				resolvedIPv6 = []string{addr.String()}
			}
		}
	} else {
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Is4() {
				resolvedIPv4 = []string{addr.String()}
			} else {
				resolvedIPv6 = []string{addr.String()}
			}
		}
	}

	allResolvedIPs := make([]string, 0, len(resolvedIPv4)+len(resolvedIPv6))
	allResolvedIPs = append(allResolvedIPs, resolvedIPv4...)
	allResolvedIPs = append(allResolvedIPs, resolvedIPv6...)

	primaryIP := ""
	if len(resolvedIPv4) > 0 {
		primaryIP = resolvedIPv4[0]
	} else if len(resolvedIPv6) > 0 {
		primaryIP = resolvedIPv6[0]
	}

	isPrivateTarget := spec.IsPrivate
	if primaryIP != "" {
		if addr, err := netip.ParseAddr(primaryIP); err == nil && isPrivateAddr(addr) {
			isPrivateTarget = true
		}
	}

	publicIP := ""
	if primaryIP != "" && !isPrivateTarget {
		publicIP = primaryIP
	}

	// Emit baseline host.meta fact so downstream KYUU rules can correlate host identity & public_ip.
	metaData := map[string]any{
		"host_id":   targetID,
		"hostname":  core.SanitizeUntrustedText(host, 253),
		"public_ip": publicIP,
		"os_id":     "unknown",
		"ecosystem": "",
	}

	// 2. Bounded TCP port reachability, passive banners, HTTP response headers, TLS cert inspection, and CDN detection.
	ports := c.candidatePorts(spec)
	serverName := ""
	if isDomainHost {
		serverName = host
	}
	explicitScheme := ""
	explicitPort := 0
	if (spec.Scheme == "https" || spec.Scheme == "http") && spec.Port > 0 {
		explicitScheme = spec.Scheme
		explicitPort = spec.Port
	}
	portAndTLSFacts, answered := c.collectHostPortsAndTLS(
		ctx, targetID, host, primaryIP, serverName, ports, explicitScheme, explicitPort, isPrivateTarget,
		allResolvedIPs, cnameTarget, tcpProber, tlsDialer, httpDoer, opTimeout, now, c.newWebExposureScan(spec),
	)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if unreached == "" && !answered {
		unreached = fmt.Sprintf("no answer from %s on %d ports", host, len(ports))
	}
	if unreached != "" {
		metaData[core.HostMetaUnreached] = core.SanitizeUntrustedText(unreached, 240)
	}
	facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactHostMeta, targetID, metaData), now))
	facts = append(facts, portAndTLSFacts...)

	// 3. Opt-in Certificate Transparency subdomain discovery (strictly off by default, graceful fallback on timeout/error).
	if c.EnableCTDiscovery && isDomainHost && !isInternalDomain(host) {
		var subs []string
		var ctErr error
		if c.CTSubdomainFunc != nil {
			ctCtx, cancel := context.WithTimeout(ctx, opTimeout)
			subs, ctErr = c.CTSubdomainFunc(ctCtx, host)
			cancel()
		} else {
			ctBase := strings.TrimSpace(c.CTBaseURL)
			if ctBase == "" {
				ctBase = defaultCTBaseURL
			}
			subs, ctErr = QueryCTSubdomains(ctx, host, httpDoer, ctBase, opTimeout)
		}
		if ctErr == nil && len(subs) > 0 {
			ctData := map[string]any{
				"domain":     host,
				"subdomains": subs,
				"count":      len(subs),
				"source":     "certificate_transparency",
			}
			facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactCTSubdomains, host, ctData), now))
		}
	}

	return facts, nil
}

type portObservation struct {
	port        int
	open        bool
	answered    bool // the host accepted or refused the connection
	banner      string
	httpServer  string
	httpPowered string
	httpStatus  int
	cdnHeaders  map[string]string
	ai          *core.AIService
	aiVersion   string
}

func (c *L0Collector) collectHostPortsAndTLS(
	ctx context.Context,
	targetID, dialHost, primaryIP, serverName string,
	ports []int,
	explicitScheme string,
	explicitPort int,
	isPrivateTarget bool,
	resolvedIPs []string,
	cnameTarget string,
	tcpProber TCPProber,
	tlsDialer TLSDialer,
	httpDoer HTTPDoer,
	opTimeout time.Duration,
	now time.Time,
	exposure *webExposureScan, // nil skips the web exposure checks (CIDR sweeps)
) (facts []core.Fact, answered bool) {
	explicitTLSPort := 0
	if explicitScheme == "https" && explicitPort > 0 {
		explicitTLSPort = explicitPort
	}
	concurrency := c.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultL0Concurrency
	}
	if concurrency > MaxL0Concurrency {
		concurrency = MaxL0Concurrency
	}

	results := make([]portObservation, len(ports))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for idx, port := range ports {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}

			probeCtx, cancel := context.WithTimeout(ctx, opTimeout)
			res, err := tcpProber.ProbeTCP(probeCtx, dialHost, p)
			cancel()
			if err != nil {
				return
			}
			results[i].answered = true
			if !res.Open {
				return
			}

			obs := portObservation{
				port:   p,
				open:   true,
				answered: true,
				banner: core.SanitizeUntrustedText(strings.TrimSpace(res.Banner), 200),
			}

			// For HTTP/HTTPS candidate ports, perform a passive redirect-disabled HEAD request to read Server/CDN headers.
			if (isHTTPInspectablePort(p) || (explicitTLSPort > 0 && p == explicitTLSPort)) && httpDoer != nil {
				scheme := "http"
				if isLikelyTLSPort(p) || (explicitTLSPort > 0 && p == explicitTLSPort) {
					scheme = "https"
				}
				hdrHost := dialHost
				if serverName != "" {
					hdrHost = serverName
				}
				origin := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(hdrHost, strconv.Itoa(p)))
				if (scheme == "http" && p == 80) || (scheme == "https" && p == 443) {
					origin = fmt.Sprintf("%s://%s", scheme, formatHostForURL(hdrHost))
				}
				hCtx, hCancel := context.WithTimeout(ctx, opTimeout)
				req, reqErr := http.NewRequestWithContext(hCtx, http.MethodHead, origin+"/", nil)
				if reqErr == nil {
					req.Header.Set("User-Agent", "KYUU-BlueTeam-Defender/1.0 (Passive-Audit)")
					resp, doErr := httpDoer.Do(req)
					if doErr == nil && resp != nil {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
						_ = resp.Body.Close()
						obs.httpStatus = resp.StatusCode
						obs.httpServer = core.SanitizeUntrustedText(strings.TrimSpace(resp.Header.Get("Server")), 160)
						obs.httpPowered = core.SanitizeUntrustedText(strings.TrimSpace(resp.Header.Get("X-Powered-By")), 120)
						obs.cdnHeaders = extractPassiveCDNHeaders(resp.Header)
						if svc, ok := classifyAIServicePort(p, resp.Header); ok {
							obs.ai = &svc
							obs.aiVersion = aiVersionFromHeader(svc, resp.Header)
						}
					}
				}
				hCancel()
				if c.VersionProbe && obs.httpStatus > 0 && obs.aiVersion == "" {
					known := obs.ai
					if known == nil {
						if svc, ok := classifyAIServicePort(p, nil); ok {
							known = &svc
						}
					}
					if svc, ver := probeAIVersion(ctx, httpDoer, origin, p, known, opTimeout); svc != nil {
						obs.ai, obs.aiVersion = svc, ver
					}
				}
			}
			if obs.ai == nil {
				if svc, ok := classifyAIServicePort(p, nil); ok {
					obs.ai = &svc
				}
			}

			results[i] = obs
		}(idx, port)
	}
	wg.Wait()

	for _, obs := range results {
		answered = answered || obs.answered
	}
	var openPorts []int
	var nonHTTPOpenPorts []int
	aggregatedCDNHeaders := make(map[string]string)

	bindAddr := primaryIP
	if bindAddr == "" {
		if _, err := netip.ParseAddr(dialHost); err == nil {
			bindAddr = dialHost
		} else {
			bindAddr = "0.0.0.0"
		}
	}

	for _, obs := range results {
		if !obs.open {
			continue
		}
		openPorts = append(openPorts, obs.port)
		if !isStandardCDNWebPort(obs.port) {
			nonHTTPOpenPorts = append(nonHTTPOpenPorts, obs.port)
		}
		for hk, hv := range obs.cdnHeaders {
			if _, exists := aggregatedCDNHeaders[hk]; !exists {
				aggregatedCDNHeaders[hk] = hv
			}
		}

		serviceSlug, processHint, product, version := classifyServiceAndBanner(obs.port, obs.banner, obs.httpServer, obs.httpPowered)
		if obs.ai != nil {
			serviceSlug, processHint, product, version = obs.ai.Slug, obs.ai.Slug, obs.ai.Package, obs.aiVersion
		}

		// Emit canonical host.socket fact compatible with zerotrust (ZT-02) and nday reachability rules.
		sockKey := fmt.Sprintf("tcp:%s:%d:%s", bindAddr, obs.port, processHint)
		sockData := map[string]any{
			"proto":             "tcp",
			"bind_address":      bindAddr,
			"interface":         "",
			"port":              obs.port,
			"process":           processHint,
			"service":           serviceSlug,
			"package":           product,
			"version":           version,
			"external_verified": !isPrivateTarget,
		}
		facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactListeningSocket, sockKey, sockData), now))

		// Emit passive service.banner fact when a banner or HTTP response was observed.
		if obs.banner != "" || obs.httpServer != "" || obs.httpStatus > 0 {
			bannerKey := fmt.Sprintf("%s:%d", dialHost, obs.port)
			bannerData := map[string]any{
				"host":         core.SanitizeUntrustedText(dialHost, 253),
				"ip":           primaryIP,
				"port":         obs.port,
				"proto":        "tcp",
				"service":      serviceSlug,
				"banner":       obs.banner,
				"http_server":  obs.httpServer,
				"x_powered_by": obs.httpPowered,
				"http_status":  obs.httpStatus,
				"product":      product,
				"version":      version,
				"passive_only": true,
			}
			facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactServiceBanner, bannerKey, bannerData), now))
		}
	}

	sort.Ints(openPorts)
	sort.Ints(nonHTTPOpenPorts)

	// Emit external.exposure fact for public targets so ZT-02 and N-day reachability treat verified open ports as ReachPublicVerified.
	// Without an answer from any port nothing was verified.
	exposureIP := primaryIP
	if exposureIP == "" {
		if _, err := netip.ParseAddr(dialHost); err == nil {
			exposureIP = dialHost
		}
	}
	if answered && !isPrivateTarget && (exposureIP != "" || len(openPorts) > 0) {
		expKeyIp := exposureIP
		if expKeyIp == "" {
			expKeyIp = dialHost
		}
		expData := map[string]any{
			"public_ip":   expKeyIp,
			"source":      "l0_external_probe",
			"open_ports":  openPorts,
			"verified_at": now.Format(time.RFC3339),
		}
		facts = append(facts, stampCollectedAt(core.NewFact(c.ID(), targetID, FactExternalExposure, "l0_external_probe:"+expKeyIp, expData), now))
	}

	// TLS certificate posture inspection on open TLS ports (or port 443/8443/explicit HTTPS URL port when open).
	tlsPorts := selectTLSPortsToInspect(openPorts, ports, explicitTLSPort)
	_, dialHostIsIP := netip.ParseAddr(dialHost)
	for _, tp := range tlsPorts {
		if ctx.Err() != nil {
			break
		}
		if tlsFact, state, ok := c.inspectTLSPortWithState(ctx, tlsDialer, targetID, dialHost, tp, serverName, opTimeout, now); ok {
			facts = append(facts, tlsFact)
			if !c.DisableAIReconProbes && serverName == "" && dialHostIsIP == nil {
				if leakFact, leaked := buildTLSIPCertLeakFact(c.ID(), targetID, dialHost, tp, state, now); leaked {
					facts = append(facts, leakFact)
				}
			}
		}
		if !c.DisableAIReconProbes && c.ProbeBareIPTLS && serverName != "" && !isPrivateTarget && primaryIP != "" {
			if leakFact, leaked := InspectBareIPTLSCertLeak(ctx, tlsDialer, c.ID(), targetID, primaryIP, tp, opTimeout, now); leaked {
				facts = append(facts, leakFact)
			}
		}
	}

	// CDN / Cloudflare edge vs direct origin exposure classification.
	ipsForCDN := resolvedIPs
	if len(ipsForCDN) == 0 && exposureIP != "" {
		ipsForCDN = []string{exposureIP}
	}
	cdnFact := c.buildCDNExposureFact(targetID, dialHost, ipsForCDN, cnameTarget, aggregatedCDNHeaders, openPorts, nonHTTPOpenPorts, answered, isPrivateTarget, now)
	facts = append(facts, cdnFact)

	// Bounded AI-era web recon surface probes (robots.txt/llms.txt/OpenAPI/health/legal + 404 differential)
	// on open standard web ports (443, 8443, 80) or explicit HTTP/HTTPS URL ports.
	if !c.DisableAIReconProbes && httpDoer != nil && ctx.Err() == nil {
		reconHost := dialHost
		if serverName != "" {
			reconHost = serverName
		}
		for _, wt := range selectAIReconWebTargets(dialHost, serverName, openPorts, explicitScheme, explicitPort) {
			if ctx.Err() != nil {
				break
			}
			if metaFact, ok := ProbeAIReconMetadata(ctx, httpDoer, c.ID(), targetID, wt.origin, reconHost, wt.port, opTimeout, now); ok {
				facts = append(facts, metaFact)
			}
			probes := fetchErrorProbes(ctx, httpDoer, wt.origin, opTimeout)
			if diffFact, ok := errorFingerprintDiff(probes, c.ID(), targetID, wt.origin, reconHost, wt.port, now); ok {
				facts = append(facts, diffFact)
			}
			if exposure != nil && ctx.Err() == nil {
				explicit := wt.port == explicitPort && wt.scheme == explicitScheme
				facts = append(facts, exposure.collectWebExposure(ctx, httpDoer, targetID, wt.origin, reconHost, wt.port, explicit, isPrivateTarget, probes, opTimeout, now)...)
			}
		}
	}

	return facts, answered
}

func (c *L0Collector) collectDNSPosture(
	ctx context.Context,
	dns DNSResolver,
	targetID, domain string,
	opTimeout time.Duration,
	now time.Time,
) (fact core.Fact, ipv4s, ipv6s []string, cname string, addrErr error) {
	v4Set := make(map[string]bool)
	v6Set := make(map[string]bool)

	ipCtx, ipCancel := context.WithTimeout(ctx, opTimeout)
	ipAddrs, ipErr := dns.LookupIPAddr(ipCtx, domain)
	ipCancel()
	if ipErr == nil {
		for _, item := range ipAddrs {
			if addr, ok := netip.AddrFromSlice(item.IP); ok {
				unmapped := addr.Unmap()
				s := unmapped.String()
				if unmapped.Is4() {
					if !v4Set[s] {
						v4Set[s] = true
						ipv4s = append(ipv4s, s)
					}
				} else if unmapped.Is6() {
					if !v6Set[s] {
						v6Set[s] = true
						ipv6s = append(ipv6s, s)
					}
				}
			}
		}
	}
	sort.Strings(ipv4s)
	sort.Strings(ipv6s)

	cnameCtx, cnameCancel := context.WithTimeout(ctx, opTimeout)
	rawCNAME, cnameErr := dns.LookupCNAME(cnameCtx, domain)
	cnameCancel()
	if cnameErr == nil {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawCNAME), "."))
		if clean != "" && clean != strings.ToLower(domain) {
			cname = core.SanitizeUntrustedText(clean, 253)
		}
	}

	var nsList []string
	nsCtx, nsCancel := context.WithTimeout(ctx, opTimeout)
	nsRecs, nsErr := dns.LookupNS(nsCtx, domain)
	nsCancel()
	if nsErr == nil {
		seen := make(map[string]bool)
		for _, ns := range nsRecs {
			if ns == nil {
				continue
			}
			h := core.SanitizeUntrustedText(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns.Host), ".")), 253)
			if h != "" && !seen[h] {
				seen[h] = true
				nsList = append(nsList, h)
			}
		}
		sort.Strings(nsList)
	}
	if nsList == nil {
		nsList = []string{}
	}

	var mxList []string
	mxCtx, mxCancel := context.WithTimeout(ctx, opTimeout)
	mxRecs, mxErr := dns.LookupMX(mxCtx, domain)
	mxCancel()
	if mxErr == nil {
		seen := make(map[string]bool)
		for _, mx := range mxRecs {
			if mx == nil {
				continue
			}
			h := core.SanitizeUntrustedText(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(mx.Host), ".")), 253)
			if h != "" && !seen[h] {
				seen[h] = true
				mxList = append(mxList, h)
			}
		}
		sort.Strings(mxList)
	}
	if mxList == nil {
		mxList = []string{}
	}

	// Inspect TXT records for SPF presence ONLY — never retain raw TXT verification secrets or tokens.
	hasSPF := false
	spfQualifier := ""
	txtCtx, txtCancel := context.WithTimeout(ctx, opTimeout)
	txts, txtErr := dns.LookupTXT(txtCtx, domain)
	txtCancel()
	if txtErr == nil {
		for _, rawTXT := range txts {
			lower := strings.ToLower(strings.TrimSpace(rawTXT))
			if strings.HasPrefix(lower, "v=spf1") {
				hasSPF = true
				spfQualifier = classifySPFQualifier(lower)
				break
			}
		}
	}

	// Inspect _dmarc.<domain> TXT records for DMARC policy enum ONLY — never retain raw TXT values.
	hasDMARC := false
	dmarcPolicy := ""
	dmarcCtx, dmarcCancel := context.WithTimeout(ctx, opTimeout)
	dmarcTXTs, dmarcErr := dns.LookupTXT(dmarcCtx, "_dmarc."+domain)
	dmarcCancel()
	if dmarcErr == nil {
		for _, rawTXT := range dmarcTXTs {
			trimmed := strings.TrimSpace(rawTXT)
			if strings.HasPrefix(strings.ToLower(trimmed), "v=dmarc1") {
				hasDMARC = true
				dmarcPolicy = extractSafeDMARCPolicy(trimmed)
				break
			}
		}
	}

	if ipv4s == nil {
		ipv4s = []string{}
	}
	if ipv6s == nil {
		ipv6s = []string{}
	}

	data := map[string]any{
		"domain":        core.SanitizeUntrustedText(domain, 253),
		"a":             ipv4s,
		"aaaa":          ipv6s,
		"cname":         cname,
		"ns":            nsList,
		"mx":            mxList,
		"has_spf":       hasSPF,
		"spf_qualifier": spfQualifier,
		"has_dmarc":     hasDMARC,
		"dmarc_policy":  dmarcPolicy,
	}
	fact = stampCollectedAt(core.NewFact(c.ID(), targetID, FactDNSPosture, domain, data), now)
	return fact, ipv4s, ipv6s, cname, ipErr
}

func classifySPFQualifier(lowerSPF string) string {
	fields := strings.Fields(lowerSPF)
	for _, f := range fields {
		switch f {
		case "-all", "~all", "?all", "+all":
			return f
		case "all":
			return "+all"
		}
		if strings.HasPrefix(f, "redirect=") {
			return "redirect"
		}
	}
	return "unspecified"
}

func extractSafeDMARCPolicy(rawDMARC string) string {
	for _, part := range strings.Split(rawDMARC, ";") {
		kv := strings.TrimSpace(part)
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "p") {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "reject":
				return "reject"
			case "quarantine":
				return "quarantine"
			case "none":
				return "none"
			default:
				return "invalid"
			}
		}
	}
	return "unspecified"
}

func (c *L0Collector) inspectTLSPort(
	ctx context.Context,
	dialer TLSDialer,
	targetID, host string,
	port int,
	serverName string,
	opTimeout time.Duration,
	now time.Time,
) (core.Fact, bool) {
	f, _, ok := c.inspectTLSPortWithState(ctx, dialer, targetID, host, port, serverName, opTimeout, now)
	return f, ok
}

func (c *L0Collector) inspectTLSPortWithState(
	ctx context.Context,
	dialer TLSDialer,
	targetID, host string,
	port int,
	serverName string,
	opTimeout time.Duration,
	now time.Time,
) (core.Fact, *tls.ConnectionState, bool) {
	if dialer == nil {
		return core.Fact{}, nil, false
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tCtx, cancel := context.WithTimeout(ctx, opTimeout)
	state, err := dialer.DialTLS(tCtx, addr, serverName)
	cancel()
	if err != nil || state == nil || len(state.PeerCertificates) == 0 {
		return core.Fact{}, nil, false
	}

	leaf := state.PeerCertificates[0]
	if leaf == nil {
		return core.Fact{}, nil, false
	}

	sanSet := make(map[string]bool)
	var sans []string
	for _, dnsName := range leaf.DNSNames {
		clean := core.SanitizeUntrustedText(strings.ToLower(strings.TrimSpace(dnsName)), 253)
		if clean != "" && !sanSet[clean] {
			sanSet[clean] = true
			sans = append(sans, clean)
		}
	}
	for _, ip := range leaf.IPAddresses {
		s := ip.String()
		if s != "" && !sanSet[s] {
			sanSet[s] = true
			sans = append(sans, s)
		}
	}
	sort.Strings(sans)
	if sans == nil {
		sans = []string{}
	}

	daysRemaining := int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24.0))
	expired := now.After(leaf.NotAfter)
	notYetValid := now.Before(leaf.NotBefore)
	selfSigned := isSelfSignedCertificate(leaf)

	verifyHost := serverName
	if verifyHost == "" {
		verifyHost = host
	}
	hostnameValid := leaf.VerifyHostname(verifyHost) == nil

	fpSum := sha256.Sum256(leaf.Raw)
	fpHex := hex.EncodeToString(fpSum[:])

	key := fmt.Sprintf("%s:%d", host, port)
	data := map[string]any{
		"host":               core.SanitizeUntrustedText(host, 253),
		"port":               port,
		"server_name":        core.SanitizeUntrustedText(serverName, 253),
		"subject":            core.SanitizeUntrustedText(leaf.Subject.String(), 200),
		"common_name":        core.SanitizeUntrustedText(leaf.Subject.CommonName, 160),
		"sans":               sans,
		"issuer":             core.SanitizeUntrustedText(leaf.Issuer.String(), 200),
		"not_before":         leaf.NotBefore.UTC().Format(time.RFC3339),
		"not_after":          leaf.NotAfter.UTC().Format(time.RFC3339),
		"days_remaining":     daysRemaining,
		"expired":            expired,
		"not_yet_valid":      notYetValid,
		"self_signed":        selfSigned,
		"hostname_valid":     hostnameValid,
		"tls_version":        formatTLSVersion(state.Version),
		"cipher_suite":       tls.CipherSuiteName(state.CipherSuite),
		"sha256_fingerprint": fpHex,
	}
	return stampCollectedAt(core.NewFact(c.ID(), targetID, FactTLSCertificate, key, data), now), state, true
}

func isSelfSignedCertificate(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if len(cert.RawIssuer) > 0 && bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return true
	}
	if cert.Issuer.String() != "" && cert.Issuer.String() == cert.Subject.String() {
		if cert.CheckSignatureFrom(cert) == nil {
			return true
		}
	}
	return false
}

func formatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

type ctEntry struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
}

// QueryCTSubdomains performs a read-only Certificate Transparency query for subdomains of domain
// with a strict <= 3s timeout, returning validated, deduplicated subdomain names.
func QueryCTSubdomains(ctx context.Context, domain string, doer HTTPDoer, baseURL string, timeout time.Duration) ([]string, error) {
	normDomain, err := normalizeAndValidateDomain(domain)
	if err != nil || normDomain == "localhost" {
		return nil, fmt.Errorf("target: invalid CT lookup domain %q", domain)
	}
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = defaultCTBaseURL
	}
	if doer == nil {
		doer = newSafeHTTPClient(timeout)
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/?q=%s&output=json", base, url.QueryEscape("%."+normDomain))
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "KYUU-BlueTeam-Defender/1.0 (Passive-Audit)")

	resp, err := doer.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("target: CT log endpoint returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTResponseBytes))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}

	var entries []ctEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("target: decode CT JSON: %w", err)
	}

	suffix := "." + normDomain
	seen := make(map[string]bool)
	var subs []string
	addCandidate := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			cand := strings.ToLower(strings.TrimSpace(line))
			cand = strings.TrimPrefix(cand, "*.")
			cand = strings.TrimSuffix(cand, ".")
			if cand == "" || cand == normDomain || !strings.HasSuffix(cand, suffix) {
				continue
			}
			if valid, vErr := normalizeAndValidateDomain(cand); vErr == nil && !seen[valid] {
				seen[valid] = true
				subs = append(subs, valid)
				if len(subs) >= 256 {
					return
				}
			}
		}
	}

	for _, e := range entries {
		addCandidate(e.CommonName)
		addCandidate(e.NameValue)
		if len(subs) >= 256 {
			break
		}
	}
	sort.Strings(subs)
	return subs, nil
}

// Published Cloudflare & major CDN edge CIDR prefixes for passive origin-vs-edge classification.
var (
	cloudflarePrefixes = mustParsePrefixes([]string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	})

	fastlyPrefixes = mustParsePrefixes([]string{
		"151.101.0.0/16",
		"199.232.0.0/16",
		"2a04:4e40::/32",
		"2a04:4e42::/32",
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// ClassifyCDNIP checks whether ip belongs to a known Cloudflare or CDN anycast edge CIDR range.
func ClassifyCDNIP(ip string) (provider string, fronted bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	for _, p := range cloudflarePrefixes {
		if p.Contains(addr) {
			return "cloudflare", true
		}
	}
	for _, p := range fastlyPrefixes {
		if p.Contains(addr) {
			return "fastly", true
		}
	}
	return "", false
}

func extractPassiveCDNHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for _, name := range []string{
		"CF-Ray",
		"CF-Cache-Status",
		"Server",
		"Via",
		"X-Amz-Cf-Id",
		"X-Amz-Cf-Pop",
		"X-Served-By",
		"X-Cache",
		"X-Vercel-Id",
		"X-Akamai-Transformed",
	} {
		if v := strings.TrimSpace(h.Get(name)); v != "" {
			out[strings.ToLower(name)] = core.SanitizeUntrustedText(v, 120)
		}
	}
	return out
}

func (c *L0Collector) buildCDNExposureFact(
	targetID, host string,
	ips []string,
	cname string,
	headers map[string]string,
	openPorts, nonHTTPOpenPorts []int,
	answered, isPrivateTarget bool,
	now time.Time,
) core.Fact {
	var signals []string
	provider := "none"
	allIPsInCDN := len(ips) > 0

	for _, ip := range ips {
		prov, ok := ClassifyCDNIP(ip)
		if ok {
			if provider == "none" {
				provider = prov
			}
			signals = appendUniqueStr(signals, "cidr:"+prov)
		} else {
			allIPsInCDN = false
		}
	}

	lowerCNAME := strings.ToLower(cname)
	switch {
	case strings.HasSuffix(lowerCNAME, ".cdn.cloudflare.net"):
		provider = "cloudflare"
		signals = appendUniqueStr(signals, "cname:cloudflare")
	case strings.HasSuffix(lowerCNAME, ".cloudfront.net"):
		if provider == "none" {
			provider = "cloudfront"
		}
		signals = appendUniqueStr(signals, "cname:cloudfront")
	case strings.HasSuffix(lowerCNAME, ".fastly.net"):
		if provider == "none" {
			provider = "fastly"
		}
		signals = appendUniqueStr(signals, "cname:fastly")
	case strings.HasSuffix(lowerCNAME, ".akamaiedge.net") || strings.HasSuffix(lowerCNAME, ".akamai.net"):
		if provider == "none" {
			provider = "akamai"
		}
		signals = appendUniqueStr(signals, "cname:akamai")
	case strings.HasSuffix(lowerCNAME, ".vercel-dns.com"):
		if provider == "none" {
			provider = "vercel"
		}
		signals = appendUniqueStr(signals, "cname:vercel")
	case strings.HasSuffix(lowerCNAME, ".azureedge.net"):
		if provider == "none" {
			provider = "azure_cdn"
		}
		signals = appendUniqueStr(signals, "cname:azure_cdn")
	}

	if headers["cf-ray"] != "" || strings.Contains(strings.ToLower(headers["server"]), "cloudflare") {
		provider = "cloudflare"
		if headers["cf-ray"] != "" {
			signals = appendUniqueStr(signals, "header:cf-ray")
		}
		if strings.Contains(strings.ToLower(headers["server"]), "cloudflare") {
			signals = appendUniqueStr(signals, "header:server=cloudflare")
		}
	}
	if headers["x-amz-cf-id"] != "" || strings.Contains(strings.ToLower(headers["via"]), "cloudfront.net") {
		if provider == "none" {
			provider = "cloudfront"
		}
		signals = appendUniqueStr(signals, "header:cloudfront")
	}
	if headers["x-vercel-id"] != "" || strings.EqualFold(headers["server"], "vercel") {
		if provider == "none" {
			provider = "vercel"
		}
		signals = appendUniqueStr(signals, "header:vercel")
	}
	if headers["x-akamai-transformed"] != "" {
		if provider == "none" {
			provider = "akamai"
		}
		signals = appendUniqueStr(signals, "header:akamai")
	}
	if headers["x-served-by"] != "" && strings.Contains(strings.ToLower(headers["x-served-by"]), "cache-") {
		if provider == "none" {
			provider = "fastly"
		}
		signals = appendUniqueStr(signals, "header:fastly")
	}

	cdnFronted := provider != "none"

	// Direct origin is exposed when the target is a non-private internet host and EITHER:
	// 1. It is not fronted by any CDN/edge proxy, OR
	// 2. One of its resolved IPs is outside CDN edge CIDRs when no CDN proxy headers were seen, OR
	// 3. Direct non-HTTP management/database ports (e.g. 22, 2375, 3306, 5432, 6379) are reachable on the IP.
	directOriginExposed := false
	if !isPrivateTarget {
		if !cdnFronted {
			directOriginExposed = len(ips) > 0 || len(openPorts) > 0
		} else if len(nonHTTPOpenPorts) > 0 {
			directOriginExposed = true
		} else if (provider == "cloudflare" || provider == "fastly") && len(ips) > 0 && !allIPsInCDN {
			directOriginExposed = true
		}
	}

	if signals == nil {
		signals = []string{}
	}
	if ips == nil {
		ips = []string{}
	}
	if nonHTTPOpenPorts == nil {
		nonHTTPOpenPorts = []int{}
	}

	data := map[string]any{
		"host":         core.SanitizeUntrustedText(host, 253),
		"cdn_fronted":  cdnFronted,
		"provider":     provider,
		"resolved_ips": ips,
		"signals":      signals,
	}
	if answered {
		data["direct_origin_exposed"] = directOriginExposed
		data["non_http_open_ports"] = nonHTTPOpenPorts
	}
	return stampCollectedAt(core.NewFact(c.ID(), targetID, FactCDNExposure, host, data), now)
}

var semverExtractRe = regexp.MustCompile(`([0-9]+\.[0-9]+(?:\.[0-9]+(?:[a-zA-Z0-9._+-]*)?)?)`)

func classifyServiceAndBanner(port int, banner, httpServer, httpPowered string) (service, process, product, version string) {
	combined := strings.ToLower(banner + " " + httpServer + " " + httpPowered)

	switch {
	case strings.HasPrefix(strings.ToLower(banner), "ssh-") || port == 22:
		service, process, product = "ssh", "sshd", "openssh-server"
		if m := regexp.MustCompile(`(?i)OpenSSH[_/-]([0-9][0-9A-Za-z._-]*)`).FindStringSubmatch(banner); len(m) == 2 {
			version = m[1]
		}
	case strings.Contains(combined, "grafana"):
		service, process, product = "grafana", "grafana-server", "grafana"
	case strings.Contains(combined, "portainer"):
		service, process, product = "portainer", "portainer", "portainer"
	case strings.Contains(combined, "coolify"):
		service, process, product = "coolify", "coolify", "coolify"
	case strings.Contains(combined, "dokploy"):
		service, process, product = "dokploy", "dokploy", "dokploy"
	case port == 2375:
		service, process, product = "docker-api", "dockerd", "docker"
	case port == 2379:
		service, process, product = "etcd", "etcd", "etcd"
	case port == 3306 || strings.Contains(combined, "mariadb") || strings.Contains(combined, "mysql"):
		service, process, product = "mysql", "mysqld", "mysql-server"
		if strings.Contains(combined, "mariadb") {
			product = "mariadb-server"
		}
	case port == 5432 || strings.Contains(combined, "postgresql"):
		service, process, product = "postgresql", "postgres", "postgresql"
	case port == 6379 || strings.Contains(combined, "redis"):
		service, process, product = "redis", "redis-server", "redis-server"
	case port == 27017 || strings.Contains(combined, "mongodb"):
		service, process, product = "mongodb", "mongod", "mongodb"
	case port == 9200 || strings.Contains(combined, "elasticsearch"):
		service, process, product = "elasticsearch", "elasticsearch", "elasticsearch"
	case strings.Contains(combined, "nginx"):
		service, process, product = httpServiceForPort(port), "nginx", "nginx"
	case strings.Contains(combined, "caddy"):
		service, process, product = httpServiceForPort(port), "caddy", "caddy"
	case strings.Contains(combined, "traefik"):
		service, process, product = httpServiceForPort(port), "traefik", "traefik"
	case strings.Contains(combined, "apache"):
		service, process, product = httpServiceForPort(port), "apache2", "apache2"
	default:
		switch port {
		case 80:
			service, process = "http", "http"
		case 443:
			service, process = "https", "https"
		case 3000, 8080, 9000:
			service, process = "http-alt", "http-alt"
		case 8443:
			service, process = "https-alt", "https-alt"
		default:
			service, process = "tcp-unknown", "unknown"
		}
	}

	if version == "" {
		src := httpServer
		if src == "" {
			src = banner
		}
		if m := semverExtractRe.FindStringSubmatch(src); len(m) == 2 {
			version = core.SanitizeUntrustedText(m[1], 48)
		}
	}
	return service, process, product, version
}

func httpServiceForPort(port int) string {
	if isLikelyTLSPort(port) {
		return "https"
	}
	return "http"
}

func isHTTPInspectablePort(port int) bool {
	switch port {
	case 80, 443, 1234, 2375, 2379, 3000, 4000, 6274, 6277, 8000, 8080, 8443, 9000, 9200, 11434:
		return true
	default:
		return false
	}
}

func isLikelyTLSPort(port int) bool {
	return port == 443 || port == 8443
}

func isStandardCDNWebPort(port int) bool {
	switch port {
	case 80, 443, 8080, 8443:
		return true
	default:
		return false
	}
}

func selectTLSPortsToInspect(openPorts, candidatePorts []int, explicitTLSPort int) []int {
	openSet := make(map[int]bool, len(openPorts))
	for _, p := range openPorts {
		openSet[p] = true
	}
	seen := make(map[int]bool)
	var out []int
	for _, p := range []int{443, 8443, explicitTLSPort} {
		if p > 0 && openSet[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range candidatePorts {
		if !seen[p] && openSet[p] && isLikelyTLSPort(p) {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func isHTTPPlainPort(port int) bool {
	switch port {
	case 80, 3000, 8080, 9000, 9200:
		return true
	default:
		return false
	}
}

func (c *L0Collector) candidatePorts(spec Spec) []int {
	base := c.Ports
	if len(base) == 0 {
		base = DefaultHighRiskPorts
	}
	seen := make(map[int]bool, len(base)+1)
	out := make([]int, 0, len(base)+1)
	for _, p := range base {
		if p >= 1 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if spec.Port >= 1 && spec.Port <= 65535 && !seen[spec.Port] {
		out = append(out, spec.Port)
	}
	sort.Ints(out)
	return out
}

func (c *L0Collector) effectiveOpTimeout() time.Duration {
	t := c.OpTimeout
	if t <= 0 {
		return DefaultL0OpTimeout
	}
	if t > MaxL0OpTimeout {
		return MaxL0OpTimeout
	}
	return t
}

func (c *L0Collector) nowUTC() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *L0Collector) effectiveDNS(timeout time.Duration) DNSResolver {
	if c.DNS != nil {
		return c.DNS
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, address)
		},
	}
}

func (c *L0Collector) effectiveTLS(timeout time.Duration) TLSDialer {
	if c.TLS != nil {
		return c.TLS
	}
	return defaultTLSDialer{timeout: timeout}
}

func (c *L0Collector) effectiveTCP(timeout time.Duration) TCPProber {
	if c.TCP != nil {
		return c.TCP
	}
	return defaultTCPProber{timeout: timeout}
}

func (c *L0Collector) effectiveHTTP(timeout time.Duration) HTTPDoer {
	if c.HTTP != nil {
		return c.HTTP
	}
	return newSafeHTTPClient(timeout)
}

func newSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		// Passive blue-team header inspection reads headers even when target origin has an expired/self-signed cert.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type defaultTLSDialer struct {
	timeout time.Duration
}

func (d defaultTLSDialer) DialTLS(ctx context.Context, addr, serverName string) (*tls.ConnectionState, error) {
	timeout := d.timeout
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	dialer := net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	// InsecureSkipVerify is used strictly for read-only peer certificate metadata inspection
	// so defenders can detect expired, self-signed, or mismatched certificates on their own origins.
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS10,
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := tlsConn.ConnectionState()
	return &state, nil
}

type defaultTCPProber struct {
	timeout time.Duration
}

func (p defaultTCPProber) ProbeTCP(ctx context.Context, host string, port int) (TCPProbeResult, error) {
	timeout := p.timeout
	if timeout <= 0 || timeout > MaxL0OpTimeout {
		timeout = DefaultL0OpTimeout
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return TCPProbeResult{}, ctx.Err()
		}
		if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(err.Error(), "refused") {
		return TCPProbeResult{Open: false}, nil
		}
		return TCPProbeResult{}, err
	}
	defer conn.Close()

	// Passive server-first greeting read ONLY — zero bytes sent over the socket (strict No Hack-Back).
	bannerWait := 600 * time.Millisecond
	if timeout/3 < bannerWait {
		bannerWait = timeout / 3
	}
	_ = conn.SetReadDeadline(time.Now().Add(bannerWait))
	buf := make([]byte, maxPassiveBannerBytes)
	n, _ := conn.Read(buf)
	var banner string
	if n > 0 {
		banner = strings.TrimSpace(string(buf[:n]))
	}
	return TCPProbeResult{
		Open:   true,
		Banner: core.SanitizeUntrustedText(banner, 200),
	}, nil
}

func stampCollectedAt(f core.Fact, ts time.Time) core.Fact {
	if !ts.IsZero() {
		f.CollectedAt = ts.UTC()
	}
	return f
}

func appendUniqueStr(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
