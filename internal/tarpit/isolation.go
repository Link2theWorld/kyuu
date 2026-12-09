package tarpit

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	// EnvTarpitIsolated must be set to "1" inside the hardened isolated honeypot container (PRD Section 5.3).
	EnvTarpitIsolated = "KYUU_TARPIT_ISOLATED"

	// EnvTarpitDMZSubnet optionally declares the dedicated narrow isolated DMZ bridge CIDR (e.g. "198.19.254.0/29").
	EnvTarpitDMZSubnet = "KYUU_TARPIT_DMZ_SUBNET"

	// EnvTarpitEgressBlocked indicates host firewall rules block container-initiated outbound/RFC1918 traffic.
	EnvTarpitEgressBlocked = "KYUU_TARPIT_EGRESS_BLOCKED"

	// FlagAllowUnisolatedDevTest is the explicit unit/dev test flag bypassing container preflight checks.
	FlagAllowUnisolatedDevTest = "allow-unisolated-dev-test"
)

var (
	// ErrMissingIsolationMarker indicates KYUU_TARPIT_ISOLATED=1 is not set.
	ErrMissingIsolationMarker = errors.New("tarpit: missing KYUU_TARPIT_ISOLATED=1 container isolation marker")
	// ErrRunningAsRoot indicates the tarpit process is executing as UID 0 or EUID 0.
	ErrRunningAsRoot = errors.New("tarpit: running as UID 0 (root) is prohibited")
	// ErrDockerSocketPresent indicates a container runtime control socket is accessible inside the environment.
	ErrDockerSocketPresent = errors.New("tarpit: container runtime socket (/var/run/docker.sock) is accessible")
	// ErrSensitiveMountPresent indicates sensitive host filesystem paths or KYUU control-plane secrets are accessible.
	ErrSensitiveMountPresent = errors.New("tarpit: sensitive host filesystem mount or control-plane credential detected")
	// ErrLateralNetworkRoute indicates non-isolated intranet interfaces or RFC1918/CGNAT lateral routes exist.
	ErrLateralNetworkRoute = errors.New("tarpit: non-isolated intranet gateway or RFC1918 lateral route detected")
)

var (
	forbiddenRuntimeSocketPaths = []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/run/containerd/containerd.sock",
		"/run/containerd/containerd.sock",
		"/var/run/crio/crio.sock",
		"/run/crio/crio.sock",
		"/var/run/podman/podman.sock",
		"/run/podman/podman.sock",
	}

	forbiddenSensitiveFiles = []string{
		"/var/run/secrets/kubernetes.io/serviceaccount/token",
		"/run/secrets/kubernetes.io/serviceaccount/token",
		"/var/lib/kyuu/vault.enc",
		".kyuu/vault.enc",
		"/root/.ssh/id_rsa",
		"/root/.ssh/id_ed25519",
	}

	forbiddenHostMountPrefixes = []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/lib/docker",
		"/var/lib/kubelet",
		"/var/run/secrets/kubernetes.io",
		"/run/secrets/kubernetes.io",
		"/etc/kubernetes",
		"/etc/shadow",
		"/etc/sudoers",
		"/etc/ssh",
		"/root",
		"/home",
		"/Users",
		"/host",
		"/mnt/host",
		"/rootfs",
		"/sys/kernel/security",
		"/sys/kernel/debug",
		"/dev/mem",
		"/dev/kmem",
	}

	forbiddenHostNetInterfaces = []string{
		"docker0",
		"tailscale0",
		"wg0",
		"cni0",
		"flannel.1",
		"virbr0",
	}

	lateralInternalPrefixes = mustParseCIDRs([]string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10", // CGNAT / Tailscale mesh
		"fc00::/7",      // IPv6 ULA / Tailscale
	})
)

func mustParseCIDRs(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic("tarpit: invalid CIDR " + s + ": " + err.Error())
		}
		out = append(out, p)
	}
	return out
}

// MountRecord represents one mounted filesystem entry inspected during preflight.
type MountRecord struct {
	Device     string
	MountPoint string
	FSType     string
	Options    string
}

// NetworkInterfaceRecord summarizes a visible network interface and its assigned prefixes.
type NetworkInterfaceRecord struct {
	Name     string
	Loopback bool
	Prefixes []netip.Prefix
}

// RouteRecord summarizes a kernel IPv4 routing entry (e.g. from /proc/net/route).
type RouteRecord struct {
	Interface   string
	Destination netip.Prefix
	Gateway     netip.Addr
}

// SystemInspector abstracts OS-level isolation probes so every preflight failure mode can be deterministically
// verified in cross-platform unit tests while defaulting to live OS inspection in production.
type SystemInspector struct {
	GetUID        func() int
	GetEUID       func() int
	Getenv        func(key string) string
	PathExists    func(path string) bool
	ReadMounts    func() ([]MountRecord, error)
	ReadNetIfaces func() ([]NetworkInterfaceRecord, error)
	ReadRoutes    func() ([]RouteRecord, error)
}

// DefaultSystemInspector returns an inspector bound to live OS syscalls, /proc mounts, and network interfaces.
func DefaultSystemInspector() SystemInspector {
	return SystemInspector{
		GetUID:  os.Getuid,
		GetEUID: os.Geteuid,
		Getenv:  os.Getenv,
		PathExists: func(p string) bool {
			_, err := os.Lstat(p)
			return err == nil
		},
		ReadMounts:    readProcMounts,
		ReadNetIfaces: readLiveNetInterfaces,
		ReadRoutes:    readProcNetRoutes,
	}
}

// IsolationOptions configures the tarpit container isolation preflight verifier (PRD Section 5.3).
type IsolationOptions struct {
	// AllowUnisolatedDevTest bypasses container isolation enforcement ONLY when --allow-unisolated-dev-test is passed in tests.
	AllowUnisolatedDevTest bool

	// Inspector overrides OS probes for deterministic unit testing; zero fields fall back to DefaultSystemInspector.
	Inspector SystemInspector
}

// IsolationReport summarizes the preflight verification outcome.
type IsolationReport struct {
	Isolated            bool   `json:"isolated"`
	DevTestBypassActive bool   `json:"dev_test_bypass_active"`
	UID                 int    `json:"uid"`
	EUID                int    `json:"euid"`
	DMZSubnet           string `json:"dmz_subnet,omitempty"`
}

// ParseIsolationFlags parses CLI flags (such as --allow-unisolated-dev-test) into IsolationOptions.
func ParseIsolationFlags(args []string) (IsolationOptions, error) {
	fs := flag.NewFlagSet("kyuu-tarpit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	allowDev := fs.Bool(FlagAllowUnisolatedDevTest, false, "Allow running tarpit outside an isolated container in unit tests only")
	if err := fs.Parse(args); err != nil {
		return IsolationOptions{}, err
	}
	return IsolationOptions{
		AllowUnisolatedDevTest: *allowDev,
	}, nil
}

// VerifyIsolation enforces PRD Section 5.3 strong honeypot isolation preflight rules.
// Startup is refused unless running as a non-root user inside an explicitly marked isolated container
// free of docker.sock, sensitive host mounts, KYUU control-plane secrets, and RFC1918/intranet lateral routes.
func VerifyIsolation(opts IsolationOptions) (IsolationReport, error) {
	insp := withDefaultInspector(opts.Inspector)
	uid := insp.GetUID()
	euid := insp.GetEUID()

	if opts.AllowUnisolatedDevTest {
		return IsolationReport{
			Isolated:            false,
			DevTestBypassActive: true,
			UID:                 uid,
			EUID:                euid,
		}, nil
	}

	// 1. Refuse root execution (UID 0 or EUID 0) unconditionally — even before checking environment markers.
	if uid == 0 || euid == 0 {
		return IsolationReport{}, fmt.Errorf("%w: uid=%d euid=%d (expected non-root such as 65532:65532)", ErrRunningAsRoot, uid, euid)
	}

	// 2. Refuse container runtime sockets and DOCKER_HOST access.
	if dh := strings.TrimSpace(insp.Getenv("DOCKER_HOST")); dh != "" {
		return IsolationReport{}, fmt.Errorf("%w: DOCKER_HOST environment variable is set", ErrDockerSocketPresent)
	}
	for _, sock := range forbiddenRuntimeSocketPaths {
		if insp.PathExists(sock) {
			return IsolationReport{}, fmt.Errorf("%w: found %s", ErrDockerSocketPresent, sock)
		}
	}

	// 3. Require explicit container isolation marker (KYUU_TARPIT_ISOLATED=1).
	if strings.TrimSpace(insp.Getenv(EnvTarpitIsolated)) != "1" {
		return IsolationReport{}, fmt.Errorf("%w: deploy via deploy/tarpit/docker-compose.isolated.yml", ErrMissingIsolationMarker)
	}

	// 4. Refuse KYUU control-plane Vault secrets, K8s service account tokens, and sensitive host mounts.
	if strings.TrimSpace(insp.Getenv("KYUU_VAULT_PASSPHRASE")) != "" {
		return IsolationReport{}, fmt.Errorf("%w: KYUU_VAULT_PASSPHRASE must never be injected into tarpit", ErrSensitiveMountPresent)
	}
	for _, p := range forbiddenSensitiveFiles {
		if insp.PathExists(p) {
			return IsolationReport{}, fmt.Errorf("%w: found forbidden file %s", ErrSensitiveMountPresent, p)
		}
	}
	if home := strings.TrimSpace(insp.Getenv("HOME")); home != "" {
		for _, keyName := range []string{"id_rsa", "id_ed25519", "id_ecdsa"} {
			candidate := filepath.Join(home, ".ssh", keyName)
			if insp.PathExists(candidate) {
				return IsolationReport{}, fmt.Errorf("%w: SSH private key present at %s", ErrSensitiveMountPresent, candidate)
			}
		}
	}

	mounts, err := insp.ReadMounts()
	if err != nil {
		return IsolationReport{}, fmt.Errorf("%w: inspect mounts: %v", ErrSensitiveMountPresent, err)
	}
	if err := checkMountsIsolation(mounts); err != nil {
		return IsolationReport{}, err
	}

	// 5. Refuse host-network interfaces and non-isolated RFC1918 / intranet lateral routes.
	dmzRaw := strings.TrimSpace(insp.Getenv(EnvTarpitDMZSubnet))
	var allowedDMZ *netip.Prefix
	if dmzRaw != "" {
		parsed, parseErr := netip.ParsePrefix(dmzRaw)
		if parseErr != nil {
			return IsolationReport{}, fmt.Errorf("%w: invalid %s %q", ErrLateralNetworkRoute, EnvTarpitDMZSubnet, dmzRaw)
		}
		// Any RFC1918/CGNAT DMZ bridge must be a narrow dedicated point-to-point/micro-subnet (>= /28)
		// AND paired with KYUU_TARPIT_EGRESS_BLOCKED=1 so wide /8, /16, or /24 LANs can never be whitelisted.
		if isInternalLateralAddr(parsed.Addr()) {
			if parsed.Bits() < 28 || strings.TrimSpace(insp.Getenv(EnvTarpitEgressBlocked)) != "1" {
				return IsolationReport{}, fmt.Errorf(
					"%w: RFC1918 DMZ subnet %s requires prefix >= /28 and %s=1",
					ErrLateralNetworkRoute, dmzRaw, EnvTarpitEgressBlocked,
				)
			}
		}
		masked := parsed.Masked()
		allowedDMZ = &masked
	}

	ifaces, err := insp.ReadNetIfaces()
	if err != nil {
		return IsolationReport{}, fmt.Errorf("%w: inspect network interfaces: %v", ErrLateralNetworkRoute, err)
	}
	if err := checkInterfacesIsolation(ifaces, allowedDMZ); err != nil {
		return IsolationReport{}, err
	}

	routes, err := insp.ReadRoutes()
	if err != nil {
		return IsolationReport{}, fmt.Errorf("%w: inspect routing table: %v", ErrLateralNetworkRoute, err)
	}
	egressBlocked := strings.TrimSpace(insp.Getenv(EnvTarpitEgressBlocked)) == "1"
	if err := checkRoutesIsolation(routes, allowedDMZ, egressBlocked); err != nil {
		return IsolationReport{}, err
	}

	return IsolationReport{
		Isolated:            true,
		DevTestBypassActive: false,
		UID:                 uid,
		EUID:                euid,
		DMZSubnet:           dmzRaw,
	}, nil
}

func withDefaultInspector(in SystemInspector) SystemInspector {
	def := DefaultSystemInspector()
	if in.GetUID == nil {
		in.GetUID = def.GetUID
	}
	if in.GetEUID == nil {
		in.GetEUID = def.GetEUID
	}
	if in.Getenv == nil {
		in.Getenv = def.Getenv
	}
	if in.PathExists == nil {
		in.PathExists = def.PathExists
	}
	if in.ReadMounts == nil {
		in.ReadMounts = def.ReadMounts
	}
	if in.ReadNetIfaces == nil {
		in.ReadNetIfaces = def.ReadNetIfaces
	}
	if in.ReadRoutes == nil {
		in.ReadRoutes = def.ReadRoutes
	}
	return in
}

func checkMountsIsolation(mounts []MountRecord) error {
	for _, m := range mounts {
		mp := strings.TrimSpace(m.MountPoint)
		dev := strings.TrimSpace(m.Device)
		fsType := strings.ToLower(strings.TrimSpace(m.FSType))

		if fsType == "debugfs" || fsType == "securityfs" || fsType == "hostfs" {
			return fmt.Errorf("%w: forbidden filesystem type %s mounted at %s", ErrSensitiveMountPresent, fsType, mp)
		}
		if strings.Contains(mp, "docker.sock") || strings.Contains(dev, "docker.sock") ||
			strings.Contains(mp, "containerd.sock") || strings.Contains(dev, "containerd.sock") {
			return fmt.Errorf("%w: runtime socket mounted at %s", ErrSensitiveMountPresent, mp)
		}
		for _, prefix := range forbiddenHostMountPrefixes {
			if mp == prefix || strings.HasPrefix(mp, prefix+"/") {
				return fmt.Errorf("%w: forbidden mount point %s", ErrSensitiveMountPresent, mp)
			}
		}
		// Reject raw host block devices mounted directly onto non-root container subdirectories (except standard container rootfs overlay).
		if mp != "/" && (strings.HasPrefix(dev, "/dev/sd") || strings.HasPrefix(dev, "/dev/nvme") || strings.HasPrefix(dev, "/dev/vd")) {
			// Writable bind mount from a host disk onto /home, /root, /etc, /srv, or /mnt is forbidden;
			// allow ONLY dedicated isolated tarpit data directory /var/lib/kyuu-tarpit.
			if mp != "/var/lib/kyuu-tarpit" && !strings.HasPrefix(mp, "/var/lib/kyuu-tarpit/") &&
				mp != "/etc/resolv.conf" && mp != "/etc/hostname" && mp != "/etc/hosts" {
				return fmt.Errorf("%w: host block device %s bind-mounted at %s", ErrSensitiveMountPresent, dev, mp)
			}
		}
	}
	return nil
}

func checkInterfacesIsolation(ifaces []NetworkInterfaceRecord, allowedDMZ *netip.Prefix) error {
	nonLoopbackCount := 0
	for _, iface := range ifaces {
		nameLower := strings.ToLower(strings.TrimSpace(iface.Name))
		for _, forbidden := range forbiddenHostNetInterfaces {
			if nameLower == forbidden || strings.HasPrefix(nameLower, "cali") || strings.HasPrefix(nameLower, "veth") {
				return fmt.Errorf("%w: host/mesh network interface %q visible inside tarpit", ErrLateralNetworkRoute, iface.Name)
			}
		}
		if iface.Loopback {
			continue
		}
		if len(iface.Prefixes) > 0 {
			nonLoopbackCount++
		}
		for _, pfx := range iface.Prefixes {
			addr := pfx.Addr().Unmap()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			if isInternalLateralAddr(addr) {
				if allowedDMZ == nil || !allowedDMZ.Contains(addr) {
					return fmt.Errorf("%w: interface %s assigned non-isolated internal address %s", ErrLateralNetworkRoute, iface.Name, pfx.String())
				}
			}
		}
	}
	if nonLoopbackCount > 1 {
		return fmt.Errorf("%w: multiple non-loopback network interfaces (%d) attached to tarpit", ErrLateralNetworkRoute, nonLoopbackCount)
	}
	return nil
}

func checkRoutesIsolation(routes []RouteRecord, allowedDMZ *netip.Prefix, egressBlocked bool) error {
	for _, rt := range routes {
		destAddr := rt.Destination.Addr().Unmap()

		// Explicit lateral route targeting an RFC1918 / Tailscale subnet.
		if rt.Destination.Bits() > 0 && isInternalLateralAddr(destAddr) {
			if allowedDMZ != nil && rt.Destination.Masked() == *allowedDMZ {
				continue
			}
			return fmt.Errorf("%w: lateral route to internal network %s on %s", ErrLateralNetworkRoute, rt.Destination.String(), rt.Interface)
		}

		// Default route (0.0.0.0/0) via an unblocked gateway allows outbound/intranet pivoting unless host firewall egress block is active
		// or the gateway resides inside the dedicated isolated DMZ bridge with egress blocked.
		if rt.Destination.Bits() == 0 && rt.Gateway.IsValid() && !rt.Gateway.IsUnspecified() {
			gw := rt.Gateway.Unmap()
			if isInternalLateralAddr(gw) && (allowedDMZ == nil || !allowedDMZ.Contains(gw) || !egressBlocked) {
				return fmt.Errorf("%w: default gateway %s resides on internal network without DMZ egress block", ErrLateralNetworkRoute, gw.String())
			}
			if !egressBlocked && allowedDMZ == nil {
				return fmt.Errorf("%w: default gateway %s active without %s=1 or dedicated DMZ subnet", ErrLateralNetworkRoute, gw.String(), EnvTarpitEgressBlocked)
			}
		}
	}
	return nil
}

func isInternalLateralAddr(addr netip.Addr) bool {
	unmapped := addr.Unmap()
	for _, p := range lateralInternalPrefixes {
		if p.Contains(unmapped) {
			return true
		}
	}
	return false
}

func readProcMounts() ([]MountRecord, error) {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return ParseProcMounts(string(raw)), nil
}

// ParseProcMounts parses Linux /proc/mounts text into MountRecords.
func ParseProcMounts(content string) []MountRecord {
	lines := strings.Split(content, "\n")
	out := make([]MountRecord, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		out = append(out, MountRecord{
			Device:     fields[0],
			MountPoint: fields[1],
			FSType:     fields[2],
			Options:    fields[3],
		})
	}
	return out
}

func readLiveNetInterfaces() ([]NetworkInterfaceRecord, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]NetworkInterfaceRecord, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		rec := NetworkInterfaceRecord{
			Name:     iface.Name,
			Loopback: iface.Flags&net.FlagLoopback != 0,
		}
		for _, a := range addrs {
			if pfx, pErr := netip.ParsePrefix(a.String()); pErr == nil {
				rec.Prefixes = append(rec.Prefixes, pfx)
			} else if ipAddr, ipErr := netip.ParseAddr(a.String()); ipErr == nil {
				bits := 32
				if ipAddr.Is6() {
					bits = 128
				}
				rec.Prefixes = append(rec.Prefixes, netip.PrefixFrom(ipAddr, bits))
			}
		}
		out = append(out, rec)
	}
	return out, nil
}

func readProcNetRoutes() ([]RouteRecord, error) {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return ParseProcNetRoute(string(raw)), nil
}

// ParseProcNetRoute parses Linux /proc/net/route little-endian hex entries into RouteRecords.
func ParseProcNetRoute(content string) []RouteRecord {
	lines := strings.Split(content, "\n")
	var out []RouteRecord
	for i, line := range lines {
		if i == 0 {
			// Header line: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
			continue
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 8 {
			continue
		}
		destIP, ok1 := parseLittleEndianHexIPv4(fields[1])
		gwIP, ok2 := parseLittleEndianHexIPv4(fields[2])
		maskIP, ok3 := parseLittleEndianHexIPv4(fields[7])
		if !ok1 || !ok2 || !ok3 {
			continue
		}
		maskBytes := maskIP.As4()
		ones, _ := net.IPMask(maskBytes[:]).Size()
		out = append(out, RouteRecord{
			Interface:   fields[0],
			Destination: netip.PrefixFrom(destIP, ones),
			Gateway:     gwIP,
		})
	}
	return out
}

func parseLittleEndianHexIPv4(hexStr string) (netip.Addr, bool) {
	if len(hexStr) != 8 {
		return netip.Addr{}, false
	}
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 4 {
		return netip.Addr{}, false
	}
	val := binary.LittleEndian.Uint32(b)
	var ip [4]byte
	binary.BigEndian.PutUint32(ip[:], val)
	return netip.AddrFrom4(ip), true
}
