package target

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// MaxCIDRHosts caps CIDR expansion to prevent accidental wide network sweeps.
const MaxCIDRHosts = 64

// TargetTypeExternal identifies zero-credential external targets inside an ephemeral core.TargetConfig.
const TargetTypeExternal core.TargetType = "external"

// Kind classifies a resolved single-target specification.
type Kind string

const (
	KindDomain  Kind = "domain"
	KindURL     Kind = "url"
	KindIP      Kind = "ip"
	KindCIDR    Kind = "cidr"
	KindSSH     Kind = "ssh"
	KindLocal   Kind = "local"
	KindFixture Kind = "fixture"
)

// Valid reports whether k is a supported target Kind.
func (k Kind) Valid() bool {
	switch k {
	case KindDomain, KindURL, KindIP, KindCIDR, KindSSH, KindLocal, KindFixture:
		return true
	default:
		return false
	}
}

// Level enumerates progressive defensive inspection capabilities available for a target.
type Level string

const (
	LevelL0External     Level = "L0_external"
	LevelL1EphemeralSSH Level = "L1_ephemeral_ssh"
	LevelL1LocalRead    Level = "L1_local_read"
	LevelL2Topology     Level = "L2_topology"
)

var (
	// ErrEmptyTarget is returned when the raw target string is empty or whitespace.
	ErrEmptyTarget = errors.New("target: empty target string")
	// ErrInvalidTarget is returned when the target string fails syntax validation.
	ErrInvalidTarget = errors.New("target: invalid or unsupported target syntax")
	// ErrUnsupportedScheme is returned for non-HTTP(S)/SSH/file URI schemes.
	ErrUnsupportedScheme = errors.New("target: unsupported URI scheme")
	// ErrCIDRLimitExceeded is returned for internet-wide /0 CIDRs or when strict CIDR capping rejects oversized blocks.
	ErrCIDRLimitExceeded = errors.New("target: CIDR block exceeds maximum permitted host sweep bound")
)

var (
	aliasPrefixRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,62})=(.+)$`)
	sshUserRe     = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$`)
	dnsLabelRe    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	nonSlugRe     = regexp.MustCompile(`[^a-z0-9]+`)
)

// ResolveOptions customizes single-target resolution behavior.
type ResolveOptions struct {
	// MaxCIDRHosts overrides the default 64-host CIDR expansion cap (always clamped to <= MaxCIDRHosts unless <= 0).
	MaxCIDRHosts int
	// RejectOversizedCIDR causes ResolveWithOptions to return ErrCIDRLimitExceeded instead of capping when a CIDR exceeds MaxCIDRHosts.
	RejectOversizedCIDR bool
}

// Spec describes a normalized zero-configuration target and its available collection capabilities.
type Spec struct {
	Raw           string   `json:"raw" yaml:"raw"`
	TargetID      string   `json:"target_id" yaml:"target_id"`
	Name          string   `json:"name" yaml:"name"`
	Alias         string   `json:"alias,omitempty" yaml:"alias,omitempty"`
	Kind          Kind     `json:"kind" yaml:"kind"`
	Level         Level    `json:"level" yaml:"level"`
	Capabilities  []Level  `json:"capabilities" yaml:"capabilities"`
	Scheme        string   `json:"scheme,omitempty" yaml:"scheme,omitempty"`
	Host          string   `json:"host,omitempty" yaml:"host,omitempty"`
	IP            string   `json:"ip,omitempty" yaml:"ip,omitempty"`
	Port          int      `json:"port,omitempty" yaml:"port,omitempty"`
	Path          string   `json:"path,omitempty" yaml:"path,omitempty"`
	NormalizedURL string   `json:"normalized_url,omitempty" yaml:"normalized_url,omitempty"`
	CIDR          string   `json:"cidr,omitempty" yaml:"cidr,omitempty"`
	ExpandedHosts []string `json:"expanded_hosts,omitempty" yaml:"expanded_hosts,omitempty"`
	CIDRCapped    bool     `json:"cidr_capped,omitempty" yaml:"cidr_capped,omitempty"`
	SSHUser       string   `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	LocalPath     string   `json:"local_path,omitempty" yaml:"local_path,omitempty"`
	IsPrivate     bool     `json:"is_private,omitempty" yaml:"is_private,omitempty"`
}

// HasCapability reports whether s supports capability level l.
func (s Spec) HasCapability(l Level) bool {
	if s.Level == l {
		return true
	}
	for _, c := range s.Capabilities {
		if c == l {
			return true
		}
	}
	return false
}

// Hosts returns the list of network hosts/IPs to inspect at L0.
func (s Spec) Hosts() []string {
	switch s.Kind {
	case KindCIDR:
		if len(s.ExpandedHosts) > 0 {
			limit := len(s.ExpandedHosts)
			if limit > MaxCIDRHosts {
				limit = MaxCIDRHosts
			}
			out := make([]string, limit)
			copy(out, s.ExpandedHosts[:limit])
			return out
		}
		if s.CIDR != "" {
			hosts, _, err := ExpandCIDR(s.CIDR, MaxCIDRHosts)
			if err == nil {
				return hosts
			}
		}
		return nil
	case KindIP:
		if s.IP != "" {
			return []string{s.IP}
		}
		if s.Host != "" {
			return []string{s.Host}
		}
		return nil
	case KindDomain, KindURL, KindSSH:
		if s.Host != "" {
			return []string{s.Host}
		}
		return nil
	default:
		return nil
	}
}

// Slug returns a deterministic, filesystem-safe identifier suitable for workspace directories and TargetID.
func (s Spec) Slug() string {
	if alias := sanitizeSlugToken(s.Alias); alias != "" {
		return alias
	}
	var base string
	var canonicalKey string
	switch s.Kind {
	case KindDomain:
		base = s.Host
		if s.Port > 0 {
			base = fmt.Sprintf("%s-%d", s.Host, s.Port)
		}
		canonicalKey = fmt.Sprintf("domain:%s:%d", s.Host, s.Port)
	case KindURL:
		base = fmt.Sprintf("%s-%s", s.Scheme, s.Host)
		if s.Port > 0 && !((s.Scheme == "https" && s.Port == 443) || (s.Scheme == "http" && s.Port == 80)) {
			base = fmt.Sprintf("%s-%d", base, s.Port)
		}
		canonicalKey = fmt.Sprintf("url:%s://%s:%d%s", s.Scheme, s.Host, s.Port, s.Path)
	case KindIP:
		ipTok := s.IP
		if ipTok == "" {
			ipTok = s.Host
		}
		base = "ip-" + ipTok
		if s.Port > 0 {
			base = fmt.Sprintf("%s-%d", base, s.Port)
		}
		canonicalKey = fmt.Sprintf("ip:%s:%d", ipTok, s.Port)
	case KindCIDR:
		base = "cidr-" + s.CIDR
		canonicalKey = "cidr:" + s.CIDR
	case KindSSH:
		base = fmt.Sprintf("ssh-%s", s.Host)
		if s.Port > 0 && s.Port != 22 {
			base = fmt.Sprintf("%s-%d", base, s.Port)
		}
		canonicalKey = fmt.Sprintf("ssh:%s@%s:%d", s.SSHUser, s.Host, s.Port)
	case KindFixture, KindLocal:
		clean := filepath.Clean(s.LocalPath)
		if clean == "/" {
			base = string(s.Kind) + "-rootfs"
		} else {
			base = string(s.Kind) + "-" + filepath.Base(clean)
		}
		canonicalKey = string(s.Kind) + ":" + clean
	default:
		base = s.Host
		if base == "" {
			base = s.Raw
		}
		canonicalKey = string(s.Kind) + ":" + base
	}

	slug := sanitizeSlugToken(base)
	if slug == "" {
		slug = "target"
	}
	sum := sha256.Sum256([]byte(canonicalKey))
	shortHash := hex.EncodeToString(sum[:4])

	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	return slug + "-" + shortHash
}

func sanitizeSlugToken(in string) string {
	lower := strings.ToLower(strings.TrimSpace(in))
	cleaned := nonSlugRe.ReplaceAllString(lower, "-")
	return strings.Trim(cleaned, "-")
}

// ToTargetConfig converts Spec into a validated core.TargetConfig without requiring kyuu.yaml.
func (s Spec) ToTargetConfig() core.TargetConfig {
	id := strings.TrimSpace(s.TargetID)
	if id == "" {
		id = s.Slug()
	}
	name := strings.TrimSpace(s.Name)
	if name == "" {
		name = id
	}

	switch s.Kind {
	case KindFixture:
		return core.TargetConfig{
			ID:          id,
			Name:        name,
			Type:        core.TargetTypeFixture,
			FixturePath: s.LocalPath,
		}
	case KindLocal:
		return core.TargetConfig{
			ID:        id,
			Name:      name,
			Type:      core.TargetTypeLocal,
			LocalRoot: s.LocalPath,
			RepoPaths: []string{s.LocalPath},
		}
	case KindSSH:
		user := strings.TrimSpace(s.SSHUser)
		if user == "" {
			user = collectors.DefaultSSHCollectorUser
		}
		port := s.Port
		if port <= 0 {
			port = 22
		}
		tc := core.TargetConfig{
			ID:      id,
			Name:    name,
			Type:    core.TargetTypeSSH,
			Host:    s.Host,
			SSHUser: user,
			SSHPort: port,
		}
		if s.IP != "" && !s.IsPrivate {
			tc.PublicIP = s.IP
		}
		return tc
	default:
		host := s.Host
		if s.Kind == KindCIDR && s.CIDR != "" {
			host = s.CIDR
		}
		tc := core.TargetConfig{
			ID:   id,
			Name: name,
			Type: TargetTypeExternal,
			Host: host,
		}
		if s.IP != "" && !s.IsPrivate {
			tc.PublicIP = s.IP
		}
		return tc
	}
}

// BootstrapConfig builds an ephemeral in-memory *core.Config scoped to this target's workspace directory
// so KYUU collectors, Zero Trust scoring, store, vault, and ledger run with zero pre-existing kyuu.yaml.
func (s Spec) BootstrapConfig(workspaceRoot string) (*core.Config, error) {
	return BootstrapConfig(s, workspaceRoot)
}

// BootstrapConfig creates and validates an ephemeral *core.Config for spec under workspaceRoot
// (defaulting to ".kyuu/targets/<slug>" when workspaceRoot is empty).
func BootstrapConfig(spec Spec, workspaceRoot string) (*core.Config, error) {
	slug := spec.Slug()
	if strings.TrimSpace(spec.TargetID) == "" {
		spec.TargetID = slug
	}
	baseDir := strings.TrimSpace(workspaceRoot)
	if baseDir == "" {
		baseDir = filepath.Join(".kyuu", "targets", slug)
	} else {
		baseDir = filepath.Join(baseDir, slug)
	}

	cfg := core.DefaultConfig()
	cfg.Targets = []core.TargetConfig{spec.ToTargetConfig()}
	cfg.Storage.DBPath = filepath.Join(baseDir, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(baseDir, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(baseDir, "audit_ledger.jsonl")

	// Enable external probe reachability evaluation ONLY for L0 external targets;
	// keep ExternalViewNone strictly enforced for offline local/fixture targets.
	if spec.HasCapability(LevelL0External) {
		cfg.ExternalView.Mode = core.ExternalViewExternalProbe
		cfg.ExternalView.ProbeTimeoutSeconds = 3
	} else {
		cfg.ExternalView.Mode = core.ExternalViewNone
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Resolve parses a single user-supplied target string into a normalized Spec without requiring kyuu.yaml.
func Resolve(raw string) (Spec, error) {
	return ResolveWithOptions(raw, ResolveOptions{})
}

// ResolveWithOptions parses raw with configurable CIDR bounds enforcement.
func ResolveWithOptions(raw string, opts ResolveOptions) (Spec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Spec{}, ErrEmptyTarget
	}
	if containsControlChar(trimmed) {
		return Spec{}, fmt.Errorf("%w: control characters prohibited", ErrInvalidTarget)
	}

	cidrCap := opts.MaxCIDRHosts
	if cidrCap <= 0 || cidrCap > MaxCIDRHosts {
		cidrCap = MaxCIDRHosts
	}

	// 1. Check explicit URI schemes first (http://, https://, ssh://, file://).
	if scheme, ok := extractURIScheme(trimmed); ok {
		switch scheme {
		case "http", "https":
			return resolveHTTPURL(trimmed)
		case "ssh":
			return resolveSSHURI(trimmed, "")
		case "file":
			u, err := url.Parse(trimmed)
			if err != nil || u.Path == "" {
				return Spec{}, fmt.Errorf("%w: malformed file URI", ErrInvalidTarget)
			}
			return resolveLocalOrFixture(trimmed, u.Path)
		default:
			return Spec{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
		}
	}

	// 2. Check named SSH target alias syntax: <alias>=<user>@<host>[:<port>] or <alias>=ssh://...
	if m := aliasPrefixRe.FindStringSubmatch(trimmed); len(m) == 3 {
		alias, rhs := m[1], strings.TrimSpace(m[2])
		if rhsScheme, hasScheme := extractURIScheme(rhs); hasScheme && rhsScheme == "ssh" {
			return resolveSSHURI(rhs, alias)
		}
		if strings.Contains(rhs, "@") {
			return resolveSSHUserHost(trimmed, rhs, alias)
		}
	}

	// 3. Check standard SSH target: user@host[:port]
	if strings.Contains(trimmed, "@") && !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "./") && !strings.HasPrefix(trimmed, "../") {
		return resolveSSHUserHost(trimmed, trimmed, "")
	}

	// 4. Check CIDR notation before path checks (e.g. 198.51.100.0/28, 2001:db8::/124).
	if strings.Contains(trimmed, "/") && !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "./") && !strings.HasPrefix(trimmed, "../") && !strings.HasPrefix(trimmed, "~/") {
		if pfx, err := netip.ParsePrefix(trimmed); err == nil {
			return resolveCIDRSpec(trimmed, pfx, cidrCap, opts.RejectOversizedCIDR)
		}
		// Reject malformed IPv4/IPv6 CIDR attempts like 198.51.100.0/99 rather than falling through to local path.
		if head, tail, ok := strings.Cut(trimmed, "/"); ok && !strings.Contains(tail, "/") {
			if _, addrErr := netip.ParseAddr(head); addrErr == nil {
				return Spec{}, fmt.Errorf("%w: invalid CIDR prefix length in %q", ErrInvalidTarget, trimmed)
			}
		}
	}

	// 5. Check local filesystem / repository / KYUU fixture directory paths.
	if looksLikeLocalPath(trimmed) {
		return resolveLocalOrFixture(trimmed, trimmed)
	}

	// 6. Check bare IP, bracketed IPv6, or IP:port (e.g. 203.0.113.10, [2001:db8::1]:443, 203.0.113.10:8443).
	if ipSpec, ok, err := tryResolveIPTarget(trimmed); err != nil {
		return Spec{}, err
	} else if ok {
		return ipSpec, nil
	}

	// 7. Domain or hostname (with optional :port, e.g. example.com, api.internal.corp, app.example.com:8443).
	return resolveDomainTarget(trimmed)
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func extractURIScheme(s string) (string, bool) {
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return "", false
	}
	scheme := s[:idx]
	for i, r := range scheme {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return "", false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.') {
			return "", false
		}
	}
	return strings.ToLower(scheme), true
}

func resolveHTTPURL(raw string) (Spec, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Spec{}, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Spec{}, fmt.Errorf("%w: %q", ErrUnsupportedScheme, scheme)
	}

	host, port, hasExplicitPort, err := parseHostAndOptionalPort(u.Host)
	if err != nil {
		return Spec{}, err
	}
	if !hasExplicitPort {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}

	normHost, ipStr, isPriv, err := validateHostOrIP(host)
	if err != nil {
		return Spec{}, err
	}
	host = normHost

	cleanPath := u.EscapedPath()
	if cleanPath == "" {
		cleanPath = "/"
	}
	cleanPath = core.SanitizeUntrustedText(cleanPath, 256)

	// Reconstruct sanitized URL without any embedded user:password or query token secrets.
	hostPort := formatHostForURL(host)
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	normURL := scheme + "://" + hostPort + cleanPath

	spec := Spec{
		Raw:           core.SanitizeUntrustedText(normURL, 256),
		Name:          host,
		Kind:          KindURL,
		Level:         LevelL0External,
		Capabilities:  []Level{LevelL0External},
		Scheme:        scheme,
		Host:          host,
		IP:            ipStr,
		Port:          port,
		Path:          cleanPath,
		NormalizedURL: normURL,
		IsPrivate:     isPriv,
	}
	spec.TargetID = spec.Slug()
	return spec, nil
}

func resolveSSHURI(rawURI, alias string) (Spec, error) {
	u, err := url.Parse(rawURI)
	if err != nil || u.Host == "" {
		return Spec{}, fmt.Errorf("%w: malformed ssh URI", ErrInvalidTarget)
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			return Spec{}, fmt.Errorf("%w: inline SSH password prohibited in target URI; use SSH key or Vault", ErrInvalidTarget)
		}
	}
	if u.Path != "" && u.Path != "/" {
		return Spec{}, fmt.Errorf("%w: unexpected path %q in ssh target URI", ErrInvalidTarget, u.Path)
	}

	user := ""
	if u.User != nil {
		user = strings.TrimSpace(u.User.Username())
	}
	if user == "" {
		user = collectors.DefaultSSHCollectorUser
	}
	if !sshUserRe.MatchString(user) {
		return Spec{}, fmt.Errorf("%w: invalid SSH username %q", ErrInvalidTarget, user)
	}

	host, port, hasPort, err := parseHostAndOptionalPort(u.Host)
	if err != nil {
		return Spec{}, err
	}
	if !hasPort {
		port = 22
	}

	normHost, ipStr, isPriv, err := validateHostOrIP(host)
	if err != nil {
		return Spec{}, err
	}

	return finalizeSSHSpec(rawURI, alias, user, normHost, ipStr, port, isPriv), nil
}

func resolveSSHUserHost(raw, expr, alias string) (Spec, error) {
	atIdx := strings.Index(expr, "@")
	if atIdx <= 0 || atIdx == len(expr)-1 {
		return Spec{}, fmt.Errorf("%w: malformed SSH user@host target", ErrInvalidTarget)
	}
	userPart := strings.TrimSpace(expr[:atIdx])
	hostPart := strings.TrimSpace(expr[atIdx+1:])
	if strings.Contains(userPart, ":") {
		return Spec{}, fmt.Errorf("%w: inline SSH password prohibited in target", ErrInvalidTarget)
	}
	if strings.Contains(hostPart, "@") || strings.Contains(hostPart, "/") {
		return Spec{}, fmt.Errorf("%w: malformed SSH host %q", ErrInvalidTarget, hostPart)
	}
	if !sshUserRe.MatchString(userPart) {
		return Spec{}, fmt.Errorf("%w: invalid SSH username %q", ErrInvalidTarget, userPart)
	}

	// Support bare IPv6 user@2001:db8::1 as well as user@[2001:db8::1]:2222 and user@host:22.
	var host string
	var port int
	if addr, err := netip.ParseAddr(hostPart); err == nil {
		host = addr.WithZone("").String()
		port = 22
	} else {
		var hasPort bool
		var pErr error
		host, port, hasPort, pErr = parseHostAndOptionalPort(hostPart)
		if pErr != nil {
			return Spec{}, pErr
		}
		if !hasPort {
			port = 22
		}
	}

	normHost, ipStr, isPriv, err := validateHostOrIP(host)
	if err != nil {
		return Spec{}, err
	}

	return finalizeSSHSpec(raw, alias, userPart, normHost, ipStr, port, isPriv), nil
}

func finalizeSSHSpec(raw, alias, user, host, ipStr string, port int, isPriv bool) Spec {
	name := host
	if alias != "" {
		name = alias
	}
	spec := Spec{
		Raw:          core.SanitizeUntrustedText(raw, 256),
		Name:         name,
		Alias:        alias,
		Kind:         KindSSH,
		Level:        LevelL1EphemeralSSH,
		Capabilities: []Level{LevelL0External, LevelL1EphemeralSSH},
		Host:         host,
		IP:           ipStr,
		Port:         port,
		SSHUser:      user,
		IsPrivate:    isPriv,
	}
	if alias != "" {
		spec.TargetID = sanitizeSlugToken(alias)
	}
	if spec.TargetID == "" {
		spec.TargetID = spec.Slug()
	}
	return spec
}

// ExpandCIDR deterministically expands a CIDR block into at most maxHosts host IP strings
// without allocating unbounded slices for wide prefixes.
func ExpandCIDR(cidr string, maxHosts int) ([]string, bool, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	return expandPrefix(pfx, maxHosts)
}

func expandPrefix(pfx netip.Prefix, maxHosts int) ([]string, bool, error) {
	if !pfx.IsValid() || pfx.Bits() <= 0 {
		return nil, false, fmt.Errorf("%w: prefix /%d is too broad", ErrCIDRLimitExceeded, pfx.Bits())
	}
	if maxHosts <= 0 || maxHosts > MaxCIDRHosts {
		maxHosts = MaxCIDRHosts
	}

	masked := pfx.Masked()
	addr := masked.Addr().WithZone("")

	// Single-host prefixes (/32 for IPv4, /128 for IPv6) and IPv4 /31 point-to-point links.
	if addr.Is4() {
		bits := masked.Bits()
		if bits == 32 {
			return []string{addr.String()}, false, nil
		}
		if bits == 31 {
			second := addr.Next()
			if maxHosts == 1 {
				return []string{addr.String()}, true, nil
			}
			return []string{addr.String(), second.String()}, false, nil
		}

		// Standard IPv4 subnet (/1..30): skip network (.0) and broadcast (.255).
		hosts := make([]string, 0, minInt(maxHosts, 64))
		cur := addr.Next()
		capped := false
		for masked.Contains(cur) {
			next := cur.Next()
			isBroadcast := !next.IsValid() || !masked.Contains(next)
			if isBroadcast {
				break
			}
			if len(hosts) >= maxHosts {
				capped = true
				break
			}
			hosts = append(hosts, cur.String())
			cur = next
		}
		return hosts, capped, nil
	}

	// IPv6 prefix: iterate deterministically from masked base address up to maxHosts.
	hosts := make([]string, 0, minInt(maxHosts, 64))
	cur := addr
	capped := false
	for cur.IsValid() && masked.Contains(cur) {
		if len(hosts) >= maxHosts {
			capped = true
			break
		}
		hosts = append(hosts, cur.String())
		next := cur.Next()
		if !next.IsValid() || next == cur {
			break
		}
		cur = next
	}
	return hosts, capped, nil
}

func resolveCIDRSpec(raw string, pfx netip.Prefix, maxHosts int, rejectOversized bool) (Spec, error) {
	masked := pfx.Masked()
	hosts, capped, err := expandPrefix(masked, maxHosts)
	if err != nil {
		return Spec{}, err
	}
	if capped && rejectOversized {
		return Spec{}, fmt.Errorf("%w: %s exceeds %d-host cap", ErrCIDRLimitExceeded, masked.String(), maxHosts)
	}
	spec := Spec{
		Raw:           raw,
		Name:          masked.String(),
		Kind:          KindCIDR,
		Level:         LevelL0External,
		Capabilities:  []Level{LevelL0External},
		Host:          masked.String(),
		CIDR:          masked.String(),
		ExpandedHosts: hosts,
		CIDRCapped:    capped,
		IsPrivate:     isPrivateAddr(masked.Addr()),
	}
	spec.TargetID = spec.Slug()
	return spec, nil
}

func looksLikeLocalPath(s string) bool {
	if s == "." || s == ".." || s == "/" || s == "~" {
		return true
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return true
	}
	if strings.Contains(s, "/") || strings.Contains(s, `\`) {
		return true
	}
	// Single token without dots (except localhost): treat as local directory only if it actually exists on disk.
	if !strings.EqualFold(s, "localhost") && !strings.Contains(s, ".") && !strings.Contains(s, ":") {
		if info, err := os.Stat(s); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func resolveLocalOrFixture(raw, pathExpr string) (Spec, error) {
	expanded := strings.TrimSpace(pathExpr)
	if expanded == "~" || strings.HasPrefix(expanded, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if expanded == "~" {
				expanded = home
			} else {
				expanded = filepath.Join(home, expanded[2:])
			}
		}
	}
	absPath, err := filepath.Abs(expanded)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: resolve path %q: %v", ErrInvalidTarget, pathExpr, err)
	}
	absPath = filepath.Clean(absPath)

	info, err := os.Stat(absPath)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: %w", ErrInvalidTarget, err)
	}
	if !info.IsDir() {
		return Spec{}, fmt.Errorf("%w: local target %q must be a directory", ErrInvalidTarget, pathExpr)
	}
	kind := KindLocal
	if isFixtureDirectory(absPath) {
		kind = KindFixture
	}

	name := filepath.Base(absPath)
	if absPath == "/" || name == "." || name == "" {
		name = "rootfs"
	}

	spec := Spec{
		Raw:          core.SanitizeUntrustedText(raw, 256),
		Name:         name,
		Kind:         kind,
		Level:        LevelL1LocalRead,
		Capabilities: []Level{LevelL1LocalRead},
		LocalPath:    absPath,
		IsPrivate:    true,
	}
	spec.TargetID = spec.Slug()
	return spec, nil
}

// isFixtureDirectory auto-detects KYUU fixture layouts (host_meta.json, host_snapshot.json,
// collector_output.txt, external_view.json, or simulated rootfs etc/passwd) vs normal source repos.
func isFixtureDirectory(absDir string) bool {
	if filepath.Clean(absDir) == "/" {
		return false
	}
	fixtureMarkers := []string{
		"host_meta.json",
		"host_snapshot.json",
		"collector_output.txt",
		"external_view.json",
		filepath.Join("etc", "passwd"),
		filepath.Join("etc", "os-release"),
		filepath.Join("network", "listening_sockets.txt"),
	}
	for _, rel := range fixtureMarkers {
		if info, err := os.Stat(filepath.Join(absDir, rel)); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func tryResolveIPTarget(s string) (Spec, bool, error) {
	// 1. Direct IPv4 or IPv6 literal (e.g. 203.0.113.10, 2001:db8::1).
	if addr, err := netip.ParseAddr(s); err == nil {
		clean := addr.WithZone("")
		if clean.IsUnspecified() {
			return Spec{}, false, fmt.Errorf("%w: unspecified IP %s", ErrInvalidTarget, s)
		}
		ipStr := clean.String()
		spec := Spec{
			Raw:           s,
			Name:          ipStr,
			Kind:          KindIP,
			Level:         LevelL0External,
			Capabilities:  []Level{LevelL0External},
			Host:          ipStr,
			IP:            ipStr,
			ExpandedHosts: []string{ipStr},
			IsPrivate:     isPrivateAddr(clean),
		}
		spec.TargetID = spec.Slug()
		return spec, true, nil
	}

	// 2. Bracketed IPv6 without port (e.g. [2001:db8::1]).
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil {
			return Spec{}, false, fmt.Errorf("%w: invalid bracketed IPv6 %q", ErrInvalidTarget, s)
		}
		clean := addr.WithZone("")
		if clean.IsUnspecified() {
			return Spec{}, false, fmt.Errorf("%w: unspecified IP %s", ErrInvalidTarget, s)
		}
		ipStr := clean.String()
		spec := Spec{
			Raw:           s,
			Name:          ipStr,
			Kind:          KindIP,
			Level:         LevelL0External,
			Capabilities:  []Level{LevelL0External},
			Host:          ipStr,
			IP:            ipStr,
			ExpandedHosts: []string{ipStr},
			IsPrivate:     isPrivateAddr(clean),
		}
		spec.TargetID = spec.Slug()
		return spec, true, nil
	}

	// 3. IP:port or [IPv6]:port (e.g. 203.0.113.10:8443, [2001:db8::1]:443).
	if strings.Contains(s, ":") {
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			if strings.HasPrefix(s, "[") {
				return Spec{}, false, fmt.Errorf("%w: malformed bracketed address %q", ErrInvalidTarget, s)
			}
			return Spec{}, false, nil
		}
		if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
			port, pErr := parseValidPort(portStr)
			if pErr != nil {
				return Spec{}, false, pErr
			}
			clean := addr.WithZone("")
			if clean.IsUnspecified() {
				return Spec{}, false, fmt.Errorf("%w: unspecified IP %s", ErrInvalidTarget, host)
			}
			ipStr := clean.String()
			spec := Spec{
				Raw:           s,
				Name:          ipStr,
				Kind:          KindIP,
				Level:         LevelL0External,
				Capabilities:  []Level{LevelL0External},
				Host:          ipStr,
				IP:            ipStr,
				Port:          port,
				ExpandedHosts: []string{ipStr},
				IsPrivate:     isPrivateAddr(clean),
			}
			spec.TargetID = spec.Slug()
			return spec, true, nil
		}
	}

	return Spec{}, false, nil
}

func resolveDomainTarget(s string) (Spec, error) {
	host, port, _, err := parseHostAndOptionalPort(s)
	if err != nil {
		return Spec{}, err
	}
	normHost, err := normalizeAndValidateDomain(host)
	if err != nil {
		return Spec{}, err
	}
	spec := Spec{
		Raw:          s,
		Name:         normHost,
		Kind:         KindDomain,
		Level:        LevelL0External,
		Capabilities: []Level{LevelL0External},
		Host:         normHost,
		Port:         port,
		IsPrivate:    isInternalDomain(normHost),
	}
	spec.TargetID = spec.Slug()
	return spec, nil
}

func parseHostAndOptionalPort(hostPort string) (host string, port int, hasPort bool, err error) {
	trimmed := strings.TrimSpace(hostPort)
	if trimmed == "" {
		return "", 0, false, fmt.Errorf("%w: empty host", ErrInvalidTarget)
	}
	if strings.HasPrefix(trimmed, "[") {
		if strings.HasSuffix(trimmed, "]") {
			return trimmed[1 : len(trimmed)-1], 0, false, nil
		}
		h, pStr, splitErr := net.SplitHostPort(trimmed)
		if splitErr != nil {
			return "", 0, false, fmt.Errorf("%w: %v", ErrInvalidTarget, splitErr)
		}
		p, pErr := parseValidPort(pStr)
		if pErr != nil {
			return "", 0, false, pErr
		}
		return h, p, true, nil
	}

	if strings.Count(trimmed, ":") == 1 {
		h, pStr, splitErr := net.SplitHostPort(trimmed)
		if splitErr != nil {
			return "", 0, false, fmt.Errorf("%w: %v", ErrInvalidTarget, splitErr)
		}
		p, pErr := parseValidPort(pStr)
		if pErr != nil {
			return "", 0, false, pErr
		}
		return h, p, true, nil
	}
	if strings.Count(trimmed, ":") > 1 {
		// Unbracketed IPv6 literal without port
		if addr, addrErr := netip.ParseAddr(trimmed); addrErr == nil {
			return addr.WithZone("").String(), 0, false, nil
		}
		return "", 0, false, fmt.Errorf("%w: malformed host:port %q", ErrInvalidTarget, trimmed)
	}
	return trimmed, 0, false, nil
}

func parseValidPort(portStr string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%w: port %q must be in 1..65535", ErrInvalidTarget, portStr)
	}
	return p, nil
}

func validateHostOrIP(host string) (normHost string, ipStr string, isPrivate bool, err error) {
	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		clean := addr.WithZone("")
		if clean.IsUnspecified() {
			return "", "", false, fmt.Errorf("%w: unspecified IP %s", ErrInvalidTarget, host)
		}
		s := clean.String()
		return s, s, isPrivateAddr(clean), nil
	}
	norm, dErr := normalizeAndValidateDomain(host)
	if dErr != nil {
		return "", "", false, dErr
	}
	return norm, "", isInternalDomain(norm), nil
}

func normalizeAndValidateDomain(rawHost string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rawHost), "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("%w: invalid domain %q", ErrInvalidTarget, rawHost)
	}
	if h == "localhost" {
		return h, nil
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain %q must be a qualified hostname or localhost", ErrInvalidTarget, rawHost)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || !dnsLabelRe.MatchString(lbl) {
			return "", fmt.Errorf("%w: invalid DNS label %q in %q", ErrInvalidTarget, lbl, rawHost)
		}
	}
	// Reject all-numeric final TLD labels so malformed IPv4 octets like 999.999.999.999 fail validation.
	tld := labels[len(labels)-1]
	hasAlpha := false
	for _, r := range tld {
		if r >= 'a' && r <= 'z' {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return "", fmt.Errorf("%w: numeric TLD in %q", ErrInvalidTarget, rawHost)
	}
	return h, nil
}

func formatHostForURL(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func isPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	return collectors.IsTailscaleIP(addr.String())
}

func isInternalDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "localhost" {
		return true
	}
	for _, suf := range []string{".internal", ".corp", ".local", ".lan", ".home.arpa", ".intranet", ".svc.cluster.local"} {
		if strings.HasSuffix(d, suf) {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
