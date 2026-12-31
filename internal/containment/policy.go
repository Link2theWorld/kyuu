package containment

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Mode controls whether emergency containment only drafts scripts, simulates actions, or blocks addresses.
type Mode string

const (
	// ModeObserve (default) generates human-review contain.sh and rollback.sh scripts only and executes nothing.
	ModeObserve Mode = "observe"
	// ModeDryRun validates candidate actions, generates scripts, and logs simulated actions to the Audit Ledger without mutating targets.
	ModeDryRun Mode = "dry_run"
	// ModeAutoContain blocks an address by itself after sealing a pre-containment forensic snapshot. The other actions stay
	// a draft: they do not end by themselves.
	ModeAutoContain Mode = "auto_contain"
)

// Valid reports whether m is a recognized containment mode.
func (m Mode) Valid() bool {
	switch m {
	case ModeObserve, ModeDryRun, ModeAutoContain:
		return true
	default:
		return false
	}
}

// ActionKind enumerates the strictly typed emergency stop-bleeding action categories.
type ActionKind string

const (
	ActionBlockSourceIP           ActionKind = "block_source_ip"
	ActionPauseContainer          ActionKind = "pause_container"
	ActionIsolateContainerNetwork ActionKind = "isolate_container_network"
	ActionQuarantineSSHKey        ActionKind = "quarantine_ssh_key"
	ActionLockUserSession         ActionKind = "lock_user_session"
)

// Valid reports whether a is a recognized containment action kind.
func (a ActionKind) Valid() bool {
	switch a {
	case ActionBlockSourceIP,
		ActionPauseContainer,
		ActionIsolateContainerNetwork,
		ActionQuarantineSSHKey,
		ActionLockUserSession:
		return true
	default:
		return false
	}
}

// AllActionKinds returns a fresh slice containing all canonical containment action kinds.
func AllActionKinds() []ActionKind {
	return []ActionKind{
		ActionBlockSourceIP,
		ActionPauseContainer,
		ActionIsolateContainerNetwork,
		ActionQuarantineSSHKey,
		ActionLockUserSession,
	}
}

const (
	// DefaultBlockTTL is the default automatic expiry duration for emergency IP blocks (24 hours).
	DefaultBlockTTL = 24 * time.Hour
	// MaxBlockTTL is the hard upper ceiling for automated IP blocks (7 days / 168 hours).
	MaxBlockTTL = 168 * time.Hour
)

var (
	// ErrSafetyGuardBlocked wraps any anti-lockout or policy guard rejection.
	ErrSafetyGuardBlocked = errors.New("containment: action blocked by anti-lockout safety guard")
	// ErrProtectedIP indicates an IP falls within loopback, link-local, multicast, unspecified, host-self, or operator management CIDRs.
	ErrProtectedIP = errors.New("containment: target IP is protected by anti-lockout CIDR/host guard")
	// ErrProtectedUser indicates a user account is protected (root, kyuu-ro, system UID < 1000, or active operator).
	ErrProtectedUser = errors.New("containment: target user account is protected from lockout")
	// ErrProtectedContainer indicates a container matches kyuu*, *docker-socket-proxy*, or operator protected patterns.
	ErrProtectedContainer = errors.New("containment: target container is protected infrastructure")
	// ErrActionNotAllowed indicates an action kind is not enabled in Policy.AllowedActions.
	ErrActionNotAllowed = errors.New("containment: action kind is not permitted by policy")
	// ErrInvalidSpec indicates a malformed identifier, metacharacter injection attempt, or out-of-bounds TTL.
	ErrInvalidSpec = errors.New("containment: invalid action specification")
	// ErrForensicFreezeFailed indicates pre-containment forensic evidence preservation failed and halted mutation.
	ErrForensicFreezeFailed = errors.New("containment: pre-containment forensic freeze failed")
	// ErrForensicFreezerRequired indicates RequireForensicFreeze is enabled in ModeAutoContain without a configured ForensicFreezer.
	ErrForensicFreezerRequired = errors.New("containment: forensic freezer is required by policy before mutation")
	// ErrActionNotFound indicates an unknown action ID was requested for rollback.
	ErrActionNotFound = errors.New("containment: action record not found")
)

var (
	mandatoryProtectedCIDRs = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}

	mandatoryProtectedUsers = map[string]bool{
		"root":            true,
		"kyuu-ro":         true,
		"kyuu":            true,
		"daemon":          true,
		"bin":             true,
		"sys":             true,
		"sync":            true,
		"nobody":          true,
		"sshd":            true,
		"systemd-network": true,
		"systemd-resolve": true,
		"messagebus":      true,
	}

	mandatoryProtectedContainerGlobs = []string{
		"kyuu*",
		"*docker-socket-proxy*",
	}
)

// Policy defines containment execution mode, TTL bounds, pre-mutation forensic freeze rules,
// and mandatory + operator-configured anti-lockout guards.
type Policy struct {
	Mode                      Mode                     `json:"mode" yaml:"mode"`
	DefaultBlockTTL           time.Duration            `json:"default_block_ttl" yaml:"default_block_ttl"`
	MaxBlockTTL               time.Duration            `json:"max_block_ttl,omitempty" yaml:"max_block_ttl,omitempty"`
	RequireForensicFreeze     bool                     `json:"require_forensic_freeze" yaml:"require_forensic_freeze"`
	AllowContainOnFreezeError bool                     `json:"allow_contain_on_freeze_error" yaml:"allow_contain_on_freeze_error"`
	AllowCriticalCompromise   bool                     `json:"allow_critical_compromise" yaml:"allow_critical_compromise"`
	EnableCloudflareEdge      bool                     `json:"enable_cloudflare_edge,omitempty" yaml:"enable_cloudflare_edge,omitempty"`
	ProtectedCIDRs            []netip.Prefix           `json:"protected_cidrs,omitempty" yaml:"protected_cidrs,omitempty"`
	HostIPs                   []netip.Addr             `json:"host_ips,omitempty" yaml:"host_ips,omitempty"`
	ProtectedUsers            []string                 `json:"protected_users,omitempty" yaml:"protected_users,omitempty"`
	ActiveOperatorUser        string                   `json:"active_operator_user,omitempty" yaml:"active_operator_user,omitempty"`
	UIDLookup                 func(string) (int, bool) `json:"-" yaml:"-"`
	ProtectedContainers       []string                 `json:"protected_containers,omitempty" yaml:"protected_containers,omitempty"`
	AllowedActions            []ActionKind             `json:"allowed_actions,omitempty" yaml:"allowed_actions,omitempty"`
}

// DefaultPolicy returns KYUU's safe baseline containment policy:
//   - ModeObserve (generates review & rollback scripts only, executes nothing)
//   - DefaultBlockTTL 24h (max 168h)
//   - RequireForensicFreeze true (halts before mutation if forensic freeze fails)
//   - Auto-protects loopback, link-local, multicast, unspecified, local interface IPs,
//     root/kyuu-ro/active SSH operator/system UIDs < 1000, and kyuu* / *docker-socket-proxy* containers.
func DefaultPolicy() Policy {
	return Policy{
		Mode:                      ModeObserve,
		DefaultBlockTTL:           DefaultBlockTTL,
		MaxBlockTTL:               MaxBlockTTL,
		RequireForensicFreeze:     true,
		AllowContainOnFreezeError: false,
		AllowCriticalCompromise:   false,
		ProtectedCIDRs:            append([]netip.Prefix(nil), mandatoryProtectedCIDRs...),
		HostIPs:                   DetectLocalHostIPs(),
		ProtectedUsers:            []string{"root", "kyuu-ro"},
		ActiveOperatorUser:        operatorAccount(),
		UIDLookup:                 localUID,
		ProtectedContainers:       append([]string(nil), mandatoryProtectedContainerGlobs...),
		AllowedActions:            AllActionKinds(),
	}
}

// MandatoryProtectedCIDRs returns a defensive copy of the immutable built-in protected IP prefixes.
func MandatoryProtectedCIDRs() []netip.Prefix {
	return append([]netip.Prefix(nil), mandatoryProtectedCIDRs...)
}

// ParseProtectedCIDRs parses IP addresses or CIDR strings into canonical netip.Prefix entries.
func ParseProtectedCIDRs(raw []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			pfx, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("containment: invalid protected CIDR %q: %w", entry, err)
			}
			out = append(out, normalizePrefix(pfx))
		} else {
			addr, err := netip.ParseAddr(trimmed)
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("containment: invalid protected IP %q", entry)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out, nil
}

// DetectLocalHostIPs returns non-loopback unicast IP addresses assigned to local host interfaces
// so KYUU never blocks its own management or sensor host IP.
func DetectLocalHostIPs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	for _, a := range addrs {
		var stdIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			stdIP = v.IP
		case *net.IPAddr:
			stdIP = v.IP
		}
		if len(stdIP) == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(stdIP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

// operatorAccount returns the account of the person who started KYUU. sudo removes the variables of SSH and puts its
// own there. su removes both, but the kernel keeps the account somebody logged in with.
func operatorAccount() string {
	if name := strings.TrimSpace(os.Getenv("SUDO_USER")); name != "" && name != "root" {
		return name
	}
	if id, err := os.ReadFile("/proc/self/loginuid"); err == nil {
		if u, err := user.LookupId(strings.TrimSpace(string(id))); err == nil {
			return u.Username
		}
	}
	if os.Getenv("SSH_CONNECTION") == "" && os.Getenv("SSH_CLIENT") == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv("USER"))
}

// localUID looks an account up on the machine KYUU runs on.
func localUID(name string) (int, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(u.Uid)
	return uid, err == nil
}

// EffectiveMode returns the configured Mode, defaulting to ModeObserve when empty.
func (p Policy) EffectiveMode() Mode {
	if p.Mode == "" {
		return ModeObserve
	}
	return p.Mode
}

// EffectiveMaxBlockTTL returns the policy ceiling for IP blocks, never exceeding MaxBlockTTL (168h).
func (p Policy) EffectiveMaxBlockTTL() time.Duration {
	if p.MaxBlockTTL <= 0 || p.MaxBlockTTL > MaxBlockTTL {
		return MaxBlockTTL
	}
	return p.MaxBlockTTL
}

// ResolvedBlockTTL returns the default IP block TTL clamped within (0, EffectiveMaxBlockTTL()].
func (p Policy) ResolvedBlockTTL() time.Duration {
	maxTTL := p.EffectiveMaxBlockTTL()
	ttl := p.DefaultBlockTTL
	if ttl <= 0 {
		ttl = DefaultBlockTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl
}

// Validate checks that Policy itself uses a valid Mode and positive TTL bounds.
func (p Policy) Validate() error {
	mode := p.EffectiveMode()
	if !mode.Valid() {
		return fmt.Errorf("containment: unsupported policy mode %q", p.Mode)
	}
	if p.DefaultBlockTTL < 0 {
		return errors.New("containment: default_block_ttl cannot be negative")
	}
	if p.DefaultBlockTTL > MaxBlockTTL {
		return fmt.Errorf("containment: default_block_ttl %s exceeds maximum %s", p.DefaultBlockTTL, MaxBlockTTL)
	}
	if p.MaxBlockTTL > MaxBlockTTL {
		return fmt.Errorf("containment: max_block_ttl %s exceeds hard ceiling %s", p.MaxBlockTTL, MaxBlockTTL)
	}
	for _, k := range p.AllowedActions {
		if !k.Valid() {
			return fmt.Errorf("containment: invalid allowed action kind %q", k)
		}
	}
	return nil
}

// IsActionAllowed reports whether kind is permitted by p.AllowedActions.
func (p Policy) IsActionAllowed(kind ActionKind) bool {
	if !kind.Valid() {
		return false
	}
	for _, allowed := range p.AllowedActions {
		if allowed == kind {
			return true
		}
	}
	return false
}

// CheckIPAllowed enforces mandatory and operator-configured anti-lockout IP/CIDR protections.
func (p Policy) CheckIPAllowed(addr netip.Addr) error {
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: invalid IP address", ErrInvalidSpec)
	}
	unmapped := addr.Unmap()

	if unmapped.IsLoopback() {
		return fmt.Errorf("%w: %w: loopback address %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
	}
	if unmapped.IsUnspecified() {
		return fmt.Errorf("%w: %w: unspecified address %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
	}
	if unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: %w: link-local address %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
	}
	if unmapped.IsMulticast() {
		return fmt.Errorf("%w: %w: multicast address %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
	}
	if unmapped.Is4() {
		b := unmapped.As4()
		if b[0] == 0 || b[0] >= 224 || unmapped == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fmt.Errorf("%w: %w: reserved/broadcast IPv4 address %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
		}
	}

	for _, pfx := range mandatoryProtectedCIDRs {
		if normalizePrefix(pfx).Contains(unmapped) {
			return fmt.Errorf("%w: %w: %s matches mandatory protected CIDR %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped, pfx)
		}
	}
	for _, pfx := range p.ProtectedCIDRs {
		if !pfx.IsValid() {
			continue
		}
		norm := normalizePrefix(pfx)
		if norm.Contains(unmapped) {
			return fmt.Errorf("%w: %w: %s matches protected management CIDR %s", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped, norm)
		}
	}
	for _, hostIP := range p.HostIPs {
		if hostIP.IsValid() && hostIP.Unmap() == unmapped {
			return fmt.Errorf("%w: %w: %s is a protected monitored host IP", ErrSafetyGuardBlocked, ErrProtectedIP, unmapped)
		}
	}
	return nil
}

// CheckSourceAllowed is CheckIPAllowed for an address or a network. A network must not hold any protected address.
func (p Policy) CheckSourceAllowed(source netip.Prefix) error {
	if source.IsSingleIP() {
		return p.CheckIPAllowed(source.Addr())
	}
	for _, pp := range slices.Concat(mandatoryProtectedCIDRs, p.ProtectedCIDRs) {
		if pp.IsValid() && source.Overlaps(normalizePrefix(pp)) {
			return fmt.Errorf("%w: %w: %s overlaps the protected CIDR %s", ErrSafetyGuardBlocked, ErrProtectedIP, source, pp)
		}
	}
	for _, h := range p.HostIPs {
		if h.IsValid() && source.Contains(h.Unmap()) {
			return fmt.Errorf("%w: %w: %s holds the protected monitored host IP %s", ErrSafetyGuardBlocked, ErrProtectedIP, source, h)
		}
	}
	return nil
}

// CheckUserAllowed enforces anti-lockout guards for user accounts (root, kyuu-ro, system UIDs < 1000, active SSH operator, and allowlist).
func (p Policy) CheckUserAllowed(username string, uid *int) error {
	norm := strings.ToLower(strings.TrimSpace(username))
	if norm == "" {
		return fmt.Errorf("%w: username is empty", ErrInvalidSpec)
	}
	if mandatoryProtectedUsers[norm] {
		return fmt.Errorf("%w: %w: mandatory protected user %q", ErrSafetyGuardBlocked, ErrProtectedUser, username)
	}
	if op := strings.ToLower(strings.TrimSpace(p.ActiveOperatorUser)); op != "" && norm == op {
		return fmt.Errorf("%w: %w: active SSH operator user %q", ErrSafetyGuardBlocked, ErrProtectedUser, username)
	}
	for _, protected := range p.ProtectedUsers {
		if strings.ToLower(strings.TrimSpace(protected)) == norm {
			return fmt.Errorf("%w: %w: operator-protected user %q", ErrSafetyGuardBlocked, ErrProtectedUser, username)
		}
	}

	resolvedUID := -1
	hasUID := false
	if uid != nil {
		if *uid < 0 {
			return fmt.Errorf("%w: negative UID %d for user %q", ErrInvalidSpec, *uid, username)
		}
		resolvedUID = *uid
		hasUID = true
	} else if p.UIDLookup != nil {
		if lookedUp, ok := p.UIDLookup(username); ok {
			resolvedUID = lookedUp
			hasUID = true
		}
	}

	if hasUID {
		if resolvedUID == 0 {
			return fmt.Errorf("%w: %w: UID 0 superuser account %q cannot be locked", ErrSafetyGuardBlocked, ErrProtectedUser, username)
		}
		if resolvedUID < 1000 {
			return fmt.Errorf("%w: %w: system account %q (UID %d < 1000)", ErrSafetyGuardBlocked, ErrProtectedUser, username, resolvedUID)
		}
	}
	return nil
}

// CheckContainerAllowed enforces anti-lockout guards for KYUU and Docker socket-proxy infrastructure containers.
func (p Policy) CheckContainerAllowed(containerID, containerName string) error {
	candidates := make([]string, 0, 2)
	if id := normalizeContainerToken(containerID); id != "" {
		candidates = append(candidates, id)
	}
	if name := normalizeContainerToken(containerName); name != "" {
		candidates = append(candidates, name)
	}
	if len(candidates) == 0 {
		return fmt.Errorf("%w: container identifier is empty", ErrInvalidSpec)
	}

	for _, cand := range candidates {
		for _, pat := range mandatoryProtectedContainerGlobs {
			if matchWildcard(pat, cand) {
				return fmt.Errorf("%w: %w: %q matches mandatory protected pattern %q", ErrSafetyGuardBlocked, ErrProtectedContainer, cand, pat)
			}
		}
		for _, pat := range p.ProtectedContainers {
			normPat := normalizeContainerToken(pat)
			if normPat != "" && matchWildcard(normPat, cand) {
				return fmt.Errorf("%w: %w: %q matches protected container pattern %q", ErrSafetyGuardBlocked, ErrProtectedContainer, cand, pat)
			}
		}
	}
	return nil
}

func normalizePrefix(pfx netip.Prefix) netip.Prefix {
	if !pfx.IsValid() {
		return pfx
	}
	addr := pfx.Addr()
	if addr.Is4In6() {
		bits := pfx.Bits()
		if bits >= 96 {
			return netip.PrefixFrom(addr.Unmap(), bits-96).Masked()
		}
	}
	return pfx.Masked()
}

func normalizeContainerToken(s string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "/"))
}

// matchWildcard performs deterministic '*' and '?' glob matching on lowercased tokens without filesystem path separator semantics.
func matchWildcard(pattern, value string) bool {
	px, vx := 0, 0
	nextPx, nextVx := 0, 0
	for px < len(pattern) || vx < len(value) {
		if px < len(pattern) {
			c := pattern[px]
			switch c {
			case '?':
				if vx < len(value) {
					px++
					vx++
					continue
				}
			case '*':
				nextPx = px
				nextVx = vx + 1
				px++
				continue
			default:
				if vx < len(value) && value[vx] == c {
					px++
					vx++
					continue
				}
			}
		}
		if nextVx > 0 && nextVx <= len(value) {
			px = nextPx
			vx = nextVx
			continue
		}
		return false
	}
	return true
}
