package containment

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// Container operations supported by ContainerActionSpec.
	ContainerOpPause             = "pause"
	ContainerOpNetworkDisconnect = "network_disconnect"

	// Account operations supported by AccountQuarantineSpec.
	AccountOpLockSession      = "lock_session"
	AccountOpQuarantineSSHKey = "quarantine_ssh_key"

	// Firewall traffic directions supported by BlockIPSpec.
	DirectionIngress = "ingress"
	DirectionEgress  = "egress"
	DirectionBoth    = "both"

	// Explicit absolute binary paths used in argv execution and emergency script generation.
	BinIPTables  = "/sbin/iptables"
	BinIP6Tables = "/sbin/ip6tables"
	BinNFT       = "/usr/sbin/nft"
	BinDocker    = "/usr/bin/docker"
	BinUsermod   = "/usr/sbin/usermod"
	BinPkill     = "/usr/bin/pkill"
	BinSSHKeygen = "/usr/bin/ssh-keygen"
)

var (
	containerIdentRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,127}$`)
	networkIdentRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	posixUsernameRe  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	sshFPBase64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=?$`)
	sshFPHexRe       = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	safeAbsPathRe    = regexp.MustCompile(`^/[a-zA-Z0-9/_.-]{1,255}$`)
	safeBundleIDRe   = regexp.MustCompile(`[^a-zA-Z0-9_.-]`)
)

// ActionSpec is implemented by all strictly typed emergency containment action specifications.
type ActionSpec interface {
	Kind() ActionKind
	TargetKey() string
	Summary() string
	Validate(policy Policy) error
	ArgvPreview() [][]string
	RollbackArgvPreview() [][]string
}

// BlockIPSpec specifies a time-bounded host firewall (and optional Cloudflare edge) IP block.
type BlockIPSpec struct {
	IP                string               `json:"ip"`
	TTL               time.Duration        `json:"ttl"`
	Direction         string               `json:"direction,omitempty"`
	UseCloudflareEdge bool                 `json:"use_cloudflare_edge,omitempty"`
	CloudflareAction  cloudflare.WAFAction `json:"cloudflare_action,omitempty"`
	Reason            string               `json:"reason,omitempty"`
}

func (s BlockIPSpec) Kind() ActionKind { return ActionBlockSourceIP }

// ParsedAddr parses and unmaps s.IP strictly as a single IPv4 or IPv6 host address (rejecting zones/CIDRs).
func (s BlockIPSpec) ParsedAddr() (netip.Addr, error) {
	raw := strings.TrimSpace(s.IP)
	if raw == "" || raw != s.IP && strings.ContainsAny(s.IP, "\r\n\t;|&$`") {
		return netip.Addr{}, fmt.Errorf("%w: invalid IP %q", ErrInvalidSpec, s.IP)
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: malformed IP address %q", ErrInvalidSpec, s.IP)
	}
	return addr.Unmap(), nil
}

// CanonicalIP returns the normalized canonical string form of s.IP, or the trimmed raw value if invalid.
func (s BlockIPSpec) CanonicalIP() string {
	addr, err := s.ParsedAddr()
	if err != nil {
		return strings.TrimSpace(s.IP)
	}
	return addr.String()
}

// EffectiveDirection returns ingress, egress, or both (default).
func (s BlockIPSpec) EffectiveDirection() string {
	d := strings.ToLower(strings.TrimSpace(s.Direction))
	if d == "" {
		return DirectionBoth
	}
	return d
}

// EffectiveCloudflareAction returns the configured Cloudflare WAF action, defaulting to managed_challenge.
func (s BlockIPSpec) EffectiveCloudflareAction() cloudflare.WAFAction {
	if s.CloudflareAction == "" {
		return cloudflare.WAFActionManagedChallenge
	}
	return s.CloudflareAction
}

func (s BlockIPSpec) TargetKey() string {
	return s.CanonicalIP()
}

func (s BlockIPSpec) Summary() string {
	return fmt.Sprintf("block IP %s (%s, ttl=%s)", s.CanonicalIP(), s.EffectiveDirection(), s.TTL)
}

// Validate checks action allowlist, IP validity, anti-lockout CIDR/host guards, direction, and mandatory expiry TTL bounds.
func (s BlockIPSpec) Validate(policy Policy) error {
	if !policy.IsActionAllowed(ActionBlockSourceIP) {
		return fmt.Errorf("%w: %w: %s", ErrSafetyGuardBlocked, ErrActionNotAllowed, ActionBlockSourceIP)
	}
	addr, err := s.ParsedAddr()
	if err != nil {
		return err
	}
	if err := policy.CheckIPAllowed(addr); err != nil {
		return err
	}
	if s.TTL <= 0 {
		return fmt.Errorf("%w: block IP TTL must be positive (got %s)", ErrInvalidSpec, s.TTL)
	}
	maxTTL := policy.EffectiveMaxBlockTTL()
	if s.TTL > maxTTL {
		return fmt.Errorf("%w: block IP TTL %s exceeds policy max %s", ErrInvalidSpec, s.TTL, maxTTL)
	}
	switch s.EffectiveDirection() {
	case DirectionIngress, DirectionEgress, DirectionBoth:
	default:
		return fmt.Errorf("%w: unsupported block direction %q", ErrInvalidSpec, s.Direction)
	}
	if s.UseCloudflareEdge && s.CloudflareAction != "" {
		if s.CloudflareAction != cloudflare.WAFActionManagedChallenge && s.CloudflareAction != cloudflare.WAFActionBlock {
			return fmt.Errorf("%w: unsupported cloudflare action %q", ErrInvalidSpec, s.CloudflareAction)
		}
	}
	return nil
}

func (s BlockIPSpec) firewallBin() string {
	addr, err := s.ParsedAddr()
	if err == nil && addr.Is6() {
		return BinIP6Tables
	}
	return BinIPTables
}

func (s BlockIPSpec) commentTag() string {
	sum := sha256.Sum256([]byte(s.CanonicalIP()))
	return "kyuu-contain-" + hex.EncodeToString(sum[:6])
}

func (s BlockIPSpec) ArgvPreview() [][]string {
	bin := s.firewallBin()
	ip := s.CanonicalIP()
	tag := s.commentTag()
	dir := s.EffectiveDirection()
	var cmds [][]string
	if dir == DirectionIngress || dir == DirectionBoth {
		cmds = append(cmds, []string{bin, "-I", "INPUT", "1", "-s", ip, "-m", "comment", "--comment", tag, "-j", "DROP"})
	}
	if dir == DirectionEgress || dir == DirectionBoth {
		cmds = append(cmds, []string{bin, "-I", "OUTPUT", "1", "-d", ip, "-m", "comment", "--comment", tag, "-j", "DROP"})
	}
	return cmds
}

func (s BlockIPSpec) RollbackArgvPreview() [][]string {
	bin := s.firewallBin()
	ip := s.CanonicalIP()
	tag := s.commentTag()
	dir := s.EffectiveDirection()
	var cmds [][]string
	if dir == DirectionEgress || dir == DirectionBoth {
		cmds = append(cmds, []string{bin, "-D", "OUTPUT", "-d", ip, "-m", "comment", "--comment", tag, "-j", "DROP"})
	}
	if dir == DirectionIngress || dir == DirectionBoth {
		cmds = append(cmds, []string{bin, "-D", "INPUT", "-s", ip, "-m", "comment", "--comment", tag, "-j", "DROP"})
	}
	return cmds
}

// ContainerActionSpec specifies pausing a compromised container or disconnecting its Docker networks.
type ContainerActionSpec struct {
	ContainerID   string   `json:"container_id"`
	ContainerName string   `json:"container_name,omitempty"`
	Operation     string   `json:"operation"` // "pause" or "network_disconnect"
	Networks      []string `json:"networks,omitempty"`
	Reason        string   `json:"reason,omitempty"`
}

func (s ContainerActionSpec) Kind() ActionKind {
	if strings.TrimSpace(s.Operation) == ContainerOpNetworkDisconnect {
		return ActionIsolateContainerNetwork
	}
	return ActionPauseContainer
}

func (s ContainerActionSpec) TargetKey() string {
	return s.ContainerID
}

// EffectiveNetworks returns validated sorted unique network names to disconnect (defaulting to ["bridge"]).
func (s ContainerActionSpec) EffectiveNetworks() []string {
	var nets []string
	seen := make(map[string]bool)
	for _, n := range s.Networks {
		trimmed := strings.TrimSpace(n)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			nets = append(nets, trimmed)
		}
	}
	if len(nets) == 0 {
		return []string{"bridge"}
	}
	sort.Strings(nets)
	return nets
}

func (s ContainerActionSpec) Summary() string {
	if s.Operation == ContainerOpNetworkDisconnect {
		return fmt.Sprintf("disconnect container %s from networks [%s]", s.ContainerID, strings.Join(s.EffectiveNetworks(), ","))
	}
	return fmt.Sprintf("pause container %s", s.ContainerID)
}

// Validate checks container regex, operation enum, policy allowlist, and anti-lockout container guards.
func (s ContainerActionSpec) Validate(policy Policy) error {
	switch s.Operation {
	case ContainerOpPause, ContainerOpNetworkDisconnect:
	default:
		return fmt.Errorf("%w: unsupported container operation %q (want %q or %q)",
			ErrInvalidSpec, s.Operation, ContainerOpPause, ContainerOpNetworkDisconnect)
	}

	kind := s.Kind()
	if !policy.IsActionAllowed(kind) {
		return fmt.Errorf("%w: %w: %s", ErrSafetyGuardBlocked, ErrActionNotAllowed, kind)
	}

	if !containerIdentRe.MatchString(s.ContainerID) {
		return fmt.Errorf("%w: invalid container ID/name %q", ErrInvalidSpec, s.ContainerID)
	}
	if s.ContainerName != "" && !containerIdentRe.MatchString(s.ContainerName) {
		return fmt.Errorf("%w: invalid container name %q", ErrInvalidSpec, s.ContainerName)
	}

	if err := policy.CheckContainerAllowed(s.ContainerID, s.ContainerName); err != nil {
		return err
	}

	for _, netName := range s.Networks {
		if !networkIdentRe.MatchString(netName) || netName == "host" || netName == "none" {
			return fmt.Errorf("%w: invalid or non-disconnectable container network %q", ErrInvalidSpec, netName)
		}
	}
	return nil
}

func (s ContainerActionSpec) ArgvPreview() [][]string {
	if s.Operation == ContainerOpNetworkDisconnect {
		nets := s.EffectiveNetworks()
		cmds := make([][]string, 0, len(nets))
		for _, n := range nets {
			cmds = append(cmds, []string{BinDocker, "network", "disconnect", "-f", n, s.ContainerID})
		}
		return cmds
	}
	return [][]string{{BinDocker, "pause", s.ContainerID}}
}

func (s ContainerActionSpec) RollbackArgvPreview() [][]string {
	if s.Operation == ContainerOpNetworkDisconnect {
		nets := s.EffectiveNetworks()
		cmds := make([][]string, 0, len(nets))
		for _, n := range nets {
			cmds = append(cmds, []string{BinDocker, "network", "connect", n, s.ContainerID})
		}
		return cmds
	}
	return [][]string{{BinDocker, "unpause", s.ContainerID}}
}

// AccountQuarantineSpec specifies locking a compromised POSIX user session or quarantining an SSH key by SHA-256 fingerprint.
type AccountQuarantineSpec struct {
	Username           string `json:"username"`
	UID                *int   `json:"uid,omitempty"`
	Operation          string `json:"operation"` // "lock_session" or "quarantine_ssh_key"
	SSHKeyFingerprint  string `json:"ssh_key_fingerprint,omitempty"`
	AuthorizedKeysPath string `json:"authorized_keys_path,omitempty"`
	Reason             string `json:"reason,omitempty"`
}

func (s AccountQuarantineSpec) Kind() ActionKind {
	if strings.TrimSpace(s.Operation) == AccountOpQuarantineSSHKey {
		return ActionQuarantineSSHKey
	}
	return ActionLockUserSession
}

func (s AccountQuarantineSpec) TargetKey() string {
	if s.Operation == AccountOpQuarantineSSHKey {
		canonFP, _, err := ParseSSHKeySHA256Fingerprint(s.SSHKeyFingerprint)
		if err == nil {
			return s.Username + ":" + canonFP
		}
		return s.Username + ":" + strings.TrimSpace(s.SSHKeyFingerprint)
	}
	return s.Username
}

// EffectiveAuthorizedKeysPath returns the validated authorized_keys file path for s.Username.
func (s AccountQuarantineSpec) EffectiveAuthorizedKeysPath() string {
	if p := strings.TrimSpace(s.AuthorizedKeysPath); p != "" {
		return filepath.Clean(p)
	}
	return "/home/" + s.Username + "/.ssh/authorized_keys"
}

func (s AccountQuarantineSpec) Summary() string {
	if s.Operation == AccountOpQuarantineSSHKey {
		canonFP, _, err := ParseSSHKeySHA256Fingerprint(s.SSHKeyFingerprint)
		if err != nil {
			canonFP = s.SSHKeyFingerprint
		}
		return fmt.Sprintf("quarantine SSH key %s for user %s", canonFP, s.Username)
	}
	return fmt.Sprintf("lock user account and active sessions for %s", s.Username)
}

// ParseSSHKeySHA256Fingerprint validates an OpenSSH SHA-256 key fingerprint ("SHA256:<base64-43>" or 64-hex SHA-256)
// and returns both the canonical "SHA256:<base64>" representation and raw 32-byte digest.
func ParseSSHKeySHA256Fingerprint(fp string) (string, [32]byte, error) {
	var zero [32]byte
	if fp == "" || strings.ContainsAny(fp, " \t\r\n;|&$`'\"\\") {
		return "", zero, fmt.Errorf("%w: invalid SSH key SHA-256 fingerprint %q", ErrInvalidSpec, fp)
	}

	raw := fp
	hasPrefix := false
	if strings.HasPrefix(raw, "SHA256:") {
		raw = strings.TrimPrefix(raw, "SHA256:")
		hasPrefix = true
	} else if strings.HasPrefix(raw, "sha256:") {
		raw = strings.TrimPrefix(raw, "sha256:")
		hasPrefix = true
	}

	if sshFPHexRe.MatchString(raw) {
		decoded, err := hex.DecodeString(raw)
		if err != nil || len(decoded) != sha256.Size {
			return "", zero, fmt.Errorf("%w: malformed hex SSH key SHA-256 fingerprint", ErrInvalidSpec)
		}
		copy(zero[:], decoded)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(zero[:]), zero, nil
	}

	if hasPrefix && sshFPBase64Re.MatchString(raw) {
		trimmed := strings.TrimSuffix(raw, "=")
		decoded, err := base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil || len(decoded) != sha256.Size {
			return "", zero, fmt.Errorf("%w: malformed base64 SSH key SHA-256 fingerprint", ErrInvalidSpec)
		}
		copy(zero[:], decoded)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(zero[:]), zero, nil
	}

	return "", zero, fmt.Errorf("%w: SSH key fingerprint %q must be canonical SHA256:<base64> or 64-char hex SHA-256", ErrInvalidSpec, fp)
}

// Validate checks POSIX username format, operation enum, policy allowlist, anti-lockout user/UID guards,
// and cryptographic SSH key SHA-256 fingerprint format.
func (s AccountQuarantineSpec) Validate(policy Policy) error {
	switch s.Operation {
	case AccountOpLockSession, AccountOpQuarantineSSHKey:
	default:
		return fmt.Errorf("%w: unsupported account operation %q (want %q or %q)",
			ErrInvalidSpec, s.Operation, AccountOpLockSession, AccountOpQuarantineSSHKey)
	}

	kind := s.Kind()
	if !policy.IsActionAllowed(kind) {
		return fmt.Errorf("%w: %w: %s", ErrSafetyGuardBlocked, ErrActionNotAllowed, kind)
	}

	if !posixUsernameRe.MatchString(s.Username) {
		return fmt.Errorf("%w: invalid POSIX username %q", ErrInvalidSpec, s.Username)
	}

	if err := policy.CheckUserAllowed(s.Username, s.UID); err != nil {
		return err
	}

	if s.Operation == AccountOpQuarantineSSHKey || s.SSHKeyFingerprint != "" {
		if _, _, err := ParseSSHKeySHA256Fingerprint(s.SSHKeyFingerprint); err != nil {
			return err
		}
	}

	if s.AuthorizedKeysPath != "" {
		cleaned := filepath.Clean(s.AuthorizedKeysPath)
		if s.AuthorizedKeysPath != cleaned || !filepath.IsAbs(cleaned) || !safeAbsPathRe.MatchString(cleaned) {
			return fmt.Errorf("%w: invalid authorized_keys_path %q", ErrInvalidSpec, s.AuthorizedKeysPath)
		}
		switch cleaned {
		case "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/group", "/root/.ssh/authorized_keys":
			return fmt.Errorf("%w: %w: forbidden critical system path %q", ErrSafetyGuardBlocked, ErrProtectedUser, cleaned)
		}
	}

	return nil
}

func (s AccountQuarantineSpec) ArgvPreview() [][]string {
	if s.Operation == AccountOpQuarantineSSHKey {
		canonFP, _, _ := ParseSSHKeySHA256Fingerprint(s.SSHKeyFingerprint)
		return [][]string{
			{"kyuu-internal:quarantine-authorized-key", s.EffectiveAuthorizedKeysPath(), canonFP},
		}
	}
	return [][]string{
		{BinUsermod, "-L", s.Username},
		{BinPkill, "-KILL", "-u", s.Username},
	}
}

func (s AccountQuarantineSpec) RollbackArgvPreview() [][]string {
	if s.Operation == AccountOpQuarantineSSHKey {
		canonFP, _, _ := ParseSSHKeySHA256Fingerprint(s.SSHKeyFingerprint)
		return [][]string{
			{"kyuu-internal:restore-authorized-key", s.EffectiveAuthorizedKeysPath(), canonFP},
		}
	}
	return [][]string{
		{BinUsermod, "-U", s.Username},
	}
}

// BundleMeta carries incident provenance headers embedded into generated emergency scripts.
type BundleMeta struct {
	IncidentID         string    `json:"incident_id"`
	TargetID           string    `json:"target_id,omitempty"`
	Mode               Mode      `json:"mode"`
	ForensicBundleID   string    `json:"forensic_bundle_id,omitempty"`
	ForensicMerkleRoot string    `json:"forensic_merkle_root,omitempty"`
	GeneratedAt        time.Time `json:"generated_at"`
}

// EmergencyBundle holds deterministic contain.sh and rollback.sh script contents, hashes, and 0700 file paths.
type EmergencyBundle struct {
	BundleID             string `json:"bundle_id"`
	IncidentID           string `json:"incident_id"`
	Dir                  string `json:"dir,omitempty"`
	ContainScriptPath    string `json:"contain_script_path,omitempty"`
	RollbackScriptPath   string `json:"rollback_script_path,omitempty"`
	ContainScript        string `json:"contain_script"`
	RollbackScript       string `json:"rollback_script"`
	ContainScriptSHA256  string `json:"contain_script_sha256"`
	RollbackScriptSHA256 string `json:"rollback_script_sha256"`
	ActionCount          int    `json:"action_count"`
}

// RenderEmergencyBundle strictly validates every ActionSpec against policy and generates deterministic
// POSIX contain.sh and rollback.sh scripts. When outDir is non-empty, scripts are written with 0700 permissions.
func RenderEmergencyBundle(outDir string, policy Policy, specs []ActionSpec, meta BundleMeta) (*EmergencyBundle, error) {
	for i, spec := range specs {
		if spec == nil {
			return nil, fmt.Errorf("%w: nil action spec at index %d", ErrInvalidSpec, i)
		}
		if err := spec.Validate(policy); err != nil {
			return nil, fmt.Errorf("containment: cannot render unsafe spec at index %d: %w", i, err)
		}
	}

	incidentID := sanitizeHeaderLabel(meta.IncidentID, "inc_emergency")
	targetID := sanitizeHeaderLabel(meta.TargetID, "local")
	mode := meta.Mode
	if mode == "" {
		mode = policy.EffectiveMode()
	}
	forensicBundle := sanitizeHeaderLabel(meta.ForensicBundleID, "none")
	forensicMerkle := sanitizeHeaderLabel(meta.ForensicMerkleRoot, "none")

	var containBuf strings.Builder
	var rollbackBuf strings.Builder

	writeHeader := func(b *strings.Builder, scriptRole string) {
		b.WriteString("#!/bin/sh\n")
		b.WriteString("set -eu\n")
		fmt.Fprintf(b, "# KYUU Emergency Containment %s Script\n", scriptRole)
		fmt.Fprintf(b, "# Incident-ID: %s\n", incidentID)
		fmt.Fprintf(b, "# Target-ID: %s\n", targetID)
		fmt.Fprintf(b, "# Policy-Mode: %s\n", string(mode))
		fmt.Fprintf(b, "# Forensic-Bundle-ID: %s\n", forensicBundle)
		fmt.Fprintf(b, "# Forensic-Merkle-Root: %s\n", forensicMerkle)
		fmt.Fprintf(b, "# Approved-Actions: %d\n\n", len(specs))
	}

	writeHeader(&containBuf, "STOP-BLEEDING (contain.sh)")
	writeHeader(&rollbackBuf, "ROLLBACK (rollback.sh)")

	if len(specs) == 0 {
		containBuf.WriteString("# No approved containment actions to execute.\nexit 0\n")
		rollbackBuf.WriteString("# No containment actions to roll back.\nexit 0\n")
	} else {
		for idx, spec := range specs {
			fmt.Fprintf(&containBuf, "# [%d] %s\n", idx+1, sanitizeComment(spec.Summary()))
			renderSpecContainCommands(&containBuf, spec)
			containBuf.WriteString("\n")
		}
		// Rollback executes in reverse LIFO order.
		for idx := len(specs) - 1; idx >= 0; idx-- {
			spec := specs[idx]
			fmt.Fprintf(&rollbackBuf, "# [rollback %d] %s\n", idx+1, sanitizeComment(spec.Summary()))
			renderSpecRollbackCommands(&rollbackBuf, spec)
			rollbackBuf.WriteString("\n")
		}
	}

	containText := containBuf.String()
	rollbackText := rollbackBuf.String()
	containSum := sha256.Sum256([]byte(containText))
	rollbackSum := sha256.Sum256([]byte(rollbackText))
	containHash := hex.EncodeToString(containSum[:])
	rollbackHash := hex.EncodeToString(rollbackSum[:])

	bundleSeed := incidentID + ":" + containHash + ":" + rollbackHash
	bundleSum := sha256.Sum256([]byte(bundleSeed))
	bundleID := "cbundle_" + hex.EncodeToString(bundleSum[:8])

	bundle := &EmergencyBundle{
		BundleID:             bundleID,
		IncidentID:           incidentID,
		ContainScript:        containText,
		RollbackScript:       rollbackText,
		ContainScriptSHA256:  containHash,
		RollbackScriptSHA256: rollbackHash,
		ActionCount:          len(specs),
	}

	if trimmedDir := strings.TrimSpace(outDir); trimmedDir != "" {
		if err := os.MkdirAll(trimmedDir, 0o700); err != nil {
			return nil, fmt.Errorf("containment: create bundle dir: %w", err)
		}
		if err := os.Chmod(trimmedDir, 0o700); err != nil {
			return nil, fmt.Errorf("containment: chmod bundle dir: %w", err)
		}

		containPath := filepath.Join(trimmedDir, "contain.sh")
		rollbackPath := filepath.Join(trimmedDir, "rollback.sh")

		if err := writeExecutable0700(containPath, []byte(containText)); err != nil {
			return nil, err
		}
		if err := writeExecutable0700(rollbackPath, []byte(rollbackText)); err != nil {
			return nil, err
		}

		bundle.Dir = trimmedDir
		bundle.ContainScriptPath = containPath
		bundle.RollbackScriptPath = rollbackPath
	}

	return bundle, nil
}

func renderSpecContainCommands(b *strings.Builder, spec ActionSpec) {
	if acct, ok := spec.(AccountQuarantineSpec); ok && acct.Operation == AccountOpQuarantineSSHKey {
		canonFP, rawDigest, _ := ParseSSHKeySHA256Fingerprint(acct.SSHKeyFingerprint)
		authPath := acct.EffectiveAuthorizedKeysPath()
		bakPath := authPath + ".kyuu-quarantine-" + hex.EncodeToString(rawDigest[:8])
		tmpPath := authPath + ".kyuu-tmp-" + hex.EncodeToString(rawDigest[:8])

		fmt.Fprintf(b, "if [ -f %s ]; then\n", posixQuote(authPath))
		fmt.Fprintf(b, "  /bin/cp -p %s %s\n", posixQuote(authPath), posixQuote(bakPath))
		fmt.Fprintf(b, "  : > %s\n", posixQuote(tmpPath))
		fmt.Fprintf(b, "  /bin/chmod 0600 %s\n", posixQuote(tmpPath))
		fmt.Fprintf(b, "  while IFS= read -r line || [ -n \"$line\" ]; do\n")
		fmt.Fprintf(b, "    fp=$(printf '%%s\\n' \"$line\" | %s -lf - 2>/dev/null | /usr/bin/awk '{print $2}' || true)\n", posixQuote(BinSSHKeygen))
		fmt.Fprintf(b, "    if [ \"$fp\" = %s ]; then\n", posixQuote(canonFP))
		fmt.Fprintf(b, "      printf '# KYUU_QUARANTINED:%s %%s\\n' \"$line\" >> %s\n", canonFP, posixQuote(tmpPath))
		fmt.Fprintf(b, "    else\n")
		fmt.Fprintf(b, "      printf '%%s\\n' \"$line\" >> %s\n", posixQuote(tmpPath))
		fmt.Fprintf(b, "    fi\n")
		fmt.Fprintf(b, "  done < %s\n", posixQuote(authPath))
		fmt.Fprintf(b, "  /bin/mv -f %s %s\n", posixQuote(tmpPath), posixQuote(authPath))
		b.WriteString("fi\n")
		return
	}

	for _, argv := range spec.ArgvPreview() {
		if acct, ok := spec.(AccountQuarantineSpec); ok && acct.Operation == AccountOpLockSession && len(argv) > 0 && argv[0] == BinPkill {
			// pkill exits 1 if the locked user has zero active processes; tolerate no-match cleanly.
			b.WriteString(joinQuotedArgv(argv) + " || true\n")
			continue
		}
		b.WriteString(joinQuotedArgv(argv) + "\n")
	}
}

func renderSpecRollbackCommands(b *strings.Builder, spec ActionSpec) {
	if acct, ok := spec.(AccountQuarantineSpec); ok && acct.Operation == AccountOpQuarantineSSHKey {
		_, rawDigest, _ := ParseSSHKeySHA256Fingerprint(acct.SSHKeyFingerprint)
		authPath := acct.EffectiveAuthorizedKeysPath()
		bakPath := authPath + ".kyuu-quarantine-" + hex.EncodeToString(rawDigest[:8])
		fmt.Fprintf(b, "if [ -f %s ]; then\n", posixQuote(bakPath))
		fmt.Fprintf(b, "  /bin/mv -f %s %s\n", posixQuote(bakPath), posixQuote(authPath))
		b.WriteString("fi\n")
		return
	}

	for _, argv := range spec.RollbackArgvPreview() {
		b.WriteString(joinQuotedArgv(argv) + "\n")
	}
}

func writeExecutable0700(path string, content []byte) error {
	if err := os.WriteFile(path, content, 0o700); err != nil {
		return fmt.Errorf("containment: write %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("containment: chmod 0700 %s: %w", path, err)
	}
	return nil
}

func joinQuotedArgv(argv []string) string {
	quoted := make([]string, len(argv))
	for i, arg := range argv {
		quoted[i] = posixQuote(arg)
	}
	return strings.Join(quoted, " ")
}

// posixQuote wraps s in strict POSIX single quotes, escaping any literal single quote as '\”.
func posixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeHeaderLabel(raw, fallback string) string {
	cleaned := safeBundleIDRe.ReplaceAllString(strings.TrimSpace(raw), "_")
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > 128 {
		return cleaned[:128]
	}
	return cleaned
}

func sanitizeComment(raw string) string {
	s := core.SanitizeUntrustedText(strings.TrimSpace(raw), 160)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
