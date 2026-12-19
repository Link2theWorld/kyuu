package containment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
)

// DriverReceipt captures execution metadata needed for audit logging and deterministic rollback.
type DriverReceipt struct {
	Driver      string            `json:"driver"`
	Target      string            `json:"target"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	ExecutedCmd [][]string        `json:"executed_cmd,omitempty"`
}

// FirewallDriver blocks and unblocks attacker/C2 host IP addresses.
type FirewallDriver interface {
	Name() string
	BlockIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error)
	UnblockIP(ctx context.Context, spec BlockIPSpec, receipt DriverReceipt) error
}

// ContainerDriver pauses or network-isolates compromised containers and restores them on rollback.
type ContainerDriver interface {
	Name() string
	ContainContainer(ctx context.Context, spec ContainerActionSpec) (DriverReceipt, error)
	RestoreContainer(ctx context.Context, spec ContainerActionSpec, receipt DriverReceipt) error
}

// AccountDriver locks compromised POSIX user sessions or quarantines rogue SSH keys by SHA-256 fingerprint.
type AccountDriver interface {
	Name() string
	QuarantineAccount(ctx context.Context, spec AccountQuarantineSpec) (DriverReceipt, error)
	RestoreAccount(ctx context.Context, spec AccountQuarantineSpec, receipt DriverReceipt) error
}

// EdgeMitigationDriver provides a pluggable adapter hook for Cloudflare edge challenge/block integration.
type EdgeMitigationDriver interface {
	Name() string
	MitigateIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error)
	RevokeIP(ctx context.Context, spec BlockIPSpec, receipt DriverReceipt) error
}

// CommandRunner executes an explicit binary path with a discrete argv slice (NEVER a shell command string).
type CommandRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

// StdinCommandRunner extends CommandRunner for atomic ruleset tools (nft -f -, iptables-restore, pfctl -f -).
type StdinCommandRunner interface {
	CommandRunner
	RunWithStdin(ctx context.Context, stdin []byte, binary string, args ...string) ([]byte, error)
}

var defaultAllowedBinaries = map[string]bool{
	BinIPTables:               true,
	BinIP6Tables:              true,
	BinNFT:                    true,
	"/sbin/nft":               true,
	"/usr/sbin/iptables":      true,
	"/usr/sbin/ip6tables":     true,
	"/sbin/iptables-save":     true,
	"/sbin/iptables-restore":  true,
	"/usr/sbin/iptables-save": true,
	"/usr/sbin/iptables-restore": true,
	"/sbin/ip6tables-save":       true,
	"/sbin/ip6tables-restore":    true,
	"/usr/sbin/ip6tables-save":   true,
	"/usr/sbin/ip6tables-restore": true,
	"/sbin/pfctl":             true,
	BinDocker:                 true,
	BinUsermod:                true,
	BinPkill:                  true,
	BinSSHKeygen:              true,
}

var forbiddenShellBinaries = map[string]bool{
	"sh":            true,
	"bash":          true,
	"zsh":           true,
	"dash":          true,
	"ksh":           true,
	"csh":           true,
	"env":           true,
	"/bin/sh":       true,
	"/bin/bash":     true,
	"/bin/zsh":      true,
	"/bin/dash":     true,
	"/usr/bin/sh":   true,
	"/usr/bin/bash": true,
	"/usr/bin/zsh":  true,
	"/usr/bin/env":  true,
}

// ExecCommandRunner executes strictly allowlisted absolute binary paths via os/exec.CommandContext without any shell.
type ExecCommandRunner struct {
	AllowedBinaries map[string]bool
}

// NewExecCommandRunner returns an ExecCommandRunner locked to KYUU's containment binary allowlist.
func NewExecCommandRunner() *ExecCommandRunner {
	copied := make(map[string]bool, len(defaultAllowedBinaries))
	for k, v := range defaultAllowedBinaries {
		copied[k] = v
	}
	return &ExecCommandRunner{AllowedBinaries: copied}
}

// ValidateArgv verifies that binary is an allowlisted absolute executable path and never invokes a shell interpreter.
func ValidateArgv(allowed map[string]bool, binary string, args ...string) error {
	cleanBin := strings.TrimSpace(binary)
	if cleanBin == "" || cleanBin != binary {
		return fmt.Errorf("%w: invalid binary path %q", ErrInvalidSpec, binary)
	}
	base := filepath.Base(cleanBin)
	if forbiddenShellBinaries[cleanBin] || forbiddenShellBinaries[base] {
		return fmt.Errorf("%w: shell interpreter execution (%q) is strictly prohibited", ErrSafetyGuardBlocked, binary)
	}
	if !filepath.IsAbs(cleanBin) || filepath.Clean(cleanBin) != cleanBin {
		return fmt.Errorf("%w: binary path %q must be clean and absolute", ErrInvalidSpec, binary)
	}
	allowMap := allowed
	if len(allowMap) == 0 {
		allowMap = defaultAllowedBinaries
	}
	if !allowMap[cleanBin] {
		return fmt.Errorf("%w: binary %q is not in containment binary allowlist", ErrSafetyGuardBlocked, cleanBin)
	}
	for i, arg := range args {
		if strings.ContainsRune(arg, 0) {
			return fmt.Errorf("%w: NUL byte in argv[%d]", ErrInvalidSpec, i)
		}
	}
	return nil
}

func (r *ExecCommandRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	return r.RunWithStdin(ctx, nil, binary, args...)
}

func (r *ExecCommandRunner) RunWithStdin(ctx context.Context, stdin []byte, binary string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var allowed map[string]bool
	if r != nil {
		allowed = r.AllowedBinaries
	}
	if err := ValidateArgv(allowed, binary, args...); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// RecordedCommand captures a single argv invocation made against RecordingCommandRunner.
type RecordedCommand struct {
	Binary string   `json:"binary"`
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin,omitempty"`
}

// RecordingCommandRunner records argv executions in memory after verifying ValidateArgv, enabling deterministic unit tests.
type RecordingCommandRunner struct {
	mu              sync.Mutex
	AllowedBinaries map[string]bool
	Stub            func(ctx context.Context, binary string, args ...string) ([]byte, error)
	StdinStub       func(ctx context.Context, stdin []byte, binary string, args ...string) ([]byte, error)
	commands        []RecordedCommand
}

// NewRecordingCommandRunner creates a RecordingCommandRunner locked to defaultAllowedBinaries.
func NewRecordingCommandRunner() *RecordingCommandRunner {
	copied := make(map[string]bool, len(defaultAllowedBinaries))
	for k, v := range defaultAllowedBinaries {
		copied[k] = v
	}
	return &RecordingCommandRunner{AllowedBinaries: copied}
}

func (r *RecordingCommandRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	return r.RunWithStdin(ctx, nil, binary, args...)
}

func (r *RecordingCommandRunner) RunWithStdin(ctx context.Context, stdin []byte, binary string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateArgv(r.AllowedBinaries, binary, args...); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.commands = append(r.commands, RecordedCommand{
		Binary: binary,
		Args:   append([]string(nil), args...),
		Stdin:  string(stdin),
	})
	stdinStub := r.StdinStub
	stub := r.Stub
	r.mu.Unlock()
	if stdinStub != nil {
		return stdinStub(ctx, stdin, binary, args...)
	}
	if stub != nil {
		return stub(ctx, binary, args...)
	}
	return nil, nil
}

// Commands returns a defensive copy of all recorded argv invocations.
func (r *RecordingCommandRunner) Commands() []RecordedCommand {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RecordedCommand, len(r.commands))
	for i, c := range r.commands {
		out[i] = RecordedCommand{
			Binary: c.Binary,
			Args:   append([]string(nil), c.Args...),
			Stdin:  c.Stdin,
		}
	}
	return out
}

// LocalFirewallDriver executes host iptables/ip6tables rules using explicit argv slices without shell interpolation.
type LocalFirewallDriver struct {
	policy Policy
	runner CommandRunner
}

// NewLocalFirewallDriver constructs a safe argv-only local firewall driver.
func NewLocalFirewallDriver(policy Policy, runner CommandRunner) *LocalFirewallDriver {
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	return &LocalFirewallDriver{policy: policy, runner: runner}
}

func (d *LocalFirewallDriver) Name() string { return "local_iptables_argv" }

func (d *LocalFirewallDriver) BlockIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if err := spec.Validate(d.policy); err != nil {
		return DriverReceipt{}, err
	}
	cmds := spec.ArgvPreview()
	for _, argv := range cmds {
		if out, err := d.runner.Run(ctx, argv[0], argv[1:]...); err != nil {
			return DriverReceipt{}, fmt.Errorf("containment: firewall block %s failed: %w (%s)", spec.CanonicalIP(), err, strings.TrimSpace(string(out)))
		}
	}
	return DriverReceipt{
		Driver:      d.Name(),
		Target:      spec.CanonicalIP(),
		Metadata:    map[string]string{"direction": spec.EffectiveDirection()},
		ExecutedCmd: cmds,
	}, nil
}

func (d *LocalFirewallDriver) UnblockIP(ctx context.Context, spec BlockIPSpec, _ DriverReceipt) error {
	if err := spec.Validate(d.policy); err != nil {
		return err
	}
	for _, argv := range spec.RollbackArgvPreview() {
		if out, err := d.runner.Run(ctx, argv[0], argv[1:]...); err != nil {
			return fmt.Errorf("containment: firewall unblock %s failed: %w (%s)", spec.CanonicalIP(), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// LocalContainerDriver pauses or network-isolates Docker containers via explicit /usr/bin/docker argv calls.
type LocalContainerDriver struct {
	policy Policy
	runner CommandRunner
}

// NewLocalContainerDriver constructs a safe argv-only Docker container containment driver.
func NewLocalContainerDriver(policy Policy, runner CommandRunner) *LocalContainerDriver {
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	return &LocalContainerDriver{policy: policy, runner: runner}
}

func (d *LocalContainerDriver) Name() string { return "local_docker_argv" }

func (d *LocalContainerDriver) ContainContainer(ctx context.Context, spec ContainerActionSpec) (DriverReceipt, error) {
	if err := spec.Validate(d.policy); err != nil {
		return DriverReceipt{}, err
	}
	cmds := spec.ArgvPreview()
	for _, argv := range cmds {
		if out, err := d.runner.Run(ctx, argv[0], argv[1:]...); err != nil {
			return DriverReceipt{}, fmt.Errorf("containment: docker %s %s failed: %w (%s)", spec.Operation, spec.ContainerID, err, strings.TrimSpace(string(out)))
		}
	}
	return DriverReceipt{
		Driver: d.Name(),
		Target: spec.ContainerID,
		Metadata: map[string]string{
			"operation": spec.Operation,
			"networks":  strings.Join(spec.EffectiveNetworks(), ","),
		},
		ExecutedCmd: cmds,
	}, nil
}

func (d *LocalContainerDriver) RestoreContainer(ctx context.Context, spec ContainerActionSpec, _ DriverReceipt) error {
	if err := spec.Validate(d.policy); err != nil {
		return err
	}
	for _, argv := range spec.RollbackArgvPreview() {
		if out, err := d.runner.Run(ctx, argv[0], argv[1:]...); err != nil {
			return fmt.Errorf("containment: docker restore %s failed: %w (%s)", spec.ContainerID, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// LocalAccountDriver locks compromised POSIX user accounts via argv and quarantines SSH keys in pure Go without shell invocation.
type LocalAccountDriver struct {
	policy Policy
	runner CommandRunner
}

// NewLocalAccountDriver constructs a safe local account quarantine driver.
func NewLocalAccountDriver(policy Policy, runner CommandRunner) *LocalAccountDriver {
	if runner == nil {
		runner = NewExecCommandRunner()
	}
	return &LocalAccountDriver{policy: policy, runner: runner}
}

func (d *LocalAccountDriver) Name() string { return "local_posix_account" }

func (d *LocalAccountDriver) QuarantineAccount(ctx context.Context, spec AccountQuarantineSpec) (DriverReceipt, error) {
	if err := spec.Validate(d.policy); err != nil {
		return DriverReceipt{}, err
	}
	if spec.Operation == AccountOpQuarantineSSHKey {
		canonFP, matchedCount, err := quarantineAuthorizedKeyFile(spec.EffectiveAuthorizedKeysPath(), spec.SSHKeyFingerprint)
		if err != nil {
			return DriverReceipt{}, err
		}
		return DriverReceipt{
			Driver: d.Name(),
			Target: spec.TargetKey(),
			Metadata: map[string]string{
				"operation":            AccountOpQuarantineSSHKey,
				"authorized_keys_path": spec.EffectiveAuthorizedKeysPath(),
				"ssh_key_fingerprint":  canonFP,
				"matched_keys":         fmt.Sprintf("%d", matchedCount),
			},
			ExecutedCmd: spec.ArgvPreview(),
		}, nil
	}

	if out, err := d.runner.Run(ctx, BinUsermod, "-L", spec.Username); err != nil {
		return DriverReceipt{}, fmt.Errorf("containment: usermod -L %s failed: %w (%s)", spec.Username, err, strings.TrimSpace(string(out)))
	}
	if out, err := d.runner.Run(ctx, BinPkill, "-KILL", "-u", spec.Username); err != nil && !isPkillNoMatch(err) {
		return DriverReceipt{}, fmt.Errorf("containment: pkill -u %s failed: %w (%s)", spec.Username, err, strings.TrimSpace(string(out)))
	}

	return DriverReceipt{
		Driver:      d.Name(),
		Target:      spec.Username,
		Metadata:    map[string]string{"operation": AccountOpLockSession},
		ExecutedCmd: spec.ArgvPreview(),
	}, nil
}

func (d *LocalAccountDriver) RestoreAccount(ctx context.Context, spec AccountQuarantineSpec, _ DriverReceipt) error {
	if err := spec.Validate(d.policy); err != nil {
		return err
	}
	if spec.Operation == AccountOpQuarantineSSHKey {
		return restoreAuthorizedKeyFile(spec.EffectiveAuthorizedKeysPath(), spec.SSHKeyFingerprint)
	}
	if out, err := d.runner.Run(ctx, BinUsermod, "-U", spec.Username); err != nil {
		return fmt.Errorf("containment: usermod -U %s failed: %w (%s)", spec.Username, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func isPkillNoMatch(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 1
}

// quarantineAuthorizedKeyFile parses an OpenSSH authorized_keys file in pure Go (no shell/sed)
// and comments out every key entry whose base64 public key blob hashes to the target SHA-256 fingerprint.
func quarantineAuthorizedKeyFile(path, rawFingerprint string) (string, int, error) {
	canonFP, targetDigest, err := ParseSSHKeySHA256Fingerprint(rawFingerprint)
	if err != nil {
		return "", 0, err
	}
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return "", 0, fmt.Errorf("containment: read authorized_keys %s: %w", path, err)
	}
	info, err := os.Stat(path)
	mode := os.FileMode(0o600)
	if err == nil {
		mode = info.Mode().Perm()
	}

	marker := "# KYUU_QUARANTINED:" + canonFP + " "
	lines := strings.Split(string(rawBytes), "\n")
	matched := 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if authorizedKeyMatchesDigest(trimmed, targetDigest) {
			lines[i] = marker + line
			matched++
		}
	}
	if matched == 0 {
		return "", 0, fmt.Errorf("containment: SSH key %s not found in %s", canonFP, path)
	}

	if err := atomicWriteFile(path, []byte(strings.Join(lines, "\n")), mode); err != nil {
		return "", 0, err
	}
	return canonFP, matched, nil
}

func restoreAuthorizedKeyFile(path, rawFingerprint string) error {
	canonFP, _, err := ParseSSHKeySHA256Fingerprint(rawFingerprint)
	if err != nil {
		return err
	}
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("containment: read authorized_keys %s: %w", path, err)
	}
	info, err := os.Stat(path)
	mode := os.FileMode(0o600)
	if err == nil {
		mode = info.Mode().Perm()
	}

	marker := "# KYUU_QUARANTINED:" + canonFP + " "
	lines := strings.Split(string(rawBytes), "\n")
	restored := 0
	for i, line := range lines {
		if strings.HasPrefix(line, marker) {
			lines[i] = strings.TrimPrefix(line, marker)
			restored++
		}
	}
	if restored == 0 {
		return fmt.Errorf("containment: quarantined SSH key %s not found in %s", canonFP, path)
	}
	return atomicWriteFile(path, []byte(strings.Join(lines, "\n")), mode)
}

func authorizedKeyMatchesDigest(line string, wantDigest [32]byte) bool {
	fields := strings.Fields(line)
	for i := 0; i < len(fields)-1; i++ {
		if isKnownSSHKeyType(fields[i]) {
			blob, err := base64.StdEncoding.DecodeString(fields[i+1])
			if err != nil {
				continue
			}
			if sha256.Sum256(blob) == wantDigest {
				return true
			}
		}
	}
	return false
}

func isKnownSSHKeyType(tok string) bool {
	switch tok {
	case "ssh-ed25519",
		"ssh-rsa",
		"ssh-dss",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com":
		return true
	default:
		return strings.HasPrefix(tok, "ssh-") || strings.HasPrefix(tok, "ecdsa-sha2-")
	}
}

func atomicWriteFile(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kyuu-authkeys-*")
	if err != nil {
		return fmt.Errorf("containment: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// CloudflareEdgeAdapter bridges containment IP blocks with internal/cloudflare's WAFApprovalGate.
// By default it creates a pending human-review WAFMitigationRequest (managed_challenge), respecting KYUU Red Line 3,
// or executes immediately only when an authorized ApprovalResolver supplies a valid cloudflare.HumanApproval.
type CloudflareEdgeAdapter struct {
	Policy           Policy
	Gate             *cloudflare.WAFApprovalGate
	ApprovalResolver func(req cloudflare.WAFMitigationRequest) (cloudflare.HumanApproval, bool)
	RevokeHook       func(ctx context.Context, ip string, ruleID string) error
	// PolicyApprover, when set and ApprovalResolver is nil, approves every request under this approver ID
	// (which must be in the gate's AllowedApprovers). Enforcement sets it after its classifier or a human
	// approved the action, so the gate ledger records the policy approval before the API call.
	PolicyApprover string
	// OnApplied receives each applied rule, e.g. to persist it for expiry by `kyuu serve`.
	OnApplied func(rule cloudflare.WAFAppliedRule)
}

func (a *CloudflareEdgeAdapter) Name() string { return "cloudflare_waf_edge" }

func (a *CloudflareEdgeAdapter) MitigateIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if err := spec.Validate(a.Policy); err != nil {
		return DriverReceipt{}, err
	}
	if a.Gate == nil || !a.Gate.Enabled() {
		return DriverReceipt{}, cloudflare.ErrWAFActionDisabled
	}
	now := time.Now().UTC()
	req, err := a.Gate.CreateRequest(cloudflare.WAFMitigationRequest{
		SourceIP:    spec.CanonicalIP(),
		Action:      spec.EffectiveCloudflareAction(),
		Reason:      spec.Reason,
		RequestedBy: "kyuu-containment",
		RequestedAt: now,
		ExpiresAt:   now.Add(spec.TTL),
	})
	if err != nil {
		return DriverReceipt{}, err
	}

	meta := map[string]string{
		"request_id": req.RequestID,
		"action":     string(req.Action),
		"status":     "queued_for_approval",
	}

	approval, approved := cloudflare.HumanApproval{}, false
	if a.ApprovalResolver != nil {
		approval, approved = a.ApprovalResolver(req)
	} else if id := strings.TrimSpace(a.PolicyApprover); id != "" {
		approval, approved = cloudflare.HumanApproval{
			RequestID:  req.RequestID,
			ApproverID: id,
			ApprovedAt: now,
			Channel:    "policy",
			Note:       spec.Reason,
		}, true
	}
	if approved {
		applied, err := a.Gate.ApproveAndExecute(ctx, req, approval)
		if err != nil {
			return DriverReceipt{}, err
		}
		meta["status"] = "applied"
		meta["zone_id"] = applied.ZoneID
		meta["ruleset_id"] = applied.RulesetID
		meta["rule_id"] = applied.RuleID
		if applied.ListID != "" {
			meta["list_id"] = applied.ListID
			meta["list_account_id"] = applied.ListAccountID
		}
		if a.OnApplied != nil {
			a.OnApplied(applied)
		}
	}

	return DriverReceipt{
		Driver:   a.Name(),
		Target:   spec.CanonicalIP(),
		Metadata: meta,
	}, nil
}

func (a *CloudflareEdgeAdapter) RevokeIP(ctx context.Context, spec BlockIPSpec, receipt DriverReceipt) error {
	if a.RevokeHook != nil {
		return a.RevokeHook(ctx, spec.CanonicalIP(), receipt.Metadata["rule_id"])
	}
	if a.Gate != nil && a.Gate.Enabled() && receipt.Metadata["rule_id"] != "" && (receipt.Metadata["ruleset_id"] != "" || receipt.Metadata["list_id"] != "") {
		return a.Gate.Revoke(ctx, cloudflare.WAFAppliedRule{
			RequestID:     receipt.Metadata["request_id"],
			ZoneID:        receipt.Metadata["zone_id"],
			RulesetID:     receipt.Metadata["ruleset_id"],
			RuleID:        receipt.Metadata["rule_id"],
			SourceIP:      spec.CanonicalIP(),
			Action:        cloudflare.WAFAction(receipt.Metadata["action"]),
			ListID:        receipt.Metadata["list_id"],
			ListAccountID: receipt.Metadata["list_account_id"],
		}, firstNonEmpty(a.PolicyApprover, "kyuu-containment"))
	}
	if a.Gate != nil && a.Gate.Enabled() {
		// Force expiry check at current time if rule has expired; custom revocation hook handles immediate manual delete.
		_, err := a.Gate.RevokeExpired(ctx, time.Now().UTC())
		return err
	}
	return nil
}

// RecordedDriverEvent captures an ordered operation across in-memory mock drivers.
type RecordedDriverEvent struct {
	Driver    string    `json:"driver"`
	Operation string    `json:"operation"`
	Target    string    `json:"target"`
	At        time.Time `json:"at"`
}

// MemoryDrivers bundles thread-safe in-memory recording drivers for Firewall, Container, Account, and Edge containment.
type MemoryDrivers struct {
	mu                 sync.Mutex
	Observer           func(op string, target string)
	FirewallErr        error
	ContainerErr       error
	AccountErr         error
	EdgeErr            error
	blockedIPs         map[string]BlockIPSpec
	pausedContainers   map[string]ContainerActionSpec
	isolatedContainers map[string]ContainerActionSpec
	lockedUsers        map[string]AccountQuarantineSpec
	quarantinedKeys    map[string]AccountQuarantineSpec
	edgeIPs            map[string]BlockIPSpec
	events             []RecordedDriverEvent
}

// NewMemoryDrivers constructs an in-memory recording driver suite ready for deterministic testing or simulation.
func NewMemoryDrivers(observer func(op string, target string)) *MemoryDrivers {
	return &MemoryDrivers{
		Observer:           observer,
		blockedIPs:         make(map[string]BlockIPSpec),
		pausedContainers:   make(map[string]ContainerActionSpec),
		isolatedContainers: make(map[string]ContainerActionSpec),
		lockedUsers:        make(map[string]AccountQuarantineSpec),
		quarantinedKeys:    make(map[string]AccountQuarantineSpec),
		edgeIPs:            make(map[string]BlockIPSpec),
	}
}

// Drivers returns the Engine-compatible Drivers struct backed by m.
func (m *MemoryDrivers) Drivers() Drivers {
	return Drivers{
		Firewall:  &memoryFirewallDriver{m: m},
		Container: &memoryContainerDriver{m: m},
		Account:   &memoryAccountDriver{m: m},
		Edge:      &memoryEdgeDriver{m: m},
	}
}

func (m *MemoryDrivers) recordLocked(driver, op, target string) {
	m.events = append(m.events, RecordedDriverEvent{
		Driver:    driver,
		Operation: op,
		Target:    target,
		At:        time.Now().UTC(),
	})
	if m.Observer != nil {
		m.Observer(driver+"."+op, target)
	}
}

// Events returns a chronological copy of all driver operations executed on m.
func (m *MemoryDrivers) Events() []RecordedDriverEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]RecordedDriverEvent(nil), m.events...)
}

// IsIPBlocked reports whether ip is currently blocked in the in-memory firewall.
func (m *MemoryDrivers) IsIPBlocked(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.blockedIPs[ip]
	return ok
}

// IsContainerPaused reports whether containerID is currently paused.
func (m *MemoryDrivers) IsContainerPaused(containerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.pausedContainers[containerID]
	return ok
}

// IsContainerIsolated reports whether containerID is currently network-isolated.
func (m *MemoryDrivers) IsContainerIsolated(containerID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.isolatedContainers[containerID]
	return ok
}

// IsUserLocked reports whether username is currently session-locked.
func (m *MemoryDrivers) IsUserLocked(username string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.lockedUsers[username]
	return ok
}

// IsSSHKeyQuarantined reports whether username's SSH key (canonical fingerprint) is currently quarantined.
func (m *MemoryDrivers) IsSSHKeyQuarantined(username, fingerprint string) bool {
	canonFP, _, err := ParseSSHKeySHA256Fingerprint(fingerprint)
	if err != nil {
		canonFP = fingerprint
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.quarantinedKeys[username+":"+canonFP]
	return ok
}

// IsEdgeMitigated reports whether ip is currently mitigated at the simulated Cloudflare edge.
func (m *MemoryDrivers) IsEdgeMitigated(ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.edgeIPs[ip]
	return ok
}

type memoryFirewallDriver struct{ m *MemoryDrivers }

func (d *memoryFirewallDriver) Name() string { return "memory_firewall" }

func (d *memoryFirewallDriver) BlockIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if err := ctx.Err(); err != nil {
		return DriverReceipt{}, err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.FirewallErr != nil {
		return DriverReceipt{}, d.m.FirewallErr
	}
	ip := spec.CanonicalIP()
	d.m.blockedIPs[ip] = spec
	d.m.recordLocked(d.Name(), "block_ip", ip)
	return DriverReceipt{
		Driver:      d.Name(),
		Target:      ip,
		ExecutedCmd: spec.ArgvPreview(),
	}, nil
}

func (d *memoryFirewallDriver) UnblockIP(ctx context.Context, spec BlockIPSpec, _ DriverReceipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.FirewallErr != nil {
		return d.m.FirewallErr
	}
	ip := spec.CanonicalIP()
	delete(d.m.blockedIPs, ip)
	d.m.recordLocked(d.Name(), "unblock_ip", ip)
	return nil
}

type memoryContainerDriver struct{ m *MemoryDrivers }

func (d *memoryContainerDriver) Name() string { return "memory_container" }

func (d *memoryContainerDriver) ContainContainer(ctx context.Context, spec ContainerActionSpec) (DriverReceipt, error) {
	if err := ctx.Err(); err != nil {
		return DriverReceipt{}, err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.ContainerErr != nil {
		return DriverReceipt{}, d.m.ContainerErr
	}
	if spec.Operation == ContainerOpNetworkDisconnect {
		d.m.isolatedContainers[spec.ContainerID] = spec
		d.m.recordLocked(d.Name(), "network_disconnect", spec.ContainerID)
	} else {
		d.m.pausedContainers[spec.ContainerID] = spec
		d.m.recordLocked(d.Name(), "pause", spec.ContainerID)
	}
	return DriverReceipt{
		Driver:      d.Name(),
		Target:      spec.ContainerID,
		ExecutedCmd: spec.ArgvPreview(),
	}, nil
}

func (d *memoryContainerDriver) RestoreContainer(ctx context.Context, spec ContainerActionSpec, _ DriverReceipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.ContainerErr != nil {
		return d.m.ContainerErr
	}
	if spec.Operation == ContainerOpNetworkDisconnect {
		delete(d.m.isolatedContainers, spec.ContainerID)
		d.m.recordLocked(d.Name(), "network_connect", spec.ContainerID)
	} else {
		delete(d.m.pausedContainers, spec.ContainerID)
		d.m.recordLocked(d.Name(), "unpause", spec.ContainerID)
	}
	return nil
}

type memoryAccountDriver struct{ m *MemoryDrivers }

func (d *memoryAccountDriver) Name() string { return "memory_account" }

func (d *memoryAccountDriver) QuarantineAccount(ctx context.Context, spec AccountQuarantineSpec) (DriverReceipt, error) {
	if err := ctx.Err(); err != nil {
		return DriverReceipt{}, err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.AccountErr != nil {
		return DriverReceipt{}, d.m.AccountErr
	}
	key := spec.TargetKey()
	if spec.Operation == AccountOpQuarantineSSHKey {
		d.m.quarantinedKeys[key] = spec
		d.m.recordLocked(d.Name(), "quarantine_ssh_key", key)
	} else {
		d.m.lockedUsers[spec.Username] = spec
		d.m.recordLocked(d.Name(), "lock_session", spec.Username)
	}
	return DriverReceipt{
		Driver:      d.Name(),
		Target:      key,
		ExecutedCmd: spec.ArgvPreview(),
	}, nil
}

func (d *memoryAccountDriver) RestoreAccount(ctx context.Context, spec AccountQuarantineSpec, _ DriverReceipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.AccountErr != nil {
		return d.m.AccountErr
	}
	key := spec.TargetKey()
	if spec.Operation == AccountOpQuarantineSSHKey {
		delete(d.m.quarantinedKeys, key)
		d.m.recordLocked(d.Name(), "restore_ssh_key", key)
	} else {
		delete(d.m.lockedUsers, spec.Username)
		d.m.recordLocked(d.Name(), "unlock_session", spec.Username)
	}
	return nil
}

type memoryEdgeDriver struct{ m *MemoryDrivers }

func (d *memoryEdgeDriver) Name() string { return "memory_cloudflare_edge" }

func (d *memoryEdgeDriver) MitigateIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if err := ctx.Err(); err != nil {
		return DriverReceipt{}, err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.EdgeErr != nil {
		return DriverReceipt{}, d.m.EdgeErr
	}
	ip := spec.CanonicalIP()
	d.m.edgeIPs[ip] = spec
	d.m.recordLocked(d.Name(), "mitigate_ip", ip)
	return DriverReceipt{
		Driver:   d.Name(),
		Target:   ip,
		Metadata: map[string]string{"action": string(spec.EffectiveCloudflareAction())},
	}, nil
}

func (d *memoryEdgeDriver) RevokeIP(ctx context.Context, spec BlockIPSpec, _ DriverReceipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.EdgeErr != nil {
		return d.m.EdgeErr
	}
	ip := spec.CanonicalIP()
	delete(d.m.edgeIPs, ip)
	d.m.recordLocked(d.Name(), "revoke_ip", ip)
	return nil
}
