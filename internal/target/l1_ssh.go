package target

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// L1SSHCollectorID is the canonical collector identifier for agentless ephemeral SSH collection.
	L1SSHCollectorID = "target.l1_ssh"

	// AgentlessShellStreamCommand executes a streamed POSIX shell script strictly in memory from stdin
	// with zero temporary files written to the target filesystem.
	AgentlessShellStreamCommand = "sh -s"

	defaultSSHConnectTimeout = 12 * time.Second
	maxL1SSHOutputBytes      = 32 << 20 // 32 MiB stdout safety bound
)

var (
	// ErrSSHAuthRequired is returned when no private key (Vault, PEM, path) or ssh-agent is available.
	ErrSSHAuthRequired = errors.New("target: SSH authentication required (provide private key via Vault/PEM/path or SSH_AUTH_SOCK)")
	// ErrSSHHostKeyVerificationRequired is returned when neither KnownHostsPath, TrustedHostKeyFingerprint, nor HostKeyCallback is set.
	ErrSSHHostKeyVerificationRequired = errors.New("target: no known_hosts file or host key fingerprint given")
	// ErrSSHHostKeyMismatch is returned when the remote SSH host key does not match TrustedHostKeyFingerprint.
	ErrSSHHostKeyMismatch = errors.New("target: remote SSH host key fingerprint mismatch")
	// ErrSSHOutputLimitExceeded is returned when stdout or stderr exceeds the bounded collection safety budget.
	ErrSSHOutputLimitExceeded = errors.New("target: ssh output exceeded bounded safety budget")
)

// SSHExecRequest describes a single read-only command or stdin-streamed script execution over SSH.
type SSHExecRequest struct {
	TargetID string
	Host     string
	Port     int
	User     string
	Command  string
	Stdin    io.Reader
	// Platform is the configured target platform (core.Platform*). When WindowsCommand is set,
	// ForServer swaps in WindowsCommand and WindowsStdin for Windows targets, decided by
	// Platform or, when Platform is empty, by the SSH server identification string.
	Platform       string
	WindowsCommand string
	WindowsStdin   io.Reader
}

// SSHExecResult holds bounded stdout/stderr output from an SSH session.
type SSHExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// ServerVersion is the SSH server identification string.
	ServerVersion string
	// Windows reports that WindowsCommand ran instead of Command.
	Windows bool
}

// ForServer returns the request to run against a server that identified itself with
// serverVersion, and whether its Windows command was selected.
func (r SSHExecRequest) ForServer(serverVersion string) (SSHExecRequest, bool) {
	if strings.TrimSpace(r.WindowsCommand) == "" {
		return r, false
	}
	windows, err := core.UseWindowsCollector(r.Platform, serverVersion)
	if err != nil || !windows {
		return r, false
	}
	out := r
	out.Command = r.WindowsCommand
	out.Stdin = r.WindowsStdin
	return out, true
}

// SSHRunner abstracts SSH command/stdin-script execution so unit tests run 100% offline and deterministically.
type SSHRunner interface {
	Run(ctx context.Context, req SSHExecRequest) (SSHExecResult, error)
}

// SSHRunnerFunc adapts a function into an SSHRunner.
type SSHRunnerFunc func(ctx context.Context, req SSHExecRequest) (SSHExecResult, error)

func (f SSHRunnerFunc) Run(ctx context.Context, req SSHExecRequest) (SSHExecResult, error) {
	return f(ctx, req)
}

// ForensicCapture packages raw section-delimited forensic output streamed from an agentless SSH session.
type ForensicCapture struct {
	TargetID    string            `json:"target_id"`
	Host        string            `json:"host"`
	RawOutput   string            `json:"raw_output"`
	Sections    map[string]string `json:"sections"`
	CollectedAt time.Time         `json:"collected_at"`
}

// EphemeralSSHCollector performs agentless read-only fact & DFIR collection over SSH without writing
// any files or requiring pre-provisioned software on the target host.
type EphemeralSSHCollector struct {
	Vault                     *security.Vault
	PrivateKeyVaultRef        string
	PrivateKeyPath            string
	PrivateKeyPEM             []byte
	PrivateKeyPassphrase      []byte
	UseSSHAgent               bool
	SSHAgentSock              string
	KnownHostsPath            string
	TrustedHostKeyFingerprint string
	HostKeyCallback           ssh.HostKeyCallback
	DialContext               func(ctx context.Context, network, addr string) (net.Conn, error)
	ConnectTimeout            time.Duration
	Runner                    SSHRunner
	ReadOnlyScript            string
	ForensicScript            string
	PreferForcedCommand       bool
	ForceStdinStream          bool
	DockerClient              *collectors.DockerProxyCollector
	Now                       func() time.Time
}

// NewEphemeralSSHCollector constructs an EphemeralSSHCollector with safe defaults.
func NewEphemeralSSHCollector(vault *security.Vault) *EphemeralSSHCollector {
	return &EphemeralSSHCollector{
		Vault:          vault,
		UseSSHAgent:    true,
		ConnectTimeout: defaultSSHConnectTimeout,
		DockerClient:   collectors.NewDockerProxyCollector(nil),
		Now:            func() time.Time { return time.Now().UTC() },
	}
}

// ID returns the collector plugin identifier.
func (c *EphemeralSSHCollector) ID() string { return L1SSHCollectorID }

// ParseSnapshotOutput parses structured ===KYUU_META=== / ===KYUU_SECTION:...=== stdout into canonical core.Facts.
func ParseSnapshotOutput(collectorID string, target core.TargetConfig, raw string) ([]core.Fact, error) {
	return collectors.ParseCollectorOutput(collectorID, target, raw)
}

// CollectSpec runs read-only L1 ephemeral SSH collection on a resolved KindSSH Spec.
func (c *EphemeralSSHCollector) CollectSpec(ctx context.Context, spec Spec) ([]core.Fact, error) {
	if spec.Kind != KindSSH {
		return nil, fmt.Errorf("target: L1 ephemeral SSH collector requires KindSSH target, got %q", spec.Kind)
	}
	tc := spec.ToTargetConfig()
	if strings.TrimSpace(tc.PrivateKeyVaultRef) == "" && strings.TrimSpace(c.PrivateKeyVaultRef) != "" {
		tc.PrivateKeyVaultRef = strings.TrimSpace(c.PrivateKeyVaultRef)
	}
	if strings.TrimSpace(tc.KnownHostsPath) == "" && strings.TrimSpace(c.KnownHostsPath) != "" {
		tc.KnownHostsPath = strings.TrimSpace(c.KnownHostsPath)
	}
	return c.Collect(ctx, tc)
}

// Collect connects to target over SSH, uses forced-command output if immediately returned or streams
// the read-only POSIX collection script over stdin (`sh -s` in RAM, zero target disk writes),
// and parses the snapshot output into canonical core.Facts.
func (c *EphemeralSSHCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, user, err := resolveSSHEndpoint(target)
	if err != nil {
		return nil, err
	}

	rawOut, err := c.collectSnapshotOutput(ctx, target, host, port, user)
	if err != nil {
		return nil, err
	}

	facts, err := ParseSnapshotOutput(c.ID(), target, rawOut)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(target.DockerProxyURL) != "" {
		dc := c.DockerClient
		if dc == nil {
			dc = collectors.NewDockerProxyCollector(nil)
		}
		dFacts, dErr := dc.Collect(ctx, target)
		if dErr != nil {
			return nil, dErr
		}
		facts = append(facts, dFacts...)
	}

	return facts, nil
}

func (c *EphemeralSSHCollector) collectSnapshotOutput(ctx context.Context, target core.TargetConfig, host string, port int, user string) (string, error) {
	platform, err := core.NormalizePlatform(target.Platform)
	if err != nil {
		return "", err
	}
	if platform == core.PlatformWindows {
		// Windows PowerShell reads the collector from stdin; a forced command ignores stdin.
		res, err := c.execSSH(ctx, target, SSHExecRequest{
			TargetID: target.ID,
			Host:     host,
			Port:     port,
			User:     user,
			Command:  collectors.WindowsCollectorCommand,
			Stdin:    strings.NewReader(collectors.WindowsBootstrap()),
			Platform: platform,
		})
		return windowsCollectorOutput(host, port, res, err)
	}
	// With no configured platform, a Windows OpenSSH server gets the PowerShell collector instead.
	withWindows := func(req SSHExecRequest) SSHExecRequest {
		req.Platform = platform
		if platform == core.PlatformAuto {
			req.WindowsCommand = collectors.WindowsCollectorCommand
			req.WindowsStdin = strings.NewReader(collectors.WindowsBootstrap())
		}
		return req
	}

	tryForcedFirst := !c.ForceStdinStream && (c.PreferForcedCommand || user == collectors.DefaultSSHCollectorUser)
	if tryForcedFirst {
		res, err := c.execSSH(ctx, target, withWindows(SSHExecRequest{
			TargetID: target.ID,
			Host:     host,
			Port:     port,
			User:     user,
			Command:  collectors.DefaultSSHCollectorCommand,
			Stdin:    nil,
		}))
		if errors.Is(err, ErrSSHOutputLimitExceeded) {
			return "", err
		}
		if res.Windows {
			return windowsCollectorOutput(host, port, res, err)
		}
		if err == nil && strings.Contains(res.Stdout, "===KYUU_META===") {
			return res.Stdout, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}

	// Agentless in-memory stdin streaming: pipe read-only POSIX script into `sh -s` (ZERO files written on target disk).
	// Note: if the remote key has an OpenSSH forced-command configured anyway, OpenSSH ignores `sh -s` + stdin
	// and immediately emits the forced-command stdout, which succeeds seamlessly here too.
	script := c.effectiveReadOnlyScript()
	res, err := c.execSSH(ctx, target, withWindows(SSHExecRequest{
		TargetID: target.ID,
		Host:     host,
		Port:     port,
		User:     user,
		Command:  AgentlessShellStreamCommand,
		Stdin:    strings.NewReader(script),
	}))
	if errors.Is(err, ErrSSHOutputLimitExceeded) {
		return "", err
	}
	if res.Windows {
		return windowsCollectorOutput(host, port, res, err)
	}
	if err != nil && !strings.Contains(res.Stdout, "===KYUU_END===") {
		return "", fmt.Errorf("target: ephemeral ssh collection on %s:%d failed: %w (%s)",
			host, port, err, core.SanitizeUntrustedText(res.Stderr, 160))
	}
	if !strings.Contains(res.Stdout, "===KYUU_META===") {
		return "", fmt.Errorf("target: ephemeral ssh output from %s:%d missing ===KYUU_META=== sentinel (%s)",
			host, port, core.SanitizeUntrustedText(res.Stderr, 160))
	}
	return res.Stdout, nil
}

// windowsCollectorOutput checks the stdout of the Windows collector.
func windowsCollectorOutput(host string, port int, res SSHExecResult, err error) (string, error) {
	hasMeta := strings.Contains(res.Stdout, "===KYUU_META===")
	if hasMeta && (err == nil || strings.Contains(res.Stdout, "===KYUU_END===")) {
		return res.Stdout, nil
	}
	if err != nil {
		return "", fmt.Errorf("target: windows ssh collection on %s:%d failed: %w (%s)",
			host, port, err, core.SanitizeUntrustedText(res.Stderr, 160))
	}
	return "", fmt.Errorf("target: windows ssh output from %s:%d missing ===KYUU_META=== sentinel (%s)",
		host, port, core.SanitizeUntrustedText(res.Stderr, 160))
}

// StreamForensic streams an optional read-only forensic collection script over stdin (`sh -s`, zero disk writes)
// and parses the resulting section blocks into a map for DFIR evidence bag packaging.
func (c *EphemeralSSHCollector) StreamForensic(ctx context.Context, spec Spec, forensicScript string) (*ForensicCapture, error) {
	if spec.Kind != KindSSH {
		return nil, fmt.Errorf("target: forensic SSH streaming requires KindSSH target, got %q", spec.Kind)
	}
	tc := spec.ToTargetConfig()
	if strings.TrimSpace(tc.PrivateKeyVaultRef) == "" && strings.TrimSpace(c.PrivateKeyVaultRef) != "" {
		tc.PrivateKeyVaultRef = strings.TrimSpace(c.PrivateKeyVaultRef)
	}
	if strings.TrimSpace(tc.KnownHostsPath) == "" && strings.TrimSpace(c.KnownHostsPath) != "" {
		tc.KnownHostsPath = strings.TrimSpace(c.KnownHostsPath)
	}
	return c.StreamForensicTarget(ctx, tc, forensicScript)
}

// StreamForensicTarget streams forensicScript (or c.ForensicScript / built-in read-only DFIR fallback script)
// over SSH stdin (`sh -s`) and returns the parsed section map for DFIR packaging.
func (c *EphemeralSSHCollector) StreamForensicTarget(ctx context.Context, target core.TargetConfig, forensicScript string) (*ForensicCapture, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, user, err := resolveSSHEndpoint(target)
	if err != nil {
		return nil, err
	}
	platform, err := core.NormalizePlatform(target.Platform)
	if err != nil {
		return nil, err
	}
	if platform == core.PlatformWindows {
		return nil, fmt.Errorf("target: forensic capture supports Linux hosts; %s:%d is a Windows target", host, port)
	}

	script := strings.TrimSpace(forensicScript)
	if script == "" {
		script = strings.TrimSpace(c.ForensicScript)
	}
	if script == "" {
		script = DefaultMinimalForensicScript
	}

	res, err := c.execSSH(ctx, target, SSHExecRequest{
		TargetID: target.ID,
		Host:     host,
		Port:     port,
		User:     user,
		Command:  AgentlessShellStreamCommand,
		Stdin:    strings.NewReader(script + "\n"),
	})
	if platform == core.PlatformAuto && core.IsWindowsSSHServer(res.ServerVersion) {
		return nil, fmt.Errorf("target: forensic capture supports Linux hosts; %s:%d runs OpenSSH for Windows", host, port)
	}
	sections := ParseForensicSections(res.Stdout)
	if errors.Is(err, ErrSSHOutputLimitExceeded) {
		return nil, err
	}
	if err != nil && len(sections) == 0 {
		return nil, fmt.Errorf("target: forensic ssh stream on %s:%d failed: %w (%s)",
			host, port, err, core.SanitizeUntrustedText(res.Stderr, 160))
	}
	if len(sections) == 0 {
		return nil, fmt.Errorf("target: forensic ssh stream on %s:%d returned zero delimited sections", host, port)
	}

	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}
	targetID := strings.TrimSpace(target.ID)
	if targetID == "" {
		targetID = host
	}
	return &ForensicCapture{
		TargetID:    targetID,
		Host:        host,
		RawOutput:   res.Stdout,
		Sections:    sections,
		CollectedAt: now,
	}, nil
}

// ParseForensicSections parses `===KYUU_FORENSIC:<section>===` (as well as `===KYUU_SECTION:<section>===`
// and `===KYUU_META===`) delimited streams into a raw section map for DFIR packaging.
func ParseForensicSections(raw string) map[string]string {
	sections := make(map[string]string)
	var curName string
	var buf strings.Builder

	flush := func() {
		if curName != "" {
			sections[curName] = buf.String()
		}
		buf.Reset()
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)

		switch {
		case trimmed == "===KYUU_END===" || trimmed == "===KYUU_FORENSIC_END===" || trimmed == "===KYUU_FORENSIC:END===":
			flush()
			curName = ""
			continue
		case trimmed == "===KYUU_META===":
			flush()
			curName = "meta"
			continue
		case strings.HasPrefix(trimmed, "===KYUU_FORENSIC:") && strings.HasSuffix(trimmed, "==="):
			flush()
			name := strings.TrimSuffix(strings.TrimPrefix(trimmed, "===KYUU_FORENSIC:"), "===")
			curName = strings.TrimSpace(name)
			continue
		case strings.HasPrefix(trimmed, "===KYUU_SECTION:") && strings.HasSuffix(trimmed, "==="):
			flush()
			name := strings.TrimSuffix(strings.TrimPrefix(trimmed, "===KYUU_SECTION:"), "===")
			curName = strings.TrimSpace(name)
			continue
		}

		if curName != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections
}

func resolveSSHEndpoint(target core.TargetConfig) (host string, port int, user string, err error) {
	host = strings.TrimSpace(target.Host)
	if host == "" {
		host = strings.TrimSpace(target.PublicIP)
	}
	if host == "" {
		return "", 0, "", fmt.Errorf("target: ssh target %q missing host", target.ID)
	}
	port = target.SSHPort
	if port <= 0 {
		port = 22
	}
	user = strings.TrimSpace(target.SSHUser)
	if user == "" {
		user = collectors.DefaultSSHCollectorUser
	}
	return host, port, user, nil
}

func (c *EphemeralSSHCollector) execSSH(ctx context.Context, target core.TargetConfig, req SSHExecRequest) (SSHExecResult, error) {
	if c.Runner != nil {
		return c.Runner.Run(ctx, req)
	}

	authMethods, agentCleanup, err := c.resolveAuthMethods(target)
	if err != nil {
		return SSHExecResult{}, err
	}
	if agentCleanup != nil {
		defer agentCleanup()
	}

	addr := net.JoinHostPort(req.Host, strconv.Itoa(req.Port))
	hkCallback, knownHosts, err := c.resolveHostKeyCallback(target, addr)
	if err != nil {
		return SSHExecResult{}, err
	}

	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultSSHConnectTimeout
	}

	sshCfg := &ssh.ClientConfig{
		User:            req.User,
		Auth:            authMethods,
		HostKeyCallback: hkCallback,
		Timeout:         timeout,
	}

	pinned := strings.TrimSpace(c.TrustedHostKeyFingerprint) != ""
	client, err := c.connectSSH(ctx, addr, timeout, sshCfg, knownHosts, pinned)
	if err != nil {
		return SSHExecResult{}, err
	}
	defer client.Close()

	serverVersion := string(client.ServerVersion())
	req, windows := req.ForServer(serverVersion)

	sess, err := client.NewSession()
	if err != nil {
		return SSHExecResult{ServerVersion: serverVersion, Windows: windows}, fmt.Errorf("target: open ssh session %s: %w", addr, err)
	}
	defer sess.Close()
	failed := SSHExecResult{ServerVersion: serverVersion, Windows: windows}

	var stdinPipe io.WriteCloser
	if req.Stdin != nil {
		stdinPipe, err = sess.StdinPipe()
		if err != nil {
			return failed, err
		}
	}

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return failed, err
	}
	stderrBuf := newBoundedDiscardWriter(maxL1SSHOutputBytes)
	sess.Stderr = stderrBuf

	if err := sess.Start(req.Command); err != nil {
		return failed, fmt.Errorf("target: start ssh command on %s: %w", addr, err)
	}

	// Stream script over stdin asynchronously and always close stdinPipe so `sh -s` hits EOF cleanly;
	// if a remote forced-command ignores stdin and exits early, tolerate broken-pipe write errors.
	if stdinPipe != nil {
		go func() {
			_, _ = io.Copy(stdinPipe, req.Stdin)
			_ = stdinPipe.Close()
		}()
	}

	outBytes, stdoutTruncated, readErr := readBoundedDiscard(stdoutPipe, maxL1SSHOutputBytes, func() {
		// Fail fast once the safety budget is exceeded so a hostile peer cannot keep
		// a finite local read loop alive indefinitely or deadlock on a full SSH window.
		_ = sess.Close()
	})
	waitErr := sess.Wait()
	exitCode := 0
	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else {
			exitCode = 1
		}
	}

	res := SSHExecResult{
		Stdout:        string(outBytes),
		Stderr:        stderrBuf.String(),
		ExitCode:      exitCode,
		ServerVersion: serverVersion,
		Windows:       windows,
	}
	if stdoutTruncated || stderrBuf.Truncated() {
		return res, fmt.Errorf("%w: limit=%d bytes stdout_truncated=%t stderr_truncated=%t",
			ErrSSHOutputLimitExceeded, maxL1SSHOutputBytes, stdoutTruncated, stderrBuf.Truncated())
	}
	if readErr != nil {
		return res, fmt.Errorf("target: read ssh stdout from %s: %w", addr, readErr)
	}
	return res, waitErr
}

// boundedDiscardWriter stores at most limit bytes while acknowledging every write.
// It prevents unbounded stderr memory growth without blocking the SSH channel writer.
type boundedDiscardWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newBoundedDiscardWriter(limit int) *boundedDiscardWriter {
	return &boundedDiscardWriter{limit: limit}
}

func (w *boundedDiscardWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	remaining := w.limit - w.buf.Len()
	if remaining > 0 {
		keep := len(p)
		if keep > remaining {
			keep = remaining
		}
		_, _ = w.buf.Write(p[:keep])
		if len(p) > keep {
			w.truncated = true
		}
	} else if len(p) > 0 {
		w.truncated = true
	}
	return len(p), nil
}

func (w *boundedDiscardWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func (w *boundedDiscardWriter) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

// readBoundedDiscard drains r to EOF while retaining at most limit bytes. Once the
// limit is exceeded it invokes abort exactly once, allowing the caller to close the
// SSH channel instead of deadlocking on a full channel window.
func readBoundedDiscard(r io.Reader, limit int, abort func()) ([]byte, bool, error) {
	var out bytes.Buffer
	buf := make([]byte, 32*1024)
	truncated := false
	aborted := false
	for {
		n, err := r.Read(buf)
		if n > 0 {
			remaining := limit - out.Len()
			if remaining > 0 {
				keep := n
				if keep > remaining {
					keep = remaining
				}
				_, _ = out.Write(buf[:keep])
				if n > keep {
					truncated = true
				}
			} else {
				truncated = true
			}
			if truncated && !aborted {
				aborted = true
				if abort != nil {
					abort()
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out.Bytes(), truncated, nil
			}
			return out.Bytes(), truncated, err
		}
	}
}

// pinnedHostKeyFamilies are the host key algorithms offered, one family per handshake, when the key a
// server presents first does not match a pinned fingerprint: a SHA256 fingerprint does not say its key
// type, and servers usually hold several host keys. keyTypes are the ssh.PublicKey.Type values covered.
var pinnedHostKeyFamilies = []struct{ keyTypes, algos []string }{
	{[]string{ssh.KeyAlgoED25519}, []string{ssh.KeyAlgoED25519}},
	{
		[]string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
		[]string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521},
	},
	{[]string{ssh.KeyAlgoRSA}, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
}

// connectSSH dials addr and completes the SSH handshake, offering the host key algorithms knownHosts
// lists when set. With a pinned fingerprint, a host key mismatch is retried once per other key family
// (at most four handshakes in all); any other error is returned at once.
func (c *EphemeralSSHCollector) connectSSH(ctx context.Context, addr string, timeout time.Duration, cfg *ssh.ClientConfig, knownHosts *collectors.KnownHosts, pinned bool) (*ssh.Client, error) {
	handshake := func(algos []string) (*ssh.Client, ssh.PublicKey, error) {
		rawConn, err := c.dial(ctx, addr, timeout)
		if err != nil {
			return nil, nil, fmt.Errorf("target: dial ssh %s: %w", addr, err)
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = rawConn.SetDeadline(deadline)
		}
		attempt := *cfg
		if knownHosts != nil {
			attempt.HostKeyAlgorithms = knownHosts.HostKeyAlgorithms(addr, rawConn.RemoteAddr())
		}
		if algos != nil {
			attempt.HostKeyAlgorithms = algos
		}
		var presented ssh.PublicKey
		attempt.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			presented = key
			return cfg.HostKeyCallback(hostname, remote, key)
		}
		clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &attempt)
		if err != nil {
			_ = rawConn.Close()
			var hostKeyErr *collectors.HostKeyError
			if errors.As(err, &hostKeyErr) {
				return nil, presented, hostKeyErr
			}
			return nil, presented, fmt.Errorf("target: ssh handshake %s: %w", addr, err)
		}
		return ssh.NewClient(clientConn, chans, reqs), nil, nil
	}

	client, first, err := handshake(nil)
	if err == nil || !pinned || first == nil || !errors.Is(err, ErrSSHHostKeyMismatch) {
		return client, err
	}
	presented := []string{ssh.FingerprintSHA256(first) + " (" + first.Type() + ")"}
	for _, family := range pinnedHostKeyFamilies {
		if slices.Contains(family.keyTypes, first.Type()) {
			continue
		}
		client, key, err := handshake(family.algos)
		var negotiation *ssh.AlgorithmNegotiationError
		switch {
		case err == nil:
			return client, nil
		case errors.Is(err, ErrSSHHostKeyMismatch) && key != nil:
			presented = append(presented, ssh.FingerprintSHA256(key)+" ("+key.Type()+")")
		case errors.As(err, &negotiation):
			// Only HostKeyAlgorithms changed since the first handshake: the server holds no key of this family.
		default:
			return nil, err
		}
	}
	return nil, fmt.Errorf("target: ssh handshake %s: %w: host presented %s", addr, ErrSSHHostKeyMismatch, strings.Join(presented, ", "))
}

func (c *EphemeralSSHCollector) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func (c *EphemeralSSHCollector) resolveAuthMethods(target core.TargetConfig) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	var cleanups []func()
	runCleanup := func() {
		for _, fn := range cleanups {
			fn()
		}
	}

	// 1. Explicit in-memory PEM bytes.
	if len(bytes.TrimSpace(c.PrivateKeyPEM)) > 0 {
		signer, err := parseSSHPrivateKey(c.PrivateKeyPEM, c.PrivateKeyPassphrase)
		if err != nil {
			return nil, nil, fmt.Errorf("target: parse explicit SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	// 2. Vault-referenced private key (from TargetConfig or EphemeralSSHCollector).
	vaultRef := strings.TrimSpace(target.PrivateKeyVaultRef)
	if vaultRef == "" {
		vaultRef = strings.TrimSpace(c.PrivateKeyVaultRef)
	}
	if vaultRef != "" {
		if c.Vault == nil {
			return nil, nil, collectors.ErrVaultRequired
		}
		pemStr, err := c.Vault.Get(vaultRef)
		if err != nil {
			return nil, nil, fmt.Errorf("target: load SSH private key %q from Vault: %w", vaultRef, err)
		}
		signer, err := parseSSHPrivateKey([]byte(pemStr), c.PrivateKeyPassphrase)
		if err != nil {
			return nil, nil, fmt.Errorf("target: parse Vault SSH private key %q: %w", vaultRef, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	// 3. Explicit private key file path on operator workstation.
	if keyPath := strings.TrimSpace(c.PrivateKeyPath); keyPath != "" {
		pemBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("target: read SSH private key file %q: %w", keyPath, err)
		}
		signer, err := parseSSHPrivateKey(pemBytes, c.PrivateKeyPassphrase)
		if err != nil {
			return nil, nil, fmt.Errorf("target: parse SSH private key file %q: %w", keyPath, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	// 4. SSH_AUTH_SOCK ssh-agent (when enabled or when no explicit key was supplied).
	sockPath := strings.TrimSpace(c.SSHAgentSock)
	if sockPath == "" && (c.UseSSHAgent || len(methods) == 0) {
		sockPath = strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	}
	if sockPath != "" {
		agentConn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
		if err == nil {
			agentClient := agent.NewClient(agentConn)
			signers, sErr := agentClient.Signers()
			if sErr == nil && len(signers) > 0 {
				methods = append(methods, ssh.PublicKeysCallback(agentClient.Signers))
				cleanups = append(cleanups, func() { _ = agentConn.Close() })
			} else {
				_ = agentConn.Close()
			}
		} else if len(methods) == 0 && strings.TrimSpace(c.SSHAgentSock) != "" {
			return nil, nil, fmt.Errorf("target: connect SSH agent %q: %w", sockPath, err)
		}
	}

	if len(methods) == 0 {
		runCleanup()
		return nil, nil, ErrSSHAuthRequired
	}
	return methods, runCleanup, nil
}

func parseSSHPrivateKey(pemBytes, passphrase []byte) (ssh.Signer, error) {
	if len(passphrase) > 0 {
		return ssh.ParsePrivateKeyWithPassphrase(pemBytes, passphrase)
	}
	return ssh.ParsePrivateKey(pemBytes)
}

// resolveHostKeyCallback returns the host key callback for target, dialed at addr. When verification
// comes from a known_hosts file, the parsed file is returned too so the caller can restrict
// HostKeyAlgorithms.
func (c *EphemeralSSHCollector) resolveHostKeyCallback(target core.TargetConfig, addr string) (ssh.HostKeyCallback, *collectors.KnownHosts, error) {
	if fp := strings.TrimSpace(c.TrustedHostKeyFingerprint); fp != "" {
		cb, err := FingerprintHostKeyCallback(fp)
		return cb, nil, err
	}
	khPath := strings.TrimSpace(target.KnownHostsPath)
	if khPath == "" {
		khPath = strings.TrimSpace(c.KnownHostsPath)
	}
	if khPath != "" {
		kh, err := collectors.LoadKnownHostsFor(addr, khPath)
		if err != nil {
			return nil, nil, err
		}
		return kh.HostKeyCallback(), kh, nil
	}
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil, nil
	}
	return nil, nil, fmt.Errorf("%w: %s and pass --known-hosts or set known_hosts_path in kyuu.yaml",
		ErrSSHHostKeyVerificationRequired, collectors.KnownHostsSteps(addr, collectors.DefaultKnownHostsPath))
}

// FingerprintHostKeyCallback builds a strict ssh.HostKeyCallback verifying the server host key against
// an expected SHA-256 fingerprint (accepting "SHA256:<base64>", raw unpadded/padded base64, or 64-char hex).
func FingerprintHostKeyCallback(expected string) (ssh.HostKeyCallback, error) {
	wantDigest, err := decodeSHA256Fingerprint(expected)
	if err != nil {
		return nil, err
	}
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil {
			return fmt.Errorf("%w: nil host key from %s", ErrSSHHostKeyMismatch, hostname)
		}
		got := sha256.Sum256(key.Marshal())
		if subtle.ConstantTimeCompare(got[:], wantDigest) != 1 {
			return fmt.Errorf("%w: host %s presented %s", ErrSSHHostKeyMismatch, hostname, ssh.FingerprintSHA256(key))
		}
		return nil
	}, nil
}

func decodeSHA256Fingerprint(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("target: empty SSH host key fingerprint")
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "SHA256:") {
		b64 := strings.TrimRight(trimmed[len("SHA256:"):], "=")
		decoded, err := base64.RawStdEncoding.DecodeString(b64)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("target: invalid SHA256 SSH fingerprint %q", raw)
		}
		return decoded, nil
	}
	cleanHex := strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(trimmed), "sha256="), ":", "")
	if len(cleanHex) == sha256.Size*2 {
		if decoded, err := hex.DecodeString(cleanHex); err == nil && len(decoded) == sha256.Size {
			return decoded, nil
		}
	}
	b64 := strings.TrimRight(trimmed, "=")
	if decoded, err := base64.RawStdEncoding.DecodeString(b64); err == nil && len(decoded) == sha256.Size {
		return decoded, nil
	}
	return nil, fmt.Errorf("target: unsupported SSH host key fingerprint format %q (expected SHA256:<base64> or 64-char hex)", raw)
}

func (c *EphemeralSSHCollector) effectiveReadOnlyScript() string {
	if s := strings.TrimSpace(c.ReadOnlyScript); s != "" {
		return s + "\n"
	}
	return DefaultReadOnlyCollectScript
}

// DefaultReadOnlyCollectScript is the self-contained POSIX /bin/sh read-only host snapshot script
// streamed directly over SSH stdin (`sh -s`) in RAM.
//
// Invariants:
//   - Zero filesystem writes, zero temporary files, zero service mutations, zero outbound connections.
//   - Never emits plaintext .env values or inline proxy credentials (only variable names + SHA-256 hashes).
//   - Output format is 100% compatible with collectors.ParseCollectorOutput.
const DefaultReadOnlyCollectScript = `#!/bin/sh
set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

sha256_stdin() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 | awk '{print $NF}'
    else
        echo "unavailable"
    fi
}

emit_sudoers_files() {
    if [ -r "/etc/sudoers" ]; then
        echo "[/etc/sudoers]"
        awk '!/^[[:space:]]*#/ && NF > 0 { print }' "/etc/sudoers"
    fi
    if [ -d "/etc/sudoers.d" ]; then
        for f in /etc/sudoers.d/*; do
            [ -f "$f" ] || continue
            [ -r "$f" ] || continue
            case "$(basename "$f")" in
                README|*.bak|*~) continue ;;
            esac
            echo "[/etc/sudoers.d/$(basename "$f")]"
            awk '!/^[[:space:]]*#/ && NF > 0 { print }' "$f"
        done
    fi
}

emit_authorized_keys_from_passwd() {
    [ -r "/etc/passwd" ] || return 0
    while IFS=: read -r uname _ _ _ _ homedir _; do
        [ -n "$uname" ] || continue
        [ -n "$homedir" ] || continue
        ak="${homedir}/.ssh/authorized_keys"
        if [ -f "$ak" ] && [ -r "$ak" ]; then
            echo "[user=${uname} path=${ak}]"
            awk '!/^[[:space:]]*#/ && NF > 0 { print }' "$ak"
        fi
    done < "/etc/passwd"
}

# >>> kyuu credential_files v1
# Credential file metadata. Keep this block identical in scripts/kyuu-readonly-collect.sh
# and internal/target/l1_ssh.go; internal/secrets/credfile mirrors it in Go. Only key
# names, owners, modes and truncated SHA-256 fingerprints computed on this host are
# printed. Symlinks below a home or base directory are never followed and reads are
# bounded by CRED_MAX bytes per file.
CRED_MAX=4194304
CRED_NF=0
CRED_ROOT_REAL=""
CRED_AWK_LIB='
BEGIN {
    NEX = split("id ids type uri url urls file path name names expiry expiresat expiresin expireson expires expiration scope scopes hint endpoint enabled count length region user username email version fingerprint kind mode prefix helper format command env var", EXS, " ")
    NIN = split("token secret passw apikey privatekey accesskey masterkey keydata credential passphrase authorization bearer cookie sessionkey", INS, " ")
    n = 0; stop = 0
}
function endsw(s, t) { return length(s) >= length(t) && substr(s, length(s) - length(t) + 1) == t }
function san(s) { gsub("[^A-Za-z0-9_.@/:-]+", "_", s); return s }
function sanc(s) { return substr(san(s), 1, 64) }
function jc(p, c) {
    if (c == "") return p
    if (substr(c, 1, 1) == "[") return p c
    if (p == "") return c
    return p "." c
}
function sens(k,   x, i) {
    x = tolower(k); gsub(/[^a-z0-9]/, "", x)
    if (x == "") return 0
    for (i = 1; i <= NEX; i++) if (endsw(x, EXS[i])) return 0
    for (i = 1; i <= NIN; i++) if (index(x, INS[i]) > 0) return 1
    return (length(x) > 3 && endsw(x, "key") && !endsw(x, "publickey"))
}
function cls(v,   lv, c1) {
    lv = tolower(substr(v, 1, 7))
    if (lv == "bearer ") { v = substr(v, 8); sub(/^[ \t]+/, "", v) }
    else { lv = substr(lv, 1, 6); if (lv == "basic " || lv == "token ") { v = substr(v, 7); sub(/^[ \t]+/, "", v) } }
    CV = v
    lv = tolower(v)
    if (v == "" || lv == "null" || lv == "none" || lv == "nil" || lv == "true" || lv == "false" || lv == "~" || lv == "undefined") return ""
    c1 = substr(v, 1, 1)
    if (c1 == "<" || substr(v, 1, 9) == "[REDACTED") return ""
    if (substr(v, 1, 2) == "${" || substr(v, 1, 2) == "{{" || substr(v, 1, 11) == "os.environ/" || c1 == "/" || substr(v, 1, 2) == "./" || substr(v, 1, 2) == "~/") return "ref"
    if (c1 == "$" && substr(v, 2, 1) ~ /^[A-Za-z_]$/) return "ref"
    if (length(v) < 6) return ""
    return "inline"
}
function vk(v) {
    if (v ~ "^[A-Za-z][A-Za-z0-9+.-]*://[^/@:]*:[^/@]+@") return "uri_pw"
    if (substr(v, 1, 10) == "-----BEGIN") return "pem"
    if (substr(v, 1, 3) == "sk-") return "sk"
    if (v ~ /^gh[pousr]_/ || substr(v, 1, 11) == "github_pat_") return "github"
    if (v ~ /^xox[abprs]-/) return "slack"
    if (length(v) == 20 && v ~ /^A[KS]IA[A-Z0-9]+$/) return "aws_akid"
    if (substr(v, 1, 4) == "AIza") return "google_api"
    if (substr(v, 1, 3) == "eyJ" && index(v, ".") > 0) return "jwt"
    return "other"
}
function cand(p, k, raw, ln,   st, v, t) {
    if (stop) return
    if (index(raw, "\n") > 0) return
    st = cls(raw); v = CV
    if (st == "") return
    if (!sens(k)) {
        if (st != "inline") return
        t = vk(v)
        if (t == "pem" || t == "sk" || t == "github" || t == "slack" || t == "aws_akid" || t == "google_api") { if (length(v) < 20) return }
        else if (t != "uri_pw") return
    }
    if (n >= MAXE) { stop = 1; return }
    n++
    if (st == "inline") { printf "K%d|inline|%s|%s\n", ln, vk(v), p; printf "V%s\n", v }
    else printf "R%d|ref|-|%s\n", ln, p
}
'
CRED_AWK_JSON='
BEGIN { RS = "\""; d = 0; ins = 0; tok = ""; pend = 0; ln = 1; snl = 0; ck = ""; tl = 1 }
function comp() { if (d > 0 && ft[d] == "a") return "[" fi[d] "]"; return ck }
function nkey(leaf,   k) {
    if (substr(leaf, 1, 1) != "[") return leaf
    for (k = d; k >= 1; k--) if (fn[k] != "" && substr(fn[k], 1, 1) != "[") return fn[k]
    return ""
}
function emitval(   leaf, p, k) {
    leaf = comp(); p = ""
    for (k = 1; k <= d; k++) p = jc(p, fn[k])
    p = substr(jc(p, leaf), 1, MAXK)
    cand(p, nkey(leaf), ptok, pl)
}
{
    r = $0
    if (ins) {
        snl += gsub(/\n/, "\n", r)
        nb = 0; i = length(r)
        while (i > 0 && substr(r, i, 1) == "\\") { nb++; i-- }
        if (nb % 2 == 1) { tok = tok r "\""; next }
        tok = tok r; ins = 0; ln += snl; snl = 0
        pend = 1; ptok = tok; pl = tl; tok = ""
        next
    }
    nl = gsub(/\n/, "\n", r)
    gsub(/[ \t\r\n0-9A-Za-z.+-]+/, "", r)
    m = length(r)
    for (i = 1; i <= m; i++) {
        c = substr(r, i, 1)
        if (index("{}[],:", c) == 0) continue
        if (pend) {
            pend = 0
            if (c == ":") { ck = sanc(ptok); continue }
            emitval()
            if (stop) exit
        }
        if (c == "{" || c == "[") {
            nm = ""; if (d > 0) nm = comp()
            d++; ft[d] = (c == "{") ? "o" : "a"; fn[d] = nm; fi[d] = 0; ck = ""
        } else if (c == "}" || c == "]") {
            if (d > 0) d--
        } else if (c == ",") {
            if (d > 0 && ft[d] == "a") fi[d]++
            else ck = ""
        }
    }
    ln += nl
    ins = 1; tl = ln; tok = ""; snl = 0
}
END { if (pend && !stop) emitval() }
'
CRED_AWK_KV='
BEGIN { sp = 0; sect = "" }
{
    line = $0; sub(/\r$/, "", line)
    t = line; sub(/^[ \t]+/, "", t)
    if (t == "") next
    c1 = substr(t, 1, 1)
    if (c1 == "#" || c1 == ";") next
    ind = length(line) - length(t)
    tt = t; sub(/[ \t]+$/, "", tt)
    if (c1 == "[" && length(tt) >= 2 && substr(tt, length(tt), 1) == "]") {
        sect = substr(tt, 2, length(tt) - 2); sub(/^[ \t]+/, "", sect); sub(/[ \t]+$/, "", sect)
        sect = sanc(sect); sp = 0; next
    }
    if (c1 == "-") {
        c2 = substr(t, 2, 1)
        if (c2 == "" || c2 == " " || c2 == "\t") {
            r = substr(t, 2); r2 = r; sub(/^[ \t]+/, "", r2)
            ind = ind + 1 + length(r) - length(r2); t = r2
            if (t == "") next
        }
    }
    pe = index(t, "="); pc = 0; s = t; off = 0
    while ((j = index(s, ":")) > 0) {
        x = substr(s, j + 1, 1)
        if (x == "" || x == " " || x == "\t") { pc = off + j; break }
        s = substr(s, j + 1); off += j
    }
    if (pc > 0 && (pe == 0 || pc < pe)) sep = pc
    else if (pe > 0) sep = pe
    else next
    k = substr(t, 1, sep - 1); v = substr(t, sep + 1)
    sub(/^[ \t]+/, "", k); sub(/[ \t]+$/, "", k); sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v)
    q = substr(k, 1, 1)
    if (length(k) >= 2 && (q == "\"" || q == SQ) && substr(k, length(k), 1) == q) k = substr(k, 2, length(k) - 2)
    if (k == "") next
    k = sanc(k)
    while (sp > 0 && sind[sp] >= ind) sp--
    if (v == "" || v ~ /^[|>][-+0-9]*$/) { sp++; skey[sp] = k; sind[sp] = ind; next }
    q = substr(v, 1, 1)
    if (q == "\"" || q == SQ) { r = substr(v, 2); j = index(r, q); if (j > 0) v = substr(r, 1, j - 1); else v = r }
    else {
        j = index(v, " #"); if (j > 0) v = substr(v, 1, j - 1)
        j = index(v, "\t#"); if (j > 0) v = substr(v, 1, j - 1)
        sub(/[ \t]+$/, "", v)
    }
    p = sect
    for (i = 1; i <= sp; i++) p = jc(p, skey[i])
    p = substr(jc(p, k), 1, MAXK)
    cand(p, k, v, NR)
    if (stop) exit
}
'
CRED_AWK_GIT='
{
    line = $0; sub(/\r$/, "", line); sub(/^[ \t]+/, "", line); sub(/[ \t]+$/, "", line)
    if (line == "" || substr(line, 1, 1) == "#") next
    j = index(line, "://"); if (j <= 1) next
    sc = substr(line, 1, j - 1); rest = substr(line, j + 3)
    hp = rest; k = index(rest, "/"); if (k > 0) hp = substr(rest, 1, k - 1)
    at = 0; s = hp; off = 0
    while ((m = index(s, "@")) > 0) { at = off + m; s = substr(s, m + 1); off += m }
    if (at == 0) next
    ui = substr(hp, 1, at - 1); host = substr(hp, at + 1)
    c = index(ui, ":"); if (c == 0) next
    pw = substr(ui, c + 1); if (pw == "") next
    if (n >= MAXE) exit
    n++
    printf "K%d|inline|%s|%s\n", NR, vk(pw), substr(san(sc "://" host), 1, MAXK)
    printf "V%s\n", pw
}
'
CRED_AWK_PEM='
f == 0 && /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ { f = 1; bl = NR; enc = ($0 ~ /ENCRYPTED/); oss = ($0 ~ /OPENSSH/); next }
f == 1 {
    l = $0; sub(/\r$/, "", l)
    if (l ~ /^Proc-Type:/ && l ~ /ENCRYPTED/) enc = 1
    if (oss && substr(l, 1, 19) == "b3BlbnNzaC1rZXktdjE" && substr(l, 1, 40) != "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u") enc = 1
    f = 2; exit
}
END { if (f > 0) printf "P%d|%s\n", bl, (enc ? "encrypted" : "inline") }
'

cred_stat() {
    # $1 path, $2 optional "-L" to follow a symlink (base directories only)
    _st_o=$(stat ${2:-} -c '%a|%u|%g|%s|%Y' "$1" 2>/dev/null) || _st_o=$(stat ${2:-} -f '%Lp|%u|%g|%z|%m' "$1" 2>/dev/null) || return 1
    printf '%s\n' "$_st_o"
}

cred_nolink() {
    # $1 real base, $2 path below it: fails if any component below the base is a symlink.
    _nl_p="$1"; _nl_r="$2"
    while [ -n "$_nl_r" ]; do
        case "$_nl_r" in
            */*) _nl_c="${_nl_r%%/*}"; _nl_r="${_nl_r#*/}" ;;
            *) _nl_c="$_nl_r"; _nl_r="" ;;
        esac
        _nl_p="$_nl_p/$_nl_c"
        if [ -L "$_nl_p" ]; then return 1; fi
    done
    return 0
}

cred_inroot() {
    # $1 directory: under a fixture root it must be enterable and resolve inside the root.
    if [ -z "$CRED_ROOT_REAL" ]; then return 0; fi
    _ir_p=$(CDPATH= cd -P "$1" 2>/dev/null && pwd -P) || return 1
    case "$_ir_p" in "$CRED_ROOT_REAL"|"$CRED_ROOT_REAL"/*) return 0 ;; esac
    return 1
}

cred_dirs() {
    # $1 real base, $2 display base, $3 file path below the base.
    _dr_r="$1"; _dr_d="$2"; _dr_rel="$3"
    if _dr_m=$(cred_stat "$_dr_r" -L); then printf 'dir|%s|%s\n' "$_dr_d" "$_dr_m"; fi
    while :; do
        case "$_dr_rel" in */*) ;; *) break ;; esac
        _dr_c="${_dr_rel%%/*}"; _dr_rel="${_dr_rel#*/}"
        _dr_r="$_dr_r/$_dr_c"; _dr_d="$_dr_d/$_dr_c"
        if _dr_m=$(cred_stat "$_dr_r"); then printf 'dir|%s|%s\n' "$_dr_d" "$_dr_m"; fi
    done
    return 0
}

cred_entries() {
    # Reads K/V/R records from the awk analyzers and prints entry lines; values are hashed here and dropped.
    _en_k=""
    while IFS= read -r _en_r; do
        case "$_en_r" in
            K*) _en_k="${_en_r#K}" ;;
            V*)
                if [ -n "$_en_k" ]; then
                    _en_h=$(printf '%s' "${_en_r#V}" | sha256_stdin | cut -c1-16)
                    printf 'entry|%s|%s|sha256:%s\n' "$1" "$_en_k" "$_en_h"
                fi
                _en_k="" ;;
            R*) printf 'entry|%s|%s|-\n' "$1" "${_en_r#R}" ;;
        esac
    done
    return 0
}

cred_file() {
    # $1 real path, $2 display path, $3 class, $4 parse mode, $5 home user, $6 real base, $7 display base
    if [ "$CRED_NF" -ge 256 ]; then return 0; fi
    case "$2" in *'|'*|*[![:print:]]*) return 0 ;; esac
    if [ ! -f "$1" ] || [ -L "$1" ] || [ ! -r "$1" ]; then return 0; fi
    if ! cred_inroot "$6" || ! cred_nolink "$6" "${1#"$6"/}"; then return 0; fi
    _cf_m=$(cred_stat "$1") || return 0
    CRED_NF=$((CRED_NF + 1))
    cred_dirs "$6" "$7" "${2#"$7"/}"
    printf 'file|%s|%s|%s|%s\n' "$2" "$3" "$5" "$_cf_m"
    _cf_s="${_cf_m#*|*|*|}"; _cf_s="${_cf_s%%|*}"
    case "$_cf_s" in ''|*[!0-9]*) _cf_s=0 ;; esac
    if [ "$_cf_s" -gt "$CRED_MAX" ]; then printf 'trunc|%s\n' "$2"; fi
    case "$4" in
        json) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 "$CRED_AWK_LIB$CRED_AWK_JSON" 2>/dev/null | cred_entries "$2" ;;
        kv) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 -v SQ="'" "$CRED_AWK_LIB$CRED_AWK_KV" 2>/dev/null | cred_entries "$2" ;;
        gitcred) head -c "$CRED_MAX" "$1" 2>/dev/null | awk -v MAXE=64 -v MAXK=160 "$CRED_AWK_LIB$CRED_AWK_GIT" 2>/dev/null | cred_entries "$2" ;;
        pem)
            _cf_p=$(head -c "$CRED_MAX" "$1" 2>/dev/null | awk "$CRED_AWK_PEM" 2>/dev/null) || _cf_p=""
            case "$_cf_p" in
                P*'|'*)
                    _cf_p="${_cf_p#P}"
                    _cf_h=$(head -c "$CRED_MAX" "$1" 2>/dev/null | sha256_stdin | cut -c1-16)
                    printf 'entry|%s|%s|%s|pem|private_key|sha256:%s\n' "$2" "${_cf_p%%|*}" "${_cf_p#*|}" "$_cf_h" ;;
            esac ;;
    esac
    printf 'end|%s\n' "$2"
}

cred_try() {
    # $1 real home, $2 display home, $3 user, $4 class, $5 parse mode, $6 path below the home
    cred_file "$1/$6" "$2/$6" "$4" "$5" "$3" "$1" "$2"
}

cred_gateway() {
    # $1 real dir, $2 display dir, $3 home user, $4 real base, $5 display base
    if [ ! -d "$1" ] || ! cred_inroot "$1"; then return 0; fi
    for _gw_n in config.yaml config.yml litellm_config.yaml litellm-config.yaml proxy_config.yaml proxy_server_config.yaml; do
        _gw_f="$1/$_gw_n"
        if [ -f "$_gw_f" ] && [ ! -L "$_gw_f" ] && [ -r "$_gw_f" ]; then
            if head -c "$CRED_MAX" "$_gw_f" 2>/dev/null | awk '/^(model_list|litellm_settings|general_settings|router_settings):/ { g = 1; exit } END { exit (g ? 0 : 1) }' 2>/dev/null; then
                cred_file "$_gw_f" "$2/$_gw_n" llm_gateway_config kv "$3" "$4" "$5"
            fi
        fi
    done
    return 0
}

cred_home() {
    # $1 root prefix, $2 home (display), $3 user
    _hm_r="$1$2"; _hm_d="$2"
    cred_try "$_hm_r" "$_hm_d" "$3" claude_code json .claude/.credentials.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude/settings.json
    cred_try "$_hm_r" "$_hm_d" "$3" claude_config json .claude/settings.local.json
    cred_try "$_hm_r" "$_hm_d" "$3" codex_cli json .codex/auth.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .cursor/mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .vscode/mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .mcp.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .config/Claude/claude_desktop_config.json
    cred_try "$_hm_r" "$_hm_d" "$3" mcp_config json .codeium/windsurf/mcp_config.json
    cred_try "$_hm_r" "$_hm_d" "$3" gcloud_adc json .config/gcloud/application_default_credentials.json
    cred_try "$_hm_r" "$_hm_d" "$3" aws_cli kv .aws/credentials
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli kv .azure/credentials
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/accessTokens.json
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/msal_token_cache.json
    cred_try "$_hm_r" "$_hm_d" "$3" azure_cli json .azure/service_principal_entries.json
    cred_try "$_hm_r" "$_hm_d" "$3" oci_cli kv .oci/config
    cred_try "$_hm_r" "$_hm_d" "$3" kubeconfig kv .kube/config
    cred_try "$_hm_r" "$_hm_d" "$3" git_credentials gitcred .git-credentials
    cred_try "$_hm_r" "$_hm_d" "$3" git_credentials gitcred .config/git/credentials
    for _hm_f in "$_hm_r"/.oci/*.pem; do
        cred_file "$_hm_f" "$_hm_d${_hm_f#"$_hm_r"}" oci_api_key pem "$3" "$_hm_r" "$_hm_d"
    done
    for _hm_f in "$_hm_r"/.ssh/id_*; do
        case "$_hm_f" in *.pub) continue ;; esac
        cred_file "$_hm_f" "$_hm_d${_hm_f#"$_hm_r"}" ssh_private_key pem "$3" "$_hm_r" "$_hm_d"
    done
    for _hm_g in "" /litellm /.litellm; do
        cred_gateway "$_hm_r$_hm_g" "$_hm_d$_hm_g" "$3" "$_hm_r" "$_hm_d"
    done
    return 0
}

cred_system() {
    # $1 root prefix
    cred_file "$1/etc/rancher/k3s/k3s.yaml" /etc/rancher/k3s/k3s.yaml kubeconfig kv - "$1/etc/rancher/k3s" /etc/rancher/k3s
    cred_file "$1/etc/kubernetes/admin.conf" /etc/kubernetes/admin.conf kubeconfig kv - "$1/etc/kubernetes" /etc/kubernetes
    cred_gateway "$1/etc/litellm" /etc/litellm - "$1/etc/litellm" /etc/litellm
    cred_gateway "$1/app" /app - "$1/app" /app
    for _sy_d in "$1"/opt/* "$1"/srv/* "$1"/data/coolify/applications/*; do
        if [ ! -d "$_sy_d" ] || [ -L "$_sy_d" ]; then continue; fi
        _sy_p="${_sy_d#"$1"}"
        case "$_sy_p" in *'|'*|*[![:print:]]*) continue ;; esac
        cred_gateway "$_sy_d" "$_sy_p" - "$_sy_d" "$_sy_p"
    done
    return 0
}

emit_credential_files() {
    # $1 root prefix ("" on a live host), $2 passwd file, $3 scan mode
    printf 'scan|%s\n' "$3"
    CRED_NF=0
    CRED_ROOT_REAL=""
    if [ -n "$1" ]; then
        CRED_ROOT_REAL=$(CDPATH= cd -P "$1" 2>/dev/null && pwd -P) || CRED_ROOT_REAL="$1"
        if [ "$CRED_ROOT_REAL" = "/" ]; then CRED_ROOT_REAL=""; fi
    fi
    _ec_seen="|"
    _ec_n=0
    if [ -r "$2" ]; then
        while IFS=: read -r _ec_u _ec_x _ec_i _ec_g _ec_c _ec_h _ec_s || [ -n "$_ec_u" ]; do
            case "$_ec_h" in
                ""|/|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*) continue ;;
                /*) ;;
                *) continue ;;
            esac
            case "$_ec_h" in *'|'*|*[![:print:]]*) continue ;; esac
            _ec_h="${_ec_h%/}"
            case "$_ec_h" in ""|/) continue ;; esac
            case "$_ec_seen" in *"|$_ec_h|"*) continue ;; esac
            _ec_seen="$_ec_seen$_ec_h|"
            if [ ! -d "$1$_ec_h" ] || ! cred_inroot "$1$_ec_h"; then continue; fi
            _ec_n=$((_ec_n + 1))
            if [ "$_ec_n" -gt 256 ]; then break; fi
            case "$_ec_u" in *'|'*|*[![:print:]]*) _ec_u="-" ;; esac
            cred_home "$1" "$_ec_h" "$_ec_u"
        done < "$2"
    fi
    cred_system "$1"
    return 0
}
# <<< kyuu credential_files v1

OS_ID="unknown"
OS_VERSION="unknown"
if [ -r "/etc/os-release" ]; then
    OS_ID=$(awk -F= '$1=="ID" { gsub(/"/, "", $2); print $2 }' "/etc/os-release")
    OS_VERSION=$(awk -F= '$1=="VERSION_ID" { gsub(/"/, "", $2); print $2 }' "/etc/os-release")
fi

HOST_NAME="unknown"
if command -v hostname >/dev/null 2>&1; then
    HOST_NAME=$(hostname 2>/dev/null || uname -n)
else
    HOST_NAME=$(uname -n 2>/dev/null || echo "unknown")
fi

NOW_UTC=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo "unknown")

echo "===KYUU_META==="
echo "host=${HOST_NAME}"
echo "collected_at=${NOW_UTC}"
echo "os_id=${OS_ID:-unknown}"
echo "os_version=${OS_VERSION:-unknown}"

echo "===KYUU_SECTION:passwd==="
if [ -r "/etc/passwd" ]; then
    cat "/etc/passwd"
fi

echo "===KYUU_SECTION:group==="
if [ -r "/etc/group" ]; then
    cat "/etc/group"
fi

PROTECTED_OUT=""
if [ ! -r "/etc/sudoers" ] && [ -x "/usr/local/bin/kyuu-readonly-collect.sh" ] && command -v sudo >/dev/null 2>&1; then
    PROTECTED_OUT=$(sudo -n /usr/local/bin/kyuu-readonly-collect.sh --read-protected 2>/dev/null || true)
fi

echo "===KYUU_SECTION:sudoers==="
if [ -n "$PROTECTED_OUT" ]; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_SUDOERS===$/ { flag=1; next }
        /^===KYUU_PROTECTED_AUTHORIZED_KEYS===$/ { flag=0 }
        flag { print }
    '
else
    emit_sudoers_files
fi

echo "===KYUU_SECTION:authorized_keys==="
if [ -n "$PROTECTED_OUT" ]; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_AUTHORIZED_KEYS===$/ { flag=1; next }
        flag { print }
    '
else
    emit_authorized_keys_from_passwd
fi

echo "===KYUU_SECTION:lastlog==="
if command -v lastlog >/dev/null 2>&1; then
    lastlog 2>/dev/null || true
elif command -v lastlog2 >/dev/null 2>&1; then
    lastlog2 2>/dev/null || true
fi
if [ -r "/var/log/auth.log" ]; then
    earliest_line=$(head -n 1 "/var/log/auth.log" 2>/dev/null || true)
    if [ -n "$earliest_line" ]; then
        earliest_ts=$(printf '%s\n' "$earliest_line" | awk '{print $1}')
        echo "auth_log_earliest=${earliest_ts}"
    fi
fi

echo "===KYUU_SECTION:packages==="
if [ -r "/var/lib/dpkg/status" ]; then
    echo "manager=dpkg os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    awk '
        /^Package:/ { pkg=$2; ver=""; arch=""; src=""; ok=0 }
        /^Status:.*installed/ { ok=1 }
        /^Architecture:/ { arch=$2 }
        /^Source:/ { src=$2 }
        /^Version:/ { ver=$2 }
        /^$/ {
            if (ok && pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
            pkg=""; ver=""; arch=""; src=""; ok=0
        }
        END {
            if (ok && pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
        }
    ' "/var/lib/dpkg/status"
elif command -v rpm >/dev/null 2>&1; then
    echo "manager=rpm os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n' 2>/dev/null || true
elif [ -r "/etc/apk/world" ] && [ -r "/lib/apk/db/installed" ]; then
    echo "manager=apk os_id=${OS_ID:-unknown} os_version=${OS_VERSION:-unknown}"
    awk -F: '
        /^P:/ { pkg=$2 }
        /^V:/ { ver=$2 }
        /^A:/ { arch=$2 }
        /^o:/ { src=$2 }
        /^$/ {
            if (pkg != "" && ver != "") {
                if (src == "") src = pkg
                printf "%s\t%s\t%s\t%s\n", pkg, ver, arch, src
            }
            pkg=""; ver=""; arch=""; src=""
        }
    ' "/lib/apk/db/installed"
fi

echo "===KYUU_SECTION:listening_sockets==="
if command -v ss >/dev/null 2>&1; then
    ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -tulnpW 2>/dev/null || netstat -tulnp 2>/dev/null || netstat -an 2>/dev/null || true
fi

echo "===KYUU_SECTION:firewall==="
if command -v ufw >/dev/null 2>&1; then
    sudo -n /usr/sbin/ufw status verbose 2>/dev/null || ufw status verbose 2>/dev/null || true
fi
if command -v nft >/dev/null 2>&1; then
    sudo -n /usr/sbin/nft list ruleset 2>/dev/null || nft list ruleset 2>/dev/null || true
elif command -v iptables >/dev/null 2>&1; then
    sudo -n /usr/sbin/iptables -S 2>/dev/null || iptables -S 2>/dev/null || true
fi

echo "===KYUU_SECTION:tunnels==="
found_tunnel=0
if command -v ip >/dev/null 2>&1; then
    ts_addr=$(ip -o -4 addr show dev tailscale0 2>/dev/null | awk '{print $4}' || true)
    if [ -n "$ts_addr" ]; then
        echo "tailscale interface=tailscale0 ipv4=${ts_addr}"
        found_tunnel=1
    fi
    wg_ifaces=$(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}' || true)
    if [ -n "$wg_ifaces" ]; then
        for iface in $wg_ifaces; do
            wg_addr=$(ip -o -4 addr show dev "$iface" 2>/dev/null | awk '{print $4}' || true)
            echo "wireguard interface=${iface} ipv4=${wg_addr:-none}"
            found_tunnel=1
        done
    fi
fi
if command -v pgrep >/dev/null 2>&1 && pgrep -x cloudflared >/dev/null 2>&1; then
    echo "cloudflare_tunnel process=cloudflared status=active"
    found_tunnel=1
fi
if [ "$found_tunnel" -eq 0 ]; then
    echo "none"
fi

sanitize_proxy_stream() {
    sed -E \
        -e 's/((password|passwd|secret|token|api_key|apikey)[[:space:]]*[:=][[:space:]]*)[^[:space:];"#]+/\1[REDACTED_BY_COLLECTOR]/Ig' \
        -e 's#(postgres|postgresql|mysql|redis|mongodb)://([^:/@]+):[^@]+@#\1://\2:[REDACTED_BY_COLLECTOR]@#Ig'
}

echo "===KYUU_SECTION:proxy_configs==="
printed_proxy=0
for rel_cfg in \
    "/etc/caddy/Caddyfile" \
    "/etc/nginx/nginx.conf" \
    "/etc/traefik/traefik.yml" \
    "/data/coolify/proxy/traefik.yml" \
    "/data/coolify/proxy/dynamic/routes.yml"
do
    if [ -f "$rel_cfg" ] && [ -r "$rel_cfg" ]; then
        echo "[${rel_cfg}]"
        sanitize_proxy_stream < "$rel_cfg"
        printed_proxy=1
    fi
done
if [ "$printed_proxy" -eq 0 ]; then
    echo "none"
fi

echo "===KYUU_SECTION:env_metadata==="
for env_base in "/data/coolify/applications" "/opt" "/srv"; do
    [ -d "$env_base" ] || continue
    for env_file in "$env_base"/*/.env "$env_base"/.env; do
        [ -f "$env_file" ] || continue
        [ -r "$env_file" ] || continue
        lineno=0
        while IFS= read -r raw_line || [ -n "$raw_line" ]; do
            lineno=$((lineno + 1))
            case "$raw_line" in
                ""|\#*|[[:space:]]\#*) continue ;;
            esac
            case "$raw_line" in
                *=*)
                    key_part=$(printf '%s' "$raw_line" | sed -E 's/^[[:space:]]*export[[:space:]]+//; s/=.*$//')
                    val_part=$(printf '%s' "$raw_line" | sed -E 's/^[^=]*=//; s/^["'\'']//; s/["'\'']$//')
                    if [ -n "$key_part" ] && [ -n "$val_part" ]; then
                        val_hash=$(printf '%s' "$val_part" | sha256_stdin)
                        printf '%s:%d:%s:sha256=%s\n' "$env_file" "$lineno" "$key_part" "$val_hash"
                    fi
                    ;;
            esac
        done < "$env_file"
    done
done

echo "===KYUU_SECTION:credential_files==="
if [ -n "$PROTECTED_OUT" ] && printf '%s\n' "$PROTECTED_OUT" | grep -q '^===KYUU_PROTECTED_CREDENTIAL_FILES===$'; then
    printf '%s\n' "$PROTECTED_OUT" | awk '
        /^===KYUU_PROTECTED_CREDENTIAL_FILES===$/ { flag=1; next }
        /^===KYUU_PROTECTED_SUDOERS===$/ { flag=0 }
        flag { print }
    '
else
    CRED_SCAN_MODE="user"
    if [ "$(id -u 2>/dev/null || echo 1)" = "0" ]; then
        CRED_SCAN_MODE="root"
    fi
    emit_credential_files "" "/etc/passwd" "$CRED_SCAN_MODE"
fi

echo "===KYUU_END==="
`

// DefaultMinimalForensicScript is a strictly read-only fallback POSIX DFIR script used when
// StreamForensic is called without an external scripts/kyuu-forensic-collect.sh payload.
// Performs zero filesystem writes and emits ===KYUU_FORENSIC:<section>=== blocks.
const DefaultMinimalForensicScript = `#!/bin/sh
set -eu
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH
LC_ALL=C
export LC_ALL

echo "===KYUU_FORENSIC:meta==="
echo "host=$(hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
echo "uname=$(uname -a 2>/dev/null || echo unknown)"
if [ -r "/proc/sys/kernel/random/boot_id" ]; then
    echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
fi
echo "started_at=$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || echo unknown)"

echo "===KYUU_FORENSIC:processes==="
ps -eo pid,ppid,uid,user,etime,comm,args 2>/dev/null || ps aux 2>/dev/null || true

echo "===KYUU_FORENSIC:network_sockets==="
if command -v ss >/dev/null 2>&1; then
    ss -tupna 2>/dev/null || ss -tuna 2>/dev/null || true
elif command -v netstat >/dev/null 2>&1; then
    netstat -tupna 2>/dev/null || netstat -an 2>/dev/null || true
fi

echo "===KYUU_FORENSIC:kernel_ebpf==="
if [ -r "/proc/modules" ]; then
    cat "/proc/modules"
fi

echo "===KYUU_FORENSIC:persistence==="
if [ -r "/etc/ld.so.preload" ]; then
    echo "[/etc/ld.so.preload]"
    cat "/etc/ld.so.preload"
fi
if [ -r "/etc/crontab" ]; then
    echo "[/etc/crontab]"
    cat "/etc/crontab"
fi

echo "===KYUU_FORENSIC:auth_timeline==="
if command -v last >/dev/null 2>&1; then
    last -n 25 2>/dev/null || true
fi
echo "===KYUU_FORENSIC_END==="
`
