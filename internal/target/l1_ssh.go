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
	ErrSSHHostKeyVerificationRequired = errors.New("target: SSH host key verification required (set KnownHostsPath, TrustedHostKeyFingerprint, or HostKeyCallback)")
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
}

// SSHExecResult holds bounded stdout/stderr output from an SSH session.
type SSHExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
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
	tryForcedFirst := !c.ForceStdinStream && (c.PreferForcedCommand || user == collectors.DefaultSSHCollectorUser)
	if tryForcedFirst {
		res, err := c.execSSH(ctx, target, SSHExecRequest{
			TargetID: target.ID,
			Host:     host,
			Port:     port,
			User:     user,
			Command:  collectors.DefaultSSHCollectorCommand,
			Stdin:    nil,
		})
		if errors.Is(err, ErrSSHOutputLimitExceeded) {
			return "", err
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
	res, err := c.execSSH(ctx, target, SSHExecRequest{
		TargetID: target.ID,
		Host:     host,
		Port:     port,
		User:     user,
		Command:  AgentlessShellStreamCommand,
		Stdin:    strings.NewReader(script),
	})
	if errors.Is(err, ErrSSHOutputLimitExceeded) {
		return "", err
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

	hkCallback, err := c.resolveHostKeyCallback(target)
	if err != nil {
		return SSHExecResult{}, err
	}

	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultSSHConnectTimeout
	}
	addr := net.JoinHostPort(req.Host, strconv.Itoa(req.Port))

	sshCfg := &ssh.ClientConfig{
		User:            req.User,
		Auth:            authMethods,
		HostKeyCallback: hkCallback,
		Timeout:         timeout,
	}

	rawConn, err := c.dial(ctx, addr, timeout)
	if err != nil {
		return SSHExecResult{}, fmt.Errorf("target: dial ssh %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return SSHExecResult{}, fmt.Errorf("target: ssh handshake %s: %w", addr, err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return SSHExecResult{}, fmt.Errorf("target: open ssh session %s: %w", addr, err)
	}
	defer sess.Close()

	var stdinPipe io.WriteCloser
	if req.Stdin != nil {
		stdinPipe, err = sess.StdinPipe()
		if err != nil {
			return SSHExecResult{}, err
		}
	}

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return SSHExecResult{}, err
	}
	stderrBuf := newBoundedDiscardWriter(maxL1SSHOutputBytes)
	sess.Stderr = stderrBuf

	if err := sess.Start(req.Command); err != nil {
		return SSHExecResult{}, fmt.Errorf("target: start ssh command on %s: %w", addr, err)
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
		Stdout:   string(outBytes),
		Stderr:   stderrBuf.String(),
		ExitCode: exitCode,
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

func (c *EphemeralSSHCollector) resolveHostKeyCallback(target core.TargetConfig) (ssh.HostKeyCallback, error) {
	if fp := strings.TrimSpace(c.TrustedHostKeyFingerprint); fp != "" {
		return FingerprintHostKeyCallback(fp)
	}
	khPath := strings.TrimSpace(target.KnownHostsPath)
	if khPath == "" {
		khPath = strings.TrimSpace(c.KnownHostsPath)
	}
	if khPath != "" {
		return collectors.KnownHostsCallback(khPath)
	}
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil
	}
	return nil, ErrSSHHostKeyVerificationRequired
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
    netstat -tulnp 2>/dev/null || netstat -an 2>/dev/null || true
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
