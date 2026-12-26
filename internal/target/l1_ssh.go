package target

import (
	"bytes"
	"cmp"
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
	"github.com/Link2theWorld/kyuu/scripts"
)

const (
	// L1SSHCollectorID is the canonical collector identifier for agentless ephemeral SSH collection.
	L1SSHCollectorID = "target.l1_ssh"

	// AgentlessShellStreamCommand runs a script from stdin without writing a file on the target. An
	// account with passwordless sudo runs it as root: the firewall, sudoers and other accounts' keys are
	// readable by root only. sudo gets no stdin in the check, because it would consume the script.
	AgentlessShellStreamCommand = `sh -c 'if [ "$(id -u)" -ne 0 ] && sudo -n true </dev/null >/dev/null 2>&1; then exec sudo -n sh -s; fi; exec sh -s'`

	defaultSSHConnectTimeout = 12 * time.Second
	maxL1SSHOutputBytes      = 32 << 20 // 32 MiB stdout safety bound
)

var (
	// ErrSSHAuthRequired is returned when no private key (Vault, PEM, path) or ssh-agent is available.
	ErrSSHAuthRequired = errors.New("target: no SSH key for the server: pass --ssh-key <path>, or add the server with kyuu init")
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
	return collectors.ParseSSHOutput(collectorID, target, raw)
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
		return "", fmt.Errorf("target: ephemeral ssh collection on %s:%d failed: %w%s", host, port, err, stderrNote(res.Stderr))
	}
	if !strings.Contains(res.Stdout, "===KYUU_META===") {
		return "", fmt.Errorf("target: ephemeral ssh output from %s:%d missing ===KYUU_META=== sentinel%s", host, port, stderrNote(res.Stderr))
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
		return "", fmt.Errorf("target: windows ssh collection on %s:%d failed: %w%s", host, port, err, stderrNote(res.Stderr))
	}
	return "", fmt.Errorf("target: windows ssh output from %s:%d missing ===KYUU_META=== sentinel%s", host, port, stderrNote(res.Stderr))
}

// stderrNote is what a remote command wrote to stderr, as the end of an error text.
func stderrNote(stderr string) string {
	if stderr = core.SanitizeUntrustedText(stderr, 160); stderr != "" {
		return " (" + stderr + ")"
	}
	return ""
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
		return nil, fmt.Errorf("target: forensic ssh stream on %s:%d failed: %w%s", host, port, err, stderrNote(res.Stderr))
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
	ctx, cancel := context.WithTimeout(ctx, collectors.MaxSSHCollection)
	defer cancel()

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
		return res, fmt.Errorf("target: read ssh stdout from %s: %w", addr, cmp.Or(ctx.Err(), readErr))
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
		client, err := collectors.SSHHandshake(ctx, rawConn, addr, &attempt)
		if err != nil {
			var hostKeyErr *collectors.HostKeyError
			if errors.As(err, &hostKeyErr) {
				return nil, presented, hostKeyErr
			}
			return nil, presented, fmt.Errorf("target: ssh handshake %s: %w", addr, cmp.Or(ctx.Err(), err))
		}
		return client, nil, nil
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

// DefaultReadOnlyCollectScript is the read-only host collector, streamed to sh over SSH. It writes no
// file, starts and stops nothing, and never prints a secret value.
var DefaultReadOnlyCollectScript = scripts.ReadonlyCollect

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
