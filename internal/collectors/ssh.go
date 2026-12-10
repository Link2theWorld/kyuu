package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	// DefaultSSHCollectorUser is the restricted forced-command SSH account.
	DefaultSSHCollectorUser = "kyuu-ro"
	// DefaultSSHCollectorCommand is the fixed read-only collection script path.
	DefaultSSHCollectorCommand = "/usr/local/bin/kyuu-readonly-collect.sh"
	maxSSHOutputBytes          = 32 << 20 // 32 MiB stdout safety cap
)

var (
	// ErrVaultRequired is returned when an SSH target requires a private key from Vault but Vault is nil.
	ErrVaultRequired = errors.New("collectors: encrypted Vault required to resolve SSH private_key_vault_ref")
	// ErrHostKeyVerificationRequired is returned when neither KnownHostsPath nor HostKeyCallback is provided.
	ErrHostKeyVerificationRequired = errors.New("collectors: SSH host key verification required (set known_hosts_path or HostKeyCallback)")
)

// SSHCollector connects over SSH using the restricted kyuu-ro forced-command key from security.Vault,
// parses ===KYUU_SECTION:...=== output, and optionally queries the read-only docker-socket-proxy.
type SSHCollector struct {
	Vault           *security.Vault
	HostKeyCallback ssh.HostKeyCallback
	DialContext     func(ctx context.Context, network, addr string) (net.Conn, error)
	ConnectTimeout  time.Duration
	DockerClient    *DockerProxyCollector
}

// NewSSHCollector constructs a read-only SSHCollector backed by security.Vault.
func NewSSHCollector(vault *security.Vault) *SSHCollector {
	return &SSHCollector{
		Vault:          vault,
		ConnectTimeout: 15 * time.Second,
		DockerClient:   NewDockerProxyCollector(nil),
	}
}

// ID returns the collector plugin identifier.
func (c *SSHCollector) ID() string { return "ssh" }

// Collect connects to target over SSH, reads the forced-command collector output, and emits canonical Facts.
func (c *SSHCollector) Collect(ctx context.Context, target core.TargetConfig) ([]core.Fact, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host := strings.TrimSpace(target.Host)
	if host == "" {
		host = strings.TrimSpace(target.PublicIP)
	}
	if host == "" {
		return nil, fmt.Errorf("collectors: ssh target %q missing host", target.ID)
	}
	if _, err := core.NormalizePlatform(target.Platform); err != nil {
		return nil, err
	}
	if c.Vault == nil {
		return nil, ErrVaultRequired
	}
	vaultRef := strings.TrimSpace(target.PrivateKeyVaultRef)
	if vaultRef == "" {
		return nil, fmt.Errorf("collectors: ssh target %q missing private_key_vault_ref", target.ID)
	}
	pemKey, err := c.Vault.Get(vaultRef)
	if err != nil {
		return nil, fmt.Errorf("collectors: load ssh key %q from vault: %w", vaultRef, err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(pemKey))
	if err != nil {
		return nil, fmt.Errorf("collectors: parse ssh private key for %q: %w", target.ID, err)
	}

	hkCallback, knownHosts, err := c.resolveHostKeyCallback(target)
	if err != nil {
		return nil, err
	}

	user := strings.TrimSpace(target.SSHUser)
	if user == "" {
		user = DefaultSSHCollectorUser
	}
	port := target.SSHPort
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	timeout := c.ConnectTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hkCallback,
		Timeout:         timeout,
	}

	rawConn, err := c.dial(ctx, addr, timeout)
	if err != nil {
		return nil, fmt.Errorf("collectors: dial ssh %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	}
	if knownHosts != nil {
		sshCfg.HostKeyAlgorithms = knownHosts.HostKeyAlgorithms(addr, rawConn.RemoteAddr())
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("collectors: ssh handshake %s: %w", addr, err)
	}
	client := ssh.NewClient(clientConn, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("collectors: open ssh session %s: %w", addr, err)
	}
	defer sess.Close()

	// Windows OpenSSH: stream the PowerShell collector over stdin (or run the forced command,
	// which ignores stdin). Other servers run the fixed forced-command collector path.
	windows, _ := core.UseWindowsCollector(target.Platform, string(clientConn.ServerVersion()))
	command := DefaultSSHCollectorCommand
	var stdinPipe io.WriteCloser
	if windows {
		command = WindowsCollectorCommand
		if stdinPipe, err = sess.StdinPipe(); err != nil {
			return nil, err
		}
	}

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderrBuf bytes.Buffer
	sess.Stderr = &stderrBuf

	if err := sess.Start(command); err != nil {
		return nil, fmt.Errorf("collectors: start readonly collector on %s: %w", addr, err)
	}
	if stdinPipe != nil {
		go func() {
			_, _ = io.WriteString(stdinPipe, WindowsBootstrap())
			_ = stdinPipe.Close()
		}()
	}
	outBytes, readErr := io.ReadAll(io.LimitReader(stdoutPipe, maxSSHOutputBytes))
	waitErr := sess.Wait()
	if readErr != nil {
		return nil, fmt.Errorf("collectors: read ssh stdout from %s: %w", addr, readErr)
	}
	if waitErr != nil && !bytes.Contains(outBytes, []byte("===KYUU_END===")) {
		return nil, fmt.Errorf("collectors: ssh collector on %s failed: %w (%s)",
			addr, waitErr, core.SanitizeUntrustedText(stderrBuf.String(), 160))
	}

	facts, err := ParseCollectorOutput(c.ID(), target, string(outBytes))
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(target.DockerProxyURL) != "" {
		dc := c.DockerClient
		if dc == nil {
			dc = NewDockerProxyCollector(nil)
		}
		dFacts, dErr := dc.Collect(ctx, target)
		if dErr != nil {
			return nil, dErr
		}
		facts = mergeContainerFacts(facts, dFacts)
	}

	return facts, nil
}

func (c *SSHCollector) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

// resolveHostKeyCallback returns the host key callback for target. When verification comes from a
// known_hosts file, the parsed file is returned too so the caller can restrict HostKeyAlgorithms.
func (c *SSHCollector) resolveHostKeyCallback(target core.TargetConfig) (ssh.HostKeyCallback, *KnownHosts, error) {
	if strings.TrimSpace(target.KnownHostsPath) != "" {
		kh, err := LoadKnownHosts(target.KnownHostsPath)
		if err != nil {
			return nil, nil, err
		}
		return kh.HostKeyCallback(), kh, nil
	}
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil, nil
	}
	return nil, nil, ErrHostKeyVerificationRequired
}

// KnownHosts is a parsed OpenSSH known_hosts file used for strict host key verification.
// @cert-authority lines are ignored; @revoked keys are always rejected.
type KnownHosts struct {
	path    string
	entries []knownHostEntry
}

type knownHostEntry struct {
	hosts   []string
	pubKey  ssh.PublicKey
	revoked bool
}

// LoadKnownHosts reads and parses an OpenSSH known_hosts file.
func LoadKnownHosts(path string) (*KnownHosts, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("collectors: read known_hosts %q: %w", path, err)
	}
	kh := &KnownHosts{path: path}
	rest := raw
	for len(rest) > 0 {
		marker, hosts, pubKey, _, next, pErr := ssh.ParseKnownHosts(rest)
		if errors.Is(pErr, io.EOF) {
			break
		}
		if pErr != nil {
			return nil, fmt.Errorf("collectors: parse known_hosts %q: %w", path, pErr)
		}
		rest = next
		if marker == "cert-authority" {
			continue
		}
		kh.entries = append(kh.entries, knownHostEntry{
			hosts:   hosts,
			pubKey:  pubKey,
			revoked: marker == "revoked",
		})
	}
	return kh, nil
}

// KnownHostsCallback builds a strict ssh.HostKeyCallback from an OpenSSH known_hosts file using stdlib + x/crypto/ssh.
// Callers that build an ssh.ClientConfig should prefer LoadKnownHosts and also set
// ClientConfig.HostKeyAlgorithms from KnownHosts.HostKeyAlgorithms, otherwise the server may present a
// key type that is not listed (for example ECDSA when only ssh-ed25519 is pinned) and fail as a mismatch.
func KnownHostsCallback(path string) (ssh.HostKeyCallback, error) {
	kh, err := LoadKnownHosts(path)
	if err != nil {
		return nil, err
	}
	return kh.HostKeyCallback(), nil
}

// HostKeyCallback returns a strict callback: the presented key must equal a non-revoked entry for the host.
func (k *KnownHosts) HostKeyCallback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		candidates := normalizeKnownHostTokens(hostname, remote)
		keyBytes := key.Marshal()
		matchedHost := false
		accepted := false

		for _, e := range k.entries {
			if !knownHostsEntryMatches(e.hosts, candidates) {
				continue
			}
			matchedHost = true
			if bytes.Equal(e.pubKey.Marshal(), keyBytes) {
				if e.revoked {
					return fmt.Errorf("collectors: ssh host key for %s is revoked in known_hosts", hostname)
				}
				accepted = true
			}
		}
		if accepted {
			return nil
		}
		if matchedHost {
			return fmt.Errorf("collectors: ssh host key mismatch for %s", hostname)
		}
		return fmt.Errorf("collectors: unknown ssh host %s (not present in %s)", hostname, k.path)
	}
}

// HostKeyAlgorithms returns the host key algorithms to offer when connecting to hostname (the address
// passed to ssh.NewClientConn) from remote: those of the non-revoked entries that match the host, in
// file order, with SHA-1 ssh-rsa variants last. It returns nil when no entry matches, so the default
// negotiation runs and the callback reports the host as unknown.
func (k *KnownHosts) HostKeyAlgorithms(hostname string, remote net.Addr) []string {
	candidates := normalizeKnownHostTokens(hostname, remote)
	var preferred, legacy []string
	for _, e := range k.entries {
		if e.revoked || !knownHostsEntryMatches(e.hosts, candidates) {
			continue
		}
		for _, algo := range hostKeyAlgorithmsForKeyType(e.pubKey.Type()) {
			if algo == ssh.KeyAlgoRSA || algo == ssh.CertAlgoRSAv01 {
				legacy = appendUniqueString(legacy, algo)
			} else {
				preferred = appendUniqueString(preferred, algo)
			}
		}
	}
	return append(preferred, legacy...)
}

// hostKeyAlgorithmsForKeyType maps a public key format (ssh.PublicKey.Type) to the host key signature
// algorithms that can verify it, in preference order (RFC 8332 for RSA).
func hostKeyAlgorithmsForKeyType(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01}
	default:
		return []string{keyType}
	}
}

func normalizeKnownHostTokens(hostname string, remote net.Addr) []string {
	var out []string
	addHostPort := func(hp string) {
		if hp == "" {
			return
		}
		out = appendUniqueString(out, hp)
		h, p, err := net.SplitHostPort(hp)
		if err == nil {
			if p == "22" {
				out = appendUniqueString(out, h)
			}
			out = appendUniqueString(out, fmt.Sprintf("[%s]:%s", h, p))
		}
	}
	addHostPort(hostname)
	if remote != nil {
		addHostPort(remote.String())
	}
	return out
}

func knownHostsEntryMatches(entryHosts, candidates []string) bool {
	for _, eh := range entryHosts {
		if eh == "*" {
			return true
		}
		for _, c := range candidates {
			if strings.EqualFold(eh, c) {
				return true
			}
		}
	}
	return false
}
