package collectors

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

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
	// MaxSSHCollection limits one connection. The script takes seconds, and minutes on a slow disk.
	MaxSSHCollection = 5 * time.Minute
)

var (
	// ErrVaultRequired is returned when an SSH target requires a private key from Vault but Vault is nil.
	ErrVaultRequired = errors.New("collectors: encrypted Vault required to resolve SSH private_key_vault_ref")
	// ErrHostKeyVerificationRequired is returned when neither KnownHostsPath nor HostKeyCallback is provided.
	ErrHostKeyVerificationRequired = errors.New("collectors: target has no known_hosts_path")
)

// DefaultKnownHostsPath is the known_hosts file OpenSSH keeps for the current user.
const DefaultKnownHostsPath = "~/.ssh/known_hosts"

// HostKeyError reports a server key that the known_hosts file does not confirm.
type HostKeyError struct {
	Addr    string // dialed host:port
	Path    string // known_hosts file
	Changed bool   // the file lists another key for this host
}

func (e *HostKeyError) Error() string {
	if e.Changed {
		return fmt.Sprintf("collectors: ssh host key mismatch for %s: the server's key is not the one in %s; find out why it changed before connecting", e.Addr, e.Path)
	}
	return fmt.Sprintf("collectors: unknown ssh host %s: %s", e.Addr, KnownHostsSteps(e.Addr, e.Path))
}

// KnownHostsSteps says how to add the host key of addr (host:port) to the known_hosts file path.
func KnownHostsSteps(addr, path string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "22"
	}
	return fmt.Sprintf("run `ssh-keyscan -p %s %s >> %s`, then compare the fingerprint with the server's", port, shellWord(host), shellWord(path))
}

// shellWord quotes s for a POSIX shell when it has characters a shell would interpret.
func shellWord(s string) string {
	plain := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_-./:@%+=,~", r)
	}
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !plain(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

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
	ctx, cancel := context.WithTimeout(ctx, MaxSSHCollection)
	defer cancel()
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

	port := target.SSHPort
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	hkCallback, knownHosts, err := c.resolveHostKeyCallback(target, addr)
	if err != nil {
		return nil, err
	}

	user := strings.TrimSpace(target.SSHUser)
	if user == "" {
		user = DefaultSSHCollectorUser
	}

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
	// The end of ctx closes the connection, and is then the reason for what fails.
	why := func(err error) error {
		if lost := (*ssh.ExitMissingError)(nil); errors.As(err, &lost) {
			err = errors.New("connection lost")
		}
		return cmp.Or(ctx.Err(), err)
	}
	if knownHosts != nil {
		sshCfg.HostKeyAlgorithms = knownHosts.HostKeyAlgorithms(addr, rawConn.RemoteAddr())
	}
	client, err := SSHHandshake(ctx, rawConn, addr, sshCfg)
	if err != nil {
		var hostKeyErr *HostKeyError
		if errors.As(err, &hostKeyErr) {
			return nil, hostKeyErr
		}
		return nil, fmt.Errorf("collectors: ssh handshake %s: %w", addr, why(err))
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("collectors: open ssh session %s: %w", addr, why(err))
	}
	defer sess.Close()

	// Windows OpenSSH: stream the PowerShell collector over stdin (or run the forced command,
	// which ignores stdin). Other servers run the fixed forced-command collector path.
	windows, _ := core.UseWindowsCollector(target.Platform, string(client.ServerVersion()))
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
		return nil, fmt.Errorf("collectors: start readonly collector on %s: %w", addr, why(err))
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
		return nil, fmt.Errorf("collectors: read ssh stdout from %s: %w", addr, why(readErr))
	}
	if waitErr != nil && !bytes.Contains(outBytes, []byte("===KYUU_END===")) {
		return nil, fmt.Errorf("collectors: ssh collector on %s failed: %w (%s)",
			addr, why(waitErr), core.SanitizeUntrustedText(stderrBuf.String(), 160))
	}

	facts, err := ParseSSHOutput(c.ID(), target, string(outBytes))
	if err != nil {
		return nil, err
	}
	markOwnKey(facts, ssh.FingerprintSHA256(signer.PublicKey()))
	if ref := strings.TrimSpace(target.EnforceKeyVaultRef); ref != "" {
		if pemKey, err := c.Vault.Get(ref); err == nil {
			if writer, err := ssh.ParsePrivateKey([]byte(pemKey)); err == nil {
				markOwnKey(facts, ssh.FingerprintSHA256(writer.PublicKey()))
			}
		}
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

// markOwnKey tells a key that kyuu logs in with from the others.
func markOwnKey(facts []core.Fact, fingerprint string) {
	for i := range facts {
		if f := &facts[i]; f.Kind == FactHostAuthKey && f.Data["fingerprint"] == fingerprint {
			f.Data["used_by_kyuu"] = true
			f.ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
		}
	}
}

// SSHHandshake opens an SSH connection on conn and closes conn when ctx ends, so that a server that stops answering
// does not hold up the caller. The ssh package applies cfg.Timeout to dialing only. The handshake gets longer than
// that: the server may look up the name of the client, and a hardware key waits for a touch.
func SSHHandshake(ctx context.Context, conn net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(4 * cfg.Timeout))
	heard := &heardConn{Conn: conn}
	c, chans, reqs, err := ssh.NewClientConn(heard, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	go hangUpWhenSilent(client, heard, cfg.Timeout)
	return client, nil
}

// heardConn knows when the last byte came.
type heardConn struct {
	net.Conn
	last atomic.Int64
}

func (c *heardConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

func (c *heardConn) silence() time.Duration { return time.Since(time.Unix(0, c.last.Load())) }

// hangUpWhenSilent closes the connection of a server that is gone, such as after a change of the network. A script can take
// minutes: sshd answers beside it. On a slow line the answer waits behind the output of the script, which is a sign of life too.
func hangUpWhenSilent(client *ssh.Client, conn *heardConn, every time.Duration) {
	over := make(chan struct{})
	go func() {
		defer close(over)
		_ = client.Wait()
	}()
	var asked atomic.Bool
	for {
		select {
		case <-over:
			return
		case <-time.After(every):
		}
		switch silence := conn.silence(); {
		case silence >= 3*every:
			_ = client.Close()
			return
		case silence >= every && !asked.Swap(true):
			go func() {
				_, _, _ = client.SendRequest("keepalive@openssh.com", true, nil)
				asked.Store(false)
			}()
		}
	}
}

func (c *SSHCollector) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, "tcp", addr)
	}
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

// resolveHostKeyCallback returns the host key callback for target, dialed at addr. When verification
// comes from a known_hosts file, the parsed file is returned too so the caller can restrict
// HostKeyAlgorithms.
func (c *SSHCollector) resolveHostKeyCallback(target core.TargetConfig, addr string) (ssh.HostKeyCallback, *KnownHosts, error) {
	if path := strings.TrimSpace(target.KnownHostsPath); path != "" {
		kh, err := LoadKnownHostsFor(addr, path)
		if err != nil {
			return nil, nil, err
		}
		return kh.HostKeyCallback(), kh, nil
	}
	if c.HostKeyCallback != nil {
		return c.HostKeyCallback, nil, nil
	}
	return nil, nil, fmt.Errorf("%w: %s and set known_hosts_path in kyuu.yaml", ErrHostKeyVerificationRequired, KnownHostsSteps(addr, DefaultKnownHostsPath))
}

// KnownHosts is a parsed OpenSSH known_hosts file used for strict host key verification.
// Host fields may be hashed (HashKnownHosts) or use OpenSSH patterns (*, ?, !negation).
// @cert-authority lines are ignored; @revoked keys are always rejected.
type KnownHosts struct {
	path    string
	entries []knownHostEntry
}

type knownHostEntry struct {
	patterns []knownHostPattern
	pubKey   ssh.PublicKey
	revoked  bool
}

// knownHostPattern is one comma-separated element of a known_hosts host field: a hashed
// |1|salt|hash entry or an OpenSSH pattern with * and ? wildcards, optionally negated with !.
type knownHostPattern struct {
	negate bool
	glob   string
	salt   []byte
	hash   []byte
}

// ExpandHome replaces a leading ~ in path with the home directory of the current user.
func ExpandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[1:])
}

// LoadKnownHostsFor is LoadKnownHosts for a connection to addr (host:port): when the file does not
// exist, the error says how to create it.
func LoadKnownHostsFor(addr, path string) (*KnownHosts, error) {
	path = ExpandHome(path)
	kh, err := LoadKnownHosts(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("collectors: known_hosts: %w: %s", fs.ErrNotExist, KnownHostsSteps(addr, path))
	}
	return kh, err
}

// LoadKnownHosts reads and parses an OpenSSH known_hosts file. A leading ~ is the home directory.
func LoadKnownHosts(path string) (*KnownHosts, error) {
	path = ExpandHome(path)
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
			patterns: parseKnownHostPatterns(hosts),
			pubKey:   pubKey,
			revoked:  marker == "revoked",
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
		candidates := knownHostCandidates(hostname, remote)
		keyBytes := key.Marshal()
		matchedHost := false
		accepted := false

		for _, e := range k.entries {
			if !e.matches(candidates) {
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
			return &HostKeyError{Addr: hostname, Path: k.path, Changed: true}
		}
		return &HostKeyError{Addr: hostname, Path: k.path}
	}
}

// Keys returns the host keys that the file has for hostname (host:port) and that are not revoked.
func (k *KnownHosts) Keys(hostname string) []ssh.PublicKey {
	candidates := knownHostCandidates(hostname, nil)
	var keys []ssh.PublicKey
	for _, e := range k.entries {
		if !e.revoked && e.matches(candidates) {
			keys = append(keys, e.pubKey)
		}
	}
	return keys
}

// HostKeyAlgorithms returns the host key algorithms to offer when connecting to hostname (the address
// passed to ssh.NewClientConn) from remote: those of the non-revoked entries that match the host, in
// file order, with SHA-1 ssh-rsa variants last. It returns nil when no entry matches, so the default
// negotiation runs and the callback reports the host as unknown.
func (k *KnownHosts) HostKeyAlgorithms(hostname string, remote net.Addr) []string {
	candidates := knownHostCandidates(hostname, remote)
	var preferred, legacy []string
	for _, e := range k.entries {
		if e.revoked || !e.matches(candidates) {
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

// knownHostCandidates returns the lowercase tokens known_hosts host patterns are matched against, for
// the dialed hostname and the remote address: "host" for port 22 and "[host]:port" otherwise, as
// OpenSSH writes them (plus "[host]:22", which some tools write for port 22).
func knownHostCandidates(hostname string, remote net.Addr) []string {
	var out []string
	add := func(hp string) {
		if hp == "" {
			return
		}
		h, p, err := net.SplitHostPort(hp)
		if err != nil {
			h, p = strings.TrimSuffix(strings.TrimPrefix(hp, "["), "]"), "22"
		}
		h = strings.ToLower(h)
		if p == "22" {
			out = appendUniqueString(out, h)
		}
		out = appendUniqueString(out, "["+h+"]:"+p)
	}
	add(hostname)
	if remote != nil {
		add(remote.String())
	}
	return out
}

// parseKnownHostPatterns parses the comma-separated host field of a known_hosts line. Malformed
// hashed entries and a bare "!" match nothing, as in OpenSSH.
func parseKnownHostPatterns(hosts []string) []knownHostPattern {
	var out []knownHostPattern
	for _, h := range hosts {
		var p knownHostPattern
		if strings.HasPrefix(h, "!") {
			p.negate = true
			h = h[1:]
		}
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "|") {
			// |1|base64(salt)|base64(HMAC-SHA1(salt, host))
			parts := strings.Split(h, "|")
			if len(parts) != 4 || parts[1] != "1" {
				continue
			}
			salt, sErr := base64.StdEncoding.DecodeString(parts[2])
			hash, hErr := base64.StdEncoding.DecodeString(parts[3])
			if sErr != nil || hErr != nil || len(hash) != sha1.Size {
				continue
			}
			p.salt, p.hash = salt, hash
		} else {
			p.glob = strings.ToLower(h)
		}
		out = append(out, p)
	}
	return out
}

func (p knownHostPattern) matches(token string) bool {
	if p.hash != nil {
		mac := hmac.New(sha1.New, p.salt)
		mac.Write([]byte(token))
		return hmac.Equal(mac.Sum(nil), p.hash)
	}
	return wildcardMatch(p.glob, token)
}

// matches reports whether the entry applies to the host: one of its patterns matches a candidate
// token and none of its negated patterns does (a negated match excludes the whole line).
func (e knownHostEntry) matches(candidates []string) bool {
	matched := false
	for _, p := range e.patterns {
		for _, c := range candidates {
			if !p.matches(c) {
				continue
			}
			if p.negate {
				return false
			}
			matched = true
			break
		}
	}
	return matched
}

// wildcardMatch reports whether s matches the OpenSSH pattern, where * matches any run of characters
// (including none) and ? matches exactly one.
func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	star, starS := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]):
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			star, starS = pi, si
			pi++
		case star >= 0:
			starS++
			pi, si = star+1, starS
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
