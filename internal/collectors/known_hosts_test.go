package collectors_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func testECDSAHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ecdsa signer: %v", err)
	}
	return signer
}

func testRSAHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("rsa signer: %v", err)
	}
	return signer
}

func knownHostsKey(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func writeKnownHostsFile(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	return p
}

func TestKnownHostsHostKeyAlgorithms(t *testing.T) {
	edSigner, _ := generateTestEd25519SSHKey(t)
	ed := knownHostsKey(edSigner.PublicKey())
	ec := knownHostsKey(testECDSAHostSigner(t).PublicKey())
	rs := knownHostsKey(testRSAHostSigner(t).PublicKey())
	rsaAlgos := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	remote := &net.TCPAddr{IP: net.ParseIP("10.10.0.10"), Port: 22}

	cases := []struct {
		name     string
		lines    []string
		hostname string
		remote   net.Addr
		want     []string
	}{
		{"ed25519 only", []string{"10.10.0.10 " + ed}, "10.10.0.10:22", remote, []string{ssh.KeyAlgoED25519}},
		{"ecdsa only", []string{"10.10.0.10 " + ec}, "10.10.0.10:22", remote, []string{ssh.KeyAlgoECDSA256}},
		{"rsa maps to sha2 then ssh-rsa", []string{"10.10.0.10 " + rs}, "10.10.0.10:22", remote, rsaAlgos},
		{"ssh-rsa sorted last", []string{"10.10.0.10 " + rs, "10.10.0.10 " + ed},
			"10.10.0.10:22", remote, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoED25519, ssh.KeyAlgoRSA}},
		{"host not present", []string{"10.10.0.99 " + ed}, "10.10.0.10:22", remote, nil},
		{"revoked excluded", []string{"@revoked 10.10.0.10 " + ec, "10.10.0.10 " + ed}, "10.10.0.10:22", remote, []string{ssh.KeyAlgoED25519}},
		{"only revoked", []string{"@revoked 10.10.0.10 " + ed}, "10.10.0.10:22", remote, nil},
		{"cert-authority excluded", []string{"@cert-authority 10.10.0.10 " + ec, "10.10.0.10 " + ed}, "10.10.0.10:22", remote, []string{ssh.KeyAlgoED25519}},
		{"bracketed port", []string{"[10.10.0.10]:2222 " + ed}, "10.10.0.10:2222", nil, []string{ssh.KeyAlgoED25519}},
		{"bracketed port other port", []string{"[10.10.0.10]:2222 " + ed}, "10.10.0.10:22", nil, nil},
		{"wildcard", []string{"* " + ed}, "10.10.0.10:22", remote, []string{ssh.KeyAlgoED25519}},
		{"host list", []string{"web.internal,10.10.0.10 " + ed}, "web.internal:22", nil, []string{ssh.KeyAlgoED25519}},
		{"match by remote address", []string{"10.10.0.10 " + ed}, "web.internal:22", remote, []string{ssh.KeyAlgoED25519}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kh, err := collectors.LoadKnownHosts(writeKnownHostsFile(t, tc.lines...))
			if err != nil {
				t.Fatalf("LoadKnownHosts: %v", err)
			}
			got := kh.HostKeyAlgorithms(tc.hostname, tc.remote)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("HostKeyAlgorithms(%q) = %v, want %v", tc.hostname, got, tc.want)
			}
		})
	}
}

// Hashed host fields (HashKnownHosts yes, the Ubuntu/Debian default) and OpenSSH host patterns must
// match the same way in the callback and in HostKeyAlgorithms.
func TestKnownHostsHashedAndPatternEntries(t *testing.T) {
	edSigner, _ := generateTestEd25519SSHKey(t)
	ed := knownHostsKey(edSigner.PublicKey())
	remote := &net.TCPAddr{IP: net.ParseIP("10.10.0.10"), Port: 22}

	cases := []struct {
		name     string
		hosts    string
		hostname string
		remote   net.Addr
		match    bool
	}{
		{"hashed host", knownhosts.HashHostname("10.10.0.10"), "10.10.0.10:22", nil, true},
		{"hashed host with port", knownhosts.HashHostname("[10.10.0.10]:2222"), "10.10.0.10:2222", nil, true},
		{"hashed wrong host", knownhosts.HashHostname("10.10.0.10"), "10.10.0.11:22", nil, false},
		{"hashed wrong port", knownhosts.HashHostname("10.10.0.10"), "10.10.0.10:2222", nil, false},
		{"hashed matched by remote address", knownhosts.HashHostname("10.10.0.10"), "web.internal:22", remote, true},
		{"hashed name is case-insensitive", knownhosts.HashHostname("web.internal"), "WEB.Internal:22", nil, true},
		{"malformed hashed entry", "|1|bm90LWJhc2U2NA|!!", "10.10.0.10:22", nil, false},
		{"domain wildcard", "*.example.com", "web.example.com:22", nil, true},
		{"domain wildcard needs a label", "*.example.com", "example.com:22", nil, false},
		{"domain wildcard other port", "*.example.com", "web.example.com:2222", nil, false},
		{"bracketed wildcard with port", "[*.example.com]:2222", "web.example.com:2222", nil, true},
		{"single-character wildcard", "10.10.0.?", "10.10.0.7:22", nil, true},
		{"single-character wildcard is one character", "10.10.0.?", "10.10.0.10:22", nil, false},
		{"negation excludes the line", "!10.10.0.10,10.10.0.*", "10.10.0.10:22", nil, false},
		{"negation after a match", "10.10.0.*,!10.10.0.10", "10.10.0.10:22", nil, false},
		{"negation spares other hosts", "!10.10.0.10,10.10.0.*", "10.10.0.11:22", nil, true},
		{"negation alone matches nothing", "!10.10.0.10", "10.10.0.11:22", nil, false},
		{"negated remote address", "!10.10.0.10,*", "web.internal:22", remote, false},
		{"hashed entry in a list with negation", "!10.10.0.11," + knownhosts.HashHostname("10.10.0.10"), "10.10.0.10:22", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kh, err := collectors.LoadKnownHosts(writeKnownHostsFile(t, tc.hosts+" "+ed))
			if err != nil {
				t.Fatalf("LoadKnownHosts: %v", err)
			}
			algos := kh.HostKeyAlgorithms(tc.hostname, tc.remote)
			cbErr := kh.HostKeyCallback()(tc.hostname, tc.remote, edSigner.PublicKey())
			if tc.match {
				if !slices.Equal(algos, []string{ssh.KeyAlgoED25519}) {
					t.Fatalf("HostKeyAlgorithms(%q) = %v, want [%s]", tc.hostname, algos, ssh.KeyAlgoED25519)
				}
				if cbErr != nil {
					t.Fatalf("callback(%q): %v", tc.hostname, cbErr)
				}
				return
			}
			if algos != nil {
				t.Fatalf("HostKeyAlgorithms(%q) = %v, want nil", tc.hostname, algos)
			}
			if cbErr == nil || !strings.Contains(cbErr.Error(), "unknown ssh host") {
				t.Fatalf("callback(%q): expected unknown ssh host, got %v", tc.hostname, cbErr)
			}
		})
	}
}

func TestKnownHostsCallbackRevokedTakesPrecedence(t *testing.T) {
	edSigner, _ := generateTestEd25519SSHKey(t)
	ed := knownHostsKey(edSigner.PublicKey())
	cb, err := collectors.KnownHostsCallback(writeKnownHostsFile(t, "10.10.0.10 "+ed, "@revoked * "+ed))
	if err != nil {
		t.Fatalf("KnownHostsCallback: %v", err)
	}
	err = cb("10.10.0.10:22", &net.TCPAddr{IP: net.ParseIP("10.10.0.10"), Port: 22}, edSigner.PublicKey())
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked error, got %v", err)
	}
}

// startMultiKeySSHServer runs an SSH server that, like a stock OpenSSH install, has both ECDSA and
// Ed25519 host keys. Exec requests are answered with output.
func startMultiKeySSHServer(t *testing.T, edHost, ecHost ssh.Signer, clientPub ssh.PublicKey, output []byte) (string, int) {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(ecHost)
	cfg.AddHostKey(edHost)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, in, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range in {
							if req.Type == "exec" {
								_ = req.Reply(true, nil)
								_, _ = ch.Write(output)
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}()
				}
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	return host, port
}

// Regression: known_hosts holding only the host's ssh-ed25519 key (ssh-keyscan -t ed25519, or an
// OpenSSH-written ~/.ssh/known_hosts) must not fail as a host key mismatch when the server also has ECDSA.
func TestSSHCollector_Ed25519OnlyKnownHostsAgainstMultiKeyServer(t *testing.T) {
	fixtureOut, err := os.ReadFile(filepath.Join(repoRoot(t), "demo", "fixtures", "host-01", "collector_output.txt"))
	if err != nil {
		t.Fatalf("read collector_output.txt: %v", err)
	}
	edHost, _ := generateTestEd25519SSHKey(t)
	ecHost := testECDSAHostSigner(t)
	clientSigner, clientPEM := generateTestEd25519SSHKey(t)
	host, port := startMultiKeySSHServer(t, edHost, ecHost, clientSigner.PublicKey(), fixtureOut)

	vault := fastTestVault(t)
	if err := vault.Set("ssh-key", clientPEM); err != nil {
		t.Fatalf("vault set: %v", err)
	}
	col := collectors.NewSSHCollector(vault)
	collect := func(knownHosts string) ([]core.Fact, error) {
		return col.Collect(context.Background(), core.TargetConfig{
			ID:                 "host-01",
			Type:               core.TargetTypeSSH,
			Host:               host,
			SSHPort:            port,
			PrivateKeyVaultRef: "ssh-key",
			KnownHostsPath:     knownHosts,
		})
	}
	hostToken := fmt.Sprintf("[%s]:%d", host, port)

	facts, err := collect(writeKnownHostsFile(t, hostToken+" "+knownHostsKey(edHost.PublicKey())))
	if err != nil {
		t.Fatalf("ed25519-only known_hosts: Collect failed: %v", err)
	}
	if len(facts) == 0 {
		t.Fatalf("expected facts from ed25519-only known_hosts collection")
	}

	// HashKnownHosts yes (the Ubuntu/Debian default) writes |1|salt|hash host fields.
	if _, err := collect(writeKnownHostsFile(t, knownhosts.HashHostname(hostToken)+" "+knownHostsKey(edHost.PublicKey()))); err != nil {
		t.Fatalf("hashed ed25519-only known_hosts: Collect failed: %v", err)
	}

	// A different key of the same type is still a hard mismatch.
	otherEd, _ := generateTestEd25519SSHKey(t)
	if _, err := collect(writeKnownHostsFile(t, hostToken+" "+knownHostsKey(otherEd.PublicKey()))); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected host key mismatch, got %v", err)
	}

	// No entry for the host keeps the unknown-host error.
	if _, err := collect(writeKnownHostsFile(t, "[192.0.2.1]:22 "+knownHostsKey(edHost.PublicKey()))); err == nil || !strings.Contains(err.Error(), "unknown ssh host") {
		t.Fatalf("expected unknown ssh host, got %v", err)
	}
}

// Each failed host key check says what to do for that host and port. A changed key gets no command.
func TestHostKeyErrorsSayWhatToDo(t *testing.T) {
	_, clientPEM := generateTestEd25519SSHKey(t)
	vault := fastTestVault(t)
	if err := vault.Set("ssh-key", clientPEM); err != nil {
		t.Fatal(err)
	}
	col := collectors.NewSSHCollector(vault)
	collect := func(host string, port int, knownHosts string) error {
		_, err := col.Collect(context.Background(), core.TargetConfig{
			ID: "web-1", Type: core.TargetTypeSSH, Host: host, SSHPort: port, PrivateKeyVaultRef: "ssh-key", KnownHostsPath: knownHosts,
		})
		return err
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	err := collect("192.0.2.10", 0, "")
	want := "collectors: target has no known_hosts_path: run `ssh-keyscan -p 22 192.0.2.10 >> ~/.ssh/known_hosts`, then compare the fingerprint with the server's and set known_hosts_path in kyuu.yaml"
	if !errors.Is(err, collectors.ErrHostKeyVerificationRequired) || err.Error() != want {
		t.Errorf("no file configured:\n got %v\nwant %s", err, want)
	}

	missing := filepath.Join(home, "my keys", "known_hosts")
	err = collect("2001:db8::10", 2222, "~/my keys/known_hosts")
	want = "collectors: known_hosts: file does not exist: run `ssh-keyscan -p 2222 2001:db8::10 >> '" + missing + "'`, then compare the fingerprint with the server's"
	if !errors.Is(err, fs.ErrNotExist) || err.Error() != want {
		t.Errorf("missing file:\n got %v\nwant %s", err, want)
	}

	edHost, _ := generateTestEd25519SSHKey(t)
	host, port := startMultiKeySSHServer(t, edHost, testECDSAHostSigner(t), edHost.PublicKey(), nil)
	hostToken := fmt.Sprintf("[%s]:%d", host, port)

	other := writeKnownHostsFile(t, "192.0.2.1 "+knownHostsKey(edHost.PublicKey()))
	var hostKeyErr *collectors.HostKeyError
	err = collect(host, port, other)
	want = fmt.Sprintf("collectors: unknown ssh host %s:%d: run `ssh-keyscan -p %d %s >> %s`, then compare the fingerprint with the server's", host, port, port, host, other)
	if !errors.As(err, &hostKeyErr) || hostKeyErr.Changed || err.Error() != want {
		t.Errorf("unknown host:\n got %v\nwant %s", err, want)
	}

	otherEd, _ := generateTestEd25519SSHKey(t)
	changed := writeKnownHostsFile(t, hostToken+" "+knownHostsKey(otherEd.PublicKey()))
	err = collect(host, port, changed)
	want = fmt.Sprintf("collectors: ssh host key mismatch for %s:%d: the server's key is not the one in %s; find out why it changed before connecting", host, port, changed)
	if !errors.As(err, &hostKeyErr) || !hostKeyErr.Changed || err.Error() != want {
		t.Errorf("changed key:\n got %v\nwant %s", err, want)
	}
}

func TestLoadKnownHostsExpandsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	ed, _ := generateTestEd25519SSHKey(t)
	if err := os.WriteFile(filepath.Join(home, "known_hosts"), []byte("192.0.2.10 "+knownHostsKey(ed.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kh, err := collectors.LoadKnownHosts("~/known_hosts")
	if err != nil {
		t.Fatal(err)
	}
	if err := kh.HostKeyCallback()("192.0.2.10:22", nil, ed.PublicKey()); err != nil {
		t.Fatal(err)
	}
}
