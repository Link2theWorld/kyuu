package target_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Link2theWorld/kyuu/internal/target"
)

// startMultiKeyTargetSSHServer runs an SSH server that, like a stock OpenSSH install, holds both ECDSA
// and Ed25519 host keys and answers exec requests with sampleSnapshotOutput. It returns the port and a
// counter of accepted TCP connections (one per client handshake).
func startMultiKeyTargetSSHServer(t *testing.T, edHost, ecHost ssh.Signer, clientPub ssh.PublicKey) (string, *atomic.Int32) {
	t.Helper()
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	srvCfg.AddHostKey(ecHost)
	srvCfg.AddHostKey(edHost)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	conns := &atomic.Int32{}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, hErr := ssh.NewServerConn(c, srvCfg)
				if hErr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						return
					}
					go func() {
						defer ch.Close()
						for r := range chReqs {
							if r.Type == "exec" {
								_ = r.Reply(true, nil)
								_, _ = io.Copy(io.Discard, ch)
								_, _ = io.WriteString(ch, sampleSnapshotOutput)
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							}
							if r.WantReply {
								_ = r.Reply(false, nil)
							}
						}
					}()
				}
			}(c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	return portStr, conns
}

func testECDSAHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecHost, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	return ecHost
}

// Regression: the agentless/enforce/forensics SSH path must negotiate the key type pinned in
// known_hosts, so an ed25519-only file works against a server that also has an ECDSA host key.
func TestEphemeralSSHCollector_Ed25519OnlyKnownHostsAgainstMultiKeyServer(t *testing.T) {
	edHost, _ := generateEd25519KeyPEM(t)
	ecHost := testECDSAHostKey(t)
	clientSigner, clientPEM := generateEd25519KeyPEM(t)
	portStr, _ := startMultiKeyTargetSSHServer(t, edHost, ecHost, clientSigner.PublicKey())

	spec, err := target.Resolve("triage@127.0.0.1:" + portStr)
	if err != nil {
		t.Fatal(err)
	}
	hostToken := "[127.0.0.1]:" + portStr
	collect := func(hostField string, hostKey ssh.PublicKey) error {
		khPath := filepath.Join(t.TempDir(), "known_hosts")
		line := hostField + " " + string(ssh.MarshalAuthorizedKey(hostKey))
		if err := os.WriteFile(khPath, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		col := target.NewEphemeralSSHCollector(nil)
		col.UseSSHAgent = false
		col.PrivateKeyPEM = clientPEM
		col.KnownHostsPath = khPath
		facts, err := col.CollectSpec(context.Background(), spec)
		if err == nil && len(facts) == 0 {
			t.Fatalf("expected facts from live SSH session")
		}
		return err
	}

	if err := collect(hostToken, edHost.PublicKey()); err != nil {
		t.Fatalf("ed25519-only known_hosts: CollectSpec failed: %v", err)
	}
	// HashKnownHosts yes (the Ubuntu/Debian default) writes |1|salt|hash host fields.
	if err := collect(knownhosts.HashHostname(hostToken), edHost.PublicKey()); err != nil {
		t.Fatalf("hashed ed25519-only known_hosts: CollectSpec failed: %v", err)
	}
	otherEd, _ := generateEd25519KeyPEM(t)
	if err := collect(hostToken, otherEd.PublicKey()); err == nil || !strings.Contains(err.Error(), "host key mismatch") || strings.Contains(err.Error(), "ssh-keyscan") {
		t.Fatalf("expected host key mismatch without a command to add the key, got %v", err)
	}
	if err := collect("192.0.2.1", edHost.PublicKey()); err == nil || !strings.Contains(err.Error(), "unknown ssh host 127.0.0.1:"+portStr+": run `ssh-keyscan -p "+portStr+" 127.0.0.1 >> ") {
		t.Fatalf("expected the command for an unknown host, got %v", err)
	}
}

func TestEphemeralSSHCollector_MissingKnownHostsSaysWhatToDo(t *testing.T) {
	_, clientPEM := generateEd25519KeyPEM(t)
	spec, err := target.Resolve("triage@192.0.2.10:2222")
	if err != nil {
		t.Fatal(err)
	}
	collect := func(khPath string) error {
		col := target.NewEphemeralSSHCollector(nil)
		col.UseSSHAgent = false
		col.PrivateKeyPEM = clientPEM
		col.KnownHostsPath = khPath
		_, err := col.CollectSpec(context.Background(), spec)
		return err
	}
	err = collect("")
	if !errors.Is(err, target.ErrSSHHostKeyVerificationRequired) ||
		!strings.Contains(err.Error(), "run `ssh-keyscan -p 2222 192.0.2.10 >> ~/.ssh/known_hosts`") || !strings.Contains(err.Error(), "--known-hosts") {
		t.Errorf("no known_hosts file: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "known_hosts")
	err = collect(missing)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "run `ssh-keyscan -p 2222 192.0.2.10 >> "+missing+"`") {
		t.Errorf("missing known_hosts file: %v", err)
	}
}

func TestEphemeralSSHCollector_MissingKeySaysWhatToDo(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	spec, err := target.Resolve("kyuu-ro@192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	_, err = target.NewEphemeralSSHCollector(nil).CollectSpec(context.Background(), spec)
	if !errors.Is(err, target.ErrSSHAuthRequired) || !strings.HasSuffix(err.Error(), "pass --ssh-key <path>, or add the server with kyuu init") {
		t.Errorf("no key: %v", err)
	}
}

// Regression: --host-key-fp pins one SHA256 fingerprint without a key type. A server holding ECDSA and
// Ed25519 keys presents ECDSA by default, so an ed25519 pin must be retried per key family.
func TestEphemeralSSHCollector_FingerprintPinAgainstMultiKeyServer(t *testing.T) {
	edHost, _ := generateEd25519KeyPEM(t)
	ecHost := testECDSAHostKey(t)
	clientSigner, clientPEM := generateEd25519KeyPEM(t)
	portStr, conns := startMultiKeyTargetSSHServer(t, edHost, ecHost, clientSigner.PublicKey())

	spec, err := target.Resolve("triage@127.0.0.1:" + portStr)
	if err != nil {
		t.Fatal(err)
	}
	collect := func(fp string, keyPEM []byte) (int32, error) {
		conns.Store(0)
		col := target.NewEphemeralSSHCollector(nil)
		col.UseSSHAgent = false
		col.PrivateKeyPEM = keyPEM
		col.TrustedHostKeyFingerprint = fp
		facts, err := col.CollectSpec(context.Background(), spec)
		if err == nil && len(facts) == 0 {
			t.Fatalf("expected facts from live SSH session")
		}
		return conns.Load(), err
	}

	edFP := ssh.FingerprintSHA256(edHost.PublicKey())
	if n, err := collect(edFP, clientPEM); err != nil {
		t.Fatalf("ed25519 fingerprint pin: CollectSpec failed: %v", err)
	} else if n != 2 {
		t.Fatalf("ed25519 fingerprint pin: %d handshakes, want 2 (ecdsa, then ed25519)", n)
	}
	if n, err := collect(ssh.FingerprintSHA256(ecHost.PublicKey()), clientPEM); err != nil {
		t.Fatalf("ecdsa fingerprint pin: CollectSpec failed: %v", err)
	} else if n != 1 {
		t.Fatalf("ecdsa fingerprint pin: %d handshakes, want 1", n)
	}

	otherEd, _ := generateEd25519KeyPEM(t)
	n, err := collect(ssh.FingerprintSHA256(otherEd.PublicKey()), clientPEM)
	if !errors.Is(err, target.ErrSSHHostKeyMismatch) || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch, got %v", err)
	}
	if !strings.Contains(err.Error(), edFP) || !strings.Contains(err.Error(), ssh.FingerprintSHA256(ecHost.PublicKey())) {
		t.Fatalf("mismatch error should list the presented keys, got %v", err)
	}
	if n > 4 {
		t.Fatalf("unrelated fingerprint: %d handshakes, want at most 4", n)
	}

	// Errors other than a mismatch are not retried: the ed25519 key matches on the second handshake,
	// then authentication fails and no further family is tried.
	_, wrongClientPEM := generateEd25519KeyPEM(t)
	n, err = collect(edFP, wrongClientPEM)
	if err == nil || errors.Is(err, target.ErrSSHHostKeyMismatch) || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("expected authentication failure, got %v", err)
	}
	if n != 2 {
		t.Fatalf("auth failure: %d handshakes, want 2", n)
	}
}
