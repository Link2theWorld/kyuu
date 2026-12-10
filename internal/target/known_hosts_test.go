package target_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/target"
)

// Regression: the agentless/enforce/forensics SSH path must negotiate the key type pinned in
// known_hosts, so an ed25519-only file works against a server that also has an ECDSA host key.
func TestEphemeralSSHCollector_Ed25519OnlyKnownHostsAgainstMultiKeyServer(t *testing.T) {
	edHost, _ := generateEd25519KeyPEM(t)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecHost, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, clientPEM := generateEd25519KeyPEM(t)

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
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
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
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
	spec, err := target.Resolve("triage@127.0.0.1:" + portStr)
	if err != nil {
		t.Fatal(err)
	}
	collect := func(hostKey ssh.PublicKey) error {
		khPath := filepath.Join(t.TempDir(), "known_hosts")
		line := "[127.0.0.1]:" + portStr + " " + string(ssh.MarshalAuthorizedKey(hostKey))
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

	if err := collect(edHost.PublicKey()); err != nil {
		t.Fatalf("ed25519-only known_hosts: CollectSpec failed: %v", err)
	}
	otherEd, _ := generateEd25519KeyPEM(t)
	if err := collect(otherEd.PublicKey()); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected host key mismatch, got %v", err)
	}
}
