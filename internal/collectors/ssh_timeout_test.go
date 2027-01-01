package collectors_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// serveTCP hands every connection to handle and returns the address.
func serveTCP(t *testing.T, handle func(net.Conn)) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

// A server that takes the connection and then stops answering must not hold up the audit.
func TestSSHCollectorGivesUpOnASilentServer(t *testing.T) {
	hostKey, _ := generateTestEd25519SSHKey(t)
	_, clientPEM := generateTestEd25519SSHKey(t)
	vault := fastTestVault(t)
	if err := vault.Set("key", clientPEM); err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(hostKey)

	timeout := 50 * time.Millisecond
	collect := func(ctx context.Context, t *testing.T, addr *net.TCPAddr) error {
		t.Helper()
		c := collectors.NewSSHCollector(vault)
		c.ConnectTimeout = timeout
		c.HostKeyCallback = ssh.FixedHostKey(hostKey.PublicKey())
		done := make(chan error, 1)
		go func() {
			_, err := c.Collect(ctx, core.TargetConfig{ID: "host-01", Host: addr.IP.String(), SSHPort: addr.Port, PrivateKeyVaultRef: "key"})
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("the collector still waits")
			return nil
		}
	}

	t.Run("before the handshake", func(t *testing.T) {
		if err := collect(context.Background(), t, serveTCP(t, func(net.Conn) {})); err == nil {
			t.Fatal("no error")
		}
	})
	timeout = 400 * time.Millisecond // a busy computer is silent for longer than three times 50 ms, too
	// answers is about whether the server is there. The script says nothing either way.
	silentScript := func(t *testing.T, answers bool) *net.TCPAddr {
		return serveTCP(t, func(conn net.Conn) {
			_, chans, reqs, err := ssh.NewServerConn(conn, server)
			if err != nil {
				return
			}
			if answers {
				go ssh.DiscardRequests(reqs)
			}
			for ch := range chans {
				ch, reqs, err := ch.Accept()
				if err != nil {
					return
				}
				for req := range reqs {
					_ = req.Reply(true, nil)
					if answers {
						time.Sleep(4 * timeout)
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{7}))
						_ = ch.Close()
					}
				}
			}
		})
	}
	t.Run("after the start of the script", func(t *testing.T) {
		if err := collect(t.Context(), t, silentScript(t, false)); err == nil || !strings.Contains(err.Error(), "connection lost") {
			t.Fatal(err)
		}
	})
	t.Run("a slow script", func(t *testing.T) {
		if err := collect(t.Context(), t, silentScript(t, true)); err == nil || !strings.Contains(err.Error(), "status 7") {
			t.Fatalf("KYUU did not wait for the script: %v", err)
		}
	})
	t.Run("while the script runs", func(t *testing.T) {
		started := make(chan struct{})
		addr := serveTCP(t, func(conn net.Conn) {
			_, chans, reqs, err := ssh.NewServerConn(conn, server)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			for ch := range chans {
				_, reqs, err := ch.Accept()
				if err != nil {
					return
				}
				for req := range reqs {
					_ = req.Reply(true, nil)
					close(started)
				}
			}
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { <-started; cancel() }()
		if err := collect(ctx, t, addr); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}
