package collectors_test

import (
	"context"
	"errors"
	"net"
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

	collect := func(ctx context.Context, t *testing.T, addr *net.TCPAddr) error {
		t.Helper()
		c := collectors.NewSSHCollector(vault)
		c.ConnectTimeout = 50 * time.Millisecond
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
