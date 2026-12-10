package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// peerListener gives each accepted connection the next queued source address, so a loopback login looks
// like it came from that address. The decoy listener records the TCP peer as a verified source.
type peerListener struct {
	net.Listener
	peers chan string
}

func (l *peerListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case ip := <-l.peers:
		return &peerConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 49152}}, nil
	default:
		return conn, nil
	}
}

type peerConn struct {
	net.Conn
	remote net.Addr
}

func (c *peerConn) RemoteAddr() net.Addr { return c.remote }

// pgDecoyLogin logs in with a cleartext password and terminates, as psql does. It fails unless the login is
// accepted, and returns after the listener closed the connection (the session is recorded by then).
func pgDecoyLogin(t *testing.T, addr, user, password string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	send := func(typ byte, body []byte) {
		t.Helper()
		var msg []byte
		if typ != 0 {
			msg = append(msg, typ)
		}
		msg = binary.BigEndian.AppendUint32(msg, uint32(len(body)+4))
		if _, err := conn.Write(append(msg, body...)); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (byte, uint32) {
		t.Helper()
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			t.Fatalf("read: %v", err)
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[1:])-4)
		if _, err := io.ReadFull(r, body); err != nil {
			t.Fatalf("read: %v", err)
		}
		if len(body) < 4 {
			return hdr[0], 0
		}
		return hdr[0], binary.BigEndian.Uint32(body)
	}
	startup := binary.BigEndian.AppendUint32(nil, 196608) // protocol 3.0
	for _, s := range []string{"user", user, "database", "app", "application_name", "psql", ""} {
		startup = append(append(startup, s...), 0)
	}
	send(0, startup)
	if typ, code := read(); typ != 'R' || code != 3 {
		t.Fatalf("want a cleartext password request, got %q %d", typ, code)
	}
	send('p', append([]byte(password), 0))
	if typ, code := read(); typ != 'R' || code != 0 {
		t.Fatalf("decoy login not accepted: %q %d", typ, code)
	}
	send('X', nil)
	_, _ = io.Copy(io.Discard, r)
}

// decoyPostgresLogin returns the DATABASE_URL login written into a planned decoy and its trap.
func decoyPostgresLogin(t *testing.T, bundle *core.TrapBundle) (user, password string, trap core.IssuedTrap) {
	t.Helper()
	for _, tr := range bundle.Traps {
		for _, f := range bundle.Files {
			if f.Path != tr.Location {
				continue
			}
			for _, line := range strings.Split(f.Content, "\n") {
				raw, ok := strings.CutPrefix(strings.TrimSpace(line), "DATABASE_URL=")
				if !ok {
					continue
				}
				u, err := url.Parse(raw)
				if err != nil {
					t.Fatalf("DATABASE_URL: %v", err)
				}
				pw, _ := u.User.Password()
				return u.User.Username(), pw, tr
			}
		}
	}
	t.Fatalf("no decoy with a DATABASE_URL: %+v", bundle.Traps)
	return "", "", core.IssuedTrap{}
}

func waitFor(t *testing.T, what string, errCh <-chan error, cond func() bool, detail func() string) {
	t.Helper()
	deadline := time.After(20 * time.Second)
	for !cond() {
		select {
		case err := <-errCh:
			t.Fatalf("stopped while waiting for %s: %v\n%s", what, err, detail())
		case <-deadline:
			t.Fatalf("timed out waiting for %s\n%s", what, detail())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestServeDecoyListenerLoginsReachDirectBlocking(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	cfg := enforceTestConfig(t, dir, demoFixtureTarget(t, "host-01"))
	cfg.Serve.ListenAddr = "127.0.0.1:0"
	cfg.Serve.AuditInterval = "168h"
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}
	g := GlobalOptions{ConfigPath: cfgPath, NoLLM: true, NoColor: true, Passphrase: "decoy-listener-enforce-pass", Stdout: io.Discard, Stderr: io.Discard}
	if _, err := RunAudit(ctx, g, AuditOptions{NoNotify: true, Quiet: true}); err != nil {
		t.Fatalf("RunAudit: %v", err)
	}
	plan, err := RunTrapPlan(ctx, g, TrapPlanOptions{
		OutputDir:    filepath.Join(dir, "bundle"),
		CallbackMode: "protocol_listener",
		CallbackURL:  "https://decoys.example.com",
	})
	if err != nil {
		t.Fatalf("RunTrapPlan: %v", err)
	}
	user, password, trap := decoyPostgresLogin(t, plan.Bundle)
	if trap.TargetID != "host-01" || trap.Tier != core.TrapTierInternal {
		t.Fatalf("decoy: %+v", trap)
	}

	host := &recordingHostChannel{available: map[string]bool{"host-01": true}}
	peers := make(chan string, 1)
	pgReady := make(chan string, 1)
	listen := func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		pgReady <- ln.Addr().String()
		return &peerListener{Listener: ln, peers: peers}, nil
	}
	out := &syncOutput{}
	gServe := g
	gServe.Stdout = out
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunServe(serveCtx, gServe, ServeOptions{
			ListenAddr:         "127.0.0.1:0",
			PostgresAddr:       "127.0.0.1:0",
			SMTPAddr:           "off",
			EnforcementChannel: host,
			DecoyListen:        listen,
		})
	}()
	var pgAddr string
	select {
	case pgAddr = <-pgReady:
	case err := <-errCh:
		t.Fatalf("RunServe: %v\n%s", err, out.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("serve did not bind the decoy listener\n%s", out.String())
	}
	waitFor(t, "serve start", errCh, func() bool { return strings.Contains(out.String(), " KYUU serve · decoy logins · postgres "+pgAddr) }, out.String)

	blockRequest := func(src string) bool {
		for _, r := range host.requests() {
			if strings.HasPrefix(r, "host-01 apply enf_") && strings.HasSuffix(r, " block_source "+src) {
				return true
			}
		}
		return false
	}
	detail := func() string { return out.String() + "\nhost requests: " + strings.Join(host.requests(), "\n") }

	// A decoy login from a public address is blocked on the decoy's target without approval.
	peers <- "203.0.113.20"
	pgDecoyLogin(t, pgAddr, user, password)
	waitFor(t, "block_source 203.0.113.20", errCh, func() bool {
		return blockRequest("203.0.113.20") && strings.Contains(out.String(), " KYUU enforce · executed · block_source 203.0.113.20 · host-01 · enf_")
	}, detail)

	// A decoy login from a private address waits for approval.
	peers <- "10.20.0.5"
	pgDecoyLogin(t, pgAddr, user, password)
	waitFor(t, "approval for 10.20.0.5", errCh, func() bool {
		return strings.Contains(out.String(), " KYUU enforce · approval needed · block_source 10.20.0.5 · host-01 · ")
	}, detail)
	if blockRequest("10.20.0.5") {
		t.Fatalf("private source executed without approval\n%s", detail())
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunServe: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("serve did not stop")
	}
	assertCleanServeCopy(t, out.String())

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	recs, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]core.EnforcementRecord{}
	for _, r := range recs {
		if r.Kind == string(containment.ActionBlockSource) {
			got[r.Subject] = r
		}
	}
	if r := got["203.0.113.20"]; r.Status != core.EnforcementActive || r.TargetID != "host-01" || r.Source != containment.SourceTrapIntrusion {
		t.Fatalf("public source record: %+v", r)
	}
	if r := got["10.20.0.5"]; r.Status != core.EnforcementPending || r.TargetID != "host-01" {
		t.Fatalf("private source record: %+v", r)
	}
	evs, err := st.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: trap.ID, Kind: core.TrapEventIntrusion})
	if err != nil || len(evs) != 2 {
		t.Fatalf("intrusion events: %d %v", len(evs), err)
	}
	for _, ev := range evs {
		if ev.RoutePath != "postgres:login" || (ev.SourceIP != "203.0.113.20" && ev.SourceIP != "10.20.0.5") {
			t.Fatalf("event: %+v", ev)
		}
	}
	_ = st.Close()

	// kyuu trap listen runs no enforcement and says where the listeners belong.
	listenOut := &syncOutput{}
	gListen := g
	gListen.Stdout = listenOut
	listenCtx, stopListen := context.WithCancel(ctx)
	defer stopListen()
	listenErr := make(chan error, 1)
	go func() {
		listenErr <- RunTrapListen(listenCtx, gListen, TrapListenOptions{PostgresAddr: "127.0.0.1:0", SMTPAddr: "off"})
	}()
	waitFor(t, "trap listen warning", listenErr, func() bool { return strings.Contains(listenOut.String(), trapListenNoEnforcementLine) }, listenOut.String)
	stopListen()
	if err := <-listenErr; err != nil {
		t.Fatalf("RunTrapListen: %v", err)
	}
	assertCleanServeCopy(t, listenOut.String())
}

func assertCleanServeCopy(t *testing.T, text string) {
	t.Helper()
	if err := ui.ValidateCopy(text); err != nil {
		t.Errorf("copy rules: %v", err)
	}
}

func TestDecoyListenErrorExplainsPrivilegedPorts(t *testing.T) {
	denied := &net.OpError{Op: "listen", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("10.10.0.10"), Port: 587}, Err: os.NewSyscallError("bind", syscall.EACCES)}

	var pg net.Listener
	listen := func(network, address string) (net.Listener, error) {
		if address == "10.10.0.10:587" {
			return nil, denied
		}
		ln, err := net.Listen(network, address)
		pg = ln
		return ln, err
	}
	_, err := bindDecoyListeners(listen, "127.0.0.1:0", "10.10.0.10:587")
	if err == nil {
		t.Fatal("expected a bind error")
	}
	msg := err.Error()
	for _, want := range []string{
		"app: smtp decoy listener on 10.10.0.10:587: listen tcp 10.10.0.10:587: bind: permission denied",
		"ports below 1024 need CAP_NET_BIND_SERVICE (systemd AmbientCapabilities=CAP_NET_BIND_SERVICE)",
		"another port with --smtp",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q misses %q", msg, want)
		}
	}
	if !errors.Is(err, os.ErrPermission) {
		t.Errorf("error must wrap the bind error: %v", err)
	}
	if err := ui.ValidateCopy(msg); err != nil {
		t.Error(err)
	}
	// The Postgres listener bound first is closed again.
	if pg == nil {
		t.Fatal("postgres listener was not bound first")
	}
	if _, err := pg.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("postgres listener left open: %v", err)
	}

	// No hint for unprivileged ports or other errors.
	if msg := decoyListenError("smtp", "10.10.0.10:2525", "--smtp", denied).Error(); strings.Contains(msg, "CAP_NET_BIND_SERVICE") {
		t.Errorf("unprivileged port: %s", msg)
	}
	inUse := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
	if msg := decoyListenError("postgres", "10.10.0.10:543", "--postgres", inUse).Error(); strings.Contains(msg, "CAP_NET_BIND_SERVICE") {
		t.Errorf("address in use: %s", msg)
	}
}
