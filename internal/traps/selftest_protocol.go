package traps

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const selfTestClientName = "kyuu-trap-selftest"

// ProtocolSelfTestKinds lists the login value kinds (postgres, smtp) issued for trap.
func ProtocolSelfTestKinds(trap core.IssuedTrap) []string {
	var kinds []string
	for _, k := range []string{ValueKindPostgres, ValueKindSMTP} {
		if strings.TrimSpace(trap.Metadata[k+"_user"]) != "" {
			kinds = append(kinds, k)
		}
	}
	return kinds
}

// RunProtocolSelfTest exercises the Postgres and SMTP decoy logins of trap end to end on this host:
// it starts the protocol listener on 127.0.0.1, logs in with the decoy user and a signed self-test
// password, and confirms that a self_test event (never an alert or recon) was recorded in st.
// Without hmacSecret an ephemeral secret is used.
func RunProtocolSelfTest(ctx context.Context, st *store.Store, trap core.IssuedTrap, hmacSecret []byte) ([]SelfTestResult, error) {
	kinds := ProtocolSelfTestKinds(trap)
	if len(kinds) == 0 {
		return nil, nil
	}
	if st == nil {
		return nil, errors.New("traps: protocol self-test needs a store")
	}
	secret := hmacSecret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("traps: crypto/rand read: %w", err)
		}
	}
	rec, err := NewReceiver(ReceiverConfig{Store: st, HMACSecret: secret})
	if err != nil {
		return nil, err
	}
	listener, err := NewProtocolListener(ListenerConfig{Receiver: rec, MaxConns: 2})
	if err != nil {
		return nil, err
	}

	results := make([]SelfTestResult, 0, len(kinds))
	for _, kind := range kinds {
		res, err := runProtocolSelfTestKind(ctx, st, rec, listener, trap, kind, secret)
		if err != nil {
			return results, err
		}
		results = append(results, res)
	}
	return results, nil
}

func runProtocolSelfTestKind(ctx context.Context, st *store.Store, rec *Receiver, listener *ProtocolListener, trap core.IssuedTrap, kind string, secret []byte) (SelfTestResult, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return SelfTestResult{}, fmt.Errorf("traps: %s self-test listener: %w", kind, err)
	}
	serve, login := listener.ServePostgres, selfTestPostgresLogin
	if kind == ValueKindSMTP {
		serve, login = listener.ServeSMTP, selfTestSMTPLogin
	}
	lctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- serve(lctx, ln) }()

	started := time.Now()
	since := rec.now().Add(-time.Minute)
	user := trap.Metadata[kind+"_user"]
	clientErr := login(ctx, ln.Addr().String(), user, loginSelfTestPassword(secret, user, rec.now()))
	cancel()
	serveErr := <-done // returns after the session handler has recorded its event
	if clientErr != nil {
		return SelfTestResult{}, fmt.Errorf("traps: %s self-test login failed: %w", kind, clientErr)
	}
	if serveErr != nil {
		return SelfTestResult{}, serveErr
	}

	res := SelfTestResult{
		TrapID:      trap.ID,
		TokenID:     trap.TokenID,
		Kind:        kind,
		DefangedURL: defangHostPort(firstNonEmpty(trap.Metadata[kind+"_endpoint"], ln.Addr().String())),
		Latency:     time.Since(started),
		NotTested:   kind + " login is tested with a local listener only",
	}
	events, err := st.ListTrapEvents(ctx, store.TrapEventFilter{TrapID: trap.ID, Kind: core.TrapEventSelfTest, Since: since})
	if err != nil {
		return res, err
	}
	for _, ev := range events {
		if strings.HasPrefix(ev.RoutePath, kind+":") {
			res.EventRecorded = true
			res.EventID = ev.ID
			break
		}
	}
	if !res.EventRecorded {
		return res, fmt.Errorf("traps: %s self-test login was not recorded in SQLite store", kind)
	}
	return res, nil
}

// dialLoopback connects to the in-process self-test listener. It refuses any non-loopback address.
func dialLoopback(ctx context.Context, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("traps: self-test client only connects to loopback, not %q", addr)
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	return conn, nil
}

func selfTestPostgresLogin(ctx context.Context, addr, user, password string) error {
	conn, err := dialLoopback(ctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	body := pgInt32(3 << 16)
	for _, kv := range [][2]string{{"user", user}, {"database", decoyDatabaseName}, {"application_name", selfTestClientName}} {
		body = append(append(append(append(body, kv[0]...), 0), kv[1]...), 0)
	}
	body = append(body, 0)
	if _, err := conn.Write(append(pgInt32(uint32(4+len(body))), body...)); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	typ, payload, err := pgReadMessage(r, pgMaxMessageLen)
	if err != nil {
		return err
	}
	if typ != 'R' || len(payload) < 4 || binary.BigEndian.Uint32(payload) != 3 {
		return errors.New("postgres listener did not ask for a password")
	}
	if _, err := conn.Write(pgMessage('p', append([]byte(password), 0))); err != nil {
		return err
	}
	authOK := false
	for i := 0; i < 32; i++ {
		typ, payload, err := pgReadMessage(r, pgMaxMessageLen)
		if err != nil {
			return err
		}
		switch typ {
		case 'R':
			authOK = len(payload) >= 4 && binary.BigEndian.Uint32(payload) == 0
		case 'E':
			return errors.New("postgres listener rejected the self-test login")
		case 'Z':
			if !authOK {
				return errors.New("postgres listener did not authenticate the self-test login")
			}
			_, err := conn.Write(pgMessage('X', nil))
			return err
		}
	}
	return errors.New("postgres listener sent no ReadyForQuery")
}

func selfTestSMTPLogin(ctx context.Context, addr, user, password string) error {
	conn, err := dialLoopback(ctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	r := bufio.NewReader(conn)
	expect := func(code string) error {
		for i := 0; i < 32; i++ {
			line, err := readSMTPLine(r)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(line, code) {
				return fmt.Errorf("smtp listener replied %q", core.SanitizeUntrustedText(line, 80))
			}
			if len(line) == 3 || line[3] != '-' {
				return nil
			}
		}
		return errors.New("smtp reply too long")
	}
	send := func(cmd, code string) error {
		if _, err := io.WriteString(conn, cmd+"\r\n"); err != nil {
			return err
		}
		return expect(code)
	}
	if err := expect("220"); err != nil {
		return err
	}
	if err := send("EHLO "+selfTestClientName, "250"); err != nil {
		return err
	}
	auth := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + password))
	if err := send("AUTH PLAIN "+auth, "235"); err != nil {
		return err
	}
	return send("QUIT", "221")
}
