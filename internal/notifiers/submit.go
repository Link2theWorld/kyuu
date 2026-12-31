package notifiers

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/mail"
	"net/smtp"
	"slices"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/abuse"
)

// submit hands msg to the mail server at address, which is host:port. The error is abuse.ErrUnsure when the server took msg
// and said nothing any more.
func (n *EmailNotifier) submit(ctx context.Context, address, pass string, msg []byte) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if n.SendMail != nil {
		var auth smtp.Auth
		if pass != "" {
			auth = smtp.PlainAuth("", n.SMTPUser, pass, host)
		}
		return n.SendMail(address, auth, n.From, n.To, msg)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := abuse.Mailer{From: mail.Address{Address: n.From}, Server: address, User: n.SMTPUser, Password: pass, Dial: hangUpWith(ctx)}
	if pass == "" || slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, host) {
		return m.Relay(ctx, n.To, msg)
	}
	return m.Submit(ctx, n.To, msg)
}

// hangUpWith dials connections that end with ctx: a mail server that does not answer must not keep KYUU from ending.
func hangUpWith(ctx context.Context) func(context.Context, string, string) (net.Conn, error) {
	return func(dialing context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(dialing, network, address)
		if err == nil {
			context.AfterFunc(ctx, func() { _ = conn.Close() })
		}
		return conn, err
	}
}

// onceMore knows the last letter of each mail server that took it and did not say so. Such a server gets a letter twice at
// most. KYUU would send it with every check otherwise.
var onceMore = unsureLetters{last: make(map[string][sha256.Size]byte)}

type unsureLetters struct {
	mu   sync.Mutex
	last map[string][sha256.Size]byte // by mail server
}

// settle returns err, which came from handing msg to server, or nil when the server took msg for the second time.
func (u *unsureLetters) settle(server string, msg []byte, err error) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	sum := sha256.Sum256(msg)
	switch {
	case err == nil:
		delete(u.last, server)
	case errors.Is(err, abuse.ErrUnsure):
		if u.last[server] == sum {
			return nil
		}
		u.last[server] = sum
	}
	return err
}
