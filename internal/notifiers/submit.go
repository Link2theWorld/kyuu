package notifiers

import (
	"context"
	"net"
	"net/mail"
	"net/smtp"
	"slices"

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
