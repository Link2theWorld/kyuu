package notifiers

import (
	"context"
	"net"
	"net/mail"
	"net/smtp"
	"slices"

	"github.com/Link2theWorld/kyuu/internal/abuse"
)

// submit hands msg to the mail server at address, which is host:port.
func (n *EmailNotifier) submit(ctx context.Context, address, pass string, msg []byte) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	send := n.SendMail
	if send == nil {
		// smtp.SendMail does not speak TLS from the start, as port 465 wants, and waits without an end. Neither of the two
		// gives a password to another computer without encryption.
		if pass != "" && !slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, host) {
			m := abuse.Mailer{From: mail.Address{Address: n.From}, Server: address, User: n.SMTPUser, Password: pass}
			return m.Submit(ctx, n.To, msg)
		}
		send = smtp.SendMail
	}
	var auth smtp.Auth
	if pass != "" {
		auth = smtp.PlainAuth("", n.SMTPUser, pass, host)
	}
	return send(address, auth, n.From, n.To, msg)
}
