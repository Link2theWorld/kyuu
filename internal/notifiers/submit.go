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

// onceMore knows the letters that a mail server took without saying so. Such a server gets a letter twice at most. KYUU
// would send it with every check otherwise.
var onceMore unsureLetters

const unsureKept = 100

type unsureLetters struct {
	mu   sync.Mutex
	sums [][sha256.Size]byte // the oldest first
}

// settle returns err, which came from handing msg to server, or nil when the server took msg for the second time.
func (u *unsureLetters) settle(server string, msg []byte, err error) error {
	unsure := errors.Is(err, abuse.ErrUnsure)
	if err != nil && !unsure {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	sum := sha256.Sum256(append([]byte(server+"\n"), msg...))
	if i := slices.Index(u.sums, sum); i >= 0 {
		u.sums = slices.Delete(u.sums, i, i+1)
		return nil
	}
	if unsure {
		u.sums = append(u.sums[max(0, len(u.sums)-unsureKept+1):], sum)
	}
	return err
}
