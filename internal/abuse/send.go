package abuse

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"time"
)

const (
	dialWait = 10 * time.Second
	sendWait = 90 * time.Second // for one server, from the first byte to its answer
	maxHosts = 3                // mail servers of one domain
)

var (
	// ErrRefused says that a mail server will not take the letter, now or later.
	ErrRefused = errors.New("refused")
	// ErrUnsure says that the connection broke after the letter was sent and before an answer. It may have arrived.
	ErrUnsure = errors.New("no answer after the letter was sent, so it may have arrived")
	// ErrPort25 says that no mail server could be reached at all.
	ErrPort25 = errors.New("no mail server could be reached on port 25, which many hosting companies block")
)

// Mailer sends letters, either through the mail provider of the user or straight to the mail servers of the networks.
type Mailer struct {
	From mail.Address

	// Server is that of the mail provider, as host:port. Empty means straight to the networks.
	Server, User, Password string

	Helo string // the name of this computer, for the networks
	Sign *Signer

	Dial func(ctx context.Context, network, address string) (net.Conn, error) // instead of a net.Dialer

	// For tests.
	MX     func(ctx context.Context, domain string) ([]*net.MX, error)
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	TXT    func(ctx context.Context, name string) ([]string, error)
	PTR    func(ctx context.Context, addr string) ([]string, error)
	TLS    *tls.Config
	Now    func() time.Time
}

// Send sends m and returns what the mail server answered.
func (s *Mailer) Send(ctx context.Context, m Mail) (string, error) {
	if len(m.To) == 0 {
		return "", errors.New("abuse: the letter goes to nobody")
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	msg := m.message(s.From, now)
	if s.Sign != nil {
		var err error
		if msg, err = s.Sign.sign(msg, now); err != nil {
			return "", err
		}
	}
	if s.Server != "" {
		return s.submit(ctx, m.To, msg)
	}
	// One server for each domain. The letter has arrived when one of them has it.
	var domains []string
	boxes := make(map[string][]string)
	for _, box := range m.To {
		_, domain, _ := strings.Cut(strings.ToLower(box), "@")
		if boxes[domain] == nil {
			domains = append(domains, domain)
		}
		boxes[domain] = append(boxes[domain], box)
	}
	var answers []string
	var failed []error
	for _, domain := range domains {
		answer, err := s.deliver(ctx, domain, boxes[domain], msg)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", domain, err))
			continue
		}
		answers = append(answers, answer)
	}
	if len(answers) > 0 {
		for _, err := range failed {
			answers = append(answers, oneLine(err.Error(), 200))
		}
		return strings.Join(answers, "; "), nil
	}
	return "", errors.Join(failed...)
}

// Submit hands msg, a whole letter with its headers, to the mail provider of the user.
func (s *Mailer) Submit(ctx context.Context, to []string, msg []byte) error {
	_, err := s.submit(ctx, to, msg)
	return err
}

// submit hands the letter to the mail provider of the user.
func (s *Mailer) submit(ctx context.Context, to []string, msg []byte) (string, error) {
	c, err := s.provider(ctx)
	if err != nil {
		return "", notYet{err}
	}
	defer func() { _ = c.Close() }()
	return transfer(c, s.From.Address, to, msg)
}

// Relay is Submit for a mail server on this computer, or for one that wants no password. It need not speak TLS.
func (s *Mailer) Relay(ctx context.Context, to []string, msg []byte) error {
	host, _, err := net.SplitHostPort(s.Server)
	if err != nil {
		return err
	}
	conn, err := s.dial(ctx, s.Server)
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return reply(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Hello("localhost"); err != nil {
		return reply(err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(s.tls(host)); err != nil {
			return reply(err)
		}
	}
	if s.Password != "" {
		if err := c.Auth(smtp.PlainAuth("", s.User, s.Password, host)); err != nil {
			return fmt.Errorf("sign in to %s: %w", host, reply(err))
		}
	}
	_, err = transfer(c, s.From.Address, to, msg)
	return err
}

// provider signs in to the mail provider.
func (s *Mailer) provider(ctx context.Context) (*smtp.Client, error) {
	host, port, err := net.SplitHostPort(s.Server)
	if err != nil {
		return nil, err
	}
	conn, err := s.dial(ctx, s.Server)
	if err != nil {
		return nil, err
	}
	conf := s.tls(host)
	if port == "465" { // encrypted from the first byte
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, reply(err)
	}
	fail := func(err error) (*smtp.Client, error) {
		_ = c.Close()
		return nil, err
	}
	if err := c.Hello(cmp.Or(s.Helo, "localhost")); err != nil {
		return fail(reply(err))
	}
	if port != "465" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(fmt.Errorf("%s offers no encryption", host))
		}
		if err := c.StartTLS(conf); err != nil {
			return fail(reply(err))
		}
	}
	if err := c.Auth(login{cmp.Or(s.User, s.From.Address), s.Password, host}); err != nil {
		return fail(fmt.Errorf("sign in to %s: %w", host, reply(err)))
	}
	return c, nil
}

// login is AUTH PLAIN, or LOGIN for the providers that know only that.
type login struct{ user, password, host string }

func (l login) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("the connection is not encrypted")
	}
	if !slices.Contains(server.Auth, "PLAIN") && slices.Contains(server.Auth, "LOGIN") {
		return "LOGIN", nil, nil
	}
	return "PLAIN", []byte("\x00" + l.user + "\x00" + l.password), nil
}

func (l login) Next(question []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch q := strings.ToLower(string(question)); {
	case strings.HasPrefix(q, "user"):
		return []byte(l.user), nil
	case strings.HasPrefix(q, "pass"):
		return []byte(l.password), nil
	}
	return nil, errors.New("the server asks for something else than a name and a password")
}

// deliver hands the letter to a mail server of domain.
func (s *Mailer) deliver(ctx context.Context, domain string, to []string, msg []byte) (string, error) {
	hosts, err := s.hosts(ctx, domain)
	if err != nil {
		return "", err
	}
	reached := false
	for _, h := range hosts {
		var answer string
		var got bool
		if answer, got, err = s.hand(ctx, h, to, msg); err == nil {
			return answer, nil
		}
		reached = reached || got
		if errors.Is(err, ErrRefused) || errors.Is(err, ErrUnsure) || ctx.Err() != nil {
			return "", err
		}
	}
	if !reached {
		return "", fmt.Errorf("%w (%w)", ErrPort25, err)
	}
	return "", err
}

type mailHost struct {
	name string
	addr netip.Addr
}

func (s *Mailer) mx(ctx context.Context, domain string) ([]*net.MX, error) {
	if s.MX != nil {
		return s.MX(ctx, domain)
	}
	return net.DefaultResolver.LookupMX(ctx, domain)
}

func (s *Mailer) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if s.Lookup != nil {
		return s.Lookup(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
}

// hosts returns the mail servers of domain, those that it prefers first. KYUU connects only to public addresses, whatever the
// DNS says.
func (s *Mailer) hosts(ctx context.Context, domain string) ([]mailHost, error) {
	mx, err := s.mx(ctx, domain)
	if len(mx) == 0 {
		var dns *net.DNSError
		if err != nil && (!errors.As(err, &dns) || !dns.IsNotFound) {
			return nil, err
		}
		mx = []*net.MX{{Host: domain}} // RFC 5321, 5.1
	}
	if len(mx) == 1 && strings.TrimSuffix(mx[0].Host, ".") == "" { // RFC 7505
		return nil, refusal(domain + " takes no mail")
	}
	slices.SortStableFunc(mx, func(a, b *net.MX) int { return cmp.Compare(a.Pref, b.Pref) })
	var out []mailHost
	for _, m := range mx {
		name := strings.TrimSuffix(m.Host, ".")
		addrs, lookupErr := s.lookup(ctx, name)
		if lookupErr != nil {
			err = lookupErr
			continue
		}
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() && public(a) && len(out) < maxHosts {
				out = append(out, mailHost{name, a})
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, cmp.Or(err, fmt.Errorf("no public address for the mail server of %s", domain))
	}
	return out, nil
}

// hand gives the letter to one server. reached reports whether that answered at all.
func (s *Mailer) hand(ctx context.Context, h mailHost, to []string, msg []byte) (answer string, reached bool, err error) {
	c, reached, err := s.open(ctx, h, s.tls(h.name))
	var badCert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &badCert) || errors.As(err, &unknown) {
		// Mail servers often have a certificate that nobody can check. It is still better than none.
		conf := s.tls(h.name)
		conf.InsecureSkipVerify = true
		c, reached, err = s.open(ctx, h, conf)
	}
	if err != nil {
		return "", reached, err
	}
	defer func() { _ = c.Close() }()
	answer, err = transfer(c, s.From.Address, to, msg)
	return answer, true, err
}

func (s *Mailer) open(ctx context.Context, h mailHost, conf *tls.Config) (_ *smtp.Client, reached bool, err error) {
	conn, err := s.dial(ctx, net.JoinHostPort(h.addr.String(), "25"))
	if err != nil {
		return nil, false, err
	}
	c, err := smtp.NewClient(conn, h.name)
	if err != nil {
		_ = conn.Close()
		return nil, true, reply(err)
	}
	if err = c.Hello(s.Helo); err == nil {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			err = fmt.Errorf("%s offers no encryption", h.name)
		} else {
			err = c.StartTLS(conf)
		}
	}
	if err != nil {
		_ = c.Close()
		return nil, true, reply(err)
	}
	return c, true, nil
}

func (s *Mailer) dial(ctx context.Context, address string) (net.Conn, error) {
	dial := s.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialWait)
	defer cancel()
	conn, err := dial(dialCtx, "tcp", address)
	if err != nil {
		return nil, err
	}
	until := time.Now().Add(sendWait)
	if d, ok := ctx.Deadline(); ok && d.Before(until) {
		until = d
	}
	return conn, conn.SetDeadline(until)
}

func (s *Mailer) tls(host string) *tls.Config {
	conf := &tls.Config{}
	if s.TLS != nil {
		conf = s.TLS.Clone()
	}
	conf.ServerName, conf.MinVersion = host, tls.VersionTLS12
	return conf
}

// transfer sends the letter over an open connection and returns the answer, which often has a number to ask for it.
func transfer(c *smtp.Client, from string, to []string, msg []byte) (string, error) {
	if err := c.Mail(from); err != nil {
		return "", reply(err)
	}
	taken := 0
	var refused error
	for _, box := range to {
		if err := c.Rcpt(box); err != nil {
			refused = reply(err)
			continue
		}
		taken++
	}
	if taken == 0 {
		return "", refused
	}
	id, err := c.Text.Cmd("DATA")
	if err != nil {
		return "", err
	}
	c.Text.StartResponse(id)
	_, _, err = c.Text.ReadResponse(354)
	c.Text.EndResponse(id)
	if err != nil {
		return "", reply(err)
	}
	w := c.Text.DotWriter()
	_, err = io.Copy(w, strings.NewReader(string(msg)))
	if err = errors.Join(err, w.Close()); err != nil {
		return "", err // without its end the server drops it
	}
	_, answer, err := c.Text.ReadResponse(250)
	if err != nil {
		var said *textproto.Error
		if errors.As(err, &said) {
			return "", reply(err)
		}
		return "", ErrUnsure
	}
	_ = c.Quit()
	return oneLine(answer, 200), nil
}

// reply makes an error of a mail server fit to show, and says whether it is final.
func reply(err error) error {
	var said *textproto.Error
	if !errors.As(err, &said) {
		return err
	}
	text := fmt.Sprintf("%d %s", said.Code, oneLine(said.Msg, 200))
	if said.Code >= 500 {
		return refusal(text)
	}
	return errors.New(text)
}

// notYet is an error before the letter was offered to anybody. It is never an ErrRefused.
type notYet struct{ err error }

func (n notYet) Error() string { return n.err.Error() }

// refusal is an ErrRefused that says only what the server said.
type refusal string

func (r refusal) Error() string        { return string(r) }
func (r refusal) Is(target error) bool { return target == ErrRefused }
