package target

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	lookTried = "tried"
	// The script gives up earlier, like that of decoysTimeout.
	triedTimeout = 50 * time.Second
	tryTimeout   = 10 * time.Second
	// triedMaxLines holds the 3000 rows that the script prints at most, and a few lines around them.
	triedMaxLines = 3100
)

// ErrNoLoginLog reports a server on which KYUU does not find its own login in the journal, so it cannot know of others.
var ErrNoLoginLog = errors.New("target: the server shows no log of its SSH logins")

// TriedLogins are the names of no account with which somebody tried to log in to a server.
type TriedLogins struct {
	Now  time.Time // by the clock of the server, like the times of Rows
	Cut  bool      // part of the log is missing
	Self string    // where KYUU itself logged in from, as the server sees it
	Rows []TriedLogin
}

// TriedLogin is one name from one address.
type TriedLogin struct {
	Name, Source string
	Times        int
	First, Last  time.Time
}

// Tried asks a server who tried to log in with SSH since a time as an account that does not exist.
func (c *EphemeralSSHCollector) Tried(ctx context.Context, t core.TargetConfig, since time.Time) (TriedLogins, error) {
	ctx, cancel := context.WithTimeout(ctx, triedTimeout)
	defer cancel()
	res, err := c.Look(ctx, t, LookRequest{Look: lookTried, Arg: strconv.FormatInt(max(since.Unix(), 0), 10)})
	if err != nil {
		return TriedLogins{}, err
	}
	return readTried(res)
}

// TryLogin names an account at the SSH server of t and brings no key and no password. It returns nil when the server heard
// the name, whatever it said about it.
func (c *EphemeralSSHCollector) TryLogin(ctx context.Context, t core.TargetConfig, name string) error {
	host, port, _, err := resolveSSHEndpoint(t)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	callback, known, err := c.resolveHostKeyCallback(t, addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, tryTimeout)
	defer cancel()
	client, err := c.connectSSH(ctx, addr, tryTimeout, &ssh.ClientConfig{User: name, HostKeyCallback: callback, Timeout: tryTimeout}, known, c.TrustedHostKeyFingerprint != "")
	if err == nil {
		return client.Close()
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return nil
	}
	return err
}

func readTried(res LookResult) (TriedLogins, error) {
	var out TriedLogins
	if slices.ContainsFunc(res.Unread, func(u LookValue) bool { return u.Name == lookTried }) {
		return out, ErrNoLoginLog
	}
	read := false
	for _, v := range res.Values {
		switch v.Name {
		case "now":
			out.Now = lookSeconds(v.Value)
		case "cut":
			out.Cut, read = v.Value != "0", true
		case "self":
			out.Self = loginSource(v.Value)
		}
	}
	if out.Now.IsZero() || !read {
		return out, errors.New("target: the server printed no summary of its SSH logins")
	}
	for _, table := range res.Tables {
		for _, row := range table.Rows {
			if len(row) != 5 {
				continue
			}
			l := TriedLogin{Name: row[0], Source: loginSource(row[1]), Times: lookCount(row[2]), First: lookSeconds(row[3]), Last: lookSeconds(row[4])}
			if l.Source == "" || l.Name == "" || l.Times == 0 || l.Last.IsZero() {
				continue
			}
			out.Rows = append(out.Rows, l)
		}
	}
	return out, nil
}

// loginSource returns an address that sshd logged the way KYUU writes it, or "".
func loginSource(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}

func lookSeconds(s string) time.Time {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n >= 1<<34 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}
