// Package seo looks at a website the way a search engine and the crawlers of AI assistants do: at the pages that it sends to
// everybody. It says what keeps the site from being found or quoted, and how to change that.
package seo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxBody     = 2 << 20 // Googlebot reads the first 2 MB of a page
	maxHops     = 6
	patience    = 15 * time.Second // for one answer
	userAgent   = "KYUU-site-check (+https://github.com/Link2theWorld/kyuu)"
	accept      = "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5"
	acceptOther = "en;q=0.9,*;q=0.5"
)

var (
	// ErrNotSite says that what was asked for is not the name of a website.
	ErrNotSite = errors.New("seo: not the name of a website")
	errInside  = errors.New("seo: the address is not on the internet")
)

// answer is what a site sent for one address.
type answer struct {
	asked  *url.URL
	at     *url.URL // after the redirects
	hops   []string // the addresses in between, the first one included
	status int
	header http.Header
	body   []byte
	cut    bool // there was more
	took   time.Duration
}

func (a *answer) ok() bool { return a != nil && a.status == http.StatusOK }

// kind is the media type without its parameters.
func (a *answer) kind() string {
	kind, _, _ := strings.Cut(a.header.Get("Content-Type"), ";")
	return strings.ToLower(strings.TrimSpace(kind))
}

// reader fetches pages. It never keeps a cookie: every answer is one to a new visitor.
type reader struct {
	client *http.Client
	now    func() time.Time
	pause  time.Duration // before a second try
}

func (r *reader) wait(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(r.pause):
	}
}

// newReader returns a reader for sites on the internet. client replaces the network in tests.
func newReader(client *http.Client) *reader {
	if client == nil {
		client = &http.Client{Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialOutside,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: patience,
			MaxIdleConnsPerHost:   4,
			ForceAttemptHTTP2:     true,
		}}
	}
	c := *client
	c.Jar, c.Timeout = nil, patience
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &reader{client: &c, now: time.Now, pause: 3 * time.Second}
}

// dialOutside refuses the addresses of this computer and its network. The names of the sites come from the settings of
// servers and from redirects, so somebody else can choose where they lead.
func dialOutside(ctx context.Context, network, address string) (net.Conn, error) {
	var stands []netip.Prefix
	dial := func() (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			at, err := netip.ParseAddrPort(address)
			if err != nil {
				return errInside
			}
			a := at.Addr().Unmap()
			if !outside(a) && !slices.ContainsFunc(stands, func(p netip.Prefix) bool { return p.Contains(a) }) {
				return errInside
			}
			return nil
		}}
		if proxied(ctx) {
			d.Control = nil
		}
		return d.DialContext(ctx, network, address)
	}
	conn, err := dial()
	if !errors.Is(err, errInside) {
		return conn, err
	}
	host, _, splitErr := net.SplitHostPort(address)
	if _, literal := netip.ParseAddr(host); splitErr != nil || literal == nil {
		return nil, err
	}
	if stands = standIns(ctx, net.DefaultResolver.LookupNetIP); len(stands) == 0 {
		return nil, err
	}
	return dial()
}

// A name that is on the internet for everybody.
const known = "example.com"

// standIns returns the ranges from which a proxy app on this computer makes up an address for every name. The app opens
// the connection by the name, so such an address is not one of the network here.
func standIns(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error)) []netip.Prefix {
	addrs, err := lookup(ctx, "ip", known)
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		a = a.Unmap()
		bits := 16
		if a.Is6() {
			bits = 64
		}
		if p, err := a.Prefix(bits); err == nil && a.IsPrivate() {
			out = append(out, p)
		}
	}
	return out
}

// outsideName refuses a host that this computer knows to be inside. It is for requests that a proxy sends on, where the
// address of the connection is that of the proxy.
func outsideName(ctx context.Context, host string, lookup func(context.Context, string, string) ([]netip.Addr, error)) error {
	addrs := []netip.Addr{}
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, a)
	} else if !strings.Contains(strings.TrimSuffix(host, "."), ".") {
		return errInside
	} else if addrs, err = lookup(ctx, "ip", host); err != nil {
		return nil // only the proxy knows the name
	}
	var stands []netip.Prefix
	for _, a := range addrs {
		if a = a.Unmap(); outside(a) {
			continue
		}
		if stands == nil {
			stands = append(standIns(ctx, lookup), netip.Prefix{})
		}
		if !slices.ContainsFunc(stands, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return errInside
		}
	}
	return nil
}

type proxiedKey struct{}

func proxied(ctx context.Context) bool { on, _ := ctx.Value(proxiedKey{}).(bool); return on }

var carrier = netip.MustParsePrefix("100.64.0.0/10")

// outside keeps 198.18.0.0/15, from which most proxy apps make up the addresses, see standIns for the others.
func outside(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !carrier.Contains(a)
}

// get reads one address and follows its redirects. An answer other than 200 is no error.
func (r *reader) get(ctx context.Context, at *url.URL) (*answer, error) {
	out := &answer{asked: at, at: at}
	began := r.now()
	for {
		out.hops = append(out.hops, out.at.String())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, out.at.String(), nil)
		if err != nil {
			return nil, err
		}
		if through, err := http.ProxyFromEnvironment(req); err == nil && through != nil {
			if err := outsideName(ctx, out.at.Hostname(), net.DefaultResolver.LookupNetIP); err != nil {
				return nil, err
			}
			req = req.WithContext(context.WithValue(ctx, proxiedKey{}, true))
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", accept)
		req.Header.Set("Accept-Language", acceptOther)
		resp, err := r.client.Do(req)
		if err != nil {
			return nil, err
		}
		next, moved := redirect(resp, out.at)
		if moved && len(out.hops) <= maxHops {
			_ = resp.Body.Close()
			if next.Scheme != "http" && next.Scheme != "https" || next.Host == "" || next.User != nil {
				return nil, fmt.Errorf("seo: a redirect leads to %q", next.Scheme)
			}
			out.at = next
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if out.cut = len(body) > maxBody; out.cut {
			body = body[:maxBody]
			for n := 0; n < utf8.UTFMax-1 && !utf8.Valid(body[len(body)-min(len(body), utf8.UTFMax):]); n++ {
				body = body[:len(body)-1] // the cut went through a letter
			}
		}
		out.status, out.header, out.body, out.took = resp.StatusCode, resp.Header, body, r.now().Sub(began)
		return out, nil
	}
}

func redirect(resp *http.Response, from *url.URL) (*url.URL, bool) {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil, false
	}
	to, err := from.Parse(resp.Header.Get("Location"))
	if err != nil || resp.Header.Get("Location") == "" {
		return nil, false
	}
	to.Fragment = ""
	return to, true
}

// bare is a host without www, in lower case.
func bare(host string) string { return strings.TrimPrefix(strings.ToLower(host), "www.") }
