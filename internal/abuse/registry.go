package abuse

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	bootstrapURL  = "https://data.iana.org/rdap/" // RFC 9224
	registryPause = 350 * time.Millisecond        // between questions, which the registries limit
	registryWait  = 20 * time.Second              // for one answer
	maxRetryAfter = 30 * time.Second
	maxAnswer     = 4 << 20
	maxContacts   = 3
)

// ErrNobody says that the registry names nobody who takes reports about an address.
var ErrNobody = errors.New("abuse: the registry names no address for reports")

// Network is who answers for a range of addresses.
type Network struct {
	First, Last netip.Addr
	Name        string
	Contacts    []string // mailboxes for reports
	Form        string   // where it takes them instead
}

// byForm are the networks that say on their website that they take reports only there. A key with an @ in front stands for
// all mailboxes of a domain.
var byForm = map[string]string{
	"@digitalocean.com":                  "https://www.digitalocean.com/company/contact/abuse",
	"google-cloud-compliance@google.com": "https://support.google.com/code/contact/cloud_platform_report",
}

// registries answer for addresses and do not run networks. The second line has those of countries.
var registries = []string{"arin.net", "ripe.net", "apnic.net", "lacnic.net", "afrinic.net", "iana.org",
	"cnnic.cn", "nic.or.kr", "nic.ad.jp", "twnic.tw", "twnic.net.tw", "vnnic.vn", "irinn.in", "idnic.net", "apjii.or.id"}

// Registry asks the regional address registries (RDAP, RFC 9083) who answers for an address. It tells them nothing but the
// address.
type Registry struct {
	Client    *http.Client
	Bootstrap string        // bootstrapURL if empty
	Pause     time.Duration // registryPause if 0

	servers map[string][]registryServer // by the file of IANA
	known   []Network
	asked   int
	next    time.Time
}

type registryServer struct {
	prefix netip.Prefix
	url    string
}

// Find returns the network of addr. The error is ErrNobody together with a network that has no contact.
func (r *Registry) Find(ctx context.Context, addr netip.Addr) (Network, error) {
	addr = addr.Unmap()
	for _, n := range r.known {
		if n.First.Compare(addr) <= 0 && addr.Compare(n.Last) <= 0 {
			return n, n.err()
		}
	}
	server, err := r.server(ctx, addr)
	if err != nil {
		return Network{}, err
	}
	var answer rdapNetwork
	switch err := r.ask(ctx, server+"ip/"+addr.String(), &answer); {
	case errors.Is(err, errNotFound):
		return Network{}, ErrNobody
	case err != nil:
		return Network{}, err
	}
	n := answer.network()
	if n.First.IsValid() && n.First.Compare(addr) <= 0 && addr.Compare(n.Last) <= 0 {
		r.known = append(r.known, n)
	}
	return n, n.err()
}

func (n Network) err() error {
	if len(n.Contacts) == 0 && n.Form == "" {
		return ErrNobody
	}
	return nil
}

// server returns the registry of addr, from the list that IANA publishes.
func (r *Registry) server(ctx context.Context, addr netip.Addr) (string, error) {
	file := "ipv4.json"
	if addr.Is6() {
		file = "ipv6.json"
	}
	if r.servers[file] == nil {
		var list struct {
			Services [][][]string `json:"services"`
		}
		if err := r.ask(ctx, cmp.Or(r.Bootstrap, bootstrapURL)+file, &list); err != nil {
			return "", err
		}
		servers := []registryServer{}
		for _, s := range list.Services {
			if len(s) != 2 {
				continue
			}
			i := slices.IndexFunc(s[1], func(u string) bool { return strings.HasPrefix(u, "https://") })
			if i < 0 {
				continue
			}
			for _, raw := range s[0] {
				if p, err := netip.ParsePrefix(raw); err == nil {
					servers = append(servers, registryServer{p, strings.TrimSuffix(s[1][i], "/") + "/"})
				}
			}
		}
		if r.servers == nil {
			r.servers = make(map[string][]registryServer)
		}
		r.servers[file] = servers
	}
	best := registryServer{}
	for _, s := range r.servers[file] {
		if s.prefix.Contains(addr) && (best.url == "" || s.prefix.Bits() > best.prefix.Bits()) {
			best = s
		}
	}
	if best.url == "" {
		return "", ErrNobody
	}
	return best.url, nil
}

var errNotFound = errors.New("abuse: not found")

// ask reads a JSON document. When the server is asked too often it waits as long as that says, once.
func (r *Registry) ask(ctx context.Context, from string, into any) error {
	for try := 0; ; try++ {
		if err := pause(ctx, time.Until(r.next)); err != nil {
			return err
		}
		r.next = time.Now().Add(cmp.Or(r.Pause, registryPause))
		r.asked++
		retry, err := r.get(ctx, from, into)
		if err == nil || retry == 0 || try > 0 {
			return err
		}
		if err := pause(ctx, retry); err != nil {
			return err
		}
	}
}

func (r *Registry) get(ctx context.Context, from string, into any) (retry time.Duration, err error) {
	ctx, cancel := context.WithTimeout(ctx, registryWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "kyuu")
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return time.Second, fmt.Errorf("abuse: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return 0, errNotFound
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		wait := 5 * time.Second
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = min(time.Duration(s)*time.Second, maxRetryAfter)
		}
		return wait, fmt.Errorf("abuse: %s answered %s", hostOf(from), resp.Status)
	case resp.StatusCode != http.StatusOK:
		return 0, fmt.Errorf("abuse: %s answered %s", hostOf(from), resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(into); err != nil {
		return 0, fmt.Errorf("abuse: read the answer of %s: %w", hostOf(from), err)
	}
	return 0, nil
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Hostname()
	}
	return "the registry"
}

func pause(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type rdapNetwork struct {
	Start    string       `json:"startAddress"`
	End      string       `json:"endAddress"`
	Name     string       `json:"name"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Roles    []string     `json:"roles"`
	VCard    []any        `json:"vcardArray"`
	Entities []rdapEntity `json:"entities"`
}

func (a rdapNetwork) network() Network {
	n := Network{Name: oneLine(a.Name, 60)}
	first, err1 := netip.ParseAddr(a.Start)
	last, err2 := netip.ParseAddr(a.End)
	if err1 == nil && err2 == nil {
		n.First, n.Last = first.Unmap(), last.Unmap()
	}
	n.Contacts = mailboxes(a.Entities, "abuse")
	if len(n.Contacts) == 0 { // the registries of some countries write their own there
		n.Contacts = mailboxes(a.Entities, "technical")
	}
	for _, box := range n.Contacts {
		_, domain, _ := strings.Cut(box, "@")
		n.Form = cmp.Or(n.Form, byForm[box], byForm["@"+domain])
	}
	owner := ""
	for _, e := range a.Entities {
		// Some registries list the handle of the account there as well.
		if name := e.property("fn"); slices.Contains(e.Roles, "registrant") && strings.ContainsFunc(name, func(r rune) bool { return r == ' ' || unicode.IsLower(r) }) {
			owner = cmp.Or(owner, name)
		}
	}
	if owner = oneLine(owner, 60); owner != "" && !strings.EqualFold(owner, n.Name) {
		n.Name = strings.TrimSuffix(owner+" ("+n.Name+")", " ()")
	}
	return n
}

// mailboxes returns those of everybody with a role, except the registries. The one in charge of the network itself comes
// before those in charge of the companies around it.
func mailboxes(level []rdapEntity, role string) []string {
	var out []string
	for len(level) > 0 && len(out) == 0 {
		var below []rdapEntity
		for _, e := range level {
			below = append(below, e.Entities...)
			if !slices.Contains(e.Roles, role) {
				continue
			}
			for _, box := range e.properties("email") {
				box = strings.ToLower(strings.TrimPrefix(box, "mailto:"))
				_, domain, _ := strings.Cut(box, "@")
				if core.ValidMailbox(box) && !slices.Contains(registries, domain) && !slices.Contains(out, box) && len(out) < maxContacts {
					out = append(out, box)
				}
			}
		}
		level = below
	}
	slices.Sort(out)
	return out
}

// property returns a value of the vCard (RFC 7095) of e.
func (e rdapEntity) property(name string) string {
	return append(e.properties(name), "")[0]
}

func (e rdapEntity) properties(name string) []string {
	if len(e.VCard) < 2 {
		return nil
	}
	fields, _ := e.VCard[1].([]any)
	var out []string
	for _, f := range fields {
		field, _ := f.([]any)
		if len(field) < 4 || field[0] != name {
			continue
		}
		if value, ok := field[3].(string); ok && strings.TrimSpace(value) != "" {
			out = append(out, strings.TrimSpace(value))
		}
	}
	return out
}

// oneLine makes a text of someone else fit for a line of a letter.
func oneLine(s string, limit int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f || r >= 0x80 && !printable(r) }), " ")
	if r := []rune(s); len(r) > limit {
		s = strings.TrimSpace(string(r[:limit])) + "..."
	}
	return s
}

func printable(r rune) bool { return strconv.IsPrint(r) }
