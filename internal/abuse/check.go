package abuse

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Parts of a setup that Check looks at.
const (
	PartSignIn  = "sign_in" // to the mail provider
	PartName    = "name"    // the name of this computer has a public address
	PartReverse = "reverse" // and the address has that name
	PartPort25  = "port_25"
	PartAnswers = "answers" // the domain of the sender takes mail
	PartSPF     = "spf"
	PartDKIM    = "dkim"
	PartDMARC   = "dmarc"
)

// Check is what KYUU found out about one part of the setup for letters. It sends none.
type Check struct {
	Part   string `json:"part"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
	// Record is a DNS record that is missing, as name and text.
	Record [2]string `json:"record,omitzero"`
}

// Check looks whether letters can leave and will be taken for real.
func (s *Mailer) Check(ctx context.Context) []Check {
	if s.Server != "" {
		c, err := s.provider(ctx)
		if err != nil {
			return []Check{{Part: PartSignIn, Detail: err.Error()}}
		}
		_ = c.Quit()
		return []Check{{Part: PartSignIn, OK: true, Detail: s.Server}}
	}
	_, domain, _ := strings.Cut(s.From.Address, "@")
	var out []Check
	add := func(c Check) { out = append(out, c) }

	var own netip.Addr
	name := Check{Part: PartName, Detail: s.Helo + " has no public address"}
	if addrs, err := s.lookup(ctx, s.Helo); err != nil {
		name.Detail = err.Error()
	} else if i := slices.IndexFunc(addrs, func(a netip.Addr) bool { return public(a.Unmap()) }); i >= 0 {
		own = addrs[i].Unmap()
		name.OK, name.Detail = true, s.Helo+" is "+own.String()
	}
	add(name)

	if own.IsValid() {
		reverse := s.PTR
		if reverse == nil {
			reverse = net.DefaultResolver.LookupAddr
		}
		names, err := reverse(ctx, own.String())
		c := Check{Part: PartReverse, Detail: own.String() + " has the name " + cmp.Or(strings.TrimSuffix(strings.Join(names, ", "), "."), "-")}
		if err != nil && len(names) == 0 {
			c.Detail = err.Error()
		}
		c.OK = slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(strings.TrimSuffix(n, "."), s.Helo) })
		add(c)
	}

	hosts, err := s.hosts(ctx, domain)
	answers := Check{Part: PartAnswers, OK: err == nil}
	port := Check{Part: PartPort25, Detail: ErrPort25.Error()}
	if err != nil {
		answers.Detail = err.Error()
	} else {
		answers.Detail = domain + " takes mail at " + hosts[0].name
		for _, h := range hosts {
			if conn, err := s.dial(ctx, net.JoinHostPort(h.addr.String(), "25")); err == nil {
				_ = conn.SetDeadline(time.Now().Add(dialWait))
				hello := make([]byte, 3) // a firewall that answers in place of the server says nothing
				n, _ := conn.Read(hello)
				_ = conn.Close()
				if n == 3 && string(hello) == "220" {
					port.OK, port.Detail = true, h.name+" answers"
					break
				}
			}
		}
	}
	add(answers)
	if err == nil {
		add(port)
	}

	if own.IsValid() {
		c := Check{Part: PartSPF}
		found, err := s.spfRecord(ctx, domain)
		switch {
		case err == nil && s.spfAllows(ctx, found, domain, own, new(int)):
			c.OK, c.Detail = true, found
		case found != "":
			c.Detail = domain + " does not name " + own.String()
			c.Record = [2]string{domain, strings.Replace(found, "v=spf1", "v=spf1 ip4:"+own.String(), 1)}
		default:
			c.Detail = domain + " has no SPF record"
			c.Record = [2]string{domain, "v=spf1 ip4:" + own.String() + " mx ~all"}
		}
		add(c)
	}

	c := Check{Part: PartDKIM, Detail: "no key: set abuse.dkim_selector and run kyuu abuse check --new-key"}
	if s.Sign != nil {
		name, want, err := s.Sign.Record()
		if err != nil {
			c.Detail = err.Error()
		} else {
			c.Detail, c.Record = name+" does not have the key", [2]string{name, want}
			records, _ := s.txt(ctx, name)
			if slices.ContainsFunc(records, func(r string) bool { return tag(r, "p") == tag(want, "p") }) {
				c = Check{Part: PartDKIM, OK: true, Detail: name}
			}
		}
	}
	add(c)

	dmarc := Check{Part: PartDMARC, Detail: domain + " has no DMARC record", Record: [2]string{"_dmarc." + domain, "v=DMARC1; p=none"}}
	records, _ := s.txt(ctx, "_dmarc."+domain)
	if i := slices.IndexFunc(records, func(r string) bool { return tag(r, "v") == "DMARC1" }); i >= 0 {
		dmarc = Check{Part: PartDMARC, OK: true, Detail: records[i]}
	}
	add(dmarc)
	return out
}

func (s *Mailer) txt(ctx context.Context, name string) ([]string, error) {
	if s.TXT != nil {
		return s.TXT(ctx, name)
	}
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// tag returns a value of a record like "v=DKIM1; k=rsa; p=...".
func tag(record, name string) string {
	for part := range strings.SplitSeq(record, ";") {
		if key, value, ok := strings.Cut(part, "="); ok && strings.TrimSpace(key) == name {
			return strings.Join(strings.Fields(value), "")
		}
	}
	return ""
}

func (s *Mailer) spfRecord(ctx context.Context, domain string) (string, error) {
	records, err := s.txt(ctx, domain)
	for _, r := range records {
		if r == "v=spf1" || strings.HasPrefix(r, "v=spf1 ") {
			return r, nil
		}
	}
	return "", cmp.Or(err, fmt.Errorf("%s has no SPF record", domain))
}

// spfAllows reports whether a record lets ip send mail for domain. It knows the parts of RFC 7208 that name addresses.
func (s *Mailer) spfAllows(ctx context.Context, record, domain string, ip netip.Addr, asked *int) bool {
	redirect := ""
	for _, term := range strings.Fields(record)[1:] {
		if value, ok := strings.CutPrefix(term, "redirect="); ok {
			redirect = value
			continue
		}
		pass := true
		if strings.ContainsRune("+-~?", rune(term[0])) {
			pass, term = term[0] == '+', term[1:]
		}
		if s.spfNames(ctx, term, domain, ip, asked) {
			return pass
		}
	}
	return redirect != "" && s.spfNames(ctx, "include:"+redirect, domain, ip, asked)
}

// spfNames reports whether one part of a record is about ip.
func (s *Mailer) spfNames(ctx context.Context, term, domain string, ip netip.Addr, asked *int) bool {
	name, value, _ := strings.Cut(term, ":")
	name, length, _ := strings.Cut(strings.ToLower(name), "/")
	switch name {
	case "all":
		return true
	case "ip4":
		p, err := core.ParseAddrOrPrefix(value)
		return err == nil && p.Contains(ip)
	case "a", "mx", "include":
		if *asked++; *asked > 10 { // of the RFC
			return false
		}
	}
	if host, bits, ok := strings.Cut(value, "/"); ok {
		value, length = host, bits
	}
	bits, err := strconv.Atoi(length)
	if err != nil || bits > ip.BitLen() {
		bits = ip.BitLen()
	}
	near := func(a netip.Addr) bool {
		p, err := a.Unmap().Prefix(bits)
		return err == nil && p.Contains(ip)
	}
	switch at := cmp.Or(value, domain); name {
	case "a":
		addrs, _ := s.lookup(ctx, at)
		return slices.ContainsFunc(addrs, near)
	case "mx":
		hosts, _ := s.hosts(ctx, at)
		return slices.ContainsFunc(hosts, func(h mailHost) bool { return near(h.addr) })
	case "include":
		r, err := s.spfRecord(ctx, value)
		return err == nil && s.spfAllows(ctx, r, value, ip, asked)
	}
	return false
}

// Ready reports whether letters can leave and will not be thrown away for what the checks found.
func Ready(checks []Check) bool {
	signed := false // one of the two tells other servers that the letter is real
	for _, c := range checks {
		switch c.Part {
		case PartSPF, PartDKIM:
			signed = signed || c.OK
		case PartDMARC:
		default:
			if !c.OK {
				return false
			}
			signed = signed || c.Part == PartSignIn
		}
	}
	return signed
}
