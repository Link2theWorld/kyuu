package abuse

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// maxInLetter is for how many addresses the letter says what they did. It names the others too: some networks close a
	// report whose addresses are only in an attachment.
	maxInLetter = 25
	// maxNamed is for how many addresses one letter is.
	maxNamed = 500
	// linesInLetter is for how many lines of the logs it has room.
	linesInLetter = 20
	// askedForEach letter is how many questions the registries get at most.
	askedForEach = 15

	// maxInSubject is for how many addresses the subject names.
	maxInSubject = 3

	stamp = "2006-01-02 15:04"

	request = "Please stop this. If a customer's computer was taken over, please have it cleaned up. Please keep your records of these\n" +
		"connections, and tell me what you did, with a case number if there is one."
)

// Draft is a report that is not stored yet.
type Draft struct {
	core.AbuseReport
	Attackers []Attacker
	Summary   string // optional short factual opening written and checked before use
}

// Group asks the registry about each attacker and makes one report for each network, at most limit of them. Attackers who did
// more come first.
func Group(ctx context.Context, reg *Registry, attackers []Attacker, limit int) ([]Draft, []LeftOut, error) {
	var drafts []Draft
	var out []LeftOut
	byContact := make(map[string]int)
	failures, asked := 0, reg.asked
	for _, a := range attackers {
		addr, err := core.ParseAddrOrPrefix(a.Address)
		if err != nil {
			continue
		}
		leave := func(why string) { out = append(out, LeftOut{a.Address, a.Count, why}) }
		if failures == 3 { // in a row: the others would only wait
			leave(WhyNoAnswer)
			continue
		}
		if reg.asked-asked >= limit*askedForEach {
			leave(WhyTooMany)
			continue
		}
		n, err := reg.Find(ctx, addr.Addr())
		switch {
		case ctx.Err() != nil:
			return nil, nil, ctx.Err()
		case errors.Is(err, ErrNobody):
			leave(WhyNobody)
			continue
		case err != nil:
			failures++
			leave(WhyNoAnswer)
			continue
		}
		failures = 0
		key := cmp.Or(n.Form, strings.Join(n.Contacts, " "))
		i, known := byContact[key]
		switch {
		case !known && len(drafts) == limit, known && len(drafts[i].Attackers) == maxNamed:
			leave(WhyTooMany)
			continue
		case !known:
			i = len(drafts)
			byContact[key] = i
			d := Draft{AbuseReport: core.AbuseReport{Status: core.AbuseReady, Network: n.Name, Form: n.Form}}
			if n.Form == "" {
				d.To = n.Contacts
			}
			drafts = append(drafts, d)
		case drafts[i].Network != n.Name:
			_, drafts[i].Network, _ = strings.Cut(n.Contacts[0], "@")
		}
		drafts[i].Attackers = append(drafts[i].Attackers, a)
		drafts[i].Sources = append(drafts[i].Sources, a.AbuseSource)
	}
	sortLeftOut(out)
	return drafts, out, nil
}

// did says what an attack is, for somebody who runs a network.
var did = map[string]string{
	core.AttackSSHLogin:  "SSH brute force (guesses names and passwords)",
	core.AttackSiteLogin: "login brute force (guesses names and passwords for my website)",
	core.AttackSecrets:   "vulnerability scan (asks for files with passwords and keys)",
	core.AttackExploit:   "web attack (sends requests that use known weaknesses of web software)",
	core.AttackScan:      "vulnerability scan (looks for web software with known weaknesses)",
	core.AttackTool:      "vulnerability scan (tries many ways into a server)",
}

func what(s core.AbuseSource) string {
	parts := make([]string, 0, len(s.Attacks))
	for _, a := range s.Attacks {
		parts = append(parts, cmp.Or(did[a], did[core.AttackTool]))
	}
	slices.Sort(parts)
	return strings.Join(slices.Compact(parts), "; ")
}

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

func span(s core.AbuseSource) string {
	first, last := s.First.UTC(), s.Last.UTC()
	switch {
	case first.Format(stamp) == last.Format(stamp):
		return "on " + first.Format(stamp)
	case first.Format(time.DateOnly) == last.Format(time.DateOnly):
		return "on " + first.Format(stamp) + " to " + last.Format("15:04")
	}
	return "from " + first.Format(stamp) + " to " + last.Format(stamp)
}

// Letter writes the letter of d: a few lines for the mail itself, an empty line and the text. sender is who signs it, and
// attachment the name under which the log lines go with it.
func (d Draft) Letter(sender, from, attachment string) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if d.Form != "" {
		line("Form: %s", d.Form)
		line("")
		line("This network takes reports only on its website, about one address at a time. Below is a text for each.")
		if s := strings.TrimSpace(d.Summary); s != "" {
			line("")
			line("%s", s)
		}
		for _, a := range d.Attackers {
			line("")
			line("")
			line("%s attacked my server. All times are UTC.", a.Address)
			line("")
			d.about(line, a.AbuseSource)
			line("")
			for _, l := range a.Lines[:min(len(a.Lines), linesInLetter)] {
				line("%s", l)
			}
			line("")
			line("%s", request)
		}
		return b.String()
	}

	src := d.Sources
	last := src[0].Last
	for _, s := range src {
		last = later(last, s.Last)
	}
	who := count(len(src), "address", "addresses") + " in your network"
	if len(src) <= maxInSubject {
		var names []string
		for _, s := range src {
			names = append(names, s.Address)
		}
		who = strings.Join(names, ", ")
	}
	line("To: %s", strings.Join(d.To, ", "))
	line("Subject: Abuse report: attacks from %s, %s", who, last.UTC().Format(time.DateOnly))
	line("Attachment: %s", attachment)
	line("")
	line("Hello,")
	line("")
	who = "An address"
	if len(src) > 1 {
		who = count(len(src), "address", "addresses")
	}
	line("%s in your network attacked my server. All times are UTC.", who)
	line("")
	if s := strings.TrimSpace(d.Summary); s != "" {
		line("%s", s)
		line("")
	}
	for _, s := range src[:min(len(src), maxInLetter)] {
		line("%s", s.Address)
		d.about(line, s)
	}
	if len(src) > maxInLetter {
		line("")
		line("So did these:")
		for _, s := range src[maxInLetter:] {
			line("%s", s.Address)
		}
	}
	var lines []string
	all := 0
	for _, a := range d.Attackers {
		all += len(a.Lines)
		lines = append(lines, a.Lines[:min(len(a.Lines), max(1, linesInLetter/len(src)))]...)
	}
	lines = lines[:min(len(lines), linesInLetter)]
	line("")
	if len(lines) < all {
		line("Some lines of my logs. The attached file has more.")
	} else {
		line("The lines of my logs, which are also in the attached file:")
	}
	line("")
	for _, l := range lines {
		line("%s", l)
	}
	line("")
	line("%s", request)
	line("")
	line("Please do not give my name or my e-mail address to your customer.")
	if sender != "" || from != "" {
		line("")
	}
	for _, s := range []string{sender, from} {
		if s != "" {
			line("%s", s)
		}
	}
	return b.String()
}

func (d Draft) about(line func(string, ...any), s core.AbuseSource) {
	line("  %s %s", count(s.Count, "log line", "log lines"), span(s))
	line("  %s", what(s))
	if !s.Reported.IsZero() {
		line("  Reported to you on %s. It has come back since.", s.Reported.UTC().Format(time.DateOnly))
	}
}

// Evidence writes the file with the log lines.
func (d Draft) Evidence() string {
	var b strings.Builder
	b.WriteString("Lines of the logs of my server. All times are UTC. A line has the time, the address that connected, what it asked for,\n" +
		"the answer of the server and how the client called itself, as far as they are known. The names and addresses of my\n" +
		"server and values that can be passwords are left out.\n")
	for _, a := range d.Attackers {
		fmt.Fprintf(&b, "\n%s: %s %s", a.Address, count(a.Count, "line", "lines"), span(a.AbuseSource))
		if a.Count > len(a.Lines) {
			fmt.Fprintf(&b, ", %d of them here", len(a.Lines))
		}
		b.WriteString("\n" + strings.Join(a.Lines, "\n") + "\n")
	}
	return b.String()
}

// Mail is a letter as it leaves.
type Mail struct {
	To         []string
	Subject    string
	Text       string
	Attachment string // name
	Data       []byte // of the attachment
}

// ParseLetter reads a letter that a person may have changed.
func ParseLetter(raw []byte) (Mail, error) {
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	head, text, ok := strings.Cut(strings.TrimLeft(strings.TrimPrefix(string(raw), "\ufeff"), "\n"), "\n\n")
	if !ok || strings.TrimSpace(text) == "" {
		return Mail{}, errors.New("abuse: the letter has no text after its first lines")
	}
	m := Mail{Text: strings.TrimSpace(text) + "\n"}
	for l := range strings.SplitSeq(head, "\n") {
		name, value, _ := strings.Cut(l, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "to":
			for box := range strings.SplitSeq(value, ",") {
				if box = strings.TrimSpace(box); !core.ValidMailbox(box) {
					return Mail{}, fmt.Errorf("abuse: %q is not an e-mail address", box)
				}
				m.To = append(m.To, box)
			}
		case "subject":
			m.Subject = oneLine(value, 200)
		case "attachment":
			m.Attachment = value
		}
	}
	if m.Subject == "" {
		return Mail{}, errors.New("abuse: the letter has no subject")
	}
	if len(m.To) > maxContacts+2 {
		return Mail{}, errors.New("abuse: the letter goes to too many addresses")
	}
	return m, nil
}
