// Package abuse reports attackers to the networks that they come from. It finds them in the logs, keeps lines that show what
// they did, asks the address registries where a network takes reports, and writes the letters. A letter leaves only when a
// person sends it.
package abuse

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	maxLines = 40 // of the logs, for one address

	// againAfter is how long a network has to answer before KYUU writes to it about the same address again.
	againAfter = 3 * 24 * time.Hour
)

// Why an address that attacked is in no report.
const (
	WhyOwn      = "own"       // it belongs to the owner, or the owner said that KYUU must leave it alone
	WhyProxy    = "proxy"     // it is a proxy in front of the server
	WhySignedIn = "signed_in" // somebody got into the server from there
	WhyReported = "reported"  // it was reported, and has not come back or not been given time
	WhyNobody   = "nobody"    // the registry names nobody who takes reports
	WhyNoAnswer = "no_answer" // the registry did not answer
	WhyTooMany  = "too_many"  // others did more
)

// Options says where to look for attackers and whom not to report.
type Options struct {
	AccessLogs, SSHLogs []string
	Decoys              []string  // paths on the sites where KYUU answers itself
	Since               time.Time // what happened before is too old
	Now                 time.Time
	Zone                *time.Location // of log lines that name none

	Own      []netip.Prefix       // addresses that belong to the owner
	Names    []string             // of the servers, which the letters leave out
	Reported map[string]time.Time // when a report about an address last went out
}

// Attacker is an address that attacked, with lines that show it.
type Attacker struct {
	core.AbuseSource
	Lines []string
}

// LeftOut is an address that attacked and is in no report.
type LeftOut struct {
	Address string `json:"address"`
	Count   int    `json:"count"`
	Why     string `json:"why"`
}

// Collect reads the logs, with what log rotation put aside, and returns who attacked, those who did most first. A log that it
// cannot read comes back in anomaly.LogErrors, together with what the others show.
func Collect(ctx context.Context, opts Options) ([]Attacker, []LeftOut, error) {
	did := make(map[string]map[string]bool) // address -> attacks
	unread, err := opts.eachDay(ctx, func(access, ssh []string) error {
		w, err := opts.watch(access, ssh, func(ev anomaly.AnomalyEvent) {
			// KYUU has to be sure that it was an attack, and who it was.
			if ev.Severity.Weight() < core.RiskHigh.Weight() || ev.AskFirst != "" || ev.SourceIP == "" || ev.SourceCIDR != "" {
				return
			}
			who := core.ClientKey(ev.SourceIP)
			if !ev.ObservedAt.After(opts.from(who)) {
				return
			}
			if did[who] == nil {
				did[who] = make(map[string]bool)
			}
			did[who][attackOf(ev)] = true
		})
		if err != nil {
			return err
		}
		// Drain stops after so many lines, and continues there.
		for {
			if _, err = w.Drain(ctx); !tooLong(err) {
				return err
			}
		}
	})
	if err != nil {
		return nil, nil, err
	}

	found := make(map[string]*evidence)
	if len(did) > 0 {
		_, err = opts.eachDay(ctx, func(access, ssh []string) error {
			w, err := opts.watch(access, ssh, func(anomaly.AnomalyEvent) {})
			if err != nil {
				return err
			}
			return w.Lines(ctx, func(l anomaly.LogLine) {
				who := core.ClientKey(l.IP)
				if did[who] == nil || l.Unsure {
					return
				}
				if l.NoZone && opts.Zone != nil {
					t := l.At.UTC()
					l.At = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), opts.Zone).UTC()
				}
				e := found[who]
				if e == nil {
					e = &evidence{}
					found[who] = e
				}
				e.signedIn = e.signedIn || l.In
				if l.At.After(opts.from(who)) {
					e.add(l)
				}
			})
		})
		if err != nil {
			return nil, nil, err
		}
	}

	hide := newMask(opts.Names, opts.Own)
	var attackers []Attacker
	var out []LeftOut
	for who, attacks := range did {
		e := found[who]
		if e == nil {
			continue
		}
		reported := opts.Reported[who]
		if why := leaveOut(who, e, reported, opts); why != "" {
			out = append(out, LeftOut{who, e.count, why})
			continue
		}
		if e.count == 0 {
			continue // too old
		}
		a := Attacker{AbuseSource: core.AbuseSource{
			Address: who, Attacks: slices.Sorted(maps.Keys(attacks)), Count: e.count, First: e.first, Last: e.last, Reported: reported,
		}}
		for _, l := range e.sample() {
			a.Lines = append(a.Lines, hide.line(l))
		}
		attackers = append(attackers, a)
	}
	slices.SortFunc(attackers, func(a, b Attacker) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Address, b.Address))
	})
	sortLeftOut(out)
	if len(unread) > 0 {
		return attackers, out, unread
	}
	return attackers, out, nil
}

func (o Options) watch(access, ssh []string, on func(anomaly.AnomalyEvent)) (*anomaly.LogTailWatcher, error) {
	return anomaly.NewLogTailWatcher(anomaly.LogTailWatcherConfig{
		AccessLogPaths: access,
		SSHLogPaths:    ssh,
		Clock:          func() time.Time { return o.Now },
		DecoyPaths:     func(context.Context) ([]string, error) { return o.Decoys, nil },
		OnAnomaly:      func(_ context.Context, ev anomaly.AnomalyEvent) { on(ev) },
	})
}

// from returns since when what an address does belongs into a report.
func (o Options) from(who string) time.Time { return later(o.Since, o.Reported[who]) }

func sortLeftOut(out []LeftOut) {
	slices.SortFunc(out, func(a, b LeftOut) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Address, b.Address))
	})
}

func tooLong(err error) bool {
	var unread anomaly.LogErrors
	return errors.As(err, &unread) && slices.ContainsFunc(unread, func(e anomaly.LogError) bool { return errors.Is(e.Err, anomaly.ErrLogTooLong) })
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// leaveOut returns why there is no report about an address, or nothing.
func leaveOut(who string, e *evidence, reported time.Time, opts Options) string {
	p, err := core.ParseAddrOrPrefix(who)
	overlaps := func(list []netip.Prefix) bool { return slices.ContainsFunc(list, p.Overlaps) }
	switch {
	case err != nil || !public(p.Addr()) || overlaps(opts.Own):
		return WhyOwn
	case overlaps(core.CloudflareNetworks):
		return WhyProxy
	case e.signedIn:
		return WhySignedIn
	case !reported.IsZero() && (e.count == 0 || opts.Now.Sub(reported) < againAfter):
		return WhyReported
	}
	return ""
}

// public reports whether addr is one that a network on the internet answers for.
func public(addr netip.Addr) bool {
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !slices.ContainsFunc(special, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// special are the networks of RFC 6890 and RFC 5737 that netip does not know, without those for examples in documents.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2002::/16"),
}

// attackOf names what an event shows.
func attackOf(ev anomaly.AnomalyEvent) string {
	switch ev.Category {
	case anomaly.CategoryAuthBruteForce:
		if ev.Source == anomaly.SourceSSHLog {
			return core.AttackSSHLogin
		}
		return core.AttackSiteLogin
	case anomaly.CategoryExploitAttempt:
		if slices.Contains(ev.Signals, "secret_files_taken") || slices.Contains(ev.Signals, "credential_bridge_path_hunt") {
			return core.AttackSecrets
		}
		return core.AttackExploit
	case anomaly.CategoryAutomatedScanner:
		return core.AttackScan
	}
	return core.AttackTool
}

// evidence is what the logs have about one address.
type evidence struct {
	count       int
	first, last time.Time
	signedIn    bool

	lines []anomaly.LogLine
	every int // of which one is kept
}

func (e *evidence) add(l anomaly.LogLine) {
	if e.count == 0 || l.At.Before(e.first) {
		e.first = l.At
	}
	if l.At.After(e.last) {
		e.last = l.At
	}
	e.every = max(e.every, 1)
	if e.count%e.every == 0 {
		if len(e.lines) == 2*maxLines {
			e.lines = everySecond(e.lines)
			e.every *= 2
		}
		if e.count%e.every == 0 {
			e.lines = append(e.lines, l)
		}
	}
	e.count += max(l.Times, 1)
}

func everySecond(lines []anomaly.LogLine) []anomaly.LogLine {
	kept := lines[:0]
	for i := 0; i < len(lines); i += 2 {
		kept = append(kept, lines[i])
	}
	return kept
}

// sample returns lines from the whole time, in order.
func (e *evidence) sample() []anomaly.LogLine {
	slices.SortStableFunc(e.lines, func(a, b anomaly.LogLine) int { return a.At.Compare(b.At) })
	if len(e.lines) <= maxLines {
		return e.lines
	}
	out := make([]anomaly.LogLine, 0, maxLines)
	for i := range maxLines {
		out = append(out, e.lines[i*(len(e.lines)-1)/(maxLines-1)])
	}
	return out
}
