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

// weakRecords is how many weak records of an address it takes to report it, unless a person chose the address: a search
// engine or a curious visitor asks for a strange page once or twice.
const weakRecords = 3

// Record is an attack event recorded by KYUU itself when logs are missing or do not hold it.
type Record struct {
	At        time.Time
	Address   string
	Attack    string // one of core.Attack*
	Method    string // HTTP method, or empty for non-HTTP events
	Target    string // request path or factual action
	UserAgent string
	Status    int
	Host      string // server or site name to mask out
	SSH       bool
	Login     string
	Account   string
	Times     int
	In        bool // it also logged in
	Weak      bool // a request that says little by itself, see weakRecords
	Generic   bool // fallback line when no concrete log or request line exists for this address
}

// Options says where to look for attackers and whom not to report.
type Options struct {
	AccessLogs, SSHLogs []string
	Decoys              []string  // paths on the sites where KYUU answers itself
	Records             []Record  // events recorded by KYUU besides the logs
	Tokens              []string  // decoy tokens to mask out of every line
	Since               time.Time // what happened before is too old
	Until               time.Time // what happened after is outside the period; zero means no upper bound
	Now                 time.Time
	Zone                *time.Location // of log lines that name none

	Addresses []string             // if non-empty, look only at these addresses or networks
	Own       []netip.Prefix       // addresses that belong to the owner
	Names     []string             // of the servers, which the letters leave out
	Reported  map[string]time.Time // when a report about an address last went out

	// OnLogStart receives the oldest line timestamp seen in the logs (clamped to Since when older rotated files exist).
	OnLogStart func(time.Time)
	// OnStep is called as collection advances ("read", "pick").
	OnStep func(string)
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

// Collect reads the logs, with what log rotation put aside, together with KYUU's own records, and returns who attacked,
// those who did most first. A log that it cannot read comes back in anomaly.LogErrors, together with what the others show.
func Collect(ctx context.Context, opts Options) ([]Attacker, []LeftOut, error) {
	opts.step("read")
	only, filterAddr := parsePrefixes(opts.Addresses)
	matches := func(who string) bool {
		if !filterAddr {
			return true
		}
		p, err := core.ParseAddrOrPrefix(who)
		return err == nil && slices.ContainsFunc(only, p.Overlaps)
	}

	did := make(map[string]map[string]bool) // address -> attacks
	var unread anomaly.LogErrors
	var oldestLog time.Time
	hasOlder := false
	hasLogs := len(opts.AccessLogs)+len(opts.SSHLogs) > 0
	if hasLogs {
		var err error
		unread, hasOlder, err = opts.eachDay(ctx, func(access, ssh []string) error {
			w, err := opts.watch(access, ssh, func(ev anomaly.AnomalyEvent) {
				// KYUU has to be sure that it was an attack, and who it was.
				if ev.Severity.Weight() < core.RiskHigh.Weight() || ev.AskFirst != "" || ev.SourceIP == "" || ev.SourceCIDR != "" {
					return
				}
				who := clientKey(ev.SourceIP)
				if !matches(who) || !opts.inWindow(ev.ObservedAt, who) {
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
			for _, l := range w.FirstLines(ctx) {
				at := opts.lineTime(l)
				if !at.IsZero() && (oldestLog.IsZero() || at.Before(oldestLog)) {
					oldestLog = at
				}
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
		if !oldestLog.IsZero() && opts.OnLogStart != nil {
			if hasOlder && !opts.Since.IsZero() && oldestLog.After(opts.Since) {
				oldestLog = opts.Since
			}
			opts.OnLogStart(oldestLog)
		}
	}

	// Merge KYUU's own records (decoy uses and stored attack events) as a second source besides the logs.
	found := make(map[string]*evidence)
	generic := make(map[string][]anomaly.LogLine)
	concrete := make(map[string][]anomaly.LogLine)
	weak := make(map[string]int)
	for _, rec := range opts.Records {
		if who := clientKey(rec.Address); rec.Weak && who != "" && matches(who) && opts.inWindow(rec.At, who) {
			weak[who]++
		}
	}
	for _, rec := range opts.Records {
		who := clientKey(rec.Address)
		if who == "" || !matches(who) || !opts.inWindow(rec.At, who) {
			continue
		}
		if rec.Weak && !filterAddr && did[who] == nil && weak[who] < weakRecords {
			continue
		}
		if did[who] == nil {
			did[who] = make(map[string]bool)
		}
		did[who][cmp.Or(rec.Attack, core.AttackTool)] = true
		line := rec.logLine(who, opts.Tokens)
		if rec.Generic {
			generic[who] = append(generic[who], line)
			continue
		}
		concrete[who] = append(concrete[who], line)
	}

	if len(did) > 0 && hasLogs {
		_, _, err := opts.eachDay(ctx, func(access, ssh []string) error {
			w, err := opts.watch(access, ssh, func(anomaly.AnomalyEvent) {})
			if err != nil {
				return err
			}
			return w.Lines(ctx, func(l anomaly.LogLine) {
				who := clientKey(l.IP)
				if did[who] == nil || l.Unsure {
					return
				}
				l.At = opts.lineTime(l)
				e := found[who]
				if e == nil {
					e = &evidence{}
					found[who] = e
				}
				e.signedIn = e.signedIn || l.In
				if opts.inWindow(l.At, who) {
					e.add(l)
					if !l.SSH { // the web server and the decoy behind it note the same request
						if i := slices.IndexFunc(concrete[who], func(r anomaly.LogLine) bool { return !r.SSH && l.At.Sub(r.At).Abs() <= 2*time.Second }); i >= 0 {
							concrete[who] = slices.Delete(concrete[who], i, i+1)
						}
					}
				}
			})
		})
		if err != nil {
			return nil, nil, err
		}
	}

	for who, lines := range concrete {
		e := found[who]
		if e == nil {
			e = &evidence{}
			found[who] = e
		}
		for _, l := range lines {
			e.add(l)
		}
	}

	// Add generic stored-event lines only when no concrete log or request lines exist for that address.
	for who, lines := range generic {
		e := found[who]
		if e != nil && e.count > 0 {
			continue
		}
		if e == nil {
			e = &evidence{}
			found[who] = e
		}
		for _, l := range lines {
			e.signedIn = e.signedIn || l.In
			e.add(l)
		}
	}

	opts.step("pick")
	hide := newMask(opts.Names, opts.Own, opts.Tokens)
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

func (o Options) step(name string) {
	if o.OnStep != nil {
		o.OnStep(name)
	}
}

func (o Options) lineTime(l anomaly.LogLine) time.Time {
	if l.NoZone && o.Zone != nil {
		t := l.At.UTC()
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), o.Zone).UTC()
	}
	return l.At
}

// inWindow reports whether at falls inside the chosen period and after any prior report for who.
func (o Options) inWindow(at time.Time, who string) bool {
	if at.IsZero() {
		return false
	}
	if reported := o.Reported[who]; !reported.IsZero() && !at.After(reported) {
		return false
	}
	if !o.Since.IsZero() && at.Before(o.Since) {
		return false
	}
	if !o.Until.IsZero() && at.After(o.Until) {
		return false
	}
	return true
}

func (r Record) logLine(who string, tokens []string) anomaly.LogLine {
	target := r.Target
	if !r.SSH && r.Method != "" {
		target = MaskDecoyPath(target, tokens)
	}
	ip := r.Address
	if p, err := core.ParseAddrOrPrefix(ip); err == nil && p.IsSingleIP() {
		ip = p.Addr().String()
	} else if ip == "" {
		ip = who
	}
	return anomaly.LogLine{
		At:        r.At.UTC(),
		IP:        ip,
		Method:    r.Method,
		Host:      r.Host,
		Target:    target,
		UserAgent: r.UserAgent,
		Status:    r.Status,
		SSH:       r.SSH,
		Login:     r.Login,
		Account:   r.Account,
		Times:     r.Times,
		In:        r.In,
	}
}

func clientKey(raw string) string {
	if p, err := core.ParseAddrOrPrefix(raw); err == nil {
		if p.IsSingleIP() {
			return core.ClientKey(p.Addr().String())
		}
		return core.ClientKey(p.String())
	}
	return core.ClientKey(raw)
}

func parsePrefixes(raw []string) ([]netip.Prefix, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		if p, err := core.ParseAddrOrPrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out, true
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
