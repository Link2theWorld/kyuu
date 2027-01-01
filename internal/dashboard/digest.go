package dashboard

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/wording"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

const (
	maxDigestAlerts = 20 // that a summary keeps the titles of
	maxDigestTitles = 3  // on its line
	maxDigestNames  = 4  // as on the pages
	maxDigestOpen   = 5000

	loginsReach = 15 * 24 * time.Hour // a server tells of the logins of 14 days
)

// DigestFacts is what a daily summary says. It counts as the pages do.
type DigestFacts struct {
	Servers    int               `json:"servers"`          // that the last audit read
	Checked    time.Time         `json:"checked,omitzero"` // the last audit
	Stale      bool              `json:"stale,omitempty"`  // there was none in time
	Missed     []string          `json:"missed,omitempty"` // the servers that it could not read
	Unread     int               `json:"unread,omitempty"` // parts of servers, and other sources
	Intrusions []DigestIntrusion `json:"intrusions,omitempty"`
	New        []DigestAlert     `json:"new,omitempty"` // the most urgent ones
	NewNow     int               `json:"new_now,omitempty"`
	NewSoon    int               `json:"new_soon,omitempty"`
	NewLater   int               `json:"new_later,omitempty"`
	Fixed      int               `json:"fixed,omitempty"`
	Open       int               `json:"open,omitempty"` // alerts from before
	Waiting    int               `json:"waiting,omitempty"`
	Blocked    int               `json:"blocked,omitempty"` // addresses
	Edge       int               `json:"edge,omitempty"`    // requests that Cloudflare stopped
	EdgeMin    bool              `json:"edge_min,omitempty"`
	Decoys     int               `json:"decoys,omitempty"`
	DecoysUsed int               `json:"decoys_used,omitempty"`
	Off        time.Duration     `json:"off,omitempty"` // KYUU did not run
}

// DigestPage is a summary for the page, in all of its languages.
type DigestPage struct {
	Since string      `json:"since"`
	Until string      `json:"until"`
	Title [4]string   `json:"title"`
	Lines [][4]string `json:"lines"`
}

// Page returns the words of f, with the clock of a place.
func (f DigestFacts) Page(since, until time.Time, clock *time.Location) DigestPage {
	out := DigestPage{Since: since.UTC().Format(time.RFC3339), Until: until.UTC().Format(time.RFC3339), Title: wording.Every(f.Title)}
	for _, l := range wording.Langs {
		for i, line := range f.Lines(l, clock, true) {
			if i == len(out.Lines) {
				out.Lines = append(out.Lines, [4]string{})
			}
			out.Lines[i][l] = line
		}
	}
	return out
}

// DigestView is what the page of the summaries shows.
type DigestView struct {
	Now      DigestPage   `json:"now"`      // what one would say now
	Count    []string     `json:"count"`    // the lines of a channel that gets no names, in Language
	Minimal  bool         `json:"minimal"`  // all channels are like that
	Language int          `json:"language"` // of the messages: a column of the rows
	AIGets   *DigestAsk   `json:"ai_gets"`  // null without news
	Tried    *DigestTry   `json:"tried"`
	Past     []DigestPast `json:"past"`
}

// DigestAsk is all that an AI gets for its text. A mark stands for each number with its noun, each server and each alert.
type DigestAsk struct {
	Must   []string                 `json:"must"`
	Facts  map[string]DigestAskFact `json:"facts"`
	Alerts []DigestAskAlert         `json:"alerts"`
}

// DigestAskFact is a number and the words that take the place of its mark.
type DigestAskFact struct {
	N  int    `json:"n"`
	Is string `json:"is"`
}

// DigestAskAlert is a kind of alert, in the words of KYUU, and the marks of the servers that have it.
type DigestAskAlert struct {
	Mark string   `json:"mark"`
	What string   `json:"what"`
	Do   string   `json:"do"`
	On   []string `json:"on"`
}

// DigestTry is what an AI wrote. Failed means that KYUU does not use it.
type DigestTry struct {
	Text   string `json:"text"`
	By     string `json:"by"`
	Tokens int    `json:"tokens"`
	Failed bool   `json:"failed"`
}

// DigestPast is a summary that KYUU made. State is one of the states of store.Digest.
type DigestPast struct {
	Slot  string `json:"slot"`
	State string `json:"state"`
	Tone  string `json:"tone"`
	DigestPage
	DigestTry
}

// DigestRequest replaces all that the owner chose about the summaries. Without an hour there are none.
type DigestRequest struct {
	Morning  *int   `json:"morning"`
	Evening  *int   `json:"evening"`
	Send     bool   `json:"send"`
	AI       bool   `json:"ai"`
	Language string `json:"language"` // of the messages: that of the page
}

// HomeDigest is what the page says about the summaries everywhere. What changes all the time is in DigestView.
type HomeDigest struct {
	Morning *int            `json:"morning"` // an hour, or null
	Evening *int            `json:"evening"`
	Send    bool            `json:"send"`
	AI      bool            `json:"ai"`
	Next    string          `json:"next"`
	Last    *HomeDigestLast `json:"last"`
	Failed  bool            `json:"failed"` // the last one did not go out
}

// HomeDigestLast is the newest summary. Its title names nobody.
type HomeDigestLast struct {
	Slot  string    `json:"slot"`
	Title [4]string `json:"title"`
	Tone  string    `json:"tone"`
}

// DigestIntrusion is one that is new, or that nobody has dealt with.
type DigestIntrusion struct {
	Servers []string `json:"on"`
	Handled bool     `json:"handled,omitempty"`
}

// DigestAlert is one problem on one or more servers, as one row of the page.
type DigestAlert struct {
	Rule    string    `json:"rule"`
	Urgency string    `json:"u"`
	Title   [4]string `json:"title"`
	Servers []string  `json:"on"`
	Upgrade bool      `json:"upgrade,omitempty"` // a version without the flaw is out
}

// Digest sums up the time from since to until. open is what the last summary returned, and nil for the first one.
func (s *Server) Digest(ctx context.Context, since, until time.Time, open []string) (f DigestFacts, now []string, err error) {
	home, err := s.buildHome(ctx, "")
	if err != nil {
		return f, nil, err
	}
	findings, err := s.cfg.Store.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return f, nil, err
	}
	names := make(map[string]string, len(home.Servers))
	for _, x := range home.Servers {
		names[x.ID] = plainLine(core.SanitizeUntrustedText(firstNonEmpty(x.Name, x.ID), 64))
	}
	named := func(id string) string { return firstNonEmpty(names[id], id) }

	f.Servers, f.Stale, f.Unread = home.Checked, home.Audit != "", len(home.Missed)
	if home.Audits != nil {
		f.Checked, _ = time.Parse(time.RFC3339, home.Audits.Last)
	}
	for _, x := range home.Servers {
		if x.Why != "" {
			f.Missed = append(f.Missed, named(x.ID))
		}
		f.Unread += len(x.Unread)
	}
	f.Waiting = requestsOf(home.Blocking)

	// A time after until is of a clock that was ahead.
	within := func(t time.Time) bool { return !t.Before(since) && !t.After(until) }
	uses, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{Tier: core.TrapTierInternal, ExcludeSelfTest: true, Brief: true, Since: since.Add(-loginsReach), Until: until})
	if err != nil {
		return f, nil, err
	}
	news := make(map[string]bool) // the intrusions that the last summary could not know of
	for _, ev := range uses {
		if _, _, id, used := DecoyUse(ev, core.IssuedTrap{}); used && within(noticedAt(ev)) {
			f.DecoysUsed++
			news[id] = true
		}
	}
	for _, x := range home.Incidents {
		at, _ := time.Parse(time.RFC3339, x.At)
		if x.Handled && !at.After(since) && !slices.ContainsFunc(x.Intrusions, func(id string) bool { return news[id] }) {
			continue
		}
		in := DigestIntrusion{Handled: x.Handled}
		for _, h := range x.Hosts {
			in.Servers = append(in.Servers, named(h))
		}
		f.Intrusions = append(f.Intrusions, in)
	}

	was := make(map[string]bool, len(open))
	for _, id := range open {
		was[id] = true
	}
	byID := make(map[string]core.Finding, len(findings))
	for _, x := range findings {
		byID[x.ShortID()] = x
	}
	var fresh, old, fixed []core.Finding
	for _, a := range home.Alerts {
		x := byID[a.ID]
		now = append(now, a.ID)
		if open == nil && x.FirstSeenAt.Before(since) || was[a.ID] {
			old = append(old, x)
		} else {
			fresh = append(fresh, x)
		}
	}
	cov, err := s.cfg.Coverage(ctx)
	if err != nil {
		return f, nil, err
	}
	_, read := cov.Read(nil, findings)
	for _, x := range repairedFindings(read) {
		if open == nil && within(x.LastSeenAt) || was[x.ShortID()] || open != nil && within(x.FirstSeenAt) {
			fixed = append(fixed, x)
		}
	}
	rows := digestRows(fresh, named)
	for _, r := range rows {
		switch r.Urgency {
		case "now":
			f.NewNow++
		case "soon":
			f.NewSoon++
		default:
			f.NewLater++
		}
	}
	f.New, f.Open, f.Fixed = rows[:min(len(rows), maxDigestAlerts)], len(digestRows(old, named)), len(digestRows(fixed, named))
	if f.Stale { // what KYUU did not look for is not gone
		for _, id := range open {
			if !slices.Contains(now, id) {
				now = append(now, id)
			}
		}
	}

	blocks, err := s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementExpired, core.EnforcementRolledBack}})
	if err != nil {
		return f, nil, err
	}
	blocked := make(map[string]bool)
	for _, r := range blocks {
		// Nothing says when a block began. One that waited last time began since.
		if r.Hold == "" && !r.Wrong() && (within(r.CreatedAt) || was[r.ID]) {
			for _, address := range r.Listed() {
				blocked[address] = true
			}
		}
	}
	f.Blocked = len(blocked)
	waiting, err := s.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
	if err != nil {
		return f, nil, err
	}
	for _, r := range waiting {
		now = append(now, r.ID)
	}

	// Whole hours, so that each is in one summary only.
	if last := until.Truncate(time.Hour).Add(-time.Second); last.After(since.Truncate(time.Hour)) {
		for _, z := range home.Cloudflare {
			sum, err := s.cfg.Store.CloudflareEdgeSummary(ctx, z.ID, since, last)
			if err != nil {
				return f, nil, err
			}
			f.Edge, f.EdgeMin = f.Edge+sum.Stopped, f.EdgeMin || sum.Capped
		}
	}
	events, err := s.cfg.Store.ListTrapEvents(ctx, store.TrapEventFilter{Tier: core.TrapTierExternal, Kind: core.TrapEventRecon, ExcludeSelfTest: true, Brief: true, Since: since, Until: until})
	if err != nil {
		return f, nil, err
	}
	for _, ev := range events {
		if !ev.PublicScanner {
			f.Decoys++
		}
	}
	return f, append([]string{}, now[:min(len(now), maxDigestOpen)]...), nil
}

// noticedAt returns when KYUU knew of the use of a decoy. The use of a fake login shows only when KYUU reads the log.
func noticedAt(ev core.TrapTriggerEvent) time.Time {
	if at, err := time.Parse(time.RFC3339Nano, ev.Headers[core.LoginNoticedHeader]); err == nil {
		return at
	}
	return ev.TriggeredAt
}

// requestsOf counts what waits for a person as the page does: an attack that one answer decides is one.
func requestsOf(b HomeBlocking) int {
	n := b.Waiting
	for _, a := range b.Attacks {
		if a.Requests > 1 || a.Sources > 1 || a.Deed == string(core.DeedFlood) {
			n -= a.Requests - 1
		}
	}
	return n
}

// repairedFindings are those that an audit found and a later one did not.
func repairedFindings(findings []core.Finding) (gone []core.Finding) {
	for _, f := range findings {
		if f.Status == core.StatusFixed && !f.Live() && f.RuleID != zerotrust.RuleUnconfirmedChange && isAlert(f) {
			gone = append(gone, f)
		}
	}
	return gone
}

// digestRows makes one row of the same problem on several servers, as alertRows in alerts.js does.
func digestRows(findings []core.Finding, named func(string) string) []DigestAlert {
	var rows []DigestAlert
	at := make(map[string][]int)
	for _, f := range findings {
		title, do := wording.English.Alert(f)
		key, host := strings.Join([]string{f.RuleID, title, do}, "\x00"), named(f.Asset.Host)
		i := slices.IndexFunc(at[key], func(i int) bool { return !slices.Contains(rows[i].Servers, host) })
		if i >= 0 {
			i = at[key][i]
			rows[i].Servers = append(rows[i].Servers, host)
			continue
		}
		at[key] = append(at[key], len(rows))
		rows = append(rows, DigestAlert{Rule: f.RuleID, Urgency: urgencyOf(f.Severity), Servers: []string{host}, Upgrade: f.Vuln != nil && f.Vuln.FixedVersion != "",
			Title: wording.Every(func(l wording.Lang) string { title, _ := l.Alert(f); return plainLine(title) })})
	}
	return rows
}

// plainLine keeps a name that an attacker chose from beginning a line of its own, or from turning the words around it.
func plainLine(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
}

// Tone is the sign of a summary on the page.
func (f DigestFacts) Tone() string {
	switch {
	case f.Unhandled() > 0:
		return "intr"
	case f.NewNow > 0:
		return "now"
	case f.Stale || len(f.Missed) > 0:
		return "miss"
	case f.News():
		return "soon"
	case f.Unread > 0 || f.Off >= time.Hour: // nobody saw who came in that time
		return "miss"
	}
	return "good"
}

// NewAlerts counts the rows that the last summary did not have.
func (f DigestFacts) NewAlerts() int { return f.NewNow + f.NewSoon + f.NewLater }

// Unhandled counts the intrusions that wait for the person.
func (f DigestFacts) Unhandled() (n int) {
	for _, x := range f.Intrusions {
		if !x.Handled {
			n++
		}
	}
	return n
}

// News reports whether there is something that lines alone may not make clear.
func (f DigestFacts) News() bool {
	return len(f.Intrusions) > 0 || f.NewAlerts() > 0 || len(f.Missed) > 0
}

func number(n int) wording.Vars { return wording.Vars{"n": strconv.Itoa(n)} }

// Title says the most important thing. It has numbers and no names.
func (f DigestFacts) Title(l wording.Lang) string {
	also := ""
	if n := len(f.Missed); n > 0 {
		also = l.Say("dgAlso", number(n))
	}
	switch {
	case f.Unhandled() > 0:
		return l.Say("dgIntrusion", number(f.Unhandled())) + also
	case f.NewNow > 0:
		return l.Say("dgNow", number(f.NewNow)) + also
	case f.Stale:
		return l.Say("dgStale", nil)
	case also != "":
		return l.Say("dgMissed", number(len(f.Missed)))
	case len(f.Intrusions) > 0:
		return l.Say("dgHandled", number(len(f.Intrusions)))
	case f.NewAlerts() > 0:
		return l.Say("dgNew", number(f.NewAlerts()))
	case f.Off >= time.Hour:
		return l.Say("dgOff", wording.Vars{"long": f.offFor(l)})
	case f.Unread > 0:
		return l.Say("dgUnread", number(f.Unread))
	}
	return l.Say("dgNone", nil)
}

// offFor says how long KYUU did not run.
func (f DigestFacts) offFor(l wording.Lang) string {
	if m := int(f.Off.Round(time.Minute).Minutes()); m < 90 {
		return l.Console("minutes", number(m))
	}
	return l.Console("hours", number(int(f.Off.Round(time.Hour).Hours())))
}

// Lines are the facts in words, with the clock of a place. Without names they have numbers only.
func (f DigestFacts) Lines(l wording.Lang, clock *time.Location, names bool) (out []string) {
	say := func(key string, n int, more ...string) {
		if n == 0 {
			return
		}
		v := number(n)
		for i := 0; i+1 < len(more); i += 2 {
			v[more[i]] = more[i+1]
		}
		out = append(out, l.Say(key, v))
	}
	if f.Stale && !f.Checked.IsZero() {
		say("dlStale", 1, "time", f.Checked.In(clock).Format("2006-01-02 15:04"))
	}
	titles := make([]string, 0, maxDigestTitles)
	for _, a := range f.New[:min(len(f.New), maxDigestTitles)] {
		titles = append(titles, a.Title[l])
	}
	more := ""
	if f.NewAlerts() > len(titles) {
		more = " …"
	}
	if names {
		say("dlMissed", len(f.Missed), "names", l.List(firstOf(f.Missed, maxDigestNames)))
	} else {
		say("dlMissedN", len(f.Missed))
	}
	say("dlUnread", f.Unread)
	say("dlIntrusion", len(f.Intrusions), "open", strconv.Itoa(f.Unhandled()))
	if names {
		say("dlNew", f.NewAlerts(), "titles", l.List(titles)+more)
	} else {
		say("dlNewN", f.NewAlerts())
	}
	say("dlWaiting", f.Waiting)
	say("dlFixed", f.Fixed)
	say("dlBlocked", f.Blocked)
	if f.EdgeMin {
		say("dlEdgeMin", f.Edge)
	} else {
		say("dlEdge", f.Edge)
	}
	say("dlDecoy", f.Decoys)
	say("dlDecoyUsed", f.DecoysUsed)
	say("dlOff", int(f.Off.Round(time.Minute).Minutes()), "long", f.offFor(l))
	if !f.News() && !f.Stale && f.Unread == 0 {
		say("dlNone", f.Servers)
	}
	say("dlOpen", f.Open)
	return out
}

// firstOf shortens a list of names, and says how many more there are.
func firstOf(names []string, most int) []string {
	if rest := len(names) - most; rest > 0 {
		return append(slices.Clone(names[:most]), "+"+strconv.Itoa(rest))
	}
	return names
}

// writeDigests serves GET /api/v1/upkeep/digests. It has the names of servers, and changes with every audit.
func (s *Server) writeDigests(w http.ResponseWriter, r *http.Request) {
	view, err := s.cfg.Upkeep.Digests(r.Context())
	if err != nil {
		s.writeCodedError(w, http.StatusInternalServerError, err)
		return
	}
	s.writeJSON(w, http.StatusOK, view)
}
