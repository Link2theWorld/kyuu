package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	liveFor        = 24 * time.Hour // how long a live finding stays after the last line about it
	tellAgainAfter = 6 * time.Hour  // the least time between two notifications about the same one

	saveLiveEvery   = time.Minute
	expireLiveEvery = time.Hour

	// maxLiveClients is how many networks have a live finding of their own, for each rule and server. The others share
	// one. A person can look at three, and accept those that are fine.
	maxLiveClients = 3
	severalClients = "several"
	// maxLiveNews bounds the networks that wait for the next round of the board.
	maxLiveNews = 1024
)

// liveKey tells the live findings apart.
type liveKey struct {
	rule, place string // place is the server, or the site as long as its server is not known
	client      string // the network of the client, or severalClients; empty for a finding about all visitors
}

func (k liveKey) fingerprint() string { return core.ComputeFingerprint(k.rule, k.place, k.client) }

// noticeSite returns the name under which a notice looks for its server.
func noticeSite(n anomaly.Notice) string { return firstNonEmpty(n.TargetID, n.LogHost, n.Hostname) }

// noticeClient returns the client of the key. People get another address of the same network every now and then.
func noticeClient(n anomaly.Notice) string {
	if n.Rule != core.RuleLiveSignUps && n.Rule != core.RuleLiveGatewayChange {
		return ""
	}
	network, err := core.ParseAddrOrPrefix(n.Client)
	if err != nil {
		return n.Client
	}
	bits := 24
	if network.Addr().Is6() {
		bits = 48
	}
	return netip.PrefixFrom(network.Addr(), min(bits, network.Bits())).Masked().String()
}

// liveProblem is what the notices with one key say.
type liveProblem struct {
	liveKey
	last  anomaly.Notice
	times int

	changed     bool // since saved
	saved, told time.Time
}

func (p *liveProblem) add(n anomaly.Notice, times int) {
	if !n.At.Before(p.last.At) {
		p.last = n
	}
	p.times += times
	p.changed = true
}

func (p *liveProblem) finding() core.Finding {
	evidence := maps.Clone(p.last.Evidence)
	evidence["times"] = p.times
	evidence["site"] = firstNonEmpty(p.last.LogHost, p.last.Hostname)
	if p.client == severalClients {
		evidence["several_clients"] = true
	} else if p.last.Client != "" {
		evidence["client"] = p.last.Client
	}
	severity := core.RiskMedium
	if p.rule == core.RuleLiveGatewayChange {
		severity = core.RiskHigh
	}
	return core.Finding{
		Fingerprint:  p.fingerprint(),
		RuleID:       p.rule,
		Module:       "watch",
		Title:        ui.TruncateTitle(p.title(), ui.MaxFindingTitleRunes),
		Severity:     severity,
		Asset:        core.Asset{Type: "host", ID: p.place, Name: p.place, Host: p.place, Scope: core.AssetScopeHost},
		Reachability: core.Reachability{Level: core.ReachPublicVerified, Verified: true, Sources: []string{"access_log"}},
		Evidence:     evidence,
		Remediation:  remediation.ForNotice(p.rule, evidence),
	}
}

func (p *liveProblem) title() string {
	ev, who := p.last.Evidence, p.last.Client
	if p.client == severalClients {
		who = "Several networks"
	}
	switch p.rule {
	case core.RuleLiveGatewayChange:
		return fmt.Sprintf("%s changed the AI gateway: %v", who, ev["request"])
	case core.RuleLiveSignUps:
		if p.client == severalClients {
			return who + " registered account after account"
		}
		return fmt.Sprintf("%s registered %v accounts within two hours", who, ev["count"])
	case core.RuleLiveCrowdClaims:
		return fmt.Sprintf("%v clients came once each: %v", ev["clients"], ev["request"])
	case core.RuleLiveCrowdSignIns:
		return fmt.Sprintf("%v clients tried a password or two each", ev["clients"])
	default:
		return fmt.Sprintf("%v requests or more in a minute, at most %v before", ev["requests_per_minute"], ev["usual_per_minute"])
	}
}

type liveProblems map[liveKey]*liveProblem

// at returns the problem for key, a new one if need be. stored holds the live findings that are not over.
func (ps liveProblems) at(key liveKey, stored []core.Finding) *liveProblem {
	if p := ps[key]; p != nil {
		return p
	}
	p, known, fingerprint := &liveProblem{liveKey: key}, false, key.fingerprint()
	apart := make(map[string]bool) // the other findings about one network each that nobody accepted
	for k := range ps {
		if k.rule == key.rule && k.place == key.place && k.client != severalClients {
			apart[k.fingerprint()] = true
		}
	}
	for _, f := range stored {
		if f.RuleID != key.rule || f.Asset.Host != key.place {
			continue
		}
		several, _ := f.Evidence["several_clients"].(bool)
		switch {
		case f.Fingerprint == fingerprint:
			times, _ := f.Evidence["times"].(float64)
			p.times, known = int(times), true
		case f.Status.IsSuppressed():
			delete(apart, f.Fingerprint)
		case !several:
			apart[f.Fingerprint] = true
		}
	}
	if !known && key.client != "" && key.client != severalClients && len(apart) >= maxLiveClients {
		key.client = severalClients
		return ps.at(key, stored)
	}
	ps[key] = p
	return p
}

// expireLive marks the live findings as over that nothing in the logs confirmed for a day.
func expireLive(ctx context.Context, st *store.Store, now time.Time) error {
	_, err := st.UpsertRunFindings(ctx, nil, watchRun(now))
	return err
}

func watchRun(now time.Time) store.Run {
	return store.Run{Kind: store.RunWatch, Time: now, Keep: func(_ core.Finding, seen time.Time) bool { return now.Sub(seen) < liveFor }}
}

// noticeFindings returns the findings about the notices of logs that are read once.
func noticeFindings(notices []anomaly.Notice, server func(anomaly.Notice) string) []core.Finding {
	servers := make(map[string]string) // by site
	problems := make(liveProblems)
	for _, n := range notices {
		site := noticeSite(n)
		if _, ok := servers[site]; !ok {
			servers[site] = server(n)
		}
		problems.at(liveKey{n.Rule, servers[site], noticeClient(n)}, nil).add(n, 1)
	}
	out := make([]core.Finding, 0, len(problems))
	for _, p := range problems {
		f := p.finding()
		f.FirstSeenAt, f.LastSeenAt = p.last.At, p.last.At
		out = append(out, f)
	}
	return core.RankFindings(out)
}

// ownAddresses are those that the config calls the owner's.
type ownAddresses []netip.Prefix

func ownAddressesOf(cfg *core.Config, policy anomaly.WakePolicy) (ownAddresses, error) {
	allowed, err := cfg.Enforcement.ParsedAllowCIDRs()
	return append(slices.Clip(allowed), policy.IgnoreCIDRs...), err
}

// cause reports whether the notice is about one of them.
func (own ownAddresses) cause(n anomaly.Notice) bool {
	client, err := core.ParseAddrOrPrefix(n.Client)
	return err == nil && (collectors.IsTailscaleIP(client.Addr().String()) ||
		slices.ContainsFunc(own, func(p netip.Prefix) bool { return p.Overlaps(client) }))
}

// errNobodyToTell says that no notification channel is set up.
var errNobodyToTell = errors.New("no notification channel")

// liveBoard stores what the logs show as findings and tells the owner. The findings are for people: neither the audits nor
// the defense act on them.
type liveBoard struct {
	st     *store.Store
	now    func() time.Time
	own    ownAddresses
	server func(context.Context, anomaly.Notice) string
	tell   func(context.Context, core.Finding) error
	failed func(error)

	stop context.CancelFunc
	done chan struct{}
	woke chan struct{}

	mu   sync.Mutex
	news liveProblems // by site

	// The rest belongs to the rounds.
	began, cleaned time.Time
	problems       liveProblems // by server
}

// add takes a notice. It does not keep the reader of the log waiting.
func (b *liveBoard) add(n anomaly.Notice) {
	if b.own.cause(n) || b.now().Sub(n.At) > liveFor {
		return
	}
	key := liveKey{n.Rule, noticeSite(n), noticeClient(n)}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.news == nil {
		b.news = make(liveProblems)
	}
	if b.news[key] == nil && key.client != "" && len(b.news) >= maxLiveNews {
		key.client = severalClients
	}
	if b.news[key] == nil {
		b.news[key] = &liveProblem{liveKey: key}
	}
	b.news[key].add(n, 1)
	select {
	case b.woke <- struct{}{}:
	default:
	}
}

func (b *liveBoard) start(ctx context.Context) {
	ctx, b.stop = context.WithCancel(ctx)
	b.done, b.woke = make(chan struct{}), make(chan struct{}, 1)
	b.began, b.problems = b.now(), make(liveProblems)
	go func() {
		defer close(b.done)
		tick := time.NewTicker(saveLiveEvery)
		defer tick.Stop()
		for {
			b.round(ctx, false)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-b.woke:
				select { // for what comes together
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
	}()
}

// close saves what is left when no notice comes any more.
func (b *liveBoard) close(ctx context.Context) {
	if b.done != nil {
		b.stop()
		<-b.done
		b.round(ctx, true)
	}
}

// round saves the findings that changed, each at most once a minute before the last round, and tells the owner.
func (b *liveBoard) round(ctx context.Context, last bool) {
	b.mu.Lock()
	news := b.news
	b.news = nil
	b.mu.Unlock()
	b.assign(ctx, news)

	now := b.now()
	due := make(map[string]*liveProblem)
	var changed []core.Finding
	for _, p := range b.problems {
		if p.changed && (last || now.Sub(p.saved) >= saveLiveEvery) {
			f := p.finding()
			due[f.Fingerprint] = p
			changed = append(changed, f)
		}
	}
	if len(changed) == 0 && now.Sub(b.cleaned) < expireLiveEvery {
		return
	}
	saved, err := b.st.UpsertRunFindings(ctx, changed, watchRun(now))
	if err != nil {
		b.report(ctx, err)
		return
	}
	b.cleaned = now
	maps.DeleteFunc(b.problems, func(_ liveKey, p *liveProblem) bool { return !p.changed && now.Sub(p.saved) >= liveFor })
	for _, f := range saved {
		p := due[f.Fingerprint]
		p.changed, p.saved = false, now
		if f.Status.IsSuppressed() || !p.told.IsZero() && now.Sub(p.told) < tellAgainAfter {
			continue
		}
		p.told = now
		err := b.tell(ctx, f)
		if err == nil {
			err = b.st.MarkFindingNotified(ctx, f.Fingerprint)
		}
		if err != nil && !errors.Is(err, errNobodyToTell) {
			b.report(ctx, err)
		}
	}
}

// assign adds the news to the problems of the servers that they are about.
func (b *liveBoard) assign(ctx context.Context, news liveProblems) {
	inOrder := slices.SortedFunc(maps.Values(news), func(x, y *liveProblem) int {
		return cmp.Or(x.last.At.Compare(y.last.At), strings.Compare(x.client, y.client))
	})
	var stored []core.Finding
	read := false
	for _, n := range inOrder {
		key := liveKey{n.rule, b.server(ctx, n.last), n.client}
		if b.problems[key] == nil && !read {
			read = true
			all, err := b.st.ListFindings(ctx, store.FindingFilter{})
			if err != nil {
				b.report(ctx, err)
			}
			stored = slices.DeleteFunc(all, func(f core.Finding) bool { return !f.Live() || f.Status == core.StatusFixed })
		}
		p := b.problems.at(key, stored)
		if p.saved.IsZero() && slices.ContainsFunc(stored, func(f core.Finding) bool {
			return f.Fingerprint == p.fingerprint() && f.Status != core.StatusNew && f.Status != core.StatusRegressed
		}) {
			p.told = b.began // or earlier, by the process before this one
		}
		p.add(n.last, n.times)
	}
}

func (b *liveBoard) report(ctx context.Context, err error) {
	if b.failed != nil && ctx.Err() == nil {
		b.failed(err)
	}
}

// liveFindingLine is the line in the output of kyuu serve about a live finding.
func liveFindingLine(f core.Finding) string {
	return fmt.Sprintf(" KYUU serve · %s · %s · %s · kyuu show %s", f.Severity, f.Asset.Host, ui.SanitizeCopy(f.Title), f.ShortID())
}

// renderNotices lists what the logs show besides attacks.
func renderNotices(findings []core.Finding) string {
	var b strings.Builder
	for _, f := range findings {
		fmt.Fprintf(&b, "\n %-9s %s · %s\n", f.Severity, f.Asset.Host, ui.SanitizeCopy(f.Title))
		for _, n := range f.Remediation.Before {
			fmt.Fprintf(&b, "           %s\n", ui.SanitizeCopy(n.Text))
		}
	}
	return b.String()
}
