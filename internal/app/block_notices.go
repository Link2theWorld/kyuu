package app

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	sendBlocksWithin  = 20 * time.Second // to one channel
	forgetBlocksAfter = 24 * time.Hour
	maxBlocksToTell   = 1000 // in one message

	stateUntold = "untold_questions"
)

// blockBoard tells the owner what KYUU wants to do and has done on the firewalls and in front of the websites. An attack
// comes from many addresses: one message is about all that did the same, and each further one about them waits longer.
type blockBoard struct {
	now      func() time.Time
	channels []core.Notifier
	minimal  bool
	onPage   bool // the console takes the answers
	list     func(context.Context, core.EnforcementFilter) ([]core.EnforcementRecord, error)
	answer   func(context.Context, string) (*core.AttackAnswer, error)
	failed   func(error)
	store    untoldStore // nil keeps nothing for the next start

	stop context.CancelFunc
	done chan struct{}
	woke chan struct{}

	mu   sync.Mutex
	news []core.EnforcementNotice

	// The rest belongs to the rounds.
	groups  map[string]*blockGroup
	decided int
	untold  string // as in the store
	read    bool   // what the store had at the start
}

// untoldStore keeps the questions that no channel took while KYUU is off.
type untoldStore interface {
	EnforcementState(ctx context.Context, key string) (string, error)
	SetEnforcementState(ctx context.Context, key, value string) error
}

// blockGroup is what one message is about.
type blockGroup struct {
	event  string
	attack string // one answer does for all of a request
	news   []core.EnforcementNotice
	asked  map[string]bool // the questions of a request, without an attack
	since  time.Time       // of the last news

	sent  core.EnforcementNotice
	told  time.Time
	times int

	owed  []core.Notifier // whom sent did not reach
	alone bool            // and it reached nobody who wants to know
	tries int
	retry time.Time
}

func newBlockBoard(now func() time.Time, channels []core.Notifier, minimal bool, failed func(error)) *blockBoard {
	return &blockBoard{now: now, channels: channels, minimal: minimal, failed: failed, woke: make(chan struct{}, 1), groups: make(map[string]*blockGroup)}
}

// add takes a notice. Whoever acts does not wait for the message.
func (b *blockBoard) add(_ context.Context, n core.EnforcementNotice) {
	if len(b.channels) == 0 {
		return
	}
	b.mu.Lock()
	b.news = append(b.news, n)
	b.mu.Unlock()
	select {
	case b.woke <- struct{}{}:
	default:
	}
}

func (b *blockBoard) start(ctx context.Context, e *containment.Enforcer) {
	b.list, b.answer = e.List, e.Answer
	ctx, b.stop = context.WithCancel(ctx)
	b.done = make(chan struct{})
	go func() {
		defer close(b.done)
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		b.round(ctx, false)
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-b.woke:
				select { // for what comes together
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
			b.round(ctx, false)
		}
	}()
}

// close sends what is left when nothing acts any more.
func (b *blockBoard) close() {
	if b.done == nil {
		return
	}
	b.stop()
	<-b.done
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b.round(ctx, true)
}

// sort puts a notice into its group.
func (b *blockBoard) sort(n core.EnforcementNotice, now time.Time) {
	attack := n.Attack
	if n.Event == core.NoticeExecuted && n.Auto {
		attack = core.AttackID(n.AttackOn, n.Deed)
	}
	key := n.Event + " " + attack
	switch {
	case n.Event == core.NoticeExecuted && !n.Auto:
		if attack != "" { // Whoever let KYUU block all that do the same knows that more will follow.
			g := b.at(key, n.Event)
			g.told, g.since, g.times = now, now, max(g.times, 1)
		}
		b.decided++
		key = fmt.Sprint("decided ", b.decided)
	case attack == "":
		key += strings.Join([]string{cmp.Or(n.Question, n.TargetID), n.Kind, string(n.Deed), n.Reason}, " ")
	}
	g := b.at(key, n.Event)
	g.attack, g.since = attack, now
	if len(g.news) < maxBlocksToTell {
		g.news = append(g.news, n)
	}
	if n.Event == core.NoticePending && len(g.asked) < maxBlocksToTell {
		g.asked[cmp.Or(n.Question, n.ActionID)] = true
	}
}

func (b *blockBoard) at(key, event string) *blockGroup {
	if b.groups[key] == nil {
		b.groups[key] = &blockGroup{event: event, asked: make(map[string]bool)}
	}
	return b.groups[key]
}

// wait returns how long the group stays quiet after a message about it.
func (g *blockGroup) wait() time.Duration {
	first, most := 10*time.Minute, 6*time.Hour
	if g.event == core.NoticeExecuted {
		first, most = time.Hour, 24*time.Hour
	}
	return min(first<<min(g.times-1, 10), most)
}

// remind asks again what nobody heard of before KYUU ended.
func (b *blockBoard) remind(ctx context.Context) {
	if b.store == nil || b.read {
		return
	}
	raw, err := b.store.EnforcementState(ctx, stateUntold)
	var ids []string
	if err == nil && raw != "" && json.Unmarshal([]byte(raw), &ids) == nil {
		var recs []core.EnforcementRecord
		recs, err = b.list(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
		for _, r := range recs {
			if slices.Contains(ids, r.Question()) || r.WaitsWithAttack() && slices.Contains(ids, r.Attack()) {
				b.add(ctx, containment.NoticeOf(core.NoticePending, r))
			}
		}
	}
	if err != nil {
		b.report(ctx, err)
		return // the next round tries again
	}
	b.untold, b.read = raw, true
}

// keep stores the questions that nobody has heard of yet.
func (b *blockBoard) keep(ctx context.Context) {
	if b.store == nil || !b.read {
		return
	}
	var ids []string
	for _, g := range b.groups {
		switch {
		case g.event != core.NoticePending || len(g.news) == 0 && !g.alone:
		case g.attack != "":
			ids = append(ids, g.attack)
		default:
			ids = slices.AppendSeq(ids, maps.Keys(g.asked))
		}
	}
	raw := ""
	if slices.Sort(ids); len(ids) > 0 {
		text, err := json.Marshal(ids[:min(len(ids), maxBlocksToTell)])
		if err != nil {
			b.report(ctx, err)
			return
		}
		raw = string(text)
	}
	if raw == b.untold {
		return
	}
	// A channel that hangs while KYUU ends has used up the time of ctx.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := b.store.SetEnforcementState(ctx, stateUntold, raw); err != nil {
		b.report(ctx, err)
		return
	}
	b.untold = raw
}

// round sends what is due, and with last also what would wait.
func (b *blockBoard) round(ctx context.Context, last bool) {
	b.remind(ctx)
	b.mu.Lock()
	news := b.news
	b.news = nil
	b.mu.Unlock()
	now := b.now()
	for _, n := range news {
		b.sort(n, now)
	}
	b.keep(ctx)
	defer b.keep(ctx)
	for _, key := range slices.Sorted(maps.Keys(b.groups)) {
		g := b.groups[key]
		switch {
		case len(g.news) > 0 && (last || g.times == 0 || now.Sub(g.told) >= g.wait()):
			n, ok, err := b.current(ctx, g)
			if err != nil {
				b.report(ctx, err)
				continue
			}
			g.news, g.owed, g.alone = nil, nil, false
			if ok {
				g.sent, g.told, g.times, g.tries = n, now, g.times+1, 0
				b.send(ctx, g, b.channels)
			}
		case len(g.owed) > 0 && (last || !now.Before(g.retry)):
			n, ok, err := g.sent, true, error(nil)
			if g.event == core.NoticePending {
				n, ok, err = b.current(ctx, g)
			} else if over, oerr := b.over(ctx, n); over || oerr != nil {
				ok, err = false, oerr
			}
			if err != nil {
				b.report(ctx, err)
				continue
			}
			if g.sent = n; !ok {
				g.owed, g.alone = nil, false
			}
			b.send(ctx, g, g.owed)
		case len(g.news) == 0 && now.Sub(g.since) >= forgetBlocksAfter:
			delete(b.groups, key)
		}
	}
}

// current returns what a message about the group says now. There is none about a request that was answered meanwhile, or
// about a block that is over.
func (b *blockBoard) current(ctx context.Context, g *blockGroup) (core.EnforcementNotice, bool, error) {
	if g.event == core.NoticeUndone || g.event == core.NoticeUnable || g.event == core.NoticeExecuted && len(g.news) == 1 {
		n := core.JoinNotices(g.news)
		if over, err := b.over(ctx, n); over || err != nil {
			return n, false, err
		}
		n, err := b.withUnable(ctx, n)
		return n, err == nil, err
	}
	states, about := []core.EnforcementStatus{core.EnforcementPending}, g.asked
	if g.event == core.NoticeExecuted {
		states, about = []core.EnforcementStatus{core.EnforcementApplying, core.EnforcementActive}, make(map[string]bool)
		for _, n := range g.news {
			about[cmp.Or(n.Question, n.ActionID)] = true
		}
	} else if g.attack != "" {
		// Whoever said no hears nothing more about the attack, unless somebody got what they came for.
		if a, err := b.answer(ctx, g.attack); err != nil || a != nil && (a.Block || !a.Deed.Worked()) {
			return core.EnforcementNotice{}, false, err
		}
	}
	recs, err := b.list(ctx, core.EnforcementFilter{Statuses: states})
	now := b.now()
	recs = slices.DeleteFunc(recs, func(r core.EnforcementRecord) bool {
		if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
			return true
		}
		if g.event == core.NoticePending && g.attack != "" {
			return !r.WaitsWithAttack() || r.Attack() != g.attack
		}
		return !about[r.Question()]
	})
	if err != nil || len(recs) == 0 {
		return core.EnforcementNotice{}, false, err
	}
	n, err := b.withUnable(ctx, containment.NoticeOf(g.event, recs...))
	return n, err == nil, err
}

// over reports whether a notice says that an action was carried out which has ended since.
func (b *blockBoard) over(ctx context.Context, n core.EnforcementNotice) (bool, error) {
	if n.Event != core.NoticeExecuted || n.ActionID == "" {
		return false, nil
	}
	recs, err := b.list(ctx, core.EnforcementFilter{Kind: n.Kind})
	about := func(r core.EnforcementRecord) bool {
		return r.ID == n.ActionID || n.Question != "" && r.Question() == n.Question
	}
	goesOn := func(r core.EnforcementRecord) bool { return about(r) && r.Open() && r.Undo == nil }
	return err == nil && slices.ContainsFunc(recs, about) && !slices.ContainsFunc(recs, goesOn), err
}

// withUnable adds the servers where KYUU could not do what a notice about one address says.
func (b *blockBoard) withUnable(ctx context.Context, n core.EnforcementNotice) (core.EnforcementNotice, error) {
	if n.Question == "" || n.Event != core.NoticePending && n.Event != core.NoticeExecuted {
		return n, nil
	}
	recs, err := b.list(ctx, core.EnforcementFilter{Subject: n.Subject, Statuses: []core.EnforcementStatus{core.EnforcementDrafted, core.EnforcementFailed}})
	for _, r := range recs {
		if r.Question() == n.Question && (r.Status == core.EnforcementFailed || r.Error == core.NoEnforcementChannel) && !slices.Contains(n.Servers, r.TargetID) && r.TargetID != n.TargetID && !slices.Contains(n.Unable, r.TargetID) {
			n.Unable = append(slices.Clip(n.Unable), r.TargetID)
		}
	}
	return n, err
}

// send tells the channels, and notes those that it did not reach.
func (b *blockBoard) send(ctx context.Context, g *blockGroup, to []core.Notifier) {
	if len(to) == 0 {
		return
	}
	n := g.sent
	n.OnPage = b.onPage && n.Event == core.NoticePending
	ev := core.NotificationEvent{Kind: core.NotifyEnforcement, MinimalDetail: b.minimal, Enforcement: &n}
	sendCtx, cancel := context.WithTimeout(ctx, sendBlocksWithin)
	defer cancel()
	type result struct {
		i   int
		err error
	}
	results := make(chan result, len(to)) // a channel that hangs keeps no other waiting
	for i, ch := range to {
		go func() { results <- result{i, ch.Notify(sendCtx, ev)} }()
	}
	errs := make([]error, len(to))
	for i := range errs {
		errs[i] = context.DeadlineExceeded
	}
	end := sendCtx.Done()
	var over <-chan time.Time
	for left := len(to); left > 0; {
		select {
		case r := <-results:
			errs[r.i] = r.err
			left--
		case <-end:
			end, over = nil, time.After(time.Second) // for a mail server that has the letter
		case <-over:
			left = 0
		}
	}
	g.owed = nil
	wanted, heard := false, false
	for i, err := range errs {
		if _, wants := core.Says(to[i], ev); wants {
			wanted, heard = true, heard || err == nil
		}
		if err == nil {
			continue
		}
		g.owed = append(g.owed, to[i])
		if g.tries == 0 {
			b.report(ctx, fmt.Errorf("%s: %w", to[i].ID(), err))
		}
	}
	if g.tries == 0 {
		g.alone = wanted
	}
	now := b.now()
	if now.Sub(g.told) >= forgetBlocksAfter {
		g.owed, g.alone = nil, false
	}
	g.alone = g.alone && !heard
	g.retry = now.Add(min(time.Minute<<min(g.tries, 5), 30*time.Minute))
	g.tries++
}

func (b *blockBoard) report(ctx context.Context, err error) {
	if b.failed != nil && ctx.Err() == nil {
		b.failed(err)
	}
}
