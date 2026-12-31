package app

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	digestAuditLate = 15 * time.Minute // after the interval of the audits, the last one says too little about now
	digestAuditFor  = 20 * time.Minute // that a summary waits for a new one
	digestFirst     = upkeepDay        // that the first summary looks back
	digestMost      = 7 * upkeepDay
	digestSendFor   = 2 * time.Minute
	digestsKnown    = 20 // more than there are in digestMost
	maxPauses       = 100
	pausesKept      = 8 * upkeepDay
)

// digestTries are the times between two attempts to send a summary. The last one stays.
var digestTries = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour}

// digestsBegin looks at what the KYUU before this one left behind.
func (u *upkeeper) digestsBegin(ctx context.Context) {
	if u.digestOf == nil {
		if len(u.cfg.Upkeep.Digest.Hours()) > 0 {
			u.failed(errors.New("app: no daily summary: the web console is off"))
		}
		return
	}
	if err := errors.Join(u.st.DigestsCutShort(ctx), u.seeDigests(ctx)); err != nil {
		u.failed(err)
	}
}

// digest makes and sends a daily summary when it is due, beside the heartbeat.
func (u *upkeeper) digest(ctx context.Context) {
	u.mu.Lock()
	on, since := len(u.choice.Digest.Hours()) > 0, u.notes.DigestOn
	waits := u.newest != nil && u.newest.State == store.DigestWaiting
	work := u.digestOf != nil && !u.digesting && (on && !since.IsZero() || waits)
	u.digesting = u.digesting || work
	u.mu.Unlock()
	if on == since.IsZero() { // somebody edited kyuu.yaml: the summary of this morning is not late then
		u.note(func(n *upkeepNotes) { n.DigestOn = digestOn(n.DigestOn, on, u.g.nowUTC()) })
	}
	if !work {
		return
	}
	u.wg.Go(func() {
		err := u.workOnDigests(ctx)
		if err = errors.Join(err, u.seeDigests(ctx)); err != nil && ctx.Err() == nil {
			u.failed(err)
		}
		u.mu.Lock()
		u.digesting = false
		u.mu.Unlock()
	})
}

func digestOn(was time.Time, on bool, now time.Time) time.Time {
	switch {
	case !on:
		return time.Time{}
	case was.IsZero():
		return now
	}
	return was
}

// digestsFrom is for data that comes from a backup, which does not know what went out since it was made.
func (n *upkeepNotes) digestsFrom(now time.Time) {
	if !n.DigestOn.IsZero() {
		n.DigestOn = now
	}
}

func (u *upkeeper) digestChoice() (d core.DigestConfig, on time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.choice.Digest != nil {
		d = *u.choice.Digest
	}
	if d.Language == "" {
		d.Language = u.cfg.Notifiers.Language
	}
	return d, u.notes.DigestOn
}

func (u *upkeeper) workOnDigests(ctx context.Context) error {
	now := u.g.nowUTC()
	choice, on := u.digestChoice()
	recent, err := u.st.Digests(ctx, now, digestsKnown)
	if err != nil {
		return err
	}
	var last time.Time
	if len(recent) > 0 {
		last = recent[0].Until
	}
	slot, due, _ := upkeep.DigestSlot(now, on, last, choice.Hours(), upkeep.LocalZone())
	if !due || slot.Equal(u.digestDone) || !hasAuditSources(u.cfg) {
		u.digestAsked = time.Time{}
		if len(recent) > 0 && recent[0].State == store.DigestWaiting {
			return u.sendDigest(ctx, recent[0])
		}
		return nil
	}
	if !u.woke.mayAudit(now) {
		return nil // an audit follows
	}
	stale := u.auditLate(now)
	if stale {
		if u.digestAsked.IsZero() {
			u.digestAsked = now
			if !u.audits.works() {
				u.audits.refresh()
			}
		}
		if now.Sub(u.digestAsked) < digestAuditFor {
			return nil
		}
	}
	if len(recent) > 0 && recent[0].State == store.DigestWaiting { // the new one has it all
		if _, err := u.st.SetDigestState(ctx, recent[0].Slot, store.DigestWaiting, store.DigestUnsent, now); err != nil {
			return err
		}
		recent[0].State = store.DigestUnsent
	}
	since, open := digestSince(now, recent)
	facts, stays, err := u.digestOf(ctx, since, now, open)
	if err != nil {
		return err
	}
	facts.Stale = facts.Stale || stale
	facts.Off = u.offBetween(since, now)
	raw, err := json.Marshal(facts)
	if err != nil {
		return err
	}
	d := store.Digest{Slot: slot, Since: since, Until: now, State: store.DigestPage, Facts: raw, Open: stays}
	if choice.Send {
		d.State = store.DigestWaiting
	}
	mine, err := u.st.ClaimDigest(ctx, d)
	if err != nil {
		return err
	}
	u.digestDone, u.digestAsked = slot, time.Time{}
	if !mine {
		return nil
	}
	if choice.AI && !u.cfg.Notifiers.MinimalDetail {
		var tokens int
		if d.Text, d.By, tokens, err = u.writeDigest(ctx, facts, choice.Language); err != nil && ctx.Err() == nil {
			u.failed(err)
		}
		if d.By != "" {
			if err := u.st.SetDigestText(ctx, slot, d.Text, d.By, tokens); err != nil {
				return err
			}
		}
	}
	if d.State == store.DigestWaiting {
		return u.sendDigest(ctx, d)
	}
	return nil
}

// digestSince is where a summary goes on. What did not go out is part of the next one.
func digestSince(now time.Time, recent []store.Digest) (since time.Time, open []string) {
	since = now.Add(-digestFirst)
	for _, d := range recent {
		if d.State != store.DigestUnsent {
			since, open = d.Until, d.Open
			break
		}
		since = d.Since
	}
	if most := now.Add(-digestMost); since.Before(most) {
		since = most
	}
	return since, open
}

// auditLate reports whether the regular audits stopped some time ago.
func (u *upkeeper) auditLate(now time.Time) bool {
	return now.Sub(u.audits.State().Last) > u.auditEvery+digestAuditLate
}

// offBetween adds up the time in which nobody watched the servers.
func (u *upkeeper) offBetween(since, until time.Time) (off time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, p := range u.notes.pauses() {
		from, to := p.From, p.To
		if from.Before(since) {
			from = since
		}
		if to.After(until) {
			to = until
		}
		off += max(0, to.Sub(from))
	}
	return off
}

// pauses are those of the last days. A version before 0.15 kept only the last one.
func (n upkeepNotes) pauses() []upkeep.Pause {
	if len(n.Pauses) == 0 && n.Pause != nil {
		return []upkeep.Pause{*n.Pause}
	}
	return n.Pauses
}

func (n *upkeepNotes) addPause(p upkeep.Pause) {
	all := append(slices.Clone(n.pauses()), p)
	all = slices.DeleteFunc(all, func(old upkeep.Pause) bool { return p.To.Sub(old.To) > pausesKept })
	n.Pause, n.Pauses = &p, all[max(0, len(all)-maxPauses):]
}

// sendDigest sends a summary that waits. It goes out once: what may have arrived is not sent again.
func (u *upkeeper) sendDigest(ctx context.Context, d store.Digest) error {
	now := u.g.nowUTC()
	choice, on := u.digestChoice()
	give := ""
	switch {
	case !choice.Send || len(choice.Hours()) == 0:
		give = store.DigestPage
	case d.Slot.Before(on) && !on.After(now): // it waited in a backup, see digestsFrom
		give = store.DigestUnsure
	case now.Sub(d.Slot) >= upkeep.DigestWaits:
		give = store.DigestUnsent
	case d.Tries > 0 && now.Sub(d.TriedAt) < digestTries[min(d.Tries, len(digestTries))-1]:
		return nil
	}
	if give != "" {
		_, err := u.st.SetDigestState(ctx, d.Slot, store.DigestWaiting, give, now)
		return err
	}
	var facts dashboard.DigestFacts
	if err := json.Unmarshal(d.Facts, &facts); err != nil {
		return err
	}
	if mine, err := u.st.SetDigestState(ctx, d.Slot, store.DigestWaiting, store.DigestSending, now); err != nil || !mine {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, digestSendFor)
	defer cancel()
	disp := &notifiers.Dispatcher{MinimalDetail: u.cfg.Notifiers.MinimalDetail, Notifiers: u.channels()}
	sent, err := disp.Deliver(wait, core.NotificationEvent{Kind: core.NotifyDigest, Digest: digestNotice(facts, choice.Language, d.Text, d.By)})
	state := store.DigestWaiting
	if len(sent) > 0 {
		state = store.DigestSent
	} else if errors.Is(err, abuse.ErrUnsure) {
		state = store.DigestUnsure
	}
	// Also when serve ends now: the next one has to know.
	_, noted := u.st.SetDigestState(context.WithoutCancel(ctx), d.Slot, store.DigestSending, state, u.g.nowUTC())
	return errors.Join(err, noted)
}

func digestNotice(f dashboard.DigestFacts, language, text, by string) *core.DigestNotice {
	l, clock := wording.Of(language), upkeep.LocalZone()
	return &core.DigestNotice{Language: firstNonEmpty(core.MessageLanguage(language), "en"), Title: f.Title(l), Text: text, By: by, Lines: f.Lines(l, clock, true), Count: f.Lines(l, clock, false)}
}

// takesDigest reports whether a channel would get a summary.
func (u *upkeeper) takesDigest() bool {
	return slices.ContainsFunc(u.channels(), func(n core.Notifier) bool {
		_, wanted := core.Says(n, core.NotificationEvent{Kind: core.NotifyDigest, Digest: &core.DigestNotice{}})
		return wanted
	})
}

// seeDigests has the page show the newest summary.
func (u *upkeeper) seeDigests(ctx context.Context) error {
	list, err := u.st.Digests(ctx, u.g.nowUTC(), 1)
	if err != nil {
		return err
	}
	var newest *store.Digest
	if len(list) > 0 {
		newest = &list[0]
	}
	u.mu.Lock()
	was := u.newest
	u.newest = newest
	u.mu.Unlock()
	if (was == nil) != (newest == nil) || was != nil && (!was.Slot.Equal(newest.Slot) || was.State != newest.State || was.Tries != newest.Tries) {
		u.changed()
	}
	return nil
}

// digestState is what home says about the summaries. The caller holds mu.
func (u *upkeeper) digestState(now time.Time) (out dashboard.HomeDigest) {
	last := time.Time{}
	if d := u.newest; d != nil {
		last = d.Until
		var f dashboard.DigestFacts
		if json.Unmarshal(d.Facts, &f) == nil {
			out.Last = &dashboard.HomeDigestLast{Slot: timeText(d.Slot), Title: wording.Every(f.Title), Tone: f.Tone()}
		}
	}
	if d := u.choice.Digest; d != nil {
		if n := u.newest; n != nil && d.Send && len(d.Hours()) > 0 {
			out.Failed = n.State == store.DigestUnsent || n.State == store.DigestWaiting && n.Tries > 0
		}
		out.Morning, out.Evening, out.Send, out.AI = d.Morning, d.Evening, d.Send, d.AI
		if !u.notes.DigestOn.IsZero() && u.digestOf != nil {
			_, _, next := upkeep.DigestSlot(now, u.notes.DigestOn, last, d.Hours(), upkeep.LocalZone())
			out.Next = timeText(next)
		}
	}
	return out
}

// SetDigest implements dashboard.UpkeepDesk.
func (u *upkeeper) SetDigest(_ context.Context, req dashboard.DigestRequest) error {
	next := core.DigestConfig{Morning: req.Morning, Evening: req.Evening, Send: req.Send, AI: req.AI, Language: core.MessageLanguage(req.Language)}
	on := len(next.Hours()) > 0
	if on && next.Send && !u.takesDigest() {
		return &dashboard.CodedError{Code: dashboard.CodeNotifyNone, Err: errors.New("app: there is no notification channel for a summary")}
	}
	if err := u.change(func(cfg *core.Config) error {
		cfg.Upkeep.Digest = nil
		if on || next.Send || next.AI {
			cfg.Upkeep.Digest = &next
		}
		return nil
	}); err != nil {
		return err
	}
	u.mu.Lock()
	u.tried = nil
	u.mu.Unlock()
	u.note(func(n *upkeepNotes) { n.DigestOn = digestOn(n.DigestOn, on, u.g.nowUTC()) })
	return nil
}

// preview sums up what a summary would say now.
func (u *upkeeper) preview(ctx context.Context) (since, now time.Time, f dashboard.DigestFacts, err error) {
	if u.digestOf == nil {
		return since, now, f, errors.New("app: the web console is off")
	}
	now = u.g.nowUTC()
	recent, err := u.st.Digests(ctx, now, digestsKnown)
	if err != nil {
		return since, now, f, err
	}
	since, open := digestSince(now, recent)
	if f, _, err = u.digestOf(ctx, since, now, open); err != nil {
		return since, now, f, err
	}
	f.Stale = f.Stale || u.auditLate(now)
	f.Off = u.offBetween(since, now)
	return since, now, f, nil
}

// Digests implements dashboard.UpkeepDesk.
func (u *upkeeper) Digests(ctx context.Context) (out dashboard.DigestView, err error) {
	since, now, f, err := u.preview(ctx)
	if err != nil {
		return out, err
	}
	choice, _ := u.digestChoice()
	l, clock := wording.Of(choice.Language), upkeep.LocalZone()
	out.Minimal, out.Language = u.cfg.Notifiers.MinimalDetail, int(l)
	out.Now = f.Page(since, now, clock)
	for _, line := range f.Lines(l, clock, false) {
		out.Count = append(out.Count, line)
	}
	if !out.Minimal {
		out.AIGets, _ = digestPrompt(f, l)
	}
	u.mu.Lock()
	out.Tried = u.tried
	u.mu.Unlock()
	recent, err := u.st.Digests(ctx, now, digestsKnown)
	if err != nil {
		return out, err
	}
	out.Past = []dashboard.DigestPast{}
	for _, d := range recent {
		var f dashboard.DigestFacts
		if now.Sub(d.Until) > digestMost || json.Unmarshal(d.Facts, &f) != nil {
			continue
		}
		if d.State == store.DigestWaiting && d.Tries == 0 {
			d.State = store.DigestSending // an AI still writes
		}
		out.Past = append(out.Past, dashboard.DigestPast{Slot: timeText(d.Slot), State: d.State, Tone: f.Tone(), DigestPage: f.Page(d.Since, d.Until, clock),
			DigestTry: dashboard.DigestTry{Text: d.Text, By: d.By, Tokens: d.Tokens, Failed: d.By != "" && d.Text == ""}})
	}
	return out, nil
}

// TryDigest implements dashboard.UpkeepDesk. The text is only for the page.
func (u *upkeeper) TryDigest(ctx context.Context) error {
	choice, _ := u.digestChoice()
	if !choice.AI || u.cfg.Notifiers.MinimalDetail {
		return errors.New("app: the owner has not let an AI write the summaries")
	}
	u.mu.Lock()
	busy := u.trying
	u.trying = true
	u.mu.Unlock()
	if busy {
		return &dashboard.CodedError{Code: dashboard.CodeBusy, Err: errors.New("app: the AI still writes")}
	}
	defer func() {
		u.mu.Lock()
		u.trying = false
		u.mu.Unlock()
	}()
	_, _, f, err := u.preview(ctx)
	if err != nil {
		return err
	}
	text, by, tokens, err := u.writeDigest(ctx, f, choice.Language)
	if err != nil {
		u.failed(err)
	}
	if by == "" {
		return errors.Join(err, errors.New("app: there is no AI, or no news"))
	}
	u.mu.Lock()
	u.tried = &dashboard.DigestTry{Text: text, By: by, Tokens: tokens, Failed: text == ""}
	u.mu.Unlock()
	return nil
}
