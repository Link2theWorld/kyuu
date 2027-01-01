package containment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// An action that KYUU takes by itself begins with a trial. Its rules last trialLife, by the clock of the server, so they
// go when KYUU dies or no longer reaches the server. Meanwhile KYUU looks whether the server answers as it did before: it
// logs in again and requests the sites. Then the rules get their full life. When something got worse KYUU takes them back
// at once, and asks a person before it does the same again.
const (
	trialLife = 5 * time.Minute
	// trialLimit bounds the work of a trial. It is shorter than crashedAfter: no check takes a running trial for one that
	// KYUU left behind.
	trialLimit = 2 * time.Minute
	// lookLimit bounds the look at the server after the change. What does not answer is asked again, lookTries times.
	lookLimit = 45 * time.Second
	lookTries = 3
	lookPause = 2 * time.Second

	// What is looked at, apart from the sites, which go by their URL.
	lookLogin  = "login"
	lookSites  = "sites"
	lookLogins = "logins" // who is logged in there, and from where a key was used
)

// serverExpiry is when the rules on the server end: with the trial, or with the action.
func serverExpiry(rec core.EnforcementRecord) *time.Time {
	if rec.OnTrial() {
		return rec.Trial.Until
	}
	return rec.ExpiresAt
}

// sight is what a look at a server found.
type sight struct {
	answers map[string]string // see core.EnforcementTrial
	rules   []HostAction
	err     error // the server did not answer
}

// look logs in to the server of an action, where read asks for the rules, and requests its sites.
func (e *Enforcer) look(ctx context.Context, rec core.EnforcementRecord, c Candidate, read func(context.Context) (EnforceReceipt, error)) sight {
	s := sight{answers: make(map[string]string)}
	var wg sync.WaitGroup
	if slices.Contains(rec.Channels, LegHost) {
		wg.Go(func() {
			rc, err := read(ctx)
			s.rules, s.err = rc.Actions, err
		})
	}
	var sites map[string]int
	if e.cfg.Sites != nil && rec.TargetID != "" {
		wg.Go(func() { sites = e.cfg.Sites(ctx, rec.TargetID) })
	}
	wg.Wait()
	if s.err == nil && slices.Contains(rec.Channels, LegHost) && localFirewall(e.cfg.Host, rec.TargetID) == nil {
		s.answers[lookLogin] = "ok"
	}
	for site, status := range sites {
		if c.Port != nil && sitePort(site) == c.Port.Port {
			continue // the action closes it
		}
		s.answers[site] = ""
		if status > 0 {
			s.answers[site] = strconv.Itoa(status)
		}
	}
	return s
}

func sitePort(site string) int {
	u, err := url.Parse(site)
	if err != nil {
		return 0
	}
	if n, err := strconv.Atoi(u.Port()); err == nil {
		return n
	}
	return map[string]int{"http": 80, "https": 443}[u.Scheme]
}

// notChecked names what a look could not say anything about.
func notChecked(rec core.EnforcementRecord, answers map[string]string) []string {
	var out []string
	if slices.Contains(rec.Channels, LegHost) && answers[lookLogin] == "" {
		out = append(out, lookLogin)
	}
	if !slices.ContainsFunc(slices.Collect(maps.Keys(answers)), func(what string) bool { return what != lookLogin && works(answers[what]) }) {
		out = append(out, lookSites)
	}
	return out
}

// works reports whether an answer comes from the thing itself. A status of 500 and more comes from what stands before a
// site that does not answer.
func works(answer string) bool {
	status, err := strconv.Atoi(answer)
	return answer == "ok" || err == nil && status < 500
}

// worse says what answered before and does not now.
func worse(before, after map[string]string) string {
	for _, what := range slices.Sorted(maps.Keys(before)) {
		switch {
		case !works(before[what]) || works(after[what]):
		case what == lookLogin:
			return "KYUU could not log in to the server any more"
		default:
			return fmt.Sprintf("%s answered %s before and %s afterwards", what, before[what], firstNonEmpty(after[what], "nothing"))
		}
	}
	return ""
}

// beginTrial looks at the server before the change. Storing what it saw also tells the other parts of KYUU that this one
// carries out the action. When the action would hit the owner it becomes a request for approval.
func (e *Enforcer) beginTrial(ctx context.Context, rec *core.EnforcementRecord, c Candidate) error {
	ck := e.lastCheck(ctx, rec.TargetID)
	elsewhere := make(chan []core.Owner, 1)
	go func() { elsewhere <- e.loggedInElsewhere(ctx, *rec) }()
	s := e.look(ctx, *rec, c, func(ctx context.Context) (EnforceReceipt, error) { return e.readServer(ctx, &ck) })
	there := <-elsewhere
	if s.err != nil {
		return s.err
	}
	unread := notChecked(*rec, s.answers)
	blind := slices.Contains(rec.Channels, LegHost) && ck.LoginsError != ""
	if blind {
		unread = append(unread, lookLogins)
	}
	if c.Kind == ActionBlockSource {
		seen := ck
		seen.LoggedIn = append(slices.Clone(ck.LoggedIn), there...)
		owners, err := e.ownersAt(ctx, seen)
		if err != nil {
			return err
		}
		owner := ownerIn(owners, c.Block.Source)
		begun := len(rec.Receipts) > 0 && missingReceipt(*rec) == "" // the rule at Cloudflare is in effect
		if owner != nil && begun {
			return errors.New(owner.Whose()) // the next check takes it back
		}
		if rec.Hold != "" && (owner != nil || blind && !begun) {
			return refusal{errors.New("KYUU only asks: it may be an address of the owner, or nobody can say who is logged in there")}
		}
		if owner != nil || blind && !begun {
			why := string(core.AskLoginsUnread)
			if owner != nil {
				why = askAbout(owner)
			}
			return e.change(ctx, rec, func(r *core.EnforcementRecord) {
				r.Status, r.Verdict, r.Reason, r.Rule, r.Owner = core.EnforcementPending, string(VerdictAsk), why, "", owner
				r.Trial, r.Auto, r.Error, r.ExpiresAt = nil, false, "", timePtr(e.now().Add(e.cfg.ApprovalTTL))
			})
		}
	}
	if c.Kind == ActionBlockSources && blind {
		return e.change(ctx, rec, func(r *core.EnforcementRecord) {
			r.Status, r.Verdict, r.Reason, r.Rule = core.EnforcementPending, string(VerdictAsk), string(core.AskLoginsUnread), ""
			r.Trial, r.Auto, r.Error, r.ExpiresAt = nil, false, "", timePtr(e.now().Add(e.cfg.ApprovalTTL))
		})
	}
	until := e.now().Add(trialLife)
	if rec.ExpiresAt != nil && rec.ExpiresAt.Before(until) {
		until = *rec.ExpiresAt
	}
	return e.change(ctx, rec, func(r *core.EnforcementRecord) {
		r.Error, r.Trial = "", &core.EnforcementTrial{Before: s.answers, NotChecked: unread}
		if slices.Contains(rec.Channels, LegHost) {
			r.Trial.Until = &until
		}
	})
}

// lookAfter looks at the server after the change, again when something is worse than before.
func (e *Enforcer) lookAfter(ctx context.Context, rec core.EnforcementRecord, c Candidate, before map[string]string) (s sight, why string) {
	limited, cancel := context.WithTimeout(ctx, lookLimit)
	defer cancel()
	list := func(ctx context.Context) (EnforceReceipt, error) {
		return e.ask(ctx, rec.TargetID, EnforceRequest{Op: EnforceList})
	}
	for try := 1; ; try++ {
		s = e.look(limited, rec, c, list)
		if why = worse(before, s.answers); why == "" && s.err == nil || try == lookTries {
			return s, why
		}
		select {
		case <-limited.Done():
			return s, why
		case <-time.After(e.pause):
		}
	}
}

// asksFirst says why a person decides on an action that KYUU would take by itself.
func (e *Enforcer) asksFirst(ctx context.Context, rec *core.EnforcementRecord, c Candidate, legs []string) (string, error) {
	if rec.Owner != nil {
		return askAbout(rec.Owner), nil
	}
	if e.onPF(rec.TargetID) && slices.Contains(legs, LegHost) {
		return string(core.AskNoExpiry), nil
	}
	word, about, err := e.wordAbout(ctx, rec, c)
	if err != nil || word != nil || rec.Deed == core.DeedDecoy && letGo(about, e.now()) {
		return string(core.AskUndoneBefore), err
	}
	earlier, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: rec.Key})
	if err == nil {
		var held []core.EnforcementRecord
		held, err = e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: holdKey + c.Key})
		earlier = append(earlier, held...)
	}
	for _, r := range earlier {
		if r.Trial != nil && r.Trial.Result == core.TrialWorse {
			rec.Trial = r.Trial // for the one who decides
			return string(core.AskWorseBefore), err
		}
	}
	return "", err
}

// wordAbout returns the last word of a person about an action, as long as KYUU keeps to that, and what else there is about the
// source of a block: on every server and on the lists.
func (e *Enforcer) wordAbout(ctx context.Context, rec *core.EnforcementRecord, c Candidate) (*core.EnforcementRecord, []core.EnforcementRecord, error) {
	word, err := e.lastWord(ctx, c)
	if err != nil || c.Kind != ActionBlockSource {
		return word, nil, err
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject})
	if err != nil {
		return nil, nil, err
	}
	lists, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(ActionBlockSources)})
	for _, l := range lists {
		if slices.Contains(l.Listed(), rec.Subject) {
			recs = append(recs, l)
		}
	}
	if word == nil {
		word = lastWord(recs, e.now())
	}
	return word, recs, err
}

// letGo reports whether a person let go of a source in the last weeks. Who then uses a decoy may be the owner, who tries one
// now and then.
func letGo(recs []core.EnforcementRecord, now time.Time) bool {
	return lastOf(recs, now, func(r core.EnforcementRecord) bool {
		// What KYUU ended by itself, or an emergency stop, says nothing about the source and holds for no time.
		return r.ExpiresAt != nil && r.ExpiresAt.Sub(r.UpdatedAt) > time.Hour && now.Sub(r.UpdatedAt) < core.RememberBlocks
	}) != nil
}

// askAgainAfter is how long KYUU waits with the next question about a source that goes on using decoys after a person let go
// of it. Every use is an intrusion on the page and in the alarm meanwhile.
const askAgainAfter = 24 * time.Hour

// askedLately reports whether rec, a request about the use of a decoy, would be one too many. It marks one that is not.
func (e *Enforcer) askedLately(ctx context.Context, rec *core.EnforcementRecord, c Candidate) (bool, error) {
	word, recs, err := e.wordAbout(ctx, rec, c)
	if err != nil || word == nil || rec.Deed.Worse(word.Deed) {
		return false, err
	}
	for _, r := range recs {
		if r.Again && r.Question() != rec.Question() && e.now().Sub(r.CreatedAt).Abs() < askAgainAfter {
			return true, nil
		}
	}
	rec.Again = true
	return false, nil
}

// onPF reports whether a server has pf. A person decides about every action there: a process of KYUU ends the rules and not
// the kernel, and nobody can say who logs in.
func (e *Enforcer) onPF(server string) bool {
	l := localFirewall(e.cfg.Host, server)
	return l != nil && l.pf()
}

// localFirewall returns the channel of a server when it is the machine KYUU runs on. KYUU does not log in there.
func localFirewall(ch HostChannel, server string) *LocalHostChannel {
	if m, ok := ch.(*MultiHostChannel); ok {
		ch = m.channelFor(server)
	}
	l, _ := ch.(*LocalHostChannel)
	return l
}

// endTrial looks at the server again and stores what follows: the action gets its full life, or it is undone. It returns an
// event when the action is over, and unsure when nothing is decided or the server did not confirm the full life.
func (e *Enforcer) endTrial(ctx, work context.Context, rec *core.EnforcementRecord, c Candidate, receipts map[string]string) (event string, unsure, err error) {
	// Stored first, so that whoever ends the action during the look finds all of it.
	if ours, err := e.keep(ctx, rec, receipts, func(*core.EnforcementRecord) {}); !ours {
		return EventFailed, nil, err
	} else if err != nil {
		return EventUnconfirmed, nil, err // the rules end by themselves
	}
	s, why := e.lookAfter(work, *rec, c, rec.Trial.Before)
	trial, onServer := *rec.Trial, slices.Contains(rec.Channels, LegHost)
	trial.After = s.answers
	switch {
	case work.Err() != nil:
		return "", errors.New("the trial was cut short"), nil
	case why != "":
		undo := core.EnforcementUndo{Status: core.EnforcementRolledBack, Actor: e.cfg.Actor, Why: core.EndedWorse, Error: why, QuietUntil: timePtr(e.now())}
		trial.Result = core.TrialWorse
		if ours, err := e.keep(ctx, rec, receipts, func(r *core.EnforcementRecord) { r.Trial, r.Undo, r.Error = &trial, &undo, why }); !ours {
			return EventFailed, nil, err
		}
		err = errors.Join(e.ledger(LedgerEnforcementDispatched, undo.Actor, *rec, map[string]string{"op": "rollback", "why": undo.Why}), e.end(ctx, rec, undo, nil))
		told := *rec
		told.Reason = why
		e.notify(ctx, told, core.NoticeUndone)
		return EventUndone, nil, err
	case onServer && s.err != nil:
		return "", s.err, nil
	case onServer && !slices.ContainsFunc(s.rules, func(a HostAction) bool { return a.ID == rec.ID && a.State == RulesInEffect }):
		trial.Until, unsure = nil, errors.New("the rules did not arrive on the server") // the next check begins again
	default:
		trial.Result = core.TrialPassed
	}
	if ours, err := e.keep(ctx, rec, receipts, func(r *core.EnforcementRecord) { r.Trial = &trial }); !ours {
		return EventFailed, nil, err
	} else if err != nil {
		return EventUnconfirmed, nil, err
	}
	if unsure == nil && onServer {
		var meta map[string]string
		if meta, unsure = e.applyHost(work, *rec, c, EnforceRenew); unsure == nil {
			maps.Copy(receipts, meta)
		}
	}
	return "", unsure, nil
}
