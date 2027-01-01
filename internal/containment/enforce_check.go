package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	// checkEvery is how old the last check of a server is before the next one. `kyuu serve` asks every minute.
	checkEvery = 50 * time.Second
	// checkLimit and offLimit bound the work on one server. The servers do not wait for each other.
	checkLimit = 45 * time.Second
	offLimit   = 20 * time.Second
	// crashedAfter is when an action whose request is still under way is taken for one that KYUU did not finish.
	crashedAfter = 3 * time.Minute

	enforcementStateCheck = "check:" // and the server
)

// Checks returns the last check of every server with a write channel. A server that was never read has no At.
func (e *Enforcer) Checks(ctx context.Context) ([]core.ServerCheck, error) {
	recs, err := e.openActions(ctx)
	if err != nil {
		return nil, err
	}
	var out []core.ServerCheck
	for _, server := range e.hostServers(recs) {
		raw, err := e.cfg.Store.EnforcementState(ctx, enforcementStateCheck+server)
		if err != nil {
			return nil, err
		}
		ck := core.ServerCheck{Server: server}
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &ck); err != nil {
				return nil, fmt.Errorf("containment: check of %s: %w", server, err)
			}
		}
		out = append(out, ck)
	}
	return out, nil
}

func (e *Enforcer) lastCheck(ctx context.Context, server string) core.ServerCheck {
	ck := core.ServerCheck{}
	if raw, err := e.cfg.Store.EnforcementState(ctx, enforcementStateCheck+server); err == nil {
		_ = json.Unmarshal([]byte(raw), &ck)
	}
	ck.Server = server
	return ck
}

func (e *Enforcer) saveCheck(ctx context.Context, ck core.ServerCheck) error {
	raw, err := json.Marshal(ck)
	if err != nil {
		return err
	}
	return e.cfg.Store.SetEnforcementState(context.WithoutCancel(ctx), enforcementStateCheck+ck.Server, string(raw))
}

// hostServers lists the servers with a write channel that are configured or have an open action in recs.
func (e *Enforcer) hostServers(recs []core.EnforcementRecord) []string {
	names := slices.Clone(e.cfg.OffTargets)
	for _, rec := range recs {
		if rec.Open() && slices.Contains(rec.Channels, LegHost) {
			names = append(names, rec.TargetID)
		}
	}
	return slices.DeleteFunc(sortedUnique(names), func(name string) bool { return e.cfg.Host == nil || !e.cfg.Host.Available(name) })
}

func (e *Enforcer) openActions(ctx context.Context) ([]core.EnforcementRecord, error) {
	return e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementApplying, core.EnforcementActive}})
}

// check reads the rules on a server and compares them with the records. What is missing is added with the same ID and
// the same expiry, what no open action asks for is removed. The rules of others are not looked at.
func (e *Enforcer) check(ctx context.Context, server string) (rep EnforcementReport) {
	e.checked.Store(server, true)
	ck := e.lastCheck(ctx, server)
	before, was := ck.Error, ck.Fail2banError
	ck.Tried, ck.Error = e.now(), ""
	for fixed := make(map[string]bool); e.checkOnce(ctx, &ck, fixed, &rep); {
	}
	if ck.Error == "" {
		if err := e.settleFail2ban(ctx, &ck); err != nil && (was == "" || was != ck.Fail2banError) {
			rep.Errors = append(rep.Errors, server+": "+err.Error())
		}
	}
	ck.Error = core.SanitizeUntrustedText(ck.Error, 240)
	if err := e.saveCheck(ctx, ck); err != nil {
		rep.Errors = append(rep.Errors, server+": "+err.Error())
	}
	if ck.Error != "" && ck.Error != before {
		rep.Errors = append(rep.Errors, server+": "+ck.Error)
	}
	return rep
}

// checkOnce corrects what differs and reports whether the server has to be read again. fixed are the actions that were
// corrected before.
func (e *Enforcer) checkOnce(ctx context.Context, ck *core.ServerCheck, fixed map[string]bool, rep *EnforcementReport) bool {
	limited, cancel := context.WithTimeout(ctx, checkLimit)
	defer cancel()
	old, err := e.openActions(limited)
	var rc EnforceReceipt
	switch {
	case err != nil:
	case len(fixed) == 0:
		rc, err = e.readServer(limited, ck)
	default:
		rc, err = e.ask(limited, ck.Server, EnforceRequest{Op: EnforceList})
	}
	var recs []core.EnforcementRecord
	if err == nil {
		recs, err = e.openActions(limited)
	}
	var mode Mode
	if err == nil {
		mode, err = e.EffectiveMode(limited)
	}
	var owners []core.Owner
	if err == nil {
		owners, err = e.ownersAt(limited, *ck)
	}
	if err != nil {
		ck.Error = err.Error()
		return false
	}
	ck.Fail2ban = rc.Fail2ban
	fixes := e.compare(ck, rc, old, recs, mode, owners)
	for _, f := range fixes {
		if fixed[f.id] {
			ck.Error = f.id + ": the rules do not stay as they were put"
			continue
		}
		fixed[f.id] = true
		within := limited
		if f.trial {
			within = ctx // it has a limit of its own
		}
		ev, rec, err := f.run(within)
		if err != nil {
			ck.Error = err.Error()
		}
		if ev != "" {
			rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: ev, Record: rec})
		}
		if errors.Is(err, errNoAnswer) {
			break
		}
	}
	return len(fixes) > 0 && ck.Error == ""
}

// fix makes the server and one action agree. It returns the event to report and the record afterwards.
type fix struct {
	id    string
	trial bool // it begins the trial of the action
	run   func(ctx context.Context) (string, core.EnforcementRecord, error)
}

// compare counts what the records and the server have, and returns what has to be done about the difference. old and recs
// are the open actions before and after the rules were read. One that changed in between is left to the next check: the
// rules can be from before the change or from after it.
func (e *Enforcer) compare(ck *core.ServerCheck, rc EnforceReceipt, old, recs []core.EnforcementRecord, mode Mode, owners []core.Owner) []fix {
	now := e.now()
	ck.At, ck.Ledger, ck.Rules, ck.Differ = now, 0, 0, 0
	rules := make(map[string]HostAction, len(rc.Actions))
	for _, a := range rc.Actions {
		rules[a.ID] = a
	}
	was := make(map[string]time.Time, len(old))
	for _, rec := range old {
		was[rec.ID] = rec.UpdatedAt
	}
	var fixes []fix
	for _, rec := range recs {
		if !slices.Contains(rec.Channels, LegHost) {
			continue
		}
		a := rules[rec.ID]
		delete(rules, rec.ID)
		if rec.TargetID != ck.Server {
			continue // one machine can have two names
		}
		if at, ok := was[rec.ID]; !ok || !at.Equal(rec.UpdatedAt) || rec.Undo == nil && e.underWay(rec) {
			continue
		}
		if a.State != "" && a.State != RulesEnded {
			ck.Rules++
		}
		if a.State == RulesInEffect && !rec.OnTrial() && !e.listHolds(rec, rc) {
			a.State = RulesPartial
		}
		holds := a.State == RulesInEffect || a.State == RulesOld
		// Rules with another expiry are of an earlier request: the one that extends them did not arrive.
		over := a.State == RulesEnded && a.Expires == expiryOf(rec)
		undo := rec.Undo
		if undo == nil {
			undo = e.hitsOwner(rec, owners)
		}
		wanted := undo == nil && !ended(rec, now) && !over
		if wanted {
			ck.Ledger++
		}
		if wanted != holds {
			ck.Differ++
		}
		if run := e.fixFor(rec, a, wanted, holds, mode, undo, owners); run != nil {
			fixes = append(fixes, fix{rec.ID, rec.OnTrial(), run})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		if _, ok := was[id]; ok {
			continue
		}
		a := rules[id]
		if a.State != RulesEnded {
			ck.Rules++
			ck.Differ++
		}
		fixes = append(fixes, fix{id: id, run: func(ctx context.Context) (string, core.EnforcementRecord, error) {
			return e.fixStray(ctx, ck.Server, a)
		}})
	}
	return fixes
}

// expiryOf is the expiry by which kyuu-enforce lists the rules of an action.
func expiryOf(rec core.EnforcementRecord) string {
	if t := serverExpiry(rec); t != nil {
		return enforceTime(*t)
	}
	return ""
}

// fixFor returns what makes the server and an action agree, nil when they do. undo is why the action ends before its time.
func (e *Enforcer) fixFor(rec core.EnforcementRecord, a HostAction, wanted, holds bool, mode Mode, undo *core.EnforcementUndo, owners []core.Owner) func(context.Context) (string, core.EnforcementRecord, error) {
	finish := func(undo core.EnforcementUndo) func(context.Context) (string, core.EnforcementRecord, error) {
		return func(ctx context.Context) (string, core.EnforcementRecord, error) {
			var host func() error
			if a.State == "" {
				host = func() error { return nil } // there are no rules to remove
			}
			err := e.end(ctx, &rec, undo, host)
			if rec.Open() {
				return "", rec, err
			}
			return string(rec.Status), rec, err
		}
	}
	over, was := e.expiry(), firstNonEmpty(a.State, "missing")
	switch {
	case undo != nil:
		return finish(*undo)
	case !wanted:
		if rec.OnTrial() && !ended(rec, e.now()) {
			over.Error = stoppedHalfWay
		}
		return finish(over)
	case rec.OnTrial() && rec.Trial.Until == nil && adds(mode):
		return func(ctx context.Context) (string, core.EnforcementRecord, error) {
			c, err := DecodeCandidate(rec)
			if err != nil {
				return "", rec, err
			}
			ev, err := e.carryOut(ctx, &rec, c)
			return ev, rec, err
		}
	case rec.OnTrial():
		over.Error = stoppedHalfWay
		return finish(over)
	case rec.Status == core.EnforcementApplying && missingReceipt(rec) != "":
		return finish(e.halfWay())
	case a.State == "" && !adds(mode):
		over.Why, over.Error = "vanished", "its rules were gone from the server, and mode "+string(mode)+" puts none back"
		return finish(over)
	case a.State == RulesInEffect && a.Expires == expiryOf(rec):
		switch {
		case rec.Status != core.EnforcementActive || rec.Error != "":
			return func(ctx context.Context) (string, core.EnforcementRecord, error) {
				return e.confirm(ctx, rec, map[string]string{"host.rules": strconv.Itoa(a.Rules)}, "")
			}
		case !adds(mode) || e.spares(rec, owners):
			return nil
		}
		was = "without an address of the owner"
	case !adds(mode):
		return nil
	case a.State == RulesInEffect:
		was = "expires " + a.Expires
	}
	return func(ctx context.Context) (string, core.EnforcementRecord, error) {
		return e.restore(ctx, rec, was, holds)
	}
}

const (
	stoppedHalfWay = "KYUU stopped while the action was under way"
	byHand         = "by hand" // the actor of a draft whose script a person has run
)

func (e *Enforcer) halfWay() core.EnforcementUndo {
	return core.EnforcementUndo{Status: core.EnforcementFailed, Actor: e.cfg.Actor, Why: "failed", Error: stoppedHalfWay, QuietUntil: timePtr(e.now().Add(failedRetryAfter))}
}

// missingReceipt names a channel other than the server that has not answered. For a block at Cloudflare that comes later,
// see joinEdge, the action does not end.
func missingReceipt(rec core.EnforcementRecord) string {
	for _, leg := range rec.Channels {
		if leg != LegHost && rec.Receipts[leg+".driver"] == "" && !(leg == LegEdge && rec.EdgeBy != "") {
			return leg
		}
	}
	return ""
}

// unfinished reports whether KYUU stopped between the channels of an action, or during its trial.
func (e *Enforcer) unfinished(rec core.EnforcementRecord) bool {
	return rec.Status == core.EnforcementApplying && (missingReceipt(rec) != "" || rec.OnTrial()) && !e.underWay(rec)
}

// underWay reports whether some part of KYUU can still be at work on what an action has to bring about.
func (e *Enforcer) underWay(rec core.EnforcementRecord) bool {
	return rec.Status == core.EnforcementApplying && rec.Error == "" && e.now().Sub(rec.UpdatedAt).Abs() < crashedAfter
}

// restore puts the rules of an open action on its server again. was says what was wrong with those that are there, and
// holds whether they do what they should all the same.
func (e *Enforcer) restore(ctx context.Context, rec core.EnforcementRecord, was string, holds bool) (string, core.EnforcementRecord, error) {
	c, err := DecodeCandidate(rec)
	if err != nil {
		return "", rec, err
	}
	if !holds {
		// Before the request, so that nothing is added when the records cannot be written.
		if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) {
			if r.Status == core.EnforcementActive {
				r.Status, r.Error = core.EnforcementApplying, "rules on the server: "+was
			}
		}); err != nil {
			return "", rec, unlessChanged(err)
		}
	}
	meta, err := e.applyHost(ctx, rec, c, EnforceApply)
	if err == nil {
		return e.confirm(ctx, rec, meta, was)
	}
	if errors.Is(err, ErrNoSources) {
		undo := e.expiry()
		undo.Error = ErrNoSources.Error()
		err = e.end(ctx, &rec, undo, func() error { return nil })
		return string(rec.Status), rec, err
	}
	if why := core.SanitizeUntrustedText("host: "+err.Error(), 240); rec.Error != why {
		cerr := e.change(ctx, &rec, func(r *core.EnforcementRecord) { r.Error = why })
		err = errors.Join(err, unlessChanged(cerr), e.ledger(LedgerEnforcementFailed, e.cfg.Actor, rec, map[string]string{"op": "restore", "why": was}))
	}
	return "", rec, err
}

// unlessChanged drops the error of a record that another part of KYUU has moved on: the next round reads it again.
func unlessChanged(err error) error {
	if errors.Is(err, errRecordChanged) {
		return nil
	}
	return err
}

// confirm records that the rules of an action are on the server. was says in what state they were before, or nothing.
func (e *Enforcer) confirm(ctx context.Context, rec core.EnforcementRecord, meta map[string]string, was string) (string, core.EnforcementRecord, error) {
	fresh := rec.Receipts["host.rules"] == ""
	open, err := e.changeOpen(ctx, &rec, func(r *core.EnforcementRecord) {
		if r.Receipts == nil {
			r.Receipts = make(map[string]string)
		}
		maps.Copy(r.Receipts, meta)
		if r.Undo == nil {
			r.Status, r.Error = core.EnforcementActive, ""
		}
	})
	switch {
	case !open || rec.Undo != nil:
		err = e.takeBack(ctx, &rec, meta, []string{LegHost})
		return "", rec, err
	case err != nil:
		return "", rec, err
	case fresh:
		err = e.ledger(LedgerEnforcementExecuted, rec.Actor, rec, map[string]string{"channels": strings.Join(rec.Channels, ",")})
		e.notify(ctx, rec, core.NoticeExecuted)
		return EventExecuted, rec, err
	case was == "":
		return "", rec, nil
	}
	return EventCorrected, rec, e.ledger(LedgerEnforcementCorrected, e.cfg.Actor, rec, map[string]string{"op": "added", "was": was})
}

// fixStray removes rules of KYUU for which there is no open action. When a person ran the script of a draft by hand,
// the draft becomes an action in effect instead.
func (e *Enforcer) fixStray(ctx context.Context, server string, a HostAction) (string, core.EnforcementRecord, error) {
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{ID: a.ID})
	if err != nil {
		return "", core.EnforcementRecord{}, err
	}
	rec := core.EnforcementRecord{ID: a.ID, TargetID: server, Subject: "a rule without a record", Status: core.EnforcementRolledBack}
	if len(recs) > 0 {
		rec = recs[0]
	}
	if rec.Open() {
		return "", rec, nil
	}
	op := "removed"
	if ends, perr := time.Parse(time.RFC3339, a.Expires); perr == nil && a.State == RulesInEffect && rec.DraftDir != "" &&
		(rec.Status == core.EnforcementDrafted || rec.Status == core.EnforcementSimulated || rec.Status == core.EnforcementPending) {
		op = "adopted"
		if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) {
			r.Status, r.Error, r.Actor, r.TargetID, r.Channels, r.ExpiresAt = core.EnforcementActive, "", byHand, server, []string{LegHost}, &ends
			r.Receipts = map[string]string{"host.rules": strconv.Itoa(a.Rules)}
		}); err != nil {
			return "", rec, unlessChanged(err)
		}
	} else if _, err := e.ask(ctx, server, EnforceRequest{Op: EnforceRollback, ID: a.ID}); err != nil {
		return "", rec, err
	}
	if a.State == RulesEnded {
		return "", rec, nil // only what the kernel had left
	}
	return EventCorrected, rec, e.ledger(LedgerEnforcementCorrected, e.cfg.Actor, rec, map[string]string{"op": op, "was": a.State})
}

// ExpireDue ends what is over, tries again what could not be undone or confirmed, and checks the servers with rules or
// open actions. A server that this process has not looked at yet is always checked. `kyuu serve` calls it every minute.
func (e *Enforcer) ExpireDue(ctx context.Context) (EnforcementReport, error) {
	var rep EnforcementReport
	now := e.now()
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{
		core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive}})
	if err != nil {
		return rep, err
	}
	if err := e.cfg.Store.ForgetOwners(ctx, now.Add(-ownerFor)); err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	owners, err := e.Owners(ctx)
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	if actor := e.unstored.Load(); actor != nil {
		if err := e.storeStop(ctx, *actor); err != nil {
			rep.Errors = append(rep.Errors, "the stop is not stored: "+err.Error())
		}
	}
	if mode, err := e.EffectiveMode(ctx); err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	} else if e.stopped(mode) {
		// The stop was cut off, or something began at the same moment. What a person did by hand since then stays.
		theirs := func(r core.EnforcementRecord) bool { return r.Actor == byHand }
		own, _ := e.markStopped(ctx, slices.DeleteFunc(slices.Clone(recs), theirs), e.stop(e.cfg.Actor), func(what string, err error) {
			if err != nil && !errors.Is(err, ErrEnforcementNotPending) {
				rep.Errors = append(rep.Errors, what+": "+err.Error())
			}
		})
		recs = append(own, slices.DeleteFunc(recs, func(r core.EnforcementRecord) bool { return !theirs(r) })...)
	}
	waits := make(map[string]bool)
	for _, rec := range recs {
		waits[rec.ID] = rec.Status == core.EnforcementPending
	}
	for i, rec := range recs {
		if rec.Hold == "" || !rec.Open() || rec.Undo != nil || waits[rec.Hold] || e.underWay(rec) {
			continue
		}
		undo := e.answered() // KYUU was cut short when a person answered
		if _, err := e.changeOpen(ctx, &rec, func(r *core.EnforcementRecord) { r.Undo = &undo }); err != nil {
			rep.Errors = append(rep.Errors, err.Error())
		}
		recs[i] = rec
	}
	servers := make(map[string]bool)
	since := func(last core.ServerCheck) time.Duration {
		if now.Before(last.Tried) {
			return loginsEvery // the clock was changed
		}
		return now.Sub(last.Tried)
	}
	due := func(last core.ServerCheck) bool { return since(last) >= checkEvery }
	for _, s := range e.hostServers(recs) {
		last := e.lastCheck(ctx, s)
		_, known := e.checked.Load(s)
		servers[s] = due(last) && (!known || last.Error != "" || last.Rules > 0 || last.Differ > 0 || since(last) >= loginsEvery || e.fail2banWaits(ctx, last))
	}
	var elsewhere []core.EnforcementRecord
	for _, rec := range recs {
		over, undone := ended(rec, now), rec.Open() && (rec.Undo != nil || e.hitsOwner(rec, owners) != nil)
		if o := ownerIn(owners, blockedSources(rec)...); o != nil && rec.Status == core.EnforcementPending && rec.Owner == nil && !over {
			// KYUU has learned since who is there, and a person is about to decide.
			if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) { r.Owner = o }); err != nil && !errors.Is(err, errRecordChanged) {
				rep.Errors = append(rep.Errors, err.Error())
			}
		}
		switch {
		case rec.Kind == string(ActionWAFRule):
			if undone {
				elsewhere = append(elsewhere, rec)
			}
		case rec.Status == core.EnforcementPending:
			if over {
				if err := e.closePending(ctx, &rec, core.EnforcementApprovalExpired, e.cfg.Actor, now, nil); err != nil {
					rep.Errors = append(rep.Errors, err.Error())
				} else {
					rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(rec.Status), Record: rec})
				}
			}
		case slices.Contains(rec.Channels, LegHost) && e.cfg.Host != nil && e.cfg.Host.Available(rec.TargetID):
			if last := e.lastCheck(ctx, rec.TargetID); due(last) || over && rec.ExpiresAt.After(last.Tried) {
				servers[rec.TargetID] = true
			}
		case over || undone || e.unfinished(rec):
			elsewhere = append(elsewhere, rec)
		}
	}
	names := slices.Sorted(maps.Keys(servers))
	reports := make([]EnforcementReport, len(names)+1)
	var wg sync.WaitGroup
	for i, name := range names {
		if servers[name] {
			wg.Go(func() { reports[i] = e.check(ctx, name) })
		}
	}
	wg.Go(func() { reports[len(names)] = e.finishElsewhere(ctx, elsewhere, owners) })
	wg.Wait()
	for _, r := range reports {
		rep.Outcomes = append(rep.Outcomes, r.Outcomes...)
		rep.Errors = append(rep.Errors, r.Errors...)
	}
	rep.Errors = append(rep.Errors, e.settleEdge(ctx)...)
	if e.cfg.WAFRules != nil {
		waf, werr := e.cfg.WAFRules.ExpireWAFRules(ctx)
		rep.Outcomes = append(rep.Outcomes, waf.Outcomes...)
		rep.Errors = append(rep.Errors, waf.Errors...)
		if werr != nil {
			rep.Errors = append(rep.Errors, "waf_rule: "+werr.Error())
		}
	}
	return rep, nil
}

// finishElsewhere ends actions that are over and have no rules on a server that can be read.
func (e *Enforcer) finishElsewhere(ctx context.Context, recs []core.EnforcementRecord, owners []core.Owner) (rep EnforcementReport) {
	for _, rec := range recs {
		before, undone := rec.Error, rec.Undo
		if undone == nil {
			undone = e.hitsOwner(rec, owners)
		}
		if rec.Kind == string(ActionWAFRule) {
			next, err := e.rollbackWAF(ctx, rec, undone.Actor, undone.Why)
			if err != nil {
				rep.Errors = append(rep.Errors, rec.ID+": "+err.Error())
				continue
			}
			rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(next.Status), Record: next})
			if undone.Why == core.EndedOwner {
				next.Reason = undone.Error
				e.notify(ctx, next, core.NoticeUndone)
			}
			continue
		}
		undo, host := e.expiry(), (func() error)(nil)
		switch {
		case ended(rec, e.now()) && slices.Contains(rec.Channels, LegHost):
			undo.Error = "the server has no write channel any more, its rules were not looked at"
			host = func() error { return nil }
		case !ended(rec, e.now()):
			undo = e.halfWay()
		}
		if undone != nil {
			undo = *undone
		}
		if err := e.end(ctx, &rec, undo, host); err != nil && rec.Error != before {
			rep.Errors = append(rep.Errors, err.Error())
		}
		if !rec.Open() {
			rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(rec.Status), Record: rec})
		}
	}
	return rep
}

func (e *Enforcer) rollbackWAF(ctx context.Context, rec core.EnforcementRecord, actor, why string) (core.EnforcementRecord, error) {
	if e.cfg.WAFRules == nil {
		return rec, errWAFRulesUnavailable(rec.ID)
	}
	out, err := e.cfg.WAFRules.RollbackWAFRule(ctx, rec.ID, actor, why)
	if why != endedManual && why != core.EndedMistake && errors.Is(err, ErrEnforcementNotActive) && !out.Open() {
		err = nil // the rule was never written
	}
	return out, err
}

// OffReport is the result of the emergency stop. Without Errors nothing of KYUU is in effect any more.
type OffReport struct {
	RolledBack []string `json:"rolled_back,omitempty"`
	Cancelled  []string `json:"cancelled,omitempty"`
	Cleared    []string `json:"cleared_targets,omitempty"`
	// Errors name what is left and where. `kyuu serve` goes on with it every minute.
	Errors []string `json:"errors,omitempty"`
}

// Off is the emergency stop: observe mode, every action undone, every approval cancelled, and every rule of KYUU removed
// from every server with a write channel. The servers do not wait for each other, and nothing that fails stops the rest.
// The error is what KYUU could not store: `kyuu serve` does not go on with that.
func (e *Enforcer) Off(ctx context.Context, actor string) (OffReport, error) {
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	var (
		rep       OffReport
		notStored []error
		mu        sync.Mutex
		wg        sync.WaitGroup
	)
	fail := func(where string, err error) {
		if err != nil {
			mu.Lock()
			defer mu.Unlock()
			rep.Errors = append(rep.Errors, where+": "+err.Error())
		}
	}
	stored := func(what string, err error) {
		if fail(what, err); err != nil && !errors.Is(err, ErrEnforcementNotPending) {
			notStored = append(notStored, fmt.Errorf("%s: %w", what, err))
		}
	}
	stored("mode", e.storeStop(ctx, actor))
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{
		core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive}})
	stored("records", err)

	undo := e.stop(actor)
	onServer := make(map[string][]core.EnforcementRecord)
	for _, s := range e.hostServers(recs) {
		onServer[s] = nil
	}
	var open []core.EnforcementRecord
	elsewhere := make(map[string][]core.EnforcementRecord) // by what holds them: when Cloudflare is silent, a proxy still answers
	open, rep.Cancelled = e.markStopped(ctx, recs, undo, stored)
	for _, rec := range open {
		if _, ok := onServer[rec.TargetID]; ok && slices.Contains(rec.Channels, LegHost) {
			onServer[rec.TargetID] = append(onServer[rec.TargetID], rec)
		} else {
			by := firstNonEmpty(rec.Receipts["waf.backend"], strings.Join(rec.Channels, "+"))
			elsewhere[by] = append(elsewhere[by], rec)
		}
	}
	finish := func(recs []core.EnforcementRecord, host func() error) (left []error) {
		silent := false
		for _, rec := range recs {
			if silent {
				left = append(left, fmt.Errorf("%s %s: not tried, the one before got no answer", rec.ID, rec.Subject))
				continue
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(ctx, offLimit)
			var err error
			if rec.Kind == string(ActionWAFRule) {
				rec, err = e.rollbackWAF(ctx, rec, actor, "off")
			} else {
				err = e.end(ctx, &rec, undo, host)
			}
			cancel()
			if err != nil {
				left = append(left, fmt.Errorf("%s %s: %w", rec.ID, rec.Subject, err))
				silent = time.Since(start) > offLimit/4
				continue
			}
			mu.Lock()
			rep.RolledBack = append(rep.RolledBack, rec.ID)
			mu.Unlock()
		}
		return left
	}
	for server, recs := range onServer {
		wg.Go(func() {
			err := e.clear(ctx, server, actor)
			left := finish(recs, func() error { return err })
			if err != nil {
				fail(server, fmt.Errorf("%w (%d open actions)", err, len(left)))
				return
			}
			for _, l := range left {
				fail(server, l)
			}
			mu.Lock()
			rep.Cleared = append(rep.Cleared, server)
			mu.Unlock()
		})
	}
	for _, recs := range elsewhere {
		wg.Go(func() {
			for _, l := range finish(recs, nil) {
				fail("not on a server", l)
			}
		})
	}
	wg.Wait()
	slices.Sort(rep.RolledBack)
	slices.Sort(rep.Cleared)
	slices.Sort(rep.Errors)
	return rep, errors.Join(notStored...)
}

// CannotUndo tells from the last check of a server why KYUU cannot take its rules there away: the server did not answer, or
// it has no firewall tool any more (noFirewall). Leave forgets both, and the rules stay until they expire.
func CannotUndo(ck core.ServerCheck) (noAnswer, noFirewall bool) {
	if !ck.At.Before(ck.Tried) {
		return false, false
	}
	noAnswer = strings.HasPrefix(ck.Error, errNoAnswer.Error())
	return noAnswer, !noAnswer && strings.HasSuffix(ck.Error, ErrNoFirewall.Error())
}

// NoFirewall reports whether the server answered the last look at its firewall and has no tool to change it with.
func (e *Enforcer) NoFirewall(ctx context.Context, server string) bool {
	_, bare := CannotUndo(e.lastCheck(ctx, server))
	return bare
}

// Leave ends the open actions on a server that KYUU is about to forget. A server that answers is cleared first. On one that
// does not, or has no firewall tool, the rules stay until they expire, and the records say so. The error names what KYUU
// can still reach and could not undo: the server is not to be forgotten then.
func (e *Enforcer) Leave(ctx context.Context, server, actor string) error {
	if e.lastCheck(ctx, server).Fail2ban == Fail2banStopped {
		// One that does not answer now starts it when the person takes KYUU off it.
		if err := e.ReturnFail2ban(ctx, server, actor); err != nil && !errors.Is(err, errNoAnswer) && !errors.Is(err, ErrEnforcementNoChannel) {
			return err
		}
	}
	there := func(rec core.EnforcementRecord) bool {
		return rec.TargetID == server && slices.Contains(rec.Channels, LegHost) && !ended(rec, e.now())
	}
	recs, err := e.openActions(ctx)
	if err != nil {
		return err
	}
	undo := core.EnforcementUndo{Status: core.EnforcementRolledBack, Actor: actor, Why: "removed"}
	if slices.ContainsFunc(recs, there) {
		err := e.clear(ctx, server, actor)
		switch {
		case errors.Is(err, errNoAnswer), errors.Is(err, ErrEnforcementNoChannel):
			undo.Error = "the server was removed and did not answer, its rules stay until they expire"
		case errors.Is(err, ErrNoFirewall):
			undo.Error = "the server was removed and has neither nft nor iptables, its rules stay until they expire"
		case err != nil:
			return err
		}
		if recs, err = e.openActions(ctx); err != nil { // a check can have changed them meanwhile
			return err
		}
	}
	var left []error
	for _, rec := range recs {
		var err error
		switch {
		case rec.TargetID != server:
			continue
		case rec.Kind == string(ActionWAFRule):
			rec, err = e.rollbackWAF(ctx, rec, actor, undo.Why)
		case ended(rec, e.now()):
			err = e.end(ctx, &rec, e.expiry(), func() error { return nil })
		default:
			err = e.end(ctx, &rec, undo, func() error { return nil })
		}
		if err != nil && rec.Open() {
			left = append(left, err)
		}
	}
	return errors.Join(left...)
}

// ForgetCheck drops the last check of a server whose write channel was set up again: it says nothing about the new one.
func (e *Enforcer) ForgetCheck(ctx context.Context, server string) error {
	return e.cfg.Store.SetEnforcementState(ctx, enforcementStateCheck+server, "")
}

// storeStop stores that KYUU only watches from now on. Until that works, this process goes by the wish.
func (e *Enforcer) storeStop(ctx context.Context, actor string) error {
	e.unstored.Store(&actor)
	err := e.overrideMode(ctx, string(ModeObserve), ModeObserve, actor, "off")
	if mode, merr := RuntimeMode(ctx, e.cfg.Store, e.cfg.Mode); merr == nil && mode == ModeObserve {
		e.unstored.Store(nil)
	}
	return err
}

func (e *Enforcer) stop(actor string) core.EnforcementUndo {
	return core.EnforcementUndo{Status: core.EnforcementRolledBack, Actor: actor, Why: "off", QuietUntil: timePtr(e.now())}
}

// stopped reports whether KYUU only watches because of an emergency stop. Nothing is open or waits then.
func (e *Enforcer) stopped(mode Mode) bool { return mode == ModeObserve && e.cfg.Mode != ModeObserve }

// markStopped cancels the requests in recs and marks the open actions, which it returns. This comes before the first
// request to a server: what Off does not get done after it, `kyuu serve` does.
func (e *Enforcer) markStopped(ctx context.Context, recs []core.EnforcementRecord, undo core.EnforcementUndo, stored func(what string, err error)) (open []core.EnforcementRecord, cancelled []string) {
	for _, rec := range recs {
		if rec.Status == core.EnforcementPending {
			err := e.closePending(ctx, &rec, core.EnforcementRejected, undo.Actor, *undo.QuietUntil, map[string]string{"why": undo.Why})
			if stored(rec.ID, err); err == nil {
				cancelled = append(cancelled, rec.ID)
			}
			continue
		}
		still := true
		if rec.Undo == nil || rec.Undo.Why != undo.Why {
			var err error
			still, err = e.changeOpen(ctx, &rec, func(r *core.EnforcementRecord) {
				next := undo
				if r.Undo != nil {
					next.Gone = r.Undo.Gone
				}
				r.Undo = &next
			})
			stored(rec.ID, err)
		}
		if still {
			open = append(open, rec)
		}
	}
	return open, cancelled
}

// clear removes everything of KYUU from a server and reads the rules again. It returns nil only when nothing is left.
func (e *Enforcer) clear(ctx context.Context, server, actor string) error {
	ctx, cancel := context.WithTimeout(ctx, offLimit)
	defer cancel()
	// The stop goes on when the audit ledger cannot be written. The change of the mode has reported that.
	_, _ = writeLedger(e.cfg.Ledger, LedgerEnforcementDispatched, actor, server, map[string]string{"op": "off"})
	last := e.lastCheck(ctx, server)
	last.Tried = e.now()
	ck := last
	ck.At, ck.Error, ck.Ledger, ck.Rules, ck.Differ = ck.Tried, "", 0, 0, 0
	_, err := e.ask(ctx, server, EnforceRequest{Op: EnforceOff})
	if err == nil {
		// The request of another process can have come in between.
		var rc EnforceReceipt
		if rc, err = e.ask(ctx, server, EnforceRequest{Op: EnforceList}); err == nil && len(rc.Actions) > 0 {
			var ids []string
			for _, a := range rc.Actions {
				ids = append(ids, a.ID)
			}
			err = fmt.Errorf("rules are left: %s", strings.Join(ids, " "))
		}
	}
	if err != nil {
		ck = last
		ck.Error = core.SanitizeUntrustedText(err.Error(), 240)
	}
	_ = e.saveCheck(ctx, ck) // shown only; the open records are what kyuu serve goes by
	return err
}
