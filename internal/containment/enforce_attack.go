package containment

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// An attack comes from many addresses, and where KYUU asks about everything a person would decide about each of them. The
// requests about sources that do the same on one server belong together, see core.AttackID, and one answer does for all of
// them. It holds for as long as a block lasts, so that it also covers those that come after it.

const (
	LedgerAttackApproved = "enforcement.attack_approved"
	LedgerAttackRejected = "enforcement.attack_rejected"
)

// ErrNoSuchAttack means that nothing of the attack waits, and that nobody has answered it either.
var ErrNoSuchAttack = errors.New("containment: no request of this attack is waiting")

// AttackOutcome is what became of the requests that waited when somebody answered an attack.
type AttackOutcome struct {
	Done []core.EnforcementRecord
	Left []core.EnforcementRecord // each of these waits for a decision of its own, or could not be carried out
	Err  error
}

// Answer returns what a person said about an attack, or nil when nobody did or it no longer holds.
func (e *Enforcer) Answer(ctx context.Context, id string) (*core.AttackAnswer, error) {
	if id == "" {
		return nil, nil
	}
	raw, err := e.cfg.Store.EnforcementState(ctx, core.AttackStatePrefix+id)
	return e.readAnswer(raw), err
}

func (e *Enforcer) readAnswer(raw string) *core.AttackAnswer {
	var a core.AttackAnswer
	if json.Unmarshal([]byte(raw), &a) != nil || !e.now().Before(a.Until) {
		return nil
	}
	return &a
}

// Answers lists the answers that hold, the last one first.
func (e *Enforcer) Answers(ctx context.Context) ([]core.AttackAnswer, error) {
	states, err := e.cfg.Store.EnforcementStates(ctx, core.AttackStatePrefix)
	var out []core.AttackAnswer
	for raw := range maps.Values(states) {
		if a := e.readAnswer(raw); a != nil {
			out = append(out, *a)
		}
	}
	slices.SortFunc(out, func(a, b core.AttackAnswer) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.ID, b.ID)) })
	return out, err
}

// allowed returns the answer that lets KYUU block, by itself, a source that did this on the server, or nil. Whoever lets it
// block those that try passwords also means the one whose password was right.
func (e *Enforcer) allowed(ctx context.Context, server string, deed core.Deed) (*core.AttackAnswer, error) {
	for _, d := range []core.Deed{deed, deed.Began()} {
		if a, err := e.Answer(ctx, core.AttackID(server, d)); err != nil || a != nil && a.Block {
			return a, err
		} else if a != nil {
			break
		}
	}
	return nil, nil
}

// stillAsks returns why a person decides about a source, which is ask unless a person has answered that. Whoever let KYUU
// block the attack on this server was told that the log names none.
func (e *Enforcer) stillAsks(ctx context.Context, server string, deed core.Deed, ask core.AskReason) (core.AskReason, error) {
	if ask != core.AskUnsureServer {
		return ask, nil
	}
	a, err := e.allowed(ctx, server, deed)
	if a != nil {
		ask = ""
	}
	return ask, err
}

// modeFor returns the mode for one action: automatic for an attack that a person told KYUU to block. A person always decides
// about a flood first, since a page that many people open at once can look like one.
func (e *Enforcer) modeFor(ctx context.Context, mode Mode, c Candidate) (Mode, error) {
	if mode == ModeAuto && c.Deed == core.DeedFlood {
		mode = ModeApproveOnly
	}
	if mode != ModeApproveOnly {
		return mode, nil
	}
	a, err := e.allowed(ctx, c.attackOn(), c.Deed)
	if a != nil {
		mode = ModeAuto
	}
	return mode, err
}

// AnswerAttack decides about an attack. With block, KYUU handles it as if everything were automatic: it tries every rule
// out, and still asks about an address of the owner. Without, it goes on to list new sources and tells nobody. The answer
// holds when AnswerAttack returns; finish deals with the requests that wait already.
func (e *Enforcer) AnswerAttack(ctx context.Context, id string, block bool, actor, channel string) (a core.AttackAnswer, finish func(context.Context) AttackOutcome, err error) {
	waiting, err := e.waitingWith(ctx, id)
	if err != nil {
		return a, nil, err
	}
	before, err := e.Answer(ctx, id)
	if err != nil {
		return a, nil, err
	}
	switch {
	case len(waiting) > 0:
		a.Server, a.Deed = waiting[0].AttackOn(), waiting[0].Deed
	case before != nil:
		a.Server, a.Deed = before.Server, before.Deed
	default:
		return a, nil, fmt.Errorf("%w: %s", ErrNoSuchAttack, core.SanitizeUntrustedText(id, 40))
	}
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return a, nil, err
	}
	if block && !adds(mode) {
		return a, nil, ErrEnforcementPaused
	}
	now := e.now()
	a.ID, a.Block, a.At, a.Until = id, block, now, now.Add(e.cfg.DefaultTTL)
	a.Actor, a.Channel = firstNonEmpty(strings.TrimSpace(actor), "unknown"), firstNonEmpty(channel, "cli")
	entry := LedgerAttackRejected
	if block {
		entry = LedgerAttackApproved
	}
	if _, err := writeLedger(e.cfg.Ledger, entry, a.Actor, firstNonEmpty(a.Server, "edge")+" "+id, map[string]string{
		"id": id, "target": a.Server, "deed": string(a.Deed), "waiting": strconv.Itoa(len(waiting)),
		"until": a.Until.Format(time.RFC3339), "channel": a.Channel,
	}); err != nil {
		return a, nil, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return a, nil, err
	}
	if err := e.cfg.Store.SetEnforcementState(ctx, core.AttackStatePrefix+id, string(raw)); err != nil {
		return a, nil, err
	}
	return a, func(ctx context.Context) AttackOutcome {
		waiting, err := e.waitingWith(ctx, id)
		out := e.settle(ctx, a, waiting)
		out.Err = errors.Join(err, out.Err)
		return out
	}, nil
}

// RequestState is what became of a request about an action or an attack.
type RequestState struct {
	Over      bool                   // nothing waits for an answer any more
	Status    core.EnforcementStatus // active or rejected for an attack, and empty when nobody answered it
	Actor     string
	ExpiresAt *time.Time
}

// StateOf looks up a request. It changes nothing.
func (e *Enforcer) StateOf(ctx context.Context, id string) (RequestState, error) {
	if core.IsAttackID(id) {
		waiting, err := e.waitingWith(ctx, id)
		if err != nil {
			return RequestState{}, err
		}
		d := RequestState{Over: len(waiting) == 0}
		a, err := e.Answer(ctx, id)
		if a != nil {
			d.Status, d.Actor, d.ExpiresAt = core.EnforcementRejected, a.Actor, &a.Until
			if a.Block {
				d.Status = core.EnforcementActive
			}
		}
		return d, err
	}
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, id)
	if err != nil {
		return RequestState{}, err
	}
	d := RequestState{Over: rec.Status != core.EnforcementPending, Status: rec.Status, Actor: rec.Actor, ExpiresAt: rec.ExpiresAt}
	switch {
	case rec.Status == core.EnforcementPending && ended(rec, e.now()):
		d = RequestState{Over: true, Status: core.EnforcementApprovalExpired}
	case rec.Status == core.EnforcementApplying && rec.Kind == string(ActionWAFRule):
		d.Over = false // see approveWAF
	}
	return d, nil
}

// waitingWith returns the requests of an attack that one answer decides.
func (e *Enforcer) waitingWith(ctx context.Context, id string) ([]core.EnforcementRecord, error) {
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
	now := e.now()
	return slices.DeleteFunc(recs, func(r core.EnforcementRecord) bool {
		return !r.WaitsWithAttack() || r.Attack() != id || ended(r, now)
	}), err
}

// SettleAttacks deals with the requests of the attacks that a person told KYUU to block, where that was cut short.
func (e *Enforcer) SettleAttacks(ctx context.Context) error {
	mode, err := e.EffectiveMode(ctx)
	if err != nil || !adds(mode) {
		return err
	}
	answers, err := e.Answers(ctx)
	errs := []error{err}
	for _, a := range answers {
		if !a.Block {
			continue
		}
		recs, err := e.waitingWith(ctx, a.ID)
		errs = append(errs, err)
		recs = slices.DeleteFunc(recs, func(r core.EnforcementRecord) bool { return r.Error != "" }) // it failed before
		if len(recs) > 0 {
			errs = append(errs, e.settle(ctx, a, recs).Err)
		}
	}
	return errors.Join(errs...)
}

// settle carries an answer out on the requests that wait, and tells about all of them at once.
func (e *Enforcer) settle(ctx context.Context, a core.AttackAnswer, recs []core.EnforcementRecord) AttackOutcome {
	var out AttackOutcome
	for _, rec := range recs {
		var err error
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case !a.Block:
			err = e.closePending(ctx, &rec, core.EnforcementRejected, a.Actor, e.now().Add(e.cfg.MaxTTL), map[string]string{"attack": a.ID})
			if rec.Status == core.EnforcementRejected {
				err = errors.Join(err, e.endHolds(ctx, rec.ID))
			}
		case rec.Kind == string(ActionWAFRule):
			rec, err = e.blockWithWAF(ctx, rec, a)
		default:
			rec, err = e.blockWaiting(context.WithValue(ctx, quiet{}, true), rec)
		}
		if errors.Is(err, ErrEnforcementNotPending) {
			continue // a person decided on it meanwhile
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", rec.Subject, err)
			if rec.Status == core.EnforcementPending && rec.Error == "" {
				why := core.SanitizeUntrustedText(err.Error(), 240)
				err = errors.Join(err, e.change(ctx, &rec, func(r *core.EnforcementRecord) { r.Error = why }))
			}
			out.Err = errors.Join(out.Err, err)
		}
		if a.Block && rec.Open() || !a.Block && rec.Status == core.EnforcementRejected {
			out.Done = append(out.Done, rec)
		} else {
			out.Left = append(out.Left, rec)
		}
	}
	if a.Block && len(out.Done) > 0 {
		n := NoticeOf(core.NoticeExecuted, out.Done...)
		n.Attack, n.Auto, n.ExpiresAt = a.ID, false, &a.Until
		e.send(ctx, n)
	}
	return out
}

// quiet marks the actions that settle tells about all at once.
type quiet struct{}

// blockWaiting takes the action of a waiting request as KYUU's own.
func (e *Enforcer) blockWaiting(ctx context.Context, rec core.EnforcementRecord) (core.EnforcementRecord, error) {
	c, err := DecodeCandidate(rec)
	if err != nil {
		return rec, err
	}
	c.Deed, c.Began = rec.Deed, rec.Began
	e.mu.Lock()
	if c.Kind == ActionBlockSources { // it can have grown since
		if now, gerr := e.cfg.Store.GetEnforcementRecord(ctx, rec.ID); gerr == nil && now.Status == core.EnforcementPending {
			if grown, derr := DecodeCandidate(now); derr == nil {
				rec, c = now, grown
			}
		}
	}
	st, err := e.propose(ctx, ModeAuto, c, wish{ttl: min(rec.RuleTTL, e.cfg.MaxTTL), actor: rec.Actor, waiting: &rec})
	e.mu.Unlock()
	if st == nil {
		if now, gerr := e.cfg.Store.GetEnforcementRecord(ctx, rec.ID); gerr == nil {
			rec = now
		}
		return rec, err
	}
	out, err := e.carryOutStep(ctx, st, err)
	return out.Record, err
}

// blockWithWAF approves a rule for the person who answered the attack. It stays one of KYUU's own: nobody looked at its
// address, so KYUU takes it back when that turns out to be the owner's.
func (e *Enforcer) blockWithWAF(ctx context.Context, rec core.EnforcementRecord, a core.AttackAnswer) (core.EnforcementRecord, error) {
	owners, err := e.Owners(ctx)
	if err != nil {
		return rec, err
	}
	if o := ownerIn(owners, blockedSources(rec)...); o != nil {
		return rec, e.change(ctx, &rec, func(r *core.EnforcementRecord) { r.Verdict, r.Reason, r.Owner = string(VerdictAsk), askAbout(o), o })
	}
	proposer := rec.Actor
	rec, err = e.approveWAF(context.WithValue(ctx, quiet{}, true), rec, a.Actor, a.Channel)
	if rec.Open() {
		err = errors.Join(err, e.change(ctx, &rec, func(r *core.EnforcementRecord) { r.Actor, r.Auto = proposer, true }))
	}
	return rec, err
}

// forgetAnswers ends the answers that let KYUU block an attack.
func (e *Enforcer) forgetAnswers(ctx context.Context) error {
	answers, err := e.Answers(ctx)
	for _, a := range answers {
		if a.Block {
			err = errors.Join(err, e.cfg.Store.SetEnforcementState(ctx, core.AttackStatePrefix+a.ID, ""))
		}
	}
	return err
}
