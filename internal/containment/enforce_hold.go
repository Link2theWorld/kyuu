package containment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Where KYUU asks first, an attacker goes on until a person answers. With a hold KYUU blocks at once what it would block by
// itself in the automatic mode, for a short time and only once for a request, and asks meanwhile. The hold is an action of
// its own, so that everything that protects the owner from an automatic block goes for it too: the trial, the addresses of
// the owner, and the check of the server. A person switches it on. The cost is that a visitor whom KYUU takes for an
// attacker stays outside until the hold ends or somebody refuses the request.

const (
	// EnforcementStateHold is the runtime state key of SetHold, "on" or "off".
	EnforcementStateHold = "hold"

	LedgerEnforcementHoldChanged = "enforcement.hold_changed"

	holdKey      = "hold|" // and the key of the request
	endedAnswer  = "answered"
	maxHeldAtOne = 5 // the sources of one website rule
)

// HoldChoice reports whether a person can switch holds on while KYUU runs: where the configuration has them, or allows more.
func (e *Enforcer) HoldChoice() bool { return e.cfg.Hold > 0 || e.cfg.HoldChoice }

// Hold returns how long KYUU blocks an attacker while it asks. Zero means that it only asks.
func (e *Enforcer) Hold(ctx context.Context) (time.Duration, error) {
	return StoredHold(ctx, e.cfg.Store, e.cfg.Hold, e.cfg.HoldChoice)
}

// StoredHold returns the hold that a person chose, or else the one of the configuration. choice says whether a person may
// switch it on.
func StoredHold(ctx context.Context, st modeStore, hold time.Duration, choice bool) (time.Duration, error) {
	v, err := st.EnforcementState(ctx, EnforcementStateHold)
	switch {
	case err != nil || v == "off":
		return 0, err
	case hold > 0:
		return hold, nil
	case v == "on" && choice:
		return core.DefaultEnforcementHold, nil
	}
	return 0, nil
}

// SetHold switches holds on or off. Those in effect go on until they end.
func (e *Enforcer) SetHold(ctx context.Context, on bool, actor string) error {
	if on && !e.HoldChoice() {
		return fmt.Errorf("%w: enforcement.mode %q does not allow a block before the answer; set enforcement.hold", ErrEnforcementInvalid, e.cfg.Limit)
	}
	v := "off"
	if on {
		v = "on"
	}
	if err := e.cfg.Store.SetEnforcementState(ctx, EnforcementStateHold, v); err != nil {
		return err
	}
	_, err := writeLedger(e.cfg.Ledger, LedgerEnforcementHoldChanged, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "enforcement", map[string]string{"to": v})
	return err
}

// holds returns how long the source of a request is blocked while a person decides, or zero. Only what KYUU is sure of
// counts: one client that attacks, and nothing that speaks for asking first.
func (e *Enforcer) holds(ctx context.Context, req core.EnforcementRecord, c Candidate) (time.Duration, error) {
	at, ok := c.SourcePrefix()
	if req.Status != core.EnforcementPending || c.Kind != ActionBlockSource || !ok || !core.OneClient(at) || req.Deed == core.DeedFlood || req.Owner != nil {
		return 0, nil
	}
	life, err := e.Hold(ctx)
	if err != nil || life <= 0 {
		return 0, err
	}
	if a, err := e.Answer(ctx, req.Attack()); err != nil || a != nil && !a.Block {
		return 0, err // a person said no to all that do this
	}
	earlier, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: holdKey + c.Key})
	if err != nil || slices.ContainsFunc(earlier, func(r core.EnforcementRecord) bool { return r.Hold == req.ID }) {
		return 0, err
	}
	return life, nil
}

// hold blocks the source of a request for a while. The request then says until when.
func (e *Enforcer) hold(ctx context.Context, req *core.EnforcementRecord, c Candidate, life time.Duration) error {
	now, legs := e.now(), e.legs(c)
	if len(legs) == 0 {
		return nil
	}
	rec, err := e.newRecord(c, e.Classify(c), now)
	if err != nil {
		return err
	}
	rec.Key, rec.Hold, rec.Auto, rec.Actor, rec.Channels = holdKey+c.Key, req.ID, true, e.cfg.Actor, legs
	rec.Joint = req.Joint
	rec.Status, rec.ExpiresAt, rec.RuleTTL, rec.Trial = core.EnforcementApplying, timePtr(now.Add(life)), life, &core.EnforcementTrial{}
	if err := e.ledger(LedgerEnforcementDispatched, rec.Actor, rec, map[string]string{"op": "apply", "channels": strings.Join(legs, ","), "hold": req.ID}); err != nil {
		return err
	}
	if err := e.cfg.Store.PutEnforcementRecord(ctx, rec); err != nil {
		return err
	}
	_, err = e.carryOut(ctx, &rec, c)
	latest, gerr := e.cfg.Store.GetEnforcementRecord(context.WithoutCancel(ctx), req.ID)
	if gerr != nil {
		return errors.Join(err, gerr)
	}
	if *req = latest; req.Status != core.EnforcementPending {
		return errors.Join(err, e.endHolds(ctx, req.ID)) // a person answered meanwhile
	}
	switch worse := rec.Trial != nil && rec.Trial.Result == core.TrialWorse; {
	case worse:
		return errors.Join(err, e.change(ctx, req, func(r *core.EnforcementRecord) {
			r.Verdict, r.Reason, r.Rule, r.Trial = string(VerdictAsk), string(core.AskWorseBefore), "", rec.Trial
		}))
	case rec.Status == core.EnforcementActive:
		return errors.Join(err, e.change(ctx, req, func(r *core.EnforcementRecord) { r.HeldUntil = rec.ExpiresAt }))
	}
	owners, oerr := e.Owners(ctx)
	if o := ownerIn(owners, c.Block.Source); o != nil {
		// The look at the server has found out whose address it is.
		oerr = errors.Join(oerr, e.change(ctx, req, func(r *core.EnforcementRecord) {
			r.Verdict, r.Reason, r.Rule, r.Owner = string(VerdictAsk), askAbout(o), "", o
		}))
	}
	return errors.Join(err, oerr)
}

// holdThenAsk is what is left to do for a request with a hold: one message, which says what KYUU has done already.
func (e *Enforcer) holdThenAsk(ctx context.Context, out *EnforcementOutcome, c Candidate, life time.Duration, tell bool) (string, error) {
	err := e.hold(ctx, &out.Record, c, life)
	if tell && out.Record.Status == core.EnforcementPending {
		e.notify(ctx, out.Record, core.NoticePending)
	}
	return EventQueued, err
}

// unsent is the outcome of a step that was not carried out because its server gives no answer.
func (e *Enforcer) unsent(ctx context.Context, out EnforcementOutcome) string {
	switch out.Record.Status {
	case core.EnforcementApplying:
		return EventUnconfirmed // the next check of the server sends it
	case core.EnforcementPending:
		e.notify(ctx, out.Record, core.NoticePending)
		return EventQueued
	}
	return out.Event
}

// endHolds ends the holds of a request that was answered. What cannot be undone now ends by itself soon.
func (e *Enforcer) endHolds(ctx context.Context, request string) error {
	recs, err := e.openActions(ctx)
	errs := []error{err}
	for _, rec := range recs {
		if rec.Hold == request {
			errs = append(errs, e.end(ctx, &rec, e.answered(), nil))
		}
	}
	return errors.Join(errs...)
}

func (e *Enforcer) answered() core.EnforcementUndo {
	return core.EnforcementUndo{Status: core.EnforcementExpired, Actor: e.cfg.Actor, Why: endedAnswer}
}

// holdSources blocks the clients that a website rule at Cloudflare is about while it waits for a person. The website is
// behind Cloudflare, so only a block there reaches them.
func (e *Enforcer) holdSources(ctx context.Context, req *core.EnforcementRecord, spec cloudflare.WAFRuleSpec) error {
	sources, leg := wafSources(spec), LegEdge
	if spec.RateLimit != nil || len(sources) == 0 || len(sources) > maxHeldAtOne {
		return nil
	}
	switch {
	case spec.Action == cloudflare.WAFActionDecoy:
		leg = LegHost
	case spec.Backend != cloudflare.WAFBackendCloudflare || !e.edgeEnabled() || spec.Action != cloudflare.WAFActionBlock && spec.Action != cloudflare.WAFActionManagedChallenge:
		return nil
	}
	var errs []error
	for _, source := range sources {
		c := Candidate{
			Key: candidateKey(ActionBlockSource, "", source), Kind: ActionBlockSource, Severity: req.Severity, Summary: req.Summary, Deed: req.Deed,
			Confirmed: true, // or the rule would have a reason to ask
			Source:    req.Source, SourceRef: req.SourceRef, Block: &SourceBlockSpec{Source: source, Edge: true, EdgeAction: spec.Action},
		}
		if leg == LegHost {
			c.TargetID, c.Key = spec.TargetID, candidateKey(ActionBlockSource, spec.TargetID, source)
			c.Block = &SourceBlockSpec{TargetID: spec.TargetID, Source: source}
		}
		if e.Classify(c).Verdict != VerdictExecute {
			continue
		}
		about := *req
		about.Subject = source
		if why, err := e.asksFirst(ctx, &about, c, []string{leg}); err != nil || why != "" {
			errs = append(errs, err)
			continue
		}
		life, err := e.holds(ctx, *req, c)
		if err == nil && life > 0 {
			err = e.hold(ctx, req, c, life)
		}
		if errs = append(errs, err); req.Status != core.EnforcementPending {
			break
		}
	}
	return errors.Join(errs...)
}

// HoldText says how long a hold is, such as "15m".
func HoldText(d time.Duration) string {
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return strconv.Itoa(int(d/time.Minute)) + "m"
}
