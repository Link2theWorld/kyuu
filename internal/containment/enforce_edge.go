package containment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// A block at Cloudflare keeps an address out of every website there, so KYUU blocks an address there once: a plan has few
// rules, and a list takes an address only once. The next action against the same address goes without, and says by whose
// block at Cloudflare it goes (EdgeBy). When that one has run out, this one gets its own for the time that it has left.
// When a person undoes any of them, the address is let go of there by every action, and those on other servers go on
// without it.

// atEdge returns an open action other than rec that keeps the source of c out at Cloudflare. first leaves out those that
// came after rec and have not brought anything about there yet: of two that begin together, one goes first.
func atEdge(open []core.EnforcementRecord, rec core.EnforcementRecord, c Candidate, first bool) *core.EnforcementRecord {
	source, ok := c.SourcePrefix()
	if !ok {
		return nil
	}
	for i, r := range open {
		if r.ID == rec.ID || r.Kind != string(ActionBlockSource) || !slices.Contains(r.Channels, LegEdge) ||
			r.Undo != nil && slices.Contains(r.Undo.Gone, LegEdge) { // it only waits for its server
			continue
		}
		other, err := DecodeCandidate(r)
		at, known := other.SourcePrefix()
		if err != nil || !known || at.Bits() > source.Bits() || !at.Overlaps(source) ||
			edgeAction(other) != cloudflare.WAFActionBlock && edgeAction(other) != edgeAction(c) {
			continue
		}
		later := r.CreatedAt.After(rec.CreatedAt) || r.CreatedAt.Equal(rec.CreatedAt) && r.ID > rec.ID
		if !first || !later || r.Receipts[LegEdge+".driver"] != "" {
			return &open[i]
		}
	}
	return nil
}

// heldAtEdge says that an action needs no block of its own at Cloudflare. by is the action whose block it goes by, if it
// does by any.
type heldAtEdge struct{ by string }

func heldBy(by *core.EnforcementRecord) heldAtEdge {
	if by == nil {
		return heldAtEdge{}
	}
	return heldAtEdge{by.ID}
}

func (heldAtEdge) Error() string { return "the source is kept out at Cloudflare already" }

func (h heldAtEdge) keep(r *core.EnforcementRecord) {
	if r.Channels = withoutEdge(r.Channels); !r.EdgeEnds {
		r.EdgeBy = h.by
	}
	r.EdgeEnds = false
}

func edgeAction(c Candidate) cloudflare.WAFAction {
	if c.Block.EdgeAction == "" {
		return cloudflare.WAFActionBlock
	}
	return c.Block.EdgeAction
}

func withoutEdge(channels []string) []string {
	return slices.DeleteFunc(slices.Clone(channels), func(leg string) bool { return leg == LegEdge })
}

// throughEdge reports whether an action keeps its source out at Cloudflare, by a block of its own or by that of another.
func throughEdge(rec core.EnforcementRecord) bool {
	return slices.Contains(rec.Channels, LegEdge) || rec.EdgeBy != ""
}

// letGoAtEdge marks the other actions that keep a client out at Cloudflare. Those that do nothing else end with undo, and
// those on a server go on there. It returns the ones that Cloudflare has to be asked about.
func (e *Enforcer) letGoAtEdge(ctx context.Context, rec core.EnforcementRecord, source netip.Prefix, undo core.EnforcementUndo) ([]core.EnforcementRecord, error) {
	open, err := e.openActions(ctx)
	errs := []error{err}
	var others []core.EnforcementRecord
	for _, r := range open {
		p, err := core.ParseAddrOrPrefix(r.Subject)
		if r.ID == rec.ID || r.Kind != rec.Kind || r.Undo != nil || !throughEdge(r) ||
			err != nil || !core.OneClient(p) || !p.Overlaps(source) {
			continue
		}
		if r.EdgeEnds { // since an earlier undo
			others = append(others, r)
			continue
		}
		still, err := e.changeOpen(ctx, &r, func(r *core.EnforcementRecord) {
			switch {
			case r.Undo != nil:
			case len(withoutEdge(r.Channels)) == 0:
				r.Undo = &undo
			default:
				r.EdgeBy, r.EdgeEnds = "", slices.Contains(r.Channels, LegEdge)
			}
		})
		if errs = append(errs, err); err != nil || !still || r.Undo == nil && !r.EdgeEnds {
			continue
		}
		_ = e.ledger(LedgerEnforcementDispatched, undo.Actor, r, map[string]string{"op": "rollback", "why": undo.Why, "channels": LegEdge})
		others = append(others, r)
	}
	return others, errors.Join(errs...)
}

// finishAtEdge carries out what letGoAtEdge has marked. What does not work now, kyuu serve tries again every minute.
func (e *Enforcer) finishAtEdge(ctx context.Context, others []core.EnforcementRecord) {
	for _, r := range others {
		var err error
		if r.Undo != nil {
			err = e.end(ctx, &r, *r.Undo, nil)
		} else if !e.underWay(r) {
			err = e.leaveEdge(ctx, &r)
			_ = e.edgeTrouble(r, "rollback", err)
		}
		if err != nil {
			return // the person waits, and Cloudflare will not answer for the next one either
		}
	}
}

// leaveEdge takes the block of an action at Cloudflare away. The action goes on elsewhere.
func (e *Enforcer) leaveEdge(ctx context.Context, rec *core.EnforcementRecord) error {
	if slices.Contains(rec.Channels, LegEdge) {
		if err := e.undoLeg(ctx, LegEdge, *rec); err != nil {
			return err
		}
	}
	open, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		r.Channels, r.EdgeBy, r.EdgeEnds = withoutEdge(r.Channels), "", false
		maps.DeleteFunc(r.Receipts, func(k, _ string) bool { return strings.HasPrefix(k, LegEdge+".") })
	})
	if !open || err != nil {
		return err
	}
	return e.ledger(LedgerEnforcementReleased, e.cfg.Actor, *rec, map[string]string{"channels": LegEdge})
}

// joinEdge gives an action a block of its own at Cloudflare once no other keeps its source out there.
func (e *Enforcer) joinEdge(ctx context.Context, rec *core.EnforcementRecord, open []core.EnforcementRecord) error {
	c, err := DecodeCandidate(*rec)
	if err != nil {
		return err
	}
	waits := func(r *core.EnforcementRecord) bool { return r.Undo == nil && r.EdgeBy != "" && !r.EdgeEnds }
	half := slices.Contains(rec.Channels, LegEdge)
	if half { // KYUU stopped on the way, or Cloudflare gave no answer
		if e.now().Sub(rec.UpdatedAt).Abs() < crashedAfter {
			return nil
		}
		if err := e.undoLeg(ctx, LegEdge, *rec); err != nil {
			return err
		}
		still, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) { r.Channels = withoutEdge(r.Channels) })
		if !still || err != nil || !waits(rec) {
			return err
		}
	}
	if by := atEdge(open, *rec, c, false); by != nil {
		if by.ID != rec.EdgeBy {
			_, err = e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
				if waits(r) {
					r.EdgeBy = by.ID
				}
			})
		}
		return err
	}
	// without goes on with no block at Cloudflare. An action that has nothing else is over: it must not say that it blocks.
	without := func(undo core.EnforcementUndo) error {
		if len(rec.Channels) == 0 {
			return e.end(ctx, rec, undo, nil)
		}
		_, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) { r.EdgeBy = "" })
		return err
	}
	vanished := e.expiry()
	vanished.Why, vanished.Error = "vanished", "the block at Cloudflare that it went by is gone, and KYUU puts none back"
	mode, err := e.EffectiveMode(ctx)
	if err != nil || rec.OnTrial() {
		return err
	}
	if !adds(mode) || !e.edgeEnabled() {
		if len(rec.Channels) > 0 {
			return nil // until that changes
		}
		return without(vanished)
	}
	if at, ok := e.edgeFailed.Load(rec.ID); ok && !half && e.now().Sub(at.(time.Time)).Abs() < failedRetryAfter {
		return nil
	}
	was, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{ID: rec.EdgeBy})
	if err != nil {
		return err
	}
	owners, err := e.Owners(ctx)
	if err != nil {
		return err
	}
	if len(was) > 0 && was[0].Undo != nil {
		was[0].Ended = was[0].Undo.Why
	}
	if len(was) > 0 && was[0].Wrong() || e.Classify(c).Verdict == VerdictDeny || e.hitsOwner(*rec, owners) != nil {
		return without(vanished) // the block there was wrong, or this address is not to be blocked any more
	}

	// As for every action, the ledger comes first, then the record, and then the request.
	if err := e.ledger(LedgerEnforcementDispatched, e.cfg.Actor, *rec, map[string]string{"op": "apply", "channels": LegEdge}); err != nil {
		return err
	}
	ours := false
	still, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		if ours = waits(r) && !slices.Contains(r.Channels, LegEdge); ours {
			r.Channels = append(slices.Clone(r.Channels), LegEdge)
		}
	})
	if !still || !ours || err != nil {
		return err
	}
	meta, err := e.applyLeg(ctx, LegEdge, *rec, c)
	held, refused := heldAtEdge{}, errors.As(err, new(refusal))
	already := errors.As(err, &held)
	still, serr := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		switch {
		case already:
			held.keep(r)
		case refused:
			r.Channels = withoutEdge(r.Channels)
		case err == nil:
			if r.Receipts == nil {
				r.Receipts = make(map[string]string)
			}
			maps.Copy(r.Receipts, meta)
			r.EdgeBy = ""
		}
	})
	switch {
	case already:
		return serr
	case refused && len(rec.Channels) == 0 && rec.Undo == nil:
		undo := e.halfWay()
		undo.Error = core.SanitizeUntrustedText(err.Error(), 240)
		return errors.Join(err, serr, without(undo))
	case !refused && (!still || rec.Undo != nil): // its end can have come before the block
		return errors.Join(err, serr, e.takeBack(ctx, rec, meta, []string{LegEdge}))
	case err != nil:
		return errors.Join(err, serr)
	}
	return errors.Join(serr, e.ledger(LedgerEnforcementExecuted, e.cfg.Actor, *rec, map[string]string{"channels": LegEdge}))
}

// settleEdge goes on with what is not finished at Cloudflare about actions that go on. Where the time of one is over and its
// server does not answer, the block at Cloudflare ends without the server.
func (e *Enforcer) settleEdge(ctx context.Context) (errs []string) {
	open, err := e.openActions(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, checkLimit)
	defer cancel()
	for i := range open {
		rec, op := &open[i], "apply"
		if ctx.Err() != nil {
			break
		}
		over := ended(*rec, e.now())
		leaves := rec.EdgeEnds || over && slices.Contains(rec.Channels, LegEdge) && len(rec.Channels) > 1
		if rec.Undo != nil || e.underWay(*rec) || !leaves && (over || rec.EdgeBy == "") {
			continue
		}
		if leaves {
			op, err = "rollback", e.leaveEdge(ctx, rec)
		} else {
			err = e.joinEdge(ctx, rec, open)
		}
		if err = e.edgeTrouble(*rec, op, err); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

// edgeTrouble notes that something about an action did not work at Cloudflare, and returns what is to be told. The same
// trouble is told once an hour.
func (e *Enforcer) edgeTrouble(rec core.EnforcementRecord, op string, err error) error {
	if err == nil {
		if op == "rollback" || rec.EdgeBy == "" {
			e.edgeFailed.Delete(rec.ID)
		}
		return nil
	}
	if at, ok := e.edgeFailed.Load(rec.ID); ok && e.now().Sub(at.(time.Time)).Abs() < failedRetryAfter {
		return nil
	}
	e.edgeFailed.Store(rec.ID, e.now())
	why := core.SanitizeUntrustedText(err.Error(), 240)
	return errors.Join(fmt.Errorf("containment: %s at Cloudflare: %w", rec.ID, err),
		e.ledger(LedgerEnforcementFailed, e.cfg.Actor, rec, map[string]string{"op": op, "channels": LegEdge, "error": why}))
}
