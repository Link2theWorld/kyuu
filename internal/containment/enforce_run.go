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
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// An action is stored before it is sent and closed only after every channel has confirmed that nothing is left. An
// answer that got lost, or a KYUU that died half way, so leaves an open record, and enforce_check.go finds out from the
// server what became of it.

// receiptAskedBackend is the firewall that a person asked for. Without it the server chooses.
const receiptAskedBackend = "host.asked_backend"

// askLimit bounds one request to a server.
const askLimit = 30 * time.Second

var (
	// errRecordChanged means that `kyuu serve`, a command or another part of this process stored the record meanwhile.
	errRecordChanged = errors.New("containment: the action changed meanwhile")
	// errNoAnswer marks a request to a server of which nobody knows what became.
	errNoAnswer = errors.New("no answer")
)

// refusal is the error of a request that changed nothing. After any other error something can be in effect.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

// ended reports whether the lifetime of the action is over.
func ended(rec core.EnforcementRecord, now time.Time) bool {
	return rec.ExpiresAt != nil && !now.Before(*rec.ExpiresAt)
}

// adds reports whether KYUU puts anything into effect in this mode.
func adds(mode Mode) bool { return mode == ModeAuto || mode == ModeApproveOnly }

// change stores what edit makes of rec, unless the stored record is no longer rec.
func (e *Enforcer) change(ctx context.Context, rec *core.EnforcementRecord, edit func(*core.EnforcementRecord)) error {
	next := *rec
	next.Receipts = maps.Clone(rec.Receipts)
	edit(&next)
	if next.UpdatedAt = e.now(); !next.UpdatedAt.After(rec.UpdatedAt) {
		next.UpdatedAt = rec.UpdatedAt.Add(time.Nanosecond) // the store tells versions apart by this time
	}
	ok, err := swapRecord(context.WithoutCancel(ctx), e.cfg.Store, next, *rec)
	if err == nil && !ok {
		err = fmt.Errorf("%w: %s", errRecordChanged, rec.ID)
	}
	if err == nil {
		*rec = next
	}
	return err
}

// changeOpen is change for an open action that others change too: it goes on from what they stored. It reports false
// when one of them closed the action.
func (e *Enforcer) changeOpen(ctx context.Context, rec *core.EnforcementRecord, edit func(*core.EnforcementRecord)) (bool, error) {
	var err error
	for range 5 {
		if err = e.change(ctx, rec, edit); !errors.Is(err, errRecordChanged) {
			return true, err
		}
		now, gerr := e.cfg.Store.GetEnforcementRecord(context.WithoutCancel(ctx), rec.ID)
		if gerr != nil {
			return true, gerr
		}
		if *rec = now; !now.Open() {
			return false, nil
		}
	}
	return true, err
}

// ask sends one request to a server.
func (e *Enforcer) ask(ctx context.Context, server string, req EnforceRequest) (EnforceReceipt, error) {
	if e.cfg.Host == nil || !e.cfg.Host.Available(server) {
		return EnforceReceipt{}, refusal{fmt.Errorf("%w: %s", ErrEnforcementNoChannel, server)}
	}
	ctx, cancel := context.WithTimeout(ctx, askLimit)
	defer cancel()
	rc, err := e.cfg.Host.Enforce(ctx, server, req)
	if err == nil {
		err = rc.failure(server, req.Op)
	}
	switch {
	case err == nil || rc.Error == "rules_left" || rc.Error == "read_failed":
		return rc, err
	case rc.Status == "" && !errors.Is(err, ErrEnforcementInvalid):
		return rc, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	return rc, refusal{err}
}

// hostRequest is the request that puts c into effect on its server.
func (e *Enforcer) hostRequest(rec core.EnforcementRecord, c Candidate, op EnforceOp) EnforceRequest {
	req := EnforceRequest{Op: op, ID: rec.ID, Kind: c.Kind, Backend: rec.Receipts[receiptAskedBackend], Life: rec.RuleTTL}
	if rec.OnTrial() {
		req.Life = trialLife
	}
	if ends := serverExpiry(rec); ends != nil {
		req.Expires = *ends
	}
	switch c.Kind {
	case ActionRestrictServicePort:
		req.Proto = c.Port.Proto
		req.Port = c.Port.Port
		req.Allow = mergeUniqueCIDRs(e.cfg.AllowCIDRs, c.Port.AllowCIDRs)
	case ActionRateLimitPort:
		req.Proto = c.RateLimit.Proto
		req.Port = c.RateLimit.Port
		req.RatePerSec = c.RateLimit.RatePerSec
		req.Burst = c.RateLimit.Burst
		req.Allow = mergeUniqueCIDRs(e.cfg.AllowCIDRs, c.RateLimit.AllowCIDRs)
	case ActionBlockOOBEgress:
		req.Domains = append([]string(nil), c.Egress.Domains...)
		req.Suffixes = append([]string(nil), c.Egress.Suffixes...)
		req.Except = append([]string(nil), c.Egress.Except...)
	case ActionBlockSource:
		req.Src = c.Block.Source
	case ActionBlockSources:
		req.Sources = c.List.blocks(req.Expires, e.now())
		req.Allow = mergeUniqueCIDRs(e.cfg.AllowCIDRs, nil)
		for _, p := range append(slices.Clone(e.cfg.Classifier.Guard.ProtectedCIDRs), core.CloudflareNetworks...) {
			req.Allow = append(req.Allow, p.String())
		}
		for _, a := range e.cfg.Classifier.TargetAddrs {
			req.Allow = append(req.Allow, a.Unmap().String())
		}
		req.Allow = sortedUnique(req.Allow)
	}
	return req
}

// applyHost puts the rules of an action on its server, or replaces those that are there.
func (e *Enforcer) applyHost(ctx context.Context, rec core.EnforcementRecord, c Candidate, op EnforceOp) (map[string]string, error) {
	return e.sendHost(ctx, rec, e.hostRequest(rec, c, op))
}

func (e *Enforcer) sendHost(ctx context.Context, rec core.EnforcementRecord, req EnforceRequest) (map[string]string, error) {
	owners, err := e.Owners(ctx)
	if err != nil {
		return nil, refusal{err}
	}
	spared := spare(&req, owners)
	if req.Op == EnforceChange {
		spared = sortedUnique(append(spared, strings.Split(rec.Receipts[receiptOwners], ",")...))
	}
	rc, err := e.ask(ctx, rec.TargetID, req)
	if err != nil {
		return nil, err
	}
	meta := map[string]string{
		"host.channel": e.cfg.Host.Name(), "host.backend": rc.Backend, "host.rules": strconv.Itoa(rc.Rules),
		"host.families": rc.Families, "host.not_covered": rc.NotCovered, receiptOwners: strings.Join(spared, ","),
	}
	if req.Kind == ActionBlockSources {
		meta[receiptSkipped] = skippedNow(rec, req, rc)
	}
	return meta, nil
}

func (e *Enforcer) applyLeg(ctx context.Context, leg string, rec core.EnforcementRecord, c Candidate) (map[string]string, error) {
	switch leg {
	case LegHost:
		return e.applyHost(ctx, rec, c, EnforceApply)
	case LegEdge:
		open, err := e.openActions(ctx)
		if err != nil {
			return nil, refusal{err}
		}
		if by := atEdge(open, rec, c, true); by != nil || rec.EdgeEnds {
			return nil, heldBy(by)
		}
		action := c.Block.EdgeAction
		if action == "" {
			action = cloudflare.WAFActionBlock
		}
		r, err := e.cfg.Edge.MitigateIP(ctx, BlockIPSpec{
			IP: c.Block.Source, TTL: rec.ExpiresAt.Sub(e.now()), UseCloudflareEdge: true,
			CloudflareAction: action, Reason: "kyuu enforcement " + rec.ID, RequestID: rec.ID,
		})
		if err == nil && r.Metadata["status"] == "queued_for_approval" {
			err = errors.New("edge rule was queued, not applied")
		}
		if errors.Is(err, cloudflare.ErrSourceListed) && len(rec.Channels) > 1 {
			return nil, heldBy(atEdge(open, rec, c, false)) // nil: a person has put it there
		}
		if err != nil {
			if !errors.As(err, new(*cloudflare.WAFWriteError)) {
				err = refusal{err}
			}
			return nil, err
		}
		return receiptsOf(LegEdge, r), nil
	case LegAIApp:
		var r DriverReceipt
		var err error
		if c.ChatItem != nil {
			r, err = e.cfg.AIApps.DisableChatUIItem(ctx, *c.ChatItem)
		} else {
			r, err = e.cfg.AIApps.BlockGatewayKey(ctx, *c.GatewayKey)
		}
		if err != nil {
			return nil, refusal{err} // the driver has undone what it had begun
		}
		return receiptsOf(LegAIApp, r), nil
	default:
		return nil, refusal{fmt.Errorf("unknown leg %q", leg)}
	}
}

func receiptsOf(leg string, r DriverReceipt) map[string]string {
	out := map[string]string{leg + ".driver": r.Driver, leg + ".target": r.Target}
	for k, v := range r.Metadata {
		out[leg+"."+k] = v
	}
	return out
}

func legReceipt(receipts map[string]string, leg string) DriverReceipt {
	r := DriverReceipt{Metadata: make(map[string]string)}
	prefix := leg + "."
	for k, v := range receipts {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		switch k {
		case prefix + "driver":
			r.Driver = v
		case prefix + "target":
			r.Target = v
		default:
			r.Metadata[strings.TrimPrefix(k, prefix)] = v
		}
	}
	return r
}

// undoLeg returns nil only when the channel has confirmed that nothing of the action is left on it.
func (e *Enforcer) undoLeg(ctx context.Context, leg string, rec core.EnforcementRecord) error {
	if leg == LegHost {
		req := EnforceRequest{Op: EnforceRollback, ID: rec.ID}
		if b := rec.Receipts["host.backend"]; b == "iptables" || b == "nftables" || b == "pf" {
			req.Backend = b // the script of an earlier KYUU looks only there
		}
		_, err := e.ask(ctx, rec.TargetID, req)
		return err
	}
	c, err := DecodeCandidate(rec)
	if err != nil {
		return err
	}
	r := legReceipt(rec.Receipts, leg)
	switch {
	case leg == LegEdge && e.cfg.Edge != nil:
		return e.cfg.Edge.RevokeIP(ctx, BlockIPSpec{IP: c.Block.Source, UseCloudflareEdge: true, RequestID: rec.ID}, r)
	case leg == LegAIApp && e.cfg.AIApps != nil && c.ChatItem != nil:
		return e.cfg.AIApps.RestoreChatUIItem(ctx, *c.ChatItem, r)
	case leg == LegAIApp && e.cfg.AIApps != nil:
		return e.cfg.AIApps.UnblockGatewayKey(ctx, *c.GatewayKey, r)
	}
	return fmt.Errorf("%w: %s", ErrEnforcementNoChannel, leg)
}

// carryOut sends an action whose record is stored as applying to its channels. An action on trial gets its full life when
// the server answers as before.
func (e *Enforcer) carryOut(ctx context.Context, rec *core.EnforcementRecord, c Candidate) (string, error) {
	receipts := maps.Clone(rec.Receipts)
	if receipts == nil {
		receipts = make(map[string]string)
	}
	giveUp := func(cause error, gone []string) (string, error) {
		gone = slices.DeleteFunc(slices.Clone(gone), func(leg string) bool { return receipts[leg+".driver"] != "" }) // of an earlier attempt
		rec.Receipts = receipts
		err := e.end(ctx, rec, core.EnforcementUndo{
			Status: core.EnforcementFailed, Actor: rec.Actor, Why: "failed", Error: core.SanitizeUntrustedText(cause.Error(), 240),
			QuietUntil: timePtr(e.now().Add(failedRetryAfter)), Gone: gone,
		}, nil)
		return EventFailed, errors.Join(cause, err)
	}
	mode, err := e.EffectiveMode(ctx)
	if err == nil && !adds(mode) {
		err = ErrEnforcementPaused // the stop came after the decision, and it looks at the records only once
	}
	if err != nil {
		return giveUp(err, rec.Channels)
	}
	var unsure error // the server gave no answer: the next check finds out
	trial, work := rec.OnTrial(), ctx
	if trial {
		limited, cancel := context.WithTimeout(ctx, trialLimit)
		defer cancel()
		work = limited
		unsure = e.beginTrial(work, rec, c)
		switch {
		case errors.Is(unsure, errRecordChanged):
			if now, err := e.cfg.Store.GetEnforcementRecord(context.WithoutCancel(ctx), rec.ID); err == nil {
				*rec = now
			}
			if rec.Open() && rec.Undo == nil {
				return "", nil // another part of KYUU carries it out
			}
			return EventFailed, unsure
		case errors.As(unsure, new(refusal)):
			return giveUp(unsure, rec.Channels)
		case unsure == nil && rec.Status == core.EnforcementPending:
			e.notify(ctx, *rec, core.NoticePending)
			return EventQueued, e.ledger(LedgerEnforcementQueued, rec.Actor, *rec, map[string]string{"channels": strings.Join(rec.Channels, ",")})
		}
	}
	if !trial || unsure == nil {
		legs := rec.Channels
		for i, leg := range legs {
			if receipts[leg+".driver"] != "" {
				continue // done before a trial that begins again
			}
			if i > 0 {
				// The computer can have slept since the last request, and somebody ended the action: they found no rule here.
				if ours, err := e.keep(ctx, rec, receipts, func(*core.EnforcementRecord) {}); !ours {
					return EventFailed, err
				} else if err != nil {
					return EventUnconfirmed, err
				}
			}
			meta, err := e.applyLeg(work, leg, *rec, c)
			if held := (heldAtEdge{}); errors.As(err, &held) {
				if ours, err := e.keep(ctx, rec, receipts, held.keep); !ours {
					return EventFailed, err
				} else if err != nil {
					return EventUnconfirmed, err
				}
				continue
			}
			if err == nil {
				if leg != LegHost || !trial {
					maps.Copy(receipts, meta)
				}
				continue
			}
			refused := errors.As(err, new(refusal)) || errors.Is(err, ErrNoSources)
			err = fmt.Errorf("%s: %w", leg, err)
			if leg == LegHost && !refused {
				unsure = err
				continue
			}
			gone := legs[i+1:]
			if refused {
				gone = legs[i:]
			}
			return giveUp(err, gone)
		}
		if trial {
			var event string
			if event, unsure, err = e.endTrial(ctx, work, rec, c, receipts); event != "" {
				return event, err
			}
		}
	}
	ours, err := e.keep(ctx, rec, receipts, func(r *core.EnforcementRecord) {
		if r.Status, r.Error = core.EnforcementActive, ""; unsure != nil {
			r.Status, r.Error = core.EnforcementApplying, core.SanitizeUntrustedText(unsure.Error(), 240)
		}
	})
	switch {
	case !ours:
		return EventFailed, err
	case err != nil:
		return EventUnconfirmed, err
	case unsure != nil:
		return EventUnconfirmed, errors.Join(fmt.Errorf("containment: %w", unsure), e.ledger(LedgerEnforcementUnconfirmed, rec.Actor, *rec, nil))
	}
	err = e.ledger(LedgerEnforcementExecuted, rec.Actor, *rec, map[string]string{"channels": strings.Join(rec.Channels, ",")})
	e.notify(ctx, *rec, core.NoticeExecuted)
	return EventExecuted, err
}

// keep stores what the requests of carryOut have brought about. When somebody ended the action meanwhile it reports false.
func (e *Enforcer) keep(ctx context.Context, rec *core.EnforcementRecord, receipts map[string]string, edit func(*core.EnforcementRecord)) (ours bool, err error) {
	open, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		r.Receipts = maps.Clone(receipts)
		if ours = r.Undo == nil; ours {
			edit(r)
		}
	})
	if open && ours {
		return true, err
	}
	return false, errors.Join(fmt.Errorf("%w: %s", errRecordChanged, rec.ID), e.takeBack(ctx, rec, receipts, rec.Channels))
}

// takeBack undoes what a request brought about on some channels after somebody had ended the action: their undo may have
// come before it. When that fails the action is open again, since it is not over until every channel has confirmed that.
func (e *Enforcer) takeBack(ctx context.Context, rec *core.EnforcementRecord, receipts map[string]string, legs []string) error {
	sent := *rec
	sent.Receipts = make(map[string]string)
	maps.Copy(sent.Receipts, rec.Receipts)
	maps.Copy(sent.Receipts, receipts)
	var gone, left []string
	for _, leg := range rec.Channels {
		if !slices.Contains(legs, leg) {
			gone = append(gone, leg)
		} else if err := e.undoLeg(ctx, leg, sent); err != nil {
			left = append(left, leg+": "+err.Error())
		} else {
			gone = append(gone, leg)
		}
	}
	if len(left) == 0 {
		return nil
	}
	reopen := func(r *core.EnforcementRecord) {
		undo := core.EnforcementUndo{Status: r.Status, Actor: r.Actor, Why: r.Ended, Error: r.Error, QuietUntil: r.ExpiresAt}
		if r.Undo != nil {
			undo = *r.Undo
		}
		undo.Gone = gone
		r.Status, r.Undo, r.Receipts = core.EnforcementApplying, &undo, sent.Receipts
		r.Error = core.SanitizeUntrustedText(undo.Why+": "+strings.Join(left, "; "), 240)
	}
	open, err := e.changeOpen(ctx, rec, reopen)
	if !open {
		err = e.change(ctx, rec, reopen)
	}
	return errors.Join(fmt.Errorf("containment: %s is still in effect (%s)", rec.ID, strings.Join(left, "; ")), err,
		e.ledger(LedgerEnforcementFailed, rec.Actor, *rec, map[string]string{"op": "rollback"}))
}

// renew extends the rules on the server first. When the record cannot follow, the next check shortens the rules again.
func (e *Enforcer) renew(ctx context.Context, rec *core.EnforcementRecord, c Candidate) (string, error) {
	expires := e.now().Add(e.cfg.DefaultTTL)
	if err := e.ledger(LedgerEnforcementDispatched, e.cfg.Actor, *rec, map[string]string{"op": "renew", "expires_at": expires.Format(time.RFC3339)}); err != nil {
		return "", err
	}
	next := *rec
	next.ExpiresAt, next.RuleTTL = &expires, e.cfg.DefaultTTL
	meta := map[string]string{}
	if slices.Contains(rec.Channels, LegHost) {
		var err error
		if meta, err = e.applyHost(ctx, next, c, EnforceRenew); err != nil {
			serr := e.change(ctx, rec, func(r *core.EnforcementRecord) { r.Error = core.SanitizeUntrustedText("renew: "+err.Error(), 240) })
			return "", errors.Join(fmt.Errorf("containment: renew %s: %w", rec.ID, err), serr)
		}
	}
	if err := e.change(ctx, rec, func(r *core.EnforcementRecord) {
		if r.Receipts == nil {
			r.Receipts = make(map[string]string)
		}
		maps.Copy(r.Receipts, meta)
		if raw, err := json.Marshal(c); err == nil {
			r.Candidate = string(raw)
		}
		r.ExpiresAt, r.RuleTTL, r.RenewedAt, r.Error = &expires, next.RuleTTL, timePtr(e.now()), ""
	}); err != nil {
		return "", err
	}
	return EventRenewed, e.ledger(LedgerEnforcementRenewed, e.cfg.Actor, *rec, nil)
}

func (e *Enforcer) expiry() core.EnforcementUndo {
	return core.EnforcementUndo{Status: core.EnforcementExpired, Actor: e.cfg.Actor, Why: "expiry"}
}

// end takes an action back from every channel. The wish is stored first: what cannot be undone now stays in effect in the
// record, with the reason, and every KYUU that runs tries again. host replaces the request to the server, for a caller
// that knows what became of the rules there. Trouble with the records or the audit ledger does not stop the removal.
func (e *Enforcer) end(ctx context.Context, rec *core.EnforcementRecord, undo core.EnforcementUndo, host func() error) error {
	var trouble []error
	note := func(err error) {
		if err != nil {
			trouble = append(trouble, err)
		}
	}
	if old, seen := rec.Undo, rec.UpdatedAt; old == nil || old.Status != undo.Status || old.Why != undo.Why {
		open, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
			next := undo
			if !r.UpdatedAt.Equal(seen) {
				next.Gone, host = nil, nil // another part of KYUU has carried it out since
			}
			if r.Undo != nil {
				next.Gone = append(slices.Clone(next.Gone), r.Undo.Gone...)
			}
			r.Undo = &next
		})
		if !open {
			return nil
		}
		note(err)
		note(e.ledger(LedgerEnforcementDispatched, undo.Actor, *rec, map[string]string{"op": "rollback", "why": undo.Why}))
	}
	if rec.Undo != nil {
		undo = *rec.Undo
	}
	gone, left := slices.Clone(undo.Gone), []string(nil)
	for _, leg := range slices.Backward(rec.Channels) {
		if slices.Contains(gone, leg) {
			continue
		}
		var err error
		if leg == LegHost && host != nil {
			err = host()
		} else {
			err = e.undoLeg(ctx, leg, *rec)
		}
		if err != nil {
			left = append(left, leg+": "+err.Error())
			continue
		}
		gone = append(gone, leg)
	}
	if len(left) > 0 {
		why := core.SanitizeUntrustedText(undo.Why+": "+strings.Join(left, "; "), 240)
		if rec.Error != why || len(gone) > len(undo.Gone) {
			undo.Gone = gone
			open, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) { r.Undo, r.Error = &undo, why })
			if !open {
				return nil
			}
			note(err)
			note(e.ledger(LedgerEnforcementFailed, undo.Actor, *rec, map[string]string{"op": "rollback", "why": undo.Why}))
		}
		return errors.Join(append(trouble, fmt.Errorf("containment: %s is still in effect (%s)", rec.ID, strings.Join(left, "; ")))...)
	}
	open, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		r.Status, r.Error, r.Undo, r.Ended = undo.Status, undo.Error, nil, undo.Why
		if undo.QuietUntil != nil {
			r.ExpiresAt = undo.QuietUntil
		}
		if undo.Status == core.EnforcementRolledBack {
			r.Actor = undo.Actor
		}
	})
	note(err)
	if open {
		action := map[core.EnforcementStatus]string{
			core.EnforcementExpired: LedgerEnforcementExpired, core.EnforcementRolledBack: LedgerEnforcementRolledBack,
		}[undo.Status]
		note(e.ledger(firstNonEmpty(action, LedgerEnforcementFailed), undo.Actor, *rec, map[string]string{"why": undo.Why}))
		if undo.Why == core.EndedOwner {
			told := *rec
			told.Reason = undo.Error
			e.notify(ctx, told, core.NoticeUndone)
		}
	}
	return errors.Join(trouble...)
}
