package containment

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The first sources of an attack get a block each. The rest of a botnet goes into one action, a list on the server that
// grows while the attack goes on. A person ends all of it, or lets go of one address.

// LedgerEnforcementReleased is the entry about an address that was let go from a list.
const LedgerEnforcementReleased = "enforcement.released"

// receiptSkipped has the sources of a list that the server did not block, each with the reason.
const receiptSkipped = "host.skipped"

// ListSpec is what ActionBlockSources blocks.
type ListSpec struct {
	TargetID string `json:"target_id"`
	// Sources are IPv4 addresses and /64 networks of IPv6, with the time each is let go: seconds since 1970, or 0 for the
	// end of the action.
	Sources map[string]int64 `json:"sources"`
}

// listed returns a source as a ListSpec has it, or false when it is a wider network.
func listed(source string) (string, bool) {
	single, ok := singleSource(source)
	if !ok {
		// The script prints a /64 without its length.
		if a, err := netip.ParseAddr(source); err != nil || !a.Is6() {
			return "", false
		}
		single, ok = singleSource(source + "/64")
	}
	if ok && strings.Contains(single, ":") {
		single += "/64"
	}
	return single, ok
}

func (l ListSpec) subject() string {
	if len(l.Sources) == 1 {
		return slices.Collect(maps.Keys(l.Sources))[0]
	}
	return fmt.Sprintf("%d addresses", len(l.Sources))
}

// blocks lists the sources for the server at now, those that last longest first.
func (l ListSpec) blocks(end, now time.Time) []SourceBlock {
	out := make([]SourceBlock, 0, len(l.Sources))
	for source, until := range l.Sources {
		ends := end
		if until > 0 && until < end.Unix() {
			ends = time.Unix(until, 0).UTC()
		}
		if ends.After(now.Add(time.Second)) {
			out = append(out, SourceBlock{source, ends})
		}
	}
	slices.SortFunc(out, func(a, b SourceBlock) int {
		return cmp.Or(b.Expires.Compare(a.Expires), cmp.Compare(a.Source, b.Source))
	})
	return out
}

// covers returns whether an address or a network has one of these sources in it.
func covers(sources []SourceBlock) func(netip.Prefix) bool {
	all := make(map[netip.Prefix]bool, len(sources))
	for _, s := range sources {
		if p, err := core.ParseAddrOrPrefix(s.Source); err == nil {
			all[p] = true
		}
	}
	return func(at netip.Prefix) bool {
		if core.OneClient(at) {
			return all[core.ClientNetwork(at.Addr())]
		}
		for p := range all {
			if p.Overlaps(at) {
				return true
			}
		}
		return false
	}
}

// Attackers are sources of an attack that KYUU does not look at one by one.
type Attackers struct {
	Server    string
	Deed      core.Deed
	Sources   []netip.Prefix
	Severity  core.RiskLevel
	Summary   string
	SourceRef string
	TTL       time.Duration
	Ask       core.AskReason // that of a Candidate
}

// AttackersBlocked is what became of them.
type AttackersBlocked struct {
	Record  core.EnforcementRecord // not set when nothing was added
	Added   int
	LeftOut map[string]string // why a source is not blocked
	// Later means that the list cannot be changed at this moment.
	Later bool
}

// BlockAttackers is Enforcer.BlockAttackers in the mode of the controller.
func (c *HotDeployController) BlockAttackers(ctx context.Context, a Attackers) (AttackersBlocked, error) {
	if c.cfg.Enforcer == nil || !c.cfg.AllowFirewallHotDeploy {
		return AttackersBlocked{}, ErrEnforcementNoChannel
	}
	mode, err := c.effectiveMode(ctx, "")
	if err != nil {
		return AttackersBlocked{}, err
	}
	a.TTL = min(cmp.Or(a.TTL, c.cfg.DefaultTTL), c.cfg.MaxTTL)
	return c.cfg.Enforcer.BlockAttackers(ctx, a, mode)
}

// BlockAttackers adds sources to the list of their attack, where KYUU would block each of them by itself. Without the leave
// to do so the list waits for a person, like the other requests of the attack. The stricter of limit and the mode counts.
func (e *Enforcer) BlockAttackers(ctx context.Context, a Attackers, limit Mode) (AttackersBlocked, error) {
	out := AttackersBlocked{LeftOut: make(map[string]string)}
	mode, err := e.EffectiveMode(ctx)
	if limit != "" {
		mode = Stricter(mode, limit)
	}
	if err != nil || !adds(mode) || a.Deed == "" {
		return out, err
	}
	c := Candidate{
		Key: candidateKey(ActionBlockSources, a.Server, core.AttackID(a.Server, a.Deed)), Kind: ActionBlockSources, TargetID: a.Server,
		Severity: a.Severity, Source: "auto_defense", SourceRef: a.SourceRef, Summary: a.Summary, Confirmed: true, Deed: a.Deed, Ask: a.Ask,
		List: &ListSpec{TargetID: a.Server},
	}
	if !e.HasChannel(c) {
		return out, fmt.Errorf("%w: %s", ErrEnforcementNoChannel, a.Server)
	}
	if _, busy := e.growing.LoadOrStore(c.Key, true); busy {
		out.Later = true
		return out, nil
	}
	defer e.growing.Delete(c.Key)
	if c.List.Sources, err = e.vet(ctx, a, out.LeftOut); err != nil || len(c.List.Sources) == 0 {
		return out, err
	}
	st, err := e.list(ctx, mode, c, min(cmp.Or(a.TTL, e.cfg.DefaultTTL), e.cfg.MaxTTL), &out)
	if st == nil || err != nil && st.send == nil {
		return out, err
	}
	if st.send != nil {
		_, err = st.send(ctx)
	}
	if out.Record = st.out.Record; out.Record.Status == core.EnforcementRefused {
		out.Added = 0
	}
	return out, err
}

// vet returns the sources that KYUU blocks without asking about them, and says in left why it does not block the others.
func (e *Enforcer) vet(ctx context.Context, a Attackers, left map[string]string) (map[string]int64, error) {
	owners, err := e.Owners(ctx)
	if err != nil {
		return nil, err
	}
	type listedOwner struct {
		at netip.Prefix
		*core.Owner
	}
	var known []listedOwner
	for _, o := range owners {
		if at, err := core.ParseAddrOrPrefix(o.Address); err == nil && !o.Removed {
			known = append(known, listedOwner{at, &o})
		}
	}
	now, bySource, out := e.now(), make(map[string][]core.EnforcementRecord), make(map[string]int64)
	for _, kind := range []ActionKind{ActionBlockSource, ActionBlockSources} {
		recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(kind)})
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			for _, source := range r.Listed() {
				bySource[source] = append(bySource[source], r)
			}
		}
	}
	for _, p := range a.Sources {
		source, ok := listed(p.String())
		c := Candidate{
			Key: candidateKey(ActionBlockSource, a.Server, source), Kind: ActionBlockSource, TargetID: a.Server, Severity: a.Severity,
			Source: "auto_defense", Confirmed: true, Deed: a.Deed,
			Block: &SourceBlockSpec{TargetID: a.Server, Source: source},
		}
		at := slices.IndexFunc(known, func(o listedOwner) bool { return o.at.Overlaps(p) })
		here := func(r core.EnforcementRecord) bool {
			return r.Kind == string(ActionBlockSource) && r.TargetID == a.Server && (r.Open() && r.Undo == nil || r.Status == core.EnforcementPending) && !ended(r, now)
		}
		switch d := e.Classify(c); {
		case !ok:
			left[p.String()] = "network"
		case slices.ContainsFunc(bySource[source], here):
			left[source] = "has_its_own"
		case lastWord(bySource[source], now) != nil:
			left[source] = string(core.AskUndoneBefore)
		case at >= 0:
			left[source] = askAbout(known[at].Owner)
		case d.Verdict != VerdictExecute:
			left[source] = d.Reason
		default:
			out[source] = 0
		}
	}
	return out, nil
}

// list stores the list with the new sources of c in it. It returns nil when there is nothing to do.
func (e *Enforcer) list(ctx context.Context, mode Mode, c Candidate, ttl time.Duration, out *AttackersBlocked) (*step, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	prev, ok, err := e.latest(ctx, c.Key)
	if err != nil {
		return nil, err
	}
	fresh := c.List.Sources
	// join adds to the list of rec what is new in it, and says so in out.
	join := func(rec core.EnforcementRecord, ends time.Time) (Candidate, map[string]int64, error) {
		old, err := DecodeCandidate(rec)
		if err != nil || old.List == nil {
			return c, nil, errors.Join(err, errRecordChanged)
		}
		until, added := int64(0), make(map[string]int64)
		if rec.Open() {
			until = ends.Unix()
			for source, at := range old.List.Sources {
				if at == 0 && rec.ExpiresAt != nil {
					old.List.Sources[source] = rec.ExpiresAt.Unix()
				} else if at > 0 && at <= now.Unix() {
					delete(old.List.Sources, source)
				}
			}
		}
		for source := range fresh {
			_, there := old.List.Sources[source]
			switch {
			case there:
				out.LeftOut[source] = "listed"
			case len(old.List.Sources) >= MaxEnforceSources:
				out.LeftOut[source] = "limit"
			default:
				old.List.Sources[source], added[source] = until, until
			}
		}
		out.Added = len(added)
		return old, added, nil
	}
	if ok {
		switch closed := undone(prev); {
		case prev.Open() && (prev.Undo != nil || ended(prev, now) || prev.OnTrial() || e.underWay(prev)):
			out.Later = true
			return nil, nil
		case prev.Open():
			// Whoever approved the list did not say anything about others.
			may, err := e.modeFor(ctx, mode, c)
			ask, aerr := e.stillAsks(ctx, c.TargetID, c.Deed, c.Ask)
			if err = errors.Join(err, aerr); err != nil || may != ModeAuto || ask != "" || e.onPF(c.TargetID) {
				for source := range fresh {
					out.LeftOut[source] = "asks"
				}
				return nil, err
			}
			return e.extend(ctx, prev, now.Add(ttl), join, out)
		case prev.Status == core.EnforcementPending && before(prev.ExpiresAt, now):
			all, added, err := join(prev, time.Time{})
			if err != nil || len(added) == 0 {
				return nil, err
			}
			st, err := e.propose(ctx, mode, all, wish{ttl: ttl, waiting: &prev})
			if st != nil || err != nil {
				return st, err
			}
			err = e.change(ctx, &prev, func(r *core.EnforcementRecord) { listInto(r, all) })
			return &step{out: EnforcementOutcome{Record: prev}}, unlessChanged(err)
		case prev.Status == core.EnforcementPending:
			if err := e.closePending(ctx, &prev, core.EnforcementApprovalExpired, e.cfg.Actor, now, nil); err != nil {
				return nil, err
			}
		case before(closed.ExpiresAt, now) && (closed.Status == core.EnforcementRejected || closed.Status == core.EnforcementRolledBack || closed.Status == core.EnforcementFailed):
			return nil, nil
		}
	}
	for _, source := range slices.Sorted(maps.Keys(fresh))[min(len(fresh), MaxEnforceSources):] {
		delete(fresh, source)
		out.LeftOut[source] = "limit"
	}
	out.Added = len(fresh)
	return e.propose(ctx, mode, c, wish{ttl: ttl})
}

// listInto stores a list on its record.
func listInto(r *core.EnforcementRecord, c Candidate) {
	if raw, err := json.Marshal(c); err == nil {
		r.Candidate, r.Subject = string(raw), c.Subject()
	}
}

// extend adds sources to a list that is in effect. They have a trial like every action that KYUU takes by itself: until it
// is over they are blocked for trialLife, on the record as on the server.
func (e *Enforcer) extend(ctx context.Context, rec core.EnforcementRecord, ends time.Time, join func(core.EnforcementRecord, time.Time) (Candidate, map[string]int64, error), out *AttackersBlocked) (*step, error) {
	if rec.Trial != nil && rec.Trial.Result == core.TrialWorse {
		return nil, nil // see tryAdded
	}
	until := e.now().Add(trialLife)
	c, added, err := join(rec, until)
	if err != nil || len(added) == 0 {
		return nil, err
	}
	ledger := map[string]string{"op": "change", "added": strconv.Itoa(len(added)), "expires_at": ends.Format(time.RFC3339)}
	if err := e.ledger(LedgerEnforcementDispatched, e.cfg.Actor, rec, ledger); err != nil {
		return nil, err
	}
	if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) {
		r.Status, r.Error = core.EnforcementApplying, ""
		if listInto(r, c); r.ExpiresAt.Before(until) {
			r.ExpiresAt = &until
		}
	}); err != nil {
		return nil, unlessChanged(err)
	}
	st := &step{out: EnforcementOutcome{Record: rec, Event: EventRenewed}}
	st.send = func(ctx context.Context) (string, error) {
		worse, err := e.tryAdded(ctx, &st.out.Record, c, added, ends)
		if worse {
			out.Added = 0
		}
		return EventRenewed, err
	}
	return st, nil
}

// tryAdded puts new sources of a list into effect. When the server or a site then answers worse than before, and answers
// again without them, they are taken off and KYUU adds none to this list any more. What stays bad was not their doing.
func (e *Enforcer) tryAdded(ctx context.Context, rec *core.EnforcementRecord, c Candidate, added map[string]int64, ends time.Time) (taken bool, err error) {
	work, cancel := context.WithTimeout(ctx, trialLimit)
	defer cancel()
	was := e.look(work, *rec, c, func(ctx context.Context) (EnforceReceipt, error) {
		return e.ask(ctx, rec.TargetID, EnforceRequest{Op: EnforceList})
	})
	if was.err != nil { // the next check puts them there, for as long as their trial is
		_, err := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) { r.Error = core.SanitizeUntrustedText("host: "+was.err.Error(), 240) })
		return false, errors.Join(was.err, err)
	}
	if open, err := e.sendChange(work, rec, c, added, false); !open || err != nil {
		return false, err
	}
	gone, full := make(map[string]int64, len(added)), make(map[string]int64, len(added))
	for source := range added {
		gone[source], full[source] = 0, ends.Unix()
	}
	s, why := e.lookAfter(work, *rec, c, was.answers)
	if why != "" {
		var open bool
		if open, err = e.sendChange(work, rec, c, gone, false); !open {
			return false, err
		}
		if _, still := e.lookAfter(work, *rec, c, was.answers); still == "" || err != nil {
			taken = true
		}
	}
	open, serr := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		now, derr := DecodeCandidate(*r)
		if derr != nil || now.List == nil || r.Undo != nil {
			return
		}
		for source := range full {
			switch _, there := now.List.Sources[source]; {
			case !there:
				delete(full, source) // somebody let go of it meanwhile
			case taken:
				delete(now.List.Sources, source)
			default:
				now.List.Sources[source] = ends.Unix()
			}
		}
		if c = now; err == nil && (taken || len(full) == 0) {
			r.Status, r.Error = core.EnforcementActive, ""
		}
		if listInto(r, c); taken {
			r.Trial = &core.EnforcementTrial{Before: was.answers, After: s.answers, Result: core.TrialWorse}
		} else {
			r.ExpiresAt = &ends
		}
	})
	switch {
	case serr != nil || !open || rec.Undo != nil:
		return taken, errors.Join(err, serr)
	case taken:
		told := *rec
		told.Reason, told.Ended, told.Candidate = why, core.EndedWorse, encodeList(c, added)
		err = errors.Join(err, e.ledger(LedgerEnforcementReleased, e.cfg.Actor, *rec, map[string]string{"sources": strconv.Itoa(len(added)), "why": why}))
		e.notify(ctx, told, core.NoticeUndone)
		return true, err
	case len(full) == 0:
		return false, nil
	}
	_, err = e.sendChange(ctx, rec, c, full, true)
	return false, err
}

// encodeList is c with these sources only.
func encodeList(c Candidate, sources map[string]int64) string {
	c.List = &ListSpec{TargetID: c.TargetID, Sources: sources}
	raw, _ := json.Marshal(c)
	return string(raw)
}

// sendChange tells the server about some sources of a list: those with a time are blocked until then, the others let go.
// done says that nothing else is under way. It reports false when somebody ended the action meanwhile.
func (e *Enforcer) sendChange(ctx context.Context, rec *core.EnforcementRecord, c Candidate, some map[string]int64, done bool) (bool, error) {
	req := e.hostRequest(*rec, c, EnforceChange)
	req.Sources = req.Sources[:0]
	for _, source := range slices.Sorted(maps.Keys(some)) {
		b := SourceBlock{Source: source}
		if at := some[source]; at > 0 {
			b.Expires = time.Unix(at, 0).UTC()
		}
		req.Sources = append(req.Sources, b)
	}
	meta, err := e.sendHost(ctx, *rec, req)
	if errors.Is(err, ErrSourcesNotThere) { // or the server only takes whole lists
		all := &ListSpec{TargetID: c.TargetID, Sources: maps.Clone(c.List.Sources)}
		for source, at := range some {
			if all.Sources[source] = at; at == 0 {
				delete(all.Sources, source)
			}
		}
		c.List = all
		meta, err = e.applyHost(ctx, *rec, c, EnforceApply)
	}
	open, serr := e.changeOpen(ctx, rec, func(r *core.EnforcementRecord) {
		if err != nil {
			r.Status, r.Error = core.EnforcementApplying, core.SanitizeUntrustedText("host: "+err.Error(), 240)
			return
		}
		if r.Receipts == nil {
			r.Receipts = make(map[string]string)
		}
		if maps.Copy(r.Receipts, meta); done && r.Undo == nil {
			r.Status, r.Error = core.EnforcementActive, ""
		}
	})
	if !open && err == nil {
		serr = errors.Join(serr, e.takeBack(ctx, rec, meta, []string{LegHost}))
	}
	return open && rec.Undo == nil, errors.Join(err, serr)
}

// skipped returns the sources of a list that its server does not block.
func skipped(rec core.EnforcementRecord) map[string]string {
	out := make(map[string]string)
	for entry := range strings.FieldsSeq(rec.Receipts[receiptSkipped]) {
		source, why, _ := strings.Cut(entry, ",")
		out[source] = why
	}
	return out
}

// skippedNow is the receipt of what the server skipped, with what it skipped before when only some sources were sent.
func skippedNow(rec core.EnforcementRecord, req EnforceRequest, rc EnforceReceipt) string {
	all := make(map[string]string)
	if req.Op == EnforceChange {
		all = skipped(rec)
		for _, s := range req.Sources {
			delete(all, s.Source)
		}
	}
	for _, s := range rc.Skipped {
		if source, ok := listed(s.Source); ok {
			all[source] = s.Why
		}
	}
	entries := make([]string, 0, len(all))
	for source, why := range all {
		entries = append(entries, source+","+why)
	}
	slices.Sort(entries)
	return strings.Join(entries, " ")
}

// listHolds reports whether the server blocks the sources of a list that it should. It does for every other action.
func (e *Enforcer) listHolds(rec core.EnforcementRecord, rc EnforceReceipt) bool {
	if rec.Kind != string(ActionBlockSources) {
		return true
	}
	c, err := DecodeCandidate(rec)
	if err != nil {
		return true
	}
	not := skipped(rec)
	want := slices.DeleteFunc(e.hostRequest(rec, c, EnforceApply).Sources, func(s SourceBlock) bool { return not[s.Source] != "" })
	return rc.Sources[rec.ID].Holds(want, e.now())
}

// Release lets go of one address on every server, and KYUU does not block it by itself again until max_ttl has passed. It
// returns the actions that blocked it, or were about to. reason is as for Rollback.
func (e *Enforcer) Release(ctx context.Context, address, actor, reason string) ([]core.EnforcementRecord, error) {
	source, ok := listed(address)
	if a, err := netip.ParseAddr(strings.TrimSpace(address)); err == nil {
		source, ok = listed(core.ClientNetwork(a.Unmap()).String())
	}
	if !ok {
		return nil, invalidf("%q must be one address", address)
	}
	at, _ := core.ParseAddrOrPrefix(address)
	holds := func(blocked string) bool { // a person can also have blocked one address of a /64
		p, err := core.ParseAddrOrPrefix(blocked)
		return blocked == source || err == nil && core.OneClient(p) && p.Overlaps(at)
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{
		core.EnforcementApplying, core.EnforcementActive, core.EnforcementPending}})
	out, errs := []core.EnforcementRecord(nil), []error{err}
	for _, rec := range recs {
		if !slices.ContainsFunc(rec.Listed(), holds) {
			continue
		}
		switch {
		case rec.Kind == string(ActionBlockSources):
			err = e.release(ctx, &rec, source, actor, endedWhy(reason))
		case rec.Open():
			rec, err = e.alone(ctx, rec.ID, func(r core.EnforcementRecord) (core.EnforcementRecord, error) {
				return e.rollback(ctx, r, actor, reason)
			})
			if errors.Is(err, ErrEnforcementNotActive) && rec.Status == core.EnforcementRolledBack {
				err = nil // it ended with another block of the address
			}
		default:
			rec, err = e.alone(ctx, rec.ID, func(r core.EnforcementRecord) (core.EnforcementRecord, error) { return e.reject(ctx, r, actor, "") })
		}
		out, errs = append(out, rec), append(errs, err)
	}
	return out, errors.Join(errs...)
}

// alone does something to one action, and not to those that belong to it.
func (e *Enforcer) alone(ctx context.Context, id string, do func(core.EnforcementRecord) (core.EnforcementRecord, error)) (core.EnforcementRecord, error) {
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, id)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	return do(rec)
}

// release takes a source off a list. A record of its own says so, as if it had had a block of its own that was undone.
func (e *Enforcer) release(ctx context.Context, rec *core.EnforcementRecord, source, actor, why string) error {
	if len(rec.Listed()) == 1 {
		var err error
		if rec.Open() {
			*rec, err = e.Rollback(ctx, rec.ID, actor, why)
		} else {
			*rec, err = e.Reject(ctx, rec.ID, actor, "")
		}
		return err
	}
	now := e.now()
	one, err := e.newRecord(Candidate{
		Key: candidateKey(ActionBlockSource, rec.TargetID, source), Kind: ActionBlockSource, TargetID: rec.TargetID, Severity: rec.Severity,
		Source: rec.Source, SourceRef: rec.SourceRef, Summary: rec.Summary, Confirmed: true, Deed: rec.Deed,
		Block: &SourceBlockSpec{TargetID: rec.TargetID, Source: source},
	}, decide(VerdictExecute, rec.Reason, ""), now)
	if err != nil {
		return err
	}
	one.Status, one.Actor, one.Ended, one.Auto, one.ExpiresAt = core.EnforcementRolledBack, actor, why, rec.Auto, timePtr(now.Add(e.cfg.MaxTTL))
	if err := e.cfg.Store.PutEnforcementRecord(ctx, one); err != nil {
		return err
	}
	noted := e.ledger(LedgerEnforcementReleased, actor, *rec, map[string]string{"source": source, "why": why})
	var c Candidate
	edit := func(r *core.EnforcementRecord) {
		if c, err = DecodeCandidate(*r); err == nil && c.List != nil {
			delete(c.List.Sources, source)
			listInto(r, c)
		}
	}
	if !rec.Open() {
		return errors.Join(noted, e.change(ctx, rec, edit), err)
	}
	open, serr := e.changeOpen(ctx, rec, edit)
	if serr != nil || err != nil || !open || rec.Undo != nil {
		return errors.Join(noted, serr, err)
	}
	_, err = e.sendChange(ctx, rec, c, map[string]int64{source: 0}, !e.underWay(*rec))
	return errors.Join(noted, err)
}
