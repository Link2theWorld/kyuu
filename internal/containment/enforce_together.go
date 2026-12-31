package containment

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Whoever uses a fake login was on the server where the file lay, and tried to get in to the one that it names. KYUU blocks
// them on both. Each block is an action of its own: the addresses of the owner, the mode, the trial with its undo and the end
// count on each server by themselves, and one that cannot block does not keep the other from it. Joint ties them together. A
// person gets one question about them, and one undo takes them all back.

// attackOn is core.EnforcementRecord.AttackOn for what is not stored yet.
func (c Candidate) attackOn() string {
	return core.EnforcementRecord{TargetID: c.TargetID, Deed: c.Deed, Began: c.Began}.AttackOn()
}

// joint returns the Joint of a block that begins now. It joins a question about the same source that waits, or whose blocks are
// in effect.
func (e *Enforcer) joint(ctx context.Context, rec core.EnforcementRecord) (string, error) {
	if rec.Began == "" || rec.Joint != "" {
		return rec.Joint, nil
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject, Statuses: []core.EnforcementStatus{
		core.EnforcementPending, core.EnforcementApplying, core.EnforcementActive}})
	for _, r := range recs {
		if r.Joint != "" && r.Hold == "" && r.Undo == nil && !ended(r, e.now()) {
			return r.Joint, err
		}
	}
	return firstNonEmpty(rec.SourceRef, rec.ID), err // the use of the decoy, which both blocks come from
}

// tie makes an action part of a question that came after it: KYUU had a reason to block the source on that server before.
// What a person blocked on their own account stays apart.
func (e *Enforcer) tie(ctx context.Context, rec *core.EnforcementRecord, c Candidate) error {
	for range 5 {
		if c.Began == "" || rec.Joint != "" || rec.Kind != string(ActionBlockSource) || rec.Deed == "" || rec.Undo != nil ||
			!rec.Open() && rec.Status != core.EnforcementPending || ended(*rec, e.now()) {
			return nil
		}
		joint, err := e.joint(ctx, core.EnforcementRecord{ID: rec.ID, Kind: rec.Kind, Subject: rec.Subject, SourceRef: c.SourceRef, Began: c.Began})
		if err == nil {
			err = e.change(ctx, rec, func(r *core.EnforcementRecord) { r.Began, r.Joint = c.Began, joint })
		}
		if !errors.Is(err, errRecordChanged) {
			return err
		}
		now, err := e.cfg.Store.GetEnforcementRecord(ctx, rec.ID)
		if err != nil {
			return err
		}
		*rec = now
	}
	return nil
}

// tieUnable makes the servers where KYUU could not block the source part of a new question about it. Nothing is tried there
// again for a while, and the question has to say so.
func (e *Enforcer) tieUnable(ctx context.Context, rec core.EnforcementRecord) error {
	if rec.Joint == "" {
		return nil
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject, Statuses: []core.EnforcementStatus{core.EnforcementDrafted, core.EnforcementFailed}})
	for _, r := range recs {
		if r.Began != rec.Began || r.TargetID == rec.TargetID || r.Joint == rec.Joint || r.Hold != "" || !before(r.ExpiresAt, e.now()) || r.Status == core.EnforcementDrafted && r.Error != core.NoEnforcementChannel {
			continue
		}
		if cerr := e.change(ctx, &r, func(r *core.EnforcementRecord) { r.Joint = rec.Joint }); !errors.Is(cerr, errRecordChanged) {
			err = errors.Join(err, cerr)
		}
	}
	return err
}

// Tie makes the open action or the request with the key of c part of the same question as c, and reports whether there is one.
func (e *Enforcer) Tie(ctx context.Context, c Candidate) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, ok, err := e.latest(ctx, c.Key)
	if err != nil || !ok || !rec.Open() && rec.Status != core.EnforcementPending || rec.Status == core.EnforcementPending && ended(rec, e.now()) {
		return false, err
	}
	return true, e.tie(ctx, &rec, c)
}

// together returns rec, and after it the others of its question that are in one of the states.
func (e *Enforcer) together(ctx context.Context, rec core.EnforcementRecord, states ...core.EnforcementStatus) ([]core.EnforcementRecord, error) {
	all := []core.EnforcementRecord{rec}
	if rec.Joint == "" {
		return all, nil
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject, Statuses: states})
	now := e.now()
	for _, r := range recs {
		if r.ID != rec.ID && r.Question() == rec.Question() && (r.Open() || !ended(r, now)) {
			all = append(all, r)
		}
	}
	return all, err
}

// Moved gives a record the IDs that its servers have in another configuration. named returns "" for a server that is not in it,
// and then there is no such record.
func Moved(rec core.EnforcementRecord, named func(string) string) (core.EnforcementRecord, bool) {
	was := rec.TargetID
	if was == "" || was == LegEdge {
		return rec, true
	}
	began := rec.Began
	if rec.Began != "" {
		rec.Began = firstNonEmpty(named(rec.Began), rec.Began)
	}
	if rec.TargetID = named(was); rec.TargetID == "" || rec.TargetID == was && rec.Began == began {
		return rec, rec.TargetID != ""
	}
	move := func(key string) string { // that of a list ends with its attack
		return strings.Replace(strings.Replace(key, "|"+was, "|"+rec.TargetID, 1), "|"+core.AttackID(was, rec.Deed), "|"+core.AttackID(rec.TargetID, rec.Deed), 1)
	}
	rec.Key = move(rec.Key)
	var spec any // each kind of action has its own
	in := json.NewDecoder(strings.NewReader(rec.Candidate))
	in.UseNumber()
	if in.Decode(&spec) != nil {
		return rec, false
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for name, x := range v {
				text, _ := x.(string)
				switch {
				case name == "target_id" && text == was:
					v[name] = rec.TargetID
				case name == "began" && text != "":
					v[name] = rec.Began
				case name == "key":
					v[name] = move(text)
				default:
					walk(x)
				}
			}
		}
	}
	walk(spec)
	raw, err := json.Marshal(spec)
	rec.Candidate = string(raw)
	return rec, err == nil
}

// loggedInElsewhere asks the other servers of a question who is logged in, and who logged in with a key. The owner can be known
// on one of them only. One that gives no answer is left out.
func (e *Enforcer) loggedInElsewhere(ctx context.Context, rec core.EnforcementRecord) []core.Owner {
	if rec.Joint == "" || e.cfg.Host == nil {
		return nil
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: rec.Kind, Subject: rec.Subject})
	if err != nil {
		return nil
	}
	var out []core.Owner
	asked := map[string]bool{rec.TargetID: true, "": true}
	for _, r := range recs {
		if r.Joint != rec.Joint || asked[r.TargetID] || !e.cfg.Host.Available(r.TargetID) {
			continue
		}
		asked[r.TargetID] = true
		ck := e.lastCheck(ctx, r.TargetID)
		if _, err := e.readServer(ctx, &ck); err == nil {
			out = append(out, ck.LoggedIn...)
		}
	}
	return out
}

type done struct {
	rec core.EnforcementRecord
	err error
}

func atOnce(recs []core.EnforcementRecord, do func(core.EnforcementRecord) (core.EnforcementRecord, error)) []done {
	out := make([]done, len(recs))
	var wg sync.WaitGroup
	for i, r := range recs {
		wg.Go(func() { out[i].rec, out[i].err = do(r) })
	}
	wg.Wait()
	return out
}

// trouble joins the errors. Whether another of them was over already is none.
func trouble(all []done, over error) error {
	var errs []error
	for i, d := range all {
		if i == 0 || !errors.Is(d.err, over) {
			errs = append(errs, d.err)
		}
	}
	return errors.Join(errs...)
}

func (e *Enforcer) approveAll(ctx context.Context, recs []core.EnforcementRecord, actor, channel string) (core.EnforcementRecord, error) {
	ctx, tell := e.oneMessage(ctx)
	defer tell()
	all := atOnce(recs, func(r core.EnforcementRecord) (core.EnforcementRecord, error) {
		return e.approve(ctx, r, actor, channel)
	})
	best := slices.IndexFunc(all, func(d done) bool { return d.err == nil && d.rec.Open() })
	if best < 0 {
		best = slices.IndexFunc(all, func(d done) bool { return d.rec.Open() })
	}
	if best < 0 {
		return all[0].rec, trouble(all, ErrEnforcementNotPending)
	}
	for _, d := range all {
		if d.rec.Status == core.EnforcementPending && errors.Is(d.err, ErrEnforcementNoChannel) {
			// The question is answered, and this server cannot follow.
			if err := e.change(ctx, &d.rec, func(r *core.EnforcementRecord) {
				r.Status, r.Error, r.ExpiresAt = core.EnforcementDrafted, core.NoEnforcementChannel, timePtr(e.now().Add(e.cfg.DefaultTTL))
			}); err == nil {
				_ = e.ledger(LedgerEnforcementDrafted, actor, d.rec, nil)
			}
		}
	}
	return all[best].rec, all[best].err
}

// rollbackAll undoes an action with those that belong to it, and drops the request that still waits. It returns the first one
// that is still in effect, or else the one that was asked for.
func (e *Enforcer) rollbackAll(ctx context.Context, recs []core.EnforcementRecord, actor, reason string) (core.EnforcementRecord, error) {
	if !recs[0].Open() && len(recs) > 1 { // of a message that named this one for all of them
		recs = recs[1:]
	}
	all := atOnce(recs, func(r core.EnforcementRecord) (core.EnforcementRecord, error) {
		return e.rollback(ctx, r, actor, reason)
	})
	err := trouble(all, ErrEnforcementNotActive)
	waiting, werr := e.together(ctx, recs[0], core.EnforcementPending)
	for _, r := range waiting[1:] {
		if _, rerr := e.reject(ctx, r, actor, ""); !errors.Is(rerr, ErrEnforcementNotPending) {
			werr = errors.Join(werr, rerr)
		}
	}
	err = errors.Join(err, werr)
	if i := slices.IndexFunc(all, func(d done) bool { return d.rec.Open() }); i >= 0 {
		return all[i].rec, err
	}
	return all[0].rec, err
}

// oneMessage collects what there is to say about actions that belong together, so that a person hears of them once.
type oneMessage struct {
	mu   sync.Mutex
	news []news
}

type news struct {
	event string
	rec   core.EnforcementRecord
}

type oneMessageKey struct{}

func (m *oneMessage) add(event string, rec core.EnforcementRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.news = append(m.news, news{event, rec})
}

// oneMessage returns a context in which notify collects, and what tells of all that came.
func (e *Enforcer) oneMessage(ctx context.Context) (context.Context, func()) {
	if ctx.Value(oneMessageKey{}) != nil {
		return ctx, func() {}
	}
	m := &oneMessage{}
	return context.WithValue(ctx, oneMessageKey{}, m), func() {
		type topic struct{ event, question string }
		var order []topic
		about := make(map[topic][]core.EnforcementRecord)
		more := make(map[string]bool)
		for _, n := range m.news {
			t := topic{n.event, n.rec.Question()}
			if about[t] == nil {
				order = append(order, t)
			}
			about[t] = append(about[t], n.rec)
			more[t.question] = more[t.question] || t.event != core.NoticeUnable
		}
		for _, t := range order {
			if t.event != core.NoticeUnable || !more[t.question] { // or the message about the other servers names this one
				e.send(ctx, NoticeOf(t.event, about[t]...))
			}
		}
	}
}
