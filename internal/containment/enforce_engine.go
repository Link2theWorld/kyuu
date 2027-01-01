package containment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// Ledger action names written by the Enforcer.
const (
	LedgerEnforcementDispatched      = "enforcement.dispatched"
	LedgerEnforcementExecuted        = "enforcement.executed"
	LedgerEnforcementFailed          = "enforcement.failed"
	LedgerEnforcementQueued          = "enforcement.queued"
	LedgerEnforcementRefused         = "enforcement.refused"
	LedgerEnforcementDrafted         = "enforcement.drafted"
	LedgerEnforcementSimulated       = "enforcement.simulated"
	LedgerEnforcementApproved        = "enforcement.approved"
	LedgerEnforcementRejected        = "enforcement.rejected"
	LedgerEnforcementApprovalExpired = "enforcement.approval_expired"
	LedgerEnforcementRenewed         = "enforcement.renewed"
	LedgerEnforcementExpired         = "enforcement.expired"
	LedgerEnforcementRolledBack      = "enforcement.rolled_back"
	LedgerEnforcementModeChanged     = "enforcement.mode_changed"
	LedgerEnforcementUnconfirmed     = "enforcement.unconfirmed"
	LedgerEnforcementCorrected       = "enforcement.corrected"
	LedgerOwnerAdded                 = "enforcement.owner_added"
	LedgerOwnerRemoved               = "enforcement.owner_removed"
)

// Execution legs of an enforcement action.
const (
	LegHost  = "host"
	LegEdge  = "edge"
	LegAIApp = "ai_app"
)

// Outcome events reported by Process.
const (
	EventExecuted  = "executed"
	EventQueued    = "queued"
	EventRefused   = "refused"
	EventDrafted   = "drafted"
	EventSimulated = "simulated"
	EventRenewed   = "renewed"
	EventFailed    = "failed"
	// EventUnconfirmed: sent, and nobody knows what became of it. The record stays open until a check finds out.
	EventUnconfirmed = "unconfirmed"
	// EventCorrected: a check made the server agree with the records.
	EventCorrected = "corrected"
	// EventUndone: KYUU took its own action back, because the server got worse during the trial or it hit the owner.
	EventUndone = "undone"
)

// EnforcementStateModeOverride is the runtime state key set by `kyuu enforce off` and SetMode.
const EnforcementStateModeOverride = "mode_override"

const failedRetryAfter = time.Hour

var (
	ErrEnforcementNotPending      = errors.New("containment: enforcement action is not pending approval")
	ErrEnforcementApprovalExpired = errors.New("containment: approval window has expired")
	ErrEnforcementNotActive       = errors.New("containment: enforcement action is not active")
	ErrEnforcementPaused          = errors.New("containment: enforcement is not in auto or approve_only mode")
	ErrEnforcementRefused         = errors.New("containment: action refused by the classifier")
	ErrEnforcementNoChannel       = errors.New("containment: no execution channel for this action")
)

// EnforcementStore persists enforcement records and runtime state (internal/store in production).
type EnforcementStore interface {
	PutEnforcementRecord(ctx context.Context, rec core.EnforcementRecord) error
	GetEnforcementRecord(ctx context.Context, idOrPrefix string) (core.EnforcementRecord, error)
	ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error)
	EnforcementState(ctx context.Context, key string) (string, error)
	SetEnforcementState(ctx context.Context, key, value string) error
	// EnforcementStates returns the settings whose keys begin with prefix.
	EnforcementStates(ctx context.Context, prefix string) (map[string]string, error)
	// Owners lists the addresses of the owner, last seen first, with those that a person removed.
	Owners(ctx context.Context) ([]core.Owner, error)
	// SeeOwner records that the owner was seen at an address. It leaves alone what a person decided about it.
	SeeOwner(ctx context.Context, o core.Owner) error
	PutOwner(ctx context.Context, o core.Owner) error
	ForgetOwners(ctx context.Context, before time.Time) error
}

// AuditLedger holds the audit ledger. security.Ledger is the real one.
type AuditLedger interface {
	Append(action, actor, target string, details map[string]string) (security.LedgerEntry, error)
	AppendRemoval(action, actor, target string, details map[string]string) (security.LedgerEntry, error)
	List() ([]security.LedgerEntry, error)
}

// EnforcerConfig wires the classifier, persistence, ledger and execution channels.
type EnforcerConfig struct {
	Mode Mode
	// Limit is the most permissive mode that a person can choose while KYUU runs. Empty is Mode.
	Limit       Mode
	Classifier  ClassifierConfig
	AllowCIDRs  []string
	DefaultTTL  time.Duration
	MaxTTL      time.Duration
	ApprovalTTL time.Duration
	Store       EnforcementStore
	Ledger      AuditLedger
	Host        HostChannel
	Edge        EdgeMitigationDriver
	AIApps      AIAppDriver
	// Sites requests the sites of a server the way a visitor does and returns the HTTP status of each URL, 0 for no answer.
	Sites func(ctx context.Context, server string) map[string]int
	// Servers returns the addresses that the servers have themselves, apart from Classifier.TargetAddrs.
	Servers func(ctx context.Context) ([]core.Owner, error)
	// OffTargets lists targets whose KYUU chains `off` removes.
	OffTargets []string
	DraftDir   string
	Actor      string
	Clock      func() time.Time
	NewID      func() string
	Notify     func(ctx context.Context, n core.EnforcementNotice)
	// WAFRules decides and reverts waf_rule actions. While it is nil, those calls fail and name the reason.
	WAFRules WAFRuleActions
	// Hold is how long KYUU blocks an attacker while it asks, and HoldChoice lets a person switch that on where the
	// configuration does not say. See enforce_hold.go.
	Hold       time.Duration
	HoldChoice bool
}

// WAFRuleActions runs waf_rule actions under the current configuration. HotDeployController does the work; the
// implementation in internal/app builds it for each call.
type WAFRuleActions interface {
	ApproveWAFRule(ctx context.Context, id, actor, channel string) (WAFApprovalResult, error)
	SettleWAFRule(ctx context.Context, id string) (core.EnforcementRecord, error)
	RollbackWAFRule(ctx context.Context, id, actor, reason string) (core.EnforcementRecord, error)
	ExpireWAFRules(ctx context.Context) (EnforcementReport, error)
}

// Enforcer classifies candidates and executes, queues, drafts or refuses them. Every state change is
// persisted and written to the audit ledger.
type Enforcer struct {
	cfg EnforcerConfig
	// mu makes the look at the last action of a key and the storing of the next one a single step. No request to a
	// server is made under it.
	mu       sync.Mutex
	noticeMu sync.Mutex
	checked  sync.Map // the servers that this process has compared with the records
	// unstored is who stopped KYUU while the records could not be written. It holds until the stop is stored.
	unstored atomic.Pointer[string]
	pause    time.Duration
	growing  sync.Map // the keys of the lists that this process adds to at the moment
	// edgeFailed is when this process last told of trouble at Cloudflare, by action. See edgeTrouble.
	edgeFailed sync.Map
}

// EnforcementOutcome is the result of processing one candidate.
type EnforcementOutcome struct {
	Event    string                 `json:"event"`
	Record   core.EnforcementRecord `json:"record"`
	Decision Decision               `json:"decision"`
}

// EnforcementReport summarizes one Process call.
type EnforcementReport struct {
	Outcomes []EnforcementOutcome `json:"outcomes,omitempty"`
	Errors   []string             `json:"errors,omitempty"`
}

// Count returns the number of outcomes with event ev.
func (r EnforcementReport) Count(ev string) int {
	n := 0
	for _, o := range r.Outcomes {
		if o.Event == ev {
			n++
		}
	}
	return n
}

// NewEnforcer validates cfg and applies defaults.
func NewEnforcer(cfg EnforcerConfig) (*Enforcer, error) {
	if cfg.Store == nil {
		return nil, errors.New("containment: enforcement store is required")
	}
	if cfg.Ledger == nil {
		return nil, errors.New("containment: audit ledger is required for enforcement")
	}
	switch cfg.Mode {
	case "":
		cfg.Mode = ModeAuto
	case ModeAuto, ModeApproveOnly, ModeDryRun, ModeObserve:
	default:
		return nil, fmt.Errorf("containment: enforcement mode %q must be auto, approve_only, dry_run, or observe", cfg.Mode)
	}
	if cfg.Limit == "" {
		cfg.Limit = cfg.Mode
	}
	if limit, ok := modeRestrictiveness(cfg.Limit); !ok {
		return nil, fmt.Errorf("containment: enforcement limit %q must be auto, approve_only, dry_run, or observe", cfg.Limit)
	} else if mode, _ := modeRestrictiveness(cfg.Mode); limit > mode {
		cfg.Limit = cfg.Mode
	}
	if cfg.MaxTTL <= 0 || cfg.MaxTTL > MaxBlockTTL {
		cfg.MaxTTL = MaxBlockTTL
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = DefaultBlockTTL
	}
	if cfg.DefaultTTL > cfg.MaxTTL {
		cfg.DefaultTTL = cfg.MaxTTL
	}
	if cfg.ApprovalTTL <= 0 {
		cfg.ApprovalTTL = core.DefaultEnforcementApprovalTTL
	}
	allow := make([]string, 0, len(cfg.AllowCIDRs))
	for _, raw := range cfg.AllowCIDRs {
		p, err := core.ParseAddrOrPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("containment: allow CIDR %q: %w", raw, err)
		}
		allow = append(allow, p.String())
	}
	if len(allow) > MaxAllowCIDRs {
		return nil, fmt.Errorf("containment: at most %d allow CIDRs", MaxAllowCIDRs)
	}
	cfg.AllowCIDRs = allow
	if cfg.Clock == nil {
		cfg.Clock = func() time.Time { return time.Now().UTC() }
	}
	if cfg.NewID == nil {
		cfg.NewID = newEnforceID
	}
	if strings.TrimSpace(cfg.Actor) == "" {
		cfg.Actor = "kyuu-enforcement"
	}
	return &Enforcer{cfg: cfg, pause: lookPause}, nil
}

func newEnforceID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "enf_" + hex.EncodeToString(b[:])
}

func (e *Enforcer) now() time.Time { return e.cfg.Clock().UTC() }

// ConfiguredMode returns the mode from configuration.
func (e *Enforcer) ConfiguredMode() Mode { return e.cfg.Mode }

// EffectiveMode returns the runtime mode set by Off or SetMode, else the configured mode.
func (e *Enforcer) EffectiveMode(ctx context.Context) (Mode, error) {
	if e.unstored.Load() != nil {
		return ModeObserve, nil
	}
	return StoredMode(ctx, e.cfg.Store, e.cfg.Mode, e.cfg.Limit)
}

// RuntimeMode returns the runtime mode set by Off or SetMode when it is stricter than base, else base.
func RuntimeMode(ctx context.Context, st modeStore, base Mode) (Mode, error) {
	return StoredMode(ctx, st, base, base)
}

type modeStore interface {
	EnforcementState(ctx context.Context, key string) (string, error)
}

// StoredMode returns the mode that a person chose, as long as limit allows it, else base.
func StoredMode(ctx context.Context, st modeStore, base, limit Mode) (Mode, error) {
	v, err := st.EnforcementState(ctx, EnforcementStateModeOverride)
	if err != nil {
		return ModeObserve, err
	}
	override := Mode(strings.TrimSpace(v))
	rank, ok := modeRestrictiveness(override)
	limitRank, _ := modeRestrictiveness(limit)
	if ok && rank >= limitRank {
		return override, nil
	}
	return base, nil
}

// SetMode sets the runtime mode to one at least as strict as the limit. Actions already in effect stay,
// except with ModeObserve: that is what Off sets, and the next check ends them.
func (e *Enforcer) SetMode(ctx context.Context, mode Mode, actor string) error {
	rank, ok := modeRestrictiveness(mode)
	limit, _ := modeRestrictiveness(e.cfg.Limit)
	if !ok || rank < limit {
		return fmt.Errorf("%w: mode %q is not allowed by enforcement.mode %q", ErrEnforcementInvalid, mode, e.cfg.Limit)
	}
	override := string(mode)
	if mode == e.cfg.Mode {
		override = ""
	}
	return e.overrideMode(ctx, override, mode, actor, "mode")
}

func (e *Enforcer) overrideMode(ctx context.Context, override string, mode Mode, actor, via string) error {
	prev, err := e.EffectiveMode(ctx)
	if err != nil {
		return err
	}
	if err := e.cfg.Store.SetEnforcementState(ctx, EnforcementStateModeOverride, override); err != nil {
		return err
	}
	if !adds(mode) {
		err = e.forgetAnswers(ctx) // whoever stops KYUU is asked again afterwards
	}
	_, lerr := writeLedger(e.cfg.Ledger, LedgerEnforcementModeChanged, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "enforcement", map[string]string{
		"from": string(prev), "to": string(mode), "via": via,
	})
	return errors.Join(err, lerr)
}

// ClassifierConfig returns the classifier settings in use.
func (e *Enforcer) ClassifierConfig() ClassifierConfig { return e.cfg.Classifier }

// Classify runs the classifier with the enforcer's settings.
func (e *Enforcer) Classify(c Candidate) Decision { return Classify(c, e.cfg.Classifier) }

func (e *Enforcer) legs(c Candidate) []string {
	var legs []string
	hostOK := e.cfg.Host != nil && c.TargetID != "" && !c.NoFirewall && e.cfg.Host.Available(c.TargetID)
	switch c.Kind {
	case ActionRestrictServicePort, ActionRateLimitPort, ActionBlockOOBEgress, ActionBlockSources:
		if hostOK {
			legs = append(legs, LegHost)
		}
	case ActionBlockSource:
		if hostOK {
			legs = append(legs, LegHost)
		}
		if c.Block != nil && c.Block.Edge && e.edgeEnabled() {
			legs = append(legs, LegEdge)
		}
	case ActionDisableChatUIItem:
		if e.cfg.AIApps != nil && c.ChatItem != nil && c.ChatItem.App != "" {
			legs = append(legs, LegAIApp)
		}
	case ActionBlockGatewayKey:
		if e.cfg.AIApps != nil && c.GatewayKey != nil && c.GatewayKey.App != "" {
			legs = append(legs, LegAIApp)
		}
	}
	return legs
}

func (e *Enforcer) edgeEnabled() bool { return e.cfg.Edge != nil && e.cfg.Edge.Enabled() }

// HasChannel reports whether a channel can carry out c now.
func (e *Enforcer) HasChannel(c Candidate) bool { return len(e.legs(c)) > 0 }

// HostOnly reports whether nothing but the firewall of its server can carry out c.
func (e *Enforcer) HostOnly(c Candidate) bool { return slices.Equal(e.legs(c), []string{LegHost}) }

func plannedStatus(mode Mode, d Decision, hasLegs bool) core.EnforcementStatus {
	if d.Verdict == VerdictDeny {
		return core.EnforcementRefused
	}
	switch mode {
	case ModeObserve:
		return core.EnforcementDrafted
	case ModeDryRun:
		return core.EnforcementSimulated
	case ModeApproveOnly:
		if !hasLegs {
			return core.EnforcementDrafted
		}
		return core.EnforcementPending
	}
	if !hasLegs {
		return core.EnforcementDrafted
	}
	if d.Verdict == VerdictAsk {
		return core.EnforcementPending
	}
	return core.EnforcementActive
}

// step is what is left to do for a candidate once its record is stored.
type step struct {
	out  EnforcementOutcome
	send func(ctx context.Context) (string, error) // nil: nothing has to be sent
	err  error
}

// wholeClient turns the block of one IPv6 address into one of all that its client can switch to. When one of those is
// never blocked, such as a server of yours in the same network, or belongs to a search engine or to Cloudflare, only the
// address that was seen is.
func (e *Enforcer) wholeClient(c Candidate) Candidate {
	p, ok := c.SourcePrefix()
	if !ok || !p.IsSingleIP() || p.Addr().Is4() {
		return c
	}
	block := *c.Block
	block.Source = core.ClientNetwork(p.Addr()).String()
	wide := c
	wide.Block, wide.Key = &block, candidateKey(ActionBlockSource, c.TargetID, block.Source)
	network, _ := wide.SourcePrefix()
	if _, shared := e.cfg.Classifier.sharedRange(network); shared || e.Classify(wide).Verdict == VerdictDeny {
		return c
	}
	return wide
}

// Process classifies each candidate and executes, queues, drafts or refuses it. Active port and egress
// actions whose finding is still present are renewed once half of their lifetime has passed.
func (e *Enforcer) Process(ctx context.Context, cands []Candidate) (EnforcementReport, error) {
	var rep EnforcementReport
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return rep, err
	}
	seen := make(map[string]bool, len(cands))
	steps := make([]*step, 0, len(cands))
	servers := make(map[string][]*step)
	ctx, tell := e.oneMessage(ctx)
	defer tell()
	for _, c := range cands {
		if c.Source == SourceTrapIntrusion || c.Source == SourceEdgeEvent {
			c = e.wholeClient(c)
		}
		if c.Key == "" || seen[c.Key] {
			continue
		}
		seen[c.Key] = true
		st, err := e.decide(ctx, mode, c)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", c.Key, err))
		}
		if st == nil {
			continue
		}
		steps = append(steps, st)
		if st.send != nil {
			servers[c.TargetID] = append(servers[c.TargetID], st)
		}
	}
	var wg sync.WaitGroup
	for _, todo := range servers {
		wg.Go(func() {
			for i, st := range todo {
				st.out.Event, st.err = st.send(ctx)
				if errors.Is(st.err, errNoAnswer) {
					for _, rest := range todo[i+1:] {
						rest.out.Event = e.unsent(ctx, rest.out)
					}
					return
				}
			}
		})
	}
	wg.Wait()
	for _, st := range steps {
		if st.err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", st.out.Record.Key, st.err))
		}
		if st.out.Event != "" {
			rep.Outcomes = append(rep.Outcomes, st.out)
		}
	}
	return rep, nil
}

// latest returns the action that counts for a key: the open one whose time is not over, else an open one, else the last
// one. The last one can hide an open one: a person added it for a shorter time, or the clock was set back since.
func (e *Enforcer) latest(ctx context.Context, key string) (core.EnforcementRecord, bool, error) {
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{
		Key: key, Statuses: []core.EnforcementStatus{core.EnforcementApplying, core.EnforcementActive}})
	if err == nil && len(recs) == 0 {
		recs, err = e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: key, Limit: 1})
	}
	if err != nil || len(recs) == 0 {
		return core.EnforcementRecord{}, false, err
	}
	now := e.now()
	return recs[max(0, slices.IndexFunc(recs, func(r core.EnforcementRecord) bool { return r.Open() && !ended(r, now) }))], true, nil
}

func before(t *time.Time, now time.Time) bool { return t != nil && now.Before(*t) }

// lastWord returns the last action like c that a person undid or refused, as long as KYUU keeps to that.
func (e *Enforcer) lastWord(ctx context.Context, c Candidate) (*core.EnforcementRecord, error) {
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: c.Key})
	if c.Kind == ActionBlockOOBEgress { // every ad-hoc egress block of a host has the same key
		recs = slices.DeleteFunc(recs, func(r core.EnforcementRecord) bool { return !e.covers(r, c) })
	}
	return lastWord(recs, e.now()), err
}

func lastWord(recs []core.EnforcementRecord, now time.Time) *core.EnforcementRecord {
	return lastOf(recs, now, func(r core.EnforcementRecord) bool { return before(r.ExpiresAt, now) })
}

// lastOf is lastWord with another rule for how long a word holds.
func lastOf(recs []core.EnforcementRecord, now time.Time, holds func(core.EnforcementRecord) bool) *core.EnforcementRecord {
	var word *core.EnforcementRecord
	for _, r := range recs {
		r = undone(r)
		if (r.Status == core.EnforcementRolledBack || r.Status == core.EnforcementRejected) && holds(r) &&
			(word == nil || r.UpdatedAt.After(word.UpdatedAt)) {
			word = &r
		}
	}
	if word == nil || slices.ContainsFunc(recs, func(r core.EnforcementRecord) bool {
		// Somebody wanted it since. With a clock that was set back, only what is surely later counts.
		later := r.CreatedAt.After(word.UpdatedAt) && r.UpdatedAt.After(word.UpdatedAt) && !r.CreatedAt.After(now)
		return later && (r.Open() && r.Undo == nil || r.Status == core.EnforcementExpired && !r.Auto)
	}) {
		return nil
	}
	return word
}

// DecidedAtEdge reports whether recs settle what to do about a source that Cloudflare saw at a time: it is blocked there,
// a request about it waits, a person said no, or a block or a request ended since. What failed is tried again.
func (e *Enforcer) DecidedAtEdge(recs []core.EnforcementRecord, source netip.Prefix, at time.Time) bool {
	return slices.ContainsFunc(recs, func(r core.EnforcementRecord) bool {
		if p, err := core.ParseAddrOrPrefix(r.Subject); err != nil || !p.Overlaps(source) {
			return false
		}
		if r.Open() && slices.Contains(r.Channels, LegEdge) {
			return true
		}
		switch r = undone(r); r.Status {
		case core.EnforcementPending:
			return true
		case core.EnforcementRolledBack, core.EnforcementRejected:
			return before(r.ExpiresAt, e.now()) || r.UpdatedAt.After(at)
		case core.EnforcementApplying, core.EnforcementActive, core.EnforcementDrafted, core.EnforcementSimulated, core.EnforcementFailed:
			return false
		}
		return r.UpdatedAt.After(at)
	})
}

// undone returns an action as it is once its undo has been carried out.
func undone(rec core.EnforcementRecord) core.EnforcementRecord {
	if rec.Open() && rec.Undo != nil {
		rec.Status, rec.Actor, rec.ExpiresAt = rec.Undo.Status, rec.Undo.Actor, rec.Undo.QuietUntil
	}
	return rec
}

// endedWhy is what the record keeps of the reason for a rollback. The audit ledger has all of it.
func endedWhy(reason string) string {
	switch reason {
	case core.EndedMistake, core.EndedOwner, core.EndedWorse, "off":
		return reason
	}
	return endedManual
}

// decide looks at the last action of the key and stores the next one. It returns nil when there is nothing to do.
func (e *Enforcer) decide(ctx context.Context, mode Mode, c Candidate) (*step, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	prev, ok, err := e.latest(ctx, c.Key)
	if err == nil && ok {
		err = e.tie(ctx, &prev, c)
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return e.propose(ctx, mode, c, wish{})
	}
	switch prev = undone(prev); prev.Status {
	case core.EnforcementApplying, core.EnforcementActive:
		if !ended(prev, now) {
			// What a person asked for lasts as long as that person said.
			if prev.Status == core.EnforcementActive && prev.Auto && c.Renewable() && mode == ModeAuto && prev.ExpiresAt != nil &&
				prev.ExpiresAt.Sub(now) < e.cfg.DefaultTTL/2 && e.Classify(c).Verdict != VerdictDeny {
				st := &step{out: EnforcementOutcome{Record: prev, Decision: e.Classify(c)}}
				st.send = func(ctx context.Context) (string, error) { return e.renew(ctx, &st.out.Record, c) }
				return st, nil
			}
			return nil, nil
		}
		st, err := e.propose(ctx, mode, c, wish{})
		if st == nil || st.send == nil {
			return st, err // the next check ends the old one
		}
		next := st.send
		st.send = func(ctx context.Context) (string, error) {
			if err := e.end(ctx, &prev, e.expiry(), nil); errors.Is(err, errNoAnswer) {
				return e.unsent(ctx, st.out), err
			}
			return next(ctx)
		}
		return st, err
	case core.EnforcementPending:
		if before(prev.ExpiresAt, now) {
			return e.propose(ctx, mode, c, wish{waiting: &prev})
		}
		if err := e.closePending(ctx, &prev, core.EnforcementApprovalExpired, e.cfg.Actor, now, nil); err != nil {
			return nil, err
		}
	case core.EnforcementRejected, core.EnforcementRolledBack, core.EnforcementFailed:
		if before(prev.ExpiresAt, now) && (prev.Status == core.EnforcementFailed || !c.Deed.Worse(prev.Deed) && !c.Used.After(prev.UpdatedAt)) {
			return nil, nil // a new use of a decoy is news, and asksFirst leaves it to a person
		}
	case core.EnforcementRefused, core.EnforcementDrafted, core.EnforcementSimulated:
		if before(prev.ExpiresAt, now) {
			d := e.Classify(c)
			if plannedStatus(mode, d, e.HasChannel(c)) == prev.Status && d.Reason == prev.Reason {
				return nil, nil
			}
		}
	}
	return e.propose(ctx, mode, c, wish{})
}

// wish is what the one who asked for an action wants of it. KYUU itself asks for nothing.
type wish struct {
	ttl     time.Duration
	actor   string
	backend string
	// waiting is an open request with the same key. It becomes this action when KYUU takes it by itself, and this request
	// when that says more. It is left alone otherwise.
	waiting *core.EnforcementRecord
	// list keeps a request for a person even where nothing can carry it out. The list says what is missing.
	list bool
}

// supersedes reports whether a request says more than the one that waits already: its source did worse, or something else
// has to be decided.
func supersedes(next, waiting core.EnforcementRecord) bool {
	return next.Status == core.EnforcementPending && !forAPerson(waiting) &&
		(next.Deed.Worse(waiting.Deed) || next.Verdict != waiting.Verdict || len(next.Channels) > len(waiting.Channels))
}

// succeed gives a request the place of the one that waited, and what is worse of what the two say about the source.
func succeed(next *core.EnforcementRecord, waiting core.EnforcementRecord) {
	next.ID, next.CreatedAt, next.ExpiresAt = waiting.ID, waiting.CreatedAt, waiting.ExpiresAt
	if !next.Deed.Worse(waiting.Deed) {
		next.Deed, next.Severity, next.Summary, next.SourceRef = waiting.Deed, waiting.Severity, waiting.Summary, waiting.SourceRef
	}
}

// blockedBefore counts the blocks of a source that ran out in the last weeks. Whoever comes back is blocked for longer.
func (e *Enforcer) blockedBefore(ctx context.Context, source string) (int, error) {
	alone, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(ActionBlockSource), Subject: source})
	if err != nil {
		return 0, err
	}
	lists, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Kind: string(ActionBlockSources)})
	return core.BlockedBefore(slices.Concat(alone, lists), e.now().Add(-core.RememberBlocks))[source], err
}

// propose classifies a candidate and stores the action that follows from it. It returns nil when a request goes on
// waiting for a person.
func (e *Enforcer) propose(ctx context.Context, mode Mode, c Candidate, w wish) (*step, error) {
	same := false
	if w.waiting != nil {
		if c, same = e.join(*w.waiting, c); same {
			c.Began = firstNonEmpty(c.Began, w.waiting.Began)
		}
	}
	var err error
	if c.Ask, err = e.stillAsks(ctx, c.attackOn(), c.Deed, c.Ask); err != nil {
		return nil, err
	}
	now, legs, d := e.now(), e.legs(c), e.Classify(c)
	byItself := e.byItself(strings.TrimSpace(w.actor))
	if !byItself && d.Verdict == VerdictExecute {
		d.Reason, d.Detail = "by_hand", ""
	}
	rec, err := e.newRecord(c, d, now)
	if err != nil {
		return nil, err
	}
	if same {
		rec.Joint, rec.Again = w.waiting.Joint, w.waiting.Again
	}
	if rec.Joint, err = e.joint(ctx, rec); err != nil {
		return nil, err
	}
	if byItself && d.Verdict == VerdictExecute {
		if mode, err = e.modeFor(ctx, mode, c); err != nil {
			return nil, err
		}
	}
	ttl := e.cfg.DefaultTTL
	if w.ttl > 0 {
		ttl = w.ttl
	}
	if byItself && c.Kind == ActionBlockSource {
		before, err := e.blockedBefore(ctx, c.Block.Source)
		if err != nil {
			return nil, err
		}
		if before > 0 {
			ttl = max(ttl, min(e.cfg.DefaultTTL*[]time.Duration{3, 7}[min(before, 2)-1], e.cfg.MaxTTL))
		}
	}
	rec.Actor = strings.TrimSpace(w.actor)
	actor := firstNonEmpty(rec.Actor, e.cfg.Actor)
	listed := len(legs) > 0 || w.list && mode == ModeApproveOnly
	rec.Status, rec.ExpiresAt, rec.RuleTTL = plannedStatus(mode, d, listed), timePtr(now.Add(ttl)), ttl
	if c.Kind == ActionBlockSource && rec.Status != core.EnforcementRefused {
		owners, err := e.Owners(ctx)
		if err != nil {
			return nil, err
		}
		rec.Owner = ownerIn(owners, c.Block.Source)
	}
	if w.list && !byItself && rec.Status == core.EnforcementActive && rec.Owner != nil && !rec.Owner.Guess() {
		// Whoever typed the address may not have known whose it is. To approve it says so.
		d = decide(VerdictAsk, askAbout(rec.Owner), "")
		rec.Status, rec.Verdict, rec.Reason, rec.Rule = core.EnforcementPending, string(d.Verdict), d.Reason, ""
	}
	if byItself && (rec.Status == core.EnforcementActive || rec.Status == core.EnforcementPending && (rec.Owner != nil || d.Verdict == VerdictExecute || c.Past)) {
		why, err := e.asksFirst(ctx, &rec, c, legs)
		if err != nil {
			return nil, err
		}
		if why != "" {
			d = decide(VerdictAsk, why, "")
			rec.Status, rec.Verdict, rec.Reason, rec.Rule = core.EnforcementPending, string(d.Verdict), d.Reason, ""
		}
	}
	if rec.Status == core.EnforcementPending {
		if rec.Channels, rec.ExpiresAt = legs, timePtr(now.Add(e.cfg.ApprovalTTL)); !c.Expiring() {
			rec.RuleTTL = 0
		}
	}
	if rec.Status == core.EnforcementPending && rec.Deed == core.DeedDecoy && byItself && !same && !c.Past {
		if lately, err := e.askedLately(ctx, &rec, c); err != nil || lately {
			return nil, err
		}
	}
	tell := true
	if w.waiting != nil {
		goesOn := !same || !supersedes(rec, *w.waiting)
		if rec.Status == core.EnforcementActive {
			goesOn = same && forAPerson(*w.waiting)
		}
		if goesOn {
			return nil, nil
		}
	}
	if same && rec.Status == core.EnforcementActive {
		rec.ID = w.waiting.ID
	} else if same {
		tell = rec.Deed.Worse(w.waiting.Deed)
		succeed(&rec, *w.waiting)
	}
	if rec.Status != core.EnforcementRefused {
		rec.DraftDir = e.writeDrafts(rec, c)
	}
	st := &step{}
	details := map[string]string{"mode": string(mode), "channels": strings.Join(legs, ",")}
	ledger := LedgerEnforcementRefused
	switch rec.Status {
	case core.EnforcementRefused:
		st.out.Event = EventRefused
	case core.EnforcementDrafted, core.EnforcementSimulated:
		ledger, st.out.Event = LedgerEnforcementDrafted, EventDrafted
		if rec.Status == core.EnforcementSimulated {
			ledger, st.out.Event = LedgerEnforcementSimulated, EventSimulated
		}
		if len(legs) == 0 && adds(mode) {
			rec.Error = core.NoEnforcementChannel
		}
	case core.EnforcementPending:
		ledger, st.out.Event = LedgerEnforcementQueued, EventQueued
	default:
		rec.Status, rec.Actor, rec.Channels, rec.Auto = core.EnforcementApplying, actor, legs, byItself
		if !c.Expiring() {
			rec.ExpiresAt, rec.RuleTTL = nil, 0
		}
		if b := strings.TrimSpace(w.backend); b != "" {
			rec.Receipts = map[string]string{receiptAskedBackend: b}
		}
		if byItself && !slices.Contains(legs, LegAIApp) {
			rec.Trial = &core.EnforcementTrial{}
		}
		sent := map[string]string{"op": "apply", "channels": strings.Join(legs, ",")}
		if same {
			sent["waited_since"] = formatPtr(&w.waiting.CreatedAt)
		}
		// The ledger comes first: nothing is sent that it does not have.
		if err := e.ledger(LedgerEnforcementDispatched, actor, rec, sent); err != nil {
			return nil, err
		}
	}
	if !same {
		if err = e.cfg.Store.PutEnforcementRecord(ctx, rec); err == nil && (rec.Status == core.EnforcementPending || rec.Open()) {
			err = e.tieUnable(ctx, rec)
		}
	} else {
		taken := *w.waiting
		if err = e.change(ctx, &taken, func(r *core.EnforcementRecord) { *r = rec }); errors.Is(err, errRecordChanged) {
			return nil, nil // a person decided on it at this moment
		}
		rec = taken
	}
	if err != nil {
		return nil, err
	}
	st.out.Record, st.out.Decision = rec, d
	switch {
	case rec.Status == core.EnforcementApplying:
		st.send = func(ctx context.Context) (string, error) {
			if same {
				if err := e.endHolds(ctx, rec.ID); errors.Is(err, errNoAnswer) {
					return EventUnconfirmed, err
				}
			}
			return e.carryOut(ctx, &st.out.Record, c)
		}
		return st, nil
	case rec.Status == core.EnforcementPending:
		if byItself && d.Verdict == VerdictExecute {
			life, err := e.holds(ctx, rec, c)
			if err == nil && life > 0 {
				st.send = func(ctx context.Context) (string, error) { return e.holdThenAsk(ctx, &st.out, c, life, tell) }
				return st, e.ledger(ledger, actor, rec, details)
			} else if err != nil {
				return st, errors.Join(err, e.ledger(ledger, actor, rec, details))
			}
		}
		if tell {
			e.notify(ctx, rec, core.NoticePending)
		}
	case rec.Error == core.NoEnforcementChannel && rec.Deed != "" && byItself && d.Verdict == VerdictExecute:
		e.notify(ctx, rec, core.NoticeUnable)
	}
	return st, e.ledger(ledger, actor, rec, details)
}

func (e *Enforcer) newRecord(c Candidate, d Decision, now time.Time) (core.EnforcementRecord, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	return core.EnforcementRecord{
		ID:        e.cfg.NewID(),
		Key:       c.Key,
		Kind:      string(c.Kind),
		TargetID:  c.TargetID,
		Subject:   c.Subject(),
		Summary:   c.Summary,
		Verdict:   string(d.Verdict),
		Reason:    d.Reason,
		Rule:      d.Rule,
		Severity:  c.Severity,
		Source:    c.Source,
		SourceRef: c.SourceRef,
		Candidate: string(raw),
		Deed:      c.Deed,
		Began:     c.Began,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

// DecodeCandidate restores the candidate stored on a record.
func DecodeCandidate(rec core.EnforcementRecord) (Candidate, error) {
	var c Candidate
	if err := json.Unmarshal([]byte(rec.Candidate), &c); err != nil {
		return Candidate{}, fmt.Errorf("containment: decode candidate of %s: %w", rec.ID, err)
	}
	return c, nil
}

func timePtr(t time.Time) *time.Time { return &t }

// sameRules reports whether two actions put the same rules on a server. A key alone does not say so: every ad-hoc egress
// block of a host has the same one, and so has one port limited at different rates.
func (e *Enforcer) sameRules(a, b Candidate) bool {
	var none core.EnforcementRecord
	return a.Validate() == nil && a.Kind == b.Kind && reflect.DeepEqual(e.hostRequest(none, a, EnforceApply), e.hostRequest(none, b, EnforceApply))
}

// covers reports whether the stored action puts the rules of next on the same channels. One in effect can have let go of its
// source at Cloudflare since, see letGoAtEdge.
func (e *Enforcer) covers(rec core.EnforcementRecord, next Candidate) bool {
	old, err := DecodeCandidate(rec)
	return err == nil && e.sameRules(old, next) && (next.Block == nil || !next.Block.Edge ||
		old.Block.Edge && (!rec.Open() || !e.edgeEnabled() || throughEdge(rec) && !rec.EdgeEnds))
}

// join returns next with the channels of a waiting request, and whether both are the same action.
func (e *Enforcer) join(waiting core.EnforcementRecord, next Candidate) (Candidate, bool) {
	if next.Kind == ActionBlockSources && waiting.Kind == string(next.Kind) {
		return next, true // it has grown, see list
	}
	old, err := DecodeCandidate(waiting)
	if err != nil || !e.sameRules(old, next) {
		return next, false
	}
	if next.Block != nil && old.Block.Edge {
		block := *next.Block
		block.Edge = true
		next.Block = &block
	}
	return next, true
}

// forAPerson reports whether a request goes on waiting whatever its source does next: it is against an address of the
// owner, or something stopped answering when KYUU tried it.
func forAPerson(rec core.EnforcementRecord) bool { return rec.Owner != nil || rec.Trial != nil }

func mergeUniqueCIDRs(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, raw := range list {
			p, err := core.ParseAddrOrPrefix(raw)
			if err != nil {
				continue
			}
			s := p.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// closePending ends an action that waited for approval.
func (e *Enforcer) closePending(ctx context.Context, rec *core.EnforcementRecord, status core.EnforcementStatus, actor string, quietUntil time.Time, details map[string]string) error {
	err := e.change(ctx, rec, func(r *core.EnforcementRecord) {
		r.Status, r.Actor, r.ExpiresAt = status, actor, &quietUntil
	})
	if err != nil {
		return notPending(err)
	}
	action := LedgerEnforcementRejected
	if status == core.EnforcementApprovalExpired {
		action = LedgerEnforcementApprovalExpired
	}
	return e.ledger(action, actor, *rec, details)
}

func notPending(err error) error {
	if errors.Is(err, errRecordChanged) {
		return fmt.Errorf("%w: %w", ErrEnforcementNotPending, err)
	}
	return err
}

// Approve executes a pending action after re-checking deny rules and anti-lockout guards. One that blocks its source on
// several servers is approved on all of them. The error is nil when that did something on one, and the records of the others
// say what kept them from it.
func (e *Enforcer) Approve(ctx context.Context, idOrPrefix, actor, channel string) (core.EnforcementRecord, error) {
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	if rec.Kind == string(ActionWAFRule) {
		return e.approveWAF(ctx, rec, actor, channel)
	}
	if rec.Status != core.EnforcementPending {
		return rec, ErrEnforcementNotPending
	}
	all, err := e.together(ctx, rec, core.EnforcementPending)
	if err != nil {
		return rec, err
	}
	if len(all) == 1 {
		return e.approve(ctx, rec, actor, channel)
	}
	return e.approveAll(ctx, all, actor, channel)
}

func (e *Enforcer) approve(ctx context.Context, rec core.EnforcementRecord, actor, channel string) (core.EnforcementRecord, error) {
	if rec.Status != core.EnforcementPending {
		return rec, ErrEnforcementNotPending
	}
	now := e.now()
	if ended(rec, now) {
		_ = e.closePending(ctx, &rec, core.EnforcementApprovalExpired, e.cfg.Actor, now, nil)
		return rec, ErrEnforcementApprovalExpired
	}
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return rec, err
	}
	if !adds(mode) {
		return rec, ErrEnforcementPaused
	}
	c, err := DecodeCandidate(rec)
	if err != nil {
		return rec, err
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	if d := e.Classify(c); d.Verdict == VerdictDeny {
		if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) {
			r.Status, r.ExpiresAt = core.EnforcementRefused, timePtr(now.Add(e.cfg.DefaultTTL))
			r.Verdict, r.Reason, r.Rule = string(d.Verdict), d.Reason, d.Rule
		}); err != nil {
			return rec, notPending(err)
		}
		return rec, errors.Join(ErrEnforcementRefused, e.ledger(LedgerEnforcementRefused, actor, rec, map[string]string{"on": "approval"}))
	}
	legs := e.legs(c)
	if len(legs) == 0 {
		return rec, ErrEnforcementNoChannel
	}
	if err := e.ledger(LedgerEnforcementApproved, actor, rec, map[string]string{"channel": firstNonEmpty(channel, "cli"), "channels": strings.Join(legs, ",")}); err != nil {
		return rec, err
	}
	_ = e.endHolds(ctx, rec.ID) // before the block that takes its place: at Cloudflare both can be the same entry
	ttl := e.cfg.DefaultTTL
	if rec.RuleTTL > 0 {
		ttl = min(rec.RuleTTL, e.cfg.MaxTTL)
	}
	if err := e.change(ctx, &rec, func(r *core.EnforcementRecord) {
		r.Status, r.Actor, r.Channels, r.Error, r.ExpiresAt, r.RuleTTL, r.Trial, r.Auto = core.EnforcementApplying, actor, legs, "", nil, 0, nil, false
		if c.Expiring() {
			r.ExpiresAt, r.RuleTTL = timePtr(now.Add(ttl)), ttl
		}
	}); err != nil {
		return rec, notPending(err)
	}
	_, err = e.carryOut(ctx, &rec, c)
	return rec, err
}

// approveWAF approves a queued WAF rule. The observe and dry_run modes refuse it like any other action.
func (e *Enforcer) approveWAF(ctx context.Context, rec core.EnforcementRecord, actor, channel string) (core.EnforcementRecord, error) {
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return rec, err
	}
	if !adds(mode) {
		return rec, ErrEnforcementPaused
	}
	if e.cfg.WAFRules == nil {
		return rec, errWAFRulesUnavailable(rec.ID)
	}
	wasPending := rec.Status == core.EnforcementPending
	if wasPending {
		_ = e.endHolds(ctx, rec.ID)
	}
	res, err := e.cfg.WAFRules.ApproveWAFRule(ctx, rec.ID, actor, channel)
	if res.Record.ID != "" {
		rec = res.Record
	}
	if res.Requeued != nil && ctx.Value(quiet{}) == nil {
		next := *res.Requeued
		next.Summary = core.SanitizeUntrustedText("Replaces "+rec.ID+", which was not applied because its rule changed under the current configuration. "+next.Summary, 200)
		e.notify(ctx, next, core.NoticePending)
	}
	if wasPending && rec.Status == core.EnforcementActive {
		e.notify(ctx, rec, core.NoticeExecuted)
	}
	return rec, err
}

func errWAFRulesUnavailable(id string) error {
	return fmt.Errorf("%w: waf_rule action %s cannot be changed here: this process has no WAF controller", ErrEnforcementInvalid, id)
}

// Reject closes a pending action, on every server that it is about. The same action is not proposed again until max_ttl has
// passed.
func (e *Enforcer) Reject(ctx context.Context, idOrPrefix, actor, channel string) (core.EnforcementRecord, error) {
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	all, err := e.together(ctx, rec, core.EnforcementPending)
	if err != nil || len(all) == 1 || rec.Status != core.EnforcementPending {
		return e.reject(ctx, rec, actor, channel)
	}
	done := atOnce(all, func(r core.EnforcementRecord) (core.EnforcementRecord, error) {
		return e.reject(ctx, r, actor, channel)
	})
	return done[0].rec, trouble(done, ErrEnforcementNotPending)
}

func (e *Enforcer) reject(ctx context.Context, rec core.EnforcementRecord, actor, channel string) (_ core.EnforcementRecord, err error) {
	if rec.Kind == string(ActionWAFRule) && rec.Status == core.EnforcementApplying && e.cfg.WAFRules != nil {
		if rec, err = e.cfg.WAFRules.SettleWAFRule(ctx, rec.ID); err != nil {
			return rec, err
		}
	}
	if rec.Status != core.EnforcementPending {
		return rec, ErrEnforcementNotPending
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	err = e.closePending(ctx, &rec, core.EnforcementRejected, actor, e.now().Add(e.cfg.MaxTTL), map[string]string{"channel": firstNonEmpty(channel, "cli")})
	if rec.Status == core.EnforcementRejected {
		err = errors.Join(err, e.endHolds(ctx, rec.ID))
	}
	return rec, err
}

const endedManual = "manual"

// Rollback reverts an action now. Until max_ttl has passed, KYUU does not take the same action again by itself. reason is
// core.EndedMistake when the action was wrong. When it keeps a client out at Cloudflare, also by the block of another action,
// all of them let go of that client there: any one would keep it out of every website. On other servers they go on, except
// for those that belong to this one, see core.EnforcementRecord.Question. When one of these gives no answer, that is the one
// that Rollback returns.
func (e *Enforcer) Rollback(ctx context.Context, idOrPrefix, actor, reason string) (core.EnforcementRecord, error) {
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	all, err := e.together(ctx, rec, core.EnforcementApplying, core.EnforcementActive)
	if err != nil || rec.Joint == "" {
		return e.rollback(ctx, rec, actor, reason) // rather this one than none
	}
	return e.rollbackAll(ctx, all, actor, reason)
}

func (e *Enforcer) rollback(ctx context.Context, rec core.EnforcementRecord, actor, reason string) (core.EnforcementRecord, error) {
	if !rec.Open() {
		return rec, ErrEnforcementNotActive
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	why := endedWhy(reason)
	if rec.Kind == string(ActionWAFRule) {
		return e.rollbackWAF(ctx, rec, actor, why)
	}
	undo := core.EnforcementUndo{Status: core.EnforcementRolledBack, Actor: actor, Why: why, QuietUntil: timePtr(e.now().Add(e.cfg.MaxTTL))}
	source, err := core.ParseAddrOrPrefix(rec.Subject)
	if rec.Kind != string(ActionBlockSource) || err != nil || !core.OneClient(source) || !throughEdge(rec) {
		return rec, e.end(ctx, &rec, undo, nil)
	}
	others, unstored := e.letGoAtEdge(ctx, rec, source, undo)
	err = e.end(ctx, &rec, undo, nil)
	if rec.Undo == nil || !slices.Contains(rec.Channels, LegEdge) || slices.Contains(rec.Undo.Gone, LegEdge) {
		e.finishAtEdge(ctx, others) // or Cloudflare gives no answer now
	}
	return rec, errors.Join(err, unstored)
}

// On clears the runtime mode set by Off or SetMode and returns to the configured mode.
func (e *Enforcer) On(ctx context.Context, actor string) error {
	e.unstored.Store(nil)
	return e.overrideMode(ctx, "", e.cfg.Mode, actor, "on")
}

const autoCounted = 30 * 24 * time.Hour

// EnforcementStatusReport summarizes enforcement state for `kyuu enforce status`.
type EnforcementStatusReport struct {
	ConfiguredMode Mode `json:"configured_mode"`
	LimitMode      Mode `json:"limit_mode"` // the most permissive one that can be chosen now
	EffectiveMode  Mode `json:"effective_mode"`
	Stopped        bool `json:"stopped"`
	Pending        int  `json:"pending"`
	Active         int  `json:"active"`
	// Unconfirmed counts open actions of which a channel has not confirmed that they are in effect, or that they are gone.
	Unconfirmed    int                `json:"unconfirmed"`
	HostChannel    string             `json:"host_channel,omitempty"`
	ChannelTargets []string           `json:"channel_targets,omitempty"`
	Edge           bool               `json:"edge"`
	AIApps         bool               `json:"ai_apps"`
	Counts         map[string]int     `json:"counts,omitempty"`
	Checks         []core.ServerCheck `json:"checks,omitempty"`
	// Hold is how long KYUU blocks an attacker while it asks, or empty, and HoldChoice whether a person can switch that on.
	Hold       string `json:"hold,omitempty"`
	HoldChoice bool   `json:"hold_choice"`
	// Auto counts what KYUU did without a person in the last 30 days, and AutoWrong how much of it was wrong.
	Auto      int `json:"auto_30d"`
	AutoWrong int `json:"auto_wrong_30d"`
	// Answers are what a person said about whole attacks, as long as that holds.
	Answers []core.AttackAnswer `json:"answers,omitempty"`
}

// Status reports modes, channels and record counts.
func (e *Enforcer) Status(ctx context.Context) (EnforcementStatusReport, error) {
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return EnforcementStatusReport{}, err
	}
	rep := EnforcementStatusReport{
		ConfiguredMode: e.cfg.Mode,
		LimitMode:      e.cfg.Limit,
		EffectiveMode:  mode,
		Stopped:        e.stopped(mode),
		Edge:           e.edgeEnabled(),
		AIApps:         e.cfg.AIApps != nil,
		Counts:         make(map[string]int),
		HoldChoice:     e.HoldChoice(),
	}
	if life, err := e.Hold(ctx); err != nil {
		return rep, err
	} else if life > 0 {
		rep.Hold = HoldText(life)
	}
	if e.cfg.Host != nil {
		rep.HostChannel, rep.ChannelTargets = e.cfg.Host.Name(), e.hostServers(nil)
	}
	if rep.Checks, err = e.Checks(ctx); err != nil {
		return rep, err
	}
	if rep.Answers, err = e.Answers(ctx); err != nil {
		return rep, err
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return rep, err
	}
	for _, r := range recs {
		rep.Counts[string(r.Status)]++
		if r.Open() && (r.Status == core.EnforcementApplying || r.Undo != nil) {
			rep.Unconfirmed++
		}
		if r.Auto && e.now().Sub(r.CreatedAt) < autoCounted && (r.Open() || r.Status == core.EnforcementExpired || r.Status == core.EnforcementRolledBack) {
			rep.Auto++
			if r.Wrong() {
				rep.AutoWrong++
			}
		}
	}
	rep.Pending = rep.Counts[string(core.EnforcementPending)]
	rep.Active = rep.Counts[string(core.EnforcementActive)]
	return rep, nil
}

// List returns records matching f, newest first.
func (e *Enforcer) List(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
	return e.cfg.Store.ListEnforcementRecords(ctx, f)
}

// InspectHost queries the configured HostChannel for live KYUU-managed firewall rules on targetID.
func (e *Enforcer) InspectHost(ctx context.Context, targetID string) (EnforceReceipt, error) {
	if e.cfg.Host == nil || !e.cfg.Host.Available(targetID) {
		return EnforceReceipt{}, ErrEnforcementNoChannel
	}
	rc, err := e.cfg.Host.Enforce(ctx, targetID, EnforceRequest{Op: EnforceInspect})
	if err == nil && rc.OK() {
		return rc, nil
	}
	// Fallback to legacy op=list if target runs an older kyuu-enforce script without op=inspect.
	return e.cfg.Host.Enforce(ctx, targetID, EnforceRequest{Op: EnforceList})
}

// ProcessDirect evaluates and executes/simulates/queues/refuses a single explicitly supplied candidate
// (such as one emitted by auto-awakened KYUU defense) with optional custom TTL, actor, backend, and dry-run.
func (e *Enforcer) ProcessDirect(ctx context.Context, c Candidate, ttl time.Duration, actor string, backend string, dryRun bool) (EnforcementOutcome, error) {
	var modeOverride Mode
	if dryRun {
		modeOverride = ModeDryRun
	}
	return e.ProcessDirectWithMode(ctx, c, ttl, actor, backend, modeOverride)
}

// ProcessDirectWithMode evaluates and executes/simulates/queues/drafts/refuses a single explicitly supplied
// candidate, enforcing a restrict-only mode override (it may narrow auto -> approve_only -> dry_run -> observe,
// and can never escalate beyond the Enforcer's own effective mode).
func (e *Enforcer) ProcessDirectWithMode(ctx context.Context, c Candidate, ttl time.Duration, actor string, backend string, modeOverride Mode) (EnforcementOutcome, error) {
	st, err := e.direct(ctx, c, wish{ttl: ttl, actor: actor, backend: backend}, modeOverride)
	return e.carryOutStep(ctx, st, err)
}

// direct stores the action that follows from a request, and carryOutStep sends it.
func (e *Enforcer) direct(ctx context.Context, c Candidate, w wish, modeOverride Mode) (*step, error) {
	mode, err := e.EffectiveMode(ctx)
	if err != nil {
		return nil, err
	}
	if ov := Mode(strings.ToLower(strings.TrimSpace(string(modeOverride)))); ov != "" {
		ovRank, ok := modeRestrictiveness(ov)
		if !ok {
			return nil, fmt.Errorf("%w: unsupported mode override %q", ErrEnforcementInvalid, modeOverride)
		}
		baseRank, _ := modeRestrictiveness(mode)
		if ovRank > baseRank {
			mode = ov
		}
	}
	if w.ttl > e.cfg.MaxTTL {
		return nil, fmt.Errorf("%w: ttl %s exceeds policy max %s", ErrEnforcementInvalid, w.ttl, e.cfg.MaxTTL)
	}
	w.actor = firstNonEmpty(strings.TrimSpace(w.actor), e.cfg.Actor)
	return e.propose(ctx, mode, c, w)
}

func (e *Enforcer) carryOutStep(ctx context.Context, st *step, err error) (EnforcementOutcome, error) {
	if st == nil {
		return EnforcementOutcome{Event: EventFailed}, err
	}
	if st.send != nil {
		var sent error
		if st.out.Event, sent = st.send(ctx); st.out.Event != EventQueued {
			err = sent // the request waits, whatever became of the hold: its own record says that
		}
	}
	return st.out, err
}

func formatPtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (e *Enforcer) ledger(action, actor string, rec core.EnforcementRecord, extra map[string]string) error {
	details := map[string]string{
		"id":         rec.ID,
		"kind":       rec.Kind,
		"target":     rec.TargetID,
		"subject":    rec.Subject,
		"status":     string(rec.Status),
		"verdict":    rec.Verdict,
		"reason":     rec.Reason,
		"source":     rec.Source,
		"source_ref": rec.SourceRef,
	}
	if rec.Rule != "" {
		details["rule"] = rec.Rule
	}
	if rec.ExpiresAt != nil {
		details["expires_at"] = rec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if rec.Error != "" {
		details["error"] = rec.Error
	}
	for k, v := range extra {
		if v != "" {
			details[k] = v
		}
	}
	_, err := writeLedger(e.cfg.Ledger, action, actor, firstNonEmpty(rec.TargetID, "edge")+" "+rec.Subject, details)
	return err
}

func (e *Enforcer) notify(ctx context.Context, rec core.EnforcementRecord, event string) {
	if event == core.NoticeExecuted && (ctx.Value(quiet{}) != nil || rec.Hold != "") {
		return
	}
	if one, ok := ctx.Value(oneMessageKey{}).(*oneMessage); ok && rec.Joint != "" {
		one.add(event, rec)
		return
	}
	e.send(ctx, NoticeOf(event, rec))
}

// NoticeOf says in one notice what actions that belong together are about.
func NoticeOf(event string, recs ...core.EnforcementRecord) core.EnforcementNotice {
	ns := make([]core.EnforcementNotice, len(recs))
	for i, r := range recs {
		ns[i] = core.EnforcementNotice{
			ActionID:  r.ID,
			Event:     event,
			Kind:      r.Kind,
			TargetID:  r.TargetID,
			Subject:   r.About(),
			Summary:   r.Summary,
			Reason:    r.Reason,
			Ended:     r.Ended,
			Severity:  r.Severity,
			ExpiresAt: r.ExpiresAt,
			Owner:     r.Owner,
			Deed:      r.Deed,
			Auto:      r.Auto,
			Page:      r.PageRule(),
			Decoy:     r.ToDecoy(),
			HeldUntil: r.HeldUntil,
			AttackOn:  r.AttackOn(),
		}
		if r.Joint != "" {
			ns[i].Question = r.Question()
		}
		if r.TargetID != "" && slices.Contains(r.Channels, LegEdge) && !slices.Contains(r.Channels, LegHost) {
			if ns[i].AtEdge = true; r.Kind == string(ActionBlockSource) && event != core.NoticeUndone { // whoever goes to the server itself still gets in
				ns[i].Unable = []string{r.TargetID}
			}
		}
		if list := r.Listed(); r.Kind == string(ActionBlockSources) && len(list) > 0 {
			ns[i].Subject, ns[i].Subjects, ns[i].Count = list[0], list[:min(len(list), core.MaxNoticeSubjects)], len(list)
		}
		if r.WaitsWithAttack() {
			if ns[i].Attack = r.Attack(); r.Kind == string(ActionBlockSources) {
				ns[i].ActionID = "" // the list grows, and one answer does for all of it
			}
		}
	}
	return core.JoinNotices(ns)
}

func (e *Enforcer) send(ctx context.Context, n core.EnforcementNotice) {
	if e.cfg.Notify != nil {
		e.noticeMu.Lock()
		defer e.noticeMu.Unlock()
		e.cfg.Notify(ctx, n)
	}
}

func (e *Enforcer) writeDrafts(rec core.EnforcementRecord, c Candidate) string {
	if strings.TrimSpace(e.cfg.DraftDir) == "" {
		return ""
	}
	dir := filepath.Join(e.cfg.DraftDir, rec.ID)
	header := fmt.Sprintf("KYUU enforcement %s\n%s %s on %s\nverdict %s (%s)", rec.ID, c.Kind, c.Subject(),
		firstNonEmpty(c.TargetID, "edge"), rec.Verdict, rec.Reason)
	contain, rollback := "", ""
	switch c.Kind {
	case ActionRestrictServicePort, ActionRateLimitPort, ActionBlockOOBEgress, ActionBlockSource:
		if c.TargetID != "" {
			var err error
			contain, rollback, err = RenderHostDraft(e.hostRequest(rec, c, EnforceApply), header)
			if err != nil {
				return ""
			}
		}
		if c.Block != nil && c.Block.Edge {
			ttl := e.cfg.DefaultTTL.String()
			if contain == "" {
				var cb, rb strings.Builder
				writeDraftHeader(&cb, header, "Cloudflare edge only.")
				writeDraftHeader(&rb, header, "Cloudflare edge only.")
				contain, rollback = cb.String(), rb.String()
			}
			contain += "# Cloudflare edge: kyuu approve --ip " + c.Block.Source + " --action block --ttl " + ttl + " --approver <id>\n"
			rollback += "# Cloudflare edge: delete the custom rule \"KYUU approved mitigation\" for " + c.Block.Source + "\n"
		}
	case ActionDisableChatUIItem:
		var cb, rb strings.Builder
		writeDraftHeader(&cb, header, "Open WebUI: Admin Panel > Workspace > "+titleWord(c.ChatItem.ItemType)+"s > "+c.ChatItem.ItemID+" > turn off.")
		writeDraftHeader(&rb, header, "Open WebUI: turn the item back on after review.")
		contain, rollback = cb.String(), rb.String()
	case ActionBlockGatewayKey:
		var cb, rb strings.Builder
		writeDraftHeader(&cb, header, "LiteLLM: POST /key/block for the key whose hashed token fingerprint is "+c.GatewayKey.TokenHash+".")
		writeDraftHeader(&rb, header, "LiteLLM: POST /key/unblock for the same key after review.")
		contain, rollback = cb.String(), rb.String()
	}
	if contain == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	if writeExecutable0700(filepath.Join(dir, "contain.sh"), []byte(contain)) != nil ||
		writeExecutable0700(filepath.Join(dir, "rollback.sh"), []byte(rollback)) != nil {
		return ""
	}
	return dir
}

func titleWord(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
