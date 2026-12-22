package containment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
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
}

// EnforcerConfig wires the classifier, persistence, ledger and execution channels.
type EnforcerConfig struct {
	Mode        Mode
	Classifier  ClassifierConfig
	AllowCIDRs  []string
	DefaultTTL  time.Duration
	MaxTTL      time.Duration
	ApprovalTTL time.Duration
	Store       EnforcementStore
	Ledger      *security.Ledger
	Host        HostChannel
	Edge        EdgeMitigationDriver
	AIApps      AIAppDriver
	// OffTargets lists targets whose KYUU chains `off` removes.
	OffTargets []string
	DraftDir   string
	Actor      string
	Clock      func() time.Time
	NewID      func() string
	Notify     func(ctx context.Context, n core.EnforcementNotice)
	// WAFRules decides and reverts waf_rule actions. While it is nil, those calls fail and name the reason.
	WAFRules WAFRuleActions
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
	mu  sync.Mutex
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
	if len(allow) > maxEnforceAllows {
		return nil, fmt.Errorf("containment: at most %d allow CIDRs", maxEnforceAllows)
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
	return &Enforcer{cfg: cfg}, nil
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
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.effectiveModeLocked(ctx)
}

func (e *Enforcer) effectiveModeLocked(ctx context.Context) (Mode, error) {
	return RuntimeMode(ctx, e.cfg.Store, e.cfg.Mode)
}

// RuntimeMode returns the runtime mode set by Off or SetMode when it is stricter than base, else base.
func RuntimeMode(ctx context.Context, st interface {
	EnforcementState(ctx context.Context, key string) (string, error)
}, base Mode) (Mode, error) {
	v, err := st.EnforcementState(ctx, EnforcementStateModeOverride)
	if err != nil {
		return ModeObserve, err
	}
	override := Mode(strings.TrimSpace(v))
	rank, ok := modeRestrictiveness(override)
	baseRank, _ := modeRestrictiveness(base)
	if ok && rank > baseRank {
		return override, nil
	}
	return base, nil
}

// SetMode narrows the runtime mode to one at least as strict as the configured one. Actions already in
// effect stay; use Off to also roll them back.
func (e *Enforcer) SetMode(ctx context.Context, mode Mode, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	rank, ok := modeRestrictiveness(mode)
	base, _ := modeRestrictiveness(e.cfg.Mode)
	if !ok || rank < base {
		return fmt.Errorf("%w: mode %q is not allowed by enforcement.mode %q", ErrEnforcementInvalid, mode, e.cfg.Mode)
	}
	override := string(mode)
	if mode == e.cfg.Mode {
		override = ""
	}
	return e.overrideModeLocked(ctx, override, mode, actor, "mode")
}

func (e *Enforcer) overrideModeLocked(ctx context.Context, override string, mode Mode, actor, via string) error {
	prev, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return err
	}
	if err := e.cfg.Store.SetEnforcementState(ctx, EnforcementStateModeOverride, override); err != nil {
		return err
	}
	_, err = e.cfg.Ledger.Append(LedgerEnforcementModeChanged, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "enforcement", map[string]string{
		"from": string(prev), "to": string(mode), "via": via,
	})
	return err
}

// ClassifierConfig returns the classifier settings in use.
func (e *Enforcer) ClassifierConfig() ClassifierConfig { return e.cfg.Classifier }

// Classify runs the classifier with the enforcer's settings.
func (e *Enforcer) Classify(c Candidate) Decision { return Classify(c, e.cfg.Classifier) }

func (e *Enforcer) legs(c Candidate) []string {
	var legs []string
	hostOK := e.cfg.Host != nil && c.TargetID != "" && e.cfg.Host.Available(c.TargetID)
	switch c.Kind {
	case ActionRestrictServicePort, ActionRateLimitPort, ActionBlockOOBEgress:
		if hostOK {
			legs = append(legs, LegHost)
		}
	case ActionBlockSource:
		if hostOK {
			legs = append(legs, LegHost)
		}
		if c.Block != nil && c.Block.Edge && e.cfg.Edge != nil {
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

// HasChannel reports whether a channel can carry out c now.
func (e *Enforcer) HasChannel(c Candidate) bool { return len(e.legs(c)) > 0 }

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

// Process classifies each candidate and executes, queues, drafts or refuses it. Active port and egress
// actions whose finding is still present are renewed once half of their lifetime has passed.
func (e *Enforcer) Process(ctx context.Context, cands []Candidate) (EnforcementReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var rep EnforcementReport
	mode, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return rep, err
	}
	now := e.now()
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		if c.Key == "" || seen[c.Key] {
			continue
		}
		seen[c.Key] = true
		out, err := e.processOne(ctx, mode, c, now)
		if err != nil {
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %v", c.Key, err))
		}
		if out != nil {
			rep.Outcomes = append(rep.Outcomes, *out)
		}
	}
	return rep, nil
}

func (e *Enforcer) latest(ctx context.Context, key string) (core.EnforcementRecord, bool, error) {
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Key: key, Limit: 1})
	if err != nil || len(recs) == 0 {
		return core.EnforcementRecord{}, false, err
	}
	return recs[0], true, nil
}

func before(t *time.Time, now time.Time) bool { return t != nil && now.Before(*t) }

func (e *Enforcer) processOne(ctx context.Context, mode Mode, c Candidate, now time.Time) (*EnforcementOutcome, error) {
	legs := e.legs(c)
	if prev, ok, err := e.latest(ctx, c.Key); err != nil {
		return nil, err
	} else if ok {
		switch prev.Status {
		case core.EnforcementActive:
			if prev.ExpiresAt == nil || now.Before(*prev.ExpiresAt) {
				if c.Renewable() && mode == ModeAuto && prev.ExpiresAt != nil && prev.ExpiresAt.Sub(now) < e.cfg.DefaultTTL/2 {
					return e.renewLocked(ctx, prev, c, now)
				}
				return nil, nil
			}
			if err := e.expireLocked(ctx, &prev, now); err != nil {
				return nil, err
			}
		case core.EnforcementPending:
			if before(prev.ExpiresAt, now) {
				return nil, nil
			}
			if err := e.finishPending(ctx, &prev, core.EnforcementApprovalExpired, LedgerEnforcementApprovalExpired, e.cfg.Actor, "", now); err != nil {
				return nil, err
			}
		case core.EnforcementRejected, core.EnforcementRolledBack, core.EnforcementFailed:
			if before(prev.ExpiresAt, now) {
				return nil, nil
			}
		case core.EnforcementRefused, core.EnforcementDrafted, core.EnforcementSimulated:
			if before(prev.ExpiresAt, now) {
				d := Classify(c, e.cfg.Classifier)
				if plannedStatus(mode, d, len(legs) > 0) == prev.Status && d.Reason == prev.Reason {
					return nil, nil
				}
			}
		}
	}

	d := Classify(c, e.cfg.Classifier)
	rec, err := e.newRecord(c, d, now)
	if err != nil {
		return nil, err
	}
	status := plannedStatus(mode, d, len(legs) > 0)
	switch status {
	case core.EnforcementRefused:
		rec.Status = status
		rec.ExpiresAt = timePtr(now.Add(e.cfg.DefaultTTL))
		if err := e.save(ctx, &rec, LedgerEnforcementRefused, e.cfg.Actor, map[string]string{"mode": string(mode)}); err != nil {
			return nil, err
		}
		return &EnforcementOutcome{Event: EventRefused, Record: rec, Decision: d}, nil
	case core.EnforcementDrafted, core.EnforcementSimulated:
		rec.Status = status
		if len(legs) == 0 && mode == ModeAuto {
			rec.Error = "no execution channel"
		}
		rec.ExpiresAt = timePtr(now.Add(e.cfg.DefaultTTL))
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(e.cfg.DefaultTTL))
		action, ev := LedgerEnforcementDrafted, EventDrafted
		if status == core.EnforcementSimulated {
			action, ev = LedgerEnforcementSimulated, EventSimulated
		}
		if err := e.save(ctx, &rec, action, e.cfg.Actor, map[string]string{"mode": string(mode), "channels": strings.Join(legs, ",")}); err != nil {
			return nil, err
		}
		return &EnforcementOutcome{Event: ev, Record: rec, Decision: d}, nil
	case core.EnforcementPending:
		rec.Status = status
		rec.Channels = legs
		rec.ExpiresAt = timePtr(now.Add(e.cfg.ApprovalTTL))
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(e.cfg.DefaultTTL))
		if err := e.save(ctx, &rec, LedgerEnforcementQueued, e.cfg.Actor, map[string]string{"channels": strings.Join(legs, ",")}); err != nil {
			return nil, err
		}
		e.notify(ctx, rec, "pending")
		return &EnforcementOutcome{Event: EventQueued, Record: rec, Decision: d}, nil
	default:
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(e.cfg.DefaultTTL))
		ev, err := e.executeLocked(ctx, &rec, c, legs, e.cfg.Actor, now)
		return &EnforcementOutcome{Event: ev, Record: rec, Decision: d}, err
	}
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

func (e *Enforcer) executeLocked(ctx context.Context, rec *core.EnforcementRecord, c Candidate, legs []string, actor string, now time.Time) (string, error) {
	if len(legs) == 0 {
		return EventFailed, ErrEnforcementNoChannel
	}
	ttl := e.cfg.DefaultTTL
	if rec.RuleTTL > 0 {
		ttl = min(rec.RuleTTL, e.cfg.MaxTTL)
	}
	ruleExpiry := now.Add(ttl)
	var expires *time.Time
	if c.Expiring() {
		expires = timePtr(ruleExpiry)
	}
	rec.Channels = legs
	rec.Actor = actor
	if err := e.ledger(LedgerEnforcementDispatched, actor, *rec, map[string]string{"op": "apply", "channels": strings.Join(legs, ","), "expires_at": formatPtr(expires)}); err != nil {
		return EventFailed, err
	}
	receipts := make(map[string]string)
	var done []string
	for _, leg := range legs {
		meta, err := e.applyLeg(ctx, leg, *rec, c, EnforceApply, ruleExpiry, now)
		if err != nil {
			for i := len(done) - 1; i >= 0; i-- {
				_ = e.undoLeg(ctx, done[i], rec.ID, c, receipts)
			}
			rec.Status = core.EnforcementFailed
			rec.Error = core.SanitizeUntrustedText(leg+": "+err.Error(), 240)
			rec.ExpiresAt = timePtr(now.Add(failedRetryAfter))
			rec.UpdatedAt = now
			if serr := e.save(ctx, rec, LedgerEnforcementFailed, actor, nil); serr != nil {
				return EventFailed, serr
			}
			return EventFailed, fmt.Errorf("containment: %s leg: %w", leg, err)
		}
		for k, v := range meta {
			receipts[k] = v
		}
		done = append(done, leg)
	}
	rec.Status = core.EnforcementActive
	rec.Receipts = receipts
	rec.ExpiresAt = expires
	rec.Error = ""
	rec.UpdatedAt = now
	if err := e.save(ctx, rec, LedgerEnforcementExecuted, actor, map[string]string{"channels": strings.Join(legs, ",")}); err != nil {
		return EventExecuted, err
	}
	e.notify(ctx, *rec, "executed")
	return EventExecuted, nil
}

func (e *Enforcer) hostRequest(id string, c Candidate, op EnforceOp, expires time.Time) EnforceRequest {
	req := EnforceRequest{Op: op, ID: id, Kind: c.Kind, Expires: expires}
	switch c.Kind {
	case ActionRestrictServicePort:
		req.Proto = c.Port.Proto
		req.Port = c.Port.Port
		req.Allow = append([]string(nil), e.cfg.AllowCIDRs...)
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
	}
	return req
}

// storedRequests returns the host requests of the stored active actions whose target passes keep.
type storedRequests func(keep func(targetID string) bool) ([]EnforceRequest, error)

// activeLoader is a HostChannel that rewrites its whole ruleset on every change.
type activeLoader interface {
	loadActive(targetID, id string, stored storedRequests) error
}

// enforceHost changes the rules of one action on the host channel.
func (e *Enforcer) enforceHost(ctx context.Context, targetID string, req EnforceRequest) (EnforceReceipt, error) {
	if h, ok := e.cfg.Host.(activeLoader); ok {
		err := h.loadActive(targetID, req.ID, func(keep func(string) bool) ([]EnforceRequest, error) {
			recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive}})
			if err != nil {
				return nil, err
			}
			var out []EnforceRequest
			for _, rec := range recs {
				if !keep(rec.TargetID) || !slices.Contains(rec.Channels, LegHost) || rec.ExpiresAt == nil {
					continue
				}
				c, err := DecodeCandidate(rec)
				if err != nil {
					continue
				}
				r := e.hostRequest(rec.ID, c, EnforceApply, *rec.ExpiresAt)
				r.Backend = validHostBackendReceipt(rec.Receipts)
				out = append(out, r)
			}
			return out, nil
		})
		if err != nil {
			return EnforceReceipt{}, err
		}
	}
	return e.cfg.Host.Enforce(ctx, targetID, req)
}

// covers reports whether the stored action puts the rules of next on the same channels. A key alone does not say so:
// every ad-hoc egress block of a host has the same one, and so has one port limited at different rates.
func (e *Enforcer) covers(rec core.EnforcementRecord, next Candidate) bool {
	old, err := DecodeCandidate(rec)
	if err != nil || old.Validate() != nil || old.Kind != next.Kind {
		return false
	}
	if next.Block != nil && next.Block.Edge && !old.Block.Edge {
		return false
	}
	return reflect.DeepEqual(e.hostRequest("", old, EnforceApply, time.Time{}), e.hostRequest("", next, EnforceApply, time.Time{}))
}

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

func validHostBackendReceipt(receipts map[string]string) string {
	b := strings.ToLower(strings.TrimSpace(receipts["host.backend"]))
	switch b {
	case "iptables", "nftables", "pf":
		return b
	default:
		return ""
	}
}

func (e *Enforcer) applyLeg(ctx context.Context, leg string, rec core.EnforcementRecord, c Candidate, op EnforceOp, expires, now time.Time) (map[string]string, error) {
	meta := make(map[string]string)
	switch leg {
	case LegHost:
		hreq := e.hostRequest(rec.ID, c, op, expires)
		if op == EnforceRenew {
			hreq.Backend = validHostBackendReceipt(rec.Receipts)
		}
		rc, err := e.enforceHost(ctx, c.TargetID, hreq)
		if err != nil {
			return nil, err
		}
		if !rc.OK() {
			return nil, fmt.Errorf("kyuu-enforce refused: %s", rc.Error)
		}
		meta["host.channel"] = e.cfg.Host.Name()
		if rc.Backend != "" {
			meta["host.backend"] = rc.Backend
		}
		meta["host.rules"] = strconv.Itoa(rc.Rules)
		meta["host.families"] = rc.Families
		meta["host.docker_user"] = rc.DockerUser
	case LegEdge:
		spec := BlockIPSpec{
			IP:                c.Block.Source,
			TTL:               expires.Sub(now),
			UseCloudflareEdge: true,
			CloudflareAction:  cloudflare.WAFActionBlock,
			Reason:            "kyuu enforcement " + rec.ID,
		}
		r, err := e.cfg.Edge.MitigateIP(ctx, spec)
		if err != nil {
			return nil, err
		}
		if r.Metadata["status"] == "queued_for_approval" {
			return nil, errors.New("edge rule was queued, not applied")
		}
		meta["edge.driver"] = r.Driver
		for k, v := range r.Metadata {
			meta["edge."+k] = v
		}
	case LegAIApp:
		var r DriverReceipt
		var err error
		if c.ChatItem != nil {
			r, err = e.cfg.AIApps.DisableChatUIItem(ctx, *c.ChatItem)
		} else {
			r, err = e.cfg.AIApps.BlockGatewayKey(ctx, *c.GatewayKey)
		}
		if err != nil {
			return nil, err
		}
		meta["ai_app.driver"] = r.Driver
		meta["ai_app.target"] = r.Target
		for k, v := range r.Metadata {
			meta["ai_app."+k] = v
		}
	default:
		return nil, fmt.Errorf("unknown leg %q", leg)
	}
	return meta, nil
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

func (e *Enforcer) undoLeg(ctx context.Context, leg, id string, c Candidate, receipts map[string]string) error {
	switch leg {
	case LegHost:
		if e.cfg.Host == nil {
			return ErrEnforcementNoChannel
		}
		rc, err := e.enforceHost(ctx, c.TargetID, EnforceRequest{
			Op:      EnforceRollback,
			ID:      id,
			Backend: validHostBackendReceipt(receipts),
		})
		if err != nil {
			return err
		}
		if !rc.OK() {
			return fmt.Errorf("kyuu-enforce refused rollback: %s", rc.Error)
		}
	case LegEdge:
		if e.cfg.Edge == nil {
			return ErrEnforcementNoChannel
		}
		return e.cfg.Edge.RevokeIP(ctx, BlockIPSpec{IP: c.Block.Source, UseCloudflareEdge: true}, legReceipt(receipts, LegEdge))
	case LegAIApp:
		if e.cfg.AIApps == nil {
			return ErrEnforcementNoChannel
		}
		r := legReceipt(receipts, LegAIApp)
		if c.ChatItem != nil {
			return e.cfg.AIApps.RestoreChatUIItem(ctx, *c.ChatItem, r)
		}
		return e.cfg.AIApps.UnblockGatewayKey(ctx, *c.GatewayKey, r)
	}
	return nil
}

func (e *Enforcer) renewLocked(ctx context.Context, rec core.EnforcementRecord, c Candidate, now time.Time) (*EnforcementOutcome, error) {
	d := Classify(c, e.cfg.Classifier)
	if d.Verdict == VerdictDeny {
		return nil, nil
	}
	expires := now.Add(e.cfg.DefaultTTL)
	if err := e.ledger(LedgerEnforcementDispatched, e.cfg.Actor, rec, map[string]string{"op": "renew", "expires_at": expires.Format(time.RFC3339)}); err != nil {
		return nil, err
	}
	for _, leg := range rec.Channels {
		if leg != LegHost {
			continue
		}
		meta, err := e.applyLeg(ctx, leg, rec, c, EnforceRenew, expires, now)
		if err != nil {
			rec.Error = core.SanitizeUntrustedText("renew: "+err.Error(), 240)
			rec.UpdatedAt = now
			_ = e.cfg.Store.PutEnforcementRecord(ctx, rec)
			return nil, fmt.Errorf("containment: renew %s: %w", rec.ID, err)
		}
		if rec.Receipts == nil {
			rec.Receipts = make(map[string]string)
		}
		for k, v := range meta {
			rec.Receipts[k] = v
		}
	}
	if raw, err := json.Marshal(c); err == nil {
		rec.Candidate = string(raw)
	}
	rec.ExpiresAt = &expires
	rec.RenewedAt = timePtr(now)
	rec.Error = ""
	rec.UpdatedAt = now
	if err := e.save(ctx, &rec, LedgerEnforcementRenewed, e.cfg.Actor, nil); err != nil {
		return nil, err
	}
	return &EnforcementOutcome{Event: EventRenewed, Record: rec, Decision: d}, nil
}

func (e *Enforcer) expireLocked(ctx context.Context, rec *core.EnforcementRecord, now time.Time) error {
	c, err := DecodeCandidate(*rec)
	var errs []string
	if err == nil {
		for i := len(rec.Channels) - 1; i >= 0; i-- {
			if uerr := e.undoLeg(ctx, rec.Channels[i], rec.ID, c, rec.Receipts); uerr != nil {
				errs = append(errs, rec.Channels[i]+": "+uerr.Error())
			}
		}
	} else {
		errs = append(errs, err.Error())
	}
	rec.Status = core.EnforcementExpired
	rec.Error = core.SanitizeUntrustedText(strings.Join(errs, "; "), 240)
	rec.UpdatedAt = now
	if err := e.save(ctx, rec, LedgerEnforcementExpired, e.cfg.Actor, nil); err != nil {
		return fmt.Errorf("containment: persist expiry %s: %w", rec.ID, err)
	}
	return nil
}

func (e *Enforcer) finishPending(ctx context.Context, rec *core.EnforcementRecord, status core.EnforcementStatus, action, actor, channel string, now time.Time) error {
	prev := *rec
	rec.Status = status
	rec.UpdatedAt = now
	rec.Actor = actor
	switch status {
	case core.EnforcementRejected:
		rec.ExpiresAt = timePtr(now.Add(e.cfg.MaxTTL))
	default:
		rec.ExpiresAt = timePtr(now)
	}
	details := map[string]string{}
	if channel != "" {
		details["channel"] = channel
	}
	// Another process can approve or close the action between the read and this write.
	ok, err := swapRecord(ctx, e.cfg.Store, *rec, prev)
	if err == nil && !ok {
		err = fmt.Errorf("%w: %s changed meanwhile", ErrEnforcementNotPending, rec.ID)
	}
	if err != nil {
		*rec = prev
		return err
	}
	return e.ledger(action, actor, *rec, details)
}

// Approve executes a pending action after re-checking deny rules and anti-lockout guards.
func (e *Enforcer) Approve(ctx context.Context, idOrPrefix, actor, channel string) (core.EnforcementRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	if rec.Kind == string(ActionWAFRule) {
		return e.approveWAFLocked(ctx, rec, actor, channel)
	}
	if rec.Status != core.EnforcementPending {
		return rec, ErrEnforcementNotPending
	}
	now := e.now()
	if !before(rec.ExpiresAt, now) {
		_ = e.finishPending(ctx, &rec, core.EnforcementApprovalExpired, LedgerEnforcementApprovalExpired, e.cfg.Actor, "", now)
		return rec, ErrEnforcementApprovalExpired
	}
	mode, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return rec, err
	}
	if mode != ModeAuto && mode != ModeApproveOnly {
		return rec, ErrEnforcementPaused
	}
	c, err := DecodeCandidate(rec)
	if err != nil {
		return rec, err
	}
	if d := Classify(c, e.cfg.Classifier); d.Verdict == VerdictDeny {
		rec.Status = core.EnforcementRefused
		rec.Verdict, rec.Reason, rec.Rule = string(d.Verdict), d.Reason, d.Rule
		rec.ExpiresAt = timePtr(now.Add(e.cfg.DefaultTTL))
		rec.UpdatedAt = now
		_ = e.save(ctx, &rec, LedgerEnforcementRefused, actor, map[string]string{"on": "approval"})
		return rec, ErrEnforcementRefused
	}
	legs := e.legs(c)
	if len(legs) == 0 {
		return rec, ErrEnforcementNoChannel
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	if err := e.ledger(LedgerEnforcementApproved, actor, rec, map[string]string{"channel": firstNonEmpty(channel, "cli")}); err != nil {
		return rec, err
	}
	_, err = e.executeLocked(ctx, &rec, c, legs, actor, now)
	return rec, err
}

// approveWAFLocked approves a queued WAF rule. The observe and dry_run modes refuse it like any other action.
func (e *Enforcer) approveWAFLocked(ctx context.Context, rec core.EnforcementRecord, actor, channel string) (core.EnforcementRecord, error) {
	mode, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return rec, err
	}
	if mode != ModeAuto && mode != ModeApproveOnly {
		return rec, ErrEnforcementPaused
	}
	if e.cfg.WAFRules == nil {
		return rec, errWAFRulesUnavailable(rec.ID)
	}
	wasPending := rec.Status == core.EnforcementPending
	res, err := e.cfg.WAFRules.ApproveWAFRule(ctx, rec.ID, actor, channel)
	if res.Record.ID != "" {
		rec = res.Record
	}
	if res.Requeued != nil {
		next := *res.Requeued
		next.Summary = core.SanitizeUntrustedText("Replaces "+rec.ID+", which was not applied because its rule changed under the current configuration. "+next.Summary, 200)
		e.notify(ctx, next, "pending")
	}
	if wasPending && rec.Status == core.EnforcementActive {
		e.notify(ctx, rec, "executed")
	}
	return rec, err
}

func errWAFRulesUnavailable(id string) error {
	return fmt.Errorf("%w: waf_rule action %s cannot be changed here: this process has no WAF controller", ErrEnforcementInvalid, id)
}

// Reject closes a pending action. The same action is not proposed again until max_ttl has passed.
func (e *Enforcer) Reject(ctx context.Context, idOrPrefix, actor, channel string) (core.EnforcementRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	if rec.Kind == string(ActionWAFRule) && rec.Status == core.EnforcementApplying && e.cfg.WAFRules != nil {
		if rec, err = e.cfg.WAFRules.SettleWAFRule(ctx, rec.ID); err != nil {
			return rec, err
		}
	}
	if rec.Status != core.EnforcementPending {
		return rec, ErrEnforcementNotPending
	}
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	err = e.finishPending(ctx, &rec, core.EnforcementRejected, LedgerEnforcementRejected, actor, firstNonEmpty(channel, "cli"), e.now())
	return rec, err
}

// Rollback reverts an active action now. A manual rollback keeps the same action from being executed
// again until max_ttl has passed.
func (e *Enforcer) Rollback(ctx context.Context, idOrPrefix, actor string) (core.EnforcementRecord, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.cfg.Store.GetEnforcementRecord(ctx, idOrPrefix)
	if err != nil {
		return core.EnforcementRecord{}, err
	}
	if rec.Kind == string(ActionWAFRule) && (rec.Status == core.EnforcementActive || rec.Status == core.EnforcementApplying) {
		if e.cfg.WAFRules == nil {
			return rec, errWAFRulesUnavailable(rec.ID)
		}
		return e.cfg.WAFRules.RollbackWAFRule(ctx, rec.ID, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "manual")
	}
	if rec.Status != core.EnforcementActive {
		return rec, ErrEnforcementNotActive
	}
	err = e.rollbackLocked(ctx, &rec, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "manual", e.now().Add(e.cfg.MaxTTL))
	return rec, err
}

func (e *Enforcer) rollbackLocked(ctx context.Context, rec *core.EnforcementRecord, actor, why string, quietUntil time.Time) error {
	c, err := DecodeCandidate(*rec)
	if err != nil {
		return err
	}
	now := e.now()
	if err := e.ledger(LedgerEnforcementDispatched, actor, *rec, map[string]string{"op": "rollback", "why": why}); err != nil {
		return err
	}
	var errs []string
	for i := len(rec.Channels) - 1; i >= 0; i-- {
		if uerr := e.undoLeg(ctx, rec.Channels[i], rec.ID, c, rec.Receipts); uerr != nil {
			errs = append(errs, rec.Channels[i]+": "+uerr.Error())
		}
	}
	rec.UpdatedAt = now
	if len(errs) > 0 {
		rec.Error = core.SanitizeUntrustedText("rollback: "+strings.Join(errs, "; "), 240)
		_ = e.cfg.Store.PutEnforcementRecord(ctx, *rec)
		return fmt.Errorf("containment: rollback %s: %s", rec.ID, strings.Join(errs, "; "))
	}
	rec.Status = core.EnforcementRolledBack
	rec.Actor = actor
	rec.Error = ""
	rec.ExpiresAt = timePtr(quietUntil)
	return e.save(ctx, rec, LedgerEnforcementRolledBack, actor, map[string]string{"why": why})
}

// OffReport summarizes `kyuu enforce off`.
type OffReport struct {
	RolledBack []string `json:"rolled_back,omitempty"`
	Cancelled  []string `json:"cancelled,omitempty"`
	Cleared    []string `json:"cleared_targets,omitempty"`
	Errors     []string `json:"errors,omitempty"`
}

// Off is the emergency stop: switch the runtime mode to observe, roll back every active action, cancel
// pending approvals, and remove the KYUU chains on every target with the write channel.
func (e *Enforcer) Off(ctx context.Context, actor string) (OffReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var rep OffReport
	actor = firstNonEmpty(strings.TrimSpace(actor), "unknown")
	if err := e.overrideModeLocked(ctx, string(ModeObserve), ModeObserve, actor, "off"); err != nil {
		return rep, err
	}
	now := e.now()
	active, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementActive, core.EnforcementApplying}})
	if err != nil {
		return rep, err
	}
	for i := range active {
		if active[i].Kind == string(ActionWAFRule) {
			if e.cfg.WAFRules == nil {
				continue
			}
			if _, err := e.cfg.WAFRules.RollbackWAFRule(ctx, active[i].ID, actor, "off"); err != nil {
				rep.Errors = append(rep.Errors, active[i].ID+": "+err.Error())
			} else {
				rep.RolledBack = append(rep.RolledBack, active[i].ID)
			}
			continue
		}
		if err := e.rollbackLocked(ctx, &active[i], actor, "off", now); err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			continue
		}
		rep.RolledBack = append(rep.RolledBack, active[i].ID)
	}
	pending, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending}})
	if err != nil {
		return rep, err
	}
	for i := range pending {
		prev := pending[i]
		pending[i].Status = core.EnforcementRejected
		pending[i].Actor = actor
		pending[i].ExpiresAt = timePtr(now)
		pending[i].UpdatedAt = now
		ok, err := swapRecord(ctx, e.cfg.Store, pending[i], prev)
		if err == nil && !ok {
			err = fmt.Errorf("%w: %s changed meanwhile", ErrEnforcementNotPending, prev.ID)
		}
		if err == nil {
			err = e.ledger(LedgerEnforcementRejected, actor, pending[i], map[string]string{"why": "off"})
		}
		if err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			continue
		}
		rep.Cancelled = append(rep.Cancelled, pending[i].ID)
	}
	targets := append([]string(nil), e.cfg.OffTargets...)
	sort.Strings(targets)
	for _, t := range targets {
		if e.cfg.Host == nil || !e.cfg.Host.Available(t) {
			continue
		}
		if _, err := e.cfg.Ledger.Append(LedgerEnforcementDispatched, actor, t, map[string]string{"op": "off"}); err != nil {
			return rep, err
		}
		rc, err := e.cfg.Host.Enforce(ctx, t, EnforceRequest{Op: EnforceOff})
		if err == nil && !rc.OK() {
			err = fmt.Errorf("kyuu-enforce refused off: %s", rc.Error)
		}
		if err != nil {
			rep.Errors = append(rep.Errors, t+": "+err.Error())
			continue
		}
		rep.Cleared = append(rep.Cleared, t)
	}
	return rep, nil
}

// On clears the runtime mode set by Off or SetMode and returns to the configured mode.
func (e *Enforcer) On(ctx context.Context, actor string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.overrideModeLocked(ctx, "", e.cfg.Mode, actor, "on")
}

// ExpireDue closes pending approvals past their deadline and removes active actions past their expiry.
func (e *Enforcer) ExpireDue(ctx context.Context) (EnforcementReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var rep EnforcementReport
	now := e.now()
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{Statuses: []core.EnforcementStatus{core.EnforcementPending, core.EnforcementActive}})
	if err != nil {
		return rep, err
	}
	if e.cfg.WAFRules != nil {
		waf, werr := e.cfg.WAFRules.ExpireWAFRules(ctx)
		rep.Outcomes = append(rep.Outcomes, waf.Outcomes...)
		rep.Errors = append(rep.Errors, waf.Errors...)
		if werr != nil {
			rep.Errors = append(rep.Errors, "waf_rule: "+werr.Error())
		}
	}
	for i := range recs {
		rec := recs[i]
		if rec.Kind == string(ActionWAFRule) {
			continue
		}
		if rec.ExpiresAt == nil || now.Before(*rec.ExpiresAt) {
			continue
		}
		if rec.Status == core.EnforcementPending {
			if err := e.finishPending(ctx, &rec, core.EnforcementApprovalExpired, LedgerEnforcementApprovalExpired, e.cfg.Actor, "", now); err != nil {
				rep.Errors = append(rep.Errors, err.Error())
			}
			rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(core.EnforcementApprovalExpired), Record: rec})
			continue
		}
		if err := e.expireLocked(ctx, &rec, now); err != nil {
			rep.Errors = append(rep.Errors, err.Error())
			continue
		}
		rep.Outcomes = append(rep.Outcomes, EnforcementOutcome{Event: string(core.EnforcementExpired), Record: rec})
	}
	return rep, nil
}

// EnforcementStatusReport summarizes enforcement state for `kyuu enforce status`.
type EnforcementStatusReport struct {
	ConfiguredMode Mode           `json:"configured_mode"`
	EffectiveMode  Mode           `json:"effective_mode"`
	Stopped        bool           `json:"stopped"`
	Pending        int            `json:"pending"`
	Active         int            `json:"active"`
	HostChannel    string         `json:"host_channel,omitempty"`
	ChannelTargets []string       `json:"channel_targets,omitempty"`
	Edge           bool           `json:"edge"`
	AIApps         bool           `json:"ai_apps"`
	Counts         map[string]int `json:"counts,omitempty"`
}

// Status reports modes, channels and record counts.
func (e *Enforcer) Status(ctx context.Context) (EnforcementStatusReport, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	mode, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return EnforcementStatusReport{}, err
	}
	rep := EnforcementStatusReport{
		ConfiguredMode: e.cfg.Mode,
		EffectiveMode:  mode,
		Stopped:        mode == ModeObserve && e.cfg.Mode != ModeObserve,
		Edge:           e.cfg.Edge != nil,
		AIApps:         e.cfg.AIApps != nil,
		Counts:         make(map[string]int),
	}
	if e.cfg.Host != nil {
		rep.HostChannel = e.cfg.Host.Name()
		for _, t := range e.cfg.OffTargets {
			if e.cfg.Host.Available(t) {
				rep.ChannelTargets = append(rep.ChannelTargets, t)
			}
		}
		sort.Strings(rep.ChannelTargets)
	}
	recs, err := e.cfg.Store.ListEnforcementRecords(ctx, core.EnforcementFilter{})
	if err != nil {
		return rep, err
	}
	for _, r := range recs {
		rep.Counts[string(r.Status)]++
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
	e.mu.Lock()
	defer e.mu.Unlock()

	mode, err := e.effectiveModeLocked(ctx)
	if err != nil {
		return EnforcementOutcome{}, err
	}
	if ov := Mode(strings.ToLower(strings.TrimSpace(string(modeOverride)))); ov != "" {
		ovRank, ok := modeRestrictiveness(ov)
		if !ok {
			return EnforcementOutcome{}, fmt.Errorf("%w: unsupported mode override %q", ErrEnforcementInvalid, modeOverride)
		}
		baseRank, _ := modeRestrictiveness(mode)
		if ovRank > baseRank {
			mode = ov
		}
	}
	now := e.now()
	effectiveTTL := e.cfg.DefaultTTL
	if ttl > 0 {
		if ttl > e.cfg.MaxTTL {
			return EnforcementOutcome{}, fmt.Errorf("%w: ttl %s exceeds policy max %s", ErrEnforcementInvalid, ttl, e.cfg.MaxTTL)
		}
		effectiveTTL = ttl
	}
	cleanActor := firstNonEmpty(strings.TrimSpace(actor), e.cfg.Actor)
	legs := e.legs(c)
	d := Classify(c, e.cfg.Classifier)
	rec, err := e.newRecord(c, d, now)
	if err != nil {
		return EnforcementOutcome{}, err
	}
	rec.Actor = cleanActor
	status := plannedStatus(mode, d, len(legs) > 0)

	switch status {
	case core.EnforcementRefused:
		rec.Status = status
		rec.ExpiresAt = timePtr(now.Add(effectiveTTL))
		if err := e.save(ctx, &rec, LedgerEnforcementRefused, cleanActor, map[string]string{"mode": string(mode)}); err != nil {
			return EnforcementOutcome{Event: EventRefused, Record: rec, Decision: d}, err
		}
		return EnforcementOutcome{Event: EventRefused, Record: rec, Decision: d}, nil
	case core.EnforcementDrafted, core.EnforcementSimulated:
		rec.Status = status
		if len(legs) == 0 && mode == ModeAuto {
			rec.Error = "no execution channel"
		}
		rec.ExpiresAt = timePtr(now.Add(effectiveTTL))
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(effectiveTTL))
		action, ev := LedgerEnforcementDrafted, EventDrafted
		if status == core.EnforcementSimulated {
			action, ev = LedgerEnforcementSimulated, EventSimulated
		}
		if err := e.save(ctx, &rec, action, cleanActor, map[string]string{"mode": string(mode), "channels": strings.Join(legs, ",")}); err != nil {
			return EnforcementOutcome{Event: ev, Record: rec, Decision: d}, err
		}
		return EnforcementOutcome{Event: ev, Record: rec, Decision: d}, nil
	case core.EnforcementPending:
		rec.Status = status
		rec.Channels = legs
		rec.ExpiresAt = timePtr(now.Add(e.cfg.ApprovalTTL))
		rec.RuleTTL = max(ttl, 0)
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(effectiveTTL))
		if err := e.save(ctx, &rec, LedgerEnforcementQueued, cleanActor, map[string]string{"channels": strings.Join(legs, ",")}); err != nil {
			return EnforcementOutcome{Event: EventQueued, Record: rec, Decision: d}, err
		}
		e.notify(ctx, rec, "pending")
		return EnforcementOutcome{Event: EventQueued, Record: rec, Decision: d}, nil
	case core.EnforcementActive:
		if mode != ModeAuto {
			rec.Status = core.EnforcementDrafted
			rec.ExpiresAt = timePtr(now.Add(effectiveTTL))
			rec.DraftDir = e.writeDrafts(rec, c, now.Add(effectiveTTL))
			if err := e.save(ctx, &rec, LedgerEnforcementDrafted, cleanActor, map[string]string{"mode": string(mode), "channels": strings.Join(legs, ",")}); err != nil {
				return EnforcementOutcome{Event: EventDrafted, Record: rec, Decision: d}, err
			}
			return EnforcementOutcome{Event: EventDrafted, Record: rec, Decision: d}, nil
		}
		rec.DraftDir = e.writeDrafts(rec, c, now.Add(effectiveTTL))
		ev, err := e.executeDirectLocked(ctx, &rec, c, legs, cleanActor, backend, effectiveTTL, now)
		return EnforcementOutcome{Event: ev, Record: rec, Decision: d}, err
	default:
		return EnforcementOutcome{Event: EventFailed, Record: rec, Decision: d}, fmt.Errorf("%w: unexpected planned status %q", ErrEnforcementInvalid, status)
	}
}

func (e *Enforcer) executeDirectLocked(ctx context.Context, rec *core.EnforcementRecord, c Candidate, legs []string, actor, backend string, ttl time.Duration, now time.Time) (string, error) {
	if len(legs) == 0 {
		return EventFailed, ErrEnforcementNoChannel
	}
	var expires *time.Time
	ruleExpiry := now.Add(ttl)
	if c.Expiring() {
		expires = timePtr(ruleExpiry)
	}
	rec.Channels = legs
	rec.Actor = actor
	if err := e.ledger(LedgerEnforcementDispatched, actor, *rec, map[string]string{"op": "apply", "channels": strings.Join(legs, ","), "expires_at": formatPtr(expires)}); err != nil {
		return EventFailed, err
	}
	receipts := make(map[string]string)
	var done []string
	for _, leg := range legs {
		var meta map[string]string
		var err error
		if leg == LegHost && strings.TrimSpace(backend) != "" {
			hreq := e.hostRequest(rec.ID, c, EnforceApply, ruleExpiry)
			hreq.Backend = strings.TrimSpace(backend)
			rc, herr := e.enforceHost(ctx, c.TargetID, hreq)
			if herr != nil {
				err = herr
			} else if !rc.OK() {
				err = fmt.Errorf("kyuu-enforce refused: %s", rc.Error)
			} else {
				meta = map[string]string{
					"host.channel":     e.cfg.Host.Name(),
					"host.backend":     firstNonEmpty(rc.Backend, hreq.Backend),
					"host.rules":       strconv.Itoa(rc.Rules),
					"host.families":    rc.Families,
					"host.docker_user": rc.DockerUser,
				}
			}
		} else {
			meta, err = e.applyLeg(ctx, leg, *rec, c, EnforceApply, ruleExpiry, now)
		}
		if err != nil {
			for i := len(done) - 1; i >= 0; i-- {
				_ = e.undoLeg(ctx, done[i], rec.ID, c, receipts)
			}
			rec.Status = core.EnforcementFailed
			rec.Error = core.SanitizeUntrustedText(leg+": "+err.Error(), 240)
			rec.ExpiresAt = timePtr(now.Add(failedRetryAfter))
			rec.UpdatedAt = now
			if serr := e.save(ctx, rec, LedgerEnforcementFailed, actor, nil); serr != nil {
				return EventFailed, serr
			}
			return EventFailed, fmt.Errorf("containment: %s leg: %w", leg, err)
		}
		for k, v := range meta {
			receipts[k] = v
		}
		done = append(done, leg)
	}
	rec.Status = core.EnforcementActive
	rec.Receipts = receipts
	rec.ExpiresAt = expires
	rec.Error = ""
	rec.UpdatedAt = now
	if err := e.save(ctx, rec, LedgerEnforcementExecuted, actor, map[string]string{"channels": strings.Join(legs, ",")}); err != nil {
		return EventExecuted, err
	}
	e.notify(ctx, *rec, "executed")
	return EventExecuted, nil
}

func formatPtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (e *Enforcer) save(ctx context.Context, rec *core.EnforcementRecord, action, actor string, extra map[string]string) error {
	if err := e.cfg.Store.PutEnforcementRecord(ctx, *rec); err != nil {
		return err
	}
	return e.ledger(action, actor, *rec, extra)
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
	_, err := e.cfg.Ledger.Append(action, actor, firstNonEmpty(rec.TargetID, "edge")+" "+rec.Subject, details)
	return err
}

func (e *Enforcer) notify(ctx context.Context, rec core.EnforcementRecord, event string) {
	if e.cfg.Notify == nil {
		return
	}
	e.cfg.Notify(ctx, core.EnforcementNotice{
		ActionID:  rec.ID,
		Event:     event,
		Kind:      rec.Kind,
		TargetID:  rec.TargetID,
		Subject:   rec.Subject,
		Summary:   rec.Summary,
		Reason:    rec.Reason,
		Severity:  rec.Severity,
		ExpiresAt: rec.ExpiresAt,
	})
}

func (e *Enforcer) writeDrafts(rec core.EnforcementRecord, c Candidate, expires time.Time) string {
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
			contain, rollback, err = RenderHostDraft(e.hostRequest(rec.ID, c, EnforceApply, expires), header)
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
