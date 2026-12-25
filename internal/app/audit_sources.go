package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ad"
	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// PartialAuditError reports an audit round whose results were stored without one or more sources.
// RunAuditWithConfig returns it together with the report. Other commands that lose part of their input
// return it with their name in Task.
type PartialAuditError struct {
	Task   string // "audit" when empty
	Failed []core.SourceFailure
}

func (e *PartialAuditError) Error() string {
	const listed = 10
	var parts []string
	for _, f := range e.Failed[:min(listed, len(e.Failed))] {
		parts = append(parts, f.Label()+": "+f.Error)
	}
	if more := len(e.Failed) - listed; more > 0 {
		parts = append(parts, fmt.Sprintf("%d more", more))
	}
	return "app: " + cmp.Or(e.Task, "audit") + " incomplete: " + strings.Join(parts, "; ")
}

// sourceRef identifies one fact source of an audit round.
type sourceRef struct {
	kind      string // core.SourceKind*
	id        string // configured identifier shown to the operator
	collector string
	key       string // Asset.Host of the findings built from the source's facts
}

// crossSourceRules lists the built-in rules whose findings combine the named host's facts with
// facts from other sources, and the kinds of those other sources.
var crossSourceRules = map[string][]string{
	ad.RuleDisabledAccountSSHKeyLive:    {core.SourceKindAD},
	cloud.RuleOffboardedUserActiveCred:  {core.SourceKindIdP, core.SourceKindOrg, core.SourceKindCloud},
	egress.RuleAllowAllOutboundID:       {core.SourceKindCloud},
	identity.RuleOrphanSSHKey:           {core.SourceKindTrust, core.SourceKindOrg},
	identity.RuleOrphanSSHKeyPrivileged: {core.SourceKindTrust, core.SourceKindOrg},
	identity.RuleNoTrustBaseline:        {core.SourceKindTrust, core.SourceKindOrg},
}

// fatalSourceErrors still abort the audit when one source returns them: a missing Vault, Vault key,
// or credential reference is a configuration error, not a source outage.
var fatalSourceErrors = []error{
	security.ErrSecretNotFound,
	security.ErrVaultDecryptFailed,
	security.ErrCorruptedVault,
	security.ErrEmptyPassphrase,
	collectors.ErrVaultRequired,
	cloud.ErrMissingVault,
	cloud.ErrMissingVaultRef,
	cloudflare.ErrVaultRequired,
}

func isFatalSourceError(err error) bool {
	for _, target := range fatalSourceErrors {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// auditRound records which fact sources one audit round collected. With a nil *auditRound the
// first source error aborts collection.
type auditRound struct {
	failed      []core.SourceFailure
	failedKinds map[string]bool
	failedKeys  map[string]bool
	okKeys      map[string]bool
	collected   map[string]bool
	noSockets   map[string]bool // hosts collected without their listening sockets
	stale       map[string]bool // hosts with stored facts that this round did not renew
	gaps        map[string][]store.Gap
	facts       []core.Fact
}

func newAuditRound() *auditRound {
	return &auditRound{
		failedKinds: make(map[string]bool),
		failedKeys:  make(map[string]bool),
		okKeys:      make(map[string]bool),
		noSockets:   make(map[string]bool),
	}
}

// fail records err for src and returns nil. It returns the error instead when r is nil, the
// context is done, or err is a configuration or Vault error.
func (r *auditRound) fail(ctx context.Context, src sourceRef, err error) error {
	if r == nil {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	failure := core.NewSourceFailure(src.kind, src.id, src.collector, err)
	if isFatalSourceError(err) {
		return fmt.Errorf("app: %s: %w", failure.Label(), err)
	}
	r.failed = append(r.failed, failure)
	r.failedKinds[src.kind] = true
	r.failedKeys[src.key] = true
	return nil
}

// failFeeds records vulnerability feeds that could not be read.
func (r *auditRound) failFeeds(feeds []core.SourceFailure) {
	for _, f := range feeds {
		r.failed = append(r.failed, f)
		r.failedKinds[f.Kind] = true
	}
}

// checkSockets records a failure when the listening sockets of a collected target could not be
// read. The other facts of the target count as collected.
func (r *auditRound) checkSockets(target core.TargetConfig, facts []core.Fact) {
	if r == nil || !slices.ContainsFunc(facts, core.SocketsUncollected) {
		return
	}
	r.failed = append(r.failed, core.NewSourceFailure(core.SourceKindTarget, target.ID, string(target.Type), core.ErrSocketsNotRead))
	r.noSockets[target.ID] = true
}

// ok records a source collected without error.
func (r *auditRound) ok(key string) {
	if r != nil {
		r.okKeys[key] = true
	}
}

// finish fixes the hosts whose sources were all collected: the keys of sources that succeeded and
// the target IDs of the collected facts, minus every key with a failure.
func (r *auditRound) finish(facts []core.Fact) {
	if r == nil || len(r.failed) == 0 {
		return
	}
	r.collected = make(map[string]bool, len(r.okKeys))
	for k := range r.okKeys {
		r.collected[k] = true
	}
	for _, f := range facts {
		r.collected[f.TargetID] = true
	}
	for k := range r.failedKeys {
		delete(r.collected, k)
	}
}

// read returns the target IDs that this round has results of.
func (r *auditRound) read(facts []core.Fact) []string {
	ids := slices.Collect(maps.Keys(r.okKeys))
	for _, f := range facts {
		ids = append(ids, f.TargetID)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// compare looks up in st which hosts and parts of hosts this round missed.
func (r *auditRound) compare(ctx context.Context, st *store.Store, facts []core.Fact, now time.Time) error {
	stored, err := st.FactTargets(ctx)
	if err != nil {
		return err
	}
	read := r.read(facts)
	r.facts = facts
	r.stale = make(map[string]bool)
	for _, id := range stored {
		r.stale[id] = !slices.Contains(read, id)
	}
	r.gaps, err = st.TrackUnread(ctx, store.RunAudit, read, core.UnreadParts(facts), now)
	return err
}

// uncovered returns the hosts with stored facts that no source of this round stands for.
func (r *auditRound) uncovered() []string {
	var out []string
	for id, stale := range r.stale {
		if stale && !r.failedKeys[id] {
			out = append(out, id)
		}
	}
	return out
}

func (r *auditRound) failures() []core.SourceFailure {
	if r == nil {
		return nil
	}
	return r.failed
}

// crossInputFailed reports whether ruleID combines sources and one of them failed. Offline fact
// snapshots can describe any host, so their failure counts for every cross-source rule.
func (r *auditRound) crossInputFailed(ruleID string) bool {
	kinds, cross := crossSourceRules[ruleID]
	if !cross {
		return false
	}
	if r.failedKinds[core.SourceKindOffline] {
		return true
	}
	for _, kind := range kinds {
		if r.failedKinds[kind] {
			return true
		}
	}
	return false
}

// dropUncertain removes observed findings of cross-source rules with a failed input, so the
// stored finding keeps its status this round.
func (r *auditRound) dropUncertain(findings []core.Finding) []core.Finding {
	if r == nil || len(r.failed) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if !r.crossInputFailed(f.RuleID) {
			out = append(out, f)
		}
	}
	return out
}

// keepUnseen decides whether an active finding that this round did not observe keeps its status.
// It is marked fixed only when its Asset.Host was collected without error, including every part that
// the finding may come from, for a ZT-02 rule with its listening sockets, for a vulnerability with
// every feed, no offline snapshot failed, and, for a cross-source rule, no other input failed.
// Everything else keeps its status, so no false fixed state, ticket auto-close, or lapsed block
// renewal follows an outage. seen is when an audit saw the finding last.
func (r *auditRound) keepUnseen(f core.Finding, seen time.Time) bool {
	if r.failedKinds[core.SourceKindOffline] || r.crossInputFailed(f.RuleID) {
		return true
	}
	if r.failedKinds[core.SourceKindIntel] && f.Vuln != nil {
		return true
	}
	host := strings.TrimSpace(f.Asset.Host)
	if len(r.failed) > 0 && !r.collected[host] || r.noSockets[host] && strings.HasPrefix(f.RuleID, "zt02.") {
		return true
	}
	// Another machine tries the ports of the private network, and only if kyuu.yaml says so.
	if source, _ := f.Evidence["source_node"].(string); f.RuleID == ztv2.RuleZT04EastWestUnsegmented && r.stale[source] {
		return true
	}
	return r.stale[host] || missedSince(r.gaps[host], f, seen) || unknownFile(r.facts, f)
}
