package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// KYUU blocks no address by itself from which the people work who run the servers. It knows such an address by an SSH
// login with a key, by the use of its console, or because a person added it. Any login counts while it is open. One with a
// password does not count afterwards, because an attacker can have guessed the password.
const (
	// ownerFor is how long an address counts after it was last seen.
	ownerFor = 30 * 24 * time.Hour
	// visitorsFor is the same for an address of many visitors, which are there every day.
	visitorsFor = 24 * time.Hour
	// loginsEvery is how often a server without rules is asked who logged in.
	loginsEvery = 15 * time.Minute
	// loginsOverlap is longer than a request takes, so that no login falls between two readings.
	loginsOverlap = 5 * time.Minute

	receiptOwners = "host.owners"
)

// askAbout is the reason why a person decides on an action against an address on the list.
func askAbout(o *core.Owner) string {
	switch {
	case o.How == core.SeenVisitors:
		return string(core.AskVisitorsAddress)
	case o.Guess():
		return string(core.AskMaybeOwner)
	}
	return string(core.AskOwnerAddress)
}

// Owners lists the addresses of the owner, last seen first. Those that a person removed are among them, marked.
func (e *Enforcer) Owners(ctx context.Context) ([]core.Owner, error) {
	return e.ownersAt(ctx, core.ServerCheck{})
}

// ownersAt is Owners with a reading of a server that is not stored yet.
func (e *Enforcer) ownersAt(ctx context.Context, fresh core.ServerCheck) ([]core.Owner, error) {
	now := e.now()
	owners, err := e.cfg.Store.Owners(ctx)
	if err != nil {
		return nil, err
	}
	owners = slices.DeleteFunc(owners, func(o core.Owner) bool {
		if o.How == core.SeenVisitors && !o.Removed {
			return o.LastSeen.Before(now.Add(-visitorsFor))
		}
		return o.LastSeen.Before(now.Add(-ownerFor)) && (o.How != core.OwnerByHand || o.Removed)
	})
	checks, err := e.Checks(ctx)
	if err != nil {
		return nil, err
	}
	open := fresh.LoggedIn
	for _, ck := range checks {
		// Of a server that has not answered for a while, nobody knows who is logged in.
		if ck.Server != fresh.Server && now.Sub(ck.At).Abs() < 2*loginsEvery {
			open = append(open, ck.LoggedIn...)
		}
	}
	if e.cfg.Servers != nil {
		servers, err := e.cfg.Servers(ctx)
		if err != nil {
			return nil, err
		}
		open = append(open, servers...)
	}
	for _, o := range open {
		if !slices.ContainsFunc(owners, func(known core.Owner) bool { return known.Address == o.Address }) {
			owners = append(owners, o)
		}
	}
	return owners, nil
}

// ownerIn returns the entry of an address in one of the sources. The owner's come before those of visitors.
func ownerIn(owners []core.Owner, sources ...string) *core.Owner {
	var visitors *core.Owner
	for _, source := range sources {
		src, err := core.ParseAddrOrPrefix(source)
		if err != nil {
			continue
		}
		for _, o := range owners {
			if at, err := core.ParseAddrOrPrefix(o.Address); err != nil || o.Removed || !at.Overlaps(src) {
				continue
			}
			if o.How != core.SeenVisitors {
				return &o
			}
			visitors = &o
		}
	}
	return visitors
}

// blockedSources are the addresses that an action keeps out.
func blockedSources(rec core.EnforcementRecord) []string {
	if rec.Kind == string(ActionWAFRule) {
		var spec cloudflare.WAFRuleSpec
		if json.Unmarshal([]byte(rec.Candidate), &spec) != nil {
			return nil
		}
		return append(slices.Clone(spec.Predicate.SourceIPs), spec.Predicate.SourceCIDRs...)
	}
	if rec.Kind == string(ActionBlockSources) {
		return nil // the server leaves the owner out of a list, see spare
	}
	if c, err := DecodeCandidate(rec); err == nil && c.Block != nil {
		return []string{c.Block.Source}
	}
	return nil
}

// byItself reports whether KYUU acted without a person.
func (e *Enforcer) byItself(actor string) bool {
	return actor == "" || actor == e.cfg.Actor || isKYUUIdentity(actor)
}

// hitsOwner returns how an action is taken back that KYUU took by itself against an address on the list, else nil.
func (e *Enforcer) hitsOwner(rec core.EnforcementRecord, owners []core.Owner) *core.EnforcementUndo {
	if !e.byItself(rec.Actor) {
		return nil
	}
	o := ownerIn(owners, blockedSources(rec)...)
	if o == nil {
		return nil
	}
	return &core.EnforcementUndo{
		Status: core.EnforcementRolledBack, Actor: e.cfg.Actor, Why: core.EndedOwner, Error: o.Whose(), QuietUntil: timePtr(e.now()),
	}
}

// spare lets a request leave the owner alone, and returns for which addresses. What they have open from inside a blocked
// network goes on, and a port that is closed or limited stays open to them. Whoever blocks this very address wants what is
// open there to end. A limit counts by address, so it also leaves out those that stand for many visitors. A login with a
// password opens no port, and neither does a server.
func spare(req *EnforceRequest, owners []core.Owner) []string {
	src, _ := core.ParseAddrOrPrefix(req.Src)
	onList := covers(req.Sources)
	var spared []string
	for _, o := range owners {
		at, err := core.ParseAddrOrPrefix(o.Address)
		if err != nil || o.Removed || req.Kind != ActionBlockSources &&
			(o.How == core.SeenVisitors && req.Kind != ActionRateLimitPort || (o.Guess() || o.How == core.OwnerServer) && req.Kind != ActionBlockSource) {
			continue
		}
		list, most := &req.Allow, MaxEnforceAllows
		switch req.Kind {
		case ActionBlockSource:
			if list = &req.Owners; !src.Overlaps(at) || src.Bits() >= at.Bits() {
				continue
			}
		case ActionBlockSources:
			if list, most = &req.Owners, maxListAllows; !onList(at) {
				continue
			}
		case ActionRestrictServicePort, ActionRateLimitPort:
		default:
			continue
		}
		if len(*list) < most && !slices.Contains(*list, at.String()) {
			*list = append(*list, at.String())
			spared = append(spared, o.Address)
		}
	}
	for _, p := range core.CloudflareNetworks {
		if req.Kind == ActionRateLimitPort && len(req.Allow) < MaxEnforceAllows {
			req.Allow = append(req.Allow, p.String())
		}
	}
	return spared
}

// spares reports whether the rules of an action, as they are on the server, leave alone every address that they would
// leave alone now.
func (e *Enforcer) spares(rec core.EnforcementRecord, owners []core.Owner) bool {
	c, err := DecodeCandidate(rec)
	if err != nil {
		return true
	}
	req := e.hostRequest(rec, c, EnforceApply)
	then := strings.Split(rec.Receipts[receiptOwners], ",")
	return !slices.ContainsFunc(spare(&req, owners), func(at string) bool { return !slices.Contains(then, at) })
}

// readServer reads the rules on a server and who logged in there since the last time.
func (e *Enforcer) readServer(ctx context.Context, ck *core.ServerCheck) (EnforceReceipt, error) {
	now := e.now()
	since := now.Sub(ck.LoginsAt) + loginsOverlap
	if since < loginsOverlap || since > ownerFor {
		since = ownerFor // the first time, or a clock was changed
	}
	rc, err := e.ask(ctx, ck.Server, EnforceRequest{Op: EnforceLogins, Since: since})
	if rc.Error == "invalid_op" {
		ck.LoggedIn, ck.LoginsError = nil, ErrEnforceScriptOld.Error()
		return e.ask(ctx, ck.Server, EnforceRequest{Op: EnforceList})
	}
	if err != nil {
		return rc, err
	}
	ck.LoggedIn, ck.LoginsError = nil, ""
	for _, l := range rc.Logins {
		address, ok := core.OwnerAddress(l.Addr)
		if !ok {
			continue
		}
		o := core.Owner{Address: address, How: l.How, Account: l.Account, Server: ck.Server, FirstSeen: now.Add(-l.Ago), LastSeen: now}
		if l.How != core.OwnerByKey {
			ck.LoggedIn = append(ck.LoggedIn, o)
			continue
		}
		if !l.Open {
			o.LastSeen = o.FirstSeen
		}
		if err := e.cfg.Store.SeeOwner(ctx, o); err != nil {
			return rc, err
		}
	}
	switch {
	case !rc.LoginsRead.Log:
		ck.LoginsError = "the journal of sshd could not be read"
	case !rc.LoginsRead.Open:
		ck.LoginsError = "ss shows no connections of sshd"
	}
	if rc.LoginsRead.Log {
		ck.LoginsAt = now
	}
	return rc, nil
}

// AddOwner lists an address or a network as the owner's, because a person says so. It stays until a person removes it.
func (e *Enforcer) AddOwner(ctx context.Context, address, actor string) (core.Owner, error) {
	at, err := listedAs(address)
	if err != nil {
		return core.Owner{}, err
	}
	now := e.now()
	o := core.Owner{Address: at, How: core.OwnerByHand, FirstSeen: now, LastSeen: now}
	if err := e.cfg.Store.PutOwner(ctx, o); err != nil {
		return core.Owner{}, err
	}
	return o, e.noteOwner(LedgerOwnerAdded, actor, o)
}

// RemoveOwner takes an address off the list. It does not come back by itself while it is in use.
func (e *Enforcer) RemoveOwner(ctx context.Context, address, actor string) (core.Owner, error) {
	at, err := listedAs(address)
	if err != nil {
		return core.Owner{}, err
	}
	owners, err := e.Owners(ctx)
	if err != nil {
		return core.Owner{}, err
	}
	i := slices.IndexFunc(owners, func(o core.Owner) bool { return o.Address == at && !o.Removed })
	if i < 0 {
		return core.Owner{}, fmt.Errorf("%w: %s", ErrOwnerNotListed, at)
	}
	o := owners[i]
	o.Removed = true
	if err := e.cfg.Store.PutOwner(ctx, o); err != nil {
		return core.Owner{}, err
	}
	return o, e.noteOwner(LedgerOwnerRemoved, actor, o)
}

func (e *Enforcer) noteOwner(action, actor string, o core.Owner) error {
	_, err := writeLedger(e.cfg.Ledger, action, firstNonEmpty(strings.TrimSpace(actor), "unknown"), "enforcement", map[string]string{"address": o.Address, "how": o.How})
	return err
}

// OwnerNetwork reports whether AddOwner takes an address or a network.
func OwnerNetwork(raw string) bool {
	_, err := listedAs(raw)
	return err == nil
}

// ErrOwnerNotListed means that an address is not on the list of the owner's.
var ErrOwnerNotListed = errors.New("containment: this address is not listed as one of the owner's")

// listedAs reads the address or the network that a person entered.
func listedAs(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(raw); err == nil {
		if at, ok := core.OwnerAddress(addr); ok {
			return at, nil
		}
	} else if p, err := core.ParseAddrOrPrefix(raw); err == nil && p.Bits() >= map[bool]int{true: 16, false: 32}[p.Addr().Is4()] {
		return p.String(), nil
	}
	return "", invalidf("%q is not an address, nor a network of at most /16 (IPv4) or /32 (IPv6)", raw)
}
