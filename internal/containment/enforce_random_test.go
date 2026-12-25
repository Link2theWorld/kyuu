package containment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// move is one thing that happens to KYUU or its servers. It names servers and addresses and not actions, so that an
// order still makes sense when some of its moves are left out.
type move struct {
	kind   string
	server string
	addr   string
	port   int
	d      time.Duration
	// then happens in the middle of the move: before the at-th time that its process calls the server or changes one of
	// the records there. When then is nil the process dies at this point. Nothing comes in between while at is 0.
	at   int
	then *move
}

func (m move) String() string {
	words := []string{m.kind}
	for _, w := range []string{m.server, m.addr} {
		if w != "" {
			words = append(words, w)
		}
	}
	if m.port != 0 {
		words = append(words, "port "+strconv.Itoa(m.port))
	}
	if m.d != 0 {
		words = append(words, m.d.String())
	}
	switch {
	case m.at > 0 && m.then == nil:
		words = append(words, fmt.Sprintf("(dies at call %d)", m.at))
	case m.at > 0:
		words = append(words, fmt.Sprintf("(at call %d: %s)", m.at, m.then))
	}
	return strings.Join(words, " ")
}

const (
	playGateway = "203.0.113.66" // KYUU reaches web-1 through it
	playProxy   = "203.0.113.77" // the visitors of the shop on web-1 come from it
	playNetwork = "203.0.113.0/28"
	alice       = "cli:alice"
)

var playServers = []string{"web-1", "web-2"}

// playMoves are the moves by how often they come. Those of a person name the terminal as their actor.
var playMoves = []struct {
	often int
	kind  string
}{
	{12, "wait"}, {3, "reboot"}, {4, "network gone"}, {5, "network back"}, {4, "answer lost"}, {3, "request lost"}, {2, "refusal"},
	{2, "clock"}, {1, "halt"}, {2, "start"}, {2, "zone gone"}, {2, "zone back"}, {1, "zone answer lost"}, {1, "disk full"}, {2, "disk free"},
	{12, "decoy used"}, {8, "attack in log"}, {5, "decoy touched"}, {4, "open panel"}, {4, "port attacked"},
	{4, "block"}, {5, "approve"}, {2, "reject"}, {7, "undo"}, {3, "stop"}, {4, "resume"}, {1, "approve only"},
	{4, "key login"}, {2, "password login"}, {2, "logout"}, {2, "own"}, {2, "disown"},
}

func randomMove(r *rand.Rand, between bool) move {
	total := 0
	for _, k := range playMoves {
		total += k.often
	}
	n, m := r.IntN(total), move{}
	for _, k := range playMoves {
		if n -= k.often; n < 0 {
			m.kind = k.kind
			break
		}
	}
	pick := func(from ...string) string { return from[r.IntN(len(from))] }
	addrs := []string{"203.0.113.7", "203.0.113.7", "203.0.113.8", "203.0.113.9"}
	switch m.kind {
	case "wait":
		m.d = []time.Duration{time.Minute, time.Minute, 4 * time.Minute, 6 * time.Minute, 40 * time.Minute, 3 * time.Hour, 25 * time.Hour}[r.IntN(7)]
	case "clock":
		m.d = []time.Duration{-72 * time.Hour, -time.Hour, -2 * time.Minute, 2 * time.Minute, time.Hour, 72 * time.Hour}[r.IntN(6)]
	case "halt", "start", "zone gone", "zone back", "zone answer lost", "disk full", "disk free", "stop", "resume", "approve only":
	case "reboot", "network gone", "network back", "answer lost", "request lost", "refusal":
		m.server = pick(playServers...)
	case "open panel":
		m.server, m.port = pick(playServers...), 11434
	case "port attacked":
		m.server, m.port = pick(playServers...), 443
	case "decoy used", "attack in log", "decoy touched":
		m.server, m.addr = pick(playServers...), pick(append(addrs, playGateway, playProxy)...)
	case "block":
		m.server, m.addr, m.d = pick(playServers...), pick(append(addrs, playNetwork)...), []time.Duration{2 * time.Minute, time.Hour, 48 * time.Hour}[r.IntN(3)]
	case "approve", "reject", "undo":
		m.server = pick(playServers...)
		if m.addr = pick(append(addrs, playNetwork, "")...); m.addr == "" {
			m.port = []int{11434, 443}[r.IntN(2)]
		}
	case "key login", "password login", "logout":
		m.server, m.addr = pick(playServers...), pick(addrs...)
	case "own", "disown":
		m.addr = pick(addrs...)
	}
	if between && r.IntN(3) == 0 {
		if m.at = 1 + r.IntN(9); r.IntN(3) > 0 {
			then := randomMove(r, false)
			m.then = &then
		}
	}
	return m
}

func randomOrder(seed uint64) []move {
	r := rand.New(rand.NewPCG(seed, 0))
	order := make([]move, 4+r.IntN(22))
	for i := range order {
		order[i] = randomMove(r, true)
	}
	return order
}

// simZone is an account at Cloudflare. Its rules do not end by themselves.
type simZone struct {
	mu    sync.Mutex
	rules map[string]string // the address by action
	gone  bool
	lose  int // the next answers get lost after the change
}

func (z *simZone) change(edit func()) error {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.gone {
		return errors.New("dial tcp: no route to host")
	}
	if edit(); z.lose > 0 {
		z.lose--
		return &cloudflare.WAFWriteError{Err: errors.New("unexpected EOF")}
	}
	return nil
}

// mortalZone is the zone as one process of KYUU sees it.
type mortalZone struct {
	*simZone
	m *mortal
}

func (z mortalZone) Name() string  { return "zone" }
func (z mortalZone) Enabled() bool { return true }

func (z mortalZone) MitigateIP(_ context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	z.m.live()
	err := z.change(func() { z.rules[spec.RequestID] = spec.IP })
	z.m.live()
	return DriverReceipt{Driver: "zone", Metadata: map[string]string{"rule_id": spec.RequestID}}, err
}

func (z mortalZone) RevokeIP(_ context.Context, spec BlockIPSpec, _ DriverReceipt) error {
	z.m.live()
	err := z.change(func() { delete(z.rules, spec.RequestID) })
	z.m.live()
	return err
}

// simLedger is an audit ledger in memory.
type simLedger struct {
	mu   sync.Mutex
	full bool
	sent map[string]bool // the actions whose requests are on record
}

func (l *simLedger) Append(action, _, _ string, details map[string]string) (security.LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.full {
		return security.LedgerEntry{}, errors.New("no space left on device")
	}
	if action == LedgerEnforcementDispatched || action == LedgerEnforcementApproved {
		l.sent[details["id"]] = true
	}
	return security.LedgerEntry{Action: action}, nil
}

func (l *simLedger) List() ([]security.LedgerEntry, error) { return nil, nil }

// process is one KYUU: `kyuu serve`, or a command on the terminal.
type process struct {
	*mortal
	e       *Enforcer
	defence *HotDeployController // the automatic defence acts through it
}

// play is a world with KYUU in it.
type play struct {
	rules  ClassifierConfig
	world  *simWorld
	zone   *simZone
	ledger *simLedger
	store  *memEnforcementStore
	serve  *process
	halted bool // nobody starts kyuu serve again
	locked bool // kyuu serve can hold its locks, so that only another KYUU can do something at the same time
	ids    atomic.Int32

	// What the last move did.
	died, stopped, rebooted bool
	stop                    OffReport
	atStop                  map[string]core.EnforcementRecord // what was on record when the stop began
	// words are until when KYUU leaves an action to a person, by the clock of KYUU, and asked what a person wanted.
	words map[string]time.Time
	asked map[string]bool
}

func newPlay(rules ClassifierConfig) *play {
	p := &play{
		rules: rules, world: newSimWorld(time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC), playServers...),
		zone: &simZone{rules: make(map[string]string)}, ledger: &simLedger{sent: make(map[string]bool)}, store: newMemEnforcementStore(),
		words: make(map[string]time.Time), asked: make(map[string]bool),
	}
	web := p.world.servers["web-1"]
	web.cutsOff = blocksAddr(playGateway)
	web.sites = map[string]func([]EnforceRequest) int{"https://shop.example.com/": unless(blocksAddr(playProxy), 200, 502)}
	return p
}

// copy returns the same world once more, for a look at what would come. heal ends all trouble that is not of KYUU's making.
func (p *play) copy(heal bool) *play {
	c := &play{rules: p.rules, words: maps.Clone(p.words), asked: maps.Clone(p.asked)}
	c.ids.Store(p.ids.Load() + 0x800)
	c.world = &simWorld{now: p.world.now, ahead: p.world.ahead, servers: make(map[string]*simServer)}
	for name, s := range p.world.servers {
		n := *s
		n.rules, n.logins, n.last, n.during = make(map[string]*simRules), slices.Clone(s.logins), make(map[EnforceOp]EnforceRequest), nil
		for id, r := range s.rules {
			rules := *r
			n.rules[id] = &rules
		}
		if n.lost = maps.Clone(s.lost); heal {
			n.down, n.refuse, n.lose, n.lost = false, 0, 0, nil
		}
		c.world.servers[name] = &n
	}
	c.zone = &simZone{rules: maps.Clone(p.zone.rules)}
	c.ledger = &simLedger{sent: maps.Clone(p.ledger.sent)}
	if !heal {
		c.zone.gone, c.zone.lose, c.ledger.full = p.zone.gone, p.zone.lose, p.ledger.full
	}
	c.store = &memEnforcementStore{recs: maps.Clone(p.store.recs), order: slices.Clone(p.store.order), state: maps.Clone(p.store.state), owners: maps.Clone(p.store.owners)}
	return c
}

func (p *play) process() *process {
	m := &mortal{store: p.store, world: p.world}
	e, err := NewEnforcer(EnforcerConfig{
		Mode: ModeAuto, Classifier: p.rules, AllowCIDRs: []string{"198.51.100.0/24"},
		DefaultTTL: 24 * time.Hour, MaxTTL: MaxBlockTTL, ApprovalTTL: 24 * time.Hour,
		Store: m, Ledger: p.ledger, Host: m, Edge: mortalZone{p.zone, m}, OffTargets: playServers, Clock: p.world.clock,
		Sites: func(ctx context.Context, server string) map[string]int {
			m.live()
			return p.world.visit(ctx, server)
		},
		NewID: func() string { return fmt.Sprintf("enf_%04x00000000", p.ids.Add(1)) },
	})
	if err != nil {
		panic(err)
	}
	e.pause = 0
	defence, err := NewHotDeployController(HotDeployConfig{
		Mode: ModeAuto, AllowFirewallHotDeploy: true, Enforcer: e, Store: m, Ledger: p.ledger, Actor: "kyuu:auto-defense",
		DefaultTTL: 2 * time.Hour, ApprovalTTL: 24 * time.Hour, Clock: p.world.clock, NewID: e.cfg.NewID,
	})
	if err != nil {
		panic(err)
	}
	return &process{m, e, defence}
}

// by lets a process work, and what comes between happen on the way.
func (p *play) by(k *process, m move, work func(k *process)) {
	if m.at > 0 {
		var calls atomic.Int32
		k.between = func(server string, locked bool) {
			if m.server != "" && m.server != server || int(calls.Add(1)) != m.at {
				return
			}
			if m.then == nil {
				p.died = true
				k.die()
			}
			p.locked = locked
			p.happen(*m.then)
			p.locked = false
		}
		defer func() { k.between = nil }()
	}
	k.run(func() { work(k) })
}

// kyuu lets kyuu serve work, which systemd has started again when it died.
func (p *play) kyuu(m move, work func(k *process)) {
	switch {
	case p.halted:
	case p.locked:
		p.by(p.process(), m, work)
	default:
		if p.serve == nil || p.serve.dead.Load() {
			p.serve = p.process()
			p.by(p.serve, move{}, check)
		}
		p.by(p.serve, m, work)
	}
}

func check(k *process) { _, _ = k.e.ExpireDue(context.Background()) }

// terminal lets a person run a command.
func (p *play) terminal(m move, work func(e *Enforcer)) {
	p.by(p.process(), m, func(k *process) { work(k.e) })
}

// actions are the actions of a server and an address or a port that wait for a person, or are open.
func (p *play) actions(m move, open bool) (out []core.EnforcementRecord) {
	keys := []string{candidateKey(ActionBlockSource, m.server, m.addr)}
	if m.port != 0 {
		keys = []string{candidateKey(ActionRestrictServicePort, m.server, strconv.Itoa(m.port)), candidateKey(ActionRateLimitPort, m.server, "tcp", strconv.Itoa(m.port))}
	}
	p.store.mu.Lock()
	defer p.store.mu.Unlock()
	for _, id := range p.store.order {
		if r := p.store.recs[id]; slices.Contains(keys, r.Key) && (open && r.Open() || !open && r.Status == core.EnforcementPending) {
			out = append(out, r)
		}
	}
	return out
}

// happen makes a move.
func (p *play) happen(m move) {
	ctx, w := context.Background(), p.world
	server := func(edit func(s *simServer)) {
		w.mu.Lock()
		defer w.mu.Unlock()
		edit(w.servers[m.server])
	}
	defend := func(req FirewallHotDeployRequest) {
		req.TargetID, req.Severity, req.Confirmed = m.server, core.RiskHigh, true
		p.kyuu(m, func(k *process) { _, _ = k.defence.HotDeployFirewallRule(ctx, req) })
	}
	process := func(c Candidate) { p.kyuu(m, func(k *process) { _, _ = k.e.Process(ctx, []Candidate{c}) }) }
	switch m.kind {
	case "wait":
		// KYUU looks every minute. A longer time stands for a computer that sleeps.
		w.wait(min(m.d, time.Minute))
		p.kyuu(m, check)
		if m.d > time.Minute {
			w.wait(m.d - time.Minute)
			p.kyuu(move{}, check)
		}
	case "clock":
		w.mu.Lock()
		w.ahead += m.d
		w.mu.Unlock()
	case "reboot":
		w.reboot(m.server)
		p.rebooted = true
	case "network gone":
		server(func(s *simServer) { s.down = true })
	case "network back":
		server(func(s *simServer) { s.down, s.refuse, s.lost = false, 0, nil })
	case "answer lost", "request lost":
		server(func(s *simServer) {
			s.lost = map[EnforceOp]bool{}
			for _, op := range []EnforceOp{EnforceApply, EnforceRenew, EnforceRollback, EnforceOff} {
				s.lost[op] = m.kind == "answer lost"
			}
		})
	case "refusal":
		server(func(s *simServer) { s.refuse = 1 })
	case "zone gone", "zone back", "zone answer lost":
		p.zone.mu.Lock()
		p.zone.gone, p.zone.lose = m.kind == "zone gone", map[string]int{"zone answer lost": 1}[m.kind]
		p.zone.mu.Unlock()
	case "disk full", "disk free":
		p.ledger.mu.Lock()
		p.ledger.full = m.kind == "disk full"
		p.ledger.mu.Unlock()
	case "halt":
		p.halted, p.serve = true, nil
	case "start":
		p.halted = false
		p.kyuu(m, check)

	case "decoy used":
		process(blockCand(m.server, m.addr, true, true))
	case "attack in log":
		defend(FirewallHotDeployRequest{Kind: ActionBlockSource, Source: m.addr})
	case "decoy touched":
		defend(FirewallHotDeployRequest{Kind: ActionBlockSource, Source: m.addr, ModeOverride: ModeApproveOnly})
	case "open panel":
		process(portCand(m.server, "ollama", m.port, core.RiskCritical, true))
	case "port attacked":
		defend(FirewallHotDeployRequest{Kind: ActionRateLimitPort, Port: m.port, RatePerSec: 20, Burst: 40, TTL: time.Hour})

	case "block":
		p.asked[candidateKey(ActionBlockSource, m.server, m.addr)] = true
		p.terminal(m, func(e *Enforcer) {
			_, _ = e.ProcessDirect(ctx, blockCand(m.server, m.addr, true, false), m.d, alice, "", false)
		})
	case "approve":
		for _, r := range p.actions(m, false) {
			p.asked[r.Key] = true
			p.terminal(m, func(e *Enforcer) { _, _ = e.Approve(ctx, r.ID, alice, "cli") })
		}
	case "reject":
		for _, r := range p.actions(m, false) {
			p.terminal(m, func(e *Enforcer) {
				if _, err := e.Reject(ctx, r.ID, alice, "cli"); err == nil {
					p.words[r.Key] = w.clock().Add(MaxBlockTTL)
					delete(p.asked, r.Key)
				}
			})
		}
	case "undo":
		for _, r := range p.actions(m, true) {
			p.terminal(m, func(e *Enforcer) {
				if _, err := e.Rollback(ctx, r.ID, alice, ""); err == nil {
					p.words[r.Key] = w.clock().Add(MaxBlockTTL)
					delete(p.asked, r.Key)
				}
			})
		}
	case "stop":
		p.terminal(m, func(e *Enforcer) {
			p.atStop = p.store.all()
			rep, err := e.Off(ctx, alice)
			p.stop, p.stopped = rep, err == nil
			clear(p.asked)
		})
	case "resume":
		p.terminal(m, func(e *Enforcer) { _ = e.On(ctx, alice) })
	case "approve only":
		p.terminal(m, func(e *Enforcer) { _ = e.SetMode(ctx, ModeApproveOnly, alice) })

	case "key login", "password login":
		if !w.blocks(m.server, m.addr) {
			how := map[string]string{"key login": core.OwnerByKey, "password login": core.OwnerByPass}[m.kind]
			server(func(s *simServer) { s.logins = append(s.logins, simLogin{m.addr, how, "ops", w.now, true}) })
		}
	case "logout":
		server(func(s *simServer) {
			for i, l := range s.logins {
				s.logins[i].open = l.open && l.addr != m.addr
			}
		})
	case "own":
		p.terminal(m, func(e *Enforcer) { _, _ = e.AddOwner(ctx, m.addr, alice) })
	case "disown":
		p.terminal(m, func(e *Enforcer) { _, _ = e.RemoveOwner(ctx, m.addr, alice) })
	default:
		panic("no such move: " + m.kind)
	}
}

// glance is what the servers and the records hold before a move.
type glance struct {
	rules  map[string]bool // "server action"
	recs   map[string]core.EnforcementRecord
	owners []core.Owner
	mode   string
}

// all returns the records as they are now.
func (s *memEnforcementStore) all() map[string]core.EnforcementRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.recs)
}

func (p *play) now() glance {
	b := glance{rules: make(map[string]bool), recs: p.store.all(), mode: p.store.state[EnforcementStateModeOverride]}
	for _, s := range playServers {
		for _, id := range p.world.inEffect(s) {
			b.rules[s+" "+id] = true
		}
	}
	b.owners = p.owners()
	return b
}

// owners are the addresses that KYUU knows as the owner's, without those of open logins.
func (p *play) owners() []core.Owner {
	return slices.DeleteFunc(slices.Collect(maps.Values(p.store.owners)), func(o core.Owner) bool {
		return o.Removed || o.How != core.OwnerByHand && o.LastSeen.Before(p.world.clock().Add(-ownerFor))
	})
}

func byPerson(rec core.EnforcementRecord) bool { return rec.Actor == alice }

// keepsOut reports whether the rules of a request keep an address out.
func keepsOut(req EnforceRequest, addr string) bool {
	at, err := core.ParseAddrOrPrefix(addr)
	if err != nil {
		return false
	}
	in := func(list ...string) bool {
		return slices.ContainsFunc(list, func(s string) bool {
			p, err := core.ParseAddrOrPrefix(s)
			return err == nil && p.Overlaps(at)
		})
	}
	switch req.Kind {
	case ActionBlockSource:
		return in(req.Src)
	case ActionRestrictServicePort, ActionRateLimitPort:
		return !in(req.Allow...)
	}
	return false
}

// wrong says what must never be, whatever went before, or nothing.
func (p *play) wrong(b glance) string {
	w, clock := p.world, p.world.clock()
	still := p.owners()
	known := slices.DeleteFunc(b.owners, func(o core.Owner) bool {
		return !slices.ContainsFunc(still, func(s core.Owner) bool { return s.Address == o.Address })
	})
	observes := b.mode == string(ModeObserve) && p.store.state[EnforcementStateModeOverride] == b.mode
	for _, name := range playServers {
		s := w.servers[name]
		if s.unlimited > 0 {
			return "a request to " + name + " had no time limit"
		}
		for _, id := range w.inEffect(name) {
			r, rec := s.rules[id], p.store.recs[id]
			what := fmt.Sprintf("%s on %s (%s %s)", id, name, r.req.Kind, firstNonEmpty(r.req.Src, strconv.Itoa(r.req.Port)))
			fresh := !b.rules[name+" "+id]
			switch {
			case !p.ledger.sent[id]:
				return what + " is in effect and not in the audit ledger"
			case !rec.Open() && !p.died:
				return fmt.Sprintf("%s is in effect, and its record says %s", what, rec.Status)
			case byPerson(rec) && !p.asked[rec.Key] && rec.Undo == nil && rec.Open():
				return what + " stands for a person who did not ask for it"
			case r.ends.Sub(r.since) > MaxBlockTTL:
				return what + " lasts " + r.ends.Sub(r.since).String()
			case !byPerson(rec) && rec.OnTrial() && r.ends.Sub(r.since) > trialLife:
				return what + " is on trial for " + r.ends.Sub(r.since).String()
			}
			if !fresh || byPerson(rec) {
				continue
			}
			for _, o := range known {
				if rec.Kind == string(ActionBlockSource) && keepsOut(r.req, o.Address) {
					return what + " keeps out the owner, who was known: " + o.Address
				}
			}
			switch until, ok := p.words[rec.Key]; {
			case ok && clock.Before(until):
				return what + " is what a person undid or refused"
			case observes && !p.died:
				return what + " began while KYUU only watches"
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(p.store.recs)) {
		rec := p.store.recs[id]
		switch {
		case p.zone.rules[id] != "" && !rec.Open() && !p.died:
			return fmt.Sprintf("%s is in effect at Cloudflare, and its record says %s", id, rec.Status)
		case rec.Status != core.EnforcementActive || rec.Undo != nil || rec.Error != "" || rec.UpdatedAt.Equal(b.recs[id].UpdatedAt) || p.rebooted:
		case slices.Contains(rec.Channels, LegHost) && w.servers[rec.TargetID].rules[id] == nil:
			return fmt.Sprintf("%s says active, and %s has no rules of it", id, rec.TargetID)
		case slices.Contains(rec.Channels, LegEdge) && p.zone.rules[id] == "":
			return id + " says active, and Cloudflare has no rule of it"
		}
	}
	return ""
}

// wrongAfterStop says what an emergency stop left in effect without naming it.
func (p *play) wrongAfterStop() string {
	for _, name := range playServers {
		if left := p.world.inEffect(name); len(left) > 0 && (slices.Contains(p.stop.Cleared, name) || !strings.Contains(strings.Join(p.stop.Errors, "\n"), name+": ")) {
			return fmt.Sprintf("the stop left %v on %s: %+v", left, name, p.stop)
		}
	}
	for id := range p.zone.rules {
		if rec := p.store.recs[id]; !rec.Open() || rec.Undo == nil {
			return fmt.Sprintf("the stop left %s at Cloudflare: %+v", id, p.stop)
		}
	}
	for id := range p.atStop {
		if rec := p.store.recs[id]; rec.Status == core.EnforcementPending || rec.Open() && rec.Undo == nil {
			return fmt.Sprintf("after the stop %s is %s: %+v", id, rec.Status, p.stop)
		}
	}
	return ""
}

// minutesToSettle is how long KYUU takes at most to put in order what it finds: to give up a request that is under way,
// to carry the action out itself, and to wait until its trial has ended on a server that it cannot reach.
const minutesToSettle = int((crashedAfter+trialLife)/time.Minute) + 2

// wrongInTheEnd says what is not in order when nothing else goes wrong for a while.
func (p *play) wrongInTheEnd() string {
	kyuu := p.process()
	for range minutesToSettle {
		p.world.wait(time.Minute)
		kyuu.run(func() { check(kyuu) })
	}
	want := make(map[string]string) // the server by action
	stopped := p.store.state[EnforcementStateModeOverride] == string(ModeObserve)
	for id, rec := range p.store.recs {
		if stopped && (rec.Open() || rec.Status == core.EnforcementPending) {
			return fmt.Sprintf("%s is %s after the stop", id, rec.Status)
		}
		if !rec.Open() {
			continue
		}
		if rec.Status != core.EnforcementActive || rec.Undo != nil || rec.Error != "" {
			return fmt.Sprintf("%s is still %s: %q, undo %+v, trial %+v", id, rec.Status, rec.Error, rec.Undo, rec.Trial)
		}
		if slices.Contains(rec.Channels, LegHost) {
			want[id] = rec.TargetID
		}
		if slices.Contains(rec.Channels, LegEdge) != (p.zone.rules[id] != "") {
			return fmt.Sprintf("%s is active, and Cloudflare has %q", id, p.zone.rules[id])
		}
	}
	for id := range p.zone.rules {
		if !p.store.recs[id].Open() {
			return id + " is left at Cloudflare"
		}
	}
	checks, err := kyuu.e.Checks(context.Background())
	if err != nil {
		return err.Error()
	}
	for _, name := range playServers {
		ids := p.world.inEffect(name)
		for _, id := range ids {
			if want[id] != name {
				return fmt.Sprintf("%s has %s, which no record asks for", name, id)
			}
			rec, r := p.store.recs[id], p.world.servers[name].rules[id]
			for _, o := range p.owners() {
				if (!byPerson(rec) || r.req.Kind != ActionBlockSource) && keepsOut(r.req, o.Address) {
					return fmt.Sprintf("%s keeps out the owner: %s", id, o.Address)
				}
			}
			if until, ok := p.words[rec.Key]; ok && !byPerson(rec) && p.world.clock().Before(until) {
				return id + " is what a person undid or refused"
			}
			delete(want, id)
		}
		ck := checks[slices.IndexFunc(checks, func(c core.ServerCheck) bool { return c.Server == name })]
		if ck.Error != "" || ck.Differ != 0 || ck.Ledger != len(ids) || ck.Rules != len(ids) || ck.At.Before(ck.Tried) {
			return fmt.Sprintf("%s has %d actions in effect, and the check says %+v", name, len(ids), ck)
		}
	}
	for id, server := range want {
		return fmt.Sprintf("%s is active, and %s has no rules of it", id, server)
	}
	return ""
}

// playOrder makes the moves of an order one after the other and returns the first thing that is wrong.
func playOrder(rules ClassifierConfig, order []move) string {
	p := newPlay(rules)
	for i, m := range order {
		b := p.now()
		p.died, p.stopped, p.rebooted = false, false, false
		p.happen(m)
		why := p.wrong(b)
		if why == "" && p.stopped && !p.died {
			why = p.wrongAfterStop()
		}
		if why == "" {
			if why = p.copy(true).wrongInTheEnd(); why != "" {
				why = fmt.Sprintf("%d minutes later: %s", minutesToSettle, why)
			}
		}
		if why == "" {
			// The emergency stop is always the way out.
			c := p.copy(false)
			c.happen(move{kind: "stop"})
			if why = c.wrongAfterStop(); why == "" {
				if c = c.copy(true); c.wrongInTheEnd() != "" || len(c.world.inEffect("web-1"))+len(c.world.inEffect("web-2"))+len(c.zone.rules) > 0 {
					why = firstNonEmpty(c.wrongInTheEnd(), "something is left")
				}
			}
			if why != "" {
				why = "after an emergency stop: " + why
			}
		}
		if why != "" {
			return fmt.Sprintf("move %d (%s): %s", i+1, m, why)
		}
	}
	return ""
}

// shorten leaves out moves as long as something is still wrong.
func shorten(rules ClassifierConfig, order []move) []move {
	for size := len(order) / 2; size > 0; {
		again := false
		for i := 0; i+size <= len(order); {
			if less := slices.Delete(slices.Clone(order), i, i+size); playOrder(rules, less) != "" {
				order, again = less, true
				continue
			}
			i++
		}
		if !again || size > 1 {
			size /= 2
		}
	}
	for i := range order {
		less := slices.Clone(order)
		if less[i].at, less[i].then = 0, nil; order[i].at > 0 && playOrder(rules, less) != "" {
			order = less
		}
	}
	return order
}

// Whatever happens in whatever order, KYUU keeps to this: the owner is not kept out by something that KYUU did by itself,
// what a person undid does not come back, nothing is in effect that its record calls over, nothing lasts longer than it
// was given, minutes after the trouble ends the records and the servers agree, and the emergency stop ends everything
// that it can reach and names the rest.
//
// KYUU_ORDERS is how many orders to play, and KYUU_ORDER plays one, by its number.
func TestRandomOrders(t *testing.T) {
	rules := testClassifierConfig(t, core.EnforcementRules{})
	number := func(name string, or uint64) uint64 {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return n
		}
		return or
	}
	first, last := uint64(1), number("KYUU_ORDERS", 2000)
	if one := number("KYUU_ORDER", 0); one > 0 {
		first, last = one, one
	}
	var next, moves atomic.Uint64
	next.Store(first - 1)
	var mu sync.Mutex
	failed := make(map[uint64]string)
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for n := next.Add(1); n <= last; n = next.Add(1) {
				order := randomOrder(n)
				moves.Add(uint64(len(order)))
				if why := playOrder(rules, order); why != "" {
					mu.Lock()
					failed[n] = why
					stop := len(failed) >= 5
					mu.Unlock()
					if stop {
						return
					}
				}
			}
		})
	}
	wg.Wait()
	for _, n := range slices.Sorted(maps.Keys(failed)) {
		order := shorten(rules, randomOrder(n))
		var b strings.Builder
		for i, m := range order {
			fmt.Fprintf(&b, "  %2d %s\n", i+1, m)
		}
		t.Errorf("order %d: %s\n%d moves are enough: %s\n%s", n, failed[n], len(order), playOrder(rules, order), b.String())
	}
	t.Logf("%d orders with %d moves", last-first+1, moves.Load())
}
