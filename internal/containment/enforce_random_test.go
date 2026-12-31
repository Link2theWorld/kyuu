package containment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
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
	more   []string // further addresses of the same attack
	port   int
	d      time.Duration
	// between happens in the middle of the move.
	between []interruption
}

// interruption comes before the at-th time that the process of a move calls the server or changes one of the records
// there. Without a move of its own it is the death of that process.
type interruption struct {
	at   int
	move *move
}

func (m move) String() string {
	words := []string{m.kind}
	for _, w := range append([]string{m.server, m.addr}, m.more...) {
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
	for _, b := range m.between {
		if b.move == nil {
			words = append(words, fmt.Sprintf("(dies at call %d)", b.at))
		} else {
			words = append(words, fmt.Sprintf("(at call %d: %s)", b.at, b.move))
		}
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
	{12, "wait"}, {3, "reboot"}, {2, "rule deleted"}, {4, "network gone"}, {5, "network back"}, {4, "answer lost"}, {3, "request lost"}, {2, "refusal"},
	{2, "new script"}, {2, "clock"}, {1, "halt"}, {2, "start"}, {2, "zone gone"}, {2, "zone back"}, {1, "zone answer lost"}, {1, "disk full"}, {2, "disk free"},
	{12, "decoy used"}, {8, "attack in log"}, {5, "decoy touched"}, {4, "open panel"}, {4, "port attacked"}, {10, "attackers"}, {4, "release"},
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
	case "reboot", "rule deleted", "network gone", "network back", "answer lost", "request lost", "refusal", "new script":
		m.server = pick(playServers...)
	case "open panel":
		m.server, m.port = pick(playServers...), 11434
	case "port attacked":
		m.server, m.port = pick(playServers...), 443
	case "attackers":
		m.server, m.addr = pick(playServers...), pick(append(addrs, playGateway, playProxy)...)
		for range r.IntN(4) {
			m.more = append(m.more, pick(append(addrs, "203.0.113.10", "203.0.113.11", "203.0.113.12", playProxy)...))
		}
	case "release":
		m.addr = pick(append(addrs, "203.0.113.10")...)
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
	for between && r.IntN(3) == 0 && len(m.between) < 2 {
		b := interruption{at: 1 + r.IntN(9)}
		if r.IntN(3) > 0 {
			then := randomMove(r, false)
			b.move = &then
		}
		m.between = append(m.between, b)
	}
	return m
}

func randomOrder(seed uint64) []move {
	r := rand.New(rand.NewPCG(seed, 0))
	order := make([]move, 4+r.IntN(22))
	for i := range order {
		order[i] = randomMove(r, true)
	}
	switch r.IntN(10) {
	case 0:
		order[0] = move{kind: "old script", server: "web-2", addr: "203.0.113.7"}
	case 1:
		order[0] = move{kind: "old blocks", addr: "203.0.113.7"}
	}
	return order
}

// simZone is an account at Cloudflare with a list, which takes an address once. Its entries do not end by themselves.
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
	z.mu.Lock()
	listed := slices.Contains(slices.Collect(maps.Values(z.rules)), spec.IP)
	z.mu.Unlock()
	if listed {
		return DriverReceipt{}, cloudflare.ErrSourceListed
	}
	err := z.change(func() { z.rules[spec.RequestID] = spec.IP })
	if z.m.note != nil {
		z.m.note("Cloudflare gets the rule of %s: %v", spec.RequestID, err)
	}
	z.m.live()
	return DriverReceipt{Driver: "zone", Metadata: map[string]string{"rule_id": spec.RequestID}}, err
}

func (z mortalZone) RevokeIP(_ context.Context, spec BlockIPSpec, _ DriverReceipt) error {
	z.m.live()
	err := z.change(func() { delete(z.rules, spec.RequestID) })
	if z.m.note != nil {
		z.m.note("Cloudflare loses the rule of %s: %v", spec.RequestID, err)
	}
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

func (l *simLedger) AppendRemoval(action, actor, target string, details map[string]string) (security.LedgerEntry, error) {
	return l.Append(action, actor, target, details)
}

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
	note   func(format string, args ...any)
	halted bool   // nobody starts kyuu serve again
	lost   string // the action on another server that ended with an undo
	locked bool   // kyuu serve can hold its locks, so that only another KYUU can do something at the same time
	ids    atomic.Int32

	// What the last move did.
	died, stopped, wiped bool
	stop                 OffReport
	atStop               map[string]core.EnforcementRecord // what was on record when the stop began
	left                 map[string][]string               // what of that was in effect by server when it had ended
	// strays are actions that are over and still in effect, because KYUU died before it could notice.
	strays map[string]bool
	// over are the actions that a person ended, and earlier those that were in effect when a person refused another
	// request for the same.
	over, earlier map[string]bool
	// off are the actions that let go of their source at Cloudflare, because a person undid a block of it there.
	off map[string]bool
	// By key: until when KYUU leaves an action to a person, by the clock of KYUU, and how long an action lasts at most.
	words map[string]time.Time
	lives map[string]time.Duration
}

func newPlay(rules ClassifierConfig) *play {
	p := &play{
		rules: rules, world: newSimWorld(time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC), playServers...),
		zone: &simZone{rules: make(map[string]string)}, ledger: &simLedger{sent: make(map[string]bool)}, store: newMemEnforcementStore(),
		strays: make(map[string]bool), over: make(map[string]bool), earlier: make(map[string]bool), off: make(map[string]bool),
		words: make(map[string]time.Time), lives: make(map[string]time.Duration),
	}
	web := p.world.servers["web-1"]
	web.cutsOff = blocksAddr(playGateway)
	web.sites = map[string]func([]EnforceRequest) int{"https://shop.example.com/": unless(blocksAddr(playProxy), 200, 502)}
	return p
}

// copy returns the same world once more, for a look at what would come. heal ends all trouble that is not of KYUU's making.
func (p *play) copy(heal bool) *play {
	c := &play{
		rules: p.rules, strays: maps.Clone(p.strays), over: maps.Clone(p.over), earlier: maps.Clone(p.earlier), off: maps.Clone(p.off),
		words: maps.Clone(p.words), lives: maps.Clone(p.lives),
	}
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
	m := &mortal{store: p.store, world: p.world, note: p.note}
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
	if len(m.between) > 0 {
		var calls atomic.Int32
		var busy atomic.Bool
		k.between = func(server string, locked bool) {
			if m.server != "" && m.server != server || !busy.CompareAndSwap(false, true) {
				return
			}
			defer busy.Store(false)
			n := int(calls.Add(1))
			for _, b := range m.between {
				if b.at != n {
					continue
				}
				if b.move == nil {
					p.died = true
					k.die()
				}
				p.locked = locked
				p.happen(*b.move)
				p.locked = false
			}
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
	list := func(a Attackers) { p.kyuu(m, func(k *process) { _, _ = k.e.BlockAttackers(ctx, a, "") }) }
	process := func(c Candidate) { p.kyuu(m, func(k *process) { _, _ = k.e.Process(ctx, []Candidate{c}) }) }
	lasts := func(kind ActionKind, d time.Duration, parts ...string) {
		key := candidateKey(kind, m.server, parts...)
		p.lives[key] = max(p.lives[key], d)
	}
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
		p.wiped = true
	case "rule deleted":
		server(func(s *simServer) {
			for _, id := range slices.Sorted(maps.Keys(s.rules)) {
				if r := s.rules[id]; r.have == r.total {
					r.have--
					return
				}
			}
		})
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
	case "old script":
		// KYUU was updated and the server was not. A block from before is there, whose rule has no end.
		c, at := blockCand(m.server, m.addr, true, false), w.clock()
		raw, _ := json.Marshal(c)
		rec := core.EnforcementRecord{
			ID: fmt.Sprintf("enf_%04x00000000", p.ids.Add(1)), Key: c.Key, Kind: string(c.Kind), TargetID: m.server, Subject: m.addr, Candidate: string(raw),
			Status: core.EnforcementActive, Channels: []string{LegHost}, Receipts: map[string]string{"host.rules": "2"},
			CreatedAt: at, UpdatedAt: at, ExpiresAt: timePtr(at.Add(24 * time.Hour)),
		}
		lasts(c.Kind, 24*time.Hour, m.addr)
		p.store.recs[rec.ID], p.store.order, p.ledger.sent[rec.ID] = rec, append(p.store.order, rec.ID), true
		server(func(s *simServer) {
			s.oldScript = true
			s.rules[rec.ID] = &simRules{req: EnforceRequest{ID: rec.ID, Kind: c.Kind, Src: m.addr}, have: 2, total: 2, since: w.now, ends: w.now.AddDate(10, 0, 0), old: true}
		})
	case "old blocks":
		// An earlier KYUU has blocked the address at Cloudflare once for every server.
		for _, m.server = range playServers {
			p.happen(move{kind: "decoy used", server: m.server, addr: m.addr})
		}
		for id, rec := range p.store.all() {
			if rec.EdgeBy != "" {
				rec.EdgeBy, rec.Channels = "", []string{LegHost, LegEdge}
				rec.Receipts = maps.Clone(rec.Receipts)
				rec.Receipts[LegEdge+".driver"], rec.Receipts[LegEdge+".rule_id"] = "zone", id
				p.store.recs[id], p.zone.rules[id] = rec, rec.Subject
			}
		}
	case "new script":
		server(func(s *simServer) { s.oldScript = false })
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
		lasts(ActionBlockSource, 24*time.Hour, m.addr)
		process(blockCand(m.server, m.addr, true, true))
	case "attack in log":
		lasts(ActionBlockSource, 2*time.Hour, m.addr)
		defend(FirewallHotDeployRequest{Kind: ActionBlockSource, Source: m.addr})
	case "decoy touched":
		lasts(ActionBlockSource, 2*time.Hour, m.addr)
		defend(FirewallHotDeployRequest{Kind: ActionBlockSource, Source: m.addr, ModeOverride: ModeApproveOnly})
	case "attackers":
		key := []string{core.AttackID(m.server, core.DeedProbes)}
		lasts(ActionBlockSources, 2*time.Hour, key...)
		var from []netip.Prefix
		for _, a := range append([]string{m.addr}, m.more...) {
			from = append(from, netip.PrefixFrom(netip.MustParseAddr(a), 32))
		}
		list(Attackers{Server: m.server, Deed: core.DeedProbes, Sources: from, Severity: core.RiskHigh, TTL: 2 * time.Hour})
	case "release":
		p.terminal(m, func(e *Enforcer) {
			recs, err := e.Release(ctx, m.addr, alice, "")
			for _, r := range recs {
				if err == nil {
					p.words[candidateKey(ActionBlockSource, r.TargetID, m.addr)] = w.clock().Add(MaxBlockTTL)
				}
			}
		})
	case "open panel":
		lasts(ActionRestrictServicePort, 24*time.Hour, strconv.Itoa(m.port))
		process(portCand(m.server, "ollama", m.port, core.RiskCritical, true))
	case "port attacked":
		lasts(ActionRateLimitPort, time.Hour, "tcp", strconv.Itoa(m.port))
		defend(FirewallHotDeployRequest{Kind: ActionRateLimitPort, Port: m.port, RatePerSec: 20, Burst: 40, TTL: time.Hour})

	case "block":
		lasts(ActionBlockSource, m.d, m.addr)
		p.terminal(m, func(e *Enforcer) {
			_, _ = e.ProcessDirect(ctx, blockCand(m.server, m.addr, true, false), m.d, alice, "", false)
			delete(p.words, candidateKey(ActionBlockSource, m.server, m.addr))
		})
	case "approve":
		for _, r := range p.actions(m, false) {
			p.terminal(m, func(e *Enforcer) {
				_, _ = e.Approve(ctx, r.ID, alice, "cli")
				delete(p.words, r.Key)
			})
		}
	case "reject":
		for _, r := range p.actions(m, false) {
			p.terminal(m, func(e *Enforcer) {
				if _, err := e.Reject(ctx, r.ID, alice, "cli"); err != nil {
					return
				}
				p.words[r.Key], p.over[r.ID] = w.clock().Add(MaxBlockTTL), true
				for id, rec := range p.store.all() {
					p.earlier[id] = p.earlier[id] || rec.Key == r.Key && rec.Open()
				}
			})
		}
	case "undo":
		for _, r := range p.actions(m, true) {
			p.terminal(m, func(e *Enforcer) {
				before := p.store.all()
				_, err := e.Rollback(ctx, r.ID, alice, "")
				if err == nil {
					p.words[r.Key], p.over[r.ID] = w.clock().Add(MaxBlockTTL), true
				}
				if errors.Is(err, ErrEnforcementNotActive) || !slices.Contains(before[r.ID].Channels, LegEdge) {
					return
				}
				for id, was := range before {
					if id == r.ID || was.Kind != r.Kind || was.Subject != r.Subject || !was.Open() || was.Undo != nil {
						continue
					}
					if p.off[id] = true; len(m.between) == 0 && (!p.store.all()[id].Open() || p.store.all()[id].Undo != nil) {
						p.lost = id
					}
				}
			})
		}
	case "stop":
		p.terminal(m, func(e *Enforcer) {
			p.atStop = p.store.all()
			rep, err := e.Off(ctx, alice)
			p.stop, p.stopped, p.wiped = rep, err == nil, true
			for id := range p.atStop {
				p.over[id] = p.over[id] || p.stopped
			}
			p.left = make(map[string][]string)
			for _, name := range playServers {
				// Somebody can have switched KYUU on again in the middle of the stop.
				p.left[name] = slices.DeleteFunc(w.inEffect(name), func(id string) bool { return p.atStop[id].ID == "" })
			}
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
			for _, one := range p.world.servers[s].rules[id].now(p.world.now).Sources {
				b.rules[s+" "+id+" "+one.Source] = true
			}
		}
	}
	b.owners = p.owners()
	return b
}

// longest is how long an action may last: as long as somebody asked for, and longer for a source whose block ran out before.
func (p *play) longest(rec core.EnforcementRecord) time.Duration {
	life := p.lives[rec.Key]
	if rec.Kind != string(ActionBlockSource) {
		return life
	}
	ranOut := 0
	for _, r := range p.store.recs {
		if r.ID != rec.ID && r.Status == core.EnforcementExpired && slices.Contains(r.Listed(), rec.Subject) {
			ranOut++
		}
	}
	return max(life, []time.Duration{0, 3 * 24 * time.Hour, 7 * 24 * time.Hour}[min(ranOut, 2)])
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
	case ActionBlockSources:
		return slices.ContainsFunc(req.Sources, func(s SourceBlock) bool { return in(s.Source) })
	case ActionRestrictServicePort, ActionRateLimitPort:
		return !in(req.Allow...)
	}
	return false
}

// wrong says what must never be, whatever went before, or nothing. m is what happened last.
func (p *play) wrong(b glance, m move) string {
	w, clock := p.world, p.world.clock()
	still := p.owners()
	known := slices.DeleteFunc(b.owners, func(o core.Owner) bool {
		return !slices.ContainsFunc(still, func(s core.Owner) bool { return s.Address == o.Address })
	})
	mode := Mode("")
	if p.store.state[EnforcementStateModeOverride] == b.mode {
		mode = Mode(b.mode)
	}
	if p.lost != "" {
		return "the undo of a block on another server ended " + p.lost
	}
	for _, name := range playServers {
		s := w.servers[name]
		if s.unlimited > 0 {
			return "a request to " + name + " had no time limit"
		}
		for _, id := range w.inEffect(name) {
			r, rec := s.rules[id], p.store.recs[id]
			what := fmt.Sprintf("%s on %s (%s %s)", id, name, r.req.Kind, firstNonEmpty(r.req.Src, strconv.Itoa(r.req.Port)))
			fresh, req := !b.rules[name+" "+id], r.now(w.now)
			if req.Kind == ActionBlockSources {
				for _, one := range req.Sources {
					if one.Expires.Sub(w.now) > p.lives[rec.Key] {
						return fmt.Sprintf("%s blocks %s for %s", what, one.Source, one.Expires.Sub(w.now))
					}
				}
				req.Sources = slices.DeleteFunc(req.Sources, func(one SourceBlock) bool { return b.rules[name+" "+id+" "+one.Source] })
				fresh = fresh || len(req.Sources) > 0
				for _, one := range req.Sources {
					if until, ok := p.words[candidateKey(ActionBlockSource, name, one.Source)]; ok && clock.Before(until) && len(m.between) == 0 {
						return what + " has an address that a person let go: " + one.Source
					}
				}
			}
			switch {
			case !p.ledger.sent[id]:
				return what + " is in effect and not in the audit ledger"
			case !rec.Open() && !p.strays[id]:
				if !p.died {
					return fmt.Sprintf("%s is in effect, and its record says %s", what, rec.Status)
				}
				p.strays[id] = true
			case p.over[id] && rec.Undo == nil && rec.Open():
				return what + " was ended by a person"
			case rec.RuleTTL > 0 && r.ends.Sub(r.since) > p.longest(rec):
				return fmt.Sprintf("%s lasts %s, and %s were asked for", what, r.ends.Sub(r.since), p.longest(rec))
			case !byPerson(rec) && rec.OnTrial() && r.ends.Sub(r.since) > trialLife:
				return what + " is on trial for " + r.ends.Sub(r.since).String()
			}
			if !fresh || byPerson(rec) {
				continue
			}
			for _, o := range known {
				if keepsOut(req, o.Address) {
					return what + " keeps out the owner, who was known: " + o.Address
				}
			}
			for _, l := range s.logins {
				if l.open && len(m.between) == 0 && !s.oldScript && !p.store.owners[l.addr].Removed && req.Kind != ActionRestrictServicePort && req.Kind != ActionRateLimitPort && keepsOut(req, l.addr) {
					return what + " keeps out somebody who is logged in: " + l.addr
				}
			}
			switch until, ok := p.words[rec.Key]; {
			case ok && clock.Before(until):
				return what + " is what a person undid or refused"
			case mode == ModeObserve && !p.died:
				return what + " began while KYUU only watches"
			case mode == ModeApproveOnly && b.recs[id].ID == "":
				return what + " began while KYUU only asks"
			}
		}
	}
	alone := make(map[string]string) // the action of KYUU by key
	for _, id := range slices.Sorted(maps.Keys(p.store.recs)) {
		rec := p.store.recs[id]
		if rec.Open() && rec.Undo == nil && !byPerson(rec) && !ended(rec, clock) {
			if other := alone[rec.Key]; other != "" && len(m.between) == 0 && b.recs[id].ID == "" {
				return fmt.Sprintf("%s came on top of %s, which is open", id, other)
			}
			alone[rec.Key] = id
		}
		switch {
		case p.zone.rules[id] != "" && !rec.Open() && !p.strays[id]:
			if !p.died {
				return fmt.Sprintf("%s is in effect at Cloudflare, and its record says %s", id, rec.Status)
			}
			p.strays[id] = true
		case rec.Status != core.EnforcementActive || rec.Undo != nil || rec.Error != "" || rec.UpdatedAt.Equal(b.recs[id].UpdatedAt) || p.wiped:
		case b.recs[id].Status == rec.Status && (rec.EdgeBy != b.recs[id].EdgeBy || rec.EdgeEnds != b.recs[id].EdgeEnds || !slices.Equal(rec.Channels, b.recs[id].Channels)):
			// Only Cloudflare was asked.
		case slices.Contains(rec.Channels, LegHost) && w.servers[rec.TargetID].rules[id] == nil:
			return fmt.Sprintf("%s says active, and %s has no rules of it", id, rec.TargetID)
		case slices.Contains(rec.Channels, LegEdge) && rec.EdgeBy == "" && !rec.EdgeEnds && p.zone.rules[id] == "":
			return id + " says active, and Cloudflare has no rule of it"
		}
	}
	return ""
}

// wrongAfterStop says what an emergency stop left in effect without naming it.
func (p *play) wrongAfterStop() string {
	for name, left := range p.left {
		if len(left) > 0 && (slices.Contains(p.stop.Cleared, name) || !strings.Contains(strings.Join(p.stop.Errors, "\n"), name+": ")) {
			return fmt.Sprintf("the stop left %v on %s: %+v", left, name, p.stop)
		}
	}
	for id := range p.atStop {
		if rec := p.store.recs[id]; p.zone.rules[id] != "" && !rec.Open() || rec.Status == core.EnforcementPending || rec.Open() && rec.Undo == nil {
			return fmt.Sprintf("after the stop %s is %s: %+v", id, rec.Status, p.stop)
		}
	}
	return ""
}

// minutesToSettle is how long KYUU takes at most to put in order what it finds: to give up a request that is under way,
// to carry the action out itself, and to wait until its trial has ended on a server that it cannot reach. Two processes
// can have tried the same.
const minutesToSettle = int((crashedAfter+2*trialLife)/time.Minute) + 2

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
		if rec.Undo == nil && rec.Error != "" && p.world.servers[rec.TargetID].oldScript {
			continue // the script of an earlier KYUU cannot put the rules back or in the new form, and the page says so
		}
		if rec.Status != core.EnforcementActive || rec.Undo != nil || rec.Error != "" || ended(rec, p.world.clock()) {
			return fmt.Sprintf("%s is still %s: %q, undo %+v, trial %+v", id, rec.Status, rec.Error, rec.Undo, rec.Trial)
		}
		if slices.Contains(rec.Channels, LegHost) {
			want[id] = rec.TargetID
		}
		if slices.Contains(rec.Channels, LegEdge) != (p.zone.rules[id] != "") {
			return fmt.Sprintf("%s is active, and Cloudflare has %q", id, p.zone.rules[id])
		}
		if rec.EdgeEnds || rec.EdgeBy != "" && !slices.Contains(slices.Collect(maps.Values(p.zone.rules)), rec.Subject) {
			return fmt.Sprintf("%s goes by %q at Cloudflare, let go %v, and Cloudflare has %v", id, rec.EdgeBy, rec.EdgeEnds, p.zone.rules)
		}
	}
	for id := range p.zone.rules {
		if !p.store.recs[id].Open() {
			return id + " is left at Cloudflare"
		}
		if p.off[id] {
			return id + " is at Cloudflare, where a person let its source go"
		}
	}
	checks, err := kyuu.e.Checks(context.Background())
	if err != nil {
		return err.Error()
	}
	for _, name := range playServers {
		ids := p.world.inEffect(name)
		for _, id := range ids {
			rec, r := p.store.recs[id], p.world.servers[name].rules[id]
			if want[id] != name && (!r.old || !rec.Open()) {
				return fmt.Sprintf("%s has %s, which no record asks for", name, id)
			}
			if r.have != r.total && !p.world.servers[name].oldScript {
				return fmt.Sprintf("%s has %d of %d rules of %s", name, r.have, r.total, id)
			}
			for _, o := range p.owners() {
				if (!byPerson(rec) || r.req.Kind != ActionBlockSource) && keepsOut(r.now(p.world.now), o.Address) {
					return fmt.Sprintf("%s keeps out the owner: %s", id, o.Address)
				}
				if r.req.Src == playNetwork && !slices.Contains(r.req.Owners, o.Address+"/32") && keepsOut(r.req, o.Address) {
					return fmt.Sprintf("%s ends the open connections of the owner: %s", id, o.Address)
				}
			}
			if rec.RuleTTL > 0 && r.ends.Sub(r.since) > p.longest(rec) {
				return fmt.Sprintf("%s lasts %s, and %s were asked for", id, r.ends.Sub(r.since), p.longest(rec))
			}
			if until, ok := p.words[rec.Key]; ok && !byPerson(rec) && !p.earlier[id] && p.world.clock().Before(until) {
				return id + " is what a person undid or refused"
			}
			delete(want, id)
		}
		ck := checks[slices.IndexFunc(checks, func(c core.ServerCheck) bool { return c.Server == name })]
		agree := ck.Error == "" && ck.Differ == 0 && ck.Ledger == len(ids)
		if ck.Rules != len(ids) || ck.At.Before(ck.Tried) || !agree && !(p.world.servers[name].oldScript && ck.Error != "") {
			return fmt.Sprintf("%s has %d actions in effect, and the check says %+v", name, len(ids), ck)
		}
	}
	for id, server := range want {
		return fmt.Sprintf("%s is active, and %s has no rules of it", id, server)
	}
	return ""
}

// playOrder makes the moves of an order one after the other and returns the first thing that is wrong. note can be nil.
func playOrder(rules ClassifierConfig, order []move, note func(string, ...any)) string {
	p := newPlay(rules)
	p.note = note
	for i, m := range order {
		if note != nil {
			note("MOVE %d: %s", i+1, m)
		}
		b := p.now()
		p.died, p.stopped, p.wiped = false, false, false
		p.happen(m)
		why := p.wrong(b, m)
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
				c = c.copy(true)
				if why = c.wrongInTheEnd(); why == "" && len(c.world.inEffect("web-1"))+len(c.world.inEffect("web-2"))+len(c.zone.rules) > 0 {
					why = "something is left"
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
			if less := slices.Delete(slices.Clone(order), i, i+size); playOrder(rules, less, nil) != "" {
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
		for j := 0; j < len(order[i].between); {
			less := slices.Clone(order)
			if less[i].between = slices.Delete(slices.Clone(order[i].between), j, j+1); playOrder(rules, less, nil) != "" {
				order = less
				continue
			}
			j++
		}
	}
	return order
}

// Whatever happens in whatever order, KYUU keeps to this: the owner is not kept out by something that KYUU did by itself,
// what a person undid does not come back, nothing is in effect that its record calls over, nothing lasts longer than it
// was given, minutes after the trouble ends the records and the servers agree, and the emergency stop ends everything
// that it can reach and names the rest.
//
// KYUU_ORDERS is how many orders to play. KYUU_ORDER plays one, by its number, and tells the story of a failure.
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
	first, last := uint64(1), number("KYUU_ORDERS", 1000)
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
				if why := playOrder(rules, order, nil); why != "" {
					mu.Lock()
					failed[n] = why
					stop := len(failed) >= 3
					mu.Unlock()
					if stop {
						return
					}
				}
			}
		})
	}
	wg.Wait()
	for _, n := range slices.Sorted(maps.Keys(failed))[:min(len(failed), 3)] {
		order := shorten(rules, randomOrder(n))
		var b strings.Builder
		for i, m := range order {
			fmt.Fprintf(&b, "  %2d %s\n", i+1, m)
		}
		var note func(string, ...any)
		if first == last {
			note = t.Logf
		}
		t.Errorf("order %d: %s\n%d moves are enough: %s\n%s", n, failed[n], len(order), playOrder(rules, order, note), b.String())
	}
	t.Logf("%d orders with %d moves", last-first+1, moves.Load())
}
