package containment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// simWorld is what is outside of KYUU in the tests of the engine: servers whose firewall is behind kyuu-enforce.sh, and
// the time. TestSimulationAndScriptAgree takes the same steps with it and with the script. The rules of others are only
// there, since no request can change them here.
type simWorld struct {
	mu  sync.Mutex
	now time.Time
	// ahead is how far the clock of KYUU is ahead.
	ahead   time.Duration
	servers map[string]*simServer
	reqs    []string // "server op id"
}

type simServer struct {
	rules map[string]*simRules
	// down: requests get no answer, and with hang not before the caller gives up. The next ones are refused, or their
	// answer gets lost after the change.
	down, hang   bool
	refuse, lose int
	// lost: the answer to the next request of this kind gets lost, and with false the request does too.
	lost map[EnforceOp]bool
	// during runs once, after the next request of its kind and before the answer.
	during map[EnforceOp]func()
	// cutsOff tells whether the rules of a request keep KYUU from the server.
	cutsOff func(EnforceRequest) bool
	// sites answer with an HTTP status, which can depend on the rules in effect. 0 is no answer.
	sites map[string]func(rules []EnforceRequest) int
	last  map[EnforceOp]EnforceRequest
	// unlimited counts the requests without a time limit.
	unlimited int
	// logins are the SSH logins there, which nobody can read with noJournal. oldScript is the script of v0.7.1: it knows
	// neither them nor rules that end by themselves.
	logins               []simLogin
	noJournal, oldScript bool
	// wholeLists: the server only takes whole lists, like one with iptables and without ipset.
	wholeLists bool
	// fail2ban is what it says about the one there.
	fail2ban string
}

type simLogin struct {
	addr, how, account string
	at                 time.Time
	open               bool
}

// simRules are the rules of one action in the kernel.
type simRules struct {
	req   EnforceRequest
	have  int
	total int
	since time.Time // the last request that put them there
	ends  time.Time
	old   bool
	// sources are those of a list, with the end of each.
	sources map[string]time.Time
}

// now is the request with the sources that are blocked at this moment.
func (r *simRules) now(at time.Time) EnforceRequest {
	req := r.req
	if req.Sources = nil; r.have > 0 && at.Before(r.ends) {
		for _, source := range slices.Sorted(maps.Keys(r.sources)) {
			if ends := r.sources[source]; at.Before(ends) {
				req.Sources = append(req.Sources, SourceBlock{source, ends})
			}
		}
	}
	return req
}

// listFrom changes a list as the script does, and returns what it leaves out. No list is left when it leaves out all.
func (w *simWorld) listFrom(s *simServer, old map[string]time.Time, req EnforceRequest, sent string) (map[string]time.Time, []SkippedSource) {
	list, whys := maps.Clone(old), make(map[string]string)
	if list == nil {
		list = make(map[string]time.Time)
	}
	_, lines, _ := strings.Cut(sent, "\nsources=")
	for _, line := range strings.Split(lines, "\n")[1 : len(req.Sources)+1] {
		source, left, _ := strings.Cut(line, " ")
		secs, err := strconv.Atoi(left)
		if err != nil {
			panic(err)
		}
		if delete(list, source); secs > 0 {
			list[source] = w.now.Add(time.Duration(secs) * time.Second)
		}
	}
	for source := range list {
		at := netip.MustParsePrefix(strings.TrimSuffix(source, "/32") + "/32")
		in := func(o string) bool {
			p, err := core.ParseAddrOrPrefix(o)
			return err == nil && p.Overlaps(at)
		}
		switch {
		case slices.ContainsFunc(req.Allow, in):
			whys[source] = "allowed"
		case slices.ContainsFunc(req.Owners, in):
			whys[source] = "owner"
		case slices.ContainsFunc(s.logins, func(l simLogin) bool { return l.open && l.addr == source }):
			whys[source] = "ssh"
		}
	}
	var skipped []SkippedSource
	for source, why := range whys {
		delete(list, source)
		skipped = append(skipped, SkippedSource{source, why})
	}
	return list, skipped
}

func newSimWorld(now time.Time, servers ...string) *simWorld {
	w := &simWorld{now: now, servers: make(map[string]*simServer)}
	for _, name := range servers {
		w.addServer(name)
	}
	return w
}

func (w *simWorld) addServer(name string) {
	w.servers[name] = &simServer{rules: make(map[string]*simRules), last: make(map[EnforceOp]EnforceRequest)}
}

func (w *simWorld) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now.Add(w.ahead)
}

func (w *simWorld) wait(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

// visit requests the sites of a server.
func (w *simWorld) visit(_ context.Context, server string) map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.servers[server]
	if s == nil {
		return nil
	}
	out := make(map[string]int)
	for site, status := range s.sites {
		if out[site] = status(w.requests(s)); s.down || s.hang {
			out[site] = 0
		}
	}
	return out
}

// requests lists the requests whose rules are in effect.
func (w *simWorld) requests(s *simServer) []EnforceRequest {
	var out []EnforceRequest
	for _, id := range slices.Sorted(maps.Keys(s.rules)) {
		if r := s.rules[id]; r.have > 0 && w.now.Before(r.ends) {
			out = append(out, r.now(w.now))
		}
	}
	return out
}

// ttlOf is how long the rules of a request last, which is all that a server knows of it.
func ttlOf(sent string) time.Duration {
	_, ttl, _ := strings.Cut(sent, "\nttl=")
	ttl, _, _ = strings.Cut(ttl, "\n")
	d, err := time.ParseDuration(ttl + "s")
	if err != nil {
		panic(err)
	}
	return d
}

func (w *simWorld) Name() string { return "simulated" }

func (w *simWorld) Available(target string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.servers[target] != nil
}

func (w *simWorld) state(r *simRules) string {
	switch {
	case r.old:
		return RulesOld
	case !w.now.Before(r.ends):
		return RulesEnded
	case r.have < r.total:
		return RulesPartial
	}
	return RulesInEffect
}

func (w *simWorld) Enforce(ctx context.Context, target string, req EnforceRequest) (EnforceReceipt, error) {
	sent, err := req.Render(w.clock())
	if err != nil {
		return EnforceReceipt{}, err
	}
	w.mu.Lock()
	w.reqs = append(w.reqs, strings.TrimSpace(fmt.Sprintf("%s %s %s", target, req.Op, req.ID)))
	s := w.servers[target]
	s.last[req.Op] = req
	if at, ok := ctx.Deadline(); !ok || time.Until(at) > askLimit {
		s.unlimited++
	}
	if s.hang {
		w.mu.Unlock()
		<-ctx.Done()
		return EnforceReceipt{}, ctx.Err()
	}
	rc, err := w.answer(target, s, req, sent)
	during := s.during[req.Op]
	delete(s.during, req.Op)
	w.mu.Unlock()
	if during != nil {
		during()
	}
	return rc, err
}

// answer changes the server as the script does, and returns what KYUU hears of it. sent is the request as it is written.
func (w *simWorld) answer(target string, s *simServer, req EnforceRequest, sent string) (EnforceReceipt, error) {
	arrives, lost := s.lost[req.Op]
	delete(s.lost, req.Op)
	if s.down || lost && !arrives || s.cutsOff != nil && slices.ContainsFunc(w.requests(s), s.cutsOff) {
		return EnforceReceipt{}, fmt.Errorf("kyuu-enforce on %s: %w", target, errors.New("i/o timeout"))
	}
	rc := EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Backend: "nftables", Families: "4,6"}
	if s.refuse > 0 {
		s.refuse--
		rc.Status, rc.Error = "error", "nft_failed"
		if req.Op == EnforceRollback || req.Op == EnforceOff {
			rc.Error, rc.Left = "rules_left", []string{"iptables,KYUU-IN,1"}
			for id, r := range s.rules {
				if id == req.ID || req.Op == EnforceOff {
					r.have = (r.have + 1) / 2 // iptables changes IPv4 and IPv6 one after the other
				}
			}
		}
		return rc, rc.failure(target, req.Op)
	}
	if s.oldScript {
		switch req.Op {
		case EnforceApply, EnforceRenew:
			rc.Status, rc.Error = "error", "unknown_key"
		case EnforceLogins:
			rc.Status, rc.Error = "error", "invalid_op"
		}
		if !rc.OK() {
			return rc, rc.failure(target, req.Op)
		}
	}
	switch req.Op {
	case EnforceApply, EnforceRenew, EnforceChange:
		var list map[string]time.Time
		if req.Kind == ActionBlockSources {
			var old map[string]time.Time
			if r := s.rules[req.ID]; req.Op == EnforceChange {
				if s.wholeLists || r == nil || r.have < r.total || !w.now.Before(r.ends) {
					rc.Status, rc.Error = "error", "not_there"
					return rc, rc.failure(target, req.Op)
				}
				old = r.sources
			}
			if list, rc.Skipped = w.listFrom(s, old, req, sent); len(list) == 0 {
				delete(s.rules, req.ID)
				rc.Status, rc.Error = "error", "no_sources"
				return rc, rc.failure(target, req.Op)
			}
		}
		n := map[ActionKind]int{ActionBlockSource: 2 + 2*len(req.Owners), ActionBlockSources: 4, ActionRestrictServicePort: 3, ActionRateLimitPort: 4, ActionBlockOOBEgress: 12}[req.Kind]
		s.rules[req.ID] = &simRules{req: req, have: n, total: n, since: w.now, ends: w.now.Add(ttlOf(sent)), sources: list}
		rc.Rules, rc.Expires = n, enforceTime(req.Expires)
	case EnforceRollback:
		if r := s.rules[req.ID]; r != nil {
			rc.Rules = r.have
		}
		delete(s.rules, req.ID)
	case EnforceOff:
		s.rules = make(map[string]*simRules)
		if s.fail2ban != "" {
			s.fail2ban = Fail2banFree
		}
	case EnforceFail2banOff:
		s.fail2ban, rc.Fail2ban = Fail2banStopped, Fail2banStopped
	case EnforceFail2banOn:
		s.fail2ban, rc.Fail2ban = Fail2banFree, Fail2banFree
	default:
		if req.Op == EnforceLogins {
			rc.LoginsRead.Open, rc.LoginsRead.Log = true, !s.noJournal
			for _, l := range s.logins {
				ago := w.now.Sub(l.at)
				if l.open || l.how == core.OwnerByKey && ago <= req.Since && !s.noJournal {
					rc.Logins = append(rc.Logins, HostLogin{Addr: netip.MustParseAddr(l.addr), How: l.how, Account: l.account, Ago: ago, Open: l.open})
				}
			}
		}
		rc.Active, rc.Fail2ban = make(map[string]int), s.fail2ban
		for _, id := range slices.Sorted(maps.Keys(s.rules)) {
			r := s.rules[id]
			rc.Active[id] = r.have
			rc.Actions = append(rc.Actions, HostAction{ID: id, State: w.state(r), Expires: enforceTime(r.req.Expires), Rules: r.have})
			rc.InspectRules = append(rc.InspectRules, EnforceInspectedRule{ID: id, Expires: enforceTime(r.req.Expires)})
			if list := r.now(w.now).Sources; len(list) > 0 {
				if rc.Sources == nil {
					rc.Sources = make(map[string]HostSources)
				}
				rc.Sources[id] = HostSources{N: len(list), Digest: sourcesDigest(list)}
			}
		}
	}
	if s.lose > 0 || lost {
		s.lose = max(s.lose-1, 0)
		return EnforceReceipt{}, fmt.Errorf("kyuu-enforce on %s: %w", target, errors.New("connection reset by peer"))
	}
	return rc, nil
}

// mortal is what one process of KYUU has of the world. After its death nothing that it still does has any effect.
type mortal struct {
	store *memEnforcementStore
	world *simWorld
	dead  atomic.Bool
	// between runs before and after every request to a server, and before every change of a record, when the process can
	// hold its locks.
	between func(server string, locked bool)
	// note takes what the process did, for a test that tells how it got where it is.
	note func(format string, args ...any)
}

// mortal lets the Enforcer of the harness be a process that can die.
func (h *enforceHarness) mortal() *mortal {
	m := &mortal{store: h.store, world: h.simWorld}
	h.e.cfg.Store, h.e.cfg.Host, h.e.cfg.Sites = m, m, func(ctx context.Context, server string) map[string]int {
		m.live()
		return m.world.visit(ctx, server)
	}
	return m
}

// run waits until f is done, or the process is dead.
func (m *mortal) run(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	<-done
}

func (m *mortal) live() {
	if m.dead.Load() {
		runtime.Goexit()
	}
}

func (m *mortal) die() {
	m.dead.Store(true)
	runtime.Goexit()
}

func (m *mortal) at(server string, locked bool) {
	if m.live(); m.between != nil {
		m.between(server, locked)
		m.live()
	}
}

func (m *mortal) Name() string { return m.world.Name() }

func (m *mortal) Available(target string) bool {
	m.live()
	return m.world.Available(target)
}

func (m *mortal) Enforce(ctx context.Context, target string, req EnforceRequest) (EnforceReceipt, error) {
	m.at(target, false)
	rc, err := m.world.Enforce(ctx, target, req)
	if m.note != nil {
		m.note("%s %s %s: %s %v %v", target, req.Op, req.ID, rc.Status, rc.Active, err)
	}
	m.at(target, false)
	return rc, err
}

func (m *mortal) PutEnforcementRecord(ctx context.Context, rec core.EnforcementRecord) error {
	m.at(rec.TargetID, true)
	m.noteRecord(rec)
	return m.store.PutEnforcementRecord(ctx, rec)
}

func (m *mortal) SwapEnforcementRecord(ctx context.Context, rec, prev core.EnforcementRecord) (bool, error) {
	m.at(rec.TargetID, true)
	ok, err := m.store.SwapEnforcementRecord(ctx, rec, prev)
	if ok {
		m.noteRecord(rec)
	}
	return ok, err
}

func (m *mortal) noteRecord(rec core.EnforcementRecord) {
	if m.note != nil {
		m.note("%s is %s, error %q, undo %+v, trial %+v, until %s", rec.ID, rec.Status, rec.Error, rec.Undo, rec.Trial, formatPtr(rec.ExpiresAt))
	}
}

func (m *mortal) GetEnforcementRecord(ctx context.Context, id string) (core.EnforcementRecord, error) {
	m.live()
	return m.store.GetEnforcementRecord(ctx, id)
}

func (m *mortal) ListEnforcementRecords(ctx context.Context, f core.EnforcementFilter) ([]core.EnforcementRecord, error) {
	m.live()
	return m.store.ListEnforcementRecords(ctx, f)
}

func (m *mortal) EnforcementState(ctx context.Context, key string) (string, error) {
	m.live()
	return m.store.EnforcementState(ctx, key)
}

func (m *mortal) EnforcementStates(ctx context.Context, prefix string) (map[string]string, error) {
	m.live()
	return m.store.EnforcementStates(ctx, prefix)
}

func (m *mortal) SetEnforcementState(ctx context.Context, key, value string) error {
	m.live()
	return m.store.SetEnforcementState(ctx, key, value)
}

func (m *mortal) Owners(ctx context.Context) ([]core.Owner, error) {
	m.live()
	return m.store.Owners(ctx)
}

func (m *mortal) SeeOwner(ctx context.Context, o core.Owner) error {
	m.live()
	return m.store.SeeOwner(ctx, o)
}

func (m *mortal) PutOwner(ctx context.Context, o core.Owner) error {
	m.live()
	return m.store.PutOwner(ctx, o)
}

func (m *mortal) ForgetOwners(ctx context.Context, before time.Time) error {
	m.live()
	return m.store.ForgetOwners(ctx, before)
}

// reboot takes all rules away, as does `nft flush ruleset`.
func (w *simWorld) reboot(target string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.servers[target].rules = make(map[string]*simRules)
}

// inEffect lists the actions whose rules stop something on a server.
func (w *simWorld) inEffect(target string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for id, r := range w.servers[target].rules {
		if w.now.Before(r.ends) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// blocks reports whether a new connection from addr to a server is dropped.
func (w *simWorld) blocks(target, addr string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	a := netip.MustParseAddr(addr)
	for _, r := range w.servers[target].rules {
		if r.req.Kind == ActionBlockSource && r.have > 0 && w.now.Before(r.ends) {
			if p, err := core.ParseAddrOrPrefix(r.req.Src); err == nil && p.Contains(a) {
				return true
			}
		}
	}
	return false
}
