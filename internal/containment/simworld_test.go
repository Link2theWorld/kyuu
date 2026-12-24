package containment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// simWorld is what is outside of KYUU in the tests of the engine: servers whose firewall is behind kyuu-enforce.sh, and
// the time. TestSimulationAndScriptAgree plays the same steps on it and on the script.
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
	// others are the rules that are not of KYUU.
	others map[string]string
	// down: requests get no answer. The next ones are refused, or their answer gets lost after the change.
	down         bool
	refuse, lose int
	last         map[EnforceOp]EnforceRequest
}

// simRules are the rules of one action in the kernel.
type simRules struct {
	req   EnforceRequest
	have  int
	total int
	ends  time.Time
	old   bool
}

func newSimWorld(now time.Time, servers ...string) *simWorld {
	w := &simWorld{now: now, servers: make(map[string]*simServer)}
	for _, name := range servers {
		w.servers[name] = &simServer{rules: make(map[string]*simRules), others: make(map[string]string), last: make(map[EnforceOp]EnforceRequest)}
	}
	return w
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
	clock := w.clock()
	if _, err := req.Render(clock); err != nil {
		return EnforceReceipt{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reqs = append(w.reqs, strings.TrimSpace(fmt.Sprintf("%s %s %s", target, req.Op, req.ID)))
	s := w.servers[target]
	s.last[req.Op] = req
	if s.down {
		return EnforceReceipt{}, fmt.Errorf("kyuu-enforce on %s: %w", target, errors.New("i/o timeout"))
	}
	rc := EnforceReceipt{Op: string(req.Op), Status: "ok", ID: req.ID, Backend: "nftables", Families: "4,6"}
	if s.refuse > 0 {
		s.refuse--
		rc.Status, rc.Error = "error", "nft_failed"
		if req.Op == EnforceRollback || req.Op == EnforceOff {
			rc.Error, rc.Left = "rules_left", []string{"nftables,inet_kyuu,1"}
		}
		return rc, rc.failure(target, req.Op)
	}
	switch req.Op {
	case EnforceApply, EnforceRenew:
		n := map[ActionKind]int{ActionBlockSource: 2 + 2*len(req.Owners), ActionRestrictServicePort: 3, ActionRateLimitPort: 4, ActionBlockOOBEgress: 12}[req.Kind]
		s.rules[req.ID] = &simRules{req: req, have: n, total: n, ends: w.now.Add(req.Expires.Sub(clock).Truncate(time.Second))}
		rc.Rules, rc.Expires = n, enforceTime(req.Expires)
	case EnforceRollback:
		if r := s.rules[req.ID]; r != nil {
			rc.Rules = r.have
		}
		delete(s.rules, req.ID)
	case EnforceOff:
		s.rules = make(map[string]*simRules)
	default:
		rc.Active = make(map[string]int)
		for _, id := range slices.Sorted(maps.Keys(s.rules)) {
			r := s.rules[id]
			rc.Active[id] = r.have
			rc.Actions = append(rc.Actions, HostAction{ID: id, State: w.state(r), Expires: enforceTime(r.req.Expires), Rules: r.have})
			rc.InspectRules = append(rc.InspectRules, EnforceInspectedRule{ID: id, Expires: enforceTime(r.req.Expires)})
		}
	}
	if s.lose > 0 {
		s.lose--
		return EnforceReceipt{}, fmt.Errorf("kyuu-enforce on %s: %w", target, errors.New("connection reset by peer"))
	}
	return rc, nil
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
