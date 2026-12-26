package tarpit

import (
	"cmp"
	"container/heap"
	"container/list"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// A client that takes another address for every request or two never does enough from any of them to stand out. The crowd
// detector looks at such clients together: those that come to a real site for one thing, such as to register, and leave.
//
// The phones of one provider share a network too, and their owners may all register and leave after a message with a link.
// An access log does not tell the two apart, so a crowd is for a person to judge.

const (
	crowdWindow = time.Hour
	// crowdSettle is how long a client has to be gone before it counts. Who registers to use the site goes on within it.
	crowdSettle = 2 * time.Minute
	// crowdMaxOther is how many other requests a client of a crowd may make, such as for the form or a captcha.
	crowdMaxOther = 3
	// crowdMinClients is how many clients of nearby networks make a crowd, and crowdMinSpread how many from anywhere do.
	crowdMinClients = 20
	crowdMinSpread  = 40
	// crowdVisitorFactor is by how much a crowd has to outnumber the clients that use the site.
	crowdVisitorFactor = 3
	// crowdNamesPerGuess: a missing name that many clients ask for is an app or a link that is out of date, not a guess.
	crowdNamesPerGuess = 2
	// crowdRepeat is how long a crowd that goes on stays quiet, for the same reason as sshEventRepeatInterval.
	crowdRepeat = time.Minute

	maxCrowdVisits = 16384
	maxCrowdNames  = 4
)

// Crowd is a group of clients that came to the site for one thing and left.
type Crowd struct {
	// Network holds the clients. It is not valid when they come from everywhere.
	Network netip.Prefix
	Clients int
	// Visitors is how many other clients of Network use the site.
	Visitors int
	// What the clients came for: names that do not exist, sign-ins that failed, or things that a site hands out.
	Guesses, SignIns, Claims int
	// Accepted is how many clients got what they claimed.
	Accepted int
	// Method and Route are what most clients asked for.
	Method, Route string
}

type crowdAim uint8

const (
	aimNone crowdAim = iota
	aimGuess
	aimSignIn
	aimClaim
	crowdAims
)

// claimWords name what a site hands out once per person, so that a person gains from coming back as somebody else.
var claimWords = map[string]bool{
	"register": true, "registration": true, "registrations": true, "signup": true, "enroll": true, "enrollment": true,
	"key": true, "keys": true, "apikey": true, "apikeys": true, "license": true, "licenses": true, "licence": true, "licences": true,
	"trial": true, "trials": true, "activate": true, "activation": true, "claim": true, "claims": true,
	"redeem": true, "redemption": true, "coupon": true, "coupons": true, "voucher": true, "vouchers": true,
	"invite": true, "invites": true, "invitation": true, "invitations": true,
	"reward": true, "rewards": true, "gift": true, "gifts": true, "bonus": true, "lottery": true,
	"sms": true, "otp": true, // messages that the site pays for
}

// aimOf returns what a request shows a client to be after, if it is one of the things that crowds come for.
func aimOf(e *longHorizonProbe) crowdAim {
	reads := e.method == "GET" || e.method == "HEAD"
	switch status := e.statusReturned; {
	case e.crawler, status >= 500 && status != 501:
	case e.signIn == signInFailed:
		return aimSignIn
	case !reads && (e.field.has(fieldRegisterSubmit) || namesClaim(e.normalizedRoute)):
		return aimClaim
	case status == 405, status == 415, status == 422, status == 501, // no page of the site sends such a request
		(status == 400 || status == 404) && (!reads || e.field.has(fieldAPI)):
		return aimGuess
	}
	return aimNone
}

func namesClaim(route string) bool {
	return slices.ContainsFunc(segmentWords(route), func(word string) bool { return claimWords[word] })
}

type visitState uint8

const (
	visitOpen visitState = iota
	visitLeft            // came for one thing and left
	visitUses            // uses the site
)

// crowdVisit is what one client did, until it has been gone for crowdWindow.
type crowdVisit struct {
	client   netip.Prefix
	network  netip.Prefix // IPv4 /24, IPv6 /48
	last     time.Time
	other    int // requests for anything else
	aims     [crowdAims]int
	names    []uint64 // what it guessed
	what     string   // method and route of its last request with an aim
	accepted bool
	signedIn bool

	state   visitState
	leftFor crowdAim
	usesFor [crowdAims]bool
	waiting bool
	elem    *list.Element // nil once forgotten
}

func (v *crowdVisit) aim() crowdAim {
	for _, aim := range []crowdAim{aimClaim, aimSignIn, aimGuess} {
		if v.aims[aim] > 0 {
			return aim
		}
	}
	return aimNone
}

// crowdBlock holds the clients of an IPv4 /20 or IPv6 /44. Networks this close together usually have one owner.
type crowdBlock struct {
	left       map[netip.Prefix]*crowdVisit // by client
	users      map[netip.Prefix]int         // by network
	next       int                          // size of left that is worth another look
	reportedAt time.Time
}

type crowdWait struct {
	visit *crowdVisit
	due   time.Time
}

// crowdQueue is a heap of the clients that may have left, the one that has been gone longest first.
type crowdQueue []crowdWait

func (q crowdQueue) Len() int           { return len(q) }
func (q crowdQueue) Less(i, j int) bool { return q[i].due.Before(q[j].due) }
func (q crowdQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *crowdQueue) Push(w any)        { *q = append(*q, w.(crowdWait)) }
func (q *crowdQueue) Pop() any {
	last := len(*q) - 1
	w := (*q)[last]
	(*q)[last] = crowdWait{}
	*q = (*q)[:last]
	return w
}

type crowdDetector struct {
	now     time.Time
	lru     *list.List // of *crowdVisit
	visits  map[netip.Prefix]*crowdVisit
	blocks  map[netip.Prefix]*crowdBlock
	waiting crowdQueue
	left    [crowdAims]int // clients in visitLeft by what they came for
	users   [crowdAims]int // clients in visitUses that did the same thing
	around  [crowdAims]time.Time
}

func newCrowdDetector() *crowdDetector {
	return &crowdDetector{
		lru:    list.New(),
		visits: make(map[netip.Prefix]*crowdVisit),
		blocks: make(map[netip.Prefix]*crowdBlock),
	}
}

// networkBlock returns the block that a network of clientNetwork is in.
func networkBlock(network netip.Prefix) netip.Prefix {
	bits := 44
	if network.Addr().Is4() {
		bits = 20
	}
	return netip.PrefixFrom(network.Addr(), bits).Masked()
}

// observe adds a request of the access log and returns the crowds that are clear by the time it was made.
func (d *crowdDetector) observe(source string, e *longHorizonProbe) []Crowd {
	addr, err := netip.ParseAddr(source)
	if err != nil || e.method == "OPTIONS" { // browsers send these on their own
		return nil
	}
	if e.ts.After(d.now) {
		d.now = e.ts
	}
	v := d.visit(addr)
	v.last = d.now
	if v.state == visitLeft {
		d.setState(v, visitOpen)
	}
	aim := aimOf(e)
	switch {
	case aim != aimNone:
		v.aims[aim]++
		v.what = e.method + " " + e.normalizedRoute
		v.accepted = v.accepted || (aim == aimClaim && e.statusReturned >= 200 && e.statusReturned < 400)
		if aim == aimGuess && len(v.names) < maxCrowdNames && !slices.Contains(v.names, e.field.templateKey) {
			v.names = append(v.names, e.field.templateKey)
		}
	case !e.ordinary || answered(e.statusReturned):
		v.other++
		v.signedIn = v.signedIn || e.signIn == signInAccepted
	}
	if v.other > crowdMaxOther {
		d.setState(v, visitUses)
	}
	d.wait(v)
	return d.settle()
}

func (d *crowdDetector) visit(addr netip.Addr) *crowdVisit {
	for tail := d.lru.Back(); tail != nil; tail = d.lru.Back() {
		v := tail.Value.(*crowdVisit)
		if d.now.Sub(v.last) <= crowdWindow && len(d.visits) < maxCrowdVisits {
			break
		}
		d.setState(v, visitOpen)
		d.lru.Remove(tail)
		v.elem = nil
		delete(d.visits, v.client)
	}
	client := core.ClientNetwork(addr)
	v, ok := d.visits[client]
	if !ok {
		v = &crowdVisit{client: client, network: clientNetwork(addr)}
		v.elem = d.lru.PushFront(v)
		d.visits[client] = v
	}
	d.lru.MoveToFront(v.elem)
	return v
}

func (d *crowdDetector) wait(v *crowdVisit) {
	if v.state == visitOpen && !v.waiting && v.aim() != aimNone {
		v.waiting = true
		heap.Push(&d.waiting, crowdWait{v, v.last.Add(crowdSettle)})
	}
}

// settle counts the clients that have been gone for crowdSettle.
func (d *crowdDetector) settle() []Crowd {
	var found []Crowd
	for len(d.waiting) > 0 && !d.waiting[0].due.After(d.now) {
		v := heap.Pop(&d.waiting).(crowdWait).visit
		v.waiting = false
		if v.elem == nil || v.state != visitOpen {
			continue
		}
		if d.now.Sub(v.last) < crowdSettle {
			d.wait(v)
			continue
		}
		d.setState(v, visitLeft)
		if c, ok := d.look(networkBlock(v.network)); ok {
			found = append(found, c)
		} else if c, ok := d.lookAround(v.leftFor); ok {
			found = append(found, c)
		}
	}
	return found
}

func (d *crowdDetector) setState(v *crowdVisit, state visitState) {
	key := networkBlock(v.network)
	b := d.blocks[key]
	if b == nil {
		b = &crowdBlock{left: make(map[netip.Prefix]*crowdVisit), users: make(map[netip.Prefix]int)}
		d.blocks[key] = b
	}
	if v.state != state {
		switch v.state {
		case visitLeft:
			delete(b.left, v.client)
			b.next = min(b.next, len(b.left)+1)
			d.left[v.leftFor]--
		case visitUses:
			if b.users[v.network]--; b.users[v.network] == 0 {
				delete(b.users, v.network)
			}
		}
		switch v.state = state; state {
		case visitLeft:
			v.leftFor = v.aim()
			b.left[v.client] = v
			d.left[v.leftFor]++
		case visitUses:
			b.users[v.network]++
		}
	}
	for aim, did := range [crowdAims]bool{aimClaim: v.aims[aimClaim] > 0, aimSignIn: v.aims[aimSignIn] > 0 || v.signedIn} {
		if did = did && state == visitUses; did == v.usesFor[aim] {
			continue
		}
		if v.usesFor[aim] = did; did {
			d.users[aim]++
		} else {
			d.users[aim]--
		}
	}
	if len(b.left) == 0 && len(b.users) == 0 {
		delete(d.blocks, key)
	}
}

// look returns the clients that left from the networks of one block, if they are a crowd.
func (d *crowdDetector) look(key netip.Prefix) (Crowd, bool) {
	b := d.blocks[key]
	if len(b.left) < max(crowdMinClients, b.next) || d.now.Sub(b.reportedAt) < crowdRepeat {
		return Crowd{}, false
	}
	b.next = len(b.left) + len(b.left)/10 + 1
	parts := make(map[netip.Prefix]bool)
	for _, v := range b.left {
		for bits := key.Bits(); bits <= v.network.Bits(); bits++ {
			parts[netip.PrefixFrom(v.network.Addr(), bits).Masked()] = true
		}
	}
	// The smallest network that holds nine tenths of them, so that a block hits few others.
	var found Crowd
	for _, network := range slices.SortedFunc(maps.Keys(parts), func(a, b netip.Prefix) int {
		return cmp.Or(b.Bits()-a.Bits(), a.Addr().Compare(b.Addr()))
	}) {
		c := crowdOf(maps.Values(b.left), network)
		for from, users := range b.users {
			if network.Contains(from.Addr()) {
				c.Visitors += users
			}
		}
		if c.Clients < crowdMinClients || c.Clients < crowdVisitorFactor*c.Visitors {
			continue
		}
		if 9*c.Clients > 10*found.Clients || (network.Bits() == found.Network.Bits() && c.Clients > found.Clients) {
			found = c
		}
	}
	if found.Clients == 0 {
		return Crowd{}, false
	}
	b.reportedAt = d.now
	return found, true
}

// lookAround returns the clients that came for the same thing from everywhere, if they are a crowd. Nobody can block those,
// but the site can ask for more before it hands something out. Strangers who guess names are on every site.
func (d *crowdDetector) lookAround(aim crowdAim) (Crowd, bool) {
	if aim == aimGuess || d.left[aim] < crowdMinSpread || d.now.Before(d.around[aim]) {
		return Crowd{}, false
	}
	d.around[aim] = d.now.Add(crowdRepeat)
	var left []*crowdVisit
	for _, b := range d.blocks {
		if d.now.Sub(b.reportedAt) < crowdWindow {
			continue
		}
		for _, v := range b.left {
			if v.leftFor == aim {
				left = append(left, v)
			}
		}
	}
	if len(left) < crowdMinSpread || len(left) < crowdVisitorFactor*d.users[aim] {
		return Crowd{}, false
	}
	d.around[aim] = d.now.Add(crowdWindow)
	return crowdOf(slices.Values(left), netip.Prefix{}), true
}

func crowdOf(left iter.Seq[*crowdVisit], network netip.Prefix) Crowd {
	c := Crowd{Network: network}
	names, what := make(map[uint64]bool), make(map[string]int)
	for v := range left {
		if network.IsValid() && !network.Contains(v.network.Addr()) {
			continue
		}
		switch v.leftFor {
		case aimGuess:
			c.Guesses++
			for _, name := range v.names {
				names[name] = true
			}
		case aimSignIn:
			c.SignIns++
		case aimClaim:
			c.Claims++
		}
		if v.accepted {
			c.Accepted++
		}
		what[v.what]++
	}
	c.Guesses = min(c.Guesses, crowdNamesPerGuess*len(names))
	c.Clients = c.Guesses + c.SignIns + c.Claims
	if len(what) > 0 {
		c.Method, c.Route, _ = strings.Cut(slices.MaxFunc(slices.Sorted(maps.Keys(what)), func(a, b string) int { return what[a] - what[b] }), " ")
	}
	return c
}
