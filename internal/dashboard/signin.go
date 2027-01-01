package dashboard

import (
	"crypto/sha256"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const signInPath = "/api/v1/session"

// handleSignIn starts the session of a browser, POST {"token": "..."}. It works on a read-only console too.
func (s *Server) handleSignIn(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	expected := s.resolveExpectedToken()
	if expected == "" {
		s.writeUnauthorized(w, r)
		return
	}
	if !checkMutationOrigin(r, false) {
		s.writeJSONError(w, http.StatusForbidden, "Sign in from the page of KYUU. A proxy has to pass on the Host header")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch ok, wait := s.guesses.judge(r, strings.TrimSpace(req.Token), expected, s.now()); {
	case wait > 0:
		s.writeWait(w, wait)
	case !ok:
		s.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Wrong token", "code": CodeWrongToken})
	default:
		startSession(w, r, expected)
		s.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func (s *Server) writeWait(w http.ResponseWriter, wait time.Duration) {
	seconds := int((wait + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	s.writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "Too many wrong tokens", "code": CodeWait, "seconds": seconds})
}

const (
	freeGuesses    = 5    // of one visitor, before the first wait
	freeForNetwork = 100  // of an IPv6 network, the most addresses that one customer gets
	maxTold        = 1000 // visitors with wrong tokens that one proxy tells apart. More are made up.
	maxGuessWait   = time.Minute
	guessesForgets = 15 * time.Minute // after the last wrong token

	crowdPause = maxGuessWait / maxTold // after each wrong token of a crowd: it is no faster than maxTold visitors who wait
	crowdAhead = 20 * crowdPause        // so many at once are fine
)

// guesses makes whoever tries tokens wait. A wait is short and ends by itself, a session goes on during it, and nobody
// waits for the guesses of somebody else: strangers cannot keep the owner out. Only a crowd, the visitors that a proxy does
// not tell apart, has a pause for all together, which is too short to notice until they guess all the time.
type guesses struct {
	mu sync.Mutex
	by map[string]*guessed
}

type guessed struct {
	wrong       int
	token       [32]byte // the last one. A program that repeats an old token learns nothing from it.
	last, until time.Time
}

func (g *guesses) judge(r *http.Request, token, expected string, now time.Time) (ok bool, wait time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, x := range g.by {
		if now.Sub(x.last) > guessesForgets {
			delete(g.by, k)
		}
	}
	who, crowd := g.visitor(r)
	keys := who
	if crowd != "" {
		keys = append(keys, crowd)
	}
	for _, k := range keys {
		if x := g.by[k]; x != nil {
			wait = max(wait, x.until.Sub(now))
		}
	}
	if wait > 0 {
		return false, wait
	}
	if constantTimeTokenEqual(token, expected) {
		if len(who) > 0 {
			delete(g.by, who[0])
		}
		return true, 0
	}
	sum := sha256.Sum256([]byte(token))
	if slices.ContainsFunc(keys, func(k string) bool { return g.by[k] != nil && g.by[k].token == sum }) {
		return false, 0
	}
	if g.by == nil {
		g.by = map[string]*guessed{}
	}
	for i, k := range keys {
		x := g.by[k]
		if x == nil {
			if crowd != "" && k != crowd {
				g.forgetOne(crowd + " ")
			}
			x = &guessed{}
			g.by[k] = x
		}
		x.wrong, x.token, x.last = x.wrong+1, sum, now
		if k == crowd {
			if free := now.Add(-crowdAhead); x.until.Before(free) {
				x.until = free
			}
			x.until = x.until.Add(crowdPause)
		} else if over := x.wrong - []int{freeGuesses, freeForNetwork}[i]; over >= 0 {
			x.until = now.Add(min(time.Second<<min(over, 6), maxGuessWait))
		}
	}
	return false, 0
}

// visitor returns what the wrong tokens of r count for: its address, or the two networks of an IPv6 address.
//
// A proxy next to KYUU tells its visitors apart by the address that it added last. One that adds none passes on what a
// stranger wrote there, who can then be somebody else each time. When an address is missing, or there are too many, the
// visitors of the proxy are also a crowd. From the internet, nobody has a say in it.
func (g *guesses) visitor(r *http.Request) (who []string, crowd string) {
	if OnThisComputer(r) {
		return []string{"here"}, ""
	}
	addr := connAddr(r)
	own := places(addr)
	if !besideKYUU(addr) {
		return own, ""
	}
	via := own[0] + " "
	if hops := r.Header.Values("X-Forwarded-For"); len(hops) > 0 {
		last := hops[len(hops)-1]
		if client, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])); err == nil {
			for _, place := range places(client.Unmap().WithZone("")) {
				who = append(who, via+place)
			}
		}
	}
	if len(who) == 0 || g.told(via) >= maxTold {
		crowd = own[0]
	}
	return who, crowd
}

func places(addr netip.Addr) []string {
	if !addr.Is6() {
		return []string{addr.String()}
	}
	home, _ := addr.Prefix(64)
	network, _ := addr.Prefix(48)
	return []string{home.String(), network.String()}
}

func (g *guesses) told(via string) (n int) {
	for k := range g.by {
		if strings.HasPrefix(k, via) {
			n++
		}
	}
	return n
}

// forgetOne makes room for another visitor of a proxy that has maxTold: the one that was quiet the longest goes.
func (g *guesses) forgetOne(via string) {
	oldest := ""
	for k, x := range g.by {
		if strings.HasPrefix(k, via) && (oldest == "" || x.last.Before(g.by[oldest].last)) {
			oldest = k
		}
	}
	delete(g.by, oldest)
}

var tailscale = netip.MustParsePrefix("100.64.0.0/10") // and other networks that providers share

func besideKYUU(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || tailscale.Contains(addr)
}
