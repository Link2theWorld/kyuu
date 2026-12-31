package dashboard

import (
	"crypto/sha256"
	"net/http"
	"net/netip"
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
)

// guesses makes whoever tries tokens wait. A wait is short and ends by itself, a session goes on during it, and nobody
// waits for the guesses of somebody else: strangers cannot keep the owner out.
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
	who := g.visitor(r)
	for _, k := range who {
		if x := g.by[k]; x != nil {
			wait = max(wait, x.until.Sub(now))
		}
	}
	if wait > 0 {
		return false, wait
	}
	if constantTimeTokenEqual(token, expected) {
		delete(g.by, who[0])
		return true, 0
	}
	sum := sha256.Sum256([]byte(token))
	if x := g.by[who[0]]; x != nil && x.token == sum {
		return false, 0
	}
	if g.by == nil {
		g.by = map[string]*guessed{}
	}
	for i, k := range who {
		x := g.by[k]
		if x == nil {
			x = &guessed{}
			g.by[k] = x
		}
		x.wrong, x.token, x.last = x.wrong+1, sum, now
		if over := x.wrong - []int{freeGuesses, freeForNetwork}[i]; over >= 0 {
			x.until = now.Add(min(time.Second<<min(over, 6), maxGuessWait))
		}
	}
	return false, 0
}

// visitor returns what the wrong tokens of r count for: its address, or the two networks of an IPv6 address.
//
// A proxy next to KYUU tells its visitors apart by the address that it added last. One that adds none passes on what a
// stranger wrote there, who can then be somebody else each time. Its visitors count as one once a request without an
// address had a wrong token, or too many addresses did. From the internet, nobody has a say in it.
func (g *guesses) visitor(r *http.Request) []string {
	if OnThisComputer(r) {
		return []string{"here"}
	}
	addr := connAddr(r)
	own := places(addr)
	if hops := r.Header.Values("X-Forwarded-For"); len(hops) > 0 && besideKYUU(addr) && g.by[own[0]] == nil {
		last := hops[len(hops)-1]
		client, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:]))
		if via := own[0] + " "; err == nil && g.told(via) < maxTold {
			own = places(client.Unmap().WithZone(""))
			for i := range own {
				own[i] = via + own[i]
			}
		}
	}
	return own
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

var tailscale = netip.MustParsePrefix("100.64.0.0/10") // and other networks that providers share

func besideKYUU(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || tailscale.Contains(addr)
}
