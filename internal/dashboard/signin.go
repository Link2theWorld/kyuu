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
	freeGuesses    = 5   // of one visitor, before the first wait
	freeForAll     = 100 // of all visitors together: behind some proxies one can pass for many
	maxGuessWait   = time.Minute
	guessesForgets = 15 * time.Minute // after the last wrong token
)

// guesses makes whoever tries tokens wait. A wait is short and ends by itself, a session goes on during it, and the
// computer of KYUU has a count of its own: strangers cannot keep the owner out.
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
	who := []string{"here"}
	if !OnThisComputer(r) {
		who = []string{visitor(r), "everybody"}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, x := range g.by {
		if now.Sub(x.last) > guessesForgets {
			delete(g.by, k)
		}
	}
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
		if over := x.wrong - []int{freeGuesses, freeForAll}[i]; over >= 0 {
			x.until = now.Add(min(time.Second<<min(over, 6), maxGuessWait))
		}
	}
	return false, 0
}

// visitor tells the visitors of a proxy apart by the address that the proxy added last.
func visitor(r *http.Request) string {
	addr := connAddr(r)
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			addr = p.Addr()
		}
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	client, _ := netip.ParseAddr(strings.TrimSpace(hops[len(hops)-1]))
	return addr.String() + " " + client.String()
}
