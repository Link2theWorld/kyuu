package anomaly

import (
	"cmp"
	"hash/maphash"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// A surge is a minute with far more requests than any minute of the day before. It can be an attack or a link that many
// people follow. The log does not tell which.

const (
	// surgeMin is how many requests a minute of a surge has at least, and surgeFactor how many times as many as the
	// busiest minute before it.
	surgeMin    = 3000
	surgeFactor = 5

	surgeDay     = 24 * 60 // minutes that count as before
	surgeLead    = 5       // the last minutes do not: a surge builds up
	surgeHistory = 15      // minutes that the log has to go back, surgeLead included
	surgeOver    = 10      // minutes without so many requests that end a surge
	surgeUsual   = 60      // minutes after which this is how busy the site is

	maxSurgeClients = 10_000

	// floodFrom is how many requests within two minutes make a client part of a flood, when it came with the surge and has
	// not loaded a page with its files as a browser does.
	floodFrom    = 60
	surgeKnown   = 12 * 60 // minutes after which half of the clients that came before are forgotten
	maxSurgeKnow = 200_000 // of them in each half; with more nobody can tell who is new
)

// Flooder is a client that sends many requests in a surge and was not there before it.
type Flooder struct {
	Client   string // see core.ClientKey
	At       time.Time
	TargetID string
	Hostname string
	LogHost  string // see MetaLogHost
	Requests int    // within two minutes
	Through  Through
	Peer     string // see AnomalyEvent
}

// surgeWatch counts the requests of one access log by minute.
type surgeWatch struct {
	first, minute int64           // since the epoch: where the log begins, and the minute that is being counted
	counts        [surgeDay]int32 // requests by minute modulo surgeDay, without those of a surge
	usual, limit  int             // requests of the busiest minute before, and from how many on this one is a surge

	requests, missing, proxied int
	clients, before            map[string]came     // in this minute, and in the last one
	known                      [2]map[uint64]int64 // the minute in which each client first came, without those of a surge
	halved                     int64

	began, high int64           // the first and the last minute of the surge that goes on, 0 without one
	readers     map[string]bool // who loaded pages with their files in it
	peak        surge
}

// surge is the busiest minute of a surge.
type surge struct {
	Requests, Usual int
	Clients         int    // at most maxSurgeClients
	Top             string // the client that sent the most requests, unless a proxy hides the clients
	TopRequests     int
	Missing         int // requests for something that does not exist
}

// came is what a client asked for in a minute.
type came struct {
	n, pages, files int // the last two only during a surge
	told            bool
}

// start says that the log is read from at on, though nothing may be in it yet.
func (w *surgeWatch) start(at time.Time) {
	w.first = at.Unix() / 60
	w.minute = w.first
}

// observe counts a request. It returns the surge when this request makes one or ends a minute of it.
func (w *surgeWatch) observe(at time.Time, source string, status int, kind func() tarpit.VisitKind) (s surge, news bool, flood int) {
	minute := at.Unix() / 60
	if w.first == 0 {
		w.start(at)
	}
	if minute > w.minute { // a line that was logged late counts as one of this minute
		news = w.finish()
		w.next(minute)
	}
	w.requests++
	if status == http.StatusNotFound {
		w.missing++
	}
	if sharedSource(source) {
		w.proxied++
	} else if key := core.ClientKey(source); len(w.clients) < maxSurgeClients || w.clients[key].n > 0 {
		if w.clients == nil {
			w.clients = make(map[string]came)
		}
		c := w.clients[key]
		c.n++
		if w.began > 0 {
			switch kind() {
			case tarpit.VisitPage, tarpit.VisitSignIn:
				c.pages++
			case tarpit.VisitFile:
				c.files++
			}
			last := w.before[key]
			if c.pages+last.pages > 0 && c.files+last.files >= minPageFiles && len(w.readers) < maxSurgeKnow {
				w.readers[key] = true
			}
			if !c.told && c.n+last.n >= floodFrom && !w.readers[key] && !w.cameBefore(key) {
				c.told, flood = true, c.n+last.n
			}
		}
		w.clients[key] = c
	}
	if w.began == 0 && w.limit > 0 && w.requests >= w.limit {
		w.began, w.high, w.readers = w.minute, w.minute, make(map[string]bool)
		w.peak = w.now()
		news = true
	}
	return w.peak, news, flood
}

// finish ends the current minute and reports whether it was one of a surge.
func (w *surgeWatch) finish() bool {
	high := w.began > 0 && w.requests >= w.limit
	if high {
		w.high = w.minute
		if now := w.now(); now.Requests > w.peak.Requests {
			w.peak = now
		}
	}
	if w.began == 0 {
		w.remember()
	}
	if w.began == 0 || w.minute-w.began >= surgeUsual {
		w.counts[w.minute%surgeDay] = int32(min(w.requests, 1<<30))
	}
	return high
}

// next begins a minute.
func (w *surgeWatch) next(minute int64) {
	for m := max(w.minute+1, minute-surgeDay+1); m <= minute; m++ {
		w.counts[m%surgeDay] = 0
	}
	gap := minute - w.minute
	w.minute = minute
	w.requests, w.missing, w.proxied = 0, 0, 0
	if w.before, w.clients = w.clients, w.before; gap > 1 {
		clear(w.before)
	}
	clear(w.clients)
	if w.began > 0 && minute-w.high > surgeOver {
		w.began, w.readers = 0, nil
	}
	w.usual, w.limit = 0, 0
	if minute-w.first < surgeHistory {
		return
	}
	for m := max(w.first, minute-surgeDay+1); m <= minute-surgeLead; m++ {
		w.usual = max(w.usual, int(w.counts[m%surgeDay]))
	}
	w.limit = max(surgeMin, surgeFactor*w.usual)
}

func (w *surgeWatch) now() surge {
	s := surge{Requests: w.requests, Usual: w.usual, Missing: w.missing}
	if 2*w.proxied > w.requests {
		return s
	}
	s.Clients = len(w.clients)
	if s.Clients > 0 {
		s.Top = slices.MaxFunc(slices.Sorted(maps.Keys(w.clients)), func(a, b string) int { return cmp.Compare(w.clients[a].n, w.clients[b].n) })
		s.TopRequests = w.clients[s.Top].n
	}
	return s
}

// remember keeps who came in a minute that is not part of a surge.
func (w *surgeWatch) remember() {
	if w.known[0] == nil || w.minute-w.halved >= surgeKnown {
		w.known[0], w.known[1], w.halved = make(map[uint64]int64), w.known[0], w.minute
	}
	for key := range w.clients {
		id := maphash.String(browserSeed, key)
		first, ok := w.known[0][id]
		if !ok {
			if first, ok = w.known[1][id]; !ok {
				first = w.minute
			}
			if len(w.known[0]) < maxSurgeKnow {
				w.known[0][id] = first
			}
		}
	}
}

// cameBefore reports whether a client came before the surge began to build up, or whether nobody can tell.
func (w *surgeWatch) cameBefore(key string) bool {
	id := maphash.String(browserSeed, key)
	for _, half := range w.known {
		if first, ok := half[id]; ok && first <= w.began-surgeLead || len(half) >= maxSurgeKnow {
			return true
		}
	}
	return false
}
