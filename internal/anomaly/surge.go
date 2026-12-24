package anomaly

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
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
)

// surgeWatch counts the requests of one access log by minute.
type surgeWatch struct {
	first, minute int64           // since the epoch: where the log begins, and the minute that is being counted
	counts        [surgeDay]int32 // requests by minute modulo surgeDay, without those of a surge
	usual, limit  int             // requests of the busiest minute before, and from how many on this one is a surge

	requests, missing, proxied int
	clients                    map[string]int

	began, high int64 // the first and the last minute of the surge that goes on, 0 without one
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

// start says that the log is read from at on, though nothing may be in it yet.
func (w *surgeWatch) start(at time.Time) {
	w.first = at.Unix() / 60
	w.minute = w.first
}

// observe counts a request. It returns the surge when this request makes one or ends a minute of it.
func (w *surgeWatch) observe(at time.Time, source string, status int) (surge, bool) {
	minute := at.Unix() / 60
	if w.first == 0 {
		w.start(at)
	}
	news := false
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
	} else if key := core.ClientKey(source); len(w.clients) < maxSurgeClients || w.clients[key] > 0 {
		if w.clients == nil {
			w.clients = make(map[string]int)
		}
		w.clients[key]++
	}
	if w.began == 0 && w.limit > 0 && w.requests >= w.limit {
		w.began, w.high = w.minute, w.minute
		w.peak = w.now()
		news = true
	}
	return w.peak, news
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
	w.minute = minute
	w.requests, w.missing, w.proxied = 0, 0, 0
	clear(w.clients)
	if w.began > 0 && minute-w.high > surgeOver {
		w.began = 0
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
		s.Top = slices.MaxFunc(slices.Sorted(maps.Keys(w.clients)), func(a, b string) int { return cmp.Compare(w.clients[a], w.clients[b]) })
		s.TopRequests = w.clients[s.Top]
	}
	return s
}
