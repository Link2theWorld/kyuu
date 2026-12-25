package anomaly

import (
	"bufio"
	"hash/maphash"
	"io"
	"maps"
	"math/bits"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

// Some addresses stand for many people: a proxy in front of the server whose log names the proxy instead of the visitors, an
// office, a mobile network. A block of one of them hits everybody behind it. A log shows them by what ordinary visitors do:
// several browsers load whole pages, some now and some hours later, or requests are answered all day long. A tool can take the
// names of three browsers in one minute.
const (
	minVisitors     = 3                // browsers; one person has two of them now and then
	minVisitorHours = 4                // of a day in which they loaded whole pages
	minVisitedHours = 8                // of a day, with more answers than refusals
	visitFor        = 24 * time.Hour   // how long a visit counts
	pageLoad        = 10 * time.Second // in which the files of a page follow it
	minPageFiles    = 2                // that make a page a whole one
	tellVisitors    = time.Hour        // how often about one address
	maxBrowsers     = 2 * minVisitors  // remembered for one address
	maxVisited      = 4096             // addresses remembered for one log
)

// Visitors says that ordinary visitors of a website come from an address.
type Visitors struct {
	IP string // for IPv6 the /64 network
	At time.Time
}

// logVisitors remembers what the addresses in one access log were given.
type logVisitors struct {
	from  map[string]*visited
	swept time.Time
}

type visited struct {
	browsers          map[uint64]loads
	hour              int64 // since 1970, of the next three
	answered, refused int
	paged             bool   // a browser loaded a whole page
	hours, visits     uint32 // of the day before that, the latest in the lowest bit: more was answered than refused, and paged too
	last, told        time.Time
}

// loads is what a browser was given.
type loads struct {
	page  time.Time // when it began to load a page
	files int       // of that page
	whole time.Time // when it last had a page with its files
}

var browserSeed = maphash.MakeSeed()

// note takes in a request and reports whether ordinary visitors come from its address, once in a while for each address.
func (v *logVisitors) note(e parsedAccessLog) bool {
	if e.Method != http.MethodGet || e.Unsure || sharedSource(e.SourceIP) {
		return false
	}
	at, kind := e.Timestamp, tarpit.KindOfVisit(e.Path, e.Markers)
	answered := e.StatusCode >= 200 && e.StatusCode < 300 || e.StatusCode == http.StatusNotModified
	from := core.ClientKey(e.SourceIP)
	f := v.from[from]
	if f == nil {
		if !answered || !v.room(at) {
			return false
		}
		if v.from == nil {
			v.from = make(map[string]*visited)
		}
		f = &visited{browsers: make(map[uint64]loads), hour: at.Unix() / 3600}
		v.from[strings.Clone(from)] = f
	}
	f.last = at
	if gone := at.Unix()/3600 - f.hour; gone > 0 {
		f.hours <<= 1
		if f.answered > f.refused {
			f.hours |= 1
		}
		f.hours = f.hours << min(gone-1, 24) & (1<<24 - 1)
		f.visits = f.visitHours() << min(gone-1, 24) & (1<<24 - 1)
		f.hour, f.answered, f.refused, f.paged = f.hour+gone, 0, 0, false
	}
	switch {
	case kind == tarpit.VisitOther:
		return false
	case !answered:
		if e.StatusCode >= 400 && e.StatusCode < 500 {
			f.refused++
		}
		return false
	case kind != tarpit.VisitSignIn: // guesses begin with that page
		f.answered++
	}
	f.load(e, kind)
	if !f.many(at) || at.Sub(f.told).Abs() < tellVisitors {
		return false
	}
	f.told = at
	return true
}

// load notes what a browser was given. A tool that takes another name for each request loads no page with its files.
func (f *visited) load(e parsedAccessLog, kind tarpit.VisitKind) {
	if e.UserAgent == "" || e.UserAgent == "-" {
		return
	}
	id := maphash.String(browserSeed, e.UserAgent+"\n"+e.Forwarded)
	b, known := f.browsers[id]
	loading := e.Timestamp.Sub(b.page) <= pageLoad
	if kind == tarpit.VisitFile && !loading {
		return
	}
	if !known && len(f.browsers) >= maxBrowsers {
		var oldest uint64
		found := false
		for other, l := range f.browsers {
			if e.Timestamp.Sub(l.whole) > visitFor && (!found || l.page.Before(f.browsers[oldest].page)) {
				oldest, found = other, true
			}
		}
		if !found {
			return
		}
		delete(f.browsers, oldest)
	}
	if !loading {
		b.page, b.files = e.Timestamp, 0
	} else if kind == tarpit.VisitFile {
		if b.files++; b.files >= minPageFiles {
			b.whole, f.paged = e.Timestamp, true
		}
	}
	f.browsers[id] = b
}

// visitHours returns visits with the current hour.
func (f *visited) visitHours() uint32 {
	if f.paged && f.answered > f.refused {
		return f.visits<<1 | 1
	}
	return f.visits << 1
}

func (f *visited) many(now time.Time) bool {
	n := 0
	for _, b := range f.browsers {
		if now.Sub(b.whole) <= visitFor {
			n++
		}
	}
	return n >= minVisitors && bits.OnesCount32(f.visitHours()) >= minVisitorHours || bits.OnesCount32(f.hours) >= minVisitedHours
}

// room reports whether another address can be remembered. When there are too many, those without a visit so far go.
func (v *logVisitors) room(now time.Time) bool {
	if len(v.from) < maxVisited {
		return true
	}
	if now.Sub(v.swept).Abs() < time.Minute {
		return false
	}
	v.swept = now
	maps.DeleteFunc(v.from, func(_ string, f *visited) bool {
		for _, b := range f.browsers {
			if now.Sub(b.whole) <= visitFor {
				return false
			}
		}
		return f.hours == 0 || now.Sub(f.last) > visitFor
	})
	return len(v.from) < maxVisited
}

// lookBack takes in the visitors of the time before Run, from the end of the log. A log that it cannot read is reported when
// something is added to it.
func (w *LogTailWatcher) lookBack(st *tailFileState, info os.FileInfo) {
	f, err := openLog(st.path, info)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	from := max(0, info.Size()-logTail)
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return
	}
	format := st.format
	lines := bufio.NewReaderSize(io.LimitReader(f, info.Size()-from), logBuffer)
	for {
		line, consumed, complete, truncated, err := readBoundedLine(lines, maxLogLineBytes, logTail)
		if consumed == 0 || err != nil && err != io.EOF {
			return
		}
		if complete && !truncated {
			if e, ok := format.parse(string(line), w.clock().UTC()); ok && e.SourceIP != "" {
				w.noteVisitorsLocked(st, e)
			}
		}
	}
}

func (w *LogTailWatcher) noteVisitorsLocked(st *tailFileState, e parsedAccessLog) {
	if w.onVisitors != nil && st.visitors.note(e) {
		w.news.visitors = append(w.news.visitors, Visitors{IP: core.ClientKey(e.SourceIP), At: e.Timestamp})
	}
}

// forwardedFor returns the first address of an X-Forwarded-For header. Anybody can send one, so it only tells the visitors of
// one address apart.
func forwardedFor(header string) string {
	first, _, _ := strings.Cut(header, ",")
	return normalizeSourceIP(stripHostPort(first))
}
