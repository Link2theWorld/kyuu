package anomaly

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// pageLogBytes is how much of an access log ReadPageTraffic reads at most, from the end.
	pageLogBytes = 128 << 20
	// pageOrdinary is how far back the log should go before the attack. With less, the log before it is read too.
	pageOrdinary = 24 * time.Hour
	maxPages     = 10_000
)

// PageTraffic is how often one page was asked for.
type PageTraffic struct {
	Method, Path string
	Host         string // the site, if nearly all requests of the attack named it
	// Usual and Seen are the requests in the busiest minute before the attack and in it.
	Usual, Seen int
	// Before is how far the log goes back before the attack.
	Before time.Duration
}

type pageKey struct{ method, path string }

func pageOf(r AccessLogSample) pageKey {
	return pageKey{r.Method, "/" + strings.Trim(strings.ToLower(r.Path), "/")}
}

// ReadPageTraffic counts the requests for a page in an access log, before an attack that began at from and in it. Without a
// page it takes the one that at least half of all requests since then are for. It returns false when there is none.
func ReadPageTraffic(log, method, path string, from, now time.Time) (PageTraffic, bool, error) {
	page := pageOf(AccessLogSample{Method: method, Path: path})
	if path == "" {
		counts, all := make(map[pageKey]int), 0
		if err := ReadAccessLogTail(log, pageLogBytes, now, func(r AccessLogSample) {
			if r.Timestamp.Before(from) {
				return
			}
			all++
			if key := pageOf(r); counts[key] > 0 || len(counts) < maxPages {
				counts[key]++
			}
		}); err != nil || all == 0 {
			return PageTraffic{}, false, err
		}
		page = slices.MaxFunc(slices.Collect(maps.Keys(counts)), func(a, b pageKey) int { return cmp.Compare(counts[a], counts[b]) })
		if 2*counts[page] < all {
			return PageTraffic{}, false, nil
		}
	}

	out := PageTraffic{Method: page.method, Path: page.path}
	first, attack := now, from.Unix()/60
	minutes, hosts, seen := make(map[int64]int), make(map[string]int), 0
	count := func(r AccessLogSample) {
		if r.Timestamp.Before(first) {
			first = r.Timestamp
		}
		if pageOf(r) != page {
			return
		}
		minute := r.Timestamp.Unix() / 60
		minutes[minute]++
		if minute >= attack {
			seen++
			if host := strings.ToLower(r.Host); len(hosts) < maxPages || hosts[host] > 0 {
				hosts[host]++
			}
		}
	}
	if err := ReadAccessLogTail(log, pageLogBytes, now, count); err != nil {
		return PageTraffic{}, false, err
	}
	if from.Sub(first) < pageOrdinary { // logrotate leaves the one of yesterday like this
		if err := ReadAccessLogTail(log+".1", pageLogBytes, now, count); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return PageTraffic{}, false, err
		}
	}
	for minute, n := range minutes {
		if minute < attack {
			out.Usual = max(out.Usual, n)
		} else {
			out.Seen = max(out.Seen, n)
		}
	}
	for host, n := range hosts {
		if 10*n >= 9*seen {
			out.Host = host
		}
	}
	out.Before = max(0, from.Sub(first))
	return out, out.Seen > 0, nil
}
