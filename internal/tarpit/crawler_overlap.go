package tarpit

import (
	"net/netip"
	"sort"
)

// Overlapping returns the first crawler, in name order, whose loaded ranges overlap p.
func (r *CrawlerRanges) Overlapping(p netip.Prefix) (string, bool) {
	if r == nil || !p.IsValid() {
		return "", false
	}
	p = p.Masked()
	names := make([]string, 0, len(r.byCrawler))
	for name := range r.byCrawler {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, q := range r.byCrawler[name] {
			if q.Overlaps(p) {
				return name, true
			}
		}
	}
	return "", false
}
