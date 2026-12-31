package tarpit

import (
	_ "embed"
	"net/netip"
	"sort"
	"sync"
)

//go:embed data/search_ranges.yaml
var embeddedSearchRanges []byte

// SearchCrawlerRanges returns the networks of the large search engines that come with KYUU. They only say whom to ask
// about before a block: the detector needs complete lists, which the operator loads.
var SearchCrawlerRanges = sync.OnceValue(func() *CrawlerRanges {
	r, err := ParseCrawlerRanges("search_ranges.yaml", embeddedSearchRanges)
	if err != nil {
		panic(err) // it is part of the program
	}
	return r
})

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
