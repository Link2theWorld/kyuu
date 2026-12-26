package anomaly

import "github.com/Link2theWorld/kyuu/internal/core"

// maxLogSites bounds the sites remembered for one access log.
const maxLogSites = 256

// logSites remembers which sites the server behind an access log answers for. The name in a request alone does not tell: a
// client can ask any server for any site.
type logSites struct {
	sources map[string]string // site -> the only source it answered so far, "" after a second one
	last    string            // the site that answered last, one with two sources before one with a single source
}

func (s *logSites) answered(site, source string) {
	if site == "" {
		return
	}
	source = core.ClientKey(source)
	first, known := s.sources[site]
	switch {
	case !known && len(s.sources) >= maxLogSites:
		return
	case !known:
		if s.sources == nil {
			s.sources = make(map[string]string)
		}
		s.sources[site] = source
	case first != "" && first != source:
		s.sources[site] = ""
	}
	if only, ok := s.sources[s.last]; !ok || only != "" || s.sources[site] == "" {
		s.last = site
	}
}

// siteOf returns the site that a request was made on: the one it names if the server answered somebody for it, or else the
// site that answered last. A name that the server only ever answered to this source does not count when others are known.
func (s *logSites) siteOf(name, source string) string {
	only, known := s.sources[name]
	if last := s.sources[s.last]; s.last != "" && (!known || (only == core.ClientKey(source) && last == "")) {
		return s.last
	}
	return name
}
