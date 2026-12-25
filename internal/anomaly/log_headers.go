package anomaly

import (
	"net/url"
	"regexp"
	"strings"
)

// Some servers answer for the path in a header instead of the one in the request. Programs in front of a site use that, and
// send such a header with every request, for the name of the site too. A client that sends one itself gets past a rule about
// the path: the header leads to a page for the people who run the site, the request does not, and nobody else sends one.

const (
	maxHeaderSites    = 64   // remembered for one log
	minForwarded      = 3    // requests with a header until a program in front of the site is known to send it
	minNotForwarded   = 8    // requests without it until it is unusual even where the site answers
	maxHeaderRequests = 1024 // counted for one site, then the older ones count less
)

// otherNames are the headers of a request that name another path or site than its own.
type otherNames struct {
	logged                                 bool // the log has headers
	originalURL, rewriteURL, forwardedHost string
}

// headerUse counts the requests of a site with a header as a program in front of it sends one, and without it.
type headerUse struct{ with, without int }

func (u *headerUse) usual() bool { return u.with >= minForwarded && u.with > u.without }

// siteHeaders holds the use of the three headers on each site of one log.
type siteHeaders map[string]*[3]headerUse

// tried takes in a request for a site and returns the names of the headers by which a client tried to get past a rule. The
// values stay here.
func (s *siteHeaders) tried(site string, e *parsedAccessLog) []string {
	if !e.names.logged {
		return nil
	}
	uses := (*s)[site]
	if uses == nil {
		if len(*s) >= maxHeaderSites {
			site = "" // for all the others together
		}
		if *s == nil {
			*s = make(siteHeaders)
		}
		if uses = (*s)[site]; uses == nil {
			uses = new([3]headerUse)
			(*s)[site] = uses
		}
	}
	past, unusual := false, make([]string, 0, 3)
	for i, h := range [3]struct{ name, value string }{
		{"X-Original-URL", e.names.originalURL}, {"X-Rewrite-URL", e.names.rewriteURL}, {"X-Forwarded-Host", e.names.forwardedHost},
	} {
		use := &uses[i]
		if use.with+use.without >= maxHeaderRequests {
			use.with, use.without = use.with/2, use.without/2
		}
		switch {
		case h.value == "":
			use.without++
			continue
		case h.name == "X-Forwarded-Host":
			if !strings.EqualFold(stripHostPort(h.value), stripHostPort(e.Host)) && !use.usual() {
				unusual = append(unusual, h.name)
			}
			use.with++
			continue
		case !leadsInside(h.value, e.Path):
			use.with++
		case !use.usual() && (e.StatusCode >= 400 || use.without >= minNotForwarded):
			past = true
		}
		if !use.usual() {
			unusual = append(unusual, h.name)
		}
	}
	if !past {
		return nil
	}
	return unusual
}

// reInside matches paths that a site has for the people who run it.
var reInside = regexp.MustCompile(`(?:^|/)(?:\.|(?:admin\w*|internal|manage(?:r|ment)?|console|debug|actuator|metrics|private|config|server-status|phpmyadmin|wp-admin|jenkins|backend|c?panel|sysadmin|etc)(?:[/.;]|$))`)

// leadsInside reports a header that names a page for the people who run the site in a request that does not. A program in
// front of a site leaves the path as it is, or takes a part off its beginning, or adds one.
func leadsInside(header, path string) bool {
	header, path = plainPath(header), plainPath(path)
	return reInside.MatchString(header) && !reInside.MatchString(path) && (path == "/" || !strings.HasSuffix(header, path))
}

// plainPath returns the path of an address in lower case, between slashes.
func plainPath(address string) string {
	path, _ := splitPathQuery(strings.TrimSpace(address))
	if clear, err := url.PathUnescape(path); err == nil {
		path = clear
	}
	if path = strings.Trim(path, "/"); path == "" {
		return "/"
	}
	return strings.ToLower("/" + path + "/")
}
