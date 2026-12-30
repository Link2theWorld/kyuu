package tarpit

import (
	"fmt"
	"strings"
)

// Entry is one way into the tarpit that belongs into a file which the website already serves.
type Entry struct {
	Place string `json:"place"` // "script" or "api_description"
	Text  string `json:"text"`
}

// Entries returns what leads a client that reads the files of a website into the tarpit with this seed, and the addresses
// that the website has to forward for it. Nothing in them is opened by a visitor.
func Entries(seed string) (entries []Entry, forward []string) {
	c := NewTemplateCatalog(seed)
	s := &c.site
	title := func(w string) string { return strings.ToUpper(w[:1]) + w[1:] }
	name := s.primary.singular + title(c.pick("entry-name", "url", "endpoint", "path", "api", "source"))
	other := c.pick("entry-login", "session", "staff", "admin") + title(c.pick("entry-name", "url", "endpoint", "path", "api", "source"))
	list := obj{{s.primary.route, obj{{"get", obj{
		{"operationId", c.operationID("list", s.primary.plural, s.primary.route, "get")},
		{"summary", c.pick("doc-list-"+s.primary.plural, "List ", "Get ", "Browse ", "Fetch ", "Retrieve ", "Search ") + s.primary.plural},
		{"responses", obj{{"200", obj{{"description", c.pick("doc-ok", "Successful Response", "OK", "Success", "A page of results")}}}}},
	}}}}}
	raw := strings.TrimSpace(s.fw.encode(list))
	return []Entry{
		{"script", fmt.Sprintf("const %s = %q, %s = %q;", name, s.primary.route, other, s.sessionRoute)},
		{"api_description", raw[1 : len(raw)-1]},
	}, []string{s.primary.route, s.sessionRoute, s.verifyRoute, s.docsRoute}
}
