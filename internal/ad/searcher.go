package ad

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Scope selects the LDAP search scope.
type Scope int

const (
	// ScopeSubtree searches the base object and everything below it.
	ScopeSubtree Scope = iota
	// ScopeBase reads only the base object.
	ScopeBase
)

// SearchRequest is one read-only LDAP search.
type SearchRequest struct {
	BaseDN     string
	Scope      Scope
	Filter     string
	Attributes []string
	// PageSize > 0 attaches the RFC 2696 paged-results control.
	PageSize int
	// Cookie continues a paged search; nil requests the first page.
	Cookie []byte
}

// Entry is one returned object: its DN and raw attribute values keyed by lower-case attribute name
// (including any ";range=" option AD appends).
type Entry struct {
	DN    string
	Attrs map[string][][]byte
}

// SearchPage is one page of results. Cookie is empty on the last page.
type SearchPage struct {
	Entries []Entry
	Cookie  []byte
}

// Searcher runs read-only LDAP searches. It is the only directory access the collector has.
type Searcher interface {
	Search(ctx context.Context, req SearchRequest) (SearchPage, error)
}

// LDAP result codes the collector reacts to.
const (
	ResultNoSuchObject             = 32
	ResultInvalidCredentials       = 49
	ResultInsufficientAccessRights = 50
)

// ResultError is a non-success LDAP result code returned by the server.
type ResultError struct {
	Code    int
	Message string
}

func (e *ResultError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("ldap result %d", e.Code)
	}
	return fmt.Sprintf("ldap result %d: %s", e.Code, e.Message)
}

// degradable reports whether err means "object missing or not readable" rather than a failure.
func degradable(err error) bool {
	var re *ResultError
	if errors.As(err, &re) {
		return re.Code == ResultNoSuchObject || re.Code == ResultInsufficientAccessRights
	}
	return false
}

// Limits that bound how much a misbehaving server can make the collector do.
const (
	maxPages       = 5000
	maxEntries     = 1_000_000
	maxRangeRounds = 200
)

// str returns the first value of attr as a string.
func (e Entry) str(attr string) string {
	vals := e.Attrs[attr]
	if len(vals) == 0 {
		return ""
	}
	return string(vals[0])
}

// raw returns the first value of attr.
func (e Entry) raw(attr string) []byte {
	vals := e.Attrs[attr]
	if len(vals) == 0 {
		return nil
	}
	return vals[0]
}

// strs returns every value of attr as strings.
func (e Entry) strs(attr string) []string {
	vals := e.Attrs[attr]
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, string(v))
	}
	return out
}

// has reports whether attr has at least one non-empty value.
func (e Entry) has(attr string) bool {
	for _, v := range e.Attrs[attr] {
		if len(strings.TrimSpace(string(v))) > 0 {
			return true
		}
	}
	return false
}

// searchAll follows paged-results cookies until the server reports the last page.
func searchAll(ctx context.Context, s Searcher, req SearchRequest) ([]Entry, error) {
	var out []Entry
	var cookie []byte
	for page := 0; ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if page >= maxPages {
			return nil, fmt.Errorf("ad: paged search did not finish after %d pages", maxPages)
		}
		req.Cookie = cookie
		res, err := s.Search(ctx, req)
		if err != nil {
			return nil, err
		}
		out = append(out, res.Entries...)
		if len(out) > maxEntries {
			return nil, fmt.Errorf("ad: search returned more than %d entries", maxEntries)
		}
		if req.PageSize <= 0 || len(res.Cookie) == 0 {
			return out, nil
		}
		cookie = res.Cookie
	}
}

// readMembers reads the member attribute of one group, following AD range retrieval
// ("member;range=0-1499") for large groups.
func readMembers(ctx context.Context, s Searcher, groupDN string) ([]string, error) {
	var members []string
	attr := "member"
	for round := 0; round < maxRangeRounds; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := s.Search(ctx, SearchRequest{
			BaseDN:     groupDN,
			Scope:      ScopeBase,
			Filter:     "(objectClass=*)",
			Attributes: []string{attr},
		})
		if err != nil {
			return nil, err
		}
		if len(res.Entries) == 0 {
			return members, nil
		}
		e := res.Entries[0]
		if vals, ok := e.Attrs["member"]; ok {
			for _, v := range vals {
				members = append(members, string(v))
			}
			return members, nil
		}
		names := make([]string, 0, len(e.Attrs))
		for name := range e.Attrs {
			if strings.HasPrefix(name, "member;range=") {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return members, nil
		}
		sort.Strings(names)
		name := names[0]
		for _, v := range e.Attrs[name] {
			members = append(members, string(v))
		}
		high, last, ok := parseRangeOption(strings.TrimPrefix(name, "member;range="))
		if !ok {
			return nil, fmt.Errorf("ad: malformed range option %q", cleanText(name, 64))
		}
		if last {
			return members, nil
		}
		attr = "member;range=" + strconv.Itoa(high+1) + "-*"
	}
	return nil, fmt.Errorf("ad: member range retrieval did not finish after %d rounds", maxRangeRounds)
}

// parseRangeOption parses "low-high" or "low-*".
func parseRangeOption(s string) (high int, last bool, ok bool) {
	lowStr, highStr, found := strings.Cut(s, "-")
	if !found {
		return 0, false, false
	}
	low, err := strconv.Atoi(lowStr)
	if err != nil || low < 0 {
		return 0, false, false
	}
	if highStr == "*" {
		return 0, true, true
	}
	high, err = strconv.Atoi(highStr)
	if err != nil || high < low {
		return 0, false, false
	}
	return high, false, true
}
