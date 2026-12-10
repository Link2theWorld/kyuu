package ad

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// scriptedSearcher answers searches from a function and counts calls.
type scriptedSearcher struct {
	fn    func(n int, req SearchRequest) (SearchPage, error)
	calls []SearchRequest
}

func (s *scriptedSearcher) Search(_ context.Context, req SearchRequest) (SearchPage, error) {
	s.calls = append(s.calls, req)
	return s.fn(len(s.calls), req)
}

func entries(prefix string, n int) []Entry {
	out := make([]Entry, n)
	for i := range out {
		out[i] = Entry{DN: fmt.Sprintf("CN=%s%d,%s", prefix, i, testBase)}
	}
	return out
}

func TestSearchAllFollowsCookies(t *testing.T) {
	s := &scriptedSearcher{fn: func(n int, req SearchRequest) (SearchPage, error) {
		if n > 1 && string(req.Cookie) != "c"+strconv.Itoa(n-1) {
			return SearchPage{}, fmt.Errorf("page %d got cookie %q", n, req.Cookie)
		}
		if n == 3 {
			return SearchPage{Entries: entries("last", 1)}, nil
		}
		return SearchPage{Entries: entries("p", 2), Cookie: []byte("c" + strconv.Itoa(n))}, nil
	}}
	got, err := searchAll(context.Background(), s, SearchRequest{BaseDN: testBase, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 || len(s.calls) != 3 || s.calls[0].Cookie != nil {
		t.Fatalf("entries=%d calls=%d first cookie=%q", len(got), len(s.calls), s.calls[0].Cookie)
	}
}

func TestSearchAllWithoutPagingIgnoresCookie(t *testing.T) {
	s := &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) {
		return SearchPage{Entries: entries("e", 3), Cookie: []byte("ignored")}, nil
	}}
	got, err := searchAll(context.Background(), s, SearchRequest{BaseDN: testBase})
	if err != nil || len(got) != 3 || len(s.calls) != 1 {
		t.Fatalf("got %d entries, %d calls, err %v", len(got), len(s.calls), err)
	}
}

func TestSearchAllStopsEndlessPaging(t *testing.T) {
	s := &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) {
		return SearchPage{Cookie: []byte("again")}, nil
	}}
	_, err := searchAll(context.Background(), s, SearchRequest{BaseDN: testBase, PageSize: 1})
	if err == nil || !strings.Contains(err.Error(), "did not finish") || len(s.calls) != maxPages {
		t.Fatalf("err=%v calls=%d", err, len(s.calls))
	}
}

func TestSearchAllPropagatesErrorsAndCancel(t *testing.T) {
	boom := errors.New("boom")
	s := &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) { return SearchPage{}, boom }}
	if _, err := searchAll(context.Background(), s, SearchRequest{PageSize: 1}); !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s = &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) { return SearchPage{}, nil }}
	if _, err := searchAll(ctx, s, SearchRequest{PageSize: 1}); !errors.Is(err, context.Canceled) || len(s.calls) != 0 {
		t.Errorf("err = %v, calls = %d", err, len(s.calls))
	}
}

func TestReadMembersRangeRetrieval(t *testing.T) {
	all := []string{"CN=a," + testBase, "CN=b," + testBase, "CN=c," + testBase, "CN=d," + testBase, "CN=e," + testBase}
	s := &scriptedSearcher{fn: func(n int, req SearchRequest) (SearchPage, error) {
		if req.Scope != ScopeBase || len(req.Attributes) != 1 {
			return SearchPage{}, fmt.Errorf("unexpected request %+v", req)
		}
		e := Entry{DN: "CN=g," + testBase, Attrs: map[string][][]byte{}}
		switch req.Attributes[0] {
		case "member":
			e.Attrs["member;range=0-1"] = [][]byte{[]byte(all[0]), []byte(all[1])}
		case "member;range=2-*":
			e.Attrs["member;range=2-3"] = [][]byte{[]byte(all[2]), []byte(all[3])}
		case "member;range=4-*":
			e.Attrs["member;range=4-*"] = [][]byte{[]byte(all[4])}
		default:
			return SearchPage{}, fmt.Errorf("unexpected attribute %s", req.Attributes[0])
		}
		return SearchPage{Entries: []Entry{e}}, nil
	}}
	got, err := readMembers(context.Background(), s, "CN=g,"+testBase)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != strings.Join(all, "|") || len(s.calls) != 3 {
		t.Fatalf("members = %v after %d calls", got, len(s.calls))
	}
}

func TestReadMembersEdgeCases(t *testing.T) {
	one := func(attrs map[string][][]byte) *scriptedSearcher {
		return &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) {
			return SearchPage{Entries: []Entry{{DN: "CN=g", Attrs: attrs}}}, nil
		}}
	}
	if got, err := readMembers(context.Background(), one(map[string][][]byte{}), "CN=g"); err != nil || len(got) != 0 {
		t.Errorf("empty group: %v %v", got, err)
	}
	empty := &scriptedSearcher{fn: func(int, SearchRequest) (SearchPage, error) { return SearchPage{}, nil }}
	if got, err := readMembers(context.Background(), empty, "CN=g"); err != nil || len(got) != 0 {
		t.Errorf("no entry: %v %v", got, err)
	}
	if _, err := readMembers(context.Background(), one(map[string][][]byte{"member;range=5": {[]byte("x")}}), "CN=g"); err == nil {
		t.Error("malformed range should fail")
	}
	loop := one(map[string][][]byte{"member;range=0-0": {[]byte("CN=x")}})
	if _, err := readMembers(context.Background(), loop, "CN=g"); err == nil || len(loop.calls) != maxRangeRounds {
		t.Errorf("non-advancing range: err=%v calls=%d", err, len(loop.calls))
	}
}

func TestParseRangeOption(t *testing.T) {
	cases := []struct {
		in       string
		high     int
		last, ok bool
	}{
		{"0-1499", 1499, false, true},
		{"1500-*", 0, true, true},
		{"5-4", 0, false, false},
		{"x-1", 0, false, false},
		{"-1-5", 0, false, false},
		{"7", 0, false, false},
	}
	for _, tc := range cases {
		high, last, ok := parseRangeOption(tc.in)
		if ok != tc.ok || (ok && (high != tc.high || last != tc.last)) {
			t.Errorf("parseRangeOption(%q) = %d %v %v", tc.in, high, last, ok)
		}
	}
}

func TestDegradableAndResultError(t *testing.T) {
	for code, want := range map[int]bool{ResultNoSuchObject: true, ResultInsufficientAccessRights: true, ResultInvalidCredentials: false, 1: false} {
		if got := degradable(fmt.Errorf("wrapped: %w", &ResultError{Code: code})); got != want {
			t.Errorf("degradable(%d) = %v", code, got)
		}
	}
	if degradable(errors.New("plain")) || degradable(nil) {
		t.Error("plain errors are not degradable")
	}
	if (&ResultError{Code: 50}).Error() != "ldap result 50" || (&ResultError{Code: 32, Message: "x"}).Error() != "ldap result 32: x" {
		t.Error("ResultError formatting")
	}
}

// TestPackageIsReadOnly scans the package source: the only LDAP request it may build is a search,
// and the session may not unbind, modify, add, delete, rename, compare, or run extended operations
// other than StartTLS.
func TestPackageIsReadOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := regexp.MustCompile(`\.(Add|Modify|ModifyWithResult|ModifyDN|PasswordModify|Del|Compare|Extended|WhoAmI|Unbind|NTLMBind|NTLMChallengeBind|GSSAPIBind|MD5Bind|ExternalBind|DirSync|DirSyncAsync|Syncrepl)\(|ldap\.New(Add|Modify|Del|ModifyDN|PasswordModify|Extended|Compare)Request`)
	requests := regexp.MustCompile(`ldap\.New[A-Za-z]*Request`)
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		if m := forbidden.Find(src); m != nil {
			t.Errorf("%s uses %s", f, m)
		}
		for _, m := range requests.FindAll(src, -1) {
			if string(m) != "ldap.NewSearchRequest" {
				t.Errorf("%s builds %s", f, m)
			}
		}
	}
	if checked < 5 {
		t.Fatalf("only %d source files checked", checked)
	}
}
