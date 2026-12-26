package board

import (
	"net/url"
	"strings"
	"testing"
)

// Anybody can open an issue, and its text ends up on the page of everybody who opens the leaderboard.
func TestOnlyOurOwnEntriesGetIn(t *testing.T) {
	want := Entry{Name: "さくら-01", Caught: 12, Reported: 4}
	u, err := url.Parse(IssueURL(want))
	if err != nil {
		t.Fatal(err)
	}
	body := u.Query().Get("body")
	for _, text := range []string{body, strings.ReplaceAll(body, "\n", "\r\n")} {
		if got, err := ParseIssue(text); err != nil || got != want {
			t.Errorf("ParseIssue(%q) = %+v, %v", text, got, err)
		}
	}
	for _, bad := range []string{
		"", "name: Ada\ncaught: 1", "name: Ada\ncaught: -1\nreported: 0", "name: Ada\ncaught: 1000001\nreported: 0",
		"name: Ada\ncaught: 1\nreported: 1\nrank: 5", "name: 192.0.2.1\ncaught: 1\nreported: 1", "name: a@b\ncaught: 1\nreported: 1",
		"name: <b>x</b>\ncaught: 1\nreported: 1", "name: Ada\u202e\ncaught: 1\nreported: 1", "name: \xff\xfe\ncaught: 1\nreported: 1",
		"name: Ada  L\ncaught: 1\nreported: 1", "name: --\ncaught: 1\nreported: 1", "Ada\n1\n1",
	} {
		if e, err := ParseIssue(bad); err == nil {
			t.Errorf("ParseIssue(%q) = %+v", bad, e)
		}
	}
}

func TestMergeKeepsOneRowForAnAccount(t *testing.T) {
	var raw []byte
	for _, in := range []row{{1001, Entry{"Ada", 5, 1}}, {2002, Entry{"小王", 2, 3}}, {1001, Entry{"Ada L", 9, 3}}} {
		var err error
		if raw, err = Merge(raw, in.Account, in.Entry, "2026-12-26"); err != nil {
			t.Fatal(err)
		}
	}
	raw = []byte(strings.Replace(string(raw), `"rows": [`, `"rows": [{"name": "http://x", "caught": 9, "reported": 9},`, 1))
	updated, rows, err := Parse(raw)
	if err != nil || updated != "2026-12-26" || len(rows) != 2 || rows[0] != (Entry{"Ada L", 9, 3}) || rows[1].Name != "小王" {
		t.Fatalf("%s %+v %v", updated, rows, err)
	}
}
