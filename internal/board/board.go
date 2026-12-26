// Package board holds the public leaderboard: what a row may contain, and how a GitHub issue becomes one.
package board

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// PublicURL is where the project publishes the rows.
	PublicURL = "https://link2theworld.github.io/kyuu/board.json"
	// MaxCount is the largest number that a row shows.
	MaxCount = 1_000_000

	issuesURL     = "https://github.com/Link2theWorld/kyuu/issues/new"
	issueTitle    = "[board]" // .github/workflows/board.yml looks for it
	maxIssueBytes = 1024
	maxRows       = 1000
)

var (
	// ErrBadName reports a name that a row may not have.
	ErrBadName = errors.New("board: a name has 2 to 20 letters, digits, spaces, '-' or '_'")
	// ErrBadIssue reports an issue that IssueURL did not make.
	ErrBadIssue = errors.New("board: not an entry")
)

// Entry is a row. The person who sends it chooses the name, and the numbers are what their console counted.
type Entry struct {
	Name     string `json:"name"`
	Caught   int    `json:"caught"`
	Reported int    `json:"reported"`
}

func (e Entry) valid() bool {
	return CheckName(e.Name) == nil && e.Caught >= 0 && e.Caught <= MaxCount && e.Reported >= 0 && e.Reported <= MaxCount
}

// CheckName allows letters and digits of any script. Without dots, colons and '@' there is no address and no link in it.
func CheckName(name string) error {
	n := utf8.RuneCountInString(name)
	if n < 2 || n > 20 || strings.Join(strings.Fields(name), " ") != name || !strings.ContainsFunc(name, isWord) {
		return ErrBadName
	}
	for _, r := range name {
		if !isWord(r) && !strings.ContainsRune(" -_", r) && !unicode.IsMark(r) {
			return ErrBadName
		}
	}
	return nil
}

func isWord(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

// IssueURL is the form on GitHub with the row filled in. Nothing is public before the person sends it there.
func IssueURL(e Entry) string {
	return issuesURL + "?" + url.Values{
		"title": {issueTitle + " " + e.Name},
		"body":  {fmt.Sprintf("name: %s\ncaught: %d\nreported: %d\n", e.Name, e.Caught, e.Reported)},
	}.Encode()
}

// ParseIssue reads the text of such an issue. Anybody can write one, so nothing else may be in it.
func ParseIssue(body string) (Entry, error) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n")), "\n")
	if len(body) > maxIssueBytes || len(lines) != 3 {
		return Entry{}, ErrBadIssue
	}
	name, named := strings.CutPrefix(lines[0], "name: ")
	caught, err1 := strconv.Atoi(strings.TrimPrefix(lines[1], "caught: "))
	reported, err2 := strconv.Atoi(strings.TrimPrefix(lines[2], "reported: "))
	e := Entry{Name: strings.TrimSpace(name), Caught: caught, Reported: reported}
	if !named || err1 != nil || err2 != nil || !e.valid() {
		return Entry{}, ErrBadIssue
	}
	return e, nil
}

type file struct {
	Updated string `json:"updated"`
	Rows    []row  `json:"rows"`
}

// row belongs to a GitHub account, whose number is public in the issue too.
type row struct {
	Account int64 `json:"account"`
	Entry
}

// Merge puts the row of an account into the file. An account has one row.
func Merge(raw []byte, account int64, e Entry, day string) ([]byte, error) {
	var f file
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("board: %w", err)
		}
	}
	f.Rows = append(slices.DeleteFunc(f.Rows, func(r row) bool { return r.Account == account }), row{account, e})
	slices.SortStableFunc(f.Rows, func(a, b row) int { return compare(a.Entry, b.Entry) })
	f.Rows = f.Rows[:min(len(f.Rows), maxRows)]
	f.Updated = day
	out, err := json.MarshalIndent(f, "", "  ")
	return append(out, '\n'), err
}

// Parse reads the published file for the page. It drops the accounts, and rows that are not valid.
func Parse(raw []byte) (updated string, rows []Entry, err error) {
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", nil, fmt.Errorf("board: %w", err)
	}
	if _, err := time.Parse(time.DateOnly, f.Updated); err == nil {
		updated = f.Updated
	}
	rows = []Entry{}
	for _, r := range f.Rows {
		if r.valid() {
			rows = append(rows, r.Entry)
		}
	}
	slices.SortStableFunc(rows, compare)
	return updated, rows, nil
}

// compare puts those who reported the most attackers first.
func compare(a, b Entry) int {
	return cmp.Or(cmp.Compare(b.Reported, a.Reported), cmp.Compare(b.Caught, a.Caught), cmp.Compare(a.Name, b.Name))
}
