package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// dateError is a release that is too new or whose date is not known. A maintainer can accept it after checking the date.
type dateError struct{ text string }

func (e *dateError) Error() string { return e.text }

var errNotFound = errors.New("not found")

// releases answers whether a dependency was released before the cutoff.
type releases struct {
	cutoff time.Time
	client *http.Client

	// newestOldRecord is the number of the last record that the Go checksum database had at the cutoff.
	newestOldRecord int
}

func newReleases(cutoff time.Time) *releases {
	return &releases{cutoff: cutoff.UTC(), client: &http.Client{Timeout: 30 * time.Second}}
}

func (r *releases) check(d dependency, release string) error {
	switch d.kind {
	case action:
		return r.checkAction(d, release)
	case goModule:
		return r.checkGoModule(d)
	default:
		return r.checkImage(d, release)
	}
}

// checkAction compares the date of the GitHub release and, because a tag can be moved later, the commit behind it.
func (r *releases) checkAction(d dependency, release string) error {
	if !commitID.MatchString(d.version) {
		return errors.New("lock it to a full commit ID")
	}
	if release == "" {
		return errors.New("write the release after the commit ID, as in \"# v1.2.3\"")
	}
	parts := strings.SplitN(d.name, "/", 3)
	if len(parts) < 2 {
		return errors.New("not an action on GitHub")
	}
	repo := "https://api.github.com/repos/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1])

	var commit struct {
		SHA    string
		Commit struct{ Committer struct{ Date time.Time } }
	}
	if err := r.getJSON(repo+"/commits/tags/"+url.PathEscape(release), &commit); err != nil {
		return unknownDate(err)
	}
	if commit.SHA != d.version {
		return fmt.Errorf("release %s is commit %s", release, commit.SHA)
	}
	var published struct {
		PublishedAt time.Time `json:"published_at"`
	}
	if err := r.getJSON(repo+"/releases/tags/"+url.PathEscape(release), &published); err != nil {
		return unknownDate(err)
	}
	date := published.PublishedAt
	if commit.Commit.Committer.Date.After(date) {
		date = commit.Commit.Committer.Date
	}
	return r.checkDate(date)
}

// checkGoModule uses the order of the Go checksum database. The date in a module is written by its author; the database only
// ever grows, so a version with a lower number than one from a week ago is older than a week.
func (r *releases) checkGoModule(d dependency) error {
	if r.newestOldRecord == 0 {
		n, err := r.recordAtCutoff()
		if err != nil {
			return unknownDate(fmt.Errorf("Go checksum database: %w", err))
		}
		r.newestOldRecord = n
	}
	n, err := r.record(d.name, d.version)
	if err != nil {
		return unknownDate(err)
	}
	if n > r.newestOldRecord {
		return &dateError{"first seen less than 7 days ago"}
	}
	return nil
}

// recordAtCutoff looks up the first modules that the Go module index saw after the cutoff and takes the one in the middle, as
// a single module can have reached the database much earlier or later than the index.
func (r *releases) recordAtCutoff() (int, error) {
	body, err := r.get("https://index.golang.org/index?limit=15&since=" + r.cutoff.Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	var records []int
	for line := range strings.Lines(body) {
		var m struct{ Path, Version string }
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return 0, err
		}
		if n, err := r.record(m.Path, m.Version); err == nil {
			records = append(records, n)
		}
	}
	if len(records) < 5 {
		return 0, errors.New("too few records to tell the date")
	}
	slices.Sort(records)
	return records[len(records)/2], nil
}

func (r *releases) record(module, version string) (int, error) {
	body, err := r.get("https://sum.golang.org/lookup/" + escapeModule(module) + "@" + escapeModule(version))
	if err != nil {
		return 0, err
	}
	first, _, _ := strings.Cut(body, "\n")
	return strconv.Atoi(first)
}

// escapeModule writes capital letters as the Go module proxy expects them: "A" becomes "!a".
func escapeModule(s string) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsUpper(c) {
			b.WriteByte('!')
			c = unicode.ToLower(c)
		}
		b.WriteRune(c)
	}
	return b.String()
}

// checkImage uses the date on which Docker Hub received the tag, as long as the tag still has the same digest. Other
// registries do not tell a date that can be relied on.
func (r *releases) checkImage(d dependency, tag string) error {
	if !imageDigest.MatchString(d.version) {
		return errors.New("lock it to a digest")
	}
	name := strings.TrimPrefix(d.name, "docker.io/")
	namespace, repo, ok := strings.Cut(name, "/")
	if !ok {
		namespace, repo = "library", name
	}
	if tag == "" || strings.ContainsAny(namespace, ".:") || strings.Contains(repo, "/") {
		return unknownDate(errNotFound)
	}
	var pushed struct {
		Digest string
		Date   time.Time `json:"tag_last_pushed"`
	}
	err := r.getJSON(fmt.Sprintf("https://hub.docker.com/v2/namespaces/%s/repositories/%s/tags/%s",
		url.PathEscape(namespace), url.PathEscape(repo), url.PathEscape(tag)), &pushed)
	if err != nil {
		return unknownDate(err)
	}
	if pushed.Digest != d.version {
		return unknownDate(errNotFound)
	}
	return r.checkDate(pushed.Date)
}

func (r *releases) checkDate(date time.Time) error {
	if date.IsZero() {
		return unknownDate(errNotFound)
	}
	if date.After(r.cutoff) {
		return &dateError{"released on " + date.UTC().Format(time.DateOnly) + ", less than 7 days ago"}
	}
	return nil
}

func unknownDate(err error) error {
	return &dateError{"release date: " + err.Error()}
}

func (r *releases) getJSON(address string, into any) error {
	body, err := r.get(address)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(body), into)
}

// get tries three times, except when the server says that there is no such thing.
func (r *releases) get(address string) (string, error) {
	var err error
	for try := range 3 {
		time.Sleep(time.Duration(try) * 2 * time.Second)
		var body string
		if body, err = r.getOnce(address); err == nil || errors.Is(err, errNotFound) {
			return body, err
		}
	}
	return "", err
}

func (r *releases) getOnce(address string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return "", err
	}
	if token := os.Getenv("GITHUB_TOKEN"); token != "" && req.URL.Host == "api.github.com" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	switch {
	case err != nil:
		return "", err
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusUnprocessableEntity:
		return "", errNotFound
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	return string(body), nil
}
