package upkeep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Release is a published version that is newer than the running one.
type Release struct {
	Version   string // "0.13.0", without the v
	URL       string // the page of the release, built here from Version, never taken from the answer
	Published time.Time
	Security  bool // it, or a version between it and the running one, fixes a security problem
}

const ReleasesAPI = "https://api.github.com/repos/Link2theWorld/kyuu/releases?per_page=30"

const maxReleaseBytes = 4 << 20

var (
	releaseTagPattern     = regexp.MustCompile(`^v([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})$`)
	releaseCurrentPattern = regexp.MustCompile(`^v?([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})$`)
)

// NewerRelease returns the newest release after current, or nil.
func NewerRelease(ctx context.Context, client *http.Client, api, current string) (*Release, error) {
	cur, ok := parseReleaseVersion(releaseCurrentPattern, current)
	if !ok {
		// A build from source has no release to compare against.
		return nil, nil
	}
	if api == "" {
		api = ReleasesAPI
	}
	var c *http.Client
	if client == nil {
		c = &http.Client{Timeout: 15 * time.Second}
	} else {
		copy := *client
		c = &copy
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("upkeep: too many redirects")
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return errors.New("upkeep: redirect to another host")
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
	if err != nil {
		return nil, errors.New("upkeep: invalid releases address")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "kyuu")

	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("upkeep: releases request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upkeep: releases status %d", resp.StatusCode)
	}
	// A body cut off at the limit fails to unmarshal.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseBytes))
	if err != nil {
		return nil, errors.New("upkeep: cannot read releases answer")
	}
	var items []struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Published  string `json:"published_at"`
		Body       string `json:"body"`
	}
	if err := json.Unmarshal(data, &items); err != nil {
		return nil, errors.New("upkeep: invalid releases answer")
	}

	var best *Release
	var bestVer [3]int
	security := false
	for _, it := range items {
		ver, ok := parseReleaseVersion(releaseTagPattern, it.TagName)
		if !ok || it.Draft || it.Prerelease || slices.Compare(ver[:], cur[:]) <= 0 {
			continue
		}
		if releaseSecurityNotes(it.Body) {
			security = true
		}
		if best == nil || slices.Compare(ver[:], bestVer[:]) > 0 {
			published, _ := time.Parse(time.RFC3339, it.Published)
			version := strings.TrimPrefix(it.TagName, "v")
			bestVer = ver
			best = &Release{
				Version:   version,
				URL:       "https://github.com/Link2theWorld/kyuu/releases/tag/v" + version,
				Published: published.UTC(),
			}
		}
	}
	if best == nil {
		return nil, nil
	}
	best.Security = security
	return best, nil
}

func parseReleaseVersion(pattern *regexp.Regexp, s string) ([3]int, bool) {
	var v [3]int
	m := pattern.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := 0; i < 3; i++ {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func releaseSecurityNotes(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		s := strings.TrimSpace(line)
		hashes := 0
		for hashes < len(s) && s[hashes] == '#' {
			hashes++
		}
		if hashes < 2 || hashes > 4 || hashes == len(s) || (s[hashes] != ' ' && s[hashes] != '\t') {
			continue
		}
		title := strings.TrimSpace(s[hashes:])
		if i := strings.LastIndexByte(title, ' '); i >= 0 {
			if tail := title[i+1:]; tail != "" && strings.Trim(tail, "#") == "" {
				title = strings.TrimSpace(title[:i])
			}
		}
		switch strings.ToLower(title) {
		case "security", "security fix", "security fixes":
			return true
		}
	}
	return false
}

// Newer reports whether version comes after than. Something that is no version comes after nothing.
func Newer(version, than string) bool {
	a, ok := parseReleaseVersion(releaseCurrentPattern, version)
	b, known := parseReleaseVersion(releaseCurrentPattern, than)
	return ok && known && slices.Compare(a[:], b[:]) > 0
}
