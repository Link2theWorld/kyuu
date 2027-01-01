package nday

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultFedoraAPI is where Fedora publishes its updates. OSV has none of them.
const DefaultFedoraAPI = "https://bodhi.fedoraproject.org"

const (
	fedoraPageSize    = 40 // the server takes about 15 seconds for it
	fedoraMaxPages    = 200
	fedoraWorkers     = 3
	maxFedoraPage     = 32 << 20
	fedoraTimeout     = 90 * time.Second // for one page
	fedoraSyncOverlap = 48 * time.Hour   // an update shows up a while after the time that it carries
)

// fedoraRelease returns the release of Fedora that an ecosystem is, such as 45, or "".
func fedoraRelease(ecosystem string) string {
	system, version, _ := strings.Cut(strings.TrimSpace(ecosystem), ":")
	if !strings.EqualFold(system, "Fedora") || !isAllDigits(version) {
		return ""
	}
	return version
}

// hasAdvisories reports whether KYUU knows a place with the advisories of an ecosystem.
func hasAdvisories(ecosystem string) bool {
	return fedoraRelease(ecosystem) != "" || osvEcosystems(ecosystem) != nil
}

// fedoraUpdate is an update as Bodhi, the update system of Fedora, describes it.
type fedoraUpdate struct {
	Alias    string `json:"alias"`
	Title    string `json:"title"`
	Name     string `json:"display_name"`
	Notes    string `json:"notes"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Stable   string `json:"date_stable"`
	Pushed   string `json:"date_pushed"`
	Builds   []struct {
		NVR   string `json:"nvr"`
		Epoch int    `json:"epoch"`
		Type  string `json:"type"`
	} `json:"builds"`
	Bugs []struct {
		Title string `json:"title"`
	} `json:"bugs"`
}

type fedoraPage struct {
	Updates []fedoraUpdate `json:"updates"`
	Pages   int            `json:"pages"`
}

var (
	cveID = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	// fedoraSeverity has the words of Red Hat for those of Bodhi, see advisorySeverity.
	fedoraSeverity = map[string]string{"urgent": "Critical", "high": "Important", "medium": "Moderate", "low": "Low"}
)

// advisory returns the update in the form of OSV. Its builds are source packages. ok is false for one without packages
// of Fedora itself, such as an update of containers.
func (u fedoraUpdate) advisory(release string) (v osvVulnerability, ok bool) {
	if u.Alias == "" || u.Type != "security" || u.Status != "stable" {
		return v, false
	}
	var affected []map[string]any
	for _, b := range u.Builds {
		name, version := splitNVR(b.NVR)
		if b.Type != "rpm" || name == "" {
			continue
		}
		if b.Epoch > 0 {
			version = strconv.Itoa(b.Epoch) + ":" + version
		}
		affected = append(affected, map[string]any{
			"package": map[string]string{"ecosystem": "Fedora:" + release, "name": name},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": version}}}},
		})
	}
	if len(affected) == 0 {
		return v, false
	}
	raw, err := json.Marshal(affected)
	if err != nil || json.Unmarshal(raw, &v.Affected) != nil {
		return v, false
	}
	text := []string{u.Title, u.Name, u.Notes}
	for _, b := range u.Bugs {
		text = append(text, b.Title)
	}
	v.ID, v.Summary = u.Alias, cmp.Or(u.Name, u.Title)
	if word := fedoraSeverity[u.Severity]; word != "" {
		v.Summary = word + ": " + v.Summary
	}
	v.Upstream = cveID.FindAllString(strings.Join(text, "\n"), -1)
	slices.Sort(v.Upstream)
	v.Upstream = slices.Compact(v.Upstream)
	if at, err := time.Parse(time.DateTime, cmp.Or(u.Stable, u.Pushed)); err == nil {
		v.Published = at.UTC().Format(time.RFC3339)
	}
	return v, true
}

// splitNVR splits the name of a build, such as perl-Cache-Cache-2.00-1.fc45, into that of the package and its version.
func splitNVR(nvr string) (name, version string) {
	release := strings.LastIndexByte(nvr, '-')
	if release < 0 {
		return "", ""
	}
	v := strings.LastIndexByte(nvr[:release], '-')
	if v < 0 {
		return "", ""
	}
	return nvr[:v], nvr[v+1:]
}

// fedoraBundle holds the security updates of Fedora. CompleteTo says, for each release, until when it has all of them.
type fedoraBundle struct {
	osvBundle
	CompleteTo map[string]time.Time `json:"complete_to,omitempty"`
}

func readFedora(path string) fedoraBundle {
	var b fedoraBundle
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &b) != nil {
		b = fedoraBundle{}
	}
	if b.CompleteTo == nil {
		b.CompleteTo = map[string]time.Time{}
	}
	return b
}

// syncFedora adds the security updates of the releases to the file at path. It tells Fedora which releases these are, and
// nothing about the packages of a host. The first time it fetches all updates of a release, later the new ones. unknown are
// the releases that Fedora does not have.
func syncFedora(ctx context.Context, client *http.Client, api, path string, releases []string, now time.Time) (news, total int, unknown []string, err error) {
	patient := *client
	if patient.Timeout > 0 {
		patient.Timeout = max(patient.Timeout, fedoraTimeout)
	}
	client = &patient
	have := readFedora(path)
	byID := map[string]osvVulnerability{}
	for _, v := range have.Vulnerabilities {
		byID[v.ID] = v
	}
	var errs []error
	for _, release := range releases {
		updates, fErr := fetchFedora(ctx, client, api, release, have.CompleteTo[release])
		if errors.Is(fErr, errUnknownSystem) {
			unknown = append(unknown, release)
			continue
		}
		for _, u := range updates {
			if v, ok := u.advisory(release); ok {
				if _, seen := byID[v.ID]; !seen {
					news++
				}
				byID[v.ID] = v
			}
		}
		if fErr != nil {
			errs = append(errs, fmt.Errorf("Fedora %s: %w", release, fErr))
			continue
		}
		have.CompleteTo[release] = now.UTC()
	}
	have.SchemaVersion, have.GeneratedAt = "fedora-sync-1", now.UTC().Format(time.RFC3339)
	have.Vulnerabilities = have.Vulnerabilities[:0]
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		have.Vulnerabilities = append(have.Vulnerabilities, byID[id])
	}
	raw, mErr := json.MarshalIndent(have, "", "  ")
	if mErr == nil {
		mErr = atomicWriteFile(path, raw, 0o600)
	}
	return news, len(byID), unknown, errors.Join(append(errs, mErr)...)
}

// fetchFedora returns the security updates of a release that came out after since, all of them when it is zero. With an
// error, it returns those that it got.
func fetchFedora(ctx context.Context, client *http.Client, api, release string, since time.Time) ([]fedoraUpdate, error) {
	ask := url.Values{"releases": {"F" + release}, "type": {"security"}, "status": {"stable"}, "rows_per_page": {strconv.Itoa(fedoraPageSize)}}
	if !since.IsZero() {
		ask.Set("pushed_since", since.Add(-fedoraSyncOverlap).UTC().Format(time.DateOnly))
	}
	get := func(n int) (fedoraPage, error) {
		q := maps.Clone(ask)
		q.Set("page", strconv.Itoa(n))
		var p fedoraPage
		err := getOneOfMany(ctx, client, strings.TrimRight(api, "/")+"/updates/?"+q.Encode(), maxFedoraPage, &p)
		return p, err
	}
	first, err := get(1)
	if err != nil {
		return nil, err
	}
	if first.Pages > fedoraMaxPages {
		return nil, fmt.Errorf("%d pages of updates", first.Pages)
	}
	// The newest come first. An update that comes out meanwhile moves the others to later pages, so none is missed.
	pages, errs := make([]fedoraPage, first.Pages+1), make([]error, first.Pages+1)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range fedoraWorkers {
		wg.Go(func() {
			for n := range jobs {
				pages[n], errs[n] = get(n)
			}
		})
	}
	for n := 2; n <= first.Pages && ctx.Err() == nil; n++ {
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	out := first.Updates
	for _, p := range pages {
		out = append(out, p.Updates...)
	}
	return out, errors.Join(append(errs, ctx.Err())...)
}
