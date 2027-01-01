package nday

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

// Official public feed endpoints used by `kyuu intel sync`.
const (
	DefaultOSVAPI  = "https://api.osv.dev"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSAPI = "https://api.first.org/data/v1/epss"

	syncUserAgent      = "kyuu-intel-sync"
	maxOSVRecordBytes  = 4 << 20
	maxOSVVulnsPerSync = 20000
	maxOSVPagesPerPkg  = 50
	osvBatchSize       = 1000
	epssBatchSize      = 100
	syncFetchWorkers   = 6
)

// PackageRef names one package to look up in OSV. An empty Version asks for every known advisory.
type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	// Kernel limits the answer to the advisories of the distribution. There are more than ten thousand records for
	// single holes of a Linux kernel.
	Kernel bool `json:"kernel,omitempty"`
}

// Inventory returns the packages that facts describe, in the names under which their advisories are published.
func Inventory(facts []core.Fact) []PackageRef {
	return inventory(facts, func(*program) bool { return true }, func(core.Fact) bool { return true })
}

// Exposed returns those of the Inventory that strangers reach: the programs behind an open port or a tunnel, the libraries
// that these have loaded, the kernels below them, and web shops.
func Exposed(facts []core.Fact) []PackageRef {
	eval := core.NewEvalContext(facts, nil, time.Time{})
	reached := func(at core.Reachability) bool {
		return at.IsPublic() || slices.Contains(at.Sources, "cloudflare_tunnel")
	}
	open := map[string]bool{}
	for _, f := range eval.FactsOfKind(collectors.FactHostSocket) {
		open[f.TargetID] = open[f.TargetID] || reached(ClassifySocketReachability(f.TargetID, f, eval))
	}
	return inventory(facts, func(p *program) bool {
		if p.kernel != nil {
			return open[p.targetID]
		}
		_, at, _ := p.mostExposed(p.packages, eval)
		return reached(at)
	}, func(f core.Fact) bool {
		return strVal(f.Data["program"]) != "" && reached(ClassifyDependencyReachability(f.TargetID, f, eval))
	})
}

func inventory(facts []core.Fact, wanted func(*program) bool, wantedDependency func(core.Fact) bool) []PackageRef {
	var out []PackageRef
	for _, p := range installedPrograms(core.NewEvalContext(facts, nil, time.Time{})) {
		if !wanted(p) {
			continue
		}
		for _, pkg := range p.packages {
			source := PackageRef{Ecosystem: pkg.Ecosystem, Name: pkg.Source, Version: cmp.Or(pkg.SourceVersion, pkg.Version), Kernel: p.kernel != nil}
			if source.Name != "" {
				out = append(out, source)
			}
			if packageFormat(pkg.Ecosystem) != "dpkg" || source.Name == "" {
				out = append(out, PackageRef{Ecosystem: pkg.Ecosystem, Name: pkg.Name, Version: pkg.Version, Kernel: p.kernel != nil})
			}
		}
	}
	for _, f := range facts {
		if version := strVal(f.Data["version"]); f.Kind == collectors.FactRepoDependency && version != "" && wantedDependency(f) {
			name := strVal(f.Data["package"])
			out = append(out, PackageRef{Ecosystem: strVal(f.Data["ecosystem"]), Name: cmp.Or(composerPrograms[name], name), Version: version})
		}
	}
	return out
}

// AIInfraWatchlist lists self-hosted AI infrastructure packages and web shops seen under attack in the wild.
// Syncing it sends only these public package names, never anything from the local inventory.
var AIInfraWatchlist = []PackageRef{
	{Ecosystem: "PyPI", Name: "litellm"},
	{Ecosystem: "PyPI", Name: "open-webui"},
	{Ecosystem: "PyPI", Name: "vllm"},
	{Ecosystem: "Go", Name: "github.com/ollama/ollama"},
	{Ecosystem: "npm", Name: "@modelcontextprotocol/inspector"},
	{Ecosystem: "Packagist", Name: "magento/community-edition"},
	{Ecosystem: "Packagist", Name: "woocommerce/woocommerce"},
	{Ecosystem: "Packagist", Name: "prestashop/prestashop"},
}

// OfficialSyncOptions configures SyncOfficial. Empty URLs fall back to the official endpoints.
type OfficialSyncOptions struct {
	HTTPClient *http.Client
	OSVAPI     string
	KEVURL     string
	EPSSAPI    string
	FedoraAPI  string
	// Packages are queried against OSV. Callers add inventory packages only on explicit user opt-in.
	Packages []PackageRef
	// Part says that Packages are some of those of an earlier sync. The other ones keep what that sync found.
	Part bool
	// Unfixed also follows the worst holes that have no update yet, see core.UpkeepConfig.ReportUnfixed.
	Unfixed bool
	// FirstFedora hears of each release of Fedora whose updates are fetched for the first time, which takes minutes.
	FirstFedora func(release string)
	Now         func() time.Time
}

// SyncReport summarizes one SyncOfficial run.
type SyncReport struct {
	Dir             string
	OSVPackages     int
	OSVUnknown      []string // systems that nobody has advisories for
	OSVRecords      int
	OSVNew          int // of OSVRecords, those that are new or changed
	OSVWithdrawn    int
	Fedora          []string // releases whose updates were asked for
	FedoraUpdates   int      // security updates at hand
	FedoraNew       int
	KEVEntries      int
	KEVNotModified  bool
	KEVReleased     string
	EPSSScores      int
	EPSSScoreDate   string
	KernelScores    int // holes, most of them in kernels, that got a score, or another one
	FeedErrors      map[string]string
	TotalVulns      int
	TotalKEV        int
	TotalEPSSScores int
}

// SyncOfficial refreshes OSV advisories for opts.Packages, the CISA KEV catalog, and FIRST EPSS scores for every
// CVE known to the database, writing *_sync.json overlays into SyncDir and reloading. A failing feed does not
// stop the others; their errors are joined in the returned error.
func (db *IntelDB) SyncOfficial(ctx context.Context, opts OfficialSyncOptions) (SyncReport, error) {
	if db == nil {
		return SyncReport{}, errors.New("nday: nil IntelDB")
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	outDir := db.SyncDir()
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return SyncReport{}, fmt.Errorf("nday: create intel sync dir: %w", err)
	}
	metaPath := filepath.Join(outDir, "sync_meta.json")
	meta := readSyncMeta(metaPath)
	rep := SyncReport{Dir: outDir, FeedErrors: map[string]string{}}
	var errs []error
	fail := func(feed string, err error) {
		rep.FeedErrors[feed] = err.Error()
		errs = append(errs, fmt.Errorf("%s: %w", feed, err))
	}

	// A part leaves the rest of what KYUU has.
	counted := func(feed string, n int) int {
		if opts.Part {
			return max(n, meta.Entries[feed].Count)
		}
		return n
	}

	// 1. CISA KEV (conditional GET against the stored validators).
	kevURL := firstNonBlank(opts.KEVURL, DefaultKEVURL)
	if n, released, notModified, etag, lastMod, err := syncKEV(ctx, client, kevURL, meta.Entries["kev"], outDir); err != nil {
		fail("kev", err)
	} else {
		rep.KEVEntries, rep.KEVReleased, rep.KEVNotModified = n, released, notModified
		entry := meta.Entries["kev"]
		if !notModified {
			entry = syncFeedMeta{ETag: etag, LastModified: lastMod, Count: n}
		}
		entry.SyncedAt = now().UTC().Format(time.RFC3339)
		entry.Source = kevURL
		meta.Entries["kev"] = entry
	}

	// 2. OSV advisories for the requested packages.
	pkgs := dedupePackages(opts.Packages)
	for _, p := range pkgs {
		if release := fedoraRelease(p.Ecosystem); release != "" && !slices.Contains(rep.Fedora, release) {
			rep.Fedora = append(rep.Fedora, release)
		}
	}
	pkgs = slices.DeleteFunc(pkgs, func(p PackageRef) bool { return fedoraRelease(p.Ecosystem) != "" })
	rep.OSVPackages = len(pkgs)
	osvAPI := strings.TrimRight(firstNonBlank(opts.OSVAPI, DefaultOSVAPI), "/")
	osvPath, atHand := filepath.Join(outDir, "osv_sync.json"), map[string]string{}
	var got osvAnswer
	var changed []osvVulnerability
	if len(pkgs) > 0 {
		atHand = syncedOSV(osvPath)
		var err error
		got, err = fetchOSV(ctx, client, osvAPI, pkgs, atHand)
		if err != nil {
			fail("osv", err)
		} else {
			more, _ := fetchRecords(ctx, client, osvAPI, db.outOfDate(pkgs, got.named))
			got.add(more, atHand)
		}
		rep.OSVUnknown = got.unknown
		entry := syncFeedMeta{SyncedAt: now().UTC().Format(time.RFC3339), Source: osvAPI, Systems: map[string]bool{}}
		maps.Copy(entry.Systems, meta.Entries["osv"].Systems)
		for _, p := range pkgs {
			if err == nil && p.Version != "" && !opts.Part { // KYUU asks for those without a version on its own account
				entry.Systems[p.Ecosystem] = !slices.Contains(got.unknown, p.Ecosystem)
			}
		}
		if n := len(got.records) + got.unchanged; n > 0 || len(got.withdrawn) > 0 {
			if mErr := mergeOSVSync(osvPath, got.records, got.withdrawn, now()); mErr != nil {
				fail("osv", mErr)
			} else {
				rep.OSVRecords, rep.OSVNew, rep.OSVWithdrawn, entry.Count = n, len(got.records)+got.gone, len(got.withdrawn), counted("osv", n)
				meta.Entries["osv"] = entry
				changed = got.records
			}
		} else if err == nil {
			meta.Entries["osv"] = entry
		}
	}

	// 3. The security updates of Fedora, which OSV does not have.
	if len(rep.Fedora) > 0 {
		api := firstNonBlank(opts.FedoraAPI, DefaultFedoraAPI)
		path := filepath.Join(outDir, "fedora_sync.json")
		for _, release := range rep.Fedora {
			if readFedora(path).CompleteTo[release].IsZero() && opts.FirstFedora != nil {
				opts.FirstFedora(release)
			}
		}
		n, total, unknown, err := syncFedora(ctx, client, api, path, rep.Fedora, now())
		if err != nil {
			fail("fedora", err)
		}
		rep.FedoraNew, rep.FedoraUpdates = n, total
		entry := syncFeedMeta{SyncedAt: now().UTC().Format(time.RFC3339), Source: api, Count: total, Systems: map[string]bool{}}
		for release := range readFedora(path).CompleteTo {
			entry.Systems["Fedora:"+release] = true
		}
		for _, release := range unknown {
			entry.Systems["Fedora:"+release] = false
			rep.OSVUnknown = append(rep.OSVUnknown, "Fedora "+release)
		}
		if err == nil || total > 0 {
			meta.Entries["fedora"] = entry
		}
	}

	// Reload so EPSS covers every CVE now known (seed + synced OSV).
	reload := func() error {
		db.mu.Lock()
		defer db.mu.Unlock()
		return db.reloadFromDiskLocked()
	}
	if err := reload(); err != nil {
		return rep, err
	}

	// 4. How bad the holes in kernels are.
	var follow []string
	if opts.Unfixed {
		for id := range got.tracked {
			follow = append(follow, followed(id, now()))
		}
	}
	if n, total, err := syncScores(ctx, client, osvAPI, filepath.Join(outDir, "cve_sync.json"), db.unscored(now(), follow, opts.Unfixed), now()); total > 0 || err != nil {
		if err != nil {
			fail("cve", err)
		}
		if rep.KernelScores = n; total > 0 {
			meta.Entries["cve"] = syncFeedMeta{SyncedAt: now().UTC().Format(time.RFC3339), Source: osvAPI, Count: total}
		}
	}

	// 5. The worst of the holes that no kernel has an update for. A kernel has hundreds, and most need no record.
	if opts.Unfixed && len(got.tracked) > 0 {
		if err := reload(); err != nil {
			return rep, err
		}
		ids := slices.DeleteFunc(db.worstInKernels(got.tracked, now()), func(id string) bool { return toMicro(got.tracked[id]) == toMicro(atHand[id]) })
		records, fetchErrs := fetchRecords(ctx, client, osvAPI, ids)
		if err := errors.Join(fetchErrs...); err != nil {
			fail("osv", err)
		}
		var worst osvAnswer
		if worst.add(records, atHand); len(worst.records)+len(worst.withdrawn) > 0 {
			if err := mergeOSVSync(osvPath, worst.records, worst.withdrawn, now()); err != nil {
				fail("osv", err)
			}
			rep.OSVNew += len(worst.records) + worst.gone
			changed = append(changed, worst.records...)
		}
	}

	// 6. FIRST EPSS for known CVEs only (public CVE IDs, nothing from the local inventory). It changes once a day.
	epssAPI := firstNonBlank(opts.EPSSAPI, DefaultEPSSAPI)
	cves := db.knownCVEs()
	if opts.Part {
		cves = cvesOf(changed)
	}
	if len(cves) > 0 {
		scores, scoreDate, err := fetchEPSS(ctx, client, epssAPI, cves)
		if err != nil {
			fail("epss", err)
		}
		if len(scores) > 0 {
			if mErr := mergeEPSSSync(filepath.Join(outDir, "epss_sync.json"), scores, scoreDate); mErr != nil {
				fail("epss", mErr)
			} else {
				rep.EPSSScores, rep.EPSSScoreDate = len(scores), scoreDate
				meta.Entries["epss"] = syncFeedMeta{SyncedAt: now().UTC().Format(time.RFC3339), Source: epssAPI, Count: counted("epss", len(scores))}
			}
		}
	}

	if metaBytes, err := json.MarshalIndent(meta, "", "  "); err == nil {
		if wErr := atomicWriteFile(metaPath, metaBytes, 0o600); wErr != nil {
			errs = append(errs, wErr)
		}
	}

	reloadErr := reload()
	db.mu.RLock()
	rep.TotalVulns, rep.TotalKEV, rep.TotalEPSSScores = len(db.vulns), len(db.kev), len(db.epss)
	db.mu.RUnlock()
	if reloadErr != nil {
		errs = append(errs, reloadErr)
	}
	if len(rep.FeedErrors) == 0 {
		rep.FeedErrors = nil
	}
	return rep, errors.Join(errs...)
}

// FeedStatus describes one feed's last successful sync.
type FeedStatus struct {
	Name     string
	SyncedAt time.Time
	Source   string
	Count    int
}

// Freshness describes how current the loaded intelligence is.
type Freshness struct {
	SeedDir         string
	SyncDir         string
	SeedGeneratedAt time.Time
	KEVReleased     string
	Feeds           []FeedStatus
	Vulns           int
	KEVEntries      int
	EPSSScores      int
	// FailedSources lists the synced feeds that could not be read.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// LastSync returns the most recent successful sync of any feed (zero when never synced).
func (f Freshness) LastSync() time.Time {
	var last time.Time
	for _, fs := range f.Feeds {
		if fs.SyncedAt.After(last) {
			last = fs.SyncedAt
		}
	}
	return last
}

// Freshness reports seed age, per-feed sync times, and loaded record counts.
func (db *IntelDB) Freshness() Freshness {
	if db == nil {
		return Freshness{}
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := Freshness{
		SeedDir:     db.dir,
		SyncDir:     db.dir,
		KEVReleased: db.kevReleased,
		Vulns:       len(db.vulns),
		KEVEntries:  len(db.kev),
		EPSSScores:  len(db.epss),

		FailedSources: slices.Clone(db.failedFeeds),
	}
	if db.syncDir != "" {
		out.SyncDir = db.syncDir
	}
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(db.seedGeneratedAt)); err == nil {
		out.SeedGeneratedAt = t.UTC()
	}
	out.Feeds = readFeedStatus(db.overlayDirsLocked())
	return out
}

// ReadFreshness reports seed age and per-feed sync times without loading any advisories.
func ReadFreshness(seedDir, syncDir string) Freshness {
	out := Freshness{SeedDir: seedDir, SyncDir: seedDir}
	dirs := []string{seedDir}
	if s := strings.TrimSpace(syncDir); s != "" {
		out.SyncDir = s
		if filepath.Clean(s) != filepath.Clean(seedDir) {
			dirs = append(dirs, s)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(seedDir, "osv_seed.json")); err == nil {
		var head struct {
			GeneratedAt string `json:"generated_at"`
		}
		if json.Unmarshal(raw, &head) == nil {
			if t, pErr := time.Parse(time.RFC3339, strings.TrimSpace(head.GeneratedAt)); pErr == nil {
				out.SeedGeneratedAt = t.UTC()
			}
		}
	}
	out.Feeds = readFeedStatus(dirs)
	return out
}

// UpdatedAt returns the newer of the seed build time and the last successful sync.
func (f Freshness) UpdatedAt() time.Time {
	if last := f.LastSync(); last.After(f.SeedGeneratedAt) {
		return last
	}
	return f.SeedGeneratedAt
}

// readFeedStatus reads sync_meta.json from overlay directories; later directories win.
func readFeedStatus(dirs []string) []FeedStatus {
	seen := map[string]bool{}
	var feeds []FeedStatus
	for i := len(dirs) - 1; i >= 0; i-- {
		meta := readSyncMeta(filepath.Join(dirs[i], "sync_meta.json"))
		for _, name := range []string{"osv", "fedora", "kev", "epss"} {
			e, ok := meta.Entries[name]
			if !ok || seen[name] {
				continue
			}
			t, err := time.Parse(time.RFC3339, e.SyncedAt)
			if err != nil {
				continue
			}
			seen[name] = true
			feeds = append(feeds, FeedStatus{Name: name, SyncedAt: t.UTC(), Source: e.Source, Count: e.Count})
		}
	}
	sort.Slice(feeds, func(i, j int) bool { return feeds[i].Name < feeds[j].Name })
	return feeds
}

func (db *IntelDB) knownCVEs() []string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return cvesOf(db.vulns)
}

func cvesOf(vulns []osvVulnerability) []string {
	set := make(map[string]bool)
	for _, v := range vulns {
		for _, id := range v.holes() {
			if strings.HasPrefix(id, "CVE-") {
				set[id] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func syncKEV(ctx context.Context, client *http.Client, kevURL string, prev syncFeedMeta, outDir string) (count int, released string, notModified bool, etag, lastMod string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, kevURL, nil)
	if err != nil {
		return 0, "", false, "", "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", syncUserAgent)
	if prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	if prev.LastModified != "" {
		req.Header.Set("If-Modified-Since", prev.LastModified)
	}
	if _, err := loadKEVFile(filepath.Join(outDir, "kev_sync.json"), true, map[string]kevRecord{}); err != nil {
		req.Header.Del("If-None-Match")
		req.Header.Del("If-Modified-Since")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", false, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return prev.Count, "", true, prev.ETag, prev.LastModified, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, "", false, "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIntelSyncBytes+1))
	if err != nil {
		return 0, "", false, "", "", err
	}
	if len(body) > maxIntelSyncBytes {
		return 0, "", false, "", "", errors.New("catalog exceeds size cap")
	}
	var cat kevCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return 0, "", false, "", "", fmt.Errorf("invalid catalog: %w", err)
	}
	if len(cat.Vulnerabilities) == 0 {
		return 0, "", false, "", "", errors.New("catalog has no entries")
	}
	if err := atomicWriteFile(filepath.Join(outDir, "kev_sync.json"), body, 0o600); err != nil {
		return 0, "", false, "", "", err
	}
	return len(cat.Vulnerabilities), strings.TrimSpace(cat.DateReleased), false, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), nil
}

type osvQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`

	system string // what KYUU calls the ecosystem
	kernel bool
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// osvEcosystems returns the names under which OSV has the packages of an ecosystem, or nil when it has none.
func osvEcosystems(ecosystem string) []string {
	system, version, _ := strings.Cut(ecosystem, ":")
	switch system {
	case "Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Go", "npm", "PyPI", "Packagist":
		return []string{ecosystem}
	case "Red Hat":
		var out []string
		for _, repo := range []string{"baseos", "appstream", "crb"} {
			out = append(out, "Red Hat:enterprise_linux:"+version+"::"+repo)
		}
		return out
	}
	return nil
}

type osvAnswer struct {
	records   []osvVulnerability // new or changed since the last sync
	unchanged int
	withdrawn []string
	gone      int               // of withdrawn, those that are at hand
	unknown   []string          // ecosystems that OSV does not have
	named     map[string]bool   // all that OSV answered with
	tracked   map[string]string // when the records changed in which Debian and Ubuntu follow holes in the kernels
}

// add takes over records that were fetched. modified holds the state of those that are at hand.
func (got *osvAnswer) add(records []osvVulnerability, modified map[string]string) (failed int) {
	for _, v := range records {
		switch {
		case v.ID == "":
			failed++
		case v.Withdrawn != "":
			got.withdrawn = append(got.withdrawn, v.ID)
			if modified[v.ID] != "" {
				got.gone++
			}
		case v.Modified == "" || v.Modified != modified[v.ID]:
			v.Published = cmp.Or(v.Published, v.Modified)
			got.records = append(got.records, v)
		}
	}
	return failed
}

// fetchOSV asks for the advisories of pkgs. modified holds the state of the records that are at hand, by ID.
func fetchOSV(ctx context.Context, client *http.Client, api string, pkgs []PackageRef, modified map[string]string) (osvAnswer, error) {
	idSet := make(map[string]bool)
	got := osvAnswer{named: map[string]bool{}, tracked: map[string]string{}}
	var ids []string
	var errs []error

	pending := make([]osvQuery, 0, len(pkgs))
	for _, p := range pkgs {
		names := osvEcosystems(p.Ecosystem)
		if names == nil && !slices.Contains(got.unknown, p.Ecosystem) {
			got.unknown = append(got.unknown, p.Ecosystem)
		}
		for _, name := range names {
			q := osvQuery{Version: p.Version, system: p.Ecosystem, kernel: p.Kernel && packageFormat(name) == "dpkg"}
			q.Package.Ecosystem, q.Package.Name = name, p.Name
			pending = append(pending, q)
		}
	}
	leftOut := 0
	for page := 0; len(pending) > 0 && page < maxOSVPagesPerPkg; page++ {
		var next []osvQuery
		for start, end := 0, 0; start < len(pending); start = end {
			// OSV refuses a batch as a whole when it does not know a system in it.
			for end < len(pending) && end-start < osvBatchSize && pending[end].Package.Ecosystem == pending[start].Package.Ecosystem {
				end++
			}
			batch := pending[start:end]
			var out osvBatchResponse
			if err := postJSON(ctx, client, api+"/v1/querybatch", map[string]any{"queries": batch}, &out); errors.Is(err, errUnknownSystem) {
				if !slices.Contains(got.unknown, batch[0].system) {
					got.unknown = append(got.unknown, batch[0].system)
				}
				continue
			} else if err != nil {
				errs = append(errs, err)
				continue
			}
			for i, res := range out.Results {
				for _, v := range res.Vulns {
					id := strings.TrimSpace(v.ID)
					if got.named[id] = true; id == "" || idSet[id] {
						continue
					}
					if i < len(batch) && batch[i].kernel && !kernelAdvisory.MatchString(id) {
						if tracker.MatchString(id) {
							got.tracked[id] = v.Modified
						}
						continue
					}
					idSet[id] = true
					switch {
					case v.Modified != "" && toMicro(v.Modified) == toMicro(modified[id]):
						got.unchanged++
					case len(ids) == maxOSVVulnsPerSync:
						leftOut++
					default:
						ids = append(ids, id)
					}
				}
				if res.NextPageToken != "" && i < len(batch) {
					q := batch[i]
					q.PageToken = res.NextPageToken
					next = append(next, q)
				}
			}
		}
		pending = next
	}
	if leftOut > 0 {
		errs = append(errs, fmt.Errorf("%d advisories left for the next sync", leftOut))
	}
	sort.Strings(ids)

	records, _ := fetchRecords(ctx, client, api, ids)
	if failed := got.add(records, modified); failed > 0 {
		errs = append(errs, fmt.Errorf("%d of %d advisories could not be fetched", failed, len(ids)))
	}
	return got, errors.Join(errs...)
}

// syncPause is the time before a request goes out again.
var syncPause = 2 * time.Second

// getOneOfMany is getJSON for a request among hundreds, which would all be in vain when one connection breaks. It tries
// three times.
func getOneOfMany[T any](ctx context.Context, client *http.Client, url string, limit int64, out *T) error {
	for try := 1; ; try++ {
		*out = *new(T)
		err := getJSON(ctx, client, url, limit, out)
		if err == nil || try == 3 || errors.Is(err, errNotFound) || errors.Is(err, errUnknownSystem) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(try) * syncPause):
		}
	}
}

// fetchRecords returns the records with ids, and why one could not be fetched. A record without an ID was not asked for,
// because ctx ended.
func fetchRecords(ctx context.Context, client *http.Client, api string, ids []string) ([]osvVulnerability, []error) {
	records := make([]osvVulnerability, len(ids))
	fetchErrs := make([]error, len(ids))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < syncFetchWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				var v osvVulnerability
				if err := getOneOfMany(ctx, client, api+"/v1/vulns/"+url.PathEscape(ids[i]), maxOSVRecordBytes, &v); err != nil {
					fetchErrs[i] = err
					continue
				}
				if v.ID != ids[i] {
					fetchErrs[i] = fmt.Errorf("record %s returned id %q", ids[i], v.ID)
					continue
				}
				records[i] = v
			}
		}()
	}
	for i := range ids {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return records, fetchErrs
}

// kernelAdvisory matches the advisories of Debian and Ubuntu that announce an update.
var kernelAdvisory = regexp.MustCompile(`^(DSA|DLA|USN)-`)

// syncSchema changes when a sync keeps more of a record than before. The records of an older one are fetched again.
const syncSchema = "osv-sync-3"

// toMicro cuts a time to microseconds. OSV's list of matches gives those, and its records give nanoseconds.
func toMicro(at string) string {
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return at
	}
	return t.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

// syncedOSV returns the state of the records in the overlay at path, by ID.
func syncedOSV(path string) map[string]string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var bundle struct {
		SchemaVersion   string `json:"schema_version"`
		Vulnerabilities []struct {
			ID        string `json:"id"`
			Modified  string `json:"modified"`
			Published string `json:"published"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(raw, &bundle) != nil || bundle.SchemaVersion != syncSchema {
		return nil
	}
	modified := make(map[string]string, len(bundle.Vulnerabilities))
	for _, v := range bundle.Vulnerabilities {
		if v.Published != "" { // versions before 0.14 did not keep it
			modified[v.ID] = v.Modified
		}
	}
	return modified
}

func mergeOSVSync(path string, records []osvVulnerability, withdrawn []string, now time.Time) error {
	byID := make(map[string]osvVulnerability)
	var order []string
	if _, err := loadOSVFile(path, false, byID, &order); err != nil {
		// A corrupt overlay is replaced rather than merged.
		byID = make(map[string]osvVulnerability)
	}
	for _, v := range records {
		byID[v.ID] = v
	}
	for _, id := range withdrawn {
		delete(byID, id)
	}
	merged := make([]osvVulnerability, 0, len(byID))
	for _, v := range byID {
		merged = append(merged, v)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].ID < merged[j].ID })
	raw, err := json.MarshalIndent(osvBundle{SchemaVersion: syncSchema, GeneratedAt: now.UTC().Format(time.RFC3339), Vulnerabilities: merged}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, raw, 0o600)
}

// flexFloat decodes FIRST EPSS numbers, which the API serves as JSON strings.
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	*f = flexFloat(v)
	return nil
}

type epssAPIResponse struct {
	Status string `json:"status"`
	Data   []struct {
		CVE        string    `json:"cve"`
		EPSS       flexFloat `json:"epss"`
		Percentile flexFloat `json:"percentile"`
		Date       string    `json:"date"`
	} `json:"data"`
}

type epssScore struct {
	EPSS       float64
	Percentile float64
}

func fetchEPSS(ctx context.Context, client *http.Client, api string, cves []string) (map[string]epssScore, string, error) {
	out := make(map[string]epssScore)
	scoreDate := ""
	var errs []error
	for start := 0; start < len(cves); start += epssBatchSize {
		end := min(start+epssBatchSize, len(cves))
		sep := "?"
		if strings.Contains(api, "?") {
			sep = "&"
		}
		endpoint := api + sep + "cve=" + strings.Join(cves[start:end], ",") + "&limit=" + strconv.Itoa(epssBatchSize)
		var resp epssAPIResponse
		if err := getJSON(ctx, client, endpoint, maxOSVRecordBytes, &resp); err != nil {
			errs = append(errs, err)
			continue
		}
		for _, d := range resp.Data {
			cve := strings.ToUpper(strings.TrimSpace(d.CVE))
			if cve == "" || d.EPSS < 0 || d.EPSS > 1 {
				continue
			}
			out[cve] = epssScore{EPSS: float64(d.EPSS), Percentile: float64(d.Percentile)}
			if d.Date > scoreDate {
				scoreDate = d.Date
			}
		}
	}
	return out, scoreDate, errors.Join(errs...)
}

func mergeEPSSSync(path string, scores map[string]epssScore, scoreDate string) error {
	merged := make(map[string]epssScore)
	if raw, err := os.ReadFile(path); err == nil {
		var prev epssBundle
		if json.Unmarshal(raw, &prev) == nil {
			for _, d := range prev.Data {
				merged[strings.ToUpper(d.CVE)] = epssScore{EPSS: d.EPSS, Percentile: d.Percentile}
			}
		}
	}
	for cve, s := range scores {
		merged[cve] = s
	}
	bundle := epssBundle{ScoreDate: scoreDate}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		bundle.Data = append(bundle.Data, struct {
			CVE        string  `json:"cve"`
			EPSS       float64 `json:"epss"`
			Percentile float64 `json:"percentile"`
		}{CVE: k, EPSS: merged[k].EPSS, Percentile: merged[k].Percentile})
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, raw, 0o600)
}

func dedupePackages(in []PackageRef) []PackageRef {
	seen := make(map[string]bool)
	var out []PackageRef
	for _, p := range in {
		p.Ecosystem, p.Name, p.Version = strings.TrimSpace(p.Ecosystem), strings.TrimSpace(p.Name), strings.TrimSpace(p.Version)
		if p.Ecosystem == "" || p.Name == "" {
			continue
		}
		key := strings.ToLower(p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// errUnknownSystem is the answer of OSV and Fedora to questions about a system that they have no advisories for.
var errUnknownSystem = errors.New("unknown ecosystem")

var errNotFound = errors.New("HTTP 404")

func postJSON(ctx context.Context, client *http.Client, endpoint string, body any, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return doJSON(client, req, maxIntelSyncBytes, out)
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, limit int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	return doJSON(client, req, limit, out)
}

func doJSON(client *http.Client, req *http.Request, limit int64, out any) error {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", syncUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if why, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10)); bytes.Contains(why, []byte("invalid ecosystem")) || bytes.Contains(why, []byte("Invalid releases specified")) {
			return errUnknownSystem
		}
		if resp.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, errNotFound)
		}
		return fmt.Errorf("%s %s: HTTP %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > limit {
		return fmt.Errorf("%s: response exceeds size cap", req.URL.Path)
	}
	return json.Unmarshal(body, out)
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
