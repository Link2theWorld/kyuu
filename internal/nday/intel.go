package nday

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const maxIntelSyncBytes = 64 << 20 // 64 MiB cap per feed

// IntelDB provides an offline-capable vulnerability intelligence store combining OSV (including Debian/Ubuntu/Alpine
// distro security advisories), CISA KEV, and FIRST EPSS, with optional incremental HTTP sync.
type IntelDB struct {
	mu      sync.RWMutex
	dir     string
	syncDir string
	vulns   []osvVulnerability
	byName  map[string][]int // indexes of vulns by the comparable name of a package
	kev     map[string]kevRecord
	epss    map[string]float64
	scores  map[string]cveScore // of holes in kernels, by CVE

	seedGeneratedAt string
	kevReleased     string
	failedFeeds     []core.SourceFailure
	systems         map[string]bool // see syncFeedMeta
}

type osvBundle struct {
	SchemaVersion   string             `json:"schema_version"`
	GeneratedAt     string             `json:"generated_at"`
	Vulnerabilities []osvVulnerability `json:"vulnerabilities"`
}

type osvVulnerability struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream,omitempty"` // the CVEs a distribution's advisory is about
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	DatabaseSpecific osvDatabaseSpec `json:"database_specific"`
	Published        string          `json:"published,omitempty"`
	Modified         string          `json:"modified,omitempty"`
	Withdrawn        string          `json:"withdrawn,omitempty"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced,omitempty"`
			Fixed        string `json:"fixed,omitempty"`
			LastAffected string `json:"last_affected,omitempty"`
		} `json:"events"`
	} `json:"ranges"`
	Versions          []string `json:"versions"`
	EcosystemSpecific struct {
		DistroBackport        bool   `json:"distro_backport"`
		UpstreamUnpatchedBase string `json:"upstream_unpatched_base"`
		UpstreamFixed         string `json:"upstream_fixed"`
		Urgency               string `json:"urgency,omitempty"` // of Debian
	} `json:"ecosystem_specific"`
}

type osvDatabaseSpec struct {
	CVE             string  `json:"cve"`
	CVSSScore       float64 `json:"cvss_score"`
	Impact          string  `json:"impact"`
	BackportControl bool    `json:"backport_control"`
}

type kevCatalog struct {
	CatalogVersion  string      `json:"catalogVersion"`
	DateReleased    string      `json:"dateReleased"`
	Vulnerabilities []kevRecord `json:"vulnerabilities"`
}

type kevRecord struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	RequiredAction             string `json:"requiredAction"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

type epssBundle struct {
	ScoreDate string `json:"score_date"`
	Data      []struct {
		CVE        string  `json:"cve"`
		EPSS       float64 `json:"epss"`
		Percentile float64 `json:"percentile"`
	} `json:"data"`
}

// ResolveIntelDir resolves the vulnerability intelligence directory from cfg.Storage.IntelDir,
// falling back to demo/intel relative to the current or ancestor directories for offline execution.
func ResolveIntelDir(cfg *core.Config) string {
	if cfg != nil && strings.TrimSpace(cfg.Storage.IntelDir) != "" {
		return strings.TrimSpace(cfg.Storage.IntelDir)
	}
	candidates := []string{
		"demo/intel",
		"../demo/intel",
		"../../demo/intel",
		"../../../demo/intel",
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			if _, fErr := os.Stat(filepath.Join(cand, "osv_seed.json")); fErr == nil {
				return cand
			}
		}
	}
	return ""
}

// LoadDefaultIntelDB loads the offline vulnerability intelligence seed bundle using ResolveIntelDir(cfg).
func LoadDefaultIntelDB(cfg *core.Config) (*IntelDB, error) {
	dir := ResolveIntelDir(cfg)
	if dir == "" {
		return nil, errors.New("nday: intel directory not configured and demo/intel not found")
	}
	return LoadIntelDB(dir)
}

// LoadIntelDB loads osv_seed.json, kev_seed.json, epss_seed.json (and optional *_sync.json overlays) from dir.
func LoadIntelDB(dir string) (*IntelDB, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("nday: intel directory path cannot be empty")
	}
	db := &IntelDB{
		dir:  cleanDir,
		kev:  make(map[string]kevRecord),
		epss: make(map[string]float64),
	}
	if err := db.reloadFromDiskLocked(); err != nil {
		return nil, err
	}
	return db, nil
}

func (db *IntelDB) reloadFromDiskLocked() error {
	vulnByID := make(map[string]osvVulnerability)
	var vulnOrder []string

	osvPath := filepath.Join(db.dir, "osv_seed.json")
	seedGenerated, err := loadOSVFile(osvPath, true, vulnByID, &vulnOrder)
	if err != nil {
		return err
	}

	kevMap := make(map[string]kevRecord)
	kevReleased, err := loadKEVFile(filepath.Join(db.dir, "kev_seed.json"), true, kevMap)
	if err != nil {
		return err
	}

	epssMap := make(map[string]float64)
	if err := loadEPSSFile(filepath.Join(db.dir, "epss_seed.json"), true, epssMap); err != nil {
		return err
	}

	// Optional incremental sync overlays: the seed directory itself, then the writable sync directory.
	var failedFeeds []core.SourceFailure
	scores := map[string]cveScore{}
	systems := map[string]bool{}
	for _, overlay := range db.overlayDirsLocked() {
		meta := readSyncMeta(filepath.Join(overlay, "sync_meta.json"))
		load := func(feed string, read func(path string, required bool) error) {
			if err := read(filepath.Join(overlay, feed+"_sync.json"), meta.Entries[feed].Count > 0); err != nil {
				failedFeeds = append(failedFeeds, core.NewSourceFailure(core.SourceKindIntel, feed, "", err))
			}
		}
		load("osv", func(path string, required bool) error {
			_, err := loadOSVFile(path, required, vulnByID, &vulnOrder)
			if err == nil {
				maps.Copy(systems, meta.Entries["osv"].Systems)
			}
			return err
		})
		load("fedora", func(path string, required bool) error {
			_, err := loadOSVFile(path, required, vulnByID, &vulnOrder)
			if err == nil {
				maps.Copy(systems, meta.Entries["fedora"].Systems)
			}
			return err
		})
		load("kev", func(path string, required bool) error {
			released, err := loadKEVFile(path, required, kevMap)
			kevReleased = max(kevReleased, released)
			return err
		})
		load("epss", func(path string, required bool) error {
			return loadEPSSFile(path, required, epssMap)
		})
		load("cve", func(path string, required bool) error {
			return loadScoreFile(path, required, scores)
		})
	}

	vulns := make([]osvVulnerability, 0, len(vulnOrder))
	for _, id := range vulnOrder {
		if v := vulnByID[id]; v.Withdrawn == "" {
			vulns = append(vulns, v)
		}
	}

	db.vulns = vulns
	db.byName = map[string][]int{}
	for i, v := range vulns {
		for _, a := range v.Affected {
			name := comparableName(a.Package.Name)
			if at := db.byName[name]; len(at) == 0 || at[len(at)-1] != i {
				db.byName[name] = append(at, i)
			}
		}
	}
	db.kev = kevMap
	db.epss = epssMap
	db.scores = scores
	db.seedGeneratedAt = seedGenerated
	db.kevReleased = kevReleased
	db.failedFeeds = failedFeeds
	db.systems = systems
	return nil
}

// FailedFeeds lists the synced feeds that could not be read. For these the database holds the seed records alone.
func (db *IntelDB) FailedFeeds() []core.SourceFailure {
	if db == nil {
		return nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	return slices.Clone(db.failedFeeds)
}

func (db *IntelDB) overlayDirsLocked() []string {
	dirs := []string{db.dir}
	if db.syncDir != "" && filepath.Clean(db.syncDir) != filepath.Clean(db.dir) {
		dirs = append(dirs, db.syncDir)
	}
	return dirs
}

// UseSyncDir layers *_sync.json overlays from a writable state directory over the loaded seed and directs
// later syncs there. The directory may not exist yet; it stays empty until the first sync.
func (db *IntelDB) UseSyncDir(dir string) error {
	if db == nil {
		return errors.New("nday: nil IntelDB")
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.syncDir = strings.TrimSpace(dir)
	return db.reloadFromDiskLocked()
}

// SyncDir returns the directory that receives synced feeds.
func (db *IntelDB) SyncDir() string {
	if db == nil {
		return ""
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.syncDir != "" {
		return db.syncDir
	}
	return db.dir
}

func loadOSVFile(path string, required bool, byID map[string]osvVulnerability, order *[]string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("nday: %w", err)
	}
	var bundle osvBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return "", fmt.Errorf("nday: decode %s: %w", path, err)
	}
	for _, v := range bundle.Vulnerabilities {
		if v.ID == "" {
			continue
		}
		if _, exists := byID[v.ID]; !exists {
			*order = append(*order, v.ID)
		}
		byID[v.ID] = v
	}
	return bundle.GeneratedAt, nil
}

func loadKEVFile(path string, required bool, out map[string]kevRecord) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("nday: %w", err)
	}
	var cat kevCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		return "", fmt.Errorf("nday: decode %s: %w", path, err)
	}
	for _, rec := range cat.Vulnerabilities {
		cve := strings.ToUpper(strings.TrimSpace(rec.CVEID))
		if cve != "" {
			out[cve] = rec
		}
	}
	return strings.TrimSpace(cat.DateReleased), nil
}

func loadEPSSFile(path string, required bool, out map[string]float64) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("nday: %w", err)
	}
	var bundle epssBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return fmt.Errorf("nday: decode %s: %w", path, err)
	}
	for _, item := range bundle.Data {
		cve := strings.ToUpper(strings.TrimSpace(item.CVE))
		if cve != "" {
			out[cve] = item.EPSS
		}
	}
	return nil
}

// IsKEV reports whether cveID is present in the loaded CISA KEV catalog.
func (db *IntelDB) IsKEV(cveID string) bool {
	if db == nil {
		return false
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	_, ok := db.kev[strings.ToUpper(strings.TrimSpace(cveID))]
	return ok
}

// EPSS returns the FIRST EPSS 30-day exploitation probability for cveID (or 0 if absent).
func (db *IntelDB) EPSS(cveID string) float64 {
	if db == nil {
		return 0
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.epss[strings.ToUpper(strings.TrimSpace(cveID))]
}

// Package is an installed package in the names of the advisories. Distributions publish most advisories for the
// source package, with its version.
type Package struct {
	Ecosystem     string
	Name          string
	Version       string
	Source        string   // source package
	SourceVersion string   // its version, when it is not Version
	Module        string   // module stream the rpm belongs to, "nginx:1.26"
	Patched       []string // holes that a patch closed, without another version
}

// MatchPackage returns the known holes in p, one for each CVE. FixedVersion is empty when the publisher of the
// advisory has no fixed version yet.
func (db *IntelDB) MatchPackage(p Package) []core.VulnIntel {
	active, _ := db.InspectPackage(p)
	return active
}

// InspectPackage returns the holes in p, and those that p has fixed with a patch of its distribution while the
// version number of the program stayed below the one of the fix.
func (db *IntelDB) InspectPackage(p Package) (active, backported []core.VulnIntel) {
	if db == nil || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Version) == "" {
		return nil, nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()

	type verdict struct {
		core.VulnIntel
		scope int // number of holes that the record is about
	}
	known := map[string]verdict{}
	immaterial := map[string]bool{}
	var order []string
	for _, vuln := range db.about(p) {
		entries := p.affectedBy(vuln, vuln.moduleStreams())
		if vuln.immaterial(entries) {
			for _, id := range vuln.holes() {
				immaterial[id] = true
			}
			continue
		}
		affected, patched := false, false
		installed, fixed := "", ""
		for _, m := range entries {
			hit, version, byDistro := evaluateAffectedVersion(m.entry, p.Ecosystem, m.installed)
			if hit {
				affected, installed, fixed = true, m.installed, cmp.Or(version, p.fixedInNextSeries(vuln))
				break
			}
			if byDistro && !patched {
				patched, installed, fixed = true, m.installed, version
			}
		}
		if !affected && !patched {
			continue
		}
		ids := vuln.holes()
		for _, id := range ids {
			v := verdict{db.buildVulnIntel(vuln, id, p, fixed, !affected), len(ids)}
			v.InstalledVersion = installed
			old, seen := known[id]
			if !seen {
				order = append(order, id)
			}
			// Of two records, the one without a fixed version is out of date: the lists of a distribution follow its
			// advisories hours later. A collective advisory repeats a hole with the version that fixes all of its
			// holes: the record that is about fewer knows better. Among equals the last fix counts, the ones before
			// were not complete.
			if waited := old.FixedVersion == ""; seen && waited != (v.FixedVersion == "") && !v.DistroBackported && !old.DistroBackported {
				if waited {
					known[id] = v
				}
				continue
			}
			if !seen || v.scope < old.scope || v.scope == old.scope &&
				(old.DistroBackported && !v.DistroBackported || old.DistroBackported == v.DistroBackported &&
					CompareEcosystemVersions(p.Ecosystem, "ECOSYSTEM", old.FixedVersion, v.FixedVersion) < 0) {
				known[id] = v
			}
		}
	}
	for _, id := range order {
		switch v := known[id].VulnIntel; {
		case immaterial[id]:
		case v.DistroBackported:
			backported = append(backported, v)
		default:
			active = append(active, v)
		}
	}
	return active, backported
}

// immaterial reports whether the distribution says that the hole does no harm in its package. Debian calls it
// unimportant, for one because the package lacks the part that has the hole, and Ubuntu negligible. entries are those
// that apply to the package.
func (v osvVulnerability) immaterial(entries []affectedEntry) bool {
	if len(entries) == 0 {
		return false
	}
	for _, s := range v.Severity {
		if s.Type == "Ubuntu" && s.Score == "negligible" {
			return true
		}
	}
	return slices.ContainsFunc(entries, func(e affectedEntry) bool { return e.entry.EcosystemSpecific.Urgency == "unimportant" })
}

// Summarize returns the worst of the holes in p with the version that ends all of them, and the IDs of the holes, the
// worst first. severity is what each of them means on the host, or nil when nobody can tell. The order does not depend on
// EPSS, which changes every day.
func (db *IntelDB) Summarize(p Package, holes []core.VulnIntel, severity func(core.VulnIntel) core.RiskLevel) (worst core.VulnIntel, ids []string) {
	holes = slices.Clone(holes)
	weight := func(v core.VulnIntel) int {
		if severity == nil {
			return 0
		}
		return severity(v).Weight()
	}
	slices.SortStableFunc(holes, func(a, b core.VulnIntel) int {
		return cmp.Or(btoi(b.KEV)-btoi(a.KEV), weight(b)-weight(a), cmp.Compare(b.CVSS, a.CVSS), strings.Compare(holeID(a), holeID(b)))
	})
	highest := func(holes []core.VulnIntel, fixed string) string {
		for _, v := range holes {
			if v.FixedVersion != "" && (fixed == "" || CompareEcosystemVersions(p.Ecosystem, "ECOSYSTEM", v.FixedVersion, fixed) > 0) {
				fixed = v.FixedVersion
			}
		}
		return fixed
	}
	worst = holes[0]
	worst.FixedVersion = highest(holes, "")
	// That version can have holes of its own, which came into the program after the installed one.
	for worst.FixedVersion != "" {
		p.Version, p.SourceVersion = worst.FixedVersion, ""
		next := highest(db.MatchPackage(p), worst.FixedVersion)
		if next == worst.FixedVersion {
			break
		}
		worst.FixedVersion = next
	}
	for _, v := range holes {
		ids = append(ids, holeID(v))
	}
	return worst, ids
}

// holes returns the CVEs that the record is about, or its own ID when it names none.
func (v osvVulnerability) holes() []string {
	var out []string
	for _, id := range append([]string{v.DatabaseSpecific.CVE, v.ID}, append(v.Aliases, v.Upstream...)...) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return []string{v.ID}
	}
	return out
}

// about returns the records that name p or its source package, in the order in which they were loaded.
func (db *IntelDB) about(p Package) []osvVulnerability {
	at := slices.Clone(db.byName[comparableName(p.Name)])
	if p.Source != "" && p.Source != p.Name {
		at = append(at, db.byName[comparableName(p.Source)]...)
	}
	slices.Sort(at)
	var out []osvVulnerability
	for _, i := range slices.Compact(at) {
		out = append(out, db.vulns[i])
	}
	return out
}

// affectedEntry is an entry of an advisory that applies to a package, and the installed version to compare.
type affectedEntry struct {
	entry     osvAffected
	installed string
}

// affectedBy returns the entries of an advisory that apply to p: those for its binary package, else those for its
// source package. The range of the upstream program counts only when the distribution has no entry of its own,
// because the distribution fixes holes without a new version number. streams are the module streams that the advisory
// is about.
func (p Package) affectedBy(v osvVulnerability, streams []string) []affectedEntry {
	var binary, source, generic []affectedEntry
	for _, a := range v.Affected {
		eco, name := a.Package.Ecosystem, a.Package.Name
		if strings.EqualFold(strings.TrimSpace(eco), "generic") {
			if packageNamesMatch(eco, name, p.Name) {
				generic = append(generic, affectedEntry{a, p.Version})
			}
			continue
		}
		// Rocky Linux lists the packages that its interest groups build for themselves under the same names.
		if !ecosystemsMatch(eco, p.Ecosystem) || strings.Contains(a.Package.PURL, "-sig-") || !p.sameModule(a, streams) {
			continue
		}
		if packageNamesMatch(eco, name, p.Name) && !strings.Contains(a.Package.PURL, "arch=source") {
			binary = append(binary, affectedEntry{a, p.Version})
		}
		if packageNamesMatch(eco, name, cmp.Or(p.Source, p.Name)) {
			source = append(source, affectedEntry{a, p.sourceVersion(a.firstFix())})
		}
	}
	for _, entries := range [][]affectedEntry{binary, source, generic} {
		if len(entries) > 0 {
			return entries
		}
	}
	return nil
}

// sourceVersion is the version to compare with the one in an advisory for the source package. The file name of a
// source rpm has no epoch: it is the one of a binary package with the same version, else that of the advisory.
func (p Package) sourceVersion(fixed string) string {
	if p.SourceVersion == "" {
		return p.Version
	}
	if packageFormat(p.Ecosystem) == "rpm" {
		if _, version, ok := strings.Cut(p.Version, ":"); ok && version == p.SourceVersion {
			return p.Version
		}
		if epoch, _, ok := strings.Cut(fixed, ":"); ok {
			return epoch + ":" + p.SourceVersion
		}
	}
	return p.SourceVersion
}

// firstFix returns the first fixed version that the entry names.
func (a osvAffected) firstFix() string {
	for _, r := range a.Ranges {
		for _, e := range r.Events {
			if e.Fixed != "" {
				return e.Fixed
			}
		}
	}
	return ""
}

// moduleVersion matches the release of an rpm that was built for a module.
var moduleVersion = regexp.MustCompile(`\.module[+_]el`)

// advisoryStream matches the module streams in "Important: virt:rhel and virt-devel:rhel security update" and "Red Hat
// Security Advisory: httpd:2.4/mod_http2 security update".
var advisoryStream = regexp.MustCompile(`[\w.-]+:[\w.-]+`)

// moduleStreams returns the module streams that an advisory of a Red Hat family distribution names. Some of those about
// a module name none.
func (v osvVulnerability) moduleStreams() []string {
	return advisoryStream.FindAllString(v.Summary, -1)
}

// sameModule reports whether a, of an advisory about streams, and p come from the same module stream, or both from
// none. The packages of another stream have higher version numbers, but they are no update for p.
func (p Package) sameModule(a osvAffected, streams []string) bool {
	fixed := a.firstFix()
	if fixed == "" {
		return true
	}
	modular := moduleVersion.MatchString(p.Version)
	if modular != moduleVersion.MatchString(fixed) {
		return false
	}
	return !modular || slices.Contains(streams, p.Module)
}

// ecosystemsMatch reports whether an advisory for advEco covers a host of targetEco. OSV adds to the name of a
// system what its publisher adds: Ubuntu:22.04:LTS, Red Hat:enterprise_linux:9::baseos. Ubuntu:Pro is another
// source of packages with versions of its own.
func ecosystemsMatch(advEco, targetEco string) bool {
	a := strings.ToLower(strings.TrimSpace(advEco))
	t := strings.ToLower(strings.TrimSpace(targetEco))
	if a == "" || t == "" {
		return false
	}
	switch system, _, _ := strings.Cut(a, ":"); system {
	case "ubuntu":
		a, t = strings.TrimSuffix(a, ":lts"), strings.TrimSuffix(t, ":lts")
	case "alpine":
		a, t = strings.Replace(a, ":v", ":", 1), strings.Replace(t, ":v", ":", 1)
	case "red hat":
		if rest, ok := strings.CutPrefix(a, "red hat:enterprise_linux:"); ok {
			major := strings.FieldsFunc(rest, func(r rune) bool { return r == ':' || r == '.' })
			return len(major) > 0 && t == "red hat:"+major[0]
		}
	}
	return a == t
}

func packageNamesMatch(ecosystem, a, b string) bool {
	if strings.EqualFold(ecosystem, "Go") {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	if strings.EqualFold(ecosystem, "PyPI") {
		return comparableName(a) == comparableName(b)
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// comparableName is the form in which PyPI compares names. Names that differ in it differ in every ecosystem.
func comparableName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "-", ".", "-").Replace(strings.TrimSpace(name)))
}

// evaluateAffectedVersion reports whether installedVer is affected and the version that fixes it, or that the
// distribution has fixed it.
func evaluateAffectedVersion(aff osvAffected, targetEco, installedVer string) (vulnerable bool, fixedVersion string, backportPatched bool) {
	effEco := aff.Package.Ecosystem
	if effEco == "" || strings.EqualFold(effEco, "generic") {
		effEco = targetEco
	}

	nextFix := "" // the lowest fixed version above the installed one, for a version that only the list names
	for _, rng := range aff.Ranges {
		// GIT ranges hold commit hashes, which cannot be compared with installed package versions.
		if strings.EqualFold(strings.TrimSpace(rng.Type), "GIT") {
			continue
		}
		inRange := false
		var curFixed string
		reachedFixed := false

		for _, ev := range rng.Events {
			if ev.Introduced != "" {
				if ev.Introduced == "0" || CompareEcosystemVersions(effEco, rng.Type, installedVer, ev.Introduced) >= 0 {
					inRange = true
				}
			}
			if ev.Fixed != "" {
				curFixed = ev.Fixed
				if CompareEcosystemVersions(effEco, rng.Type, installedVer, ev.Fixed) < 0 {
					if nextFix == "" || CompareEcosystemVersions(effEco, rng.Type, ev.Fixed, nextFix) < 0 {
						nextFix = ev.Fixed
					}
				} else if inRange {
					inRange = false
					reachedFixed = true
				}
			}
			if ev.LastAffected != "" && inRange {
				if CompareEcosystemVersions(effEco, rng.Type, installedVer, ev.LastAffected) > 0 {
					inRange = false
				}
			}
		}

		if inRange {
			return true, nextFix, false
		}
		if reachedFixed {
			if aff.EcosystemSpecific.DistroBackport || packageFormat(effEco) != "" {
				backportPatched = true
				if fixedVersion == "" {
					fixedVersion = curFixed
				}
			}
		}
	}

	for _, ver := range aff.Versions {
		if CompareEcosystemVersions(effEco, "ECOSYSTEM", installedVer, ver) == 0 {
			return true, nextFix, false
		}
	}
	return false, fixedVersion, backportPatched
}

// buildVulnIntel describes the hole id, one of those that the record v is about.
func (db *IntelDB) buildVulnIntel(v osvVulnerability, id string, p Package, fixedVer string, backported bool) core.VulnIntel {
	cve := ""
	if strings.HasPrefix(id, "CVE-") {
		cve = id
	}
	_, isKEV := db.kev[id]

	cvss, vector := v.DatabaseSpecific.CVSSScore, v.vector()
	if s := db.scores[id]; s.Vector != "" {
		cvss, vector = 0, s.Vector
	}
	if cvss <= 0 && vector != "" {
		cvss = estimateCVSSFromVector(vector)
	}
	if cvss <= 0 {
		word, _, _ := strings.Cut(v.Summary, ":")
		cvss = advisorySeverity[word]
	}
	impact := parseImpactLevel(v.DatabaseSpecific.Impact, vector, cvss)

	published, _ := time.Parse(time.RFC3339, v.Published)

	aliases := append(append([]string(nil), v.Aliases...), v.Upstream...)
	sort.Strings(aliases)

	return core.VulnIntel{
		ID:               v.ID,
		CVE:              cve,
		Aliases:          slices.Compact(aliases),
		KEV:              isKEV,
		EPSS:             db.epss[id],
		CVSS:             cvss,
		Local:            strings.Contains(vector, "/AV:L/") || strings.Contains(vector, "/AV:P/"),
		Impact:           impact,
		Package:          p.Name,
		Ecosystem:        p.Ecosystem,
		InstalledVersion: p.Version,
		FixedVersion:     fixedVer,
		DistroBackported: backported,
		Published:        published,
	}
}

// advisorySeverity maps the word at the start of an advisory of the Red Hat family to the lowest score of its
// class. AlmaLinux publishes no other severity.
var advisorySeverity = map[string]float64{"Critical": 9, "Important": 7, "Moderate": 4, "Low": 0.1}

// ratedByWord reports whether the summary of an advisory begins with its severity.
func ratedByWord(summary string) bool {
	word, _, _ := strings.Cut(summary, ":")
	return advisorySeverity[word] > 0
}

// vector returns the first CVSS vector of the record, in the terms of version 3: version 4 has other names for what
// an attack does to the program itself.
func (v osvVulnerability) vector() string {
	for _, s := range v.Severity {
		if vector := strings.ToUpper(strings.TrimSpace(s.Score)); strings.HasPrefix(s.Type, "CVSS") {
			return strings.NewReplacer("/AT:N", "", "/VC:", "/C:", "/VI:", "/I:", "/VA:", "/A:").Replace(vector)
		}
	}
	return ""
}

func parseImpactLevel(raw, vec string, cvss float64) core.ImpactLevel {
	switch core.ImpactLevel(strings.TrimSpace(raw)) {
	case core.ImpactRootOrEscape, core.ImpactDataExposure, core.ImpactServiceCompromise, core.ImpactLow:
		return core.ImpactLevel(strings.TrimSpace(raw))
	}
	switch {
	case strings.Contains(vec, "C:H/I:H/A:H") && (strings.Contains(vec, "PR:N") || strings.Contains(vec, "S:C")):
		return core.ImpactRootOrEscape
	case strings.Contains(vec, "C:H") && !strings.Contains(vec, "I:H"):
		return core.ImpactDataExposure
	case cvss >= 7.0 || strings.Contains(vec, "I:H") || strings.Contains(vec, "A:H"):
		return core.ImpactServiceCompromise
	default:
		return core.ImpactLow
	}
}

func estimateCVSSFromVector(u string) float64 {
	switch {
	case strings.Contains(u, "AV:N/AC:L/PR:N/UI:N") && strings.Contains(u, "C:H/I:H/A:H"):
		return 9.8
	case strings.Contains(u, "C:H/I:H/A:H"):
		return 8.1
	case strings.Contains(u, "AV:N/AC:L/PR:N/UI:N") && (strings.Contains(u, "C:H") || strings.Contains(u, "I:H") || strings.Contains(u, "A:H")):
		return 7.5
	case strings.Contains(u, "C:H") || strings.Contains(u, "I:H") || strings.Contains(u, "A:H"):
		return 6.5
	default:
		return 5.0
	}
}

// SyncOptions configures optional incremental HTTP synchronization of OSV, CISA KEV, and FIRST EPSS feeds.
type SyncOptions struct {
	HTTPClient *http.Client
	OSVURL     string
	KEVURL     string
	EPSSURL    string
}

type syncMetaFile struct {
	Entries map[string]syncFeedMeta `json:"entries"`
}

type syncFeedMeta struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	SyncedAt     string `json:"synced_at"`
	Source       string `json:"source,omitempty"`
	Count        int    `json:"count,omitempty"`
	// Systems are those whose hosts had their packages looked up, and whether the feed has advisories for them.
	Systems map[string]bool `json:"systems,omitempty"`
}

func readSyncMeta(path string) syncMetaFile {
	meta := syncMetaFile{Entries: make(map[string]syncFeedMeta)}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &meta)
		if meta.Entries == nil {
			meta.Entries = make(map[string]syncFeedMeta)
		}
	}
	return meta
}

// SyncHTTP performs optional incremental HTTP synchronization (using ETag / If-Modified-Since) into the IntelDB directory.
func (db *IntelDB) SyncHTTP(ctx context.Context, opts SyncOptions) error {
	if db == nil {
		return errors.New("nday: nil IntelDB")
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}

	outDir := db.SyncDir()
	metaPath := filepath.Join(outDir, "sync_meta.json")
	meta := readSyncMeta(metaPath)

	feeds := []struct {
		name     string
		url      string
		filename string
		validate func([]byte) error
	}{
		{
			name:     "osv",
			url:      strings.TrimSpace(opts.OSVURL),
			filename: "osv_sync.json",
			validate: func(b []byte) error { var x osvBundle; return json.Unmarshal(b, &x) },
		},
		{
			name:     "kev",
			url:      strings.TrimSpace(opts.KEVURL),
			filename: "kev_sync.json",
			validate: func(b []byte) error { var x kevCatalog; return json.Unmarshal(b, &x) },
		},
		{
			name:     "epss",
			url:      strings.TrimSpace(opts.EPSSURL),
			filename: "epss_sync.json",
			validate: func(b []byte) error { var x epssBundle; return json.Unmarshal(b, &x) },
		},
	}

	updated := false
	for _, f := range feeds {
		if f.url == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		if prev, ok := meta.Entries[f.name]; ok {
			if prev.ETag != "" {
				req.Header.Set("If-None-Match", prev.ETag)
			}
			if prev.LastModified != "" {
				req.Header.Set("If-Modified-Since", prev.LastModified)
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("nday: sync %s failed: %w", f.name, err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxIntelSyncBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode == http.StatusNotModified {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("nday: sync %s returned HTTP %d", f.name, resp.StatusCode)
		}
		if err := f.validate(body); err != nil {
			return fmt.Errorf("nday: invalid %s payload: %w", f.name, err)
		}
		if err := atomicWriteFile(filepath.Join(outDir, f.filename), body, 0o600); err != nil {
			return err
		}
		meta.Entries[f.name] = syncFeedMeta{
			ETag:         resp.Header.Get("ETag"),
			LastModified: resp.Header.Get("Last-Modified"),
			SyncedAt:     time.Now().UTC().Format(time.RFC3339),
		}
		updated = true
	}

	if updated {
		if metaBytes, err := json.MarshalIndent(meta, "", "  "); err == nil {
			_ = atomicWriteFile(metaPath, metaBytes, 0o600)
		}
		db.mu.Lock()
		defer db.mu.Unlock()
		return db.reloadFromDiskLocked()
	}
	return nil
}

func atomicWriteFile(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".intel-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
