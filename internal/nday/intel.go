package nday

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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
	kev     map[string]kevRecord
	epss    map[string]float64

	seedGeneratedAt string
	kevReleased     string
	failedFeeds     []core.SourceFailure
}

type osvBundle struct {
	SchemaVersion   string             `json:"schema_version"`
	GeneratedAt     string             `json:"generated_at"`
	Vulnerabilities []osvVulnerability `json:"vulnerabilities"`
}

type osvVulnerability struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	DatabaseSpecific osvDatabaseSpec `json:"database_specific"`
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
	for _, overlay := range db.overlayDirsLocked() {
		meta := readSyncMeta(filepath.Join(overlay, "sync_meta.json"))
		load := func(feed string, read func(path string, required bool) error) {
			if err := read(filepath.Join(overlay, feed+"_sync.json"), meta.Entries[feed].Count > 0); err != nil {
				failedFeeds = append(failedFeeds, core.NewSourceFailure(core.SourceKindIntel, feed, "", err))
			}
		}
		load("osv", func(path string, required bool) error {
			_, err := loadOSVFile(path, required, vulnByID, &vulnOrder)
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
	}

	vulns := make([]osvVulnerability, 0, len(vulnOrder))
	for _, id := range vulnOrder {
		if v := vulnByID[id]; v.Withdrawn == "" {
			vulns = append(vulns, v)
		}
	}

	db.vulns = vulns
	db.kev = kevMap
	db.epss = epssMap
	db.seedGeneratedAt = seedGenerated
	db.kevReleased = kevReleased
	db.failedFeeds = failedFeeds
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

// MatchPackage returns all active (unpatched) vulnerabilities affecting package name/source at installedVersion in ecosystem.
// Distro security backports (such as Debian 12 openssh-server 1:9.2p1-2+deb12u3 and nginx 1.22.1-9+deb12u1)
// are accurately recognized as patched and suppressed.
func (db *IntelDB) MatchPackage(ecosystem, name, source, installedVersion string) []core.VulnIntel {
	active, _ := db.InspectPackage(ecosystem, name, source, installedVersion)
	return active
}

// InspectPackage evaluates a package against the vulnerability DB and returns both:
//  1. active: vulnerabilities affecting installedVersion
//  2. backportSuppressed: vulnerabilities whose upstream base version appears older than upstream_fixed,
//     but which are already fixed in installedVersion via a distro security backport.
func (db *IntelDB) InspectPackage(ecosystem, name, source, installedVersion string) (active []core.VulnIntel, backportSuppressed []core.VulnIntel) {
	if db == nil || strings.TrimSpace(name) == "" || strings.TrimSpace(installedVersion) == "" {
		return nil, nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()

	pkgName := strings.TrimSpace(name)
	srcName := strings.TrimSpace(source)
	eco := strings.TrimSpace(ecosystem)
	instVer := strings.TrimSpace(installedVersion)

	seenActiveCVE := make(map[string]bool)
	seenSuppressedCVE := make(map[string]bool)

	for _, vuln := range db.vulns {
		matchedAff := selectMatchingAffected(vuln.Affected, eco, pkgName, srcName)
		if len(matchedAff) == 0 {
			continue
		}

		isVuln := false
		isBackportPatched := false
		var fixedVer string

		for _, aff := range matchedAff {
			vulnHit, fixedCandidate, patchedByDistro := evaluateAffectedVersion(aff, eco, instVer)
			if vulnHit {
				isVuln = true
				if fixedVer == "" && fixedCandidate != "" {
					fixedVer = fixedCandidate
				}
				break
			}
			if patchedByDistro {
				isBackportPatched = true
				if fixedVer == "" && fixedCandidate != "" {
					fixedVer = fixedCandidate
				}
			}
		}

		cveID := resolveCVE(vuln)
		dedupKey := cveID
		if dedupKey == "" {
			dedupKey = vuln.ID
		}

		if isVuln {
			if seenActiveCVE[dedupKey] {
				continue
			}
			seenActiveCVE[dedupKey] = true
			active = append(active, db.buildVulnIntel(vuln, cveID, pkgName, eco, instVer, fixedVer, false))
		} else if isBackportPatched {
			if seenSuppressedCVE[dedupKey] {
				continue
			}
			seenSuppressedCVE[dedupKey] = true
			backportSuppressed = append(backportSuppressed, db.buildVulnIntel(vuln, cveID, pkgName, eco, instVer, fixedVer, true))
		}
	}
	return active, backportSuppressed
}

// selectMatchingAffected prefers exact distro/ecosystem package advisories over generic upstream ranges,
// preventing generic upstream version checks from overriding distro security backports.
func selectMatchingAffected(affected []osvAffected, ecosystem, pkgName, srcName string) []osvAffected {
	// 1. Exact ecosystem + binary package name
	var exactPkg []osvAffected
	for _, a := range affected {
		if ecosystemsMatch(a.Package.Ecosystem, ecosystem) && packageNamesMatch(a.Package.Ecosystem, a.Package.Name, pkgName) {
			exactPkg = append(exactPkg, a)
		}
	}
	if len(exactPkg) > 0 {
		return exactPkg
	}

	// 2. Exact ecosystem + source package name (for Debian/Ubuntu/Alpine split binary packages like openssh-server -> openssh)
	if srcName != "" && !strings.EqualFold(srcName, pkgName) {
		var exactSrc []osvAffected
		for _, a := range affected {
			if ecosystemsMatch(a.Package.Ecosystem, ecosystem) && packageNamesMatch(a.Package.Ecosystem, a.Package.Name, srcName) {
				exactSrc = append(exactSrc, a)
			}
		}
		if len(exactSrc) > 0 {
			return exactSrc
		}
	}

	// 3. Fallback to "generic" ecosystem ONLY when no distro-specific advisory exists for this ecosystem.
	var genericMatches []osvAffected
	for _, a := range affected {
		if strings.EqualFold(strings.TrimSpace(a.Package.Ecosystem), "generic") && packageNamesMatch("generic", a.Package.Name, pkgName) {
			genericMatches = append(genericMatches, a)
		}
	}
	return genericMatches
}

func ecosystemsMatch(advEco, targetEco string) bool {
	a := strings.ToLower(strings.TrimSpace(advEco))
	t := strings.ToLower(strings.TrimSpace(targetEco))
	if a == "" || t == "" {
		return false
	}
	if a == t {
		return true
	}
	// Normalize Alpine:3.20 vs Alpine:v3.20
	if strings.HasPrefix(a, "alpine:") && strings.HasPrefix(t, "alpine:") {
		av := strings.TrimPrefix(strings.TrimPrefix(a, "alpine:"), "v")
		tv := strings.TrimPrefix(strings.TrimPrefix(t, "alpine:"), "v")
		return av == tv
	}
	return false
}

func packageNamesMatch(ecosystem, a, b string) bool {
	if strings.EqualFold(ecosystem, "PyPI") {
		na := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(a), "_", "-"))
		nb := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(b), "_", "-"))
		return na == nb
	}
	if strings.EqualFold(ecosystem, "Go") {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func evaluateAffectedVersion(aff osvAffected, targetEco, installedVer string) (vulnerable bool, fixedVersion string, backportPatched bool) {
	effEco := aff.Package.Ecosystem
	if effEco == "" || strings.EqualFold(effEco, "generic") {
		effEco = targetEco
	}

	for _, ver := range aff.Versions {
		if CompareEcosystemVersions(effEco, "ECOSYSTEM", installedVer, ver) == 0 {
			return true, "", false
		}
	}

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
				if inRange {
					if CompareEcosystemVersions(effEco, rng.Type, installedVer, ev.Fixed) >= 0 {
						inRange = false
						reachedFixed = true
					}
				}
			}
			if ev.LastAffected != "" && inRange {
				if CompareEcosystemVersions(effEco, rng.Type, installedVer, ev.LastAffected) > 0 {
					inRange = false
				}
			}
		}

		if inRange {
			return true, curFixed, false
		}
		if reachedFixed {
			if aff.EcosystemSpecific.DistroBackport || isDistroEcosystem(effEco) {
				backportPatched = true
				if fixedVersion == "" {
					fixedVersion = curFixed
				}
			}
		}
	}

	return false, fixedVersion, backportPatched
}

func isDistroEcosystem(eco string) bool {
	lower := strings.ToLower(strings.TrimSpace(eco))
	return strings.HasPrefix(lower, "debian") ||
		strings.HasPrefix(lower, "ubuntu") ||
		strings.HasPrefix(lower, "alpine") ||
		strings.HasPrefix(lower, "rocky") ||
		strings.HasPrefix(lower, "red hat") ||
		strings.HasPrefix(lower, "rhel")
}

func resolveCVE(v osvVulnerability) string {
	if strings.HasPrefix(strings.ToUpper(v.DatabaseSpecific.CVE), "CVE-") {
		return strings.ToUpper(strings.TrimSpace(v.DatabaseSpecific.CVE))
	}
	if strings.HasPrefix(strings.ToUpper(v.ID), "CVE-") {
		return strings.ToUpper(strings.TrimSpace(v.ID))
	}
	for _, al := range v.Aliases {
		up := strings.ToUpper(strings.TrimSpace(al))
		if strings.HasPrefix(up, "CVE-") {
			return up
		}
	}
	return ""
}

func (db *IntelDB) buildVulnIntel(v osvVulnerability, cveID, pkgName, eco, installedVer, fixedVer string, backported bool) core.VulnIntel {
	isKEV := false
	epssScore := 0.0
	if cveID != "" {
		_, isKEV = db.kev[cveID]
		epssScore = db.epss[cveID]
	}
	for _, al := range v.Aliases {
		up := strings.ToUpper(strings.TrimSpace(al))
		if !isKEV {
			if _, ok := db.kev[up]; ok {
				isKEV = true
			}
		}
		if epssScore == 0 {
			if s, ok := db.epss[up]; ok {
				epssScore = s
			}
		}
	}

	cvss := v.DatabaseSpecific.CVSSScore
	if cvss <= 0 && len(v.Severity) > 0 {
		cvss = estimateCVSSFromVector(v.Severity[0].Score)
	}
	impact := parseImpactLevel(v.DatabaseSpecific.Impact, v.Severity, cvss)

	aliases := append([]string(nil), v.Aliases...)
	sort.Strings(aliases)

	return core.VulnIntel{
		ID:               v.ID,
		CVE:              cveID,
		Aliases:          aliases,
		KEV:              isKEV,
		EPSS:             epssScore,
		CVSS:             cvss,
		Impact:           impact,
		Package:          pkgName,
		Ecosystem:        eco,
		InstalledVersion: installedVer,
		FixedVersion:     fixedVer,
		DistroBackported: backported,
	}
}

func parseImpactLevel(raw string, sev []struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}, cvss float64) core.ImpactLevel {
	switch core.ImpactLevel(strings.TrimSpace(raw)) {
	case core.ImpactRootOrEscape, core.ImpactDataExposure, core.ImpactServiceCompromise, core.ImpactLow:
		return core.ImpactLevel(strings.TrimSpace(raw))
	}
	vec := ""
	if len(sev) > 0 {
		vec = strings.ToUpper(sev[0].Score)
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

func estimateCVSSFromVector(vec string) float64 {
	u := strings.ToUpper(strings.TrimSpace(vec))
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
