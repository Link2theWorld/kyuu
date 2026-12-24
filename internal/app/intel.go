package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// IntelStaleAfter is the age after which reports flag vulnerability intelligence as stale.
const IntelStaleAfter = 7 * 24 * time.Hour

// IntelSyncOptions configures `kyuu intel sync`.
type IntelSyncOptions struct {
	// Inventory adds package names and versions from local scan results to the OSV query.
	// Off by default: it sends that inventory to the OSV API.
	Inventory bool
	OSVAPI    string
	KEVURL    string
	EPSSAPI   string
}

// StateIntelDir returns the writable directory for synced feeds: `.kyuu/intel`, shared by every target state
// directory below `.kyuu`, or `<state dir>/intel` when the database lives elsewhere.
func StateIntelDir(cfg *core.Config) string {
	dbPath := filepath.Join(".kyuu", "kyuu.db")
	if cfg != nil && strings.TrimSpace(cfg.Storage.DBPath) != "" {
		dbPath = strings.TrimSpace(cfg.Storage.DBPath)
	}
	stateDir := filepath.Dir(dbPath)
	for d := stateDir; ; {
		if filepath.Base(d) == ".kyuu" {
			return filepath.Join(d, "intel")
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return filepath.Join(stateDir, "intel")
}

// loadIntelDB loads the seed intelligence and layers synced feeds from StateIntelDir.
func loadIntelDB(cfg *core.Config) (*nday.IntelDB, func(), error) {
	intelDir, cleanup, err := ResolveIntelDir(cfg)
	if err != nil {
		return nil, func() {}, err
	}
	db, err := nday.LoadIntelDB(intelDir)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	if err := db.UseSyncDir(StateIntelDir(cfg)); err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return db, cleanup, nil
}

// intelUpdatedAt returns when the loaded intelligence was last refreshed (seed build or sync).
func intelUpdatedAt(cfg *core.Config) time.Time {
	intelDir, cleanup, err := ResolveIntelDir(cfg)
	if err != nil {
		return time.Time{}
	}
	defer cleanup()
	return nday.ReadFreshness(intelDir, StateIntelDir(cfg)).UpdatedAt()
}

// loadOptionalConfig loads kyuu.yaml when present and falls back to defaults, so intel commands work zero-config.
func loadOptionalConfig(g GlobalOptions) (*core.Config, error) {
	path := g.configFile()
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) && path == DefaultConfigPath {
			cfg := core.DefaultConfig()
			cfg.ApplyDefaults()
			if g.NoLLM {
				cfg.LLM.NoLLM = true
			}
			return &cfg, nil
		}
		return nil, err
	}
	return LoadEffectiveConfig(g)
}

// RunIntelSync refreshes OSV, CISA KEV, and FIRST EPSS intelligence into StateIntelDir. When a feed
// fails, it returns the report of the others with a *PartialAuditError.
func RunIntelSync(ctx context.Context, g GlobalOptions, opts IntelSyncOptions) (*nday.SyncReport, error) {
	cfg, err := loadOptionalConfig(g)
	if err != nil {
		return nil, err
	}
	db, cleanup, err := loadIntelDB(cfg)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	pkgs := append([]nday.PackageRef(nil), nday.AIInfraWatchlist...)
	if opts.Inventory {
		inv, invErr := inventoryPackages(ctx, cfg)
		if invErr != nil {
			return nil, invErr
		}
		pkgs = append(pkgs, inv...)
	}

	client := g.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	rep, err := db.SyncOfficial(ctx, nday.OfficialSyncOptions{
		HTTPClient: client,
		OSVAPI:     opts.OSVAPI,
		KEVURL:     opts.KEVURL,
		EPSSAPI:    opts.EPSSAPI,
		Packages:   pkgs,
		Now:        g.nowUTC,
	})
	if err != nil && rep.Dir == "" {
		return nil, err
	}
	renderIntelSync(g.stdout(), rep, opts.Inventory)
	if len(rep.FeedErrors) == 0 {
		return &rep, err
	}
	partial := &PartialAuditError{Task: "intel sync"}
	for _, feed := range slices.Sorted(maps.Keys(rep.FeedErrors)) {
		partial.Failed = append(partial.Failed, core.NewSourceFailure(core.SourceKindIntel, feed, "", errors.New(rep.FeedErrors[feed])))
	}
	return &rep, partial
}

// RunIntelStatus prints the age of the loaded vulnerability intelligence. When a synced feed could not
// be read, it returns the status with a *PartialAuditError.
func RunIntelStatus(ctx context.Context, g GlobalOptions) (*nday.Freshness, error) {
	_ = ctx
	cfg, err := loadOptionalConfig(g)
	if err != nil {
		return nil, err
	}
	db, cleanup, err := loadIntelDB(cfg)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	fr := db.Freshness()
	renderIntelStatus(g.stdout(), fr, g.nowUTC())
	if len(fr.FailedSources) > 0 {
		return &fr, &PartialAuditError{Task: "intel status", Failed: fr.FailedSources}
	}
	return &fr, nil
}

// inventoryPackages lists distinct packages from host.package and repo.dependency facts in local state databases.
func inventoryPackages(ctx context.Context, cfg *core.Config) ([]nday.PackageRef, error) {
	paths := stateDBPaths(cfg)
	if len(paths) == 0 {
		return nil, errors.New("app: no local scan results yet (run kyuu audit or kyuu defend first)")
	}
	var out []nday.PackageRef
	for _, p := range paths {
		st, err := store.Open(p)
		if err != nil {
			return nil, err
		}
		pkgs, err := packagesFromStore(ctx, st)
		_ = st.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, pkgs...)
	}
	return out, nil
}

func stateDBPaths(cfg *core.Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil || seen[abs] {
			return
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	if cfg != nil {
		add(cfg.Storage.DBPath)
	}
	root := filepath.Dir(StateIntelDir(cfg))
	for _, pattern := range []string{"kyuu.db", "*/kyuu.db", "*/*/kyuu.db"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		sort.Strings(matches)
		for _, m := range matches {
			add(m)
		}
	}
	return out
}

func packagesFromStore(ctx context.Context, st *store.Store) ([]nday.PackageRef, error) {
	metas, err := st.ListFacts(ctx, "", collectors.FactHostMeta)
	if err != nil {
		return nil, err
	}
	hostEco := map[string]string{}
	for _, m := range metas {
		if eco, _ := m.Data["ecosystem"].(string); strings.TrimSpace(eco) != "" {
			hostEco[m.TargetID] = strings.TrimSpace(eco)
		}
	}
	var out []nday.PackageRef
	pkgFacts, err := st.ListFacts(ctx, "", collectors.FactHostPackage)
	if err != nil {
		return nil, err
	}
	for _, f := range pkgFacts {
		eco, _ := f.Data["ecosystem"].(string)
		if strings.TrimSpace(eco) == "" {
			eco = hostEco[f.TargetID]
		}
		name, _ := f.Data["name"].(string)
		src, _ := f.Data["source"].(string)
		ver, _ := f.Data["version"].(string)
		if strings.TrimSpace(ver) == "" {
			continue
		}
		out = append(out, nday.PackageRef{Ecosystem: eco, Name: name, Version: ver})
		if s := strings.TrimSpace(src); s != "" && !strings.EqualFold(s, strings.TrimSpace(name)) {
			out = append(out, nday.PackageRef{Ecosystem: eco, Name: s, Version: ver})
		}
	}
	deps, err := st.ListFacts(ctx, "", collectors.FactRepoDependency)
	if err != nil {
		return nil, err
	}
	for _, f := range deps {
		eco, _ := f.Data["ecosystem"].(string)
		name, _ := f.Data["package"].(string)
		ver, _ := f.Data["version"].(string)
		if strings.TrimSpace(ver) == "" {
			continue
		}
		out = append(out, nday.PackageRef{Ecosystem: eco, Name: name, Version: ver})
	}
	return out, nil
}

func renderIntelSync(w io.Writer, rep nday.SyncReport, inventory bool) {
	scope := "AI infrastructure watchlist"
	if inventory {
		scope = "watchlist + local inventory"
	}
	_, _ = fmt.Fprintf(w, "Intel sync · %s\n", rep.Dir)
	feedLine := func(name, ok string) {
		if msg := rep.FeedErrors[strings.ToLower(name)]; msg != "" {
			_, _ = fmt.Fprintf(w, "  %-6s failed · %s\n", name, msg)
			return
		}
		_, _ = fmt.Fprintf(w, "  %-6s %s\n", name, ok)
	}
	osv := fmt.Sprintf("%d packages (%s) · %d advisories", rep.OSVPackages, scope, rep.OSVRecords)
	if rep.OSVWithdrawn > 0 {
		osv += fmt.Sprintf(" · %d withdrawn", rep.OSVWithdrawn)
	}
	feedLine("OSV", osv)
	kev := fmt.Sprintf("%d entries", rep.KEVEntries)
	if rep.KEVNotModified {
		kev = "unchanged"
	} else if rep.KEVReleased != "" {
		kev += " · released " + shortDate(rep.KEVReleased)
	}
	feedLine("KEV", kev)
	epss := fmt.Sprintf("%d scores", rep.EPSSScores)
	if rep.EPSSScoreDate != "" {
		epss += " · " + rep.EPSSScoreDate
	}
	feedLine("EPSS", epss)
	_, _ = fmt.Fprintf(w, "  Loaded %d advisories · %d KEV · %d EPSS\n", rep.TotalVulns, rep.TotalKEV, rep.TotalEPSSScores)
}

func renderIntelStatus(w io.Writer, fr nday.Freshness, now time.Time) {
	_, _ = fmt.Fprintf(w, "Intel · %s\n", fr.SyncDir)
	if !fr.SeedGeneratedAt.IsZero() {
		_, _ = fmt.Fprintf(w, "  %-6s %s (%s)\n", "Seed", fr.SeedGeneratedAt.Format("2006-01-02"), humanAge(now.Sub(fr.SeedGeneratedAt)))
	}
	byName := map[string]nday.FeedStatus{}
	for _, f := range fr.Feeds {
		byName[f.Name] = f
	}
	failed := map[string]string{}
	for _, f := range fr.FailedSources {
		failed[f.ID] = f.Error
	}
	for _, name := range []string{"osv", "kev", "epss"} {
		label := strings.ToUpper(name)
		if msg := failed[name]; msg != "" {
			_, _ = fmt.Fprintf(w, "  %-6s not read · %s · kyuu intel sync\n", label, msg)
			continue
		}
		f, ok := byName[name]
		if !ok {
			_, _ = fmt.Fprintf(w, "  %-6s never synced\n", label)
			continue
		}
		line := fmt.Sprintf("synced %s (%s)", f.SyncedAt.Format("2006-01-02 15:04 UTC"), humanAge(now.Sub(f.SyncedAt)))
		if name == "kev" && fr.KEVReleased != "" {
			line += " · released " + shortDate(fr.KEVReleased)
		}
		_, _ = fmt.Fprintf(w, "  %-6s %s\n", label, line)
	}
	_, _ = fmt.Fprintf(w, "  Loaded %d advisories · %d KEV · %d EPSS\n", fr.Vulns, fr.KEVEntries, fr.EPSSScores)
	if updated := fr.UpdatedAt(); !updated.IsZero() && now.Sub(updated) > IntelStaleAfter {
		_, _ = fmt.Fprintf(w, "  Stale  %s old · kyuu intel sync\n", humanAge(now.Sub(updated)))
	}
}

func humanAge(d time.Duration) string {
	switch {
	case d < 0:
		return "0 m"
	case d < time.Hour:
		return fmt.Sprintf("%d m", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	default:
		return fmt.Sprintf("%d d", int(d.Hours()/24))
	}
}

func shortDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}
