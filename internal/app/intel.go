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
	// Exposed limits the sync to those programs of the inventory that strangers reach.
	Exposed bool
	OSVAPI  string
	KEVURL  string
	EPSSAPI string
	// FedoraAPI is where the updates of Fedora come from, for servers that run it.
	FedoraAPI string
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
	list := nday.Inventory
	if opts.Exposed {
		pkgs, list = nil, nday.Exposed
	}
	if opts.Inventory || opts.Exposed {
		inv, invErr := inventoryPackages(ctx, cfg, list)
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
		FedoraAPI:  opts.FedoraAPI,
		Packages:   pkgs,
		Part:       opts.Exposed,
		Unfixed:    cfg.Upkeep.ReportUnfixed,
		FirstFedora: func(release string) {
			_, _ = fmt.Fprintf(g.stdout(), "Fedora %s · fetching all its security updates, about 3 minutes the first time\n", release)
		},
		Now: g.nowUTC,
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

// inventoryPackages lists the packages of the servers and repositories in local state databases.
func inventoryPackages(ctx context.Context, cfg *core.Config, list func([]core.Fact) []nday.PackageRef) ([]nday.PackageRef, error) {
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
		pkgs, err := packagesFromStore(ctx, st, list)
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

func packagesFromStore(ctx context.Context, st *store.Store, list func([]core.Fact) []nday.PackageRef) ([]nday.PackageRef, error) {
	var facts []core.Fact
	for _, kind := range []string{
		collectors.FactHostMeta, collectors.FactHostPackage, collectors.FactRepoDependency,
		// How strangers reach them.
		collectors.FactHostSocket, collectors.FactHostTunnel, collectors.FactHostProxyRoute, collectors.FactContainerRuntime, collectors.FactExternalExposure,
	} {
		found, err := st.ListFacts(ctx, "", kind)
		if err != nil {
			return nil, err
		}
		facts = append(facts, found...)
	}
	return list(facts), nil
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
	if len(rep.Fedora) > 0 {
		feedLine("Fedora", fmt.Sprintf("release %s · %d security updates", strings.Join(rep.Fedora, ", "), rep.FedoraUpdates))
	}
	if len(rep.OSVUnknown) > 0 {
		_, _ = fmt.Fprintf(w, "         no advisories for %s\n", strings.Join(rep.OSVUnknown, ", "))
	}
	kev := fmt.Sprintf("%d entries", rep.KEVEntries)
	if rep.KEVNotModified {
		kev = "unchanged"
	} else if rep.KEVReleased != "" {
		kev += " · released " + shortDate(rep.KEVReleased)
	}
	feedLine("KEV", kev)
	if msg := rep.FeedErrors["cve"]; msg != "" || rep.KernelScores > 0 {
		feedLine("CVE", fmt.Sprintf("%d severities of holes", rep.KernelScores))
	}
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
	for _, name := range []string{"osv", "fedora", "kev", "epss"} {
		label := strings.ToUpper(name)
		if name == "fedora" {
			if _, ok := byName[name]; !ok && failed[name] == "" {
				continue // no server runs it
			}
			label = "Fedora"
		}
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
