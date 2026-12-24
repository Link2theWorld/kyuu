package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/tui"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// ErrInvalidTUIArgs indicates an invalid --tab, --theme, or --accent value.
var ErrInvalidTUIArgs = errors.New("tui: invalid arguments")

// TUIOptions configures `kyuu tui` interactive console and headless snapshot/JSON modes.
type TUIOptions struct {
	Tab             string
	Theme           string
	Accent          string
	RefreshInterval time.Duration
	ReadOnly        bool
	Snapshot        bool
	JSON            bool
	Width           int
	Height          int
	TarpitDBPath    string

	// Host optionally overrides the kyuu-enforce SSH channel in tests.
	Host containment.HostChannel
}

// BuildTUISnapshot loads KYUU's latest persisted facts, findings, Zero Trust 6-law posture,
// unified AssetGraph, traps/events, optional tarpit telemetry, and enforcement state into a tui.Snapshot.
func BuildTUISnapshot(ctx context.Context, g GlobalOptions, opts TUIOptions) (*tui.Snapshot, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()

	facts, err := st.ListFacts(ctx, "", "")
	if err != nil {
		return nil, fmt.Errorf("tui: list facts: %w", err)
	}
	cov, err := resultStore{st, cfg}.Coverage(ctx)
	if err != nil {
		return nil, fmt.Errorf("tui: audit coverage: %w", err)
	}
	findings, err := st.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return nil, fmt.Errorf("tui: list findings: %w", err)
	}
	trapsList, err := st.ListTraps(ctx, "", false)
	if err != nil {
		return nil, fmt.Errorf("tui: list traps: %w", err)
	}
	// Strip raw CallbackURL, raw TokenID, CredentialHint, and any sensitive Metadata before exposing traps in TUI Snapshot / JSON.
	safeTraps := make([]core.IssuedTrap, len(trapsList))
	for i, tr := range trapsList {
		if tr.DefangedURL == "" && tr.CallbackURL != "" {
			tr.DefangedURL = core.DefangURL(tr.CallbackURL)
		}
		tr.CallbackURL = ""
		tr.TokenID = ""
		tr.CredentialHint = ""
		tr.Metadata = sanitizeTUIMap(tr.Metadata)
		safeTraps[i] = tr
	}
	trapsList = safeTraps
	trapEvents, err := st.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
	if err != nil {
		return nil, fmt.Errorf("tui: list trap events: %w", err)
	}
	if len(trapEvents) > 200 {
		trapEvents = trapEvents[:200]
	}
	// Strip raw TokenID, CredentialUsed, and sensitive HTTP headers (Authorization/Cookie/API keys) from TrapEvents.
	safeTrapEvents := make([]core.TrapTriggerEvent, len(trapEvents))
	for i, ev := range trapEvents {
		ev.TokenID = ""
		ev.CredentialUsed = ""
		ev.Headers = sanitizeTUIMap(ev.Headers)
		ev.UserAgent = sanitizeTUIText(ev.UserAgent, 200)
		ev.RequestSummary = sanitizeTUIText(ev.RequestSummary, 240)
		ev.RoutePath = sanitizeTUIText(ev.RoutePath, 200)
		ev.SourceIP = sanitizeTUIText(ev.SourceIP, 64)
		safeTrapEvents[i] = ev
	}
	trapEvents = safeTrapEvents

	enfRecords, err := st.ListEnforcementRecords(ctx, core.EnforcementFilter{Limit: 100})
	if err != nil {
		return nil, fmt.Errorf("tui: list enforcement records: %w", err)
	}
	if enfRecords == nil {
		enfRecords = []core.EnforcementRecord{}
	}

	now := g.nowUTC()
	readFacts, readFindings := cov.Read(facts, findings)
	zt := ztv2.EvaluateAllLaws(ctx, core.NewEvalContext(readFacts, nil, now), readFindings)

	// Load enforcement posture using read-only runtime (never opens vault or mutates).
	enfSummary := deriveEnforcementSummary(ctx, g, cfg, opts.Host, enfRecords)

	anomalies := loadTUITarpitAnomalies(ctx, firstNonEmpty(opts.TarpitDBPath, cfg.AutoDefense.TarpitSnapshotPath), &cov)

	graph := topology.BuildAssetGraphFromInput(topology.GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       trapsList,
		TrapEvents:  trapEvents,
		Enforcement: enfRecords,
		Anomalies:   anomalies,
		Now:         now,
	})

	header := tuiHeaderLabel(g, cfg)

	adMode, _ := cfg.AutoDefense.EffectiveMode()
	adMinSev, _ := cfg.AutoDefense.EffectiveMinSeverity()
	adMinConf, _ := cfg.AutoDefense.EffectiveMinConfidence()
	adMaxHr, _, _ := cfg.AutoDefense.EffectiveLimits()
	adBackend, _ := cfg.AutoDefense.EffectiveWAFBackend()

	snap := &tui.Snapshot{
		GeneratedAt:        now,
		Header:             header,
		ConfigPath:         g.configFile(),
		HostsScanned:       core.HostsRead(readFacts),
		Audited:            cov.Audited,
		FailedSources:      cov.FailedSources,
		Unread:             cov.Unread,
		ZeroTrust:          zt,
		Findings:           findings,
		Graph:              graph,
		Traps:              trapsList,
		TrapEvents:         trapEvents,
		Anomalies:          anomalies,
		EnforcementStatus:  enfSummary,
		EnforcementRecords: enfRecords,
		AutoDefense: tui.AutoDefenseSummary{
			Enabled:                cfg.AutoDefense.Enabled,
			Mode:                   adMode,
			AllowWAFModify:         cfg.AutoDefense.AllowWAFModify,
			AllowFirewallHotDeploy: cfg.AutoDefense.AllowFirewallHotDeploy,
			WAFBackend:             adBackend,
			MinSeverity:            string(adMinSev),
			MinConfidence:          adMinConf,
			MaxWakesPerHour:        adMaxHr,
		},
	}
	return snap, nil
}

// RunTUI executes `kyuu tui` (interactive full-screen console, --snapshot single-frame render, or --json dump).
// A dump or a single frame that misses sources comes with a *PartialAuditError.
func RunTUI(ctx context.Context, g GlobalOptions, opts TUIOptions) (*tui.Snapshot, error) {
	initialTab, err := tui.ParseTab(opts.Tab)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTUIArgs, err)
	}

	var themeMode ui.ThemeMode
	switch strings.ToLower(strings.TrimSpace(opts.Theme)) {
	case "", "dark":
		themeMode = ui.ThemeDark
	case "light":
		themeMode = ui.ThemeLight
	default:
		return nil, fmt.Errorf("%w: invalid --theme %q (want dark or light)", ErrInvalidTUIArgs, opts.Theme)
	}

	accent := ui.AccentRose
	if rawAccent := strings.ToLower(strings.TrimSpace(opts.Accent)); rawAccent != "" {
		if !ui.IsAllowedAccent(rawAccent) {
			return nil, fmt.Errorf("%w: accent %q is prohibited (want rose, blue, purple, green, yellow, or monochrome)", ErrInvalidTUIArgs, opts.Accent)
		}
		accent = ui.AccentName(rawAccent)
	}

	if opts.JSON || g.JSON {
		snap, err := BuildTUISnapshot(ctx, g, opts)
		if err != nil {
			return nil, err
		}
		if err := writeIndentedJSON(g.stdout(), snap); err != nil {
			return snap, err
		}
		return snap, coverageError(snap.Audited, snap.FailedSources)
	}

	if g.NonInteractive && !opts.Snapshot {
		return nil, tui.ErrNotInteractiveTTY
	}

	colorMode := ui.ColorModeAuto
	if g.NoColor {
		colorMode = ui.ColorModePlain
	} else if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		colorMode = ui.ColorModePlain
	} else if opts.Snapshot {
		// Deterministic snapshot uses TrueColor unless --no-color or NO_COLOR was set.
		colorMode = ui.ColorModeTrueColor
	}

	provider := &appTUIProvider{g: g, opts: opts}
	var executor tui.ActionExecutor
	if !opts.ReadOnly {
		executor = &appTUIExecutor{g: g, opts: opts}
	}

	err = tui.Run(ctx, tui.RunConfig{
		Stdin:           g.stdin(),
		Stdout:          g.stdout(),
		Provider:        provider,
		Executor:        executor,
		InitialTab:      initialTab,
		ThemeMode:       themeMode,
		Accent:          accent,
		ColorMode:       colorMode,
		ReadOnly:        opts.ReadOnly,
		RefreshInterval: opts.RefreshInterval,
		Width:           opts.Width,
		Height:          opts.Height,
		SnapshotOnly:    opts.Snapshot,
	})
	if err != nil {
		return nil, err
	}
	snap := provider.latest()
	if opts.Snapshot {
		return snap, coverageError(snap.Audited, snap.FailedSources)
	}
	return snap, nil
}

type appTUIProvider struct {
	g    GlobalOptions
	opts TUIOptions
	mu   sync.Mutex
	last *tui.Snapshot
}

func (p *appTUIProvider) LoadSnapshot(ctx context.Context) (tui.Snapshot, error) {
	snap, err := BuildTUISnapshot(ctx, p.g, p.opts)
	if err != nil {
		return tui.Snapshot{}, err
	}
	p.mu.Lock()
	p.last = snap
	p.mu.Unlock()
	return *snap, nil
}

func (p *appTUIProvider) latest() *tui.Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		return nil
	}
	cp := *p.last
	return &cp
}

func sanitizeTUIText(raw string, maxLen int) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	sanitized := core.SanitizeEvidence(map[string]any{"v": raw})
	if v, ok := sanitized["v"].(string); ok {
		raw = v
	}
	return core.SanitizeUntrustedText(raw, maxLen)
}

func sanitizeTUIMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, v := range in {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || isSensitiveTUIKey(lk) {
			continue
		}
		ck := core.SanitizeUntrustedText(k, 64)
		cv := sanitizeTUIText(v, 200)
		if ck != "" && cv != "" {
			out[ck] = cv
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isSensitiveTUIKey(lowerKey string) bool {
	for _, needle := range []string{
		"authorization", "cookie", "set-cookie", "token", "secret",
		"password", "passwd", "api-key", "api_key", "apikey",
		"private_key", "private-key", "credential", "callback",
		"x-auth", "session",
	} {
		if strings.Contains(lowerKey, needle) {
			return true
		}
	}
	return false
}

type appTUIExecutor struct {
	g    GlobalOptions
	opts TUIOptions
}

func (e *appTUIExecutor) ExecuteAction(ctx context.Context, req tui.ActionRequest) (tui.ActionResult, error) {
	if e.opts.ReadOnly {
		return tui.ActionResult{}, errors.New("tui: read-only mode prohibits mutations")
	}
	// Silence stdout so CLI helpers never write raw text over the alternate-screen terminal.
	gSilent := e.g
	gSilent.Stdout = io.Discard
	gSilent.JSON = false
	actor := tuiActor()
	eOpts := EnforceOptions{Actor: actor, Host: e.opts.Host}

	switch req.Kind {
	case tui.ActionApprove:
		rec, err := RunEnforceApprove(ctx, gSilent, req.RecordID, eOpts)
		if err != nil {
			return tui.ActionResult{}, err
		}
		return tui.ActionResult{Message: fmt.Sprintf("Approved %s (%s)", shortID(rec.ID), rec.Status)}, nil

	case tui.ActionDeny:
		rec, err := RunEnforceDeny(ctx, gSilent, req.RecordID, eOpts)
		if err != nil {
			return tui.ActionResult{}, err
		}
		return tui.ActionResult{Message: fmt.Sprintf("Denied %s (%s)", shortID(rec.ID), rec.Status)}, nil

	case tui.ActionRollback:
		rec, err := RunEnforceRollback(ctx, gSilent, req.RecordID, eOpts)
		if err != nil {
			return tui.ActionResult{}, err
		}
		return tui.ActionResult{Message: fmt.Sprintf("Rolled back %s (%s)", shortID(rec.ID), rec.Status)}, nil

	case tui.ActionEnforceOff:
		rep, err := RunEnforceOff(ctx, gSilent, eOpts)
		if err != nil {
			return tui.ActionResult{}, err
		}
		if len(rep.Errors) > 0 {
			return tui.ActionResult{}, fmt.Errorf("enforcement off, not completed: %s", core.SanitizeUntrustedText(strings.Join(rep.Errors, "; "), 240))
		}
		return tui.ActionResult{
			Message: fmt.Sprintf("Enforcement off · %d rolled back · %d cancelled", len(rep.RolledBack), len(rep.Cancelled)),
		}, nil

	case tui.ActionEnforceOn:
		st, err := RunEnforceOn(ctx, gSilent, eOpts)
		if err != nil {
			return tui.ActionResult{}, err
		}
		return tui.ActionResult{Message: fmt.Sprintf("Enforcement resumed (mode=%s)", st.EffectiveMode)}, nil

	case tui.ActionMissionAudit:
		gAudit := gSilent
		gAudit.NoLLM = true
		rep, err := RunAudit(ctx, gAudit, AuditOptions{Quiet: true, NoNotify: true})
		if err != nil {
			return tui.ActionResult{}, err
		}
		return tui.ActionResult{
			Message: fmt.Sprintf("Audit complete · ZT %s · %d findings", rep.ZeroTrust.Summary(), len(rep.Findings)),
		}, nil

	case tui.ActionMissionWakeDryRun:
		gWake := gSilent
		gWake.NoLLM = true
		res, err := RunWake(ctx, gWake, WakeOptions{
			Mode:       core.AutoDefenseModeDryRun,
			Category:   string(anomaly.CategoryAutomatedScanner),
			Severity:   string(core.RiskHigh),
			Confidence: 80,
			SourceIP:   "198.51.100.1",
			Summary:    "TUI dry-run auto-defense verification",
			Quiet:      true,
		})
		if err != nil {
			return tui.ActionResult{}, err
		}
		status := "completed"
		if res != nil && res.Record != nil {
			status = string(res.Record.Status)
		}
		return tui.ActionResult{Message: fmt.Sprintf("Dry-run wake triage %s", status)}, nil

	default:
		return tui.ActionResult{}, fmt.Errorf("tui: unsupported action kind %q", req.Kind)
	}
}

func deriveEnforcementSummary(
	ctx context.Context,
	g GlobalOptions,
	cfg *core.Config,
	host containment.HostChannel,
	records []core.EnforcementRecord,
) tui.EnforcementSummary {
	out := tui.EnforcementSummary{
		ConfiguredMode: core.EnforcementModeAuto,
		EffectiveMode:  core.EnforcementModeObserve,
	}
	if mode, err := cfg.Enforcement.EffectiveMode(); err == nil {
		out.ConfiguredMode = mode
		out.EffectiveMode = mode
	}
	for _, r := range records {
		switch r.Status {
		case core.EnforcementActive, core.EnforcementApplying:
			out.ActiveCount++
		case core.EnforcementPending:
			out.PendingCount++
		}
	}
	rt, err := newEnforcementRuntime(g, cfg, enforcementOptions{Host: host, ReadOnly: true, NoNotify: true})
	if err != nil {
		return out
	}
	defer func() { _ = rt.Close() }()
	rep, err := rt.enforcer.Status(ctx)
	if err != nil {
		return out
	}
	out.ConfiguredMode = string(rep.ConfiguredMode)
	out.EffectiveMode = string(rep.EffectiveMode)
	out.Stopped = rep.Stopped
	out.ActiveCount = rep.Active
	out.PendingCount = rep.Pending
	var channels []string
	for _, tid := range rep.ChannelTargets {
		if strings.TrimSpace(tid) != "" {
			channels = append(channels, "ssh:"+tid)
		}
	}
	if rt.edge {
		channels = append(channels, "cloudflare_edge")
	}
	if rt.aiApps {
		channels = append(channels, "ai_apps")
	}
	if cfg.Enforcement.LocalWAF.Enabled {
		eng := strings.TrimSpace(cfg.Enforcement.LocalWAF.Engine)
		if eng == "" {
			eng = "local_waf"
		}
		channels = append(channels, "waf:"+eng)
	}
	sort.Strings(channels)
	out.Channels = channels
	return out
}

// loadTUITarpitAnomalies returns the anomalies of a tarpit snapshot and adds what it could not read to cov.
func loadTUITarpitAnomalies(ctx context.Context, dbPath string, cov *core.Coverage) []anomaly.AnomalyEvent {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil
	}
	recs, unread, err := readTarpitSnapshot(ctx, dbPath, 64)
	if err != nil {
		cov.FailedSources = append(cov.FailedSources, core.NewSourceFailure(core.SourceKindTarpit, dbPath, "", err))
	}
	cov.Unread = append(cov.Unread, unread...)
	var events []anomaly.AnomalyEvent
	for _, rec := range recs {
		if ev, ok := anomaly.FromTarpitObservation(rec, nil); ok {
			events = append(events, ev)
		}
	}
	// Newest first for TUI display.
	sort.Slice(events, func(i, j int) bool {
		return events[i].ObservedAt.After(events[j].ObservedAt)
	})
	return events
}

func tuiHeaderLabel(g GlobalOptions, cfg *core.Config) string {
	if cfg != nil && len(cfg.Targets) == 1 && strings.TrimSpace(cfg.Targets[0].ID) != "" {
		return cfg.Targets[0].ID
	}
	if cfg != nil && len(cfg.Targets) > 1 {
		return fmt.Sprintf("%d targets", len(cfg.Targets))
	}
	base := filepath.Base(g.configFile())
	if base != "" && base != "." {
		return base
	}
	return "KYUU Console"
}

func tuiActor() string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if u := strings.TrimSpace(os.Getenv(k)); u != "" {
			return "tui:" + core.SanitizeUntrustedText(u, 64)
		}
	}
	return "tui"
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
