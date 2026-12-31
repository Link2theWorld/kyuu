package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ci"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/mcp"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// CIOptions configures `kyuu ci`.
type CIOptions struct {
	RepoRoot        string
	ExcludeCSV      string
	FailOn          string
	ExportSARIFPath string
	SBOMPath        string
}

// CIResult summarizes a `kyuu ci` execution (either pre-merge gate or CycloneDX 1.5 SBOM).
type CIResult struct {
	Gate *ci.GateResult
	SBOM *ci.CycloneDXBOM
}

// RunCI runs the deterministic pre-merge repository gate (or writes a CycloneDX 1.5 SBOM when SBOMPath is set).
// When the gate could not read a path or its vulnerability intelligence, it returns the result with a
// *PartialAuditError.
func RunCI(ctx context.Context, g GlobalOptions, opts CIOptions) (*CIResult, error) {
	repo := strings.TrimSpace(opts.RepoRoot)
	if repo == "" {
		repo = "."
	}

	if sbomPath := strings.TrimSpace(opts.SBOMPath); sbomPath != "" {
		sbomOpts := ci.SBOMOptions{
			GoModPath:   filepath.Join(repo, "go.mod"),
			ToolVersion: g.versionString(),
		}
		if sbomPath == "-" {
			bom, raw, err := ci.GenerateCycloneDXSBOM(sbomOpts)
			if err != nil {
				return nil, err
			}
			_, _ = g.stdout().Write(raw)
			return &CIResult{SBOM: bom}, nil
		}
		bom, err := ci.WriteCycloneDXSBOMFile(sbomPath, sbomOpts)
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(g.stdout(), " CycloneDX 1.5 SBOM written · %s · %d components\n", sbomPath, len(bom.Components))
		return &CIResult{SBOM: bom}, nil
	}

	threshold, err := parseCIFailOn(opts.FailOn)
	if err != nil {
		return nil, err
	}

	excludeRaw := opts.ExcludeCSV
	if strings.TrimSpace(excludeRaw) == "" && opts.ExcludeCSV == "" {
		excludeRaw = "demo,testdata"
	}
	var excludes []string
	for _, part := range strings.Split(excludeRaw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			excludes = append(excludes, trimmed)
		}
	}

	intelDB, cleanupIntel, err := loadIntelDB(nil)
	if err != nil {
		return nil, err
	}
	defer cleanupIntel()

	gateOpts := ci.DefaultGateOptions(repo)
	gateOpts.IntelDB = intelDB
	gateOpts.ExcludePrefixes = excludes
	gateOpts.SARIFOutputPath = strings.TrimSpace(opts.ExportSARIFPath)
	gateOpts.ToolVersion = g.versionString()
	gateOpts.Now = g.nowUTC()

	res, err := ci.EvaluateGate(ctx, gateOpts)
	if err != nil {
		return nil, err
	}

	// Apply explicit --fail-on threshold across ranked findings while keeping secrets and KEV findings blocking.
	var blocking []core.Finding
	for _, f := range res.Findings {
		if f.RuleID == ci.RuleCIPlaintextSecret || f.IsKEV() || meetsCIThreshold(f.Severity, threshold) {
			blocking = append(blocking, f)
		}
	}
	res.Block(blocking)

	mode := ui.ColorModeAuto
	if g.NoColor {
		mode = ui.ColorModePlain
	} else if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		mode = ui.ColorModePlain
	}
	ci.RenderTerminalReport(g.stdout(), res, mode)
	if sarifPath := strings.TrimSpace(opts.ExportSARIFPath); sarifPath != "" {
		_, _ = fmt.Fprintf(g.stdout(), " SARIF exported · %s\n", sarifPath)
	}
	if len(res.FailedSources) > 0 {
		return &CIResult{Gate: res}, &PartialAuditError{Task: "ci", Failed: res.FailedSources}
	}
	return &CIResult{Gate: res}, nil
}

func parseCIFailOn(raw string) (core.RiskLevel, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "HIGH":
		return core.RiskHigh, nil
	case "CRITICAL":
		return core.RiskCritical, nil
	case "MEDIUM":
		return core.RiskMedium, nil
	default:
		return "", fmt.Errorf("app: --fail-on %q must be CRITICAL, HIGH, or MEDIUM", raw)
	}
}

func meetsCIThreshold(sev, threshold core.RiskLevel) bool {
	rank := func(r core.RiskLevel) int {
		switch r {
		case core.RiskIntrusion, core.RiskCritical:
			return 3
		case core.RiskHigh:
			return 2
		case core.RiskMedium:
			return 1
		default:
			return 0
		}
	}
	return rank(sev) >= rank(threshold)
}

// MCPOptions configures `kyuu mcp`.
type MCPOptions struct {
	ListenAddr  string
	ReadyCh     chan<- string
	Stdio       bool
	StorageRoot string
}

// RunMCP starts KYUU's strictly read-only, placeholder-redacted MCP server over stdio
// (default) or a loopback-only HTTP POST /mcp listener.
func RunMCP(ctx context.Context, g GlobalOptions, opts MCPOptions) error {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && g.configFile() == DefaultConfigPath {
			def := core.DefaultConfig()
			if g.NoLLM {
				def.LLM.NoLLM = true
			}
			cfg = &def
		} else {
			return err
		}
	}

	if opts.Stdio && opts.ListenAddr != "" {
		return errors.New("app: --stdio conflicts with --listen")
	}
	if opts.StorageRoot != "" {
		if !filepath.IsAbs(opts.StorageRoot) {
			return errors.New("app: --storage-root must be absolute")
		}
		for _, path := range []*string{&cfg.Storage.DBPath, &cfg.Storage.VaultPath} {
			if !filepath.IsAbs(*path) {
				*path = filepath.Join(opts.StorageRoot, *path)
			}
		}
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return err
	}

	var llmClient llm.Client
	if cfg.LLM.Enabled() {
		llmClient, err = llm.NewClient(cfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return err
		}
	}
	askEngine := llm.NewAskEngine(llm.AskConfig{
		LLM:    cfg.LLM,
		Client: llmClient,
		Store:  st,
		ReadDB: resultStore{st, cfg},
		Vault:  vault,
	})

	var bearerToken string
	if ref := strings.TrimSpace(cfg.MCP.BearerTokenVaultRef); ref != "" {
		if vault == nil {
			return fmt.Errorf("app: vault required to resolve mcp.bearer_token_vault_ref %q", ref)
		}
		tok, err := vault.Get(ref)
		if err != nil {
			return fmt.Errorf("app: resolve mcp.bearer_token_vault_ref %q: %w", ref, err)
		}
		bearerToken = strings.TrimSpace(tok)
	}

	srv, err := mcp.NewServer(mcp.Config{
		ReadDB:            resultStore{st, cfg},
		MapSaver:          st,
		Vault:             vault,
		AskEngine:         askEngine,
		AutoDefensePolicy: &cfg.AutoDefense,
		EnforcementConfig: &cfg.Enforcement,
		ZeroTrustEval: func(evalCtx context.Context, facts []core.Fact, findings []core.Finding) core.ZeroTrustScore {
			return ztv2.EvaluateAllLaws(evalCtx, core.NewEvalContext(facts, cfg, g.nowUTC()), findings)
		},
		BearerToken: bearerToken,
		Clock:       g.Now,
	})
	if err != nil {
		return err
	}

	listenAddr := firstNonEmpty(opts.ListenAddr, cfg.MCP.ListenAddr)
	if opts.Stdio || listenAddr == "" {
		return srv.ServeStdio(ctx, g.stdin(), g.stdout())
	}

	if err := mcp.ValidateLocalListenAddr(listenAddr); err != nil {
		return err
	}
	if opts.ReadyCh != nil {
		host, port, splitErr := net.SplitHostPort(listenAddr)
		if splitErr == nil && port == "0" {
			probe, pErr := net.Listen("tcp", listenAddr)
			if pErr != nil {
				return pErr
			}
			listenAddr = net.JoinHostPort(host, strconv.Itoa(probe.Addr().(*net.TCPAddr).Port))
			_ = probe.Close()
		}
		select {
		case opts.ReadyCh <- listenAddr:
		default:
		}
	}
	return srv.ListenAndServeLocalHTTP(ctx, listenAddr)
}

// TarpitOptions configures `kyuu tarpit`.
type TarpitOptions struct {
	ListenAddr             string
	DBPath                 string
	DailyTokenBudget       int
	PerIPRPM               int
	AllowUnisolatedDevTest bool
	FakeConsole            TarpitFakeConsoleOptions
	Like                   string // file of kyuu tarpit learn
	ClientIPHeader         string
	LLMClient              llm.Client
	ReadyCh                chan<- string
}

// RunTarpit runs the standalone isolated honeypot engine enforcing `tarpit.VerifyIsolation` preflight,
// $0 deterministic template and 512-entry LRU cache responses first, a hard daily LLM token ceiling
// with automatic static-template fallback, and 90-day secret-hashed telemetry retention.
func RunTarpit(ctx context.Context, g GlobalOptions, opts TarpitOptions) error {
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = "0.0.0.0:8090"
	}

	dailyCap := opts.DailyTokenBudget
	if dailyCap <= 0 {
		if envCap := strings.TrimSpace(os.Getenv("KYUU_TARPIT_DAILY_TOKEN_CAP")); envCap != "" {
			if parsed, err := strconv.Atoi(envCap); err == nil && parsed > 0 {
				dailyCap = parsed
			}
		}
	}
	if dailyCap <= 0 {
		dailyCap = tarpit.DefaultDailyTokenCap
	}

	perIPRPM := opts.PerIPRPM
	if perIPRPM <= 0 {
		perIPRPM = 30
	}

	retentionDays := core.DefaultRetentionDays
	if envRet := strings.TrimSpace(os.Getenv("KYUU_TARPIT_RETENTION_DAYS")); envRet != "" {
		if parsed, err := strconv.Atoi(envRet); err == nil && parsed > 0 {
			retentionDays = parsed
		}
	}

	// Verify isolation preflight BEFORE opening SQLite or binding network sockets so unisolated
	// invocations on a control-plane or production host fail closed with zero side effects.
	isoOpts := tarpit.IsolationOptions{
		AllowUnisolatedDevTest: opts.AllowUnisolatedDevTest,
	}
	if _, err := tarpit.VerifyIsolation(isoOpts); err != nil {
		return err
	}

	// Optional detector settings: local crawler range files and distributed-replay thresholds.
	detectorCfg, err := tarpit.DetectorConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}

	fakeConsole, decoyHashes, err := resolveTarpitFakeConsole(g, opts.FakeConsole)
	if err != nil {
		return err
	}

	var look *tarpit.Look
	if file := firstNonEmpty(opts.Like, os.Getenv("KYUU_TARPIT_LIKE")); file != "" {
		if look, err = tarpit.LoadLook(file); err != nil {
			return err
		}
	}

	var sink tarpit.TelemetrySink
	var sqliteStore *tarpit.SQLiteTelemetryStore
	dbPath := firstNonEmpty(opts.DBPath, os.Getenv("KYUU_TARPIT_DB_PATH"))
	if dbPath != "" {
		var err error
		sqliteStore, err = tarpit.OpenSQLiteTelemetryStore(dbPath)
		if err != nil {
			return err
		}
		defer sqliteStore.Close()
		sink = sqliteStore
	}
	seed, seedNote, err := resolveTarpitSeed(dbPath, fakeConsole.Enabled)
	if err != nil {
		return err
	}

	llmClient := opts.LLMClient
	noLLM := g.NoLLM || strings.TrimSpace(os.Getenv("KYUU_TARPIT_NO_LLM")) == "1"
	if llmClient == nil && !noLLM {
		envProvider := strings.TrimSpace(os.Getenv("KYUU_TARPIT_LLM_PROVIDER"))
		envURL := strings.TrimSpace(os.Getenv("KYUU_TARPIT_LLM_URL"))
		if llm.CLIExecutable(envProvider) != "" {
			return errors.New("app: the isolated tarpit does not run local coding CLIs")
		}
		if envProvider == "" && envURL != "" {
			envProvider = "ollama"
		}
		if envProvider != "" && envProvider != "none" {
			c, err := llm.NewClient(core.LLMConfig{
				Provider: envProvider,
				BaseURL:  envURL,
				Model:    strings.TrimSpace(os.Getenv("KYUU_TARPIT_LLM_MODEL")),
			}, nil, g.HTTPClient)
			if err != nil {
				return err
			}
			llmClient = c
		}
	}

	var minJitter, maxJitter time.Duration
	if opts.AllowUnisolatedDevTest {
		minJitter, maxJitter = 0, 0
	}

	engine, err := tarpit.NewEngine(tarpit.EngineConfig{
		Isolation:        isoOpts,
		EnableDynamicLLM: !noLLM && llmClient != nil,
		LLMClient:        llmClient,
		DailyTokenCap:    dailyCap,
		PerIPMaxLLMCalls: perIPRPM,
		PerIPRateWindow:  time.Minute,
		RetentionDays:    retentionDays,
		MinJitterDelay:   minJitter,
		MaxJitterDelay:   maxJitter,
		Seed:             seed,
		FakeConsole:      fakeConsole,
		Look:             look,
		ClientIPHeader:   firstNonEmpty(opts.ClientIPHeader, strings.TrimSpace(os.Getenv("KYUU_TARPIT_CLIENT_IP_HEADER"))),

		DecoyCredentialSHA256: decoyHashes,

		TelemetrySink:    sink,
		Detector:         detectorCfg,
		Clock:            g.Now,
	})
	if err != nil {
		return err
	}
	_, _ = engine.PruneExpiredTelemetry(ctx, g.nowUTC())

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("app: tarpit listen on %s: %w", listenAddr, err)
	}
	bound := ln.Addr().String()
	if opts.ReadyCh != nil {
		select {
		case opts.ReadyCh <- bound:
		default:
		}
	}
	_, _ = fmt.Fprintf(g.stdout(), " KYUU tarpit · listening on %s · daily token cap %d · retention %d d\n",
		bound, dailyCap, retentionDays)
	printTarpitDeployment(g.stdout(), engine, seedNote, fakeConsole)
	if look != nil {
		_, _ = fmt.Fprintf(g.stdout(), " KYUU tarpit · answers like the site · %s\n", look.Summary())
	}

	httpSrv := &http.Server{
		Handler:           engine,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if sErr := httpSrv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
		close(errCh)
	}()

	pruneTicker := time.NewTicker(24 * time.Hour)
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
			return nil
		case sErr := <-errCh:
			return sErr
		case <-pruneTicker.C:
			_, _ = engine.PruneExpiredTelemetry(ctx, g.nowUTC())
		}
	}
}
