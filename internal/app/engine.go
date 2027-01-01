package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/nday"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// AuditOptions configures `kyuu audit` execution.
type AuditOptions struct {
	OnlyNew             bool
	Notify              bool
	NoNotify            bool
	NotSent             func(error) // hears of the channels that did not take the notification; without it the audit returns that
	ExportJSONLPath     string
	ExportSARIFPath     string
	ExportHTMLPath      string
	CreateGitHubIssueID string
	GitHubRepo          string
	Quiet               bool
	Unexplained         bool // the AI is not asked: a later audit does that, or serve itself
	CountTold           bool // with OnlyNew: what a message only counts is no news for the next one, unless it is urgent

	// v0.2 / v0.3 optional actions.
	SyncLinear          bool
	CreateGitLabIssueID string
	GitLabProject       string
	CreateJiraIssueID   string
	JiraProject         string
	MitigationDraftID   string

	// Agent-first machine output and gating options.
	JSON        bool
	StreamJSONL bool
	FailOn      string
}

// maxNamed is how many findings of a regular audit one message names. More would not fit into the smallest channel.
const maxNamed = 12

// ShowOptions configures `kyuu show <id>`.
type ShowOptions struct {
	FindingID string
	ExpandAI  bool
	JSON      bool
	Accept    bool
	Allowlist bool
	Expires   string
}

// AskOptions configures `kyuu ask "<query>"`.
type AskOptions struct {
	Query    string
	Limit    int
	JSON     bool
	Provider string
	Model    string
}

// LoadEffectiveConfig loads kyuu.yaml and applies global CLI overrides (such as --no-llm).
func LoadEffectiveConfig(g GlobalOptions) (*core.Config, error) {
	cfg, err := core.LoadConfig(g.configFile())
	if err != nil {
		return nil, err
	}
	if g.NoLLM {
		cfg.LLM.NoLLM = true
	}
	return cfg, nil
}

// BuildRegistry registers all built-in KYUU v0.1 collectors, rules, remediation templates,
// trap plugins, and configured notifiers into a thread-safe core.Registry.
func BuildRegistry(cfg *core.Config, vault *security.Vault, httpClient *http.Client, extra func(*core.Registry) error) (*core.Registry, func(), error) {
	return buildRegistryWithClock(cfg, vault, httpClient, extra, nil)
}

// buildRegistryWithClock is BuildRegistry with an injectable clock for time-windowed v0.2 collectors.
func buildRegistryWithClock(cfg *core.Config, vault *security.Vault, httpClient *http.Client, extra func(*core.Registry) error, now func() time.Time) (*core.Registry, func(), error) {
	if cfg == nil {
		return nil, func() {}, errors.New("app: nil config")
	}
	intelDB, cleanupIntel, err := loadIntelDB(cfg)
	if err != nil {
		return nil, func() {}, err
	}
	reg, err := newRegistry(cfg, intelDB, vault, httpClient, extra, now)
	if err != nil {
		cleanupIntel()
		return nil, func() {}, err
	}
	return reg, cleanupIntel, nil
}

// newRegistry registers the plugins of BuildRegistry. Its rules match packages against intelDB.
func newRegistry(cfg *core.Config, intelDB *nday.IntelDB, vault *security.Vault, httpClient *http.Client, extra func(*core.Registry) error, now func() time.Time) (*core.Registry, error) {
	reg := core.NewRegistry()
	if err := collectors.RegisterAll(reg,
		collectors.WithConfig(cfg),
		collectors.WithVault(vault),
		collectors.WithHTTPClient(httpClient),
	); err != nil {
		return nil, err
	}
	if err := nday.RegisterAll(reg, intelDB); err != nil {
		return nil, err
	}

	var transport http.RoundTripper
	if httpClient != nil {
		transport = httpClient.Transport
	}
	if err := identity.RegisterAll(reg, cfg.Trust, transport); err != nil {
		return nil, err
	}
	if httpClient == nil && len(cfg.Targets) > 0 && len(cfg.Trust.TrustedSSHKeyFingerprints) > 0 {
		allFixtures := true
		for _, t := range cfg.Targets {
			if t.Type != core.TargetTypeFixture {
				allFixtures = false
				break
			}
		}
		if allFixtures {
			if col, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
				if ghc, ok := col.(*identity.GitHubKeysCollector); ok {
					ghc.Offline = true
				}
			}
		}
	}
	if err := secrets.RegisterAll(reg); err != nil {
		return nil, err
	}
	if err := zerotrust.RegisterAll(reg); err != nil {
		return nil, err
	}
	if err := remediation.RegisterAll(reg); err != nil {
		return nil, err
	}
	if err := traps.RegisterAll(reg); err != nil {
		return nil, err
	}
	if err := registerV3Rules(reg, cfg, httpClient); err != nil {
		return nil, err
	}
	if err := registerV3HostCollectors(reg, cfg, now); err != nil {
		return nil, err
	}
	if err := reg.RegisterCollector(core.CollectorFunc{PluginID: "mintyx.pairings", Fn: mintyxPairings}); err != nil {
		return nil, err
	}
	if err := notifiers.RegisterConfigured(reg, cfg.Notifiers, vault, httpClient); err != nil {
		return nil, err
	}
	if extra != nil {
		if err := extra(reg); err != nil {
			return nil, err
		}
	}

	return reg, nil
}

// RunAudit executes the full deterministic KYUU audit pipeline using the configuration at g.ConfigPath.
func RunAudit(ctx context.Context, g GlobalOptions, opts AuditOptions) (*core.AuditReport, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	return RunAuditWithConfig(ctx, g, cfg, opts)
}

// RunAuditWithConfig executes the full deterministic KYUU audit pipeline against an in-memory *core.Config.
// When some sources fail and the others are stored, it returns the report with a *PartialAuditError. A
// notification that cannot be sent also leaves the results stored: its error comes with the report too, or to opts.NotSent.
func RunAuditWithConfig(ctx context.Context, g GlobalOptions, cfg *core.Config, opts AuditOptions) (*core.AuditReport, error) {
	if cfg == nil {
		return nil, errors.New("app: nil config")
	}
	effCfg := *cfg
	effCfg.ApplyDefaults()
	if g.NoLLM {
		effCfg.LLM.NoLLM = true
	}
	if err := effCfg.Validate(); err != nil {
		return nil, err
	}
	if err := validateAuditV3Options(&effCfg, opts); err != nil {
		return nil, err
	}
	if _, err := ParseFailOnLevel(opts.FailOn); err != nil {
		return nil, err
	}

	var stream *JSONLStream
	if !opts.Quiet && (opts.StreamJSONL || g.StreamJSONL) {
		stream = NewJSONLStream(g.stdout(), "audit", g.nowUTC)
		_ = stream.Emit("start", "init", "Starting KYUU audit", map[string]any{
			"targets_configured": len(effCfg.Targets),
			"no_llm":             effCfg.LLM.NoLLM,
		})
	}

	vault, err := OpenVaultIfNeeded(g, &effCfg, false)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(effCfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	ledger, err := security.OpenLedger(effCfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}

	intelDB, cleanupIntel, err := loadIntelDB(&effCfg)
	if err != nil {
		return nil, err
	}
	defer cleanupIntel()
	reg, err := newRegistry(&effCfg, intelDB, vault, g.HTTPClient, g.ExtraPlugins, g.nowUTC)
	if err != nil {
		return nil, err
	}

	sources, err := buildV3Sources(&effCfg, vault, g.HTTPClient, g.nowUTC)
	if err != nil {
		return nil, err
	}

	scanNow := g.nowUTC()

	// 1. Collect facts across all configured targets, trusted GitHub keys, static secret scanner, and custom plugins,
	// then the configured v0.2 / v0.3 global sources (cloud, Git org, IdP, K3s, Cloudflare, offline snapshots) and
	// AD domains. A failing source is recorded and skipped; the round continues with the others.
	_ = stream.Emit("phase", "collect_facts", "Collecting target and global facts", nil)
	round := newAuditRound()
	round.failFeeds(intelDB.FailedFeeds())
	allFacts, targetIDs, err := collectFacts(ctx, g, vault, reg, &effCfg, round)
	if err != nil {
		return nil, err
	}
	honeypots := startHoneypots(ctx, effCfg.Targets, allFacts, round, newDecoyReader(g, vault))
	globalFacts, err := sources.collectRound(ctx, round)
	if err != nil {
		return nil, err
	}
	allFacts = append(allFacts, globalFacts...)
	adFacts, err := collectADFactsRound(ctx, &effCfg, vault, g.nowUTC, round)
	if err != nil {
		return nil, err
	}
	allFacts = append(allFacts, adFacts...)
	if effCfg.Cloudflare.Enabled && effCfg.Cloudflare.SecurityEvents.Enabled {
		correlations, err := correlateCloudflareEvents(ctx, st, effCfg.Cloudflare.SecurityEvents, round, globalFacts)
		if err != nil {
			return nil, err
		}
		allFacts = append(allFacts, correlations...)
	}
	if allFacts, err = retainSignInDetections(ctx, st, sources, allFacts, scanNow); err != nil {
		return nil, err
	}
	if allFacts, err = trackAppNetworks(ctx, st, sources, allFacts, scanNow); err != nil {
		return nil, err
	}
	allFacts = append(allFacts, intelDB.NotCompared(allFacts, scanNow)...)
	round.finish(allFacts)

	// 2. Accumulate user login history.
	loginHistoryDays, err := accumulateLoginHistory(ctx, st, allFacts, scanNow)
	if err != nil {
		return nil, err
	}

	// 3. Evaluate all deterministic Rule plugins.
	_ = stream.Emit("phase", "evaluate_rules", "Evaluating deterministic security rules", map[string]any{
		"facts_collected": len(allFacts),
		"targets_scanned": len(targetIDs),
	})
	evalCtx := core.NewEvalContext(allFacts, &effCfg, scanNow)
	for k, v := range loginHistoryDays {
		evalCtx.LoginHistoryDays[k] = v
	}

	var rawFindings []core.Finding
	for _, rule := range reg.Rules() {
		evaluated, err := rule.Evaluate(ctx, evalCtx)
		if err != nil {
			return nil, fmt.Errorf("app: evaluate rule %s: %w", rule.ID(), err)
		}
		rawFindings = append(rawFindings, evaluated...)
	}
	rawFindings = round.dropUncertain(rawFindings)

	// 4. Attach deterministic remediation plans and baseline template prose, then rank deterministically.
	for i := range rawFindings {
		rawFindings[i].SetEvidence(rawFindings[i].Evidence)
		rawFindings[i].EnsureFingerprint("")
	}
	ways, err := st.LoginWatches(ctx)
	if err != nil {
		return nil, err
	}
	owners := map[string]string{}
	for id, w := range ways {
		owners[id] = w.Login
	}
	rawFindings = remediation.AttachFor(owners, reg, rawFindings, allFacts)
	ranked := core.RankFindings(rawFindings)

	// 5. Optional LLM prose (strictly after deterministic ranking; never alters order/severity/commands). What an AI said about
	// the same facts before is part of the results. New questions wait until these are stored and sent.
	var explainer *llm.Explainer
	if effCfg.LLM.Enabled() {
		llmClient, err := llm.NewClient(effCfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return nil, err
		}
		explainer = llm.NewExplainer(llm.ExplainerConfig{
			LLM:      effCfg.LLM,
			Client:   llmClient,
			Store:    st,
			Vault:    vault,
			Registry: reg,
		})
	}
	for i := range ranked {
		if explainer == nil {
			ranked[i].AIExplanation = ""
			continue
		}
		ranked[i], _ = explainer.Recall(ctx, ranked[i])
	}

	// 6. Persist the results of the round together, the facts last: facts without the findings of their round
	// would pass for hosts without problems. A reader that loads the facts first finds the rest of the round.
	// Findings that this round could not look for keep their status (see auditRound.keepUnseen).
	if err := round.compare(ctx, st, allFacts, scanNow); err != nil {
		return nil, err
	}
	reconciled, err := st.UpsertRunFindings(ctx, ranked, store.Run{
		Kind: store.RunAudit, Version: g.versionString(), Time: scanNow, Keep: round.keepUnseen, Recalled: explainer != nil,
		Dropped: func(f core.Finding) bool { return nday.Dropped(f, &effCfg, scanNow) },
	})
	if err != nil {
		return nil, err
	}
	if err := expireLive(ctx, st, scanNow); err != nil {
		return nil, err
	}
	if err := st.ReplaceFailedSources(ctx, round.failures(), round.read(allFacts)); err != nil {
		return nil, err
	}
	if !round.failedKinds[core.SourceKindOffline] { // a missing snapshot can describe any host
		if err := st.SetUncovered(ctx, round.uncovered()); err != nil {
			return nil, err
		}
	}
	if err := honeypots().store(ctx, st); err != nil {
		return nil, err
	}
	// The events of Cloudflare have served their purpose. The store counts them by the hour, see cloudflare_edge_hours.
	kept := slices.DeleteFunc(slices.Clone(allFacts), func(f core.Fact) bool { return f.Kind == cloudflare.FactSecurityEvent })
	if _, err := st.ReplaceTargetsFacts(ctx, replacedFactTargets(round, allFacts), kept); err != nil {
		return nil, err
	}
	if !effCfg.LLM.Enabled() {
		for i := range reconciled {
			reconciled[i].AIExplanation = ""
		}
	}

	llmUsed := false
	var report *core.AuditReport
	explain := sync.OnceFunc(func() {
		if explainer == nil || opts.Unexplained {
			return
		}
		said := make(map[string]core.Finding)
		llmUsed = explainer.Explain(ctx, reconciled, scanNow, func(f core.Finding) {
			said[f.Fingerprint] = f
			_ = st.SetExplanation(ctx, f) // the next audit asks again
		})
		lists := [][]core.Finding{reconciled}
		if report != nil {
			lists = append(lists, report.PushFindings)
			report.LLMUsed = llmUsed
		}
		for _, list := range lists {
			for i := range list {
				if f, ok := said[list[i].Fingerprint]; ok {
					list[i].AIExplanation, list[i].Remediation = f.AIExplanation, f.Remediation
				}
			}
		}
	})

	// 7. Optional GitHub Issue creation (--create-github-issue <id> --github-repo <owner/repo>).
	var createdIssue *exporters.CreatedIssue
	if issueTargetID := strings.TrimSpace(opts.CreateGitHubIssueID); issueTargetID != "" {
		if strings.TrimSpace(opts.GitHubRepo) == "" {
			return nil, errors.New("app: --github-repo <owner/repo> is required with --create-github-issue")
		}
		explain() // for the issue
		targetFinding, err := st.GetFinding(ctx, issueTargetID)
		if err != nil {
			return nil, fmt.Errorf("app: lookup finding %q for GitHub issue: %w", issueTargetID, err)
		}
		ghClient, err := exporters.NewGitHubIssuesClientFromSlug(
			opts.GitHubRepo,
			"github_token",
			envFallbackSecretGetter{vault: vault},
			g.HTTPClient,
		)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(g.GitHubAPIBaseURL) != "" {
			ghClient.BaseURL = strings.TrimSpace(g.GitHubAPIBaseURL)
		}
		createdIssue, err = ghClient.CreateFindingIssue(ctx, *targetFinding)
		if err != nil {
			return nil, err
		}
		if _, err := ledger.Append("finding.ticketed", "operator", targetFinding.ShortID(), map[string]string{
			"fingerprint": targetFinding.Fingerprint,
			"repo":        strings.TrimSpace(opts.GitHubRepo),
			"ticket_url":  createdIssue.HTMLURL,
		}); err != nil {
			return nil, err
		}
		if err := st.MarkFindingTicketed(ctx, targetFinding.Fingerprint, createdIssue.HTMLURL); err != nil {
			return nil, err
		}
		for i := range reconciled {
			if reconciled[i].Fingerprint == targetFinding.Fingerprint {
				reconciled[i].Status = core.StatusTicketed
				reconciled[i].TicketURL = createdIssue.HTMLURL
			}
		}
	}

	// 8. Evaluate Zero Trust score, active intrusions, Top-5 push selection, and trap recommendations.
	_ = stream.Emit("phase", "zero_trust", "Evaluating 6-law Zero Trust score and ranking findings", map[string]any{
		"findings_total": len(reconciled),
	})
	ztScore := ztv2.EvaluateAllLaws(ctx, evalCtx, reconciled)
	activeIntrusions, _ := loadStoredActiveIntrusions(ctx, st)

	pushPool := reconciled
	if opts.OnlyNew {
		filtered := make([]core.Finding, 0, len(reconciled))
		for _, f := range reconciled {
			if f.Status == core.StatusNew || f.Status == core.StatusRegressed {
				filtered = append(filtered, f)
			}
		}
		pushPool = filtered
	}
	pushFindings := core.SelectTopPushFindings(pushPool)
	if !opts.NoNotify {
		pushFindings = withWanted(pushFindings, pushPool, reg.Notifiers())
	}
	if opts.OnlyNew && opts.CountTold && len(pushFindings) > maxNamed {
		pushFindings = pushFindings[:maxNamed] // the next message goes on
	}
	remaining := max(countActionableFindings(pushPool)-len(pushFindings), 0)
	var rest []core.Finding
	if opts.OnlyNew && opts.CountTold {
		rest = slices.DeleteFunc(slices.Clone(pushPool), func(f core.Finding) bool {
			return !actionable(f) || slices.ContainsFunc(pushFindings, func(p core.Finding) bool { return p.Fingerprint == f.Fingerprint })
		})
	}

	trapCandidates := traps.RecommendTraps(reconciled, allFacts)

	// The report covers the targets collected this round; failed ones are listed in FailedSources.
	reportID := "audit_" + core.ComputeFingerprint("audit.report", strings.Join(targetIDs, ","), scanNow.Format(time.RFC3339Nano))[:16]
	report = &core.AuditReport{
		ID:               reportID,
		GeneratedAt:      scanNow,
		TargetsScanned:   len(targetIDs),
		TargetIDs:        targetIDs,
		ZeroTrust:        ztScore,
		Findings:         reconciled,
		PushFindings:     pushFindings,
		RemainingCount:   remaining,
		ActiveIntrusions: activeIntrusions,
		TrapCandidates:   trapCandidates,
		LLMUsed:          llmUsed,
		IntelUpdatedAt:   intelUpdatedAt(&effCfg),
		FailedSources:    round.failures(),
		Unread:           core.UnreadParts(allFacts),
	}

	// 9. Dispatch notifications across enabled channels unless --no-notify is set.
	registeredNotifiers := reg.Notifiers()
	shouldNotify := !opts.NoNotify && len(registeredNotifiers) > 0
	var notSent error
	// An intrusion is no news here: traps.Receiver sends the alert about it, and keeps it until somebody has it.
	if shouldNotify && opts.OnlyNew && !opts.Notify && len(pushFindings) == 0 {
		shouldNotify, err = st.FailedSourcesToNotify(ctx)
		if err != nil {
			return report, err
		}
	}
	if shouldNotify {
		disp := &notifiers.Dispatcher{
			MinimalDetail: effCfg.Notifiers.MinimalDetail,
			Notifiers:     registeredNotifiers,
		}
		news := *report
		chosen := core.Coverage{FailedSources: report.FailedSources, Unread: report.Unread}.Chosen(effCfg.Upkeep)
		news.FailedSources, news.Unread = chosen.FailedSources, chosen.Unread
		if opts.OnlyNew && !opts.Notify {
			news.ActiveIntrusions = nil
		}
		var sent []core.NotificationEvent
		sent, notSent = disp.Deliver(ctx, core.NotificationEvent{
			Kind:          core.NotifyAuditSummary,
			MinimalDetail: effCfg.Notifiers.MinimalDetail,
			Report:        &news,
			Rest:          rest,
		})
		if notSent != nil && opts.NotSent != nil {
			opts.NotSent(notSent)
			notSent = nil
		}
		after := context.WithoutCancel(ctx) // KYUU can end while a channel answers. Its next start must not say the same.
		if len(sent) > 0 {
			if err := st.MarkFailedSourcesNotified(after); err != nil {
				return report, err
			}
		}
		// What one channel took is no news any more. The rest stays new for the next audit.
		notifiedFPs := make(map[string]bool, len(report.PushFindings))
		for _, ev := range sent {
			for _, f := range ev.Report.PushFindings {
				notifiedFPs[f.Fingerprint] = true
			}
			for _, f := range ev.Rest {
				if !f.Severity.Urgent() && !f.IsPublicKEV() { // a number does not say that
					notifiedFPs[f.Fingerprint] = true
				}
			}
		}
		for fp := range notifiedFPs { // the owner can have dealt with one of them meanwhile
			if err := st.MarkFindingNotified(after, fp); err != nil && !errors.Is(err, store.ErrInvalidLifecycleTransition) {
				return report, err
			}
		}
		for i := range report.PushFindings {
			if notifiedFPs[report.PushFindings[i].Fingerprint] && report.PushFindings[i].Status != core.StatusTicketed {
				report.PushFindings[i].Status = core.StatusNotified
			}
		}
		for i := range report.Findings {
			if notifiedFPs[report.Findings[i].Fingerprint] && report.Findings[i].Status != core.StatusTicketed {
				report.Findings[i].Status = core.StatusNotified
			}
		}
	}

	explain()

	// 10. Optional JSONL and repo-only SARIF exports.
	if jsonlPath := strings.TrimSpace(opts.ExportJSONLPath); jsonlPath != "" {
		if err := exporters.ExportAuditJSONLFile(jsonlPath, report); err != nil {
			return nil, err
		}
	}
	if sarifPath := strings.TrimSpace(opts.ExportSARIFPath); sarifPath != "" {
		// SARIF is made for upload to a code host: it counts what was not read without naming hosts.
		var failed, unread []string
		if n := len(report.FailedSources); n > 0 {
			failed = []string{fmt.Sprintf("sources failed %d", n)}
		}
		if n := len(report.Unread); n > 0 {
			unread = []string{fmt.Sprintf("parts not read %d", n)}
		}
		if err := exporters.ExportSARIFFile(sarifPath, report.Findings, exporters.WithSARIFToolVersion(g.versionString()), exporters.WithSARIFNotRead(failed, unread)); err != nil {
			return nil, err
		}
	}

	// 10b. Preflight the HTML export before ticket-creating actions; the final export below refreshes ticket state.
	htmlPath := strings.TrimSpace(opts.ExportHTMLPath)
	if htmlPath != "" && opts.hasAuditV3Actions() {
		if err := exporters.ValidateAuditHTMLPath(htmlPath); err != nil {
			return nil, err
		}
	}

	// 10c. Optional v0.2 / v0.3 actions: Linear sync, GitLab / Jira issues, temporary mitigation drafts.
	var v3Res *auditV3Result
	if opts.hasAuditV3Actions() {
		v3Res, err = runAuditV3Actions(ctx, g, &effCfg, opts, st, ledger, vault, report)
		if err != nil {
			return nil, err
		}
	}

	// 10d. Export the self-contained HTML report after ticket actions so status and ticket URLs are current.
	if htmlPath != "" {
		if err := exporters.ExportAuditHTMLFile(htmlPath, report, exporters.WithHTMLToolVersion(g.versionString())); err != nil {
			return nil, err
		}
	}

	// 11. Render terminal summary, structured JSON, or NDJSON progress stream.
	if !opts.Quiet {
		switch {
		case stream != nil:
			for _, pf := range report.PushFindings {
				_ = stream.Emit("finding", "results", pf.Title, toStreamFindingSummary(pf))
			}
			_ = stream.Emit("result", "complete", fmt.Sprintf("%s · %d findings · Zero Trust %s", streamOutcome("Audit", len(report.FailedSources)), len(report.Findings), report.ZeroTrust.Summary()), report)
		case opts.JSON || g.JSON:
			if err := writeIndentedJSON(g.stdout(), report); err != nil {
				return report, err
			}
		default:
			renderer := NewRenderer(g, false)
			_, _ = fmt.Fprintln(g.stdout(), renderer.RenderAuditSummary(*report))
			if len(report.PushFindings) > 0 {
				first, all := g.commandLine("show", report.PushFindings[0].ShortID()), g.commandLine("show")
				_, _ = fmt.Fprintf(g.stdout(), "\n %s   how to fix the first one\n %-*s   every finding\n", first, len(first), all)
			}
			if strings.TrimSpace(opts.ExportJSONLPath) != "" {
				_, _ = fmt.Fprintf(g.stdout(), "\n JSONL exported · %s\n", strings.TrimSpace(opts.ExportJSONLPath))
			}
			if strings.TrimSpace(opts.ExportSARIFPath) != "" {
				_, _ = fmt.Fprintf(g.stdout(), "\n SARIF exported · %s\n", strings.TrimSpace(opts.ExportSARIFPath))
			}
			if strings.TrimSpace(opts.ExportHTMLPath) != "" {
				_, _ = fmt.Fprintf(g.stdout(), "\n HTML report exported · %s\n", strings.TrimSpace(opts.ExportHTMLPath))
			}
			if createdIssue != nil {
				_, _ = fmt.Fprintf(g.stdout(), "\n GitHub issue · %s\n", createdIssue.HTMLURL)
			}
			if v3Res != nil && len(v3Res.Lines) > 0 {
				_, _ = fmt.Fprintln(g.stdout())
				for _, line := range v3Res.Lines {
					_, _ = fmt.Fprintln(g.stdout(), line)
				}
			}
		}
	}

	// 12. Results are stored; a round that missed a source still reports an error.
	if len(report.FailedSources) > 0 {
		partial := &PartialAuditError{Failed: report.FailedSources}
		if notSent != nil {
			return report, errors.Join(partial, notSent)
		}
		return report, partial
	}
	return report, notSent
}

// RunShow looks up a finding by 8-char ShortID or full fingerprint, applies optional --accept / --allowlist
// lifecycle mutations (with mandatory Audit Ledger entries), and renders the Myntra Finding Card or JSON.
func RunShow(ctx context.Context, g GlobalOptions, opts ShowOptions) (*core.Finding, error) {
	if strings.TrimSpace(opts.FindingID) == "" {
		return nil, errors.New("app: finding ID or short ID is required (usage: kyuu show <id>)")
	}
	if opts.Accept && opts.Allowlist {
		return nil, errors.New("app: cannot combine --accept and --allowlist")
	}

	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	finding, err := st.GetFinding(ctx, opts.FindingID)
	if err != nil {
		return nil, err
	}

	now := g.nowUTC()
	if opts.Accept {
		if strings.TrimSpace(opts.Expires) == "" {
			return nil, errors.New("app: --accept requires --expires <duration|RFC3339>")
		}
		expAt, err := ParseExpiry(opts.Expires, now)
		if err != nil {
			return nil, err
		}
		ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
		if err != nil {
			return nil, err
		}
		if _, err := ledger.Append("finding.accept", "operator", finding.ShortID(), map[string]string{
			"fingerprint": finding.Fingerprint,
			"rule_id":     finding.RuleID,
			"expires_at":  expAt.UTC().Format(time.RFC3339),
		}); err != nil {
			return nil, err
		}
		if err := st.AcceptFinding(ctx, finding.Fingerprint, expAt); err != nil {
			return nil, err
		}
		finding, err = st.GetFinding(ctx, finding.Fingerprint)
		if err != nil {
			return nil, err
		}
	} else if opts.Allowlist {
		var expPtr *time.Time
		details := map[string]string{
			"fingerprint": finding.Fingerprint,
			"rule_id":     finding.RuleID,
		}
		if strings.TrimSpace(opts.Expires) != "" {
			expAt, err := ParseExpiry(opts.Expires, now)
			if err != nil {
				return nil, err
			}
			expPtr = &expAt
			details["expires_at"] = expAt.UTC().Format(time.RFC3339)
		}
		ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
		if err != nil {
			return nil, err
		}
		if _, err := ledger.Append("finding.allowlist", "operator", finding.ShortID(), details); err != nil {
			return nil, err
		}
		if err := st.AllowlistFinding(ctx, finding.Fingerprint, expPtr); err != nil {
			return nil, err
		}
		finding, err = st.GetFinding(ctx, finding.Fingerprint)
		if err != nil {
			return nil, err
		}
	}

	displayFinding := *finding
	displayFinding.Evidence = core.SanitizeEvidence(displayFinding.Evidence)
	if g.NoLLM {
		displayFinding.AIExplanation = ""
	}

	if opts.JSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(displayFinding); err != nil {
			return nil, err
		}
		_, _ = g.stdout().Write(buf.Bytes())
		return &displayFinding, nil
	}

	renderer := NewRenderer(g, opts.ExpandAI)
	_, _ = fmt.Fprintln(g.stdout(), renderer.RenderFindingCard(displayFinding))
	if opts.Accept && displayFinding.ExpiresAt != nil {
		_, _ = fmt.Fprintf(g.stdout(), "\n Status · Accepted until %s\n", displayFinding.ExpiresAt.UTC().Format(time.RFC3339))
	} else if opts.Allowlist {
		if displayFinding.ExpiresAt != nil {
			_, _ = fmt.Fprintf(g.stdout(), "\n Status · Allowlisted until %s\n", displayFinding.ExpiresAt.UTC().Format(time.RFC3339))
		} else {
			_, _ = fmt.Fprintln(g.stdout(), "\n Status · Allowlisted")
		}
	}
	return &displayFinding, nil
}

// RunAsk executes a strictly read-only natural language query via llm.AskEngine. An answer that misses
// sources comes with a *PartialAuditError.
func RunAsk(ctx context.Context, g GlobalOptions, opts AskOptions) (llm.AskResult, error) {
	if strings.TrimSpace(opts.Query) == "" {
		return llm.AskResult{ReadOnly: true}, llm.ErrEmptyQuery
	}

	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return llm.AskResult{ReadOnly: true}, err
	}
	if opts.Provider != "" {
		if llm.CLIExecutable(opts.Provider) == "" {
			return llm.AskResult{ReadOnly: true}, errors.New("app: ask --provider expects claude-code, codex or antigravity")
		}
		useProvider(&cfg.LLM, opts.Provider, g.NoLLM)
	}
	if opts.Model != "" {
		cfg.LLM.Model = opts.Model
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return llm.AskResult{ReadOnly: true}, err
	}
	defer st.Close()

	var vault *security.Vault
	var llmClient llm.Client
	if cfg.LLM.Enabled() {
		vault, err = OpenVaultIfNeeded(g, cfg, false)
		if err != nil {
			return llm.AskResult{ReadOnly: true}, err
		}
		llmClient, err = llm.NewClient(cfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return llm.AskResult{ReadOnly: true}, err
		}
	}

	engine := llm.NewAskEngine(llm.AskConfig{
		LLM:    cfg.LLM,
		Client: llmClient,
		Store:  st,
		ReadDB: resultStore{st, cfg},
		Vault:  vault,
	})
	res, err := engine.Ask(ctx, opts.Query, g.nowUTC())
	if err != nil {
		return res, err
	}

	if opts.Limit > 0 && len(res.Findings) > opts.Limit {
		res.Findings = res.Findings[:opts.Limit]
	}
	for i := range res.Findings {
		res.Findings[i].Evidence = core.SanitizeEvidence(res.Findings[i].Evidence)
		if g.NoLLM {
			res.Findings[i].AIExplanation = ""
		}
	}

	if opts.JSON {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return res, err
		}
		_, _ = g.stdout().Write(buf.Bytes())
	} else if res.Audited {
		renderer := NewRenderer(g, false)
		_, _ = fmt.Fprintf(g.stdout(), " %s\n", res.Summary)
		_, _ = fmt.Fprint(g.stdout(), renderer.RenderSourceFailures(res.FailedSources), renderer.RenderUnread(res.Unread))
		for _, f := range res.Findings {
			_, _ = fmt.Fprintln(g.stdout())
			_, _ = fmt.Fprintln(g.stdout(), renderer.RenderFindingCard(f))
		}
	}
	return res, coverageError(res.Audited, res.FailedSources)
}

var builtinDispatchedCollectors = map[string]bool{
	"fixture":                      true,
	"local":                        true,
	"ssh":                          true,
	"docker_proxy":                 true,
	"external_view":                true,
	identity.CollectorIDGitHubKeys: true,
	secrets.CollectorIDScanner:     true,
}

// targetsAtOnce is how many servers are read at the same time.
const targetsAtOnce = 8

// collectFacts collects trusted GitHub keys, then every target with its secret scanner and custom
// collectors, and returns the facts with the IDs of the targets collected. With a non-nil round a
// failing source is recorded and skipped; a target that fails at any collector contributes no facts.
func collectFacts(ctx context.Context, g GlobalOptions, vault *security.Vault, reg *core.Registry, cfg *core.Config, round *auditRound) ([]core.Fact, []string, error) {
	var allFacts []core.Fact
	var targetIDs []string

	if ghCol, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
		ghFacts, err := ghCol.Collect(ctx, core.TargetConfig{ID: "global"})
		if err != nil {
			src := sourceRef{kind: core.SourceKindTrust, id: "global", collector: ghCol.ID(), key: "global"}
			if err := round.fail(ctx, src, err); err != nil {
				return nil, nil, err
			}
		} else {
			allFacts = append(allFacts, ghFacts...)
			round.ok("global")
		}
	}

	secCol, _ := reg.Collector(secrets.CollectorIDScanner)
	var customCollectors []core.Collector
	for _, c := range reg.Collectors() {
		if !builtinDispatchedCollectors[c.ID()] {
			customCollectors = append(customCollectors, c)
		}
	}

	type reading struct {
		target    core.TargetConfig
		facts     []core.Fact
		collector string
		err       error
	}
	// A server that does not answer holds up only its own place. The round goes through the answers in the order of kyuu.yaml.
	readings := make([]reading, len(cfg.Targets))
	busy := make(chan struct{}, targetsAtOnce)
	var wg sync.WaitGroup
	for i, target := range cfg.Targets {
		busy <- struct{}{}
		wg.Go(func() {
			defer func() { <-busy }()
			r := reading{collector: string(target.Type)}
			if r.target, r.err = withSSHKey(g, vault, target); r.err == nil {
				r.facts, r.collector, r.err = collectTarget(ctx, reg, r.target, secCol, customCollectors)
			}
			readings[i] = r
		})
	}
	wg.Wait()
	for _, r := range readings {
		if r.err != nil {
			src := sourceRef{kind: core.SourceKindTarget, id: r.target.ID, collector: r.collector, key: r.target.ID}
			if err := round.fail(ctx, src, r.err); err != nil {
				return nil, nil, err
			}
			continue
		}
		allFacts = append(allFacts, r.facts...)
		targetIDs = append(targetIDs, r.target.ID)
		round.ok(r.target.ID)
		round.checkSockets(r.target, r.facts)
	}
	return allFacts, targetIDs, nil
}

// collectTarget runs the built-in, secret scanner, and custom collectors for one target. On error it
// returns the ID of the failing collector and no facts.
func collectTarget(ctx context.Context, reg *core.Registry, target core.TargetConfig, secCol core.Collector, custom []core.Collector) ([]core.Fact, string, error) {
	facts, err := collectors.CollectTarget(ctx, reg, target)
	if err != nil {
		return nil, string(target.Type), err
	}
	if secCol != nil {
		sFacts, err := secCol.Collect(ctx, target)
		if err != nil {
			return nil, secCol.ID(), err
		}
		facts = append(facts, sFacts...)
	}
	for _, c := range custom {
		cFacts, err := c.Collect(ctx, target)
		if err != nil {
			return nil, c.ID(), err
		}
		facts = append(facts, cFacts...)
	}
	if err := collectors.CheckHostData(target, facts); err != nil {
		return nil, string(target.Type), err
	}
	collectors.NoteMissingPaths(target, facts)
	return facts, "", nil
}

// replacedFactTargets returns target IDs whose sources succeeded without error this round so
// stale facts from earlier scans can be pruned safely while failed sources keep last-known facts.
func replacedFactTargets(round *auditRound, allFacts []core.Fact) []string {
	if round != nil && round.failedKinds[core.SourceKindOffline] {
		return nil
	}
	set := make(map[string]bool)
	if round != nil {
		for k := range round.okKeys {
			if k != "" && !round.failedKeys[k] {
				set[k] = true
			}
		}
	}
	for _, f := range allFacts {
		if f.TargetID == "" {
			continue
		}
		if round != nil && round.failedKeys[f.TargetID] {
			continue
		}
		set[f.TargetID] = true
	}
	out := make([]string, 0, len(set))
	for tid := range set {
		out = append(out, tid)
	}
	sort.Strings(out)
	return out
}

func accumulateLoginHistory(ctx context.Context, st *store.Store, facts []core.Fact, scanNow time.Time) (map[string]int, error) {
	historyMap := make(map[string]int)
	hostEarliest := make(map[string]time.Time)
	hostDays := make(map[string]int)

	for _, f := range facts {
		if f.Kind != collectors.FactHostMeta || f.TargetID == "" {
			continue
		}
		refTime := f.CollectedAt
		if refTime.IsZero() {
			refTime = scanNow
		}
		if rawEarliest, ok := f.Data["earliest_observed_at"].(string); ok && strings.TrimSpace(rawEarliest) != "" {
			if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rawEarliest)); err == nil {
				hostEarliest[f.TargetID] = ts.UTC()
			}
		}
		if hd, ok := anyToInt(f.Data["login_history_days"]); ok && hd > 0 {
			hostDays[f.TargetID] = hd
			if _, hasEarliest := hostEarliest[f.TargetID]; !hasEarliest {
				hostEarliest[f.TargetID] = refTime.Add(-time.Duration(hd) * 24 * time.Hour)
			}
		}
	}

	for _, f := range facts {
		if f.Kind != collectors.FactHostUser || f.TargetID == "" {
			continue
		}
		username, _ := f.Data["username"].(string)
		username = strings.TrimSpace(username)
		if username == "" {
			continue
		}
		obsAt := f.CollectedAt
		if obsAt.IsZero() {
			obsAt = scanNow
		}
		winStart := obsAt
		if earliest, ok := hostEarliest[f.TargetID]; ok && earliest.Before(winStart) {
			winStart = earliest
		}
		if userHD, ok := anyToInt(f.Data["history_days"]); ok && userHD > 0 {
			candStart := obsAt.Add(-time.Duration(userHD) * 24 * time.Hour)
			if candStart.Before(winStart) {
				winStart = candStart
			}
		}

		var lastLoginPtr *time.Time
		if rawLogin, ok := f.Data["last_login_at"].(string); ok && strings.TrimSpace(rawLogin) != "" && !strings.EqualFold(rawLogin, "never") {
			if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(rawLogin)); err == nil {
				utc := ts.UTC()
				lastLoginPtr = &utc
			}
		}

		summary, err := st.RecordLoginObservation(ctx, f.TargetID, username, lastLoginPtr, winStart, obsAt, f.Collector)
		if err != nil {
			return nil, err
		}
		if summary.HistoryDays > 0 {
			historyMap[f.TargetID+":"+username] = summary.HistoryDays
			if summary.HistoryDays > historyMap[f.TargetID] {
				historyMap[f.TargetID] = summary.HistoryDays
			}
		}
	}

	for targetID, hd := range hostDays {
		if hd > historyMap[targetID] {
			historyMap[targetID] = hd
		}
	}
	return historyMap, nil
}

func loadStoredActiveIntrusions(ctx context.Context, st *store.Store) ([]core.IntrusionAlert, error) {
	events, err := st.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierInternal,
		Kind:            core.TrapEventIntrusion,
		ExcludeSelfTest: true,
	})
	if err != nil || len(events) == 0 {
		return nil, err
	}
	var alerts []core.IntrusionAlert
	for _, ev := range events {
		var trap core.IssuedTrap
		if ev.TrapID != "" {
			if t, err := st.GetTrap(ctx, ev.TrapID); err == nil && t != nil {
				trap = *t
			}
		}
		if trap.ID == "" && ev.TokenID != "" {
			if t, err := st.GetTrapByToken(ctx, ev.TokenID); err == nil && t != nil {
				trap = *t
			}
		}
		if trap.ID == "" {
			trap = core.IssuedTrap{
				ID:       "trap:" + ev.TokenID,
				TokenID:  ev.TokenID,
				PluginID: traps.PluginIDFakeEnv,
				Tier:     core.TrapTierInternal,
				Host:     ev.Host,
				Active:   true,
			}
		}
		alerts = append(alerts, traps.BuildIntrusionAlert(trap, ev))
	}
	return alerts, nil
}

// withWanted adds to the findings of a notification, which come from pool, the first ones that each channel wants. What a
// channel leaves out, or a broken one has not taken yet, would keep them away otherwise.
func withWanted(push, pool []core.Finding, channels []core.Notifier) []core.Finding {
	for _, n := range channels {
		said, wanted := core.Says(n, core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: &core.AuditReport{PushFindings: pool}})
		if !wanted {
			continue
		}
		for _, f := range core.SelectTopPushFindings(said.Report.PushFindings) {
			if !slices.ContainsFunc(push, func(p core.Finding) bool { return p.Fingerprint == f.Fingerprint }) {
				push = append(push, f)
			}
		}
	}
	return core.RankFindings(push)
}

func countActionableFindings(findings []core.Finding) int {
	n := 0
	for _, f := range findings {
		if actionable(f) {
			n++
		}
	}
	return n
}

func actionable(f core.Finding) bool {
	return !f.Status.IsSuppressed() && f.Status != core.StatusFixed &&
		f.Severity != core.RiskPass && f.Severity != core.RiskNA && f.Severity != core.RiskRecon
}

func anyToInt(v any) (int, bool) {
	switch tv := v.(type) {
	case int:
		return tv, true
	case int64:
		return int(tv), true
	case float64:
		return int(tv), true
	case *int:
		if tv != nil {
			return *tv, true
		}
	}
	return 0, false
}
