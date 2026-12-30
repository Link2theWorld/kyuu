package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// EgressOptions configures `kyuu egress`.
type EgressOptions struct {
	OutputDir  string
	Window     string
	EnableRDAP bool
	Quiet      bool
}

// EgressTargetResult summarizes the generated outbound allowlist bundle for one target.
type EgressTargetResult struct {
	TargetID  string
	OutputDir string
	Bundle    *egress.AllowlistBundle
	Records   int
}

// EgressResult summarizes a `kyuu egress` run.
type EgressResult struct {
	Window   time.Duration
	Findings []core.Finding
	Targets  []EgressTargetResult
	RDAP     bool
	// FailedSources lists the sources that were not read, among them targets without outbound data.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// RunEgress executes the Module 3 outbound policy and connection / DNS audit, renders Myntra finding
// cards, and writes reviewable ufw + nftables allowlist and rollback scripts per target. Scripts are
// never executed; each generation is recorded in the Audit Ledger. When outbound data of some targets
// is missing, it returns the result for the others with a *PartialAuditError.
func RunEgress(ctx context.Context, g GlobalOptions, opts EgressOptions) (*EgressResult, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	return RunEgressWithConfig(ctx, g, cfg, opts)
}

// RunEgressWithConfig is RunEgress against an in-memory configuration.
func RunEgressWithConfig(ctx context.Context, g GlobalOptions, cfg *core.Config, opts EgressOptions) (*EgressResult, error) {
	if cfg == nil {
		return nil, errors.New("app: nil config")
	}
	effCfg := *cfg
	effCfg.ApplyDefaults()
	if err := effCfg.Validate(); err != nil {
		return nil, err
	}

	var winOverride time.Duration
	if w := strings.TrimSpace(opts.Window); w != "" {
		d, err := parseFlexibleDuration(w)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("app: invalid --window %q (use a duration such as 24h, 72h, or 7d)", w)
		}
		winOverride = d
	}
	window := egressWindow(&effCfg, winOverride)
	effCfg.Egress.Enabled = true
	effCfg.Egress.Window = window.String()
	if opts.EnableRDAP {
		effCfg.Egress.NewlyRegisteredDomain.Enabled = true
	}

	vault, err := OpenVaultIfNeeded(g, &effCfg, false)
	if err != nil {
		return nil, err
	}
	ledger, err := security.OpenLedger(effCfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(effCfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	reg, cleanup, err := buildRegistryWithClock(&effCfg, vault, g.HTTPClient, g.ExtraPlugins, g.nowUTC)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	// Outbound planning reads no trusted keys: skip the GitHub fetch.
	if col, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
		if ghc, ok := col.(*identity.GitHubKeysCollector); ok {
			ghc.Offline = true
		}
	}
	sources, err := buildV3Sources(&effCfg, vault, g.HTTPClient, g.nowUTC)
	if err != nil {
		return nil, err
	}

	now := g.nowUTC()
	round := newAuditRound()
	facts, _, err := collectFacts(ctx, g, vault, reg, &effCfg, round)
	if err != nil {
		return nil, err
	}
	// Outbound planning uses no sign-in logs and no applications of an identity service.
	sources.global = slices.DeleteFunc(sources.global, func(sc scopedCollector) bool {
		return sc.kind == cloud.SourceKindIdPSignIns || sc.kind == cloud.SourceKindIdPApps
	})
	globalFacts, err := sources.collectRound(ctx, round)
	if err != nil {
		return nil, err
	}
	facts = append(facts, globalFacts...)
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		return nil, err
	}

	evalCtx := core.NewEvalContext(facts, &effCfg, now)
	var findings []core.Finding
	for _, rule := range reg.Rules() {
		if rule.Module() != egress.ModuleName {
			continue
		}
		out, err := rule.Evaluate(ctx, evalCtx)
		if err != nil {
			return nil, fmt.Errorf("app: evaluate rule %s: %w", rule.ID(), err)
		}
		findings = append(findings, out...)
	}
	for i := range findings {
		findings[i].SetEvidence(findings[i].Evidence)
		findings[i].EnsureFingerprint("")
		findings[i].AIExplanation = ""
	}
	findings = remediation.AttachRemediations(reg, findings, facts)
	findings = core.RankFindings(findings)

	res := &EgressResult{Window: window, Findings: findings, RDAP: effCfg.Egress.NewlyRegisteredDomain.Enabled}

	// Generate per-target allowlist bundles from observed legitimate dependencies (anomalies excluded).
	byTarget := make(map[string][]core.Fact)
	for _, f := range facts {
		switch f.Kind {
		case egress.FactEgressConnection, egress.FactEgressDNS, egress.FactEgressPolicy:
			byTarget[f.TargetID] = append(byTarget[f.TargetID], f)
		}
	}
	for _, target := range effCfg.Targets {
		if round.failedKeys[target.ID] || len(byTarget[target.ID]) > 0 {
			continue
		}
		if missing := egress.SnapshotMissing(target); missing != nil {
			if err := round.fail(ctx, sourceRef{kind: core.SourceKindTarget, id: target.ID, collector: egress.CollectorConnectionsID, key: target.ID}, missing); err != nil {
				return nil, err
			}
		}
	}
	res.FailedSources = round.failures()

	targetIDs := make([]string, 0, len(byTarget))
	for id := range byTarget {
		targetIDs = append(targetIDs, id)
	}
	sort.Strings(targetIDs)

	baseDir := strings.TrimSpace(opts.OutputDir)
	if baseDir == "" {
		baseDir = "egress-allowlists"
	}
	ruleOpts := egressRuleOptions(&effCfg, g.HTTPClient)
	webhooks := configuredWebhookHosts(&effCfg)
	for _, id := range targetIDs {
		tFacts := byTarget[id]
		records := egress.RecordsFromFacts(tFacts)
		outDir := filepath.Join(baseDir, sanitizePathComponent(id))
		if err := os.MkdirAll(outDir, 0o700); err != nil {
			return nil, err
		}
		bundle, err := egress.GenerateAllowlist(egress.AllowlistOptions{
			TargetID:           id,
			Records:            records,
			Facts:              tFacts,
			RuleOpts:           ruleOpts,
			DNSResolvers:       effCfg.Egress.DNSResolvers,
			ConfiguredWebhooks: webhooks,
			Ledger:             ledger,
			Actor:              "operator",
			OutputDir:          outDir,
			Now:                now,
		})
		if err != nil {
			return nil, err
		}
		res.Targets = append(res.Targets, EgressTargetResult{TargetID: id, OutputDir: outDir, Bundle: bundle, Records: len(records)})
	}

	if !opts.Quiet {
		renderEgressResult(g, res)
	}
	if len(res.FailedSources) > 0 {
		return res, &PartialAuditError{Failed: res.FailedSources}
	}
	return res, nil
}

func renderEgressResult(g GlobalOptions, res *EgressResult) {
	out := g.stdout()
	renderer := NewRenderer(g, false)
	rdap := "off"
	if res.RDAP {
		rdap = "on · sends observed domains to RDAP"
	}
	found := fmt.Sprintf("%d findings", len(res.Findings))
	if len(res.FailedSources) > 0 && len(res.Findings) == 0 && len(res.Targets) == 0 {
		found = "not assessed"
	}
	_, _ = fmt.Fprintf(out, " KYUU egress · window %s · %s · RDAP %s\n", formatWindow(res.Window), found, rdap)
	_, _ = fmt.Fprint(out, renderer.RenderSourceFailures(res.FailedSources))
	for _, f := range res.Findings {
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, renderer.RenderFindingCard(f))
	}
	if len(res.Targets) == 0 {
		_, _ = fmt.Fprintln(out, "\n Outbound allowlist · Not assessed · no egress snapshots collected")
		return
	}
	for _, t := range res.Targets {
		_, _ = fmt.Fprintf(out, "\n Outbound allowlist · %s · %d allowed endpoints · %d anomalous excluded\n",
			t.TargetID, len(t.Bundle.Entries), t.Bundle.ExcludedAnomalousCount)
		_, _ = fmt.Fprintf(out, "   Scripts       %s\n", t.OutputDir)
		_, _ = fmt.Fprintln(out, "   Files         ufw_allowlist.sh · nftables_allowlist.sh · rollback.sh")
		_, _ = fmt.Fprintln(out, "   Review        scripts are not executed by KYUU · apply manually after review")
	}
}

// configuredWebhookHosts returns notifier endpoint URLs so allowlists keep alert delivery reachable.
func configuredWebhookHosts(cfg *core.Config) []string {
	var out []string
	for _, ch := range cfg.Notifiers.Channels {
		if !ch.Enabled {
			continue
		}
		if ep := strings.TrimSpace(ch.Endpoint); ep != "" {
			if u, err := url.Parse(ep); err == nil && u.Host != "" {
				out = append(out, u.Scheme+"://"+u.Host)
			}
		}
	}
	return out
}

func formatWindow(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return d.String()
}

// parseFlexibleDuration accepts Go durations plus <N>d day units.
func parseFlexibleDuration(raw string) (time.Duration, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasSuffix(s, "d") {
		var days int
		if _, err := fmt.Sscanf(s, "%dd", &days); err == nil && fmt.Sprintf("%dd", days) == s {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	return time.ParseDuration(s)
}

func sanitizePathComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "target"
	}
	return out
}
