package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	ephemeralDefendLLMKeyRef = "v4_ephemeral_llm_api_key"
	ephemeralDefendSSHKeyRef = "v4_ephemeral_ssh_private_key"
)

// DefendOptions configures zero-config single-target multi-agent blue-team & DFIR execution (`kyuu defend <target>`).
type DefendOptions struct {
	Target                string
	Mode                  string
	AutoContain           string
	StateDir              string
	ForensicsDir          string
	SSHKeyPath            string
	HostKeyFingerprint    string
	KnownHostsPath        string
	DockerProxyURL        string
	LLMAPIKey             string
	LLMProvider           string
	LLMURL                string
	LLMModel              string
	CallbackURL           string
	EnableCT              bool
	EnableVersionProbe    bool
	EncryptForensicBundle bool
	Trace                  bool
	JSON                   bool
	StreamJSONL            bool
	FailOn                 string
	Quiet                  bool
	ExplicitConfig         bool
	MissionTokenBudget     int
	AutoDefenseMode        string
	AllowWAFModify         bool
	AllowFirewallHotDeploy bool
	FastTriage             bool

	// Injectable hooks for deterministic offline unit & integration tests.
	LLMClient           llm.Client
	L0Collector         *target.L0Collector
	SSHRunner           target.SSHRunner
	ContainmentPolicy   *containment.Policy
	EnforcementChannel  containment.HostChannel
	InitialAlerts       []core.IntrusionAlert
	TrapEvents          []core.TrapTriggerEvent
	Anomalies           []agents.AnomalySummary
	WAFProvider         agents.WAFProvider
	FirewallProvider    agents.FirewallHotDeployProvider
	HotDeployController *containment.HotDeployController
}

// DefendResult packages the multi-agent MissionReport with the places of its state.
type DefendResult struct {
	Report         *agents.MissionReport
	StateDir       string
	ForensicsDir   string
	ContainmentDir string
	LedgerPath     string
	VaultPath      string
}

// A one-off CLI override must not inherit an API provider's key, endpoint or model.
func useProvider(cfg *core.LLMConfig, name string, disabled bool) {
	provider := llm.NormalizeProvider(name)
	previous := llm.NormalizeProvider(cfg.Provider)
	if previous != provider && (llm.CLIExecutable(provider) != "" || llm.CLIExecutable(previous) != "") {
		cfg.BaseURL, cfg.APIKeyVaultRef, cfg.Model = "", "", ""
	}
	cfg.Provider = provider
	cfg.NoLLM = disabled || provider == "none"
}

// RunDefend executes a zero-configuration single-target multi-agent defense & DFIR mission without requiring kyuu.yaml.
func RunDefend(ctx context.Context, g GlobalOptions, opts DefendOptions) (*DefendResult, error) {
	rawTarget := strings.TrimSpace(opts.Target)
	if rawTarget == "" {
		return nil, errors.New("app: target is required (usage: kyuu defend <target> [flags])")
	}

	initialMode, err := ParseMissionMode(opts.Mode)
	if err != nil {
		return nil, err
	}
	containMode, err := ParseContainmentMode(opts.AutoContain)
	if err != nil {
		return nil, err
	}
	if _, err := ParseFailOnLevel(opts.FailOn); err != nil {
		return nil, err
	}

	var stream *JSONLStream
	if !opts.Quiet && (opts.StreamJSONL || g.StreamJSONL) {
		stream = NewJSONLStream(g.stdout(), "defend", g.nowUTC)
		_ = stream.Emit("start", "resolve_target", "Resolving target for multi-agent defense", map[string]any{
			"target":       rawTarget,
			"initial_mode": string(initialMode),
		})
	}

	shared, err := sharedConfig(g, opts.StateDir, opts.ExplicitConfig)
	if err != nil {
		return nil, err
	}
	resolvedSpec, err := resolveTarget(rawTarget, shared)
	if err != nil {
		return nil, err
	}
	var sshKey []byte
	if keyPath := strings.TrimSpace(opts.SSHKeyPath); keyPath != "" {
		if sshKey, err = os.ReadFile(keyPath); err != nil {
			return nil, fmt.Errorf("app: --ssh-key: %w", err)
		}
	}
	_ = stream.Emit("phase", "mission_run", "Running multi-agent defense mission", map[string]any{
		"target_id": resolvedSpec.TargetID,
		"kind":      string(resolvedSpec.Kind),
	})

	effCfg, stateDir, err := missionConfig(shared, resolvedSpec, opts.StateDir, "defend")
	if err != nil {
		return nil, err
	}

	if g.NoLLM {
		effCfg.LLM.NoLLM = true
	}
	if strings.TrimSpace(opts.LLMProvider) != "" {
		useProvider(&effCfg.LLM, opts.LLMProvider, g.NoLLM)
	}
	if !g.NoLLM && llm.CLIExecutable(effCfg.LLM.Provider) != "" &&
		(strings.TrimSpace(opts.LLMAPIKey) != "" || strings.TrimSpace(opts.LLMURL) != "") {
		return nil, errors.New("app: CLI providers use the local client login, omit --llm-api-key and --llm-url")
	}
	if strings.TrimSpace(opts.LLMURL) != "" {
		effCfg.LLM.BaseURL = strings.TrimSpace(opts.LLMURL)
	}
	if strings.TrimSpace(opts.LLMModel) != "" {
		effCfg.LLM.Model = strings.TrimSpace(opts.LLMModel)
	}

	hasEphemeralLLMKey := strings.TrimSpace(opts.LLMAPIKey) != "" && !g.NoLLM
	if hasEphemeralLLMKey && (effCfg.LLM.Provider == "" || effCfg.LLM.Provider == "none") {
		provider, defaultURL, defaultModel := inferEphemeralLLMDefaults(opts.LLMAPIKey)
		effCfg.LLM.Provider = provider
		if strings.TrimSpace(effCfg.LLM.BaseURL) == "" && defaultURL != "" {
			effCfg.LLM.BaseURL = defaultURL
		}
		if strings.TrimSpace(effCfg.LLM.Model) == "" && defaultModel != "" {
			effCfg.LLM.Model = defaultModel
		}
	}
	if !g.NoLLM && (hasEphemeralLLMKey || opts.LLMClient != nil || (effCfg.LLM.Provider != "" && effCfg.LLM.Provider != "none")) {
		effCfg.LLM.NoLLM = false
	}

	needVault := hasEphemeralLLMKey ||
		opts.EncryptForensicBundle ||
		opts.LLMClient != nil ||
		effCfg.LLM.Enabled() ||
		initialMode != agents.ModePostureDefense ||
		containMode != containment.ModeObserve

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("app: create state dir %q: %w", stateDir, err)
	}

	// Always ensure a Vault is available for Ed25519 evidence bag key persistence and two-layer redaction map encryption.
	vault, err := OpenVaultIfNeeded(g, effCfg, true)
	if err != nil && needVault {
		return nil, err
	}

	if hasEphemeralLLMKey && vault != nil {
		if err := vault.Set(ephemeralDefendLLMKeyRef, strings.TrimSpace(opts.LLMAPIKey)); err != nil {
			return nil, err
		}
		effCfg.LLM.APIKeyVaultRef = ephemeralDefendLLMKeyRef
	}

	sshKeyVaultRef := ""
	if vault != nil && len(sshKey) > 0 {
		if err := vault.Set(ephemeralDefendSSHKeyRef, string(sshKey)); err == nil {
				sshKeyVaultRef = ephemeralDefendSSHKeyRef
		}
	}

	var llmClient llm.Client
	if !effCfg.LLM.NoLLM {
		if opts.LLMClient != nil {
			llmClient = opts.LLMClient
			if effCfg.LLM.Provider == "" || effCfg.LLM.Provider == "none" {
				effCfg.LLM.Provider = firstNonEmpty(llmClient.Provider(), "openai")
			}
			if effCfg.LLM.Model == "" {
				effCfg.LLM.Model = llmClient.Model()
			}
		} else if effCfg.LLM.Enabled() {
			llmClient, err = llm.NewClient(effCfg.LLM, vault, g.HTTPClient)
			if err != nil {
				return nil, err
			}
		}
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

	forensicsDir := strings.TrimSpace(opts.ForensicsDir)
	if forensicsDir == "" {
		forensicsDir = filepath.Join(stateDir, "forensics")
	}
	containmentDir := filepath.Join(stateDir, "containment")

	adMode, err := effCfg.AutoDefense.EffectiveMode()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.AutoDefenseMode) != "" {
		adMode, err = ParseAutoDefenseMode(opts.AutoDefenseMode)
		if err != nil {
			return nil, err
		}
	}
	allowWAF := effCfg.AutoDefense.AllowWAFModify || opts.AllowWAFModify
	allowFW := effCfg.AutoDefense.AllowFirewallHotDeploy || opts.AllowFirewallHotDeploy
	defTTL, maxTTL, err := effCfg.AutoDefense.EffectiveTTLs()
	if err != nil {
		return nil, err
	}
	defWAFAct, _ := effCfg.AutoDefense.EffectiveWAFAction()
	wafBackend, _ := effCfg.AutoDefense.EffectiveWAFBackend()
	autoDefensePolicy := agents.AutoDefensePolicy{
		Enabled:                effCfg.AutoDefense.Enabled || allowWAF || allowFW || len(opts.Anomalies) > 0,
		Mode:                   adMode,
		AllowWAFModify:         allowWAF,
		AllowFirewallHotDeploy: allowFW,
		DefaultWAFAction:       defWAFAct,
		WAFBackend:             wafBackend,
		DefaultTTL:             defTTL,
		MaxTTL:                 maxTTL,
	}

	wafProv := opts.WAFProvider
	fwProv := opts.FirewallProvider
	var hotDeployRT *HotDeployRuntime
	if (wafProv == nil || fwProv == nil) && (autoDefensePolicy.Enabled || opts.HotDeployController != nil) {
		ctrl := opts.HotDeployController
		if ctrl == nil {
			hotDeployRT, err = NewHotDeployRuntime(g, effCfg, HotDeployOptions{
				Mode:                   containmentModeFromAutoDefense(adMode),
				AllowWAFModify:         allowWAF,
				AllowFirewallHotDeploy: allowFW,
				Vault:                  vault,
				Store:                  st,
				Ledger:                 ledger,
				DefaultTTL:             defTTL,
				MaxTTL:                 maxTTL,
				NoNotify:               true,
			})
			if err != nil {
				return nil, err
			}
			defer func() { _ = hotDeployRT.Close() }()
			ctrl = hotDeployRT.Controller
		}
		if wafProv == nil {
			wafProv = NewHotDeployWAFProvider(ctrl)
		}
		if fwProv == nil {
			fwProv = NewHotDeployFirewallProvider(ctrl)
		}
	}

	// With records of its own the mission would leave a block that neither kyuu enforce nor kyuu serve finds.
	var enforcer *containment.Enforcer
	if containMode == containment.ModeAutoContain && shared != nil && strings.TrimSpace(opts.StateDir) == "" {
		rt, err := newEnforcementRuntime(g, effCfg, enforcementOptions{Vault: vault, Ledger: ledger, Host: opts.EnforcementChannel})
		if err != nil {
			return nil, err
		}
		defer rt.Close()
		enforcer = rt.enforcer
	}

	suite, err := NewV4Providers(V4ProviderOptions{
		WorkspaceRoot:      stateDir,
		ForensicsDir:       forensicsDir,
		ContainmentDir:     containmentDir,
		BaseConfig:         effCfg,
		Store:              st,
		Vault:              vault,
		Ledger:             ledger,
		HTTPClient:         g.HTTPClient,
		Clock:              g.nowUTC,
		ExtraPlugins:       g.ExtraPlugins,
		EnableCT:           opts.EnableCT,
		EnableVersionProbe: opts.EnableVersionProbe,
		SSHKeyPath:         opts.SSHKeyPath,
		SSHKeyVaultRef:     sshKeyVaultRef,
		HostKeyFingerprint: opts.HostKeyFingerprint,
		KnownHostsPath:     opts.KnownHostsPath,
		DockerProxyURL:     opts.DockerProxyURL,
		L0Collector:        opts.L0Collector,
		SSHRunner:          opts.SSHRunner,
		ContainmentMode:    containMode,
		ContainmentPolicy:  opts.ContainmentPolicy,
		Enforcer:           enforcer,
		WAF:                wafProv,
		Firewall:           fwProv,
	})
	if err != nil {
		return nil, err
	}
	defer suite.Close()

	orch := agents.NewOrchestrator(agents.OrchestratorConfig{
		LLM:       effCfg.LLM,
		Client:    llmClient,
		Providers: suite.Providers(),
		Store:     st,
		Vault:     vault,
		Ledger:    ledger,
		Clock:     g.nowUTC,
	})

	report, err := orch.RunMission(ctx, agents.MissionRequest{
		Target:                rawTarget,
		InitialMode:           initialMode,
		InitialAlerts:         opts.InitialAlerts,
		TrapEvents:            opts.TrapEvents,
		Anomalies:             opts.Anomalies,
		FastTriage:            opts.FastTriage,
		AutoDefense:           autoDefensePolicy,
		CallbackURL:           firstNonEmpty(opts.CallbackURL, effCfg.Serve.CanaryCallbackURL),
		ContainmentMode:       string(containMode),
		EncryptForensicBundle: opts.EncryptForensicBundle,
		MissionTokenBudget:    opts.MissionTokenBudget,
		Now:                   g.nowUTC(),
	})
	if err != nil {
		return nil, err
	}

	// A mission covers one target: merge its findings and leave every other stored finding as is.
	var storeErr error
	if len(report.Findings) > 0 {
		keepUnseen := func(core.Finding) bool { return true }
		if _, err := st.UpsertPartialScanFindings(ctx, report.Findings, g.nowUTC(), keepUnseen); err != nil {
			storeErr = fmt.Errorf("app: store mission findings: %w", err)
		}
	}
	if err := storeMissionCoverage(ctx, st, report); err != nil {
		storeErr = errors.Join(storeErr, fmt.Errorf("app: store mission coverage: %w", err))
	}
	if err := suite.Rules.StoreFacts(ctx); err != nil {
		storeErr = errors.Join(storeErr, fmt.Errorf("app: store mission facts: %w", err))
	}

	result := &DefendResult{
		Report:         report,
		StateDir:       stateDir,
		ForensicsDir:   forensicsDir,
		ContainmentDir: containmentDir,
		LedgerPath:     effCfg.Storage.LedgerPath,
		VaultPath:      effCfg.Storage.VaultPath,
	}

	if !opts.Quiet {
		switch {
		case stream != nil:
			for _, ev := range report.Trace {
				_ = stream.Emit("trace", string(ev.Agent), ev.Summary, map[string]any{
					"seq":   ev.Seq,
					"agent": string(ev.Agent),
					"kind":  string(ev.Kind),
					"tool":  ev.Tool,
				})
			}
			for _, pf := range report.TopPushFindings {
				_ = stream.Emit("finding", "results", pf.Title, toStreamFindingSummary(pf))
			}
			for _, wa := range report.WAFActions {
				_ = stream.Emit("action", "waf", fmt.Sprintf("WAF %s (%s)", wa.Action, wa.Status), wa)
			}
			for _, fa := range report.FirewallActions {
				_ = stream.Emit("action", "firewall", fmt.Sprintf("Firewall %s (%s)", fa.Kind, fa.Status), fa)
			}
			_ = stream.Emit("result", "complete", fmt.Sprintf("%s · mode=%s · Zero Trust %s", streamOutcome("Defense mission", len(report.SourceFailures)), report.FinalMode, report.ZeroTrust.Summary()), report)
		case opts.JSON || g.JSON:
			if err := writeIndentedJSON(g.stdout(), report); err != nil {
				return result, errors.Join(storeErr, err)
			}
		default:
			_, _ = fmt.Fprint(g.stdout(), RenderDefendSummary(g, report, opts.Trace))
		}
	}

	if len(report.SourceFailures) > 0 {
		return result, errors.Join(storeErr, &PartialAuditError{Failed: report.SourceFailures})
	}
	return result, storeErr
}

// storeMissionCoverage records whether the mission got into its target, for the views of stored results. An
// outside view without an answer is in the host.meta fact.
func storeMissionCoverage(ctx context.Context, st *store.Store, report *agents.MissionReport) error {
	if !report.Target.SupportsL1() {
		return nil
	}
	i := slices.IndexFunc(report.SourceFailures, func(f core.SourceFailure) bool { return f.Collector == agents.CollectorHost })
	if i < 0 {
		return st.SetTargetFailure(ctx, report.Target.TargetID, nil, true)
	}
	failure := report.SourceFailures[i]
	return st.SetTargetFailure(ctx, report.Target.TargetID, &failure, failure.Error == core.ErrSocketsNotRead.Error())
}

// sharedConfig loads the kyuu.yaml that a mission works with. It is nil for a mission that keeps its own state.
func sharedConfig(g GlobalOptions, stateDir string, explicit bool) (*core.Config, error) {
	path := strings.TrimSpace(g.ConfigPath)
	use := explicit || path != "" && path != DefaultConfigPath
	if !use && path == DefaultConfigPath && strings.TrimSpace(stateDir) == "" {
		info, err := os.Stat(path)
		use = err == nil && !info.IsDir()
	}
	if !use {
		return nil, nil
	}
	return core.LoadConfig(firstNonEmpty(path, DefaultConfigPath))
}

// resolveTarget is target.Resolve, except that a server of cfg keeps its ID there, and that its ID or its address
// alone stands for the login of cfg.
func resolveTarget(raw string, cfg *core.Config) (target.Spec, error) {
	raw = strings.TrimSpace(raw)
	spec, err := target.Resolve(raw)
	if cfg == nil {
		return spec, err
	}
	var servers []core.TargetConfig
	for _, t := range cfg.Targets {
		if t.Type != core.TargetTypeSSH || t.Host == "" {
			continue
		}
		if raw == t.ID {
			servers = []core.TargetConfig{t}
			break
		}
		if err != nil || !strings.EqualFold(spec.Host, t.Host) && (spec.IP == "" || spec.IP != t.PublicIP) {
			continue
		}
		switch spec.Kind {
		case target.KindSSH:
			if spec.Alias == "" && spec.Port == cmp.Or(t.SSHPort, 22) {
				spec.TargetID, spec.Name = t.ID, firstNonEmpty(t.Name, t.ID)
				return spec, nil
			}
		case target.KindIP, target.KindDomain:
			if spec.Port == 0 {
				servers = append(servers, t)
			}
		}
	}
	switch len(servers) {
	case 0:
		return spec, err
	case 1:
		t := servers[0]
		user, port := firstNonEmpty(t.SSHUser, collectors.DefaultSSHCollectorUser), strconv.Itoa(cmp.Or(t.SSHPort, 22))
		if spec, err = target.Resolve(user + "@" + net.JoinHostPort(t.Host, port)); err != nil {
			return target.Spec{}, err
		}
		spec.TargetID, spec.Name, spec.Raw = t.ID, firstNonEmpty(t.Name, t.ID), raw
		return spec, nil
	}
	ids := make([]string, len(servers))
	for i, t := range servers {
		ids[i] = t.ID
	}
	return target.Spec{}, fmt.Errorf("app: %s is the address of %s: name one of them instead", raw, strings.Join(ids, " and "))
}

// missionConfig returns the configuration of a mission against spec and the directory of its state. cfg is that of
// sharedConfig.
func missionConfig(cfg *core.Config, spec target.Spec, explicitStateDir, defaultSubdir string) (*core.Config, string, error) {
	if cfg == nil {
		boot, err := spec.BootstrapConfig(filepath.Join(".kyuu", defaultSubdir))
		if err != nil {
			return nil, "", err
		}
		cfg = boot
	}

	stateDir := strings.TrimSpace(explicitStateDir)
	if stateDir != "" {
		cfg.Storage.DBPath = filepath.Join(stateDir, "kyuu.db")
		cfg.Storage.VaultPath = filepath.Join(stateDir, "vault.enc")
		cfg.Storage.LedgerPath = filepath.Join(stateDir, "audit_ledger.jsonl")
	} else {
		stateDir = filepath.Dir(cfg.Storage.DBPath)
	}

	tc := spec.ToTargetConfig()
	hasTarget := false
	for i := range cfg.Targets {
		if cfg.Targets[i].ID == tc.ID || (tc.Host != "" && cfg.Targets[i].Host == tc.Host) {
			hasTarget = true
			break
		}
	}
	if !hasTarget {
		cfg.Targets = append(cfg.Targets, tc)
	}
	cfg.ApplyDefaults()
	return cfg, stateDir, nil
}

func writeIndentedJSON(w interface{ Write([]byte) (int, error) }, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// RenderDefendSummary formats a clear, scannable multi-agent defense & DFIR summary for terminal output.
func RenderDefendSummary(g GlobalOptions, r *agents.MissionReport, showTrace bool) string {
	if r == nil {
		return ""
	}
	var b strings.Builder

	caps := make([]string, 0, len(r.Target.Capabilities))
	for _, c := range r.Target.Capabilities {
		caps = append(caps, string(c))
	}
	if len(r.AssetGraph.Nodes) > 1 {
		caps = append(caps, string(agents.LevelL2Topology))
	}

	modeLine := string(r.FinalMode)
	if r.Escalated {
		modeLine = fmt.Sprintf("%s -> %s [AUTO-ESCALATED]", r.InitialMode, r.FinalMode)
	}

	// A wake answers an anomaly without a look at the host.
	hostChecked := r.FactsCount > 0 || len(r.SourceFailures) > 0

	llmLabel := "deterministic (--no-llm / playbook)"
	if r.LLMUsed {
		llmLabel = fmt.Sprintf("active (%d calls, %d tokens)", r.TokenUsage.LLMCalls, r.TokenUsage.TotalTokens)
	}

	fmt.Fprintf(&b, " KYUU defend · %s (%s)\n", ui.SanitizeCopy(firstNonEmpty(r.Target.Raw, r.Target.TargetID)), r.Target.Kind)
	fmt.Fprintf(&b, "   Target ID     %s\n", r.Target.TargetID)
	if hostChecked {
		fmt.Fprintf(&b, "   Levels        %s · %d facts\n", strings.Join(caps, ", "), r.FactsCount)
	} else {
		b.WriteString("   Host state    not checked\n")
	}
	fmt.Fprintf(&b, "   Mission mode  %s\n", modeLine)
	if hostChecked {
		fmt.Fprintf(&b, "   Zero trust    %s\n", r.ZeroTrust.Summary())
	}
	fmt.Fprintf(&b, "   Reasoning     %s\n", llmLabel)

	if len(r.DAGs) > 0 {
		fmt.Fprintf(&b, "\n Agent execution DAG · %d phase(s)\n", len(r.DAGs))
		for _, dag := range r.DAGs {
			var stageStrs []string
			for _, st := range dag.Stages {
				names := make([]string, 0, len(st.Tasks))
				for _, t := range st.Tasks {
					names = append(names, string(t.Agent))
				}
				joiner := " -> "
				if st.Parallel && len(names) > 1 {
					joiner = " || "
				}
				stageStrs = append(stageStrs, "["+strings.Join(names, joiner)+"]")
			}
			fmt.Fprintf(&b, "   Phase %d (%s): %s\n", dag.Phase, dag.RecommendedMode, strings.Join(stageStrs, " -> "))
		}
	}

	outsideOnly := r.FactsCount > 0 && !r.Target.SupportsL1()
	if outsideOnly || len(r.SourceFailures)+len(r.Unread) > 0 {
		b.WriteString("\n Not checked\n")
		for _, f := range r.SourceFailures {
			fmt.Fprintf(&b, "   - %s: %s\n", ui.SanitizeCopy(f.Label()), ui.SanitizeCopy(f.Error))
		}
		for _, u := range r.Unread {
			fmt.Fprintf(&b, "   - %s\n", ui.SanitizeCopy(u.Part))
		}
		if outsideOnly && len(r.Unread) == 0 {
			fmt.Fprintf(&b, "   - %s\n", target.UnreadInside)
		}
	}

	switch {
	case len(r.Findings) > 0 || hostChecked && len(r.SourceFailures) == 0:
		fmt.Fprintf(&b, "\n Ranked findings · %d detected\n", len(r.Findings))
	case hostChecked:
		b.WriteString("\n No findings in what was checked\n")
	}
	for i, f := range r.Findings {
		kevTag := ""
		if f.IsPublicKEV() {
			kevTag = " [PUBLIC+KEV]"
		}
		fmt.Fprintf(&b, " %2d. %s  %-9s  %-34s  %s%s\n",
			i+1, f.ShortID(), f.Severity, f.RuleID, ui.TruncateTitle(ui.SanitizeCopy(f.Title), 58), kevTag)
	}

	if len(r.AssetGraph.Nodes) > 0 {
		fmt.Fprintf(&b, "\n Discovered L2 topology · %d node(s), %d edge(s)\n", len(r.AssetGraph.Nodes), len(r.AssetGraph.Edges))
		for _, n := range r.AssetGraph.Nodes {
			addr := firstNonEmpty(n.Host, n.Address, n.ID)
			if n.Port > 0 && !strings.Contains(addr, ":") {
				addr = fmt.Sprintf("%s:%d", addr, n.Port)
			}
			fmt.Fprintf(&b, "   - %-14s %-28s (%s)\n", firstNonEmpty(n.Role, n.Kind), ui.SanitizeCopy(addr), n.ID)
		}
	}

	if r.ForensicBundle != nil && r.ForensicBundle.BundleID != "" {
		fb := r.ForensicBundle
		fmt.Fprintf(&b, "\n Sealed forensic evidence bundle\n")
		fmt.Fprintf(&b, "   Bundle ID     %s\n", fb.BundleID)
		fmt.Fprintf(&b, "   Bundle path   %s\n", fb.BundlePath)
		fmt.Fprintf(&b, "   Merkle root   %s\n", fb.MerkleRoot)
		if fb.Ed25519PubKeyFP != "" {
			fmt.Fprintf(&b, "   Ed25519 key   %s\n", fb.Ed25519PubKeyFP)
		}
		fmt.Fprintf(&b, "   Timeline      %d UTC MITRE ATT&CK event(s) · encrypted=%t · ledger=%t\n",
			len(fb.Timeline), fb.Encrypted, fb.LedgerAnchored)
	}

	if len(r.DecoyProposals) > 0 || len(r.TarpitLures) > 0 {
		fmt.Fprintf(&b, "\n Context-aware decoy proposals · %d canary, %d tarpit\n", len(r.DecoyProposals), len(r.TarpitLures))
		for i, dp := range r.DecoyProposals {
			fmt.Fprintf(&b, "   %d. %-8s  %-18s  %s\n", i+1, dp.Tier, dp.PluginID, ui.SanitizeCopy(dp.Location))
		}
		for _, lure := range r.TarpitLures {
			fmt.Fprintf(&b, "   * tarpit    %-18s  %s (%s)\n", lure.TemplateID, ui.SanitizeCopy(lure.RoutePrefix), lure.StackMatch)
		}
	}
	if r.TrapBundle != nil {
		fmt.Fprintf(&b, "\n Trap plan · %s · %s\n", ui.SanitizeCopy(r.TrapBundle.ID), placementCount(len(r.TrapBundle.Traps)))
	}
	if r.TrapBundleError != "" {
		fmt.Fprintf(&b, "\n No trap plan · %s\n", ui.SanitizeCopy(r.TrapBundleError))
	}

	if len(r.Hardening.Steps) > 0 {
		fmt.Fprintf(&b, "\n Hardening plan · %d prioritized step(s)\n", len(r.Hardening.Steps))
		for _, step := range r.Hardening.Steps {
			fmt.Fprintf(&b, "   %d. [%s] %s\n", step.Order, step.Severity, ui.SanitizeCopy(step.Title))
			for _, l := range ui.PlanLines(step.RemediationPlan) {
				if l.Command {
					l.Text = "$ " + l.Text
				}
				fmt.Fprintf(&b, "      %s\n", l.Text)
			}
		}
	}

	if len(r.Anomalies) > 0 {
		fmt.Fprintf(&b, "\n Triggering anomalies · %d bundle(s)\n", len(r.Anomalies))
		for i, a := range r.Anomalies {
			fmt.Fprintf(&b, "   %d. %-18s %-9s conf=%d  %s\n", i+1, a.Category, a.Severity, a.Confidence, ui.SanitizeCopy(a.Summary))
		}
	}

	if len(r.WAFActions) > 0 {
		fmt.Fprintf(&b, "\n Autonomous WAF actions · %d rule(s)\n", len(r.WAFActions))
		for _, wa := range r.WAFActions {
			tok := ""
			if wa.RollbackToken != "" {
				tok = " · rollback=" + wa.RollbackToken
			}
			fmt.Fprintf(&b, "   - %-12s %-18s status=%-16s rule=%s%s\n", wa.Backend, wa.Action, wa.Status, firstNonEmpty(wa.RuleID, wa.ActionID), tok)
		}
	}

	if len(r.FirewallActions) > 0 {
		fmt.Fprintf(&b, "\n Firewall hot-deploy actions · %d rule(s)\n", len(r.FirewallActions))
		for _, fa := range r.FirewallActions {
			tok := ""
			if fa.RollbackToken != "" {
				tok = " · rollback=" + fa.RollbackToken
			}
			fmt.Fprintf(&b, "   - %-22s %-20s status=%-16s backend=%s%s\n", fa.Kind, ui.SanitizeCopy(fa.Subject), fa.Status, firstNonEmpty(fa.Backend, "auto"), tok)
		}
	}

	if r.Containment != nil && (r.Containment.Triggered || len(r.Containment.Actions) > 0) {
		cs := r.Containment
		fmt.Fprintf(&b, "\n Emergency containment · mode=%s · forensic_frozen=%t\n", cs.Mode, cs.ForensicFrozen)
		if cs.ForensicBundleID != "" {
			fmt.Fprintf(&b, "   Forensic freeze   %s (merkle %s)\n", cs.ForensicBundleID, cs.ForensicMerkleRoot)
		}
		if cs.ContainScriptPath != "" {
			fmt.Fprintf(&b, "   Contain script    %s\n", cs.ContainScriptPath)
		}
		if cs.RollbackScriptPath != "" {
			fmt.Fprintf(&b, "   Rollback script   %s\n", cs.RollbackScriptPath)
		}
		for _, act := range cs.Actions {
			more := ""
			if act.Status == string(containment.StatusExecuted) {
				more = " · undo: kyuu enforce rollback " + act.RollbackToken
			} else if cs.Mode == string(containment.ModeAutoContain) {
				more = " · " + ui.SanitizeCopy(act.Reason)
			}
			fmt.Fprintf(&b, "   - %-24s %-22s status=%s%s\n", act.Kind, ui.SanitizeCopy(act.Target), act.Status, more)
		}
	}

	if showTrace && len(r.Trace) > 0 {
		fmt.Fprintf(&b, "\n Multi-agent trace · %d event(s)\n", len(r.Trace))
		for _, ev := range r.Trace {
			toolPart := ""
			if ev.Tool != "" {
				toolPart = " (" + ev.Tool + ")"
			}
			fmt.Fprintf(&b, "   #%02d [%-9s] %-20s%s %s\n", ev.Seq, ev.Agent, ev.Kind, toolPart, ui.SanitizeCopy(ev.Summary))
		}
	}

	_ = g
	return b.String()
}

func inferEphemeralLLMDefaults(rawKey string) (provider, baseURL, model string) {
	k := strings.TrimSpace(rawKey)
	if strings.HasPrefix(k, "AIza") {
		return "gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.5-flash"
	}
	return "openai", "", ""
}
