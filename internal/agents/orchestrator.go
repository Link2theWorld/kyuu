package agents

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// ErrEmptyTarget is returned when MissionRequest.Target is blank.
var ErrEmptyTarget = errors.New("agents: mission target cannot be empty")

// OrchestratorConfig configures the multi-agent Blue-Team & DFIR Orchestrator.
type OrchestratorConfig struct {
	LLM                 core.LLMConfig
	Client              llm.Client
	Providers           Providers
	Store               *store.Store
	Vault               *security.Vault
	Ledger              *security.Ledger
	CommanderMaxSteps   int
	SpecialistMaxSteps  int
	MaxCompletionTokens int
	Clock               func() time.Time
	// OnTrace follows the mission live. See BlackboardConfig.OnTrace for its limits.
	OnTrace func(TraceEvent)
	// Redactor keeps names and placeholders the same as in the conversation that started the mission. Nil starts a new one.
	Redactor *llm.Redactor
}

// levelsOf returns how much thought each specialist gives to its task.
func levelsOf(tasks []SpecialistTask) map[AgentRole]llm.Level {
	out := make(map[AgentRole]llm.Level, len(tasks))
	for _, t := range tasks {
		out[t.Agent] = t.Level
	}
	return out
}

// Orchestrator decomposes a single-target blue-team mission across six specialized agents
// over a shared Blackboard with dynamic escalation, parallel DAG stage execution,
// two-layer semantic redaction, and deterministic --no-llm fallback.
type Orchestrator struct {
	llmCfg              core.LLMConfig
	client              llm.Client
	providers           Providers
	store               *store.Store
	vault               *security.Vault
	ledger              *security.Ledger
	commanderMaxSteps   int
	specialistMaxSteps  int
	maxCompletionTokens int
	clock               func() time.Time
	onTrace             func(TraceEvent)
	redactor            *llm.Redactor
}

// NewOrchestrator constructs an Orchestrator from opts.
func NewOrchestrator(opts OrchestratorConfig) *Orchestrator {
	cmdSteps := opts.CommanderMaxSteps
	if cmdSteps <= 0 {
		cmdSteps = DefaultCommanderMaxSteps
	}
	specSteps := opts.SpecialistMaxSteps
	if specSteps <= 0 {
		specSteps = DefaultSpecialistMaxSteps
		if opts.Providers.Look != nil {
			specSteps = specialistLookMaxSteps
		}
	}
	clk := opts.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	return &Orchestrator{
		llmCfg:              opts.LLM,
		client:              opts.Client,
		providers:           opts.Providers,
		store:               opts.Store,
		vault:               opts.Vault,
		ledger:              opts.Ledger,
		commanderMaxSteps:   cmdSteps,
		specialistMaxSteps:  specSteps,
		maxCompletionTokens: opts.MaxCompletionTokens,
		clock:               clk,
		onTrace:             opts.OnTrace,
		redactor:            opts.Redactor,
	}
}

// RunMission executes end-to-end single-target multi-agent planning, parallel specialist investigation,
// dynamic DFIR/topology re-planning, hardening synthesis, emergency containment, and audit ledger anchoring.
func (o *Orchestrator) RunMission(ctx context.Context, req MissionRequest) (*MissionReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawTarget := strings.TrimSpace(req.Target)
	if rawTarget == "" {
		return nil, ErrEmptyTarget
	}

	missionClock := o.clock
	if !req.Now.IsZero() {
		fixed := req.Now.UTC()
		missionClock = func() time.Time { return fixed }
	}

	targetSpec, err := o.resolveTarget(ctx, rawTarget)
	if err != nil {
		return nil, err
	}

	bb := NewBlackboard(BlackboardConfig{
		MissionID:             req.MissionID,
		Goal:                  req.Goal,
		Target:                targetSpec,
		InitialMode:           req.InitialMode,
		FastTriage:            req.FastTriage,
		AutoDefense:           req.AutoDefense,
		CallbackURL:           req.CallbackURL,
		ContainmentMode:       req.ContainmentMode,
		EncryptForensicBundle: req.EncryptForensicBundle,
		MissionTokenBudget:    req.MissionTokenBudget,
		Clock:                 missionClock,
		OnTrace:               o.onTrace,
	})

	bb.AppendTrace(RoleCommander, TraceMissionStarted, 0, "", fmt.Sprintf("Mission %s started in mode %s", bb.MissionID(), bb.Mode()), map[string]string{
		"target_kind": string(targetSpec.Kind),
		"mode":        string(bb.Mode()),
		"fast_triage": fmt.Sprintf("%t", req.FastTriage),
	})

	if len(req.InitialFacts) > 0 {
		bb.AddFacts(RoleCommander, req.InitialFacts)
	}
	if len(req.InitialAlerts) > 0 {
		bb.AddIntrusionAlerts(RoleCommander, req.InitialAlerts)
	}
	if len(req.TrapEvents) > 0 {
		bb.AddTrapEvents(RoleCommander, req.TrapEvents)
	}
	if len(req.Anomalies) > 0 {
		bb.AddAnomalies(RoleCommander, req.Anomalies)
	}

	// Perform initial passive L0 external recon upfront unless FastTriage anomaly response was requested.
	if !req.FastTriage && o.providers.Target != nil && !bb.L0Collected() {
		l0Facts, l0Err := o.providers.Target.CollectL0(ctx, targetSpec)
		if l0Err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			bb.AppendTrace(RoleCommander, TraceToolResult, 0, "initial_l0_recon", fmt.Sprintf("initial L0 recon warning: %v", l0Err), map[string]string{
				"status": "warning",
			})
		} else {
			bb.recordUnseen(targetSpec, l0Facts)
			bb.AddFacts(RoleCommander, l0Facts)
			bb.MarkL0Collected()
		}
	}
	// Reset baseline L2 counter before Phase 1 planning so only Phase 1 specialist topology expansions trigger Phase 2 re-plan.
	_ = bb.ConsumeNewL2NodeCount()

	redactor := o.redactor
	if redactor == nil {
		redactor = llm.NewRedactor()
	}
	PreRegisterTargetIdentifiers(redactor, targetSpec)

	rt := NewAgentRuntime(RuntimeConfig{
		LLM:               o.llmCfg,
		Client:            o.client,
		Store:             o.store,
		Vault:             o.vault,
		Redactor:          redactor,
		SessionID:         nextMissionRedactionSession(bb.MissionID()),
		MaxCompletionToks: o.maxCompletionTokens,
		Clock:             missionClock,
		Language:          req.Language,
		Known:             req.Known,
		Levels:            levelsOf(req.Tasks),
		Look:              o.providers.Look,
		Lent:              o.providers.Lent,
		Permit:            o.providers.Permit,
	})

	var ledgerMu sync.Mutex
	var ledgerEntryPtr *security.LedgerEntry
	recordLedgerHook := func(entry security.LedgerEntry) {
		if entry.Seq == 0 {
			return
		}
		ledgerMu.Lock()
		cp := entry
		ledgerEntryPtr = &cp
		ledgerMu.Unlock()
	}

	run := o.runPlannedTeam
	if len(req.Tasks) > 0 {
		run = func(ctx context.Context, rt *AgentRuntime, bb *Blackboard, clock func() time.Time, ledgerHook func(security.LedgerEntry)) error {
			return o.runTasks(ctx, rt, bb, req.Tasks, clock, ledgerHook)
		}
	}
	if err := run(ctx, rt, bb, missionClock, recordLedgerHook); err != nil {
		return nil, err
	}

	// Ensure ledger entry is recorded even if ResponseAgent suffered a recovered panic before ledger write.
	ledgerMu.Lock()
	hasLedgerEntry := ledgerEntryPtr != nil
	ledgerMu.Unlock()
	if !hasLedgerEntry && o.ledger != nil {
		if entry, lErr := AppendMissionLedgerEntry(o.ledger, bb); lErr == nil && entry.Seq > 0 {
			recordLedgerHook(entry)
		}
	}

	_ = rt.PersistRedactionMap(ctx)

	completedAt := missionClock().UTC()
	bb.AppendTrace(RoleCommander, TraceMissionCompleted, 0, "", fmt.Sprintf("Mission %s completed in mode %s with %d findings", bb.MissionID(), bb.Mode(), len(bb.Findings())), map[string]string{
		"final_mode":     string(bb.Mode()),
		"findings_count": fmt.Sprintf("%d", len(bb.Findings())),
	})

	findings := bb.Findings()
	hardening := bb.HardeningPlan()
	topPush := hardening.TopPushFindings
	if len(topPush) == 0 && len(findings) > 0 {
		topPush = core.SelectTopPushFindings(findings)
	}

	var fbPtr *ForensicBundleSummary
	if fb, ok := bb.ForensicBundle(); ok {
		fbPtr = fb
	}
	var csPtr *ContainmentSummary
	if cs, ok := bb.ContainmentSummary(); ok {
		csPtr = cs
	}

	ledgerMu.Lock()
	finalLedger := ledgerEntryPtr
	ledgerMu.Unlock()

	tokUsage := bb.TokenUsage()
	return &MissionReport{
		MissionID:         bb.MissionID(),
		Goal:              bb.Goal(),
		Target:            bb.Target(),
		InitialMode:       bb.InitialMode(),
		FinalMode:         bb.Mode(),
		Escalated:         bb.Mode().Rank() > bb.InitialMode().Rank(),
		DAGs:              bb.DAGs(),
		AssetGraph:        bb.AssetGraph(),
		Stack:             bb.Stack(),
		FactsCount:        bb.FactsCount(),
		Hypotheses:        bb.Hypotheses(),
		Findings:          findings,
		TopPushFindings:   topPush,
		ZeroTrust:         bb.ZeroTrust(),
		Anomalies:         bb.Anomalies(),
		WAFActions:        bb.WAFActions(),
		FirewallActions:   bb.FirewallActions(),
		ForensicBundle:    fbPtr,
		ForensicNarrative: bb.ForensicNarrative(),
		DecoyProposals:    bb.DecoyProposals(),
		TrapBundle:        bb.TrapBundle(),
		TrapBundleError:   bb.TrapBundleError(),
		TarpitLures:       bb.TarpitLures(),
		Hardening:         hardening,
		Containment:       csPtr,
		SourceFailures:    bb.SourceFailures(),
		Unread:            bb.Unread(),
		AgentSummaries:    bb.AgentSummaries(),
		TokenUsage:        tokUsage,
		Trace:             bb.Trace(),
		LedgerEntry:       finalLedger,
		LLMUsed:           tokUsage.LLMCalls > 0,
		StartedAt:         bb.StartedAt(),
		CompletedAt:       completedAt,
	}, nil
}

// runPlannedTeam lets the commander plan, plans again when the first phase found more, and ends with the response.
func (o *Orchestrator) runPlannedTeam(ctx context.Context, rt *AgentRuntime, bb *Blackboard, clock func() time.Time, ledgerHook func(security.LedgerEntry)) error {
	// Phase 1: CommanderAgent builds initial ExecutionDAG.
	cmdPhase1 := NewCommanderAgentSpec(1)
	cmdPhase1.MaxSteps = o.commanderMaxSteps
	if _, err := rt.RunAgent(ctx, cmdPhase1, "Decompose Phase 1 blue-team defense DAG from target spec and L0 recon", bb); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}

	phase1DAG, hasDAG := bb.LatestDAG()
	if !hasDAG {
		phase1DAG = buildDeterministicCommanderDAG(bb, 1)
		bb.RecordDAG(phase1DAG, false)
	}

	// Execute all non-response specialist stages of Phase 1 first, holding ResponseAgent until after dynamic Phase 2 check.
	var deferredResponseTask *SpecialistTask
	for _, stage := range phase1DAG.Stages {
		filteredTasks := make([]SpecialistTask, 0, len(stage.Tasks))
		for _, task := range stage.Tasks {
			if task.Agent == RoleResponse {
				tc := task
				deferredResponseTask = &tc
				continue
			}
			filteredTasks = append(filteredTasks, task)
		}
		if len(filteredTasks) == 0 {
			continue
		}
		runStage := DAGStage{
			StageID:  stage.StageID,
			Parallel: stage.Parallel && len(filteredTasks) > 1,
			Tasks:    filteredTasks,
		}
		if err := o.executeDAGStage(ctx, rt, bb, runStage, clock, ledgerHook); err != nil {
			return err
		}
	}

	// Check if Phase 1 uncovered active compromise / escalated mode requiring DFIR or discovered new L2 topology nodes.
	// In FastTriage mode on non-L1 (external/edge-only) targets, skip Phase 2 host DFIR replanning so WAF/firewall defense runs immediately.
	needsPhase2Forensics := (bb.HasActiveCompromise() || bb.Mode() != ModePostureDefense) && !bb.IsAgentCompleted(RoleForensics)
	if bb.FastTriage() && !bb.Target().SupportsL1() {
		needsPhase2Forensics = false
	}
	needsPhase2L2 := bb.NewL2NodeCount() > 0

	if needsPhase2Forensics || needsPhase2L2 {
		cmdPhase2 := NewCommanderAgentSpec(2)
		cmdPhase2.MaxSteps = o.commanderMaxSteps
		if _, err := rt.RunAgent(ctx, cmdPhase2, "Dynamically re-plan Phase 2 specialist assignments for compromise escalation and L2 topology expansion", bb); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}

		if phase2DAG, ok := bb.LatestDAG(); ok && phase2DAG.Phase >= 2 {
			for _, stage := range phase2DAG.Stages {
				filteredTasks := make([]SpecialistTask, 0, len(stage.Tasks))
				for _, task := range stage.Tasks {
					if task.Agent == RoleResponse {
						tc := task
						deferredResponseTask = &tc
						continue
					}
					filteredTasks = append(filteredTasks, task)
				}
				if len(filteredTasks) == 0 {
					continue
				}
				runStage := DAGStage{
					StageID:  stage.StageID,
					Parallel: stage.Parallel && len(filteredTasks) > 1,
					Tasks:    filteredTasks,
				}
				if err := o.executeDAGStage(ctx, rt, bb, runStage, clock, ledgerHook); err != nil {
					return err
				}
			}
		}
	}

	// Consolidated Zero Trust Evaluation: run a single pass over all accumulated facts and findings
	// so multi-agent findings in the same Zero Trust law sum deductions and preserve all FindingIDs.
	o.reconcileZeroTrust(ctx, bb, bb.Target(), clock)

	// Final Stage: Run ResponseAgent to synthesize conflict-checked hardening plan, execute autonomous WAF/firewall defense, invoke emergency containment, and anchor Ledger.
	respObjective := "Synthesize conflict-checked Top-5 + KEV+Public hardening plan and evaluate emergency containment"
	if bb.HasActiveAnomaly() {
		respObjective = "Mitigate active anomaly evidence via policy-gated WAF rule modification and firewall hot-deployment, synthesize hardening plan, and evaluate containment"
	}
	if deferredResponseTask != nil && strings.TrimSpace(deferredResponseTask.Objective) != "" {
		respObjective = deferredResponseTask.Objective
	}
	finalStage := DAGStage{
		StageID:  "final-response",
		Parallel: false,
		Tasks: []SpecialistTask{
			{
				Agent:     RoleResponse,
				Objective: respObjective,
			},
		},
	}
	return o.executeDAGStage(ctx, rt, bb, finalStage, clock, ledgerHook)
}

// runTasks runs only the specialists that tasks names. They work side by side when they can look at the servers
// themselves. Otherwise forensics and deception build on what surface and identity find, so they go second. Response
// goes last.
func (o *Orchestrator) runTasks(ctx context.Context, rt *AgentRuntime, bb *Blackboard, tasks []SpecialistTask, clock func() time.Time, ledgerHook func(security.LedgerEntry)) error {
	byRole := make(map[AgentRole]SpecialistTask, len(tasks))
	for _, t := range tasks {
		if t.Agent.IsSpecialist() {
			byRole[t.Agent] = t
		}
	}
	stage := func(id string, roles ...AgentRole) []DAGStage {
		st := DAGStage{StageID: id}
		for _, role := range roles {
			if t, ok := byRole[role]; ok {
				st.Tasks = append(st.Tasks, t)
			}
		}
		if len(st.Tasks) == 0 {
			return nil
		}
		st.Parallel = len(st.Tasks) > 1
		return []DAGStage{st}
	}
	first, second := []AgentRole{RoleSurface, RoleIdentity, RoleCode, RoleGuard, RoleReport}, []AgentRole{RoleForensics, RoleDeception}
	if rt.LLMEnabled() && rt.look != nil {
		first, second = append(first, second...), nil
	}
	stages := append(stage("look", first...), stage("dig", second...)...)
	stages = append(stages, stage("respond", RoleResponse)...)
	bb.RecordDAG(ExecutionDAG{Phase: 1, RecommendedMode: bb.Mode(), Reason: "The specialists that the request needs", Stages: stages}, false)
	for _, st := range stages {
		if err := o.executeDAGStage(ctx, rt, bb, st, clock, ledgerHook); err != nil {
			return err
		}
	}
	o.reconcileZeroTrust(ctx, bb, bb.Target(), clock)
	return ctx.Err()
}

func (o *Orchestrator) executeDAGStage(
	ctx context.Context,
	rt *AgentRuntime,
	bb *Blackboard,
	stage DAGStage,
	clock func() time.Time,
	ledgerHook func(security.LedgerEntry),
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(stage.Tasks) == 0 {
		return nil
	}

	runSingleTask := func(stageCtx context.Context, task SpecialistTask) error {
		defer func() {
			if rec := recover(); rec != nil {
				msg := fmt.Sprintf("recovered panic in %s specialist: %v", task.Agent, rec)
				bb.AppendTrace(task.Agent, TracePanicRecovered, 0, "", msg, map[string]string{
					"stage_id": stage.StageID,
					"panic":    fmt.Sprintf("%v", rec),
				})
				bb.recordAgentFailure(task.Agent, errors.New(msg))
			}
		}()

		spec, ok := o.buildSpecialistSpec(task.Agent, clock, ledgerHook)
		if !ok {
			return nil
		}
		_, err := rt.RunAgent(stageCtx, spec, task.Objective, bb)
		if err != nil {
			if stageCtx.Err() != nil {
				return stageCtx.Err()
			}
			bb.recordAgentFailure(task.Agent, err)
		}
		return nil
	}

	if !stage.Parallel || len(stage.Tasks) == 1 {
		for _, task := range stage.Tasks {
			if err := runSingleTask(ctx, task); err != nil {
				return err
			}
		}
		return ctx.Err()
	}

	stageCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for _, task := range stage.Tasks {
		t := task
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runSingleTask(stageCtx, t); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				errMu.Unlock()
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func (o *Orchestrator) buildSpecialistSpec(
	role AgentRole,
	clock func() time.Time,
	ledgerHook func(security.LedgerEntry),
) (AgentSpec, bool) {
	var spec AgentSpec
	switch role {
	case RoleSurface:
		spec = NewSurfaceAgentSpec(o.providers, clock)
	case RoleIdentity:
		spec = NewIdentityAgentSpec(o.providers, clock)
	case RoleDeception:
		spec = NewDeceptionAgentSpec(o.providers)
	case RoleForensics:
		spec = NewForensicsAgentSpec(o.providers)
	case RoleResponse:
		spec = NewResponseAgentSpec(o.providers, o.ledger, ledgerHook)
	case RoleCode, RoleGuard, RoleReport:
		if o.providers.Lent == nil || o.providers.Permit == nil || len(o.providers.Lent(role, nil)) == 0 {
			return AgentSpec{}, false
		}
		spec = lentAgentSpec(role)
	default:
		return AgentSpec{}, false
	}
	spec.MaxSteps = o.specialistMaxSteps
	if role == RoleResponse && (o.providers.WAF != nil || o.providers.Firewall != nil) && spec.MaxSteps < 6 {
		spec.MaxSteps = 6
	}
	return spec, true
}

func (o *Orchestrator) reconcileZeroTrust(ctx context.Context, bb *Blackboard, targetSpec TargetSpec, clock func() time.Time) {
	if o.providers.Rules == nil {
		return
	}
	facts := bb.Facts()
	findings := bb.Findings()
	if len(facts) == 0 && len(findings) == 0 {
		return
	}
	res, err := o.providers.Rules.EvaluateFacts(ctx, RuleAuditRequest{
		Target:           targetSpec,
		Facts:            facts,
		ExistingFindings: findings,
		Modules:          []string{"zerotrust"},
		Now:              clock().UTC(),
	})
	if err != nil {
		return
	}
	if len(res.Findings) > 0 {
		bb.AddFindings(RoleCommander, res.Findings)
	}
	if res.ZeroTrust.AssessedCount > 0 {
		bb.ReplaceZeroTrust(res.ZeroTrust)
	}
}

func (o *Orchestrator) resolveTarget(ctx context.Context, raw string) (TargetSpec, error) {
	if o.providers.Target != nil {
		return o.providers.Target.ResolveTarget(ctx, raw)
	}
	return fallbackResolveTarget(raw), nil
}

func fallbackResolveTarget(raw string) TargetSpec {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "local") {
		return TargetSpec{
			Raw:          trimmed,
			TargetID:     "local",
			Kind:         TargetKindLocal,
			Host:         "local",
			Capabilities: []CollectionLevel{LevelL1Host},
		}
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") || strings.HasPrefix(trimmed, "~/") {
		return TargetSpec{
			Raw:          trimmed,
			TargetID:     "local-target",
			Kind:         TargetKindLocal,
			LocalPath:    trimmed,
			Capabilities: []CollectionLevel{LevelL1Host},
		}
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ssh://") {
		if u, err := url.Parse(trimmed); err == nil {
			user := ""
			if u.User != nil {
				user = u.User.Username()
			}
			return TargetSpec{
				Raw:          trimmed,
				TargetID:     firstNonEmpty(u.Hostname(), "ssh-target"),
				Kind:         TargetKindSSH,
				Scheme:       "ssh",
				Host:         u.Hostname(),
				SSHUser:      user,
				Capabilities: []CollectionLevel{LevelL0External, LevelL1Host},
			}
		}
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil {
			return TargetSpec{
				Raw:          trimmed,
				TargetID:     firstNonEmpty(u.Hostname(), "url-target"),
				Kind:         TargetKindURL,
				Scheme:       u.Scheme,
				Host:         u.Hostname(),
				Capabilities: []CollectionLevel{LevelL0External},
			}
		}
	}
	if at := strings.IndexByte(trimmed, '@'); at > 0 {
		user := trimmed[:at]
		hostPort := trimmed[at+1:]
		host := hostPort
		if colon := strings.LastIndexByte(hostPort, ':'); colon > 0 {
			host = hostPort[:colon]
		}
		return TargetSpec{
			Raw:          trimmed,
			TargetID:     firstNonEmpty(host, "ssh-target"),
			Kind:         TargetKindSSH,
			Host:         host,
			SSHUser:      user,
			Capabilities: []CollectionLevel{LevelL0External, LevelL1Host},
		}
	}
	if _, err := netip.ParsePrefix(trimmed); err == nil {
		return TargetSpec{
			Raw:          trimmed,
			TargetID:     "cidr-target",
			Kind:         TargetKindCIDR,
			Host:         trimmed,
			Capabilities: []CollectionLevel{LevelL0External},
		}
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return TargetSpec{
			Raw:          trimmed,
			TargetID:     trimmed,
			Kind:         TargetKindIP,
			Host:         trimmed,
			Capabilities: []CollectionLevel{LevelL0External},
		}
	}
	return TargetSpec{
		Raw:          trimmed,
		TargetID:     trimmed,
		Kind:         TargetKindDomain,
		Host:         trimmed,
		Capabilities: []CollectionLevel{LevelL0External},
	}
}
