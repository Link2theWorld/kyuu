package agents

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// HypothesisStatus tracks the lifecycle of an investigative claim on the blackboard.
type HypothesisStatus string

const (
	HypothesisOpen      HypothesisStatus = "open"
	HypothesisConfirmed HypothesisStatus = "confirmed"
	HypothesisRefuted   HypothesisStatus = "refuted"
)

// Valid reports whether s is open, confirmed, or refuted.
func (s HypothesisStatus) Valid() bool {
	switch s {
	case HypothesisOpen, HypothesisConfirmed, HypothesisRefuted:
		return true
	default:
		return false
	}
}

// Hypothesis records a structured blue-team investigative hypothesis authored or updated by an agent.
type Hypothesis struct {
	ID                   string           `json:"id"`
	Author               AgentRole        `json:"author"`
	Claim                string           `json:"claim"`
	Status               HypothesisStatus `json:"status"`
	SupportingFactIDs    []string         `json:"supporting_fact_ids,omitempty"`
	SupportingFindingIDs []string         `json:"supporting_finding_ids,omitempty"`
	MITRETechniques      []string         `json:"mitre_techniques,omitempty"`
	UpdatedAt            time.Time        `json:"updated_at"`
}

// AgentTokenUsage tracks LLM token consumption and deterministic fallback statistics for a single agent role.
type AgentTokenUsage struct {
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	TotalTokens      int    `json:"total_tokens"`
	Calls            int    `json:"calls"`
	FallbackUsed     bool   `json:"fallback_used"`
	FallbackReason   string `json:"fallback_reason,omitempty"`
}

// MissionTokenUsage aggregates token usage across all agents in a mission run.
type MissionTokenUsage struct {
	PromptTokens      int                           `json:"prompt_tokens"`
	CompletionTokens  int                           `json:"completion_tokens"`
	TotalTokens       int                           `json:"total_tokens"`
	LLMCalls          int                           `json:"llm_calls"`
	BudgetExhausted   bool                          `json:"budget_exhausted"`
	FallbackTriggered bool                          `json:"fallback_triggered"`
	FallbackReasons   []string                      `json:"fallback_reasons,omitempty"`
	ByAgent           map[AgentRole]AgentTokenUsage `json:"by_agent,omitempty"`
}

// TraceEventKind categorizes chronological audit trace events on the blackboard.
type TraceEventKind string

const (
	TraceMissionStarted    TraceEventKind = "mission_started"
	TraceDAGPlanned        TraceEventKind = "dag_planned"
	TraceDAGReplanned      TraceEventKind = "dag_replanned"
	TraceModeEscalated     TraceEventKind = "mode_escalated"
	TraceAgentStarted      TraceEventKind = "agent_started"
	TraceLLMDecision       TraceEventKind = "llm_decision"
	TraceToolCalled        TraceEventKind = "tool_called"
	TraceToolResult        TraceEventKind = "tool_result"
	TraceHypothesisUpdated TraceEventKind = "hypothesis_updated"
	TraceFallbackActivated TraceEventKind = "fallback_activated"
	TraceAgentCompleted    TraceEventKind = "agent_completed"
	TracePanicRecovered    TraceEventKind = "panic_recovered"
	TraceMissionCompleted  TraceEventKind = "mission_completed"
)

// TraceEvent records one immutable chronological event in the multi-agent execution trace.
type TraceEvent struct {
	Seq       uint64            `json:"seq"`
	Timestamp time.Time         `json:"timestamp"`
	Agent     AgentRole         `json:"agent"`
	Kind      TraceEventKind    `json:"kind"`
	Step      int               `json:"step,omitempty"`
	Tool      string            `json:"tool,omitempty"`
	Summary   string            `json:"summary"`
	Details   map[string]string `json:"details,omitempty"`
}

// BlackboardConfig initializes a thread-safe shared Blackboard for one mission.
type BlackboardConfig struct {
	MissionID             string
	Goal                  string
	Target                TargetSpec
	InitialMode           MissionMode
	FastTriage            bool
	AutoDefense           AutoDefensePolicy
	CallbackURL           string
	ContainmentMode       string
	EncryptForensicBundle bool
	MissionTokenBudget    int
	Clock                 func() time.Time
	// OnTrace receives each trace event as it is recorded. It runs under the blackboard lock, so it
	// must return quickly and must not call the Blackboard.
	OnTrace func(TraceEvent)
}

// Blackboard coordinates concurrent specialist agents over shared facts, topology, hypotheses,
// findings, DFIR artifacts, deception proposals, containment outcomes, and chronological trace events.
type Blackboard struct {
	mu sync.RWMutex

	missionID          string
	goal               string
	target             TargetSpec
	callbackURL        string
	containmentMode    string
	encryptForensics   bool
	missionTokenBudget int
	clock              func() time.Time
	onTrace            func(TraceEvent)
	startedAt          time.Time

	initialMode MissionMode
	mode        MissionMode

	assetGraph           AssetGraph
	knownNodeIDs         map[string]int
	knownEdgeKeys        map[string]bool
	newL2NodesSincePlan  int
	l0Collected          bool
	l1Collected          bool
	failures             []core.SourceFailure
	activeCompromiseFlag bool

	facts        []core.Fact
	factIndex    map[string]int
	hypotheses   []Hypothesis
	hypIndex     map[string]int
	findings     []core.Finding
	findingIndex map[string]int
	zeroTrust    core.ZeroTrustScore

	alerts     []core.IntrusionAlert
	trapEvents []core.TrapTriggerEvent
	anomalies  []AnomalySummary
	fastTriage bool
	autoDef    AutoDefensePolicy
	stack      StackFingerprint

	wafActions      []WAFRuleResult
	firewallActions []FirewallDeployResult

	forensicSnap      *ForensicSnapshotSummary
	forensicAnalysis  *ForensicAnalysis
	forensicBundle    *ForensicBundleSummary
	forensicNarrative string

	decoyProposals  []DecoyProposal
	decoyIndex      map[string]int
	trapBundle      *core.TrapBundle
	trapBundleError string
	tarpitLures     []TarpitLureRecommendation

	hardening   HardeningPlan
	containment *ContainmentSummary

	dags            []ExecutionDAG
	completedAgents map[AgentRole]bool
	agentSummaries  map[AgentRole]string
	tokenUsage      MissionTokenUsage
	trace           []TraceEvent
	traceSeq        uint64
}

// NewBlackboard constructs an initialized thread-safe Blackboard.
func NewBlackboard(cfg BlackboardConfig) *Blackboard {
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	now := clk().UTC()
	mode := cfg.InitialMode
	if !mode.Valid() {
		mode = ModePostureDefense
	}
	missionID := strings.TrimSpace(cfg.MissionID)
	if missionID == "" {
		targetID := strings.TrimSpace(cfg.Target.TargetID)
		if targetID == "" {
			targetID = "target"
		}
		missionID = fmt.Sprintf("mission-%s-%d", targetID, now.UnixNano())
	}
	goal := strings.TrimSpace(cfg.Goal)
	if goal == "" {
		goal = fmt.Sprintf("Blue-team defense and DFIR assessment for %s", firstNonEmpty(cfg.Target.Raw, cfg.Target.Host, cfg.Target.TargetID))
	}

	bb := &Blackboard{
		missionID:          missionID,
		goal:               goal,
		target:             cloneTargetSpec(cfg.Target),
		fastTriage:         cfg.FastTriage,
		autoDef:            cfg.AutoDefense,
		callbackURL:        strings.TrimSpace(cfg.CallbackURL),
		containmentMode:    strings.TrimSpace(cfg.ContainmentMode),
		encryptForensics:   cfg.EncryptForensicBundle,
		missionTokenBudget: cfg.MissionTokenBudget,
		clock:              clk,
		onTrace:            cfg.OnTrace,
		startedAt:          now,
		initialMode:        mode,
		mode:               mode,
		assetGraph: AssetGraph{
			RootTargetID: cfg.Target.TargetID,
		},
		knownNodeIDs:    make(map[string]int),
		knownEdgeKeys:   make(map[string]bool),
		factIndex:       make(map[string]int),
		hypIndex:        make(map[string]int),
		findingIndex:    make(map[string]int),
		zeroTrust:       core.CalculateZeroTrustScore(nil),
		decoyIndex:      make(map[string]int),
		completedAgents: make(map[AgentRole]bool),
		agentSummaries:  make(map[AgentRole]string),
		tokenUsage: MissionTokenUsage{
			ByAgent: make(map[AgentRole]AgentTokenUsage),
		},
	}

	// Seed root asset node from TargetSpec when TargetID or Host is present.
	rootID := firstNonEmpty(cfg.Target.TargetID, cfg.Target.Host, cfg.Target.Raw)
	if rootID != "" {
		rootNode := AssetNode{
			ID:        rootID,
			Kind:      string(cfg.Target.Kind),
			Host:      cfg.Target.Host,
			Port:      cfg.Target.Port,
			Role:      "root_target",
			Internal:  cfg.Target.Kind == TargetKindLocal || cfg.Target.Kind == TargetKindFixture,
			Reachable: true,
		}
		bb.knownNodeIDs[rootNode.ID] = 0
		bb.assetGraph.Nodes = append(bb.assetGraph.Nodes, rootNode)
	}
	return bb
}

func (b *Blackboard) nowUTC() time.Time {
	return b.clock().UTC()
}

// MissionID returns the unique mission identifier.
func (b *Blackboard) MissionID() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.missionID
}

// Goal returns the mission objective string.
func (b *Blackboard) Goal() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.goal
}

// StartedAt returns the UTC start timestamp of the mission.
func (b *Blackboard) StartedAt() time.Time {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.startedAt
}

// Target returns a copy of the resolved TargetSpec.
func (b *Blackboard) Target() TargetSpec {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return cloneTargetSpec(b.target)
}

// CallbackURL returns the configured canary callback URL, if any.
func (b *Blackboard) CallbackURL() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.callbackURL
}

// ContainmentMode returns the requested containment policy mode override, if any.
func (b *Blackboard) ContainmentMode() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.containmentMode
}

// EncryptForensicBundle reports whether sealed DFIR bundles should be encrypted via Vault.
func (b *Blackboard) EncryptForensicBundle() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.encryptForensics
}

// MissionTokenBudget returns the per-mission token ceiling (0 = unlimited).
func (b *Blackboard) MissionTokenBudget() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.missionTokenBudget
}

// InitialMode returns the mission mode at start before any dynamic escalation.
func (b *Blackboard) InitialMode() MissionMode {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.initialMode
}

// Mode returns the current (potentially auto-escalated) MissionMode.
func (b *Blackboard) Mode() MissionMode {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.mode
}

// EscalateMode elevates MissionMode if targetMode outranks the current mode, recording a TraceModeEscalated event.
// Returns true if an escalation occurred.
func (b *Blackboard) EscalateMode(targetMode MissionMode, actor AgentRole, reason string) bool {
	if !targetMode.Valid() {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.escalateModeLocked(targetMode, actor, reason)
}

func (b *Blackboard) escalateModeLocked(targetMode MissionMode, actor AgentRole, reason string) bool {
	if targetMode.Rank() <= b.mode.Rank() {
		return false
	}
	prev := b.mode
	b.mode = targetMode
	if targetMode == ModeEmergencyIR {
		b.activeCompromiseFlag = true
	}
	b.appendTraceLocked(actor, TraceModeEscalated, 0, "", fmt.Sprintf("Mission mode escalated from %s to %s: %s", prev, targetMode, reason), map[string]string{
		"previous_mode": string(prev),
		"new_mode":      string(targetMode),
		"reason":        reason,
	})
	return true
}

// AppendTrace appends a chronological TraceEvent to the blackboard audit log.
func (b *Blackboard) AppendTrace(agent AgentRole, kind TraceEventKind, step int, tool, summary string, details map[string]string) TraceEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.appendTraceLocked(agent, kind, step, tool, summary, details)
}

func (b *Blackboard) appendTraceLocked(agent AgentRole, kind TraceEventKind, step int, tool, summary string, details map[string]string) TraceEvent {
	b.traceSeq++
	var copied map[string]string
	if len(details) > 0 {
		copied = make(map[string]string, len(details))
		for k, v := range details {
			copied[k] = v
		}
	}
	ev := TraceEvent{
		Seq:       b.traceSeq,
		Timestamp: b.nowUTC(),
		Agent:     agent,
		Kind:      kind,
		Step:      step,
		Tool:      strings.TrimSpace(tool),
		Summary:   strings.TrimSpace(summary),
		Details:   copied,
	}
	b.trace = append(b.trace, ev)
	if b.onTrace != nil {
		b.onTrace(ev)
	}
	return ev
}

// Trace returns a copy of all recorded chronological TraceEvents.
func (b *Blackboard) Trace() []TraceEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]TraceEvent, len(b.trace))
	for i, ev := range b.trace {
		evCopy := ev
		if len(ev.Details) > 0 {
			evCopy.Details = make(map[string]string, len(ev.Details))
			for k, v := range ev.Details {
				evCopy.Details[k] = v
			}
		}
		out[i] = evCopy
	}
	return out
}

// MarkL0Collected flags that initial or SurfaceAgent L0 external collection has run.
func (b *Blackboard) MarkL0Collected() {
	b.mu.Lock()
	b.l0Collected = true
	b.mu.Unlock()
}

// L0Collected reports whether L0 external facts have been collected.
func (b *Blackboard) L0Collected() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.l0Collected
}

// Collectors of the failures that RecordSourceFailure gets for the target of the mission.
const (
	CollectorOutside = "outside view"
	CollectorHost    = "host"
)

// RecordSourceFailure records something the mission could not look at. A repeated failure counts once.
func (b *Blackboard) RecordSourceFailure(f core.SourceFailure) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Contains(b.failures, f) {
		b.failures = append(b.failures, f)
	}
}

// recordAgentFailure records an agent that gave up, unless its cause is recorded already.
func (b *Blackboard) recordAgentFailure(role AgentRole, err error) {
	f := core.NewSourceFailure("agent", string(role), "", err)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, have := range b.failures {
		if strings.Contains(f.Error, have.Error) {
			return
		}
	}
	b.failures = append(b.failures, f)
}

// SourceFailures returns what the mission could not look at.
func (b *Blackboard) SourceFailures() []core.SourceFailure {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.Clone(b.failures)
}

// Unread returns the parts of the inspected hosts that the collector had no access to, and those that the
// forensic snapshot of a collected host has no data on.
func (b *Blackboard) Unread() []core.UnreadPart {
	b.mu.RLock()
	defer b.mu.RUnlock()
	parts := core.UnreadParts(b.facts)
	if b.l1Collected && b.forensicSnap != nil {
		for _, part := range b.forensicSnap.Unread {
			parts = append(parts, core.UnreadPart{TargetID: b.forensicSnap.TargetID, Part: part})
		}
	}
	return parts
}

// recordUnseen records the targets in facts that gave no answer or no list of listening ports.
func (b *Blackboard) recordUnseen(target TargetSpec, facts []core.Fact) {
	for _, f := range facts {
		if why := core.HostUnreached(f); why != "" {
			b.RecordSourceFailure(core.NewSourceFailure(core.SourceKindTarget, target.Raw, CollectorOutside, errors.New(why)))
		}
		if core.SocketsUncollected(f) {
			b.RecordSourceFailure(core.NewSourceFailure(core.SourceKindTarget, target.Raw, CollectorHost, core.ErrSocketsNotRead))
		}
	}
}

// MarkL1Collected flags that L1 host collection has run.
func (b *Blackboard) MarkL1Collected() {
	b.mu.Lock()
	b.l1Collected = true
	b.mu.Unlock()
}

// L1Collected reports whether L1 host collection has run.
func (b *Blackboard) L1Collected() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.l1Collected
}

// AddFacts sanitizes and deduplicates facts onto the blackboard, extracts stack cues,
// and auto-escalates MissionMode if structured compromise indicators are present.
func (b *Blackboard) AddFacts(actor AgentRole, incoming []core.Fact) int {
	if len(incoming) == 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	added := 0
	for _, raw := range incoming {
		f := raw
		f.Data = core.SanitizeEvidence(f.Data)
		if f.ContentHash == "" {
			f.ContentHash = core.ComputeContentHash(f.Kind, f.Key, f.Data)
		}
		if f.ID == "" {
			f.ID = core.ComputeFingerprint(f.Collector+":"+f.TargetID, f.Kind, f.Key)
		}
		if f.CollectedAt.IsZero() {
			f.CollectedAt = b.nowUTC()
		}
		dedupKey := f.TargetID + "\x00" + f.Kind + "\x00" + f.Key + "\x00" + f.ContentHash
		if _, exists := b.factIndex[dedupKey]; exists {
			continue
		}
		b.factIndex[dedupKey] = len(b.facts)
		b.facts = append(b.facts, cloneFact(f))
		added++

		b.absorbStackFromFactLocked(f)
		if mode, reason := detectFactCompromiseMode(f); mode.Valid() {
			if mode == ModeEmergencyIR {
				b.activeCompromiseFlag = true
			}
			b.escalateModeLocked(mode, actor, reason)
		}
	}
	return added
}

// Facts returns a deep copy of all deduplicated facts on the blackboard.
func (b *Blackboard) Facts() []core.Fact {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]core.Fact, len(b.facts))
	for i, f := range b.facts {
		out[i] = cloneFact(f)
	}
	return out
}

// FactsCount returns the number of deduplicated facts currently on the blackboard.
func (b *Blackboard) FactsCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.facts)
}

// MergeAssetGraph merges discovered L2 AssetNodes and AssetEdges onto the blackboard,
// returning newly discovered AssetNodes.
func (b *Blackboard) MergeAssetGraph(graph AssetGraph) []AssetNode {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.assetGraph.RootTargetID == "" && graph.RootTargetID != "" {
		b.assetGraph.RootTargetID = graph.RootTargetID
	}

	var addedNodes []AssetNode
	for _, n := range graph.Nodes {
		nodeCopy := cloneAssetNode(n)
		if nodeCopy.ID == "" {
			nodeCopy.ID = fmt.Sprintf("%s:%s:%d", nodeCopy.Kind, firstNonEmpty(nodeCopy.Host, nodeCopy.Address), nodeCopy.Port)
		}
		if idx, exists := b.knownNodeIDs[nodeCopy.ID]; exists {
			// Enrich any missing fields without counting as a brand-new node.
			existing := b.assetGraph.Nodes[idx]
			if existing.Address == "" && nodeCopy.Address != "" {
				existing.Address = nodeCopy.Address
			}
			if existing.Host == "" && nodeCopy.Host != "" {
				existing.Host = nodeCopy.Host
			}
			if existing.Role == "" && nodeCopy.Role != "" {
				existing.Role = nodeCopy.Role
			}
			if len(nodeCopy.Metadata) > 0 {
				if existing.Metadata == nil {
					existing.Metadata = make(map[string]string, len(nodeCopy.Metadata))
				}
				for k, v := range nodeCopy.Metadata {
					if _, ok := existing.Metadata[k]; !ok {
						existing.Metadata[k] = v
					}
				}
			}
			b.assetGraph.Nodes[idx] = existing
			continue
		}
		b.knownNodeIDs[nodeCopy.ID] = len(b.assetGraph.Nodes)
		b.assetGraph.Nodes = append(b.assetGraph.Nodes, nodeCopy)
		b.newL2NodesSincePlan++
		addedNodes = append(addedNodes, cloneAssetNode(nodeCopy))
	}

	for _, e := range graph.Edges {
		edgeKey := fmt.Sprintf("%s->%s:%s:%d", e.FromID, e.ToID, e.Relation, e.Port)
		if b.knownEdgeKeys[edgeKey] {
			continue
		}
		b.knownEdgeKeys[edgeKey] = true
		b.assetGraph.Edges = append(b.assetGraph.Edges, e)
	}

	return addedNodes
}

// AssetGraph returns a deep copy of the discovered L2 asset topology.
func (b *Blackboard) AssetGraph() AssetGraph {
	b.mu.RLock()
	defer b.mu.RUnlock()
	nodes := make([]AssetNode, len(b.assetGraph.Nodes))
	for i, n := range b.assetGraph.Nodes {
		nodes[i] = cloneAssetNode(n)
	}
	edges := make([]AssetEdge, len(b.assetGraph.Edges))
	copy(edges, b.assetGraph.Edges)
	return AssetGraph{
		RootTargetID: b.assetGraph.RootTargetID,
		Nodes:        nodes,
		Edges:        edges,
	}
}

// ConsumeNewL2NodeCount returns and resets the count of L2 nodes discovered since the last Commander plan.
func (b *Blackboard) ConsumeNewL2NodeCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.newL2NodesSincePlan
	b.newL2NodesSincePlan = 0
	return n
}

// NewL2NodeCount returns the number of L2 nodes discovered since the last Commander plan without resetting it.
func (b *Blackboard) NewL2NodeCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.newL2NodesSincePlan
}

// UpsertHypothesis inserts or updates an investigative hypothesis on the blackboard and records a TraceEvent.
func (b *Blackboard) UpsertHypothesis(actor AgentRole, h Hypothesis) Hypothesis {
	b.mu.Lock()
	defer b.mu.Unlock()

	claim := strings.TrimSpace(h.Claim)
	status := h.Status
	if !status.Valid() {
		status = HypothesisOpen
	}
	id := strings.TrimSpace(h.ID)
	if id == "" {
		sum := core.ComputeFingerprint(string(actor), claim, "")
		id = "HYP-" + strings.ToUpper(sum[:8])
	}

	now := b.nowUTC()
	if idx, exists := b.hypIndex[id]; exists {
		cur := b.hypotheses[idx]
		if claim != "" {
			cur.Claim = claim
		}
		cur.Status = status
		cur.SupportingFactIDs = mergeUniqueStrings(cur.SupportingFactIDs, h.SupportingFactIDs)
		cur.SupportingFindingIDs = mergeUniqueStrings(cur.SupportingFindingIDs, h.SupportingFindingIDs)
		cur.MITRETechniques = mergeUniqueStrings(cur.MITRETechniques, h.MITRETechniques)
		cur.UpdatedAt = now
		b.hypotheses[idx] = cur
		b.appendTraceLocked(actor, TraceHypothesisUpdated, 0, "", fmt.Sprintf("Hypothesis %s [%s]: %s", cur.ID, cur.Status, cur.Claim), map[string]string{
			"hypothesis_id": cur.ID,
			"status":        string(cur.Status),
		})
		return cloneHypothesis(cur)
	}

	created := Hypothesis{
		ID:                   id,
		Author:               actor,
		Claim:                claim,
		Status:               status,
		SupportingFactIDs:    mergeUniqueStrings(nil, h.SupportingFactIDs),
		SupportingFindingIDs: mergeUniqueStrings(nil, h.SupportingFindingIDs),
		MITRETechniques:      mergeUniqueStrings(nil, h.MITRETechniques),
		UpdatedAt:            now,
	}
	b.hypIndex[id] = len(b.hypotheses)
	b.hypotheses = append(b.hypotheses, created)
	b.appendTraceLocked(actor, TraceHypothesisUpdated, 0, "", fmt.Sprintf("Hypothesis %s [%s]: %s", created.ID, created.Status, created.Claim), map[string]string{
		"hypothesis_id": created.ID,
		"status":        string(created.Status),
	})
	return cloneHypothesis(created)
}

// Hypotheses returns a copy of all recorded hypotheses in creation order.
func (b *Blackboard) Hypotheses() []Hypothesis {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Hypothesis, len(b.hypotheses))
	for i, h := range b.hypotheses {
		out[i] = cloneHypothesis(h)
	}
	return out
}

// AddFindings sanitizes, fingerprints, deduplicates, and deterministically ranks findings on the blackboard.
// Existing deterministic findings can never be suppressed or downgraded in severity/reachability.
func (b *Blackboard) AddFindings(actor AgentRole, incoming []core.Finding) int {
	if len(incoming) == 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	added := 0
	now := b.nowUTC()
	for _, raw := range incoming {
		f := cloneFinding(raw)
		f.SetEvidence(f.Evidence)
		f.EnsureFingerprint("")
		if !f.Status.Valid() {
			f.Status = core.StatusNew
		}
		if f.FirstSeenAt.IsZero() {
			f.FirstSeenAt = now
		}
		if f.LastSeenAt.IsZero() {
			f.LastSeenAt = now
		}

		if idx, exists := b.findingIndex[f.Fingerprint]; exists {
			cur := b.findings[idx]
			// Never downgrade deterministic severity or reachability; only enrich missing fields / attack paths.
			if f.Severity.Weight() > cur.Severity.Weight() {
				cur.Severity = f.Severity
			}
			if f.Reachability.Level.RankWeight() > cur.Reachability.Level.RankWeight() {
				cur.Reachability = f.Reachability
			}
			if len(f.AttackPath) > len(cur.AttackPath) {
				cur.AttackPath = append([]string(nil), f.AttackPath...)
			}
			if cur.Remediation.TemplateID == "" && f.Remediation.TemplateID != "" {
				cur.Remediation = f.Remediation
			}
			if cur.Explanation == "" && f.Explanation != "" {
				cur.Explanation = f.Explanation
			}
			if cur.AIExplanation == "" && f.AIExplanation != "" {
				cur.AIExplanation = f.AIExplanation
			}
			b.findings[idx] = cur
		} else {
			b.findingIndex[f.Fingerprint] = len(b.findings)
			b.findings = append(b.findings, f)
			added++
		}

		if mode, reason := detectFindingCompromiseMode(f); mode.Valid() {
			if mode == ModeEmergencyIR {
				b.activeCompromiseFlag = true
			}
			b.escalateModeLocked(mode, actor, reason)
		}
	}

	// Keep findings deterministically sorted via core.RankFindings and rebuild index.
	b.findings = core.RankFindings(b.findings)
	for i := range b.findings {
		b.findingIndex[b.findings[i].Fingerprint] = i
	}
	return added
}

// Findings returns a deep copy of all ranked findings on the blackboard.
func (b *Blackboard) Findings() []core.Finding {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]core.Finding, len(b.findings))
	for i, f := range b.findings {
		out[i] = cloneFinding(f)
	}
	return out
}

// SetZeroTrust merges assessed Zero Trust laws into the blackboard's 6-law Zero Trust score.
// When multiple partial module runs report on the same law, FindingIDs are unioned rather than dropped.
func (b *Blackboard) SetZeroTrust(_ AgentRole, score core.ZeroTrustScore) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(score.Laws) == 0 {
		return
	}
	mergedLaws := b.zeroTrust.Laws
	if len(mergedLaws) == 0 {
		mergedLaws = core.DefaultZeroTrustLaws()
	}
	byID := make(map[core.ZeroTrustLawID]core.ZeroTrustLawAssessment, len(mergedLaws))
	for _, law := range mergedLaws {
		byID[law.ID] = law
	}
	for _, incoming := range score.Laws {
		if incoming.Status == core.ZTNotAssessed || !incoming.Status.Valid() {
			continue
		}
		prev, ok := byID[incoming.ID]
		if !ok || prev.Status == core.ZTNotAssessed {
			byID[incoming.ID] = incoming
			continue
		}
		combinedIDs := mergeUniqueStrings(prev.FindingIDs, incoming.FindingIDs)
		if incoming.ResolvedScore() < prev.ResolvedScore() {
			next := incoming
			next.FindingIDs = combinedIDs
			byID[incoming.ID] = next
		} else {
			prev.FindingIDs = combinedIDs
			byID[incoming.ID] = prev
		}
	}
	list := make([]core.ZeroTrustLawAssessment, 0, len(byID))
	for _, law := range byID {
		list = append(list, law)
	}
	b.zeroTrust = core.CalculateZeroTrustScore(list)
}

// ReplaceZeroTrust atomically replaces the blackboard's Zero Trust score with a consolidated
// evaluation over the complete set of accumulated facts and findings.
func (b *Blackboard) ReplaceZeroTrust(score core.ZeroTrustScore) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(score.Laws) == 0 || score.AssessedCount == 0 {
		return
	}
	b.zeroTrust = core.CalculateZeroTrustScore(score.Laws)
}

// ZeroTrust returns the current 6-law Zero Trust score.
func (b *Blackboard) ZeroTrust() core.ZeroTrustScore {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := b.zeroTrust
	if len(b.zeroTrust.Laws) > 0 {
		out.Laws = make([]core.ZeroTrustLawAssessment, len(b.zeroTrust.Laws))
		for i, l := range b.zeroTrust.Laws {
			lc := l
			if l.Score != nil {
				v := *l.Score
				lc.Score = &v
			}
			if len(l.FindingIDs) > 0 {
				lc.FindingIDs = append([]string(nil), l.FindingIDs...)
			}
			out.Laws[i] = lc
		}
	}
	return out
}

// AddIntrusionAlerts records active canary intrusion alerts and escalates to ModeEmergencyIR for real triggers.
func (b *Blackboard) AddIntrusionAlerts(actor AgentRole, alerts []core.IntrusionAlert) {
	if len(alerts) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range alerts {
		b.alerts = append(b.alerts, a)
		if !a.Event.SelfTest && !a.Event.PublicScanner && (a.Severity == core.RiskIntrusion || a.Event.Kind == core.TrapEventIntrusion) {
			b.activeCompromiseFlag = true
			b.escalateModeLocked(ModeEmergencyIR, actor, fmt.Sprintf("active canary intrusion alert %s on %s", firstNonEmpty(a.ID, a.Trap.PluginID), firstNonEmpty(a.Event.Host, a.Trap.Host, "target")))
		}
	}
}

// IntrusionAlerts returns a copy of active intrusion alerts on the blackboard.
func (b *Blackboard) IntrusionAlerts() []core.IntrusionAlert {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]core.IntrusionAlert, len(b.alerts))
	copy(out, b.alerts)
	return out
}

// AddTrapEvents records canary trigger events and escalates on confirmed internal triggers.
func (b *Blackboard) AddTrapEvents(actor AgentRole, events []core.TrapTriggerEvent) {
	if len(events) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ev := range events {
		b.trapEvents = append(b.trapEvents, ev)
		if !ev.SelfTest && !ev.PublicScanner && (ev.Kind == core.TrapEventIntrusion || ev.Tier == core.TrapTierInternal) {
			b.activeCompromiseFlag = true
			b.escalateModeLocked(ModeEmergencyIR, actor, fmt.Sprintf("internal canary trap event %s", firstNonEmpty(ev.ID, ev.TrapID, "trigger")))
		}
	}
}

// TrapEvents returns a copy of recorded trap trigger events.
func (b *Blackboard) TrapEvents() []core.TrapTriggerEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]core.TrapTriggerEvent, len(b.trapEvents))
	copy(out, b.trapEvents)
	return out
}

// FastTriage reports whether the mission was awakened for low-latency anomaly triage.
func (b *Blackboard) FastTriage() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.fastTriage
}

// AutoDefensePolicy returns the active autonomous WAF/firewall guardrail policy.
func (b *Blackboard) AutoDefensePolicy() AutoDefensePolicy {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.autoDef
}

// AddAnomalies records normalized anomaly bundles onto the blackboard and escalates MissionMode monotonically.
func (b *Blackboard) AddAnomalies(actor AgentRole, incoming []AnomalySummary) {
	if len(incoming) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range incoming {
		b.anomalies = append(b.anomalies, cloneAnomalySummary(a))
		switch {
		case a.Severity == core.RiskIntrusion || a.Category == "canary_intrusion" || a.Category == "host_compromise":
			b.activeCompromiseFlag = true
			b.escalateModeLocked(ModeEmergencyIR, actor, fmt.Sprintf("anomaly %s (%s/%s)", firstNonEmpty(a.BundleID, a.Signature), a.Category, a.Severity))
		case a.Severity.Weight() >= core.RiskHigh.Weight():
			b.escalateModeLocked(ModeIntrusionHunt, actor, fmt.Sprintf("anomaly %s (%s/%s)", firstNonEmpty(a.BundleID, a.Signature), a.Category, a.Severity))
		}
	}
}

// Anomalies returns a deep copy of recorded anomaly evidence summaries.
func (b *Blackboard) Anomalies() []AnomalySummary {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.anomalies) == 0 {
		return nil
	}
	out := make([]AnomalySummary, len(b.anomalies))
	for i, a := range b.anomalies {
		out[i] = cloneAnomalySummary(a)
	}
	return out
}

// HasActiveAnomaly reports whether one or more anomaly bundles triggered this mission.
func (b *Blackboard) HasActiveAnomaly() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.anomalies) > 0
}

// HasHostCompromiseAnomaly reports whether any anomaly indicates host-level compromise or internal canary intrusion.
func (b *Blackboard) HasHostCompromiseAnomaly() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, a := range b.anomalies {
		if a.Severity == core.RiskIntrusion || a.Category == "canary_intrusion" || a.Category == "host_compromise" {
			return true
		}
	}
	return false
}

// AddWAFAction appends a structured WAF rule result onto the blackboard.
func (b *Blackboard) AddWAFAction(res WAFRuleResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.wafActions = append(b.wafActions, cloneWAFRuleResult(res))
}

// WAFActions returns a deep copy of all WAF actions taken during this mission.
func (b *Blackboard) WAFActions() []WAFRuleResult {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.wafActions) == 0 {
		return nil
	}
	out := make([]WAFRuleResult, len(b.wafActions))
	for i, a := range b.wafActions {
		out[i] = cloneWAFRuleResult(a)
	}
	return out
}

// AddFirewallAction appends a structured firewall hot-deployment result onto the blackboard.
func (b *Blackboard) AddFirewallAction(res FirewallDeployResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.firewallActions = append(b.firewallActions, cloneFirewallDeployResult(res))
}

// FirewallActions returns a deep copy of all firewall hot-deploy actions taken during this mission.
func (b *Blackboard) FirewallActions() []FirewallDeployResult {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.firewallActions) == 0 {
		return nil
	}
	out := make([]FirewallDeployResult, len(b.firewallActions))
	for i, a := range b.firewallActions {
		out[i] = cloneFirewallDeployResult(a)
	}
	return out
}

// HasActiveCompromise reports whether deterministic intrusion or active compromise evidence has been found.
func (b *Blackboard) HasActiveCompromise() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.activeCompromiseFlag || b.mode == ModeEmergencyIR {
		return true
	}
	if b.forensicAnalysis != nil && b.forensicAnalysis.ActiveCompromise {
		return true
	}
	for _, f := range b.findings {
		if m, _ := detectFindingCompromiseMode(f); m == ModeEmergencyIR {
			return true
		}
	}
	return false
}

// MergeStack merges discovered stack fingerprint attributes onto the blackboard.
func (b *Blackboard) MergeStack(s StackFingerprint) StackFingerprint {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stack.Frameworks = mergeUniqueStrings(b.stack.Frameworks, s.Frameworks)
	b.stack.ReverseProxies = mergeUniqueStrings(b.stack.ReverseProxies, s.ReverseProxies)
	b.stack.ProxyPrefixes = mergeUniqueStrings(b.stack.ProxyPrefixes, s.ProxyPrefixes)
	b.stack.ComposeDirs = mergeUniqueStrings(b.stack.ComposeDirs, s.ComposeDirs)
	b.stack.Databases = mergeUniqueStrings(b.stack.Databases, s.Databases)
	b.stack.CloudProviders = mergeUniqueStrings(b.stack.CloudProviders, s.CloudProviders)
	b.stack.AppPaths = mergeUniqueStrings(b.stack.AppPaths, s.AppPaths)
	return cloneStack(b.stack)
}

// Stack returns a copy of the target's discovered stack fingerprint.
func (b *Blackboard) Stack() StackFingerprint {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return cloneStack(b.stack)
}

// SetForensicSnapshot records the captured DFIR snapshot and merges any emitted facts.
func (b *Blackboard) SetForensicSnapshot(actor AgentRole, snap ForensicSnapshotSummary) {
	if len(snap.Facts) > 0 {
		b.AddFacts(actor, snap.Facts)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := snap
	b.forensicSnap = &cp
	for _, p := range snap.Processes {
		if p.DeletedOrMemfd {
			b.activeCompromiseFlag = true
			b.escalateModeLocked(ModeEmergencyIR, actor, fmt.Sprintf("deleted or memfd process pid=%d (%s)", p.PID, p.Command))
		}
	}
	for _, cd := range snap.ContainerDiffs {
		if cd.Suspicious {
			b.activeCompromiseFlag = true
			b.escalateModeLocked(ModeEmergencyIR, actor, fmt.Sprintf("suspicious container upperdir change in %s", cd.ContainerID))
		}
	}
}

// ForensicSnapshot returns the captured DFIR snapshot if present.
func (b *Blackboard) ForensicSnapshot() (*ForensicSnapshotSummary, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.forensicSnap == nil {
		return nil, false
	}
	cp := *b.forensicSnap
	return &cp, true
}

// SetForensicAnalysis stores DFIR analysis results, merges findings, and escalates mode on active compromise.
func (b *Blackboard) SetForensicAnalysis(actor AgentRole, analysis ForensicAnalysis) {
	if len(analysis.Findings) > 0 {
		b.AddFindings(actor, analysis.Findings)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := analysis
	if len(analysis.Timeline) > 0 {
		cp.Timeline = make([]TimelineEvent, len(analysis.Timeline))
		copy(cp.Timeline, analysis.Timeline)
	}
	if len(analysis.Findings) > 0 {
		cp.Findings = make([]core.Finding, len(analysis.Findings))
		for i, f := range analysis.Findings {
			cp.Findings[i] = cloneFinding(f)
		}
	}
	b.forensicAnalysis = &cp
	if analysis.ActiveCompromise {
		b.activeCompromiseFlag = true
		b.escalateModeLocked(ModeEmergencyIR, actor, "DFIR snapshot analysis confirmed active host compromise")
	}
}

// ForensicAnalysis returns the stored ForensicAnalysis if available.
func (b *Blackboard) ForensicAnalysis() (*ForensicAnalysis, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.forensicAnalysis == nil {
		return nil, false
	}
	cp := *b.forensicAnalysis
	if len(b.forensicAnalysis.Timeline) > 0 {
		cp.Timeline = append([]TimelineEvent(nil), b.forensicAnalysis.Timeline...)
	}
	if len(b.forensicAnalysis.Findings) > 0 {
		cp.Findings = make([]core.Finding, len(b.forensicAnalysis.Findings))
		for i, f := range b.forensicAnalysis.Findings {
			cp.Findings[i] = cloneFinding(f)
		}
	}
	return &cp, true
}

// SetForensicBundle records the sealed Ed25519 cryptographic evidence bundle summary.
func (b *Blackboard) SetForensicBundle(actor AgentRole, bundle ForensicBundleSummary) {
	if len(bundle.Findings) > 0 {
		b.AddFindings(actor, bundle.Findings)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := cloneForensicBundle(bundle)
	b.forensicBundle = &cp
}

// ForensicBundle returns a copy of the sealed ForensicBundleSummary if present.
func (b *Blackboard) ForensicBundle() (*ForensicBundleSummary, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.forensicBundle == nil {
		return nil, false
	}
	cp := cloneForensicBundle(*b.forensicBundle)
	return &cp, true
}

// SetForensicNarrative records the restored MITRE ATT&CK incident narrative synthesized by ForensicsAgent.
func (b *Blackboard) SetForensicNarrative(narrative string) {
	b.mu.Lock()
	b.forensicNarrative = strings.TrimSpace(narrative)
	b.mu.Unlock()
}

// ForensicNarrative returns the synthesized DFIR timeline narrative.
func (b *Blackboard) ForensicNarrative() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.forensicNarrative
}

// AddDecoyProposals stores deduplicated stack-matched canary decoy proposals.
func (b *Blackboard) AddDecoyProposals(proposals []DecoyProposal) int {
	if len(proposals) == 0 {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	added := 0
	for _, p := range proposals {
		cp := p
		if len(p.RelatedFindings) > 0 {
			cp.RelatedFindings = append([]string(nil), p.RelatedFindings...)
		}
		if cp.ID == "" {
			cp.ID = "DECOY-" + strings.ToUpper(core.ComputeFingerprint(cp.PluginID, cp.Location, cp.EnvVarName+cp.DecoyRoute)[:8])
		}
		if idx, exists := b.decoyIndex[cp.ID]; exists {
			b.decoyProposals[idx] = cp
			continue
		}
		b.decoyIndex[cp.ID] = len(b.decoyProposals)
		b.decoyProposals = append(b.decoyProposals, cp)
		added++
	}
	return added
}

// DecoyProposals returns all stack-matched canary decoy proposals on the blackboard.
func (b *Blackboard) DecoyProposals() []DecoyProposal {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]DecoyProposal, len(b.decoyProposals))
	for i, p := range b.decoyProposals {
		cp := p
		if len(p.RelatedFindings) > 0 {
			cp.RelatedFindings = append([]string(nil), p.RelatedFindings...)
		}
		out[i] = cp
	}
	return out
}

// SetDeceptionPlan records the generated TrapBundle and tarpit lure recommendations.
func (b *Blackboard) SetDeceptionPlan(bundle *core.TrapBundle, lures []TarpitLureRecommendation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if bundle != nil {
		cp := *bundle
		if len(bundle.Traps) > 0 {
			cp.Traps = append([]core.IssuedTrap(nil), bundle.Traps...)
		}
		if len(bundle.Files) > 0 {
			cp.Files = append([]core.TrapBundleFile(nil), bundle.Files...)
		}
		if len(bundle.Hosts) > 0 {
			cp.Hosts = cloneTrapBundleHosts(bundle.Hosts)
		}
		b.trapBundle = &cp
		b.trapBundleError = ""
	}
	if len(lures) > 0 {
		b.tarpitLures = append([]TarpitLureRecommendation(nil), lures...)
	}
}

// SetTrapBundleError records why no TrapBundle was planned. It is kept only while no TrapBundle is recorded.
func (b *Blackboard) SetTrapBundleError(msg string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.trapBundle == nil {
		b.trapBundleError = msg
	}
}

// TrapBundleError returns why no TrapBundle was planned, or "".
func (b *Blackboard) TrapBundleError() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.trapBundleError
}

// TrapBundle returns a copy of the planned core.TrapBundle if generated.
func (b *Blackboard) TrapBundle() *core.TrapBundle {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.trapBundle == nil {
		return nil
	}
	cp := *b.trapBundle
	if len(b.trapBundle.Traps) > 0 {
		cp.Traps = append([]core.IssuedTrap(nil), b.trapBundle.Traps...)
	}
	if len(b.trapBundle.Files) > 0 {
		cp.Files = append([]core.TrapBundleFile(nil), b.trapBundle.Files...)
	}
	if len(b.trapBundle.Hosts) > 0 {
		cp.Hosts = cloneTrapBundleHosts(b.trapBundle.Hosts)
	}
	return &cp
}

func cloneTrapBundleHosts(hosts []core.TrapBundleHost) []core.TrapBundleHost {
	out := make([]core.TrapBundleHost, len(hosts))
	for i, h := range hosts {
		h.TrapIDs = append([]string(nil), h.TrapIDs...)
		h.Files = append([]core.TrapBundleFile(nil), h.Files...)
		out[i] = h
	}
	return out
}

// TarpitLures returns a copy of recommended passive tarpit lures.
func (b *Blackboard) TarpitLures() []TarpitLureRecommendation {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]TarpitLureRecommendation(nil), b.tarpitLures...)
}

// SetHardeningPlan stores the conflict-checked HardeningPlan synthesized by ResponseAgent.
func (b *Blackboard) SetHardeningPlan(plan HardeningPlan) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hardening = cloneHardeningPlan(plan)
}

// HardeningPlan returns a copy of the synthesized HardeningPlan.
func (b *Blackboard) HardeningPlan() HardeningPlan {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return cloneHardeningPlan(b.hardening)
}

// SetContainmentSummary stores the executed/drafted emergency stop-bleeding containment outcome.
func (b *Blackboard) SetContainmentSummary(summary ContainmentSummary) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := cloneContainmentSummary(summary)
	b.containment = &cp
}

// ContainmentSummary returns the emergency containment outcome if evaluated.
func (b *Blackboard) ContainmentSummary() (*ContainmentSummary, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.containment == nil {
		return nil, false
	}
	cp := cloneContainmentSummary(*b.containment)
	return &cp, true
}

// RecordDAG appends a planned or dynamically re-planned ExecutionDAG to the blackboard.
func (b *Blackboard) RecordDAG(dag ExecutionDAG, replan bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := cloneDAG(dag)
	if cp.PlannedAt.IsZero() {
		cp.PlannedAt = b.nowUTC()
	}
	b.dags = append(b.dags, cp)
	if cp.RecommendedMode.Valid() {
		b.escalateModeLocked(cp.RecommendedMode, RoleCommander, cp.Reason)
	}
	kind := TraceDAGPlanned
	if replan {
		kind = TraceDAGReplanned
	}
	stageDesc := make([]string, 0, len(cp.Stages))
	var agents []string
	for _, st := range cp.Stages {
		names := make([]string, 0, len(st.Tasks))
		for _, t := range st.Tasks {
			names = append(names, string(t.Agent))
		}
		agents = append(agents, names...)
		stageDesc = append(stageDesc, fmt.Sprintf("%s[%s]", st.StageID, strings.Join(names, ",")))
	}
	b.appendTraceLocked(RoleCommander, kind, 0, "commit_execution_plan",
		fmt.Sprintf("Phase %d DAG planned (%s): %s", cp.Phase, strings.Join(stageDesc, " -> "), cp.Reason),
		map[string]string{
			"phase":  fmt.Sprintf("%d", cp.Phase),
			"stages": strings.Join(stageDesc, " -> "),
			"agents": strings.Join(agents, ","),
		})
}

// LatestDAG returns the most recently recorded ExecutionDAG.
func (b *Blackboard) LatestDAG() (ExecutionDAG, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if len(b.dags) == 0 {
		return ExecutionDAG{}, false
	}
	return cloneDAG(b.dags[len(b.dags)-1]), true
}

// DAGs returns all recorded ExecutionDAGs (Phase 1 + any dynamic Phase 2 re-plan).
func (b *Blackboard) DAGs() []ExecutionDAG {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ExecutionDAG, len(b.dags))
	for i, d := range b.dags {
		out[i] = cloneDAG(d)
	}
	return out
}

// MarkAgentCompleted marks an AgentRole as completed and records its human-facing restored summary.
func (b *Blackboard) MarkAgentCompleted(role AgentRole, summary string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.completedAgents[role] = true
	if trimmed := strings.TrimSpace(summary); trimmed != "" {
		b.agentSummaries[role] = trimmed
	}
}

// IsAgentCompleted reports whether role has completed at least once during the mission.
func (b *Blackboard) IsAgentCompleted(role AgentRole) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.completedAgents[role]
}

// AgentSummaries returns a copy of per-agent restored narrative summaries.
func (b *Blackboard) AgentSummaries() map[AgentRole]string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[AgentRole]string, len(b.agentSummaries))
	for k, v := range b.agentSummaries {
		out[k] = v
	}
	return out
}

// ReserveOrCheckMissionTokens checks whether consuming estimatedTokens stays within MissionTokenBudget (0 = unlimited).
func (b *Blackboard) WithinMissionTokenBudget(estimatedTokens int) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.missionTokenBudget <= 0 {
		return true
	}
	if estimatedTokens < 0 {
		estimatedTokens = 0
	}
	return b.tokenUsage.TotalTokens+estimatedTokens <= b.missionTokenBudget
}

// RecordLLMCall increments per-agent and mission-wide token counters.
func (b *Blackboard) RecordLLMCall(role AgentRole, promptTokens, completionTokens int) {
	if promptTokens < 0 {
		promptTokens = 0
	}
	if completionTokens < 0 {
		completionTokens = 0
	}
	total := promptTokens + completionTokens

	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenUsage.PromptTokens += promptTokens
	b.tokenUsage.CompletionTokens += completionTokens
	b.tokenUsage.TotalTokens += total
	b.tokenUsage.LLMCalls++

	cur := b.tokenUsage.ByAgent[role]
	cur.PromptTokens += promptTokens
	cur.CompletionTokens += completionTokens
	cur.TotalTokens += total
	cur.Calls++
	b.tokenUsage.ByAgent[role] = cur
}

// RecordFallback marks that an agent activated deterministic playbook fallback and logs a TraceEvent.
func (b *Blackboard) RecordFallback(role AgentRole, step int, reason string, budgetExhausted bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokenUsage.FallbackTriggered = true
	if budgetExhausted {
		b.tokenUsage.BudgetExhausted = true
	}
	reason = strings.TrimSpace(reason)
	if reason != "" {
		b.tokenUsage.FallbackReasons = mergeUniqueStrings(b.tokenUsage.FallbackReasons, []string{string(role) + ": " + reason})
	}
	cur := b.tokenUsage.ByAgent[role]
	cur.FallbackUsed = true
	if cur.FallbackReason == "" {
		cur.FallbackReason = reason
	}
	b.tokenUsage.ByAgent[role] = cur

	b.appendTraceLocked(role, TraceFallbackActivated, step, "", fmt.Sprintf("Deterministic playbook fallback activated for %s: %s", role, reason), map[string]string{
		"reason":           reason,
		"budget_exhausted": fmt.Sprintf("%t", budgetExhausted),
	})
}

// TokenUsage returns a deep copy of MissionTokenUsage.
func (b *Blackboard) TokenUsage() MissionTokenUsage {
	b.mu.RLock()
	defer b.mu.RUnlock()
	cp := b.tokenUsage
	if len(b.tokenUsage.FallbackReasons) > 0 {
		cp.FallbackReasons = append([]string(nil), b.tokenUsage.FallbackReasons...)
	}
	cp.ByAgent = make(map[AgentRole]AgentTokenUsage, len(b.tokenUsage.ByAgent))
	for k, v := range b.tokenUsage.ByAgent {
		cp.ByAgent[k] = v
	}
	return cp
}

// absorbStackFromFactLocked deterministically extracts framework, proxy, compose, and datastore hints from structured facts.
func (b *Blackboard) absorbStackFromFactLocked(f core.Fact) {
	kind := strings.ToLower(strings.TrimSpace(f.Kind))
	key := strings.ToLower(strings.TrimSpace(f.Key))

	// Check proxy/server headers and banners.
	var tokens []string
	tokens = append(tokens, kind, key)
	for k, v := range f.Data {
		lk := strings.ToLower(strings.TrimSpace(k))
		s, ok := v.(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		trimmed := strings.TrimSpace(s)
		ls := strings.ToLower(trimmed)
		tokens = append(tokens, ls)

		switch {
		case (lk == "route" || lk == "route_prefix" || lk == "prefix" || lk == "location_prefix" || lk == "proxy_prefix") && strings.HasPrefix(trimmed, "/"):
			b.stack.ProxyPrefixes = mergeUniqueStrings(b.stack.ProxyPrefixes, []string{trimmed})
		case (lk == "compose_dir" || lk == "working_dir" || lk == "project_dir") && (strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./")):
			b.stack.ComposeDirs = mergeUniqueStrings(b.stack.ComposeDirs, []string{trimmed})
		case (lk == "compose_file" || lk == "path" || lk == "file") && (strings.Contains(ls, "docker-compose") || strings.Contains(ls, "compose.y")):
			if slash := strings.LastIndex(trimmed, "/"); slash > 0 {
				b.stack.ComposeDirs = mergeUniqueStrings(b.stack.ComposeDirs, []string{trimmed[:slash]})
			}
		case (lk == "app_dir" || lk == "webroot" || lk == "root_dir") && strings.HasPrefix(trimmed, "/"):
			b.stack.AppPaths = mergeUniqueStrings(b.stack.AppPaths, []string{trimmed})
		case lk == "framework" && trimmed != "":
			b.stack.Frameworks = mergeUniqueStrings(b.stack.Frameworks, []string{trimmed})
		}
	}

	joined := strings.Join(tokens, " ")
	for _, pair := range []struct {
		needle string
		label  string
	}{
		{"nextjs", "nextjs"},
		{"next.js", "nextjs"},
		{"_next", "nextjs"},
		{"django", "django"},
		{"fastapi", "fastapi"},
		{"uvicorn", "fastapi"},
		{"express", "express"},
		{"laravel", "laravel"},
		{"spring", "spring"},
		{"rails", "rails"},
		{"flask", "flask"},
		{"gin-gonic", "go-gin"},
		{"go-gin", "go-gin"},
	} {
		if strings.Contains(joined, pair.needle) {
			b.stack.Frameworks = mergeUniqueStrings(b.stack.Frameworks, []string{pair.label})
		}
	}

	for _, pair := range []struct {
		needle string
		label  string
	}{
		{"nginx", "nginx"},
		{"caddy", "caddy"},
		{"traefik", "traefik"},
		{"envoy", "envoy"},
		{"haproxy", "haproxy"},
		{"cloudflare", "cloudflare"},
	} {
		if strings.Contains(joined, pair.needle) {
			b.stack.ReverseProxies = mergeUniqueStrings(b.stack.ReverseProxies, []string{pair.label})
		}
	}

	for _, pair := range []struct {
		needle string
		label  string
	}{
		{"postgres", "postgresql"},
		{"5432", "postgresql"},
		{"redis", "redis"},
		{"6379", "redis"},
		{"mysql", "mysql"},
		{"mariadb", "mysql"},
		{"3306", "mysql"},
		{"mongodb", "mongodb"},
		{"27017", "mongodb"},
		{"elasticsearch", "elasticsearch"},
	} {
		if strings.Contains(joined, pair.needle) {
			b.stack.Databases = mergeUniqueStrings(b.stack.Databases, []string{pair.label})
		}
	}
}

func detectFactCompromiseMode(f core.Fact) (MissionMode, string) {
	kind := strings.ToLower(strings.TrimSpace(f.Kind))
	boolFlag := func(key string) bool {
		if f.Data == nil {
			return false
		}
		b, ok := f.Data[key].(bool)
		return ok && b
	}

	if boolFlag("active_compromise") || boolFlag("deleted_binary") || boolFlag("memfd_binary") || boolFlag("reverse_shell") || boolFlag("webshell") || boolFlag("ld_preload_active") {
		return ModeEmergencyIR, fmt.Sprintf("fact %s:%s flagged active compromise indicator", f.Kind, f.Key)
	}
	switch kind {
	case "active_compromise", "deleted_binary", "reverse_shell", "webshell", "ld_so_preload":
		return ModeEmergencyIR, fmt.Sprintf("fact kind %s (%s) indicates active compromise", f.Kind, f.Key)
	case "forensic_process", "process":
		if boolFlag("deleted") || boolFlag("deleted_or_memfd") {
			return ModeEmergencyIR, fmt.Sprintf("process fact %s running deleted/memfd executable", f.Key)
		}
		if exe, ok := f.Data["exe"].(string); ok {
			le := strings.ToLower(exe)
			if strings.Contains(le, "(deleted)") || strings.HasPrefix(le, "memfd:") || strings.HasPrefix(le, "/dev/shm/") {
				return ModeEmergencyIR, fmt.Sprintf("process fact %s executing volatile binary", f.Key)
			}
		}
	case "suspicious_socket", "anomalous_egress", "forensic_anomaly":
		return ModeIntrusionHunt, fmt.Sprintf("suspicious telemetry fact %s:%s warrants intrusion hunt", f.Kind, f.Key)
	}
	if boolFlag("suspicious") {
		return ModeIntrusionHunt, fmt.Sprintf("fact %s:%s marked suspicious", f.Kind, f.Key)
	}
	return "", ""
}

func detectFindingCompromiseMode(f core.Finding) (MissionMode, string) {
	if f.Status.IsSuppressed() || f.Status == core.StatusFixed {
		return "", ""
	}
	if f.Severity == core.RiskIntrusion {
		return ModeEmergencyIR, fmt.Sprintf("INTRUSION finding %s (%s)", f.ShortID(), f.RuleID)
	}
	ruleLower := strings.ToLower(strings.TrimSpace(f.RuleID))
	modLower := strings.ToLower(strings.TrimSpace(f.Module))
	if f.Evidence != nil {
		if active, ok := f.Evidence["active_compromise"].(bool); ok && active {
			return ModeEmergencyIR, fmt.Sprintf("finding %s (%s) flagged active_compromise", f.ShortID(), f.RuleID)
		}
	}
	for _, marker := range []string{
		"forensics.deleted_or_memfd_binary",
		"forensics.suspicious_shell_lineage",
		"forensics.ld_preload_hook",
		"forensics.suspicious_persistence",
		"forensics.container_layer_tamper",
		"forensics.outbound_c2_process",
		"deleted_or_memfd",
		"reverse_shell",
		"active_backdoor",
		"webshell",
		"outbound_c2",
		"ld_preload",
	} {
		if strings.Contains(ruleLower, marker) && (f.Severity == core.RiskCritical || f.Severity == core.RiskHigh) {
			return ModeEmergencyIR, fmt.Sprintf("active compromise rule %s (%s)", f.RuleID, f.Severity)
		}
	}
	if (modLower == "forensics" || strings.HasPrefix(ruleLower, "forensics.")) && f.Severity == core.RiskCritical {
		return ModeEmergencyIR, fmt.Sprintf("critical DFIR finding %s", f.RuleID)
	}
	if modLower == "forensics" && f.Severity == core.RiskHigh {
		return ModeIntrusionHunt, fmt.Sprintf("high-severity DFIR anomaly %s", f.RuleID)
	}
	return "", ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func mergeUniqueStrings(base, extra []string) []string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, s := range base {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, s := range extra {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func cloneTargetSpec(s TargetSpec) TargetSpec {
	cp := s
	if len(s.ExpandedHosts) > 0 {
		cp.ExpandedHosts = append([]string(nil), s.ExpandedHosts...)
	}
	if len(s.Capabilities) > 0 {
		cp.Capabilities = append([]CollectionLevel(nil), s.Capabilities...)
	}
	if len(s.Metadata) > 0 {
		cp.Metadata = make(map[string]string, len(s.Metadata))
		for k, v := range s.Metadata {
			cp.Metadata[k] = v
		}
	}
	return cp
}

func cloneAssetNode(n AssetNode) AssetNode {
	cp := n
	if len(n.Metadata) > 0 {
		cp.Metadata = make(map[string]string, len(n.Metadata))
		for k, v := range n.Metadata {
			cp.Metadata[k] = v
		}
	}
	return cp
}

func cloneFact(f core.Fact) core.Fact {
	cp := f
	if f.Data != nil {
		cp.Data = core.SanitizeEvidence(f.Data)
	}
	return cp
}

func cloneFinding(f core.Finding) core.Finding {
	cp := f
	if len(f.Reachability.Sources) > 0 {
		cp.Reachability.Sources = append([]string(nil), f.Reachability.Sources...)
	}
	if f.Vuln != nil {
		v := *f.Vuln
		if len(f.Vuln.Aliases) > 0 {
			v.Aliases = append([]string(nil), f.Vuln.Aliases...)
		}
		cp.Vuln = &v
	}
	if f.Evidence != nil {
		cp.Evidence = core.SanitizeEvidence(f.Evidence)
	}
	if len(f.AttackPath) > 0 {
		cp.AttackPath = append([]string(nil), f.AttackPath...)
	}
	if f.HistoryDays != nil {
		d := *f.HistoryDays
		cp.HistoryDays = &d
	}
	cp.Remediation = f.Remediation.Clone()
	if f.ExpiresAt != nil {
		t := *f.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}

func cloneHypothesis(h Hypothesis) Hypothesis {
	cp := h
	if len(h.SupportingFactIDs) > 0 {
		cp.SupportingFactIDs = append([]string(nil), h.SupportingFactIDs...)
	}
	if len(h.SupportingFindingIDs) > 0 {
		cp.SupportingFindingIDs = append([]string(nil), h.SupportingFindingIDs...)
	}
	if len(h.MITRETechniques) > 0 {
		cp.MITRETechniques = append([]string(nil), h.MITRETechniques...)
	}
	return cp
}

func cloneStack(s StackFingerprint) StackFingerprint {
	return StackFingerprint{
		Frameworks:     append([]string(nil), s.Frameworks...),
		ReverseProxies: append([]string(nil), s.ReverseProxies...),
		ProxyPrefixes:  append([]string(nil), s.ProxyPrefixes...),
		ComposeDirs:    append([]string(nil), s.ComposeDirs...),
		Databases:      append([]string(nil), s.Databases...),
		CloudProviders: append([]string(nil), s.CloudProviders...),
		AppPaths:       append([]string(nil), s.AppPaths...),
	}
}

func cloneForensicBundle(b ForensicBundleSummary) ForensicBundleSummary {
	cp := b
	if len(b.Timeline) > 0 {
		cp.Timeline = make([]TimelineEvent, len(b.Timeline))
		for i, t := range b.Timeline {
			tc := t
			if len(t.MITRETechniques) > 0 {
				tc.MITRETechniques = append([]string(nil), t.MITRETechniques...)
			}
			if len(t.RelatedIDs) > 0 {
				tc.RelatedIDs = append([]string(nil), t.RelatedIDs...)
			}
			cp.Timeline[i] = tc
		}
	}
	if len(b.Findings) > 0 {
		cp.Findings = make([]core.Finding, len(b.Findings))
		for i, f := range b.Findings {
			cp.Findings[i] = cloneFinding(f)
		}
	}
	return cp
}

func cloneHardeningPlan(p HardeningPlan) HardeningPlan {
	cp := HardeningPlan{
		AllowedCanaryEgress: append([]string(nil), p.AllowedCanaryEgress...),
		ConflictsResolved:   append([]string(nil), p.ConflictsResolved...),
		Narrative:           p.Narrative,
	}
	if len(p.TopPushFindings) > 0 {
		cp.TopPushFindings = make([]core.Finding, len(p.TopPushFindings))
		for i, f := range p.TopPushFindings {
			cp.TopPushFindings[i] = cloneFinding(f)
		}
	}
	if len(p.Steps) > 0 {
		cp.Steps = make([]HardeningStep, len(p.Steps))
		for i, st := range p.Steps {
			sc := st
			if len(st.Commands) > 0 {
				sc.Commands = append([]string(nil), st.Commands...)
			}
			cp.Steps[i] = sc
		}
	}
	return cp
}

func cloneContainmentSummary(s ContainmentSummary) ContainmentSummary {
	cp := s
	if len(s.Actions) > 0 {
		cp.Actions = make([]ContainmentActionRecord, len(s.Actions))
		for i, a := range s.Actions {
			ac := a
			if a.ExpiresAt != nil {
				t := *a.ExpiresAt
				ac.ExpiresAt = &t
			}
			cp.Actions[i] = ac
		}
	}
	if len(s.LedgerHashes) > 0 {
		cp.LedgerHashes = append([]string(nil), s.LedgerHashes...)
	}
	return cp
}

func cloneDAG(d ExecutionDAG) ExecutionDAG {
	cp := d
	if len(d.Stages) > 0 {
		cp.Stages = make([]DAGStage, len(d.Stages))
		for i, st := range d.Stages {
			sc := DAGStage{
				StageID:  st.StageID,
				Parallel: st.Parallel,
				Tasks:    make([]SpecialistTask, len(st.Tasks)),
			}
			for j, t := range st.Tasks {
				tc := t
				if len(t.FocusTargets) > 0 {
					tc.FocusTargets = append([]string(nil), t.FocusTargets...)
				}
				if len(t.DependsOn) > 0 {
					tc.DependsOn = append([]AgentRole(nil), t.DependsOn...)
				}
				sc.Tasks[j] = tc
			}
			cp.Stages[i] = sc
		}
	}
	return cp
}

func cloneAnomalySummary(a AnomalySummary) AnomalySummary {
	cp := a
	if len(a.SourceIPs) > 0 {
		cp.SourceIPs = append([]string(nil), a.SourceIPs...)
	}
	if len(a.SourceCIDRs) > 0 {
		cp.SourceCIDRs = append([]string(nil), a.SourceCIDRs...)
	}
	if len(a.UserAgents) > 0 {
		cp.UserAgents = append([]string(nil), a.UserAgents...)
	}
	if len(a.Paths) > 0 {
		cp.Paths = append([]string(nil), a.Paths...)
	}
	if len(a.Methods) > 0 {
		cp.Methods = append([]string(nil), a.Methods...)
	}
	if len(a.Signals) > 0 {
		cp.Signals = append([]string(nil), a.Signals...)
	}
	if len(a.ProxyBypassHeaders) > 0 {
		cp.ProxyBypassHeaders = append([]string(nil), a.ProxyBypassHeaders...)
	}
	if len(a.MITRE) > 0 {
		cp.MITRE = append([]string(nil), a.MITRE...)
	}
	return cp
}

func cloneWAFRuleResult(r WAFRuleResult) WAFRuleResult {
	cp := r
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		cp.ExpiresAt = &t
	}
	if len(r.Warnings) > 0 {
		cp.Warnings = append([]string(nil), r.Warnings...)
	}
	return cp
}

func cloneFirewallDeployResult(r FirewallDeployResult) FirewallDeployResult {
	cp := r
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		cp.ExpiresAt = &t
	}
	if len(r.Warnings) > 0 {
		cp.Warnings = append([]string(nil), r.Warnings...)
	}
	return cp
}
