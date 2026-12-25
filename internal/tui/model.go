package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Tab identifies one of KYUU TUI's five primary workspaces.
type Tab int

const (
	TabOverview Tab = iota
	TabGraph
	TabFindings
	TabDefense
	TabEnforcement
)

// String returns the canonical CLI slug for Tab.
func (t Tab) String() string {
	switch t {
	case TabOverview:
		return "overview"
	case TabGraph:
		return "graph"
	case TabFindings:
		return "findings"
	case TabDefense:
		return "defense"
	case TabEnforcement:
		return "enforcement"
	default:
		return "overview"
	}
}

// Label returns the human-readable tab pill label.
func (t Tab) Label() string {
	switch t {
	case TabOverview:
		return "1 Overview"
	case TabGraph:
		return "2 Topology"
	case TabFindings:
		return "3 Findings"
	case TabDefense:
		return "4 Defense"
	case TabEnforcement:
		return "5 Enforce"
	default:
		return "1 Overview"
	}
}

// ParseTab parses a CLI --tab flag value.
func ParseTab(raw string) (Tab, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "overview", "1":
		return TabOverview, nil
	case "graph", "topology", "2":
		return TabGraph, nil
	case "findings", "3":
		return TabFindings, nil
	case "defense", "live", "anomalies", "4":
		return TabDefense, nil
	case "enforcement", "enforce", "waf", "5":
		return TabEnforcement, nil
	default:
		return TabOverview, fmt.Errorf("unknown --tab %q (want overview, graph, findings, defense, or enforcement)", raw)
	}
}

// EnforcementSummary summarizes enforcement engine mode, kill-switch state, and write channels.
type EnforcementSummary struct {
	ConfiguredMode string   `json:"configured_mode"`
	EffectiveMode  string   `json:"effective_mode"`
	Stopped        bool     `json:"stopped"`
	ActiveCount    int      `json:"active_count"`
	PendingCount   int      `json:"pending_count"`
	Channels       []string `json:"channels,omitempty"`
}

// AutoDefenseSummary summarizes autonomous anomaly wakeup configuration.
type AutoDefenseSummary struct {
	Enabled                bool   `json:"enabled"`
	Mode                   string `json:"mode"`
	AllowWAFModify         bool   `json:"allow_waf_modify"`
	AllowFirewallHotDeploy bool   `json:"allow_firewall_hot_deploy"`
	WAFBackend             string `json:"waf_backend,omitempty"`
	MinSeverity            string `json:"min_severity,omitempty"`
	MinConfidence          int    `json:"min_confidence,omitempty"`
	MaxWakesPerHour        int    `json:"max_wakes_per_hour,omitempty"`
}

// Snapshot is the complete, JSON-serializable state rendered by KYUU TUI (and returned by `kyuu tui --json`).
type Snapshot struct {
	GeneratedAt        time.Time                `json:"generated_at"`
	Header             string                   `json:"header"`
	ConfigPath         string                   `json:"config_path,omitempty"`
	HostsScanned       int                      `json:"hosts_scanned"`
	Audited            bool                     `json:"audited"` // false until an audit stored results
	FailedSources      []core.SourceFailure     `json:"failed_sources,omitempty"`
	Unread             []core.UnreadPart        `json:"unread,omitempty"`
	ZeroTrust          core.ZeroTrustScore      `json:"zero_trust"`
	Findings           []core.Finding           `json:"findings"`
	Graph              topology.AssetGraph      `json:"graph"`
	Traps              []core.IssuedTrap        `json:"traps"`
	TrapEvents         []core.TrapTriggerEvent  `json:"trap_events"`
	Anomalies          []anomaly.AnomalyEvent   `json:"anomalies"`
	EnforcementStatus  EnforcementSummary       `json:"enforcement_status"`
	EnforcementRecords []core.EnforcementRecord `json:"enforcement_records"`
	AutoDefense        AutoDefenseSummary       `json:"auto_defense"`
	Notes              []string                 `json:"notes,omitempty"`
}

// DataProvider loads a fresh Snapshot for initial render and periodic/manual refresh.
type DataProvider interface {
	LoadSnapshot(ctx context.Context) (Snapshot, error)
}

// ActionKind identifies an operator-confirmed TUI enforcement or mission action.
type ActionKind string

const (
	ActionApprove           ActionKind = "approve"
	ActionDeny              ActionKind = "deny"
	ActionRollback          ActionKind = "rollback"
	ActionEnforceOff        ActionKind = "enforce_off"
	ActionEnforceOn         ActionKind = "enforce_on"
	ActionMissionAudit      ActionKind = "mission_audit"
	ActionMissionWakeDryRun ActionKind = "mission_wake_dry_run"
)

// ActionRequest represents one confirmed operator action dispatched from the TUI.
type ActionRequest struct {
	Kind     ActionKind
	RecordID string
	Label    string
}

// ActionResult carries the sanitized outcome message displayed in the TUI status bar.
type ActionResult struct {
	Message string
}

// ActionExecutor executes confirmed enforcement or safe mission requests.
type ActionExecutor interface {
	ExecuteAction(ctx context.Context, req ActionRequest) (ActionResult, error)
}

// CommandKind tells the event loop what side effect HandleKey requests.
type CommandKind int

const (
	CmdNone CommandKind = iota
	CmdQuit
	CmdRefresh
	CmdExecuteAction
)

// Command is returned synchronously by Model.HandleKey.
type Command struct {
	Kind             CommandKind
	Action           ActionRequest
	ForceFullRepaint bool
}

// ModalKind identifies the currently open overlay dialog.
type ModalKind int

const (
	ModalNone ModalKind = iota
	ModalHelp
	ModalConfirm
	ModalMission
)

// ModelOptions configures initial TUI state.
type ModelOptions struct {
	InitialTab Tab
	Theme      Theme
	ReadOnly   bool
}

// Model is the pure, deterministically testable MVU state machine for `kyuu tui`.
type Model struct {
	Snap     Snapshot
	Tab      Tab
	Theme    Theme
	ReadOnly bool

	// Overlays & input state.
	Modal         ModalKind
	PendingAction *ActionRequest
	SearchActive  bool
	SearchInput   string

	// Status bar toast & async busy state.
	StatusMsg   string
	StatusIsErr bool
	busy        bool
	busyLabel   string

	// Tab 1 (Overview) state.
	OverviewLawIdx int

	// Tab 2 (Topology Graph) state.
	GraphCursor    int
	GraphScroll    int
	GraphFilterIdx int // 0=all, 1=risky, 2=public, 3=ai_service, 4=threats
	GraphSearch    string
	GraphZoomID    string
	ExpandedGroups map[string]bool

	// Tab 3 (Findings) state.
	FindingCursor     int
	FindingScroll     int
	FindingSevIdx     int // 0=ALL, 1=CRITICAL+, 2=HIGH, 3=MEDIUM, 4=LOW
	FindingActiveOnly bool
	FindingSearch     string
	FindingLawFilter  string
	FindingHostFilter string

	// Tab 4 (Defense) state.
	DefensePane   int // 0=TrapEvents, 1=Anomalies
	DefenseCursor int
	DefenseScroll int

	// Tab 5 (Enforcement) state.
	EnforceCursor    int
	EnforceScroll    int
	EnforceFilterIdx int // 0=all, 1=pending, 2=active
}

var (
	graphFilterNames   = []string{"all", "risky", "public", "ai_service", "threats"}
	findingSevFilters  = []string{"ALL", "CRITICAL+", "HIGH", "MEDIUM", "LOW"}
	enforceFilterNames = []string{"all", "pending", "active"}
)

// NewModel initializes a Model from an initial Snapshot and options.
func NewModel(snap Snapshot, opts ModelOptions) *Model {
	theme := opts.Theme
	if theme.Ink == "" {
		theme = NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModePlain)
	}
	return &Model{
		Snap:              snap,
		Tab:               opts.InitialTab,
		Theme:             theme,
		ReadOnly:          opts.ReadOnly,
		ExpandedGroups:    make(map[string]bool),
		FindingActiveOnly: true,
	}
}

// UpdateSnapshot replaces the underlying Snapshot while clamping cursors safely.
func (m *Model) UpdateSnapshot(snap Snapshot) {
	m.Snap = snap
	m.clampCursors()
}

// SetStatus updates the bottom toast notification.
func (m *Model) SetStatus(msg string, isErr bool) {
	m.StatusMsg = ui.SanitizeCopy(core.SanitizeUntrustedText(msg, 160))
	m.StatusIsErr = isErr
}

// SetBusy marks an asynchronous background refresh or mission in progress.
func (m *Model) SetBusy(label string) {
	m.busy = true
	m.busyLabel = ui.SanitizeCopy(label)
}

// ClearBusy clears the busy indicator.
func (m *Model) ClearBusy() {
	m.busy = false
	m.busyLabel = ""
}

// Busy reports whether a background refresh/action is running.
func (m *Model) Busy() bool { return m.busy }

// HandleKey applies one normalized KeyEvent and returns any side-effect Command.
func (m *Model) HandleKey(ev KeyEvent) Command {
	if ev.Kind == KeyCtrlC {
		return Command{Kind: CmdQuit}
	}

	// 1. Search input mode intercepts text keys.
	if m.SearchActive {
		return m.handleSearchKey(ev)
	}

	// 2. Active modal intercepts all keys (fail-closed).
	if m.Modal != ModalNone {
		return m.handleModalKey(ev)
	}

	// 3. Global keys.
	switch ev.Kind {
	case KeyTab:
		m.Tab = Tab((int(m.Tab) + 1) % 5)
		m.clampCursors()
		return Command{ForceFullRepaint: true}
	case KeyShiftTab:
		m.Tab = Tab((int(m.Tab) + 4) % 5)
		m.clampCursors()
		return Command{ForceFullRepaint: true}
	case KeyRune:
		switch ev.Rune {
		case 'q', 'Q':
			return Command{Kind: CmdQuit}
		case '1':
			m.Tab = TabOverview
			m.clampCursors()
			return Command{ForceFullRepaint: true}
		case '2':
			m.Tab = TabGraph
			m.clampCursors()
			return Command{ForceFullRepaint: true}
		case '3':
			m.Tab = TabFindings
			m.clampCursors()
			return Command{ForceFullRepaint: true}
		case '4':
			m.Tab = TabDefense
			m.clampCursors()
			return Command{ForceFullRepaint: true}
		case '5':
			m.Tab = TabEnforcement
			m.clampCursors()
			return Command{ForceFullRepaint: true}
		case 't', 'T':
			m.Theme = m.Theme.ToggleMode()
			m.SetStatus(fmt.Sprintf("Theme switched to Myntra %s", m.Theme.Mode), false)
			return Command{ForceFullRepaint: true}
		case '?':
			m.Modal = ModalHelp
			return Command{ForceFullRepaint: true}
		case 'r', 'R':
			return Command{Kind: CmdRefresh}
		case 'm', 'M':
			if m.ReadOnly {
				m.SetStatus("Read-only mode: mission triggers disabled", true)
				return Command{}
			}
			m.Modal = ModalMission
			return Command{ForceFullRepaint: true}
		case '/':
			if m.Tab == TabGraph || m.Tab == TabFindings {
				m.SearchActive = true
				if m.Tab == TabGraph {
					m.SearchInput = m.GraphSearch
				} else {
					m.SearchInput = m.FindingSearch
				}
				return Command{}
			}
		}
	}

	// 4. Tab-specific keys.
	switch m.Tab {
	case TabOverview:
		return m.handleOverviewKey(ev)
	case TabGraph:
		return m.handleGraphKey(ev)
	case TabFindings:
		return m.handleFindingsKey(ev)
	case TabDefense:
		return m.handleDefenseKey(ev)
	case TabEnforcement:
		return m.handleEnforcementKey(ev)
	}
	return Command{}
}

func (m *Model) handleSearchKey(ev KeyEvent) Command {
	switch ev.Kind {
	case KeyEsc:
		m.SearchActive = false
		return Command{}
	case KeyEnter:
		m.SearchActive = false
		m.applySearch(m.SearchInput)
		return Command{}
	case KeyBackspace:
		runes := []rune(m.SearchInput)
		if len(runes) > 0 {
			m.SearchInput = string(runes[:len(runes)-1])
			m.applySearch(m.SearchInput)
		}
		return Command{}
	case KeyRune:
		if ev.Rune >= 32 && len([]rune(m.SearchInput)) < 64 {
			m.SearchInput += string(ev.Rune)
			m.applySearch(m.SearchInput)
		}
		return Command{}
	}
	return Command{}
}

func (m *Model) applySearch(q string) {
	switch m.Tab {
	case TabGraph:
		m.GraphSearch = q
		m.GraphCursor = 0
		m.GraphScroll = 0
	case TabFindings:
		m.FindingSearch = q
		m.FindingCursor = 0
		m.FindingScroll = 0
	}
	m.clampCursors()
}

func (m *Model) handleModalKey(ev KeyEvent) Command {
	switch m.Modal {
	case ModalHelp:
		if ev.Kind == KeyEsc || ev.Kind == KeyEnter || (ev.Kind == KeyRune && (ev.Rune == '?' || ev.Rune == 'q' || ev.Rune == 'Q')) {
			m.Modal = ModalNone
			return Command{ForceFullRepaint: true}
		}
		return Command{}

	case ModalConfirm:
		if ev.Kind == KeyRune && (ev.Rune == 'y' || ev.Rune == 'Y') && m.PendingAction != nil {
			act := *m.PendingAction
			m.PendingAction = nil
			m.Modal = ModalNone
			return Command{Kind: CmdExecuteAction, Action: act, ForceFullRepaint: true}
		}
		// Any other key (including n, N, Esc, Enter) cancels fail-closed.
		m.PendingAction = nil
		m.Modal = ModalNone
		m.SetStatus("Action cancelled", false)
		return Command{ForceFullRepaint: true}

	case ModalMission:
		if ev.Kind == KeyEsc || (ev.Kind == KeyRune && (ev.Rune == 'n' || ev.Rune == 'q')) {
			m.Modal = ModalNone
			return Command{ForceFullRepaint: true}
		}
		if ev.Kind == KeyRune {
			switch ev.Rune {
			case '1':
				m.Modal = ModalNone
				return Command{
					Kind:             CmdExecuteAction,
					Action:           ActionRequest{Kind: ActionMissionAudit, Label: "Read-only audit (--no-llm)"},
					ForceFullRepaint: true,
				}
			case '2':
				m.Modal = ModalNone
				return Command{
					Kind:             CmdExecuteAction,
					Action:           ActionRequest{Kind: ActionMissionWakeDryRun, Label: "Dry-run wake triage (--no-llm)"},
					ForceFullRepaint: true,
				}
			}
		}
		return Command{}
	}
	return Command{}
}

func (m *Model) handleOverviewKey(ev KeyEvent) Command {
	n := len(m.Snap.ZeroTrust.Laws)
	if n == 0 {
		return Command{}
	}
	switch ev.Kind {
	case KeyDown:
		m.OverviewLawIdx = (m.OverviewLawIdx + 1) % n
	case KeyUp:
		m.OverviewLawIdx = (m.OverviewLawIdx + n - 1) % n
	case KeyEnter:
		law := m.Snap.ZeroTrust.Laws[m.OverviewLawIdx]
		m.FindingLawFilter = string(law.ID)
		m.FindingHostFilter = ""
		m.FindingCursor = 0
		m.FindingScroll = 0
		m.Tab = TabFindings
		m.SetStatus(fmt.Sprintf("Filtered findings to %s", law.ID), false)
		return Command{ForceFullRepaint: true}
	case KeyRune:
		switch ev.Rune {
		case 'j':
			m.OverviewLawIdx = (m.OverviewLawIdx + 1) % n
		case 'k':
			m.OverviewLawIdx = (m.OverviewLawIdx + n - 1) % n
		}
	}
	return Command{}
}

func (m *Model) handleGraphKey(ev KeyEvent) Command {
	lines := m.graphRenderedLines()
	n := len(lines)
	switch ev.Kind {
	case KeyDown:
		if n > 0 && m.GraphCursor < n-1 {
			m.GraphCursor++
		}
	case KeyUp:
		if m.GraphCursor > 0 {
			m.GraphCursor--
		}
	case KeyPgDn:
		if n > 0 {
			m.GraphCursor = minInt(n-1, m.GraphCursor+10)
		}
	case KeyPgUp:
		m.GraphCursor = maxInt(0, m.GraphCursor-10)
	case KeyHome:
		m.GraphCursor = 0
	case KeyEnd:
		if n > 0 {
			m.GraphCursor = n - 1
		}
	case KeyEsc:
		if m.GraphZoomID != "" || m.GraphSearch != "" || m.GraphFilterIdx != 0 {
			m.GraphZoomID = ""
			m.GraphSearch = ""
			m.GraphFilterIdx = 0
			m.GraphCursor = 0
			m.GraphScroll = 0
			m.SetStatus("Cleared topology zoom and filters", false)
		}
	case KeyEnter:
		m.toggleGraphSelection(lines)
	case KeyRune:
		switch ev.Rune {
		case 'j':
			if n > 0 && m.GraphCursor < n-1 {
				m.GraphCursor++
			}
		case 'k':
			if m.GraphCursor > 0 {
				m.GraphCursor--
			}
		case ' ':
			m.toggleGraphSelection(lines)
		case 'f', 'F':
			m.GraphFilterIdx = (m.GraphFilterIdx + 1) % len(graphFilterNames)
			m.GraphCursor = 0
			m.GraphScroll = 0
			m.SetStatus("Topology filter: "+graphFilterNames[m.GraphFilterIdx], false)
		case 'z', 'Z':
			if m.GraphZoomID != "" {
				m.GraphZoomID = ""
				m.GraphCursor = 0
				m.GraphScroll = 0
				m.SetStatus("Exited subgraph zoom", false)
			} else if ln, ok := m.selectedGraphLine(lines); ok && ln.NodeID != "" {
				m.GraphZoomID = ln.NodeID
				m.GraphCursor = 0
				m.GraphScroll = 0
				m.SetStatus("Zoomed 2-hop subgraph around "+ln.NodeID, false)
			}
		case 'g', 'G':
			if node, ok := m.selectedGraphNode(lines); ok {
				host := node.Host
				if host == "" {
					host = node.TargetID
				}
				if host != "" {
					m.FindingHostFilter = host
					m.FindingLawFilter = ""
					m.FindingCursor = 0
					m.FindingScroll = 0
					m.Tab = TabFindings
					m.SetStatus("Filtered findings to asset "+host, false)
					return Command{ForceFullRepaint: true}
				}
			}
		}
	}
	return Command{}
}

func (m *Model) toggleGraphSelection(lines []topology.RenderedLine) {
	ln, ok := m.selectedGraphLine(lines)
	if !ok {
		return
	}
	if ln.IsFold && ln.GroupKey != "" {
		m.ExpandedGroups[ln.GroupKey] = !m.ExpandedGroups[ln.GroupKey]
		m.SetStatus("Expanded folded group", false)
	}
}

func (m *Model) handleFindingsKey(ev KeyEvent) Command {
	items := m.filteredFindings()
	n := len(items)
	switch ev.Kind {
	case KeyDown:
		if n > 0 && m.FindingCursor < n-1 {
			m.FindingCursor++
		}
	case KeyUp:
		if m.FindingCursor > 0 {
			m.FindingCursor--
		}
	case KeyPgDn:
		if n > 0 {
			m.FindingCursor = minInt(n-1, m.FindingCursor+10)
		}
	case KeyPgUp:
		m.FindingCursor = maxInt(0, m.FindingCursor-10)
	case KeyHome:
		m.FindingCursor = 0
	case KeyEnd:
		if n > 0 {
			m.FindingCursor = n - 1
		}
	case KeyEsc:
		m.FindingSearch = ""
		m.FindingLawFilter = ""
		m.FindingHostFilter = ""
		m.FindingSevIdx = 0
		m.FindingCursor = 0
		m.FindingScroll = 0
		m.SetStatus("Cleared finding filters", false)
	case KeyRune:
		switch ev.Rune {
		case 'j':
			if n > 0 && m.FindingCursor < n-1 {
				m.FindingCursor++
			}
		case 'k':
			if m.FindingCursor > 0 {
				m.FindingCursor--
			}
		case 'f', 'F':
			m.FindingSevIdx = (m.FindingSevIdx + 1) % len(findingSevFilters)
			m.FindingCursor = 0
			m.FindingScroll = 0
			m.SetStatus("Severity filter: "+findingSevFilters[m.FindingSevIdx], false)
		case 's', 'S':
			m.FindingActiveOnly = !m.FindingActiveOnly
			m.FindingCursor = 0
			m.FindingScroll = 0
			if m.FindingActiveOnly {
				m.SetStatus("Showing active findings only", false)
			} else {
				m.SetStatus("Showing all findings (including fixed/accepted)", false)
			}
		}
	}
	return Command{}
}

func (m *Model) handleDefenseKey(ev KeyEvent) Command {
	n := len(m.Snap.TrapEvents)
	if m.DefensePane == 1 {
		n = len(m.Snap.Anomalies)
	}
	switch ev.Kind {
	case KeyLeft, KeyRight:
		m.DefensePane = 1 - m.DefensePane
		m.DefenseCursor = 0
		m.DefenseScroll = 0
	case KeyDown:
		if n > 0 && m.DefenseCursor < n-1 {
			m.DefenseCursor++
		}
	case KeyUp:
		if m.DefenseCursor > 0 {
			m.DefenseCursor--
		}
	case KeyRune:
		switch ev.Rune {
		case 'h', 'l':
			m.DefensePane = 1 - m.DefensePane
			m.DefenseCursor = 0
			m.DefenseScroll = 0
		case 'j':
			if n > 0 && m.DefenseCursor < n-1 {
				m.DefenseCursor++
			}
		case 'k':
			if m.DefenseCursor > 0 {
				m.DefenseCursor--
			}
		}
	}
	return Command{}
}

func (m *Model) handleEnforcementKey(ev KeyEvent) Command {
	recs := m.filteredEnforcements()
	n := len(recs)
	switch ev.Kind {
	case KeyDown:
		if n > 0 && m.EnforceCursor < n-1 {
			m.EnforceCursor++
		}
	case KeyUp:
		if m.EnforceCursor > 0 {
			m.EnforceCursor--
		}
	case KeyRune:
		switch ev.Rune {
		case 'j':
			if n > 0 && m.EnforceCursor < n-1 {
				m.EnforceCursor++
			}
		case 'k':
			if m.EnforceCursor > 0 {
				m.EnforceCursor--
			}
		case 'f', 'F':
			m.EnforceFilterIdx = (m.EnforceFilterIdx + 1) % len(enforceFilterNames)
			m.EnforceCursor = 0
			m.EnforceScroll = 0
			m.SetStatus("Enforcement filter: "+enforceFilterNames[m.EnforceFilterIdx], false)
		case 'a', 'A':
			m.requestEnforcementConfirm(recs, ActionApprove, core.EnforcementPending)
		case 'd', 'D':
			m.requestEnforcementConfirm(recs, ActionDeny, core.EnforcementPending)
		case 'x', 'X':
			m.requestEnforcementConfirm(recs, ActionRollback, core.EnforcementActive)
		case 'o', 'O':
			if m.ReadOnly {
				m.SetStatus("Read-only mode: enforcement kill-switch disabled", true)
				return Command{}
			}
			if m.Snap.EnforcementStatus.Stopped {
				m.PendingAction = &ActionRequest{
					Kind:  ActionEnforceOn,
					Label: "Resume enforcement (kyuu enforce on)",
				}
			} else {
				m.PendingAction = &ActionRequest{
					Kind:  ActionEnforceOff,
					Label: "Emergency stop: roll back active rules and switch to observe mode (kyuu enforce off)",
				}
			}
			m.Modal = ModalConfirm
			return Command{ForceFullRepaint: true}
		}
	}
	return Command{}
}

func (m *Model) requestEnforcementConfirm(recs []core.EnforcementRecord, kind ActionKind, requiredStatus core.EnforcementStatus) {
	if m.ReadOnly {
		m.SetStatus("Read-only mode: enforcement mutations disabled", true)
		return
	}
	if len(recs) == 0 || m.EnforceCursor < 0 || m.EnforceCursor >= len(recs) {
		m.SetStatus("No enforcement record selected", true)
		return
	}
	rec := recs[m.EnforceCursor]
	if rec.Status != requiredStatus && !(requiredStatus == core.EnforcementActive && rec.Open()) {
		m.SetStatus(fmt.Sprintf("Cannot %s record in status %q (requires %q)", kind, rec.Status, requiredStatus), true)
		return
	}
	shortID := rec.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	m.PendingAction = &ActionRequest{
		Kind:     kind,
		RecordID: rec.ID,
		Label:    fmt.Sprintf("%s %s · %s %s", strings.ToUpper(string(kind)), shortID, rec.Kind, rec.Subject),
	}
	m.Modal = ModalConfirm
}

// --- Derived query helpers ---

func (m *Model) activeGraph() topology.AssetGraph {
	g := m.Snap.Graph
	if m.GraphZoomID != "" {
		g = g.Subgraph(m.GraphZoomID, 2)
	}
	var opts topology.FilterOptions
	switch graphFilterNames[m.GraphFilterIdx] {
	case "risky":
		opts.MinRisk = core.RiskMedium
	case "public":
		opts.Kinds = []topology.NodeKind{topology.NodeEdgeCDN, topology.NodeDomain, topology.NodeProxyRoute, topology.NodePortService, topology.NodeAIService}
	case "ai_service":
		opts.Kinds = []topology.NodeKind{topology.NodeAIService, topology.NodeHost}
	case "threats":
		opts.Kinds = []topology.NodeKind{topology.NodeAttackerIP, topology.NodeCanaryTrap, topology.NodeHost, topology.NodeEdgeCDN}
	}
	opts.Query = m.GraphSearch
	if len(opts.Kinds) > 0 || opts.MinRisk != "" || opts.Query != "" {
		g = g.Filter(opts)
	}
	return g
}

func (m *Model) graphRenderedLines() []topology.RenderedLine {
	g := m.activeGraph()
	selectedID := ""
	lines := topology.RenderGraphLines(g, topology.RenderOptions{
		ASCII:              m.Theme.ColorMode == ui.ColorModePlain,
		MaxChildrenPerKind: 8,
		ExpandedGroups:     m.ExpandedGroups,
		SelectedNodeID:     selectedID,
	})
	// Filter out pure header lines if actual nodes exist so cursor always lands on navigable rows.
	var nav []topology.RenderedLine
	for _, ln := range lines {
		if !ln.IsHeader {
			nav = append(nav, ln)
		}
	}
	if len(nav) == 0 {
		return lines
	}
	return nav
}

func (m *Model) selectedGraphLine(lines []topology.RenderedLine) (topology.RenderedLine, bool) {
	if len(lines) == 0 {
		return topology.RenderedLine{}, false
	}
	idx := m.GraphCursor
	if idx < 0 {
		idx = 0
	}
	if idx >= len(lines) {
		idx = len(lines) - 1
	}
	return lines[idx], true
}

func (m *Model) selectedGraphNode(lines []topology.RenderedLine) (topology.Node, bool) {
	ln, ok := m.selectedGraphLine(lines)
	if !ok || ln.NodeID == "" {
		return topology.Node{}, false
	}
	return m.Snap.Graph.NodeByID(ln.NodeID)
}

func (m *Model) filteredFindings() []core.Finding {
	sevFilter := findingSevFilters[m.FindingSevIdx]
	query := strings.ToLower(strings.TrimSpace(m.FindingSearch))
	lawFilter := strings.ToUpper(strings.TrimSpace(m.FindingLawFilter))
	hostFilter := strings.ToLower(strings.TrimSpace(m.FindingHostFilter))

	var out []core.Finding
	for _, f := range m.Snap.Findings {
		if m.FindingActiveOnly && !f.Status.IsActive() {
			continue
		}
		switch sevFilter {
		case "CRITICAL+":
			if f.Severity != core.RiskIntrusion && f.Severity != core.RiskCritical {
				continue
			}
		case "HIGH":
			if f.Severity != core.RiskHigh {
				continue
			}
		case "MEDIUM":
			if f.Severity != core.RiskMedium {
				continue
			}
		case "LOW":
			if f.Severity != core.RiskLow && f.Severity != core.RiskRecon {
				continue
			}
		}
		if lawFilter != "" && !findingMatchesLaw(f, lawFilter) {
			continue
		}
		if hostFilter != "" && !strings.EqualFold(f.Asset.Host, hostFilter) && !strings.Contains(strings.ToLower(f.Asset.Name), hostFilter) {
			continue
		}
		if query != "" {
			hay := strings.ToLower(f.Title + " " + f.RuleID + " " + f.Asset.Host + " " + f.Asset.Name + " " + f.Remediation.TemplateID)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity.Weight() != out[j].Severity.Weight() {
			return out[i].Severity.Weight() > out[j].Severity.Weight()
		}
		if out[i].Reachability.Level.RankWeight() != out[j].Reachability.Level.RankWeight() {
			return out[i].Reachability.Level.RankWeight() > out[j].Reachability.Level.RankWeight()
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (m *Model) filteredEnforcements() []core.EnforcementRecord {
	flt := enforceFilterNames[m.EnforceFilterIdx]
	var out []core.EnforcementRecord
	for _, rec := range m.Snap.EnforcementRecords {
		switch flt {
		case "pending":
			if rec.Status != core.EnforcementPending {
				continue
			}
		case "active":
			if !rec.Open() {
				continue
			}
		}
		out = append(out, rec)
	}
	return out
}

func (m *Model) clampCursors() {
	if n := len(m.Snap.ZeroTrust.Laws); n > 0 && m.OverviewLawIdx >= n {
		m.OverviewLawIdx = n - 1
	}
	if n := len(m.graphRenderedLines()); n == 0 {
		m.GraphCursor = 0
	} else if m.GraphCursor >= n {
		m.GraphCursor = n - 1
	}
	if n := len(m.filteredFindings()); n == 0 {
		m.FindingCursor = 0
	} else if m.FindingCursor >= n {
		m.FindingCursor = n - 1
	}
	defCount := len(m.Snap.TrapEvents)
	if m.DefensePane == 1 {
		defCount = len(m.Snap.Anomalies)
	}
	if defCount == 0 {
		m.DefenseCursor = 0
	} else if m.DefenseCursor >= defCount {
		m.DefenseCursor = defCount - 1
	}
	if n := len(m.filteredEnforcements()); n == 0 {
		m.EnforceCursor = 0
	} else if m.EnforceCursor >= n {
		m.EnforceCursor = n - 1
	}
}

func findingMatchesLaw(f core.Finding, law string) bool {
	if f.Evidence != nil {
		if raw, ok := f.Evidence["zt_law"].(string); ok && strings.EqualFold(strings.TrimSpace(raw), law) {
			return true
		}
	}
	prefix := strings.ToLower(strings.ReplaceAll(law, "-", "")) + "."
	return strings.HasPrefix(strings.ToLower(f.RuleID), prefix)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
