package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	maxMutationBodyBytes         = 64 << 10
	enforcementStateModeOverride = "mode_override"
)

// ConsoleCapabilities advertises which interactive console capabilities are enabled on this server.
type ConsoleCapabilities struct {
	Interactive        bool `json:"interactive"`
	EnforcementEnabled bool `json:"enforcement_enabled"`
	AutoDefenseEnabled bool `json:"auto_defense_enabled"`
	MissionsEnabled    bool `json:"missions_enabled"`
}

// DefenseChannelsView summarizes configured enforcement channels.
type DefenseChannelsView struct {
	Host   int  `json:"host"`
	Edge   bool `json:"edge"`
	AIApps bool `json:"ai_apps"`
}

// EnforcementActionView is a sanitized view of one core.EnforcementRecord for the Web Console.
type EnforcementActionView struct {
	ID       string `json:"id"`
	ShortID  string `json:"short_id"`
	Kind     string `json:"kind"`
	TargetID string `json:"target_id"`
	Subject  string `json:"subject"`
	// Count is how many addresses the action blocks, when it blocks a list. Sources are the first of them.
	Count         int      `json:"count,omitempty"`
	Sources       []string `json:"sources,omitempty"`
	listed        []string // all that the action blocks
	Channel       string   `json:"channel,omitempty"`
	Status        string   `json:"status"`
	Mode          string   `json:"mode,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	RollbackToken string   `json:"rollback_token,omitempty"`
	LedgerHash    string   `json:"ledger_hash,omitempty"`
	CanApprove    bool     `json:"can_approve"`
	// ApproveBlocked is the Code of what is missing when a pending action cannot be carried out.
	ApproveBlocked string `json:"approve_blocked,omitempty"`
	CanDeny        bool   `json:"can_deny"`
	CanRollback    bool   `json:"can_rollback"`
	// State is what is not settled about an open action, and Failure the reason, as a code of the page.
	State   string `json:"state,omitempty"`
	Failure string `json:"failure,omitempty"`
	// NotChecked names what the trial could not look at: "login", "sites", "logins".
	NotChecked []string `json:"not_checked,omitempty"`
	// Owner is set when the action is against an address of the owner or of many visitors.
	Owner *HomeOwner `json:"owner,omitempty"`
	Deed  string     `json:"deed,omitempty"` // what the source did, see core.Deed
	// Attack is set for a request that one answer decides together with the others of its attack.
	Attack string `json:"attack,omitempty"`
	Auto   bool   `json:"auto,omitempty"`  // KYUU took the action by itself
	Ended  string `json:"ended,omitempty"` // why it is over, as in core.EnforcementRecord
	// HeldUntil is set on a request whose source is blocked until then, while it waits for a person.
	HeldUntil string `json:"held_until,omitempty"`
	Hours     int    `json:"hours,omitempty"` // for how long a request blocks once it is approved
	Hold      bool   `json:"hold,omitempty"`  // the action is that short block
	Decoy     bool   `json:"decoy,omitempty"` // the source sees the decoy site in place of the website
	// PageRule is what a rule about one page does to its visitors.
	PageRule *core.PageRule `json:"page_rule,omitempty"`
	// Servers is set on the action that stands for all of its question, and With names that one on the others, see
	// core.EnforcementRecord.Question.
	Servers []ActionServer `json:"servers,omitempty"`
	With    string         `json:"with,omitempty"`
}

// AutoDefenseStatusView summarizes the autonomous wake controller posture.
type AutoDefenseStatusView struct {
	Enabled                bool   `json:"enabled"`
	Mode                   string `json:"mode"`
	AllowWAFModify         bool   `json:"allow_waf_modify"`
	AllowFirewallHotDeploy bool   `json:"allow_firewall_hot_deploy"`
	TotalAnomalies         int64  `json:"total_anomalies"`
	TotalWakes             int64  `json:"total_wakes"`
	ActiveWakes            int    `json:"active_wakes"`
	LastWakeAt             string `json:"last_wake_at,omitempty"`
}

// WakeSummaryView summarizes one recent autonomous Kyuu wake execution.
type WakeSummaryView struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Severity      string `json:"severity"`
	TargetID      string `json:"target_id"`
	SourceIP      string `json:"source_ip,omitempty"`
	Status        string `json:"status"`
	Summary       string `json:"summary"`
	WAFActions    int    `json:"waf_actions"`
	FirewallCount int    `json:"firewall_actions"`
	Timestamp     string `json:"timestamp"`
}

// MissionJobView tracks an operator-triggered async mission launched from the Web Console.
type MissionJobView struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // "audit" | "defend" | "wake"
	Target      string `json:"target,omitempty"`
	Mode        string `json:"mode"`
	Status      string `json:"status"` // "queued" | "running" | "completed" | "failed"
	Summary     string `json:"summary,omitempty"`
	Error       string `json:"error,omitempty"`
	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at,omitempty"`
	Actor       string `json:"actor,omitempty"`
}

// DefenseResponse is returned by GET /api/v1/defense and SSR /?view=defense.
type DefenseResponse struct {
	GeneratedAt    string                  `json:"generated_at"`
	Capabilities   ConsoleCapabilities     `json:"capabilities"`
	ConfiguredMode string                  `json:"configured_mode"`
	EffectiveMode  string                  `json:"effective_mode"`
	Stopped        bool                    `json:"stopped"`
	PendingCount   int                     `json:"pending_count"`
	ActiveCount    int                     `json:"active_count"`
	TotalActions   int                     `json:"total_actions"`
	Channels       DefenseChannelsView     `json:"channels"`
	AutoDefense    AutoDefenseStatusView   `json:"auto_defense"`
	Blocking       HomeBlocking            `json:"blocking"`
	PendingActions []EnforcementActionView `json:"pending_actions"`
	ActiveActions  []EnforcementActionView `json:"active_actions"`
	RecentActions  []EnforcementActionView `json:"recent_actions"` // with all of the two above
	RecentWakes    []WakeSummaryView       `json:"recent_wakes"`
	Missions       []MissionJobView        `json:"missions"`
	RecentEvents   []StreamEvent           `json:"recent_events"`
	KnownTargets   []string                `json:"known_targets"`

	blockOf func(core.IntrusionAlert) AddressBlock
}

// DefenseRuntimeSnapshot is supplied by an attached ConsoleController from kyuu serve.
type DefenseRuntimeSnapshot struct {
	ConfiguredMode     string
	LimitMode          string // the most permissive mode that the console may choose
	EffectiveMode      string
	Stopped            bool
	EnforcementEnabled bool
	AutoDefenseEnabled bool
	MissionsEnabled    bool
	Channels           DefenseChannelsView
	Hosts              []string // the servers that KYUU has a write channel to
	AutoDefense        AutoDefenseStatusView
	RecentWakes        []WakeSummaryView
	Missions           []MissionJobView
	RecentAnomalies    []anomaly.AnomalyEvent
	// Checks compare the records with the rules on every server with a write channel.
	Checks []core.ServerCheck
	// Owners are the addresses that are not blocked without a person.
	Owners []core.Owner
	// Auto counts what KYUU did by itself in the last 30 days, and AutoWrong how much of it was wrong.
	Auto, AutoWrong int
	// Answers are what a person said about whole attacks, as long as that holds.
	Answers []core.AttackAnswer
	// PFSetup are the commands that make pf on a Mac read the rules of KYUU, and PFUndo those that undo them.
	PFSetup, PFUndo []string
	// Hold is how long KYUU blocks an attacker while it asks, such as 15m, or empty. HoldChoice is whether the console can
	// switch that on.
	Hold       string
	HoldChoice bool
	// ApproveBlocked returns the Code of what keeps actor from approving a pending action, or "".
	ApproveBlocked func(rec core.EnforcementRecord, actor string) string
	// BlockOf says what can be done about the address of an intrusion.
	BlockOf func(core.IntrusionAlert) AddressBlock
}

// EnforcementToggleResult reports the outcome of emergency kill-switch off/on.
type EnforcementToggleResult struct {
	Stopped        bool     `json:"stopped"`
	EffectiveMode  string   `json:"effective_mode"`
	RolledBack     int      `json:"rolled_back"`
	Cancelled      int      `json:"cancelled"`
	ClearedTargets int      `json:"cleared_targets"`
	Warnings       []string `json:"warnings,omitempty"`
}

// MissionAuditRequest configures POST /api/v1/missions/audit.
type MissionAuditRequest struct {
	OnlyNew bool `json:"only_new,omitempty"`
}

// MissionDefendRequest configures POST /api/v1/missions/defend.
// Defaults strictly to read-only/dry-run posture unless server policy explicitly permits live actions.
type MissionDefendRequest struct {
	Target      string `json:"target"`
	Mode        string `json:"mode,omitempty"`
	AutoContain string `json:"auto_contain,omitempty"`
	DryRun      *bool  `json:"dry_run,omitempty"`
}

// MissionWakeRequest configures POST /api/v1/missions/wake.
type MissionWakeRequest struct {
	TargetID string `json:"target_id,omitempty"`
	SourceIP string `json:"source_ip,omitempty"`
	Category string `json:"category,omitempty"`
	Summary  string `json:"summary,omitempty"`
	DryRun   *bool  `json:"dry_run,omitempty"`
}

// ConsoleController bridges authenticated Web Console operations to runtime services in internal/app.
type ConsoleController interface {
	DefenseSnapshot(ctx context.Context) (DefenseRuntimeSnapshot, error)
	ApproveEnforcement(ctx context.Context, id, actor string) (core.EnforcementRecord, error)
	DenyEnforcement(ctx context.Context, id, actor string) (core.EnforcementRecord, error)
	// AnswerAttack decides about all requests of an attack and about its new sources. It returns before the servers have
	// their rules.
	AnswerAttack(ctx context.Context, id string, block bool, actor string) error
	RollbackEnforcement(ctx context.Context, id, actor, reason string) (core.EnforcementRecord, error)
	EnforcementOff(ctx context.Context, actor string) (EnforcementToggleResult, error)
	EnforcementOn(ctx context.Context, actor string) (EnforcementToggleResult, error)
	// ChangeOwner puts an address on the list of the owner's, or takes it off.
	ChangeOwner(ctx context.Context, address string, add bool, actor string) error
	StartAuditMission(ctx context.Context, req MissionAuditRequest, actor string) (MissionJobView, error)
	StartDefendMission(ctx context.Context, req MissionDefendRequest, actor string) (MissionJobView, error)
	StartWakeMission(ctx context.Context, req MissionWakeRequest, actor string) (MissionJobView, error)
}

func (s *Server) interactiveEnabled() bool {
	return s.cfg.EnableInteractive && s.cfg.Console != nil
}

// buildDefense describes the actions as actor may handle them.
func (s *Server) buildDefense(ctx context.Context, actor string) (DefenseResponse, error) {
	now := s.now()
	records, attacks, waiting, open, err := s.listActions(ctx)
	if err != nil {
		return DefenseResponse{}, err
	}

	overrideVal, err := s.cfg.Store.EnforcementState(ctx, enforcementStateModeOverride)
	if err != nil {
		return DefenseResponse{}, err
	}
	overrideMode := strings.ToLower(strings.TrimSpace(overrideVal))
	stopped := overrideMode == core.EnforcementModeObserve

	configuredMode := "observe"
	var channels DefenseChannelsView
	var adView AutoDefenseStatusView
	var caps ConsoleCapabilities
	if s.cfg.AppConfig != nil {
		configuredMode = s.cfg.AppConfig.EnforcementMode()
		caps.EnforcementEnabled = s.cfg.AppConfig.EnforcementEnabled()
		for _, t := range s.cfg.AppConfig.Targets {
			if t.EnforceChannelConfigured() {
				channels.Host++
			}
		}
		channels.Edge = s.cfg.AppConfig.Cloudflare.WAF.Enabled
		channels.AIApps = len(s.cfg.AppConfig.Enforcement.AIApps) > 0
		adView = AutoDefenseStatusView{
			Enabled:                s.cfg.AppConfig.AutoDefense.Enabled,
			Mode:                   firstNonEmpty(strings.ToLower(strings.TrimSpace(s.cfg.AppConfig.AutoDefense.Mode)), core.AutoDefenseModeObserve),
			AllowWAFModify:         s.cfg.AppConfig.AutoDefense.AllowWAFModify,
			AllowFirewallHotDeploy: s.cfg.AppConfig.AutoDefense.AllowFirewallHotDeploy,
		}
		caps.AutoDefenseEnabled = s.cfg.AppConfig.AutoDefense.Enabled
	}
	if adView.Mode == "" {
		adView.Mode = core.AutoDefenseModeObserve
	}

	effectiveMode := configuredMode
	if overrideMode != "" {
		effectiveMode = overrideMode
	}

	var recentWakes []WakeSummaryView
	var missions []MissionJobView
	var approveBlocked func(core.EnforcementRecord, string) string
	var blockOf func(core.IntrusionAlert) AddressBlock
	blocking := homeBlocking(DefenseRuntimeSnapshot{})
	limitMode := ""
	if s.cfg.Console != nil {
		snap, err := s.cfg.Console.DefenseSnapshot(ctx)
		if err != nil {
			return DefenseResponse{}, err
		}
		if snap.ConfiguredMode != "" {
			configuredMode = cleanSafeProse(snap.ConfiguredMode)
		}
		if snap.EffectiveMode != "" {
			effectiveMode = cleanSafeProse(snap.EffectiveMode)
		}
		limitMode = cleanSafeProse(snap.LimitMode)
		stopped = snap.Stopped
		caps.EnforcementEnabled = snap.EnforcementEnabled
		caps.AutoDefenseEnabled = snap.AutoDefenseEnabled
		caps.MissionsEnabled = snap.MissionsEnabled
		channels = snap.Channels
		adView = sanitizeAutoDefenseView(snap.AutoDefense)
		recentWakes = sanitizeWakeSummaries(snap.RecentWakes)
		missions = sanitizeMissionJobs(snap.Missions)
		approveBlocked, blockOf = snap.ApproveBlocked, snap.BlockOf
		blocking = homeBlocking(snap)
	}
	blocking.Enabled, blocking.Mode, blocking.Limit = caps.EnforcementEnabled, effectiveMode, firstNonEmpty(limitMode, configuredMode)
	blocking.Waiting, blocking.Active = waiting, open
	blocking.Edge = channels.Edge
	if blocking.Unable, err = s.unableActions(ctx, blocking.Servers, now); err != nil {
		return DefenseResponse{}, err
	}
	caps.Interactive = s.interactiveEnabled()
	if !caps.Interactive {
		caps.MissionsEnabled = false
	}

	for _, a := range attacks {
		approved := slices.ContainsFunc(blocking.Allowed, func(k HomeAllowed) bool { return k.ID == a.ID })
		blocking.Attacks = append(blocking.Attacks, homeAttack(a, approved, actor, approveBlocked))
	}

	pending := make([]EnforcementActionView, 0)
	active := make([]EnforcementActionView, 0)
	recent := make([]EnforcementActionView, 0, len(records))
	for _, rec := range records {
		v := s.buildEnforcementActionView(rec, caps.Interactive)
		if v.CanApprove && approveBlocked != nil {
			v.ApproveBlocked = approveBlocked(rec, actor)
			v.CanApprove = v.ApproveBlocked == ""
		}
		recent = append(recent, v)
	}
	joinActions(records, recent, func(rec core.EnforcementRecord) string {
		if approveBlocked == nil {
			return CodeNoHostChannel
		}
		return approveBlocked(rec, actor)
	})
	for i, rec := range records {
		switch rec.Status {
		case core.EnforcementPending:
			pending = append(pending, recent[i])
		case core.EnforcementActive, core.EnforcementApplying:
			active = append(active, recent[i])
		}
	}

	targets := s.collectKnownTargets(ctx)
	events := s.stream.Recent(25)
	// Present newest-first in the snapshot payload.
	revEvents := make([]StreamEvent, len(events))
	for i := range events {
		revEvents[len(events)-1-i] = events[i]
	}

	if recentWakes == nil {
		recentWakes = []WakeSummaryView{}
	}
	if missions == nil {
		missions = []MissionJobView{}
	}

	return DefenseResponse{
		GeneratedAt:    now.UTC().Format(time.RFC3339),
		Capabilities:   caps,
		ConfiguredMode: configuredMode,
		EffectiveMode:  effectiveMode,
		Stopped:        stopped,
		PendingCount:   waiting,
		ActiveCount:    open,
		TotalActions:   len(records),
		Channels:       channels,
		AutoDefense:    adView,
		Blocking:       blocking,
		PendingActions: pending,
		ActiveActions:  active,
		RecentActions:  recent,
		RecentWakes:    recentWakes,
		Missions:       missions,
		RecentEvents:   revEvents,
		KnownTargets:   targets,
		blockOf:        blockOf,
	}, nil
}

func (s *Server) collectKnownTargets(ctx context.Context) []string {
	set := make(map[string]struct{})
	if s.cfg.AppConfig != nil {
		for _, t := range s.cfg.AppConfig.Targets {
			if id := cleanSafeProse(firstNonEmpty(t.ID, t.Host)); id != "" {
				set[id] = struct{}{}
			}
		}
	}
	if ids, err := s.cfg.Store.FactTargets(ctx); err == nil {
		for _, id := range ids {
			if tid := cleanSafeProse(id); tid != "" {
				set[tid] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (s *Server) buildEnforcementActionView(rec core.EnforcementRecord, interactive bool) EnforcementActionView {
	shortID := rec.ID
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	expires := ""
	if rec.ExpiresAt != nil && !rec.ExpiresAt.IsZero() {
		expires = rec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	rollbackTok := ""
	ledgerHash := ""
	if rec.Receipts != nil {
		rollbackTok = escapeUntrustedField(rec.Receipts["rollback_token"], 48)
		ledgerHash = escapeUntrustedField(rec.Receipts["ledger_hash"], 24)
	}
	channelStr := ""
	if len(rec.Channels) > 0 {
		channelStr = strings.Join(rec.Channels, ",")
	}
	reason := firstNonEmpty(rec.Reason, rec.Summary, rec.Error)
	attack := ""
	if rec.WaitsWithAttack() {
		attack = rec.Attack()
	}
	var owner *HomeOwner
	if rec.Owner != nil {
		o := homeOwner(*rec.Owner)
		owner = &o
	}
	var notChecked []string
	if rec.Trial != nil {
		notChecked = rec.Trial.NotChecked
	}
	subject := rec.Subject
	if rec.Kind == "waf_rule" {
		// The stored subject is the internal name of the rule.
		subject = wafRuleSubject(rec.Candidate)
	}
	page := rec.PageRule()
	if page != nil {
		subject = strings.TrimSuffix(page.Page+" · "+page.Site, " · ")
		page.Page, page.Site = escapeUntrustedField(page.Page, 140), escapeUntrustedField(page.Site, 120)
	}
	held := ""
	if rec.Status == core.EnforcementPending && rec.HeldUntil != nil && s.now().Before(*rec.HeldUntil) {
		held = timeOrNone(*rec.HeldUntil)
	}
	hours := 0
	if rec.Status == core.EnforcementPending {
		hours = int(rec.RuleTTL / time.Hour)
	}
	listed, count, sources := rec.Listed(), 0, []string(nil)
	if rec.Kind == "block_sources" {
		count, sources = len(listed), listed[:min(len(listed), maxShownSources)]
	}
	return EnforcementActionView{
		Count:         count,
		Sources:       sources,
		listed:        listed,
		ID:            escapeUntrustedField(rec.ID, 80),
		ShortID:       escapeUntrustedField(shortID, 16),
		Kind:          cleanSafeProse(rec.Kind),
		TargetID:      firstNonEmpty(cleanSafeProse(rec.TargetID), "edge"),
		Subject:       escapeUntrustedField(defangEmbeddedURLs(subject), 120),
		Channel:       cleanSafeProse(channelStr),
		Status:        cleanSafeProse(string(rec.Status)),
		Mode:          cleanSafeProse(rec.Verdict),
		Reason:        cleanSafeProse(reason),
		CreatedAt:     formatTimestampUTC(rec.CreatedAt, s.now()),
		UpdatedAt:     formatTimestampUTC(rec.UpdatedAt, s.now()),
		ExpiresAt:     expires,
		RollbackToken: rollbackTok,
		LedgerHash:    ledgerHash,
		CanApprove:    interactive && rec.Status == core.EnforcementPending,
		CanDeny:       interactive && rec.Status == core.EnforcementPending,
		CanRollback:   interactive && rec.Open(),
		State:         actionState(rec),
		Failure:       failureCode(rec.Error),
		NotChecked:    notChecked,
		Owner:         owner,
		Deed:          cleanSafeProse(string(rec.Deed)),
		Attack:        attack,
		Auto:          rec.Auto,
		Ended:         cleanSafeProse(rec.Ended),
		HeldUntil:     held,
		Hours:         hours,
		Hold:          rec.Hold != "",
		Decoy:         rec.ToDecoy(),
		PageRule:      page,
	}
}

// wafRuleSubject says what a WAF rule matches, for example "198.51.100.44" or "/.env +2 · sqlmap". The conditions of
// one rule are joined with " · ". It is empty when the stored rule is not readable.
func wafRuleSubject(candidate string) string {
	var rule struct {
		Predicate struct {
			SourceIPs         []string          `json:"source_ips"`
			SourceCIDRs       []string          `json:"source_cidrs"`
			PathPrefixes      []string          `json:"path_prefixes"`
			PathContains      []string          `json:"path_contains"`
			UserAgentContains []string          `json:"user_agent_contains"`
			HeaderMatches     map[string]string `json:"header_matches"`
			HeaderExists      []string          `json:"header_exists"`
			Behavior          struct {
				Paths           []string `json:"paths"`
				PathFamilies    []string `json:"path_families"`
				RawPathMarkers  []string `json:"raw_path_markers"`
				HeaderNames     []string `json:"header_names"`
				UserAgentTokens []string `json:"user_agent_tokens"`
				JA4             []string `json:"ja4"`
				ASNs            []uint32 `json:"asns"`
			} `json:"behavior"`
		} `json:"predicate"`
	}
	if err := json.Unmarshal([]byte(candidate), &rule); err != nil {
		return ""
	}
	p, b := rule.Predicate, rule.Predicate.Behavior
	sources := append([]string(nil), p.SourceIPs...)
	for _, raw := range p.SourceCIDRs {
		if n, err := netip.ParsePrefix(raw); err == nil && n.IsSingleIP() {
			raw = n.Addr().String()
		}
		sources = append(sources, raw)
	}
	var networks []string
	for _, n := range b.ASNs {
		networks = append(networks, "AS"+strconv.FormatUint(uint64(n), 10))
	}
	var parts []string
	for _, values := range [][]string{
		sources,
		slices.Concat(p.PathPrefixes, p.PathContains, b.Paths, b.PathFamilies, b.RawPathMarkers),
		slices.Concat(p.UserAgentContains, b.UserAgentTokens, p.HeaderExists, slices.Sorted(maps.Keys(p.HeaderMatches)), b.HeaderNames),
		b.JA4,
		networks,
	} {
		switch len(values) {
		case 0:
		case 1:
			parts = append(parts, values[0])
		default:
			parts = append(parts, values[0]+" +"+strconv.Itoa(len(values)-1))
		}
	}
	return strings.Join(parts, " · ")
}

func sanitizeAutoDefenseView(in AutoDefenseStatusView) AutoDefenseStatusView {
	in.Mode = firstNonEmpty(cleanSafeProse(in.Mode), core.AutoDefenseModeObserve)
	in.LastWakeAt = escapeUntrustedField(in.LastWakeAt, 40)
	return in
}

func sanitizeWakeSummaries(in []WakeSummaryView) []WakeSummaryView {
	out := make([]WakeSummaryView, 0, len(in))
	for _, w := range in {
		out = append(out, WakeSummaryView{
			ID:            escapeUntrustedField(w.ID, 64),
			Category:      cleanSafeProse(w.Category),
			Severity:      sanitizeEventSeverity(w.Severity),
			TargetID:      cleanSafeProse(w.TargetID),
			SourceIP:      escapeUntrustedField(w.SourceIP, 64),
			Status:        cleanSafeProse(w.Status),
			Summary:       cleanSafeProse(w.Summary),
			WAFActions:    w.WAFActions,
			FirewallCount: w.FirewallCount,
			Timestamp:     escapeUntrustedField(w.Timestamp, 40),
		})
	}
	return out
}

func sanitizeMissionJobs(in []MissionJobView) []MissionJobView {
	out := make([]MissionJobView, 0, len(in))
	for _, j := range in {
		out = append(out, MissionJobView{
			ID:          escapeUntrustedField(j.ID, 64),
			Kind:        cleanSafeProse(j.Kind),
			Target:      cleanSafeProse(j.Target),
			Mode:        cleanSafeProse(j.Mode),
			Status:      cleanSafeProse(j.Status),
			Summary:     cleanSafeProse(j.Summary),
			Error:       cleanSafeProse(j.Error),
			StartedAt:   escapeUntrustedField(j.StartedAt, 40),
			CompletedAt: escapeUntrustedField(j.CompletedAt, 40),
			Actor:       cleanSafeProse(j.Actor),
		})
	}
	return out
}

func formatTimestampUTC(t, fallback time.Time) string {
	if !t.IsZero() {
		return t.UTC().Format(time.RFC3339)
	}
	return fallback.UTC().Format(time.RFC3339)
}

func (s *Server) handleAPIDefense(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/defense" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	resp, err := s.buildDefense(r.Context(), requestAuditActor(r))
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

// recordConsoleLedger writes a tamper-evident SHA-256 audit entry BEFORE executing any mutating console operation.
func (s *Server) recordConsoleLedger(action, target, actor string, detail map[string]string) error {
	if s.cfg.Ledger == nil {
		return errors.New("dashboard: audit ledger is required for interactive mutations")
	}
	_, err := s.cfg.Ledger.Append(action, actor, target, consoleDetails(detail))
	return err
}

// recordConsoleRemoval is recordConsoleLedger for a stop, an undo or a refusal. Those go on when it cannot be written: the
// enforcer reports that.
func (s *Server) recordConsoleRemoval(action, target, actor string, detail map[string]string) {
	if s.cfg.Ledger != nil {
		_, _ = s.cfg.Ledger.AppendRemoval(action, actor, target, consoleDetails(detail))
	}
}

func consoleDetails(detail map[string]string) map[string]string {
	sanitized := make(map[string]string, len(detail)+1)
	sanitized["decision"] = "requested"
	for k, v := range detail {
		if sk := escapeUntrustedField(k, 48); sk != "" {
			sanitized[sk] = escapeUntrustedField(defangEmbeddedURLs(v), 160)
		}
	}
	return sanitized
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONBody(w, r, dst, maxMutationBodyBytes)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errors.New("request body too large")
		}
		return errors.New("failed to read request body")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("invalid JSON payload")
	}
	return nil
}

func (s *Server) handleAPIEnforcementAction(w http.ResponseWriter, r *http.Request) {
	if !s.interactiveEnabled() {
		w.Header().Set("Allow", "GET, HEAD")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Interactive controls are disabled")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !checkMutationOrigin(r, s.resolveExpectedToken() == "") {
		s.writeJSONError(w, http.StatusForbidden, "Cross-origin write request rejected")
		return
	}

	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/enforcement/"), "/")
	actor := requestAuditActor(r)

	switch rest {
	case "owners":
		s.changeOwner(w, r, actor)
		return

	case "off":
		s.recordConsoleRemoval("dashboard.enforcement.off", "all", actor, nil)
		res, err := s.cfg.Console.EnforcementOff(r.Context(), actor)
		if err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
			return
		}
		s.PublishEvent(StreamEvent{
			Kind:     "enforcement_update",
			Severity: string(core.RiskHigh),
			Summary:  "Enforcement stopped via web console",
			Data: map[string]any{
				"stopped":     res.Stopped,
				"rolled_back": res.RolledBack,
				"cancelled":   res.Cancelled,
			},
		})
		s.writeJSON(w, http.StatusOK, res)
		return

	case "on":
		if err := s.recordConsoleLedger("dashboard.enforcement.on", "all", actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		res, err := s.cfg.Console.EnforcementOn(r.Context(), actor)
		if err != nil {
			s.writeCodedError(w, http.StatusBadRequest, err)
			return
		}
		s.PublishEvent(StreamEvent{
			Kind:     "enforcement_update",
			Severity: string(core.RiskPass),
			Summary:  "Enforcement resumed via web console",
			Data: map[string]any{
				"stopped":        res.Stopped,
				"effective_mode": res.EffectiveMode,
			},
		})
		s.writeJSON(w, http.StatusOK, res)
		return
	}

	parts := strings.Split(rest, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
		s.writeJSONError(w, http.StatusNotFound, "Unknown enforcement action")
		return
	}
	id := strings.TrimSpace(parts[0])
	verb := strings.ToLower(strings.TrimSpace(parts[1]))
	if core.IsAttackID(id) {
		s.answerAttack(w, r, id, verb, actor)
		return
	}

	var body struct {
		Reason string `json:"reason,omitempty"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	var (
		rec core.EnforcementRecord
		err error
	)
	switch verb {
	case "approve":
		if lErr := s.recordConsoleLedger("dashboard.enforcement.approve", id, actor, nil); lErr != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		rec, err = s.cfg.Console.ApproveEnforcement(r.Context(), id, actor)
	case "deny":
		s.recordConsoleRemoval("dashboard.enforcement.deny", id, actor, nil)
		rec, err = s.cfg.Console.DenyEnforcement(r.Context(), id, actor)
	case "rollback":
		s.recordConsoleRemoval("dashboard.enforcement.rollback", id, actor, map[string]string{"reason": body.Reason})
		rec, err = s.cfg.Console.RollbackEnforcement(r.Context(), id, actor, strings.TrimSpace(body.Reason))
	default:
		s.writeJSONError(w, http.StatusNotFound, "Unknown enforcement verb")
		return
	}
	status, outcome := http.StatusOK, "completed"
	if err != nil {
		// KYUU goes on with an action that a channel has not confirmed, and the console says how far it is. On several servers it
		// can be another action than the one that was named.
		now, gErr := s.cfg.Store.GetEnforcementRecord(context.WithoutCancel(r.Context()), firstNonEmpty(rec.ID, id))
		if gErr == nil && (verb == "approve" && now.Status == core.EnforcementApplying || verb == "rollback" && actionState(now) == StateUndoing) {
			rec, err, status, outcome = now, nil, http.StatusAccepted, "not confirmed yet"
		}
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, store.ErrAmbiguousEnforcementID) {
			status = http.StatusConflict
		}
		s.writeCodedError(w, status, err)
		return
	}

	view := s.buildEnforcementActionView(rec, true)
	s.PublishEvent(StreamEvent{
		Kind:     "enforcement_update",
		Target:   view.TargetID,
		Severity: string(core.RiskMedium),
		Summary:  "Enforcement action " + verb + " " + outcome + " for " + firstNonEmpty(view.Subject, view.ShortID),
		Data: map[string]any{
			"action_id": view.ID,
			"verb":      verb,
			"status":    view.Status,
		},
	})
	s.writeJSON(w, status, view)
}

func (s *Server) handleAPIMissions(w http.ResponseWriter, r *http.Request) {
	if !s.interactiveEnabled() {
		w.Header().Set("Allow", "GET, HEAD")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Interactive controls are disabled")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !checkMutationOrigin(r, s.resolveExpectedToken() == "") {
		s.writeJSONError(w, http.StatusForbidden, "Cross-origin write request rejected")
		return
	}

	kind := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/missions/"), "/")
	actor := requestAuditActor(r)

	switch kind {
	case "audit":
		var req MissionAuditRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		onlyNewStr := "false"
		if req.OnlyNew {
			onlyNewStr = "true"
		}
		if err := s.recordConsoleLedger("dashboard.mission.audit", "targets", actor, map[string]string{"only_new": onlyNewStr}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		job, err := s.cfg.Console.StartAuditMission(r.Context(), req, actor)
		if err != nil {
			s.writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		s.PublishEvent(StreamEvent{
			Kind:    "mission_progress",
			Summary: "Audit mission started",
			Data:    map[string]any{"job_id": job.ID, "status": job.Status},
		})
		s.writeJSON(w, http.StatusAccepted, sanitizeMissionJobs([]MissionJobView{job})[0])

	case "defend":
		var req MissionDefendRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.TrimSpace(req.Target) == "" {
			s.writeJSONError(w, http.StatusBadRequest, "Target is required")
			return
		}
		dryRun := true
		if req.DryRun != nil {
			dryRun = *req.DryRun
		}
		req.DryRun = &dryRun
		dryRunStr := "true"
		if !dryRun {
			dryRunStr = "false"
		}
		if err := s.recordConsoleLedger("dashboard.mission.defend", req.Target, actor, map[string]string{
			"mode":    req.Mode,
			"dry_run": dryRunStr,
		}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		job, err := s.cfg.Console.StartDefendMission(r.Context(), req, actor)
		if err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.PublishEvent(StreamEvent{
			Kind:    "mission_progress",
			Target:  req.Target,
			Summary: "Defend mission queued for " + cleanSafeProse(req.Target),
			Data:    map[string]any{"job_id": job.ID, "status": job.Status, "dry_run": dryRun},
		})
		s.writeJSON(w, http.StatusAccepted, sanitizeMissionJobs([]MissionJobView{job})[0])

	case "wake":
		var req MissionWakeRequest
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		dryRun := true
		if req.DryRun != nil {
			dryRun = *req.DryRun
		}
		req.DryRun = &dryRun
		dryRunStr := "true"
		if !dryRun {
			dryRunStr = "false"
		}
		if err := s.recordConsoleLedger("dashboard.mission.wake", firstNonEmpty(req.TargetID, "local"), actor, map[string]string{
			"category": req.Category,
			"dry_run":  dryRunStr,
		}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		job, err := s.cfg.Console.StartWakeMission(r.Context(), req, actor)
		if err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.PublishEvent(StreamEvent{
			Kind:    "mission_progress",
			Target:  req.TargetID,
			Summary: "Anomaly wake mission queued",
			Data:    map[string]any{"job_id": job.ID, "status": job.Status, "dry_run": dryRun},
		})
		s.writeJSON(w, http.StatusAccepted, sanitizeMissionJobs([]MissionJobView{job})[0])

	default:
		s.writeJSONError(w, http.StatusNotFound, "Unknown mission kind")
	}
}
