package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// RedactionMapSaver persists ONLY encrypted semantic placeholder maps via security.Vault.
// Zero domain write methods exist on this interface.
type RedactionMapSaver interface {
	SaveRedactionMap(ctx context.Context, sessionID string, mapping map[string]string, vault *security.Vault, ttl time.Duration) error
}

// rawBlobForbiddenKeys mirrors Layer 1 exclusions so raw logs, files, and full configs never leave KYUU via MCP.
var mcpForbiddenRawBlobKeys = map[string]bool{
	"raw":             true,
	"raw_log":         true,
	"raw_logs":        true,
	"log_lines":       true,
	"raw_file":        true,
	"file_content":    true,
	"file_body":       true,
	"config_body":     true,
	"config_content":  true,
	"full_config":     true,
	"raw_config":      true,
	"raw_output":      true,
	"stdout":          true,
	"stderr":          true,
	"snippet":         true,
	"source_line":     true,
	"raw_line":        true,
	"callback_url":    true,
	"credential_used": true,
}

// structuralVerbatimKeys lists deterministic schema/enum/hash fields that must not be mistaken for domains by free-text regexes,
// while still being checked against core.ValidateEvidence for any accidental secret patterns.
var structuralVerbatimKeys = map[string]bool{
	"id":                   true,
	"finding_id":           true,
	"trap_id":              true,
	"fingerprint":          true,
	"content_hash":         true,
	"rule_id":              true,
	"module":               true,
	"severity":             true,
	"impact":               true,
	"status":               true,
	"level":                true,
	"scope":                true,
	"asset_scope":          true,
	"asset_type":           true,
	"tier":                 true,
	"trap_tier":            true,
	"kind":                 true,
	"plugin_id":            true,
	"trap_plugin_id":       true,
	"current_template_id":  true,
	"template_id":          true,
	"cve":                  true,
	"package":              true,
	"ecosystem":            true,
	"installed_version":    true,
	"fixed_version":        true,
	"score_summary":        true,
	"law_id":               true,
	"redaction_session_id": true,
	"first_seen_at":        true,
	"last_seen_at":         true,
	"created_at":           true,
	"updated_at":           true,
	"expires_at":           true,
	"triggered_at":         true,
	"collected_at":         true,
	"generated_at":         true,
	"window_start":         true,
	"window_end":           true,
	"action_id":            true,
	"node_id":              true,
	"edge_id":              true,
	"from":                 true,
	"to":                   true,
	"verdict":              true,
	"exposure":             true,
	"risk":                 true,
	"proto":                true,
	"configured_mode":      true,
	"effective_mode":       true,
	"waf_backend":          true,
	"default_waf_action":   true,
	"min_severity":         true,
}

// MCPFindingView represents a single finding after Layer 1 + Layer 2 semantic redaction.
type MCPFindingView struct {
	llm.RedactedFindingFacts
	Fingerprint   string `json:"fingerprint"`
	Status        string `json:"status"`
	Explanation   string `json:"explanation,omitempty"`
	AIExplanation string `json:"ai_explanation,omitempty"`
	FirstSeenAt   string `json:"first_seen_at,omitempty"`
	LastSeenAt    string `json:"last_seen_at,omitempty"`
}

// MCPZeroTrustLawView represents one of ZT-01..ZT-06 with redacted summary prose.
type MCPZeroTrustLawView struct {
	LawID      string   `json:"law_id"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	Score      *int     `json:"score,omitempty"`
	FindingIDs []string `json:"finding_ids,omitempty"`
	Summary    string   `json:"summary"`
}

// MCPZeroTrustView represents the 6-law Zero Trust breakdown paired with "Score/100 · Assessed/6".
type MCPZeroTrustView struct {
	Score         int                   `json:"score"`
	HasScore      bool                  `json:"has_score"`
	AssessedCount int                   `json:"assessed_count"`
	TotalLaws     int                   `json:"total_laws"`
	ScoreSummary  string                `json:"score_summary"`
	Laws          []MCPZeroTrustLawView `json:"laws"`
}

// MCPCoverageView lists what the stored results behind an answer miss.
type MCPCoverageView struct {
	Audited       bool                  `json:"audited"`
	FailedSources []MCPFailedSourceView `json:"failed_sources"`
	NotRead       []MCPNotReadView      `json:"not_read"`
}

// MCPFailedSourceView is a source that the last audit could not collect.
type MCPFailedSourceView struct {
	Kind  string `json:"kind"`
	ID    string `json:"id"`
	Error string `json:"error"`
}

// MCPNotReadView is a part of a collected host that was not read.
type MCPNotReadView struct {
	Host string `json:"host"`
	Part string `json:"part"`
}

// MCPTrapView represents an issued decoy with defanged + redacted URL and zero raw callback tokens.
type MCPTrapView struct {
	ID          string `json:"id"`
	PluginID    string `json:"plugin_id"`
	Tier        string `json:"tier"`
	Host        string `json:"host,omitempty"`
	Location    string `json:"location,omitempty"`
	DefangedURL string `json:"defanged_url,omitempty"`
	Active      bool   `json:"active"`
	CreatedAt   string `json:"created_at,omitempty"`
}

// MCPTrapTriggerView represents a sanitized and semantically redacted canary trigger summary.
type MCPTrapTriggerView struct {
	ID             string `json:"id"`
	TrapID         string `json:"trap_id,omitempty"`
	Tier           string `json:"tier"`
	Kind           string `json:"kind"`
	Host           string `json:"host,omitempty"`
	SourceIP       string `json:"source_ip"`
	ASN            string `json:"asn,omitempty"`
	Country        string `json:"country,omitempty"`
	RoutePath      string `json:"route_path,omitempty"`
	UserAgent      string `json:"user_agent,omitempty"`
	RequestSummary string `json:"request_summary,omitempty"`
	AuthPresent    bool   `json:"auth_present"`
	CredentialKind string `json:"credential_kind,omitempty"`
	TriggeredAt    string `json:"triggered_at,omitempty"`
}

// MCPReconPathView represents hit counts for a single sanitized decoy route path.
type MCPReconPathView struct {
	Route string `json:"route"`
	Hits  int    `json:"hits"`
}

// MCPReconASNView represents redacted daily external recon statistics for one ASN.
type MCPReconASNView struct {
	ASN           string `json:"asn"`
	Hits          int    `json:"hits"`
	TopPath       string `json:"top_path"`
	UniqueIPs     int    `json:"unique_ips"`
	PrevWeekDelta int    `json:"prev_week_delta"`
}

// MCPEgressPolicyHostView summarizes outbound firewall/egress posture for one redacted host without raw configs.
type MCPEgressPolicyHostView struct {
	Host                    string   `json:"host"`
	DefaultOutboundPolicy   string   `json:"default_outbound_policy"`
	UnrestrictedOutbound    bool     `json:"unrestricted_outbound"`
	FirewallBackend         string   `json:"firewall_backend,omitempty"`
	ObservedDestinations24h int      `json:"observed_destinations_24h"`
	ObservedDestinations    []string `json:"observed_destinations,omitempty"`
}

// MCPFactSummaryView exposes a minimized, sanitized, and semantically redacted fact summary for kyuu_ask.
type MCPFactSummaryView struct {
	ID          string         `json:"id"`
	Collector   string         `json:"collector"`
	Host        string         `json:"host,omitempty"`
	Kind        string         `json:"kind"`
	Key         string         `json:"key"`
	Facts       map[string]any `json:"facts,omitempty"`
	CollectedAt string         `json:"collected_at,omitempty"`
}

// MCPEnforcementActionView exposes a sanitized, semantically redacted summary of one enforcement record
// (never raw Candidate JSON or raw receipt tokens).
type MCPEnforcementActionView struct {
	ActionID  string `json:"action_id"`
	Kind      string `json:"kind"`
	Status    string `json:"status"`
	Verdict   string `json:"verdict,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Source    string `json:"source,omitempty"`
	Target    string `json:"target,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Summary   string `json:"summary,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Error     string `json:"error,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// MCPTopologyNodeView represents one topology node with an opaque redacted node_id and semantic placeholders.
type MCPTopologyNodeView struct {
	NodeID         string         `json:"node_id"`
	Kind           string         `json:"kind"`
	Layer          int            `json:"layer"`
	Label          string         `json:"label"`
	Sublabel       string         `json:"sublabel,omitempty"`
	Host           string         `json:"host,omitempty"`
	Address        string         `json:"address,omitempty"`
	Port           int            `json:"port,omitempty"`
	Proto          string         `json:"proto,omitempty"`
	Exposure       string         `json:"exposure,omitempty"`
	Risk           string         `json:"risk"`
	ZeroTrustLaws  []string       `json:"zero_trust_laws,omitempty"`
	FindingIDs     []string       `json:"finding_ids,omitempty"`
	FindingCount   int            `json:"finding_count"`
	ActionIDs      []string       `json:"action_ids,omitempty"`
	ActiveActions  int            `json:"active_actions"`
	PendingActions int            `json:"pending_actions"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// MCPTopologyEdgeView represents one directed relationship using opaque redacted node_id references.
type MCPTopologyEdgeView struct {
	EdgeID   string `json:"edge_id"`
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"`
	Label    string `json:"label,omitempty"`
	Port     int    `json:"port,omitempty"`
	Proto    string `json:"proto,omitempty"`
	Risk     string `json:"risk,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

func redactEnforcementRecordForMCP(r *llm.Redactor, rec core.EnforcementRecord) MCPEnforcementActionView {
	targetPH := ""
	if strings.TrimSpace(rec.TargetID) != "" {
		targetPH = r.RedactHost(rec.TargetID)
	}
	subjectPH := redactEnforcementSubject(r, rec.Subject)
	var createdAt, updatedAt, expiresAt string
	if !rec.CreatedAt.IsZero() {
		createdAt = rec.CreatedAt.UTC().Format(time.RFC3339)
	}
	if !rec.UpdatedAt.IsZero() {
		updatedAt = rec.UpdatedAt.UTC().Format(time.RFC3339)
	}
	if rec.ExpiresAt != nil && !rec.ExpiresAt.IsZero() {
		expiresAt = rec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return MCPEnforcementActionView{
		ActionID:  rec.ID,
		Kind:      llm.SanitizeAttackerPayload(rec.Kind, 48),
		Status:    string(rec.Status),
		Verdict:   llm.SanitizeAttackerPayload(rec.Verdict, 32),
		Severity:  string(rec.Severity),
		Source:    llm.SanitizeAttackerPayload(rec.Source, 48),
		Target:    targetPH,
		Subject:   subjectPH,
		Summary:   ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(rec.Summary, 200))),
		Reason:    ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(rec.Reason, 160))),
		Error:     ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(rec.Error, 160))),
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
		ExpiresAt: expiresAt,
	}
}

func redactEnforcementSubject(r *llm.Redactor, subject string) string {
	s := strings.TrimSpace(subject)
	if s == "" {
		return ""
	}
	// Handle CIDR notation (e.g. 203.0.113.42/32) cleanly.
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		ipPart := s[:slash]
		if redIP := r.RedactIP(ipPart); redIP != ipPart {
			return redIP + s[slash:]
		}
	}
	if redIP := r.RedactIP(s); redIP != s {
		return redIP
	}
	return r.RedactText(llm.SanitizeAttackerPayload(s, 120))
}

func redactTopologyGraphForMCP(r *llm.Redactor, g topology.AssetGraph) (nodes []MCPTopologyNodeView, edges []MCPTopologyEdgeView, stats topology.GraphStats) {
	nodeIDMap := make(map[string]string, len(g.Nodes))
	nodes = make([]MCPTopologyNodeView, 0, len(g.Nodes))
	for i, n := range g.Nodes {
		opaqueID := fmt.Sprintf("node_%03d", i+1)
		nodeIDMap[n.ID] = opaqueID

		hostPH := ""
		if strings.TrimSpace(n.Host) != "" {
			hostPH = r.RedactHost(n.Host)
		} else if strings.TrimSpace(n.TargetID) != "" {
			hostPH = r.RedactHost(n.TargetID)
		}

		addrPH := ""
		if strings.TrimSpace(n.Address) != "" {
			if redIP := r.RedactIP(n.Address); redIP != n.Address {
				addrPH = redIP
			} else {
				addrPH = r.RedactHost(n.Address)
			}
		}

		var labelPH string
		switch n.Kind {
		case topology.NodeAttackerIP:
			labelPH = redactEnforcementSubject(r, n.Label)
		case topology.NodeDomain:
			labelPH = r.RedactDomain(n.Label)
		case topology.NodeHost, topology.NodeADDomain:
			labelPH = r.RedactHost(n.Label)
		default:
			labelPH = r.RedactText(llm.SanitizeAttackerPayload(n.Label, 120))
		}

		sublabelPH := ""
		if strings.TrimSpace(n.Sublabel) != "" {
			sublabelPH = r.RedactText(llm.SanitizeAttackerPayload(n.Sublabel, 120))
		}

		var metaMap map[string]any
		if len(n.Metadata) > 0 {
			rawMeta := make(map[string]any, len(n.Metadata))
			for k, v := range n.Metadata {
				rawMeta[k] = v
			}
			metaMap = sanitizeAndRedactMap(r, rawMeta)
		}

		nodes = append(nodes, MCPTopologyNodeView{
			NodeID:         opaqueID,
			Kind:           string(n.Kind),
			Layer:          n.Layer,
			Label:          labelPH,
			Sublabel:       sublabelPH,
			Host:           hostPH,
			Address:        addrPH,
			Port:           n.Port,
			Proto:          llm.SanitizeAttackerPayload(n.Proto, 16),
			Exposure:       llm.SanitizeAttackerPayload(n.Exposure, 32),
			Risk:           string(n.Risk),
			ZeroTrustLaws:  append([]string(nil), n.ZeroTrustLaws...),
			FindingIDs:     append([]string(nil), n.FindingIDs...),
			FindingCount:   n.FindingCount,
			ActionIDs:      append([]string(nil), n.ActionIDs...),
			ActiveActions:  n.ActiveActions,
			PendingActions: n.PendingActions,
			Metadata:       metaMap,
		})
	}

	edges = make([]MCPTopologyEdgeView, 0, len(g.Edges))
	for i, e := range g.Edges {
		fromID, okFrom := nodeIDMap[e.From]
		toID, okTo := nodeIDMap[e.To]
		if !okFrom || !okTo {
			continue
		}
		edges = append(edges, MCPTopologyEdgeView{
			EdgeID:   fmt.Sprintf("edge_%03d", i+1),
			From:     fromID,
			To:       toID,
			Kind:     string(e.Kind),
			Label:    r.RedactText(llm.SanitizeAttackerPayload(e.Label, 120)),
			Port:     e.Port,
			Proto:    llm.SanitizeAttackerPayload(e.Proto, 16),
			Risk:     string(e.Risk),
			Evidence: ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(e.Evidence, 160))),
		})
	}

	stats = g.Stats
	stats.NodeCount = len(nodes)
	stats.EdgeCount = len(edges)
	return nodes, edges, stats
}

func redactFindingForMCP(r *llm.Redactor, f core.Finding) MCPFindingView {
	f.EnsureFingerprint("")
	if isUserIdentityAssetType(f.Asset.Type) && strings.TrimSpace(f.Asset.Name) != "" {
		_ = r.RedactUser(f.Asset.Name)
	}
	base := r.RedactFinding(f)

	var expl, aiExpl string
	if strings.TrimSpace(f.Explanation) != "" {
		expl = ui.SanitizeCopy(r.RedactText(llm.FlattenCommandFormatting(f.Explanation)))
	}
	if strings.TrimSpace(f.AIExplanation) != "" {
		aiExpl = ui.SanitizeCopy(r.RedactText(llm.FlattenCommandFormatting(f.AIExplanation)))
	}

	var firstSeen, lastSeen string
	if !f.FirstSeenAt.IsZero() {
		firstSeen = f.FirstSeenAt.UTC().Format(time.RFC3339)
	}
	if !f.LastSeenAt.IsZero() {
		lastSeen = f.LastSeenAt.UTC().Format(time.RFC3339)
	}

	return MCPFindingView{
		RedactedFindingFacts: base,
		Fingerprint:          f.Fingerprint,
		Status:               string(f.Status),
		Explanation:          expl,
		AIExplanation:        aiExpl,
		FirstSeenAt:          firstSeen,
		LastSeenAt:           lastSeen,
	}
}

func isUserIdentityAssetType(assetType string) bool {
	switch strings.ToLower(strings.TrimSpace(assetType)) {
	case "user", "account", "iam_user", "identity", "member", "collaborator", "workspace_user", "idp_user":
		return true
	default:
		return false
	}
}

func redactZeroTrustForMCP(r *llm.Redactor, zt core.ZeroTrustScore) MCPZeroTrustView {
	laws := make([]MCPZeroTrustLawView, 0, len(zt.Laws))
	for _, law := range zt.Laws {
		shortIDs := make([]string, 0, len(law.FindingIDs))
		for _, fid := range law.FindingIDs {
			trimmed := strings.TrimSpace(fid)
			if len(trimmed) > 8 {
				trimmed = trimmed[:8]
			}
			if trimmed != "" {
				shortIDs = append(shortIDs, trimmed)
			}
		}

		summary := strings.TrimSpace(law.Summary)
		if law.Status == core.ZTNotAssessed || summary == "" {
			if law.Status == core.ZTNotAssessed {
				summary = "Not assessed"
			}
		} else {
			summary = ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(summary, 200)))
		}

		var scoreCopy *int
		if law.Score != nil && law.Status != core.ZTNotAssessed {
			v := *law.Score
			scoreCopy = &v
		}

		laws = append(laws, MCPZeroTrustLawView{
			LawID:      string(law.ID),
			Name:       ui.SanitizeCopy(law.Name),
			Status:     string(law.Status),
			Score:      scoreCopy,
			FindingIDs: shortIDs,
			Summary:    summary,
		})
	}

	total := zt.TotalLaws
	if total <= 0 {
		total = core.TotalZeroTrustLaws
	}

	return MCPZeroTrustView{
		Score:         zt.Score,
		HasScore:      zt.HasScore,
		AssessedCount: zt.AssessedCount,
		TotalLaws:     total,
		ScoreSummary:  zt.Summary(),
		Laws:          laws,
	}
}

func redactCoverageForMCP(r *llm.Redactor, cov core.Coverage) MCPCoverageView {
	redactText := func(text string) string {
		return ui.SanitizeCopy(r.RedactText(llm.SanitizeAttackerPayload(text, 240)))
	}
	view := MCPCoverageView{
		Audited:       cov.Audited,
		FailedSources: make([]MCPFailedSourceView, 0, len(cov.FailedSources)),
		NotRead:       make([]MCPNotReadView, 0, len(cov.Unread)),
	}
	for _, f := range cov.FailedSources {
		view.FailedSources = append(view.FailedSources, MCPFailedSourceView{Kind: f.Kind, ID: r.RedactHost(f.ID), Error: redactText(f.Error)})
	}
	for _, u := range cov.Unread {
		view.NotRead = append(view.NotRead, MCPNotReadView{Host: r.RedactHost(u.TargetID), Part: redactText(u.Part)})
	}
	return view
}

func redactTrapForMCP(r *llm.Redactor, t core.IssuedTrap) MCPTrapView {
	hostRaw := strings.TrimSpace(t.Host)
	if hostRaw == "" {
		hostRaw = strings.TrimSpace(t.TargetID)
	}
	var hostPH string
	if hostRaw != "" {
		hostPH = r.RedactHost(hostRaw)
	}

	locPH := redactTrapLocation(r, t.Location, t.Tier)
	defanged := redactAndDefangTrapURL(r, t)

	var createdStr string
	if !t.CreatedAt.IsZero() {
		createdStr = t.CreatedAt.UTC().Format(time.RFC3339)
	}

	return MCPTrapView{
		ID:          t.ID,
		PluginID:    llm.SanitizeAttackerPayload(t.PluginID, 64),
		Tier:        string(t.Tier),
		Host:        hostPH,
		Location:    locPH,
		DefangedURL: defanged,
		Active:      t.Active,
		CreatedAt:   createdStr,
	}
}

func redactTrapLocation(r *llm.Redactor, loc string, tier core.TrapTier) string {
	trimmed := strings.TrimSpace(loc)
	if trimmed == "" {
		return ""
	}
	// External decoy routes like "/admin-backup" or "/.git/config" are URL paths, whereas internal locations like "/srv/app/.env" are host filesystem paths.
	if tier == core.TrapTierInternal && (strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "~")) {
		return r.RedactPath(trimmed)
	}
	return r.RedactText(llm.SanitizeAttackerPayload(trimmed, 160))
}

func redactAndDefangTrapURL(r *llm.Redactor, t core.IssuedTrap) string {
	raw := strings.TrimSpace(t.CallbackURL)
	if raw == "" {
		raw = strings.TrimSpace(t.DefangedURL)
	}
	if raw == "" {
		return ""
	}

	// Normalize defanged input in-memory purely to parse host/port/path safely.
	normalized := strings.ReplaceAll(raw, "hxxps[://]", "https://")
	normalized = strings.ReplaceAll(normalized, "HXXPS[://]", "https://")
	normalized = strings.ReplaceAll(normalized, "hxxp[://]", "http://")
	normalized = strings.ReplaceAll(normalized, "HXXP[://]", "http://")
	normalized = strings.ReplaceAll(normalized, "[://]", "://")
	normalized = strings.ReplaceAll(normalized, "[.]", ".")

	u, err := url.Parse(normalized)
	if err != nil || u.Host == "" {
		scrubbed := raw
		if tok := strings.TrimSpace(t.TokenID); tok != "" {
			scrubbed = strings.ReplaceAll(scrubbed, tok, "[TOKEN_REDACTED]")
		}
		return core.DefangURL(r.RedactText(llm.SanitizeAttackerPayload(scrubbed, 200)))
	}

	hostname := u.Hostname()
	port := u.Port()
	hostPH := r.RedactHost(hostname)
	if strings.Contains(hostname, ":") && !strings.HasPrefix(hostPH, "[") {
		hostPH = "[" + hostPH + "]"
	}
	if port != "" {
		hostPH = hostPH + ":" + port
	}

	pathPart := u.EscapedPath()
	pathPart = strings.ReplaceAll(pathPart, "%5BTOKEN_REDACTED%5D", "[TOKEN_REDACTED]")
	pathPart = strings.ReplaceAll(pathPart, "%5bTOKEN_REDACTED%5d", "[TOKEN_REDACTED]")
	if tok := strings.TrimSpace(t.TokenID); tok != "" && strings.Contains(pathPart, tok) {
		pathPart = strings.ReplaceAll(pathPart, tok, "[TOKEN_REDACTED]")
	}
	pathPart = r.RedactText(llm.SanitizeAttackerPayload(pathPart, 160))
	if pathPart != "" && !strings.HasPrefix(pathPart, "/") {
		pathPart = "/" + pathPart
	}

	scheme := "hxxps"
	if strings.EqualFold(u.Scheme, "http") {
		scheme = "hxxp"
	}
	// Omit raw query strings so query-embedded canary tokens or HMAC signatures are never exposed.
	return core.DefangURL(scheme + "[://]" + hostPH + pathPart)
}

func redactTrapEventForMCP(r *llm.Redactor, ev core.TrapTriggerEvent) MCPTrapTriggerView {
	var hostPH string
	if h := strings.TrimSpace(ev.Host); h != "" {
		hostPH = r.RedactHost(h)
	}
	var srcIPPH string
	if ip := strings.TrimSpace(ev.SourceIP); ip != "" {
		srcIPPH = r.RedactIP(ip)
	}
	var ts string
	if !ev.TriggeredAt.IsZero() {
		ts = ev.TriggeredAt.UTC().Format(time.RFC3339)
	}

	authPresent := strings.TrimSpace(ev.CredentialUsed) != ""
	var credKind string
	if authPresent {
		credKind = "canary_credential"
	}

	return MCPTrapTriggerView{
		ID:             ev.ID,
		TrapID:         ev.TrapID,
		Tier:           string(ev.Tier),
		Kind:           string(ev.Kind),
		Host:           hostPH,
		SourceIP:       srcIPPH,
		ASN:            llm.SanitizeAttackerPayload(ev.ASN, 64),
		Country:        llm.SanitizeAttackerPayload(ev.Country, 32),
		RoutePath:      r.RedactText(llm.SanitizeAttackerPayload(ev.RoutePath, 128)),
		UserAgent:      r.RedactText(llm.SanitizeAttackerPayload(ev.UserAgent, 160)),
		RequestSummary: r.RedactText(llm.SanitizeAttackerPayload(ev.RequestSummary, 200)),
		AuthPresent:    authPresent,
		CredentialKind: credKind,
		TriggeredAt:    ts,
	}
}

func redactFactForMCP(r *llm.Redactor, fact core.Fact) MCPFactSummaryView {
	var hostPH string
	if t := strings.TrimSpace(fact.TargetID); t != "" {
		hostPH = r.RedactHost(t)
	}
	var ts string
	if !fact.CollectedAt.IsZero() {
		ts = fact.CollectedAt.UTC().Format(time.RFC3339)
	}

	sanitizedData := sanitizeAndRedactMap(r, fact.Data)
	return MCPFactSummaryView{
		ID:          fact.ID,
		Collector:   llm.SanitizeAttackerPayload(fact.Collector, 64),
		Host:        hostPH,
		Kind:        llm.SanitizeAttackerPayload(fact.Kind, 64),
		Key:         r.RedactText(llm.SanitizeAttackerPayload(fact.Key, 160)),
		Facts:       sanitizedData,
		CollectedAt: ts,
	}
}

// sanitizeAndRedactMap enforces Layer 1 + Layer 2 and core.ValidateEvidence across arbitrary structured maps.
func sanitizeAndRedactMap(r *llm.Redactor, in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	sanitized := core.SanitizeEvidence(in)
	keys := make([]string, 0, len(sanitized))
	for k := range sanitized {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]any, len(keys))
	for _, k := range keys {
		lower := strings.ToLower(strings.TrimSpace(k))
		if mcpForbiddenRawBlobKeys[lower] {
			continue
		}
		if strings.HasSuffix(lower, "_sha256") || strings.HasSuffix(lower, "_hash") {
			continue
		}
		val, keep := sanitizeAndRedactValue(r, lower, sanitized[k])
		if keep {
			out[k] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeAndRedactValue(r *llm.Redactor, lowerKey string, val any) (any, bool) {
	if val == nil {
		return nil, false
	}
	switch tv := val.(type) {
	case bool, int, int64, float64, json.Number:
		return tv, true
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" {
			return "", true
		}
		// Never leak secret values or redacted-secret value markers.
		if strings.HasPrefix(trimmed, "[REDACTED") {
			return nil, false
		}
		// Drop multi-line raw file/config/log blobs (Layer 1).
		if strings.Count(trimmed, "\n") >= 3 || len(trimmed) > 1024 {
			return nil, false
		}
		if structuralVerbatimKeys[lowerKey] {
			return trimmed, true
		}
		if lowerKey == "defanged_url" {
			return redactAndDefangTrapURL(r, core.IssuedTrap{DefangedURL: trimmed}), true
		}
		switch {
		case lowerKey == "route" || lowerKey == "route_path" || lowerKey == "top_path":
			return r.RedactText(llm.SanitizeAttackerPayload(trimmed, 160)), true
		case lowerKey == "username" || lowerKey == "user" || lowerKey == "account" || lowerKey == "owner" || strings.HasSuffix(lowerKey, "_user") || strings.HasSuffix(lowerKey, "_username"):
			return r.RedactUser(trimmed), true
		case lowerKey == "path" || lowerKey == "file" || strings.HasSuffix(lowerKey, "_path") || strings.HasSuffix(lowerKey, "_file"):
			return r.RedactPath(trimmed), true
		case lowerKey == "host" || lowerKey == "hostname" || lowerKey == "target_id" || strings.HasSuffix(lowerKey, "_host"):
			return r.RedactHost(trimmed), true
		case lowerKey == "domain" || lowerKey == "fqdn" || strings.HasSuffix(lowerKey, "_domain"):
			return r.RedactDomain(trimmed), true
		case lowerKey == "ip" || lowerKey == "source_ip" || lowerKey == "dest_ip" || lowerKey == "destination_ip" || lowerKey == "listen_addr" || lowerKey == "bind_addr" || strings.HasSuffix(lowerKey, "_ip"):
			return r.RedactIP(trimmed), true
		case lowerKey == "version" || strings.HasSuffix(lowerKey, "_version") || lowerKey == "port":
			r.PreserveLiteral(trimmed)
			return trimmed, true
		default:
			return r.RedactText(llm.SanitizeAttackerPayload(trimmed, 400)), true
		}
	case map[string]any:
		sub := sanitizeAndRedactMap(r, tv)
		if len(sub) == 0 {
			return map[string]any{}, true
		}
		return sub, true
	case []any:
		res := make([]any, 0, len(tv))
		for _, item := range tv {
			if mapped, ok := sanitizeAndRedactValue(r, lowerKey, item); ok {
				res = append(res, mapped)
			}
		}
		return res, true
	case []string:
		res := make([]string, 0, len(tv))
		for _, item := range tv {
			if mapped, ok := sanitizeAndRedactValue(r, lowerKey, item); ok {
				if s, isStr := mapped.(string); isStr {
					res = append(res, s)
				}
			}
		}
		return res, true
	default:
		return tv, true
	}
}

// finalizeToolPayload runs the universal post-redaction secret gate (core.SanitizeEvidence + core.ValidateEvidence +
// semantic placeholder pass) and persists the encrypted placeholder map via Vault when configured.
func (s *Server) finalizeToolPayload(ctx context.Context, payload map[string]any) (string, error) {
	rawBytes, err := marshalCompactJSON(payload)
	if err != nil {
		return "", err
	}
	var generic map[string]any
	dec := json.NewDecoder(strings.NewReader(string(rawBytes)))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}

	cleaned := sanitizeAndRedactMap(s.redactor, generic)
	if cleaned == nil {
		cleaned = make(map[string]any)
	}
	cleaned["read_only"] = true

	// Persist encrypted placeholder map via Vault when configured.
	mapping := s.redactor.Mapping()
	if len(mapping) > 0 && s.cfg.Vault != nil && s.cfg.MapSaver != nil {
		ttl := s.cfg.RedactionMapTTL
		if ttl <= 0 {
			ttl = llm.DefaultRedactionMapTTL
		}
		if err := s.cfg.MapSaver.SaveRedactionMap(ctx, s.sessionID, mapping, s.cfg.Vault, ttl); err != nil {
			return "", fmt.Errorf("mcp: persist encrypted redaction map: %w", err)
		}
		cleaned["redaction_session_id"] = s.sessionID
	}

	// Hard post-redaction verification: guarantee zero plaintext secret keys or patterns remain anywhere in the output tree.
	if err := core.ValidateEvidence(cleaned); err != nil {
		return "", fmt.Errorf("mcp: output blocked by secret validation gate: %w", err)
	}

	finalBytes, err := marshalCompactJSON(cleaned)
	if err != nil {
		return "", err
	}
	return string(finalBytes), nil
}
