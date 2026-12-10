package forensics

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// DFIR rule IDs for compromised self-hosted AI services.
const (
	RuleChatUIMaliciousCodeID       = "forensics.chat_ui_malicious_code"
	RuleChatUIPipeCommandExecID     = "forensics.chat_ui_pipe_command_exec"
	RuleLLMGatewayMintedKeyID       = "forensics.llm_gateway_minted_key"
	RuleLLMGatewayStoreModelInDBID  = "forensics.llm_gateway_store_model_in_db"
	RuleLLMGatewayUnapprovedRouteID = "forensics.llm_gateway_unapproved_model_route"
	RuleLLMGatewayCallbackExfilID   = "forensics.llm_gateway_callback_credential_exfil"
	RuleLLMGatewayMCPStdioID        = "forensics.llm_gateway_mcp_stdio_command"
	RuleLLMGatewayCustomCodeID      = "forensics.llm_gateway_custom_code"
)

// Remediation template IDs for AI service findings.
const (
	TemplateDisableChatUICodeID    = "DFIR-07/disable-and-preserve-chat-ui-code"
	TemplateDisableChatUIPipeID    = "DFIR-08/disable-message-executing-function"
	TemplateRevokeGatewayKeysID    = "DFIR-09/revoke-unrecognized-gateway-keys"
	TemplateExportGatewayDBStateID = "DFIR-10/export-db-backed-gateway-state"
	TemplateRemoveModelRouteID     = "DFIR-11/remove-unapproved-model-route"
	TemplateRotateCallbackCredsID  = "DFIR-12/remove-callback-and-rotate-credentials"
	TemplateRemoveMCPServerID      = "DFIR-13/remove-mcp-stdio-server"
	TemplateRemoveCustomCodeID     = "DFIR-14/remove-custom-gateway-code"
)

// aiProxyAdminIdentity is the creator recorded for keys minted with the gateway master key.
const aiProxyAdminIdentity = "default_user_id"

var aiSafeHostPathRe = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)

var aiCredentialCodeIndicators = []string{
	aiIndCredentialHarvest, aiIndEnvBulkRead, aiIndProcEnviron, aiIndDotenvAccess,
	aiIndCredentialFileAccess, aiIndAppDBAccess, aiIndSecretsInSpecs,
}

var aiExecIndicators = []string{aiIndProcessExec, aiIndDynamicCode, aiIndReverseShell, aiIndDownloadExec}

func aiServiceRules() []core.Rule {
	return []core.Rule{
		NewChatUIMaliciousCodeRule(),
		NewChatUIPipeCommandExecRule(),
		NewLLMGatewayMintedKeyRule(),
		NewLLMGatewayStoreModelInDBRule(),
		NewLLMGatewayUnapprovedModelRouteRule(),
		NewLLMGatewayCallbackCredentialExfilRule(),
		NewLLMGatewayMCPStdioCommandRule(),
		NewLLMGatewayCustomCodeRule(),
	}
}

func newAIServiceRule(id string, fn func(Snapshot, AIServicePolicy, time.Time) []core.Finding) core.Rule {
	return core.RuleFunc{
		RuleID:     id,
		ModuleName: ModuleName,
		Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			policy := AIServicePolicyFromConfig(eval.Config)
			var findings []core.Finding
			for _, snap := range snapshotsFromEvalContext(eval) {
				findings = append(findings, fn(snap, policy, eval.Now.UTC())...)
			}
			return findings, nil
		},
	}
}

// NewChatUIMaliciousCodeRule flags chat UI tools and functions whose code reads credentials,
// runs processes or dynamic code, opens shells, or reaches out-of-band capture services.
func NewChatUIMaliciousCodeRule() core.Rule {
	return newAIServiceRule(RuleChatUIMaliciousCodeID, evalChatUIMaliciousCode)
}

// NewChatUIPipeCommandExecRule flags chat UI pipe, filter, and action functions that execute message content.
func NewChatUIPipeCommandExecRule() core.Rule {
	return newAIServiceRule(RuleChatUIPipeCommandExecID, evalChatUIPipeCommandExec)
}

// NewLLMGatewayMintedKeyRule flags recently created gateway keys whose creator is not in the exported user table.
func NewLLMGatewayMintedKeyRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayMintedKeyID, evalLLMGatewayMintedKeys)
}

// NewLLMGatewayStoreModelInDBRule flags gateways that keep models and settings in their database.
func NewLLMGatewayStoreModelInDBRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayStoreModelInDBID, evalLLMGatewayStoreModelInDB)
}

// NewLLMGatewayUnapprovedModelRouteRule flags model api_base values outside the allowlist.
func NewLLMGatewayUnapprovedModelRouteRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayUnapprovedRouteID, evalLLMGatewayUnapprovedRoutes)
}

// NewLLMGatewayCallbackCredentialExfilRule flags credential configs and callbacks that send tokens
// to external endpoints or read credential sources under /proc.
func NewLLMGatewayCallbackCredentialExfilRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayCallbackExfilID, evalLLMGatewayCallbackExfil)
}

// NewLLMGatewayMCPStdioCommandRule flags MCP servers that run local stdio commands.
func NewLLMGatewayMCPStdioCommandRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayMCPStdioID, evalLLMGatewayMCPStdio)
}

// NewLLMGatewayCustomCodeRule flags custom guardrail, auth, and callback code loaded by the gateway.
func NewLLMGatewayCustomCodeRule() core.Rule {
	return newAIServiceRule(RuleLLMGatewayCustomCodeID, evalLLMGatewayCustomCode)
}

type aiFindingSpec struct {
	ruleID      string
	severity    core.RiskLevel
	impact      core.ImpactLevel
	title       string
	assetKey    string
	assetName   string
	location    string
	attackPath  []string
	template    string
	params      map[string]string
	commands    []string
	notes       string
	explanation string
	evidence    map[string]any
	mitre       []string
	seed        string
}

func newAIFinding(snap Snapshot, now time.Time, s aiFindingSpec) core.Finding {
	host := defaultStr(snap.Meta.Hostname, snap.TargetID)
	f := core.Finding{
		RuleID:   s.ruleID,
		Module:   ModuleName,
		Title:    s.title,
		Severity: s.severity,
		Impact:   s.impact,
		Asset: core.Asset{
			Type:     "ai_service_item",
			ID:       snap.TargetID + ":ai:" + s.assetKey,
			Name:     s.assetName,
			Host:     host,
			Location: s.location,
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachLocalOnly,
			Verified: true,
			Sources:  []string{"ai_service_state"},
		},
		AttackPath: s.attackPath,
		Remediation: core.RemediationPlan{
			TemplateID: s.template,
			Params:     s.params,
			Commands:   s.commands,
			Notes:      s.notes,
		},
		Explanation: s.explanation,
		Status:      core.StatusNew,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	ev := s.evidence
	if ev == nil {
		ev = make(map[string]any)
	}
	if len(s.mitre) > 0 {
		ev["mitre_techniques"] = s.mitre
	}
	f.SetEvidence(ev)
	f.EnsureFingerprint(s.seed)
	return f
}

// aiTitleText bounds and escapes attacker-controlled names for titles and explanations.
func aiTitleText(s string) string {
	t := core.SanitizeUntrustedText(SanitizeRawForensicText(strings.TrimSpace(s)), 64)
	t = strings.ReplaceAll(t, "://", "[://]")
	return strings.ReplaceAll(t, `"`, `'`)
}

func aiItemLabel(a AIServiceArtifact) string {
	kind := defaultStr(a.ItemType, a.Kind)
	name := defaultStr(a.Name, a.ItemID)
	if name == "" {
		return kind
	}
	return fmt.Sprintf("%s %q", kind, aiTitleText(name))
}

func aiSHAPrefix(sha string) string {
	if len(sha) >= 12 {
		return sha[:12]
	}
	return sha
}

func aiFlaggedIndicators(inds []string) []string {
	var out []string
	for _, ind := range inds {
		if ind != aiIndMessageAccess {
			out = append(out, ind)
		}
	}
	return out
}

func aiFirstN(list []string, n int) []string {
	if len(list) > n {
		return list[:n]
	}
	return list
}

func aiDefangedHosts(hosts []string) string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, defangAIHost(h))
	}
	return strings.Join(out, ", ")
}

func aiFirstOOBHost(a AIServiceArtifact, policy AIServicePolicy) string {
	for _, h := range append([]string{a.EndpointHost}, a.Hosts...) {
		if h != "" && policy.isOOBCaptureHost(h) {
			return h
		}
	}
	return ""
}

func aiArtifactEvidence(a AIServiceArtifact) map[string]any {
	ev := map[string]any{
		"service":       a.Service,
		"artifact_kind": a.Kind,
		"origin":        a.Origin,
		"location_path": a.Location,
		"item_id":       a.ItemID,
		"item_name":     a.Name,
		"item_type":     a.ItemType,
		"indicators":    append([]string(nil), a.Indicators...),
	}
	if a.CreatedAt != nil {
		ev["artifact_created_at"] = a.CreatedAt.UTC().Format(time.RFC3339)
	}
	if a.UpdatedAt != nil {
		ev["artifact_updated_at"] = a.UpdatedAt.UTC().Format(time.RFC3339)
	}
	if a.CreatorID != "" {
		ev["creator_id"] = a.CreatorID
		ev["creator_status"] = a.CreatorStatus
	}
	if a.CreatorEmail != "" {
		ev["creator_email"] = a.CreatorEmail
	}
	if a.CreatorRole != "" {
		ev["creator_role"] = a.CreatorRole
	}
	if a.Kind == AIArtifactCode {
		ev["active"] = a.Active
	}
	if a.ContentSHA256 != "" {
		ev["content_sha256"] = a.ContentSHA256
		ev["content_bytes"] = a.ContentBytes
		ev["content_truncated"] = a.ContentTruncated
	}
	if len(a.Excerpts) > 0 {
		ev["excerpts"] = append([]string(nil), a.Excerpts...)
	}
	if len(a.Hosts) > 0 {
		ev["hosts"] = append([]string(nil), a.Hosts...)
	}
	if a.Endpoint != "" {
		ev["endpoint"] = core.DefangURL(a.Endpoint)
	}
	if a.EndpointHost != "" {
		ev["endpoint_host"] = a.EndpointHost
	}
	if a.Command != "" {
		ev["command"] = a.Command
	}
	if a.CredentialSourceFile != "" {
		ev["credential_source_file"] = a.CredentialSourceFile
	}
	if a.Value != "" {
		ev["setting_value"] = a.Value
	}
	if len(a.Fingerprints) > 0 {
		ev["value_fingerprints"] = append([]string(nil), a.Fingerprints...)
	}
	if a.Detail != "" {
		ev["detail"] = a.Detail
	}
	return ev
}

// aiSourceLabel names where an artifact came from, e.g. "config:/app/config.yaml" or "export:keys.json".
func aiSourceLabel(a AIServiceArtifact) string {
	if strings.HasPrefix(a.Location, "export:") {
		return a.Location
	}
	return a.Origin + ":" + a.Location
}

func aiPreserveCommand(location, backupName string) []string {
	if !aiSafeHostPathRe.MatchString(location) || strings.Contains(location, "..") {
		return nil
	}
	return []string{fmt.Sprintf("cp -p %s /var/backups/%s", location, backupName)}
}

func aiCreatorText(a AIServiceArtifact) string {
	if a.CreatorID == "" {
		return "an unknown creator"
	}
	parts := []string{}
	if a.CreatorEmail != "" {
		parts = append(parts, a.CreatorEmail)
	}
	if a.CreatorRole != "" {
		parts = append(parts, a.CreatorRole)
	}
	if a.CreatorStatus == AICreatorUnlisted {
		parts = append(parts, "not in the user table")
	}
	if len(parts) == 0 {
		return aiTitleText(a.CreatorID)
	}
	return fmt.Sprintf("%s (%s)", aiTitleText(a.CreatorID), strings.Join(parts, ", "))
}

func aiCreatedText(a AIServiceArtifact) string {
	if a.CreatedAt == nil {
		return "at an unknown time"
	}
	return a.CreatedAt.UTC().Format(time.RFC3339)
}

func isChatUIPipeExec(a AIServiceArtifact) bool {
	if a.Service != AIServiceChatUI || a.Kind != AIArtifactCode {
		return false
	}
	switch a.ItemType {
	case "pipe", "filter", "action":
	default:
		return false
	}
	set := indicatorSet(a.Indicators)
	return set[aiIndMessageAccess] && hasAnyIndicator(set, aiExecIndicators)
}

func chatUICodeMITRE(inds []string, sev core.RiskLevel) []string {
	set := indicatorSet(inds)
	m := []string{"T1059.006"}
	if hasAnyIndicator(set, []string{aiIndProcessExec, aiIndReverseShell}) {
		m = append(m, "T1059.004")
	}
	if set[aiIndDownloadExec] {
		m = append(m, "T1105")
	}
	if hasAnyIndicator(set, aiCredentialCodeIndicators) {
		m = append(m, "T1552.001")
	}
	if set[aiIndMetadataEndpoint] {
		m = append(m, "T1552.005")
	}
	if hasAnyIndicator(set, []string{aiIndOOBEndpoint, aiIndCredentialHarvest}) {
		m = append(m, "T1567")
	}
	if set[aiIndAppObjectCreate] {
		m = append(m, "T1098")
	}
	if sev == core.RiskCritical || sev == core.RiskHigh {
		m = append(m, "T1505")
	}
	return m
}

func aiCodeImpact(sev core.RiskLevel) core.ImpactLevel {
	switch sev {
	case core.RiskCritical, core.RiskHigh:
		return core.ImpactServiceCompromise
	case core.RiskMedium:
		return core.ImpactDataExposure
	default:
		return core.ImpactLow
	}
}

func chatUICodeFinding(snap Snapshot, now time.Time, a AIServiceArtifact, policy AIServicePolicy, ruleID string, sev core.RiskLevel, mitre []string, title, template, notes string) core.Finding {
	inds := aiFlaggedIndicators(a.Indicators)
	activeText := "active"
	if !a.Active {
		activeText = "inactive"
	}
	explanation := fmt.Sprintf("Chat UI %s (id %s, %s) was created %s by %s. Indicators: %s. Content SHA-256 prefix %s.",
		aiItemLabel(a), aiTitleText(a.ItemID), activeText, aiCreatedText(a), aiCreatorText(a),
		strings.Join(inds, ", "), defaultStr(aiSHAPrefix(a.ContentSHA256), "unavailable"))
	if len(a.Hosts) > 0 {
		explanation += " Hosts: " + aiDefangedHosts(a.Hosts) + "."
	}
	ev := aiArtifactEvidence(a)
	if h := aiFirstOOBHost(a, policy); h != "" {
		ev["ioc_host"] = h
	}
	return newAIFinding(snap, now, aiFindingSpec{
		ruleID:    ruleID,
		severity:  sev,
		impact:    aiCodeImpact(sev),
		title:     title,
		assetKey:  "chat_ui:" + a.Location + ":" + a.ItemType + ":" + a.ItemID,
		assetName: aiItemLabel(a),
		location:  a.Location,
		attackPath: []string{
			"chat UI database " + a.Location,
			fmt.Sprintf("%s id=%s sha256=%s", aiItemLabel(a), aiTitleText(a.ItemID), aiSHAPrefix(a.ContentSHA256)),
			"creator " + aiCreatorText(a),
			"indicators: " + strings.Join(inds, ", "),
		},
		template: template,
		params: map[string]string{
			"item_id":   aiTitleText(a.ItemID),
			"item_type": a.ItemType,
			"db_path":   a.Location,
		},
		commands:    aiPreserveCommand(a.Location, "kyuu-webui.db.bak"),
		notes:       notes,
		explanation: explanation,
		evidence:    ev,
		mitre:       mitre,
		seed:        a.Location + ":" + a.ItemID + ":" + a.ContentSHA256,
	})
}

func evalChatUIMaliciousCode(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	var out []core.Finding
	for _, a := range snap.AIServices {
		if a.Service != AIServiceChatUI || a.Kind != AIArtifactCode || isChatUIPipeExec(a) {
			continue
		}
		sev, ok := aiCodeSeverity(a.Indicators)
		if !ok {
			continue
		}
		inds := aiFlaggedIndicators(a.Indicators)
		title := fmt.Sprintf("Chat UI %s flagged: %s", aiItemLabel(a), strings.Join(aiFirstN(inds, 3), ", "))
		out = append(out, chatUICodeFinding(snap, now, a, policy, RuleChatUIMaliciousCodeID, sev, chatUICodeMITRE(a.Indicators, sev), title,
			TemplateDisableChatUICodeID,
			"Preserve webui.db before changes. Disable or delete the item, rotate secrets the chat UI can read, and review the creator account."))
	}
	return out
}

func evalChatUIPipeCommandExec(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	var out []core.Finding
	for _, a := range snap.AIServices {
		if !isChatUIPipeExec(a) {
			continue
		}
		set := indicatorSet(a.Indicators)
		mitre := []string{"T1505.003", "T1059.004", "T1059.006"}
		if set[aiIndDownloadExec] {
			mitre = append(mitre, "T1105")
		}
		if hasAnyIndicator(set, []string{aiIndOOBEndpoint, aiIndCredentialHarvest}) {
			mitre = append(mitre, "T1567")
		}
		if hasAnyIndicator(set, aiCredentialCodeIndicators) {
			mitre = append(mitre, "T1552.001")
		}
		title := fmt.Sprintf("Chat UI %s executes chat message content", aiItemLabel(a))
		out = append(out, chatUICodeFinding(snap, now, a, policy, RuleChatUIPipeCommandExecID, core.RiskCritical, mitre, title,
			TemplateDisableChatUIPipeID,
			"Preserve webui.db before changes. Disable the function, rotate secrets the chat UI can read, and review chats routed through it."))
	}
	return out
}

func evalLLMGatewayMintedKeys(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	window := policy.RecentKeyWindow
	if window <= 0 {
		window = DefaultAIServicePolicy().RecentKeyWindow
	}
	groups := make(map[string][]AIServiceArtifact)
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactVirtualKey || a.CreatorStatus != AICreatorUnlisted || a.CreatedAt == nil {
			continue
		}
		ts := a.CreatedAt.UTC()
		if ts.Before(now.Add(-window)) || ts.After(now.Add(24*time.Hour)) {
			continue
		}
		groups[a.CreatorID] = append(groups[a.CreatorID], a)
	}
	creators := make([]string, 0, len(groups))
	for c := range groups {
		creators = append(creators, c)
	}
	sort.Strings(creators)

	var out []core.Finding
	for _, creator := range creators {
		keys := groups[creator]
		sort.Slice(keys, func(i, j int) bool {
			if !keys[i].CreatedAt.Equal(*keys[j].CreatedAt) {
				return keys[i].CreatedAt.Before(*keys[j].CreatedAt)
			}
			return keys[i].ItemID < keys[j].ItemID
		})
		var ids, aliases, locations []string
		for _, k := range keys {
			if k.ItemID != "" && len(ids) < 50 {
				ids = appendUniqueStr(ids, k.ItemID)
			}
			if k.Name != "" && len(aliases) < 10 {
				aliases = appendUniqueStr(aliases, k.Name)
			}
			locations = appendUniqueStr(locations, k.Location)
		}
		first, last := keys[0].CreatedAt.UTC(), keys[len(keys)-1].CreatedAt.UTC()
		var inds []string
		if creator == aiProxyAdminIdentity {
			inds = append(inds, aiIndMasterKeyIdentity)
		}
		safeCreator := aiTitleText(creator)
		explanation := fmt.Sprintf("%d gateway key(s) were created between %s and %s by %s, which is not in the exported user table.",
			len(keys), first.Format(time.RFC3339), last.Format(time.RFC3339), safeCreator)
		if creator == aiProxyAdminIdentity {
			explanation += " This creator is the master key identity."
		}
		out = append(out, newAIFinding(snap, now, aiFindingSpec{
			ruleID:    RuleLLMGatewayMintedKeyID,
			severity:  core.RiskHigh,
			impact:    core.ImpactServiceCompromise,
			title:     fmt.Sprintf("Gateway keys minted by unlisted creator %q (%d since %s)", safeCreator, len(keys), first.Format("2006-01-02")),
			assetKey:  "llm_gateway:keys:" + creator,
			assetName: "keys created by " + safeCreator,
			location:  strings.Join(locations, ","),
			attackPath: []string{
				"creator " + safeCreator + " (not in user table)",
				fmt.Sprintf("%d key(s) created %s to %s", len(keys), first.Format(time.RFC3339), last.Format(time.RFC3339)),
			},
			template: TemplateRevokeGatewayKeysID,
			params:   map[string]string{"creator_id": safeCreator},
			notes:    "Block or delete the listed keys from an admin session, rotate the master key, and review spend logs for their use.",
			evidence: map[string]any{
				"service":             AIServiceLLMGateway,
				"artifact_kind":       AIArtifactVirtualKey,
				"origin":              AIOriginExport,
				"location_path":       strings.Join(locations, ","),
				"creator_id":          creator,
				"creator_status":      AICreatorUnlisted,
				"virtual_key_ids":     ids,
				"virtual_key_aliases": aliases,
				"virtual_key_count":   len(keys),
				"artifact_created_at": first.Format(time.RFC3339),
				"last_created_at":     last.Format(time.RFC3339),
				"recent_window_hours": int(window.Hours()),
				"indicators":          inds,
			},
			mitre:       []string{"T1136", "T1078"},
			explanation: explanation,
			seed:        creator + ":" + strings.Join(ids, ","),
		}))
	}
	return out
}

func evalLLMGatewayStoreModelInDB(snap Snapshot, _ AIServicePolicy, now time.Time) []core.Finding {
	var sources []string
	location := ""
	exportSeen := false
	for _, a := range snap.AIServices {
		if a.Origin == AIOriginExport {
			exportSeen = true
		}
		switch {
		case a.Kind == AIArtifactSetting && a.Name == "store_model_in_db" && aiTruthyString(a.Value):
			sources = appendUniqueStr(sources, aiSourceLabel(a))
			if location == "" {
				location = a.Location
			}
		case a.Kind == AIArtifactEnv && a.Service == AIServiceLLMGateway && a.Name == "STORE_MODEL_IN_DB" && aiTruthyString(a.Value):
			sources = appendUniqueStr(sources, "env:"+a.Location)
		}
	}
	if len(sources) == 0 {
		return nil
	}
	sort.Strings(sources)
	explanation := "store_model_in_db is enabled. Models, MCP servers, guardrails, and callbacks added through the admin API are stored in the gateway database, not the config file."
	if exportSeen {
		explanation += " An operator export was analyzed."
	} else {
		explanation += " No database export was analyzed."
	}
	return []core.Finding{newAIFinding(snap, now, aiFindingSpec{
		ruleID:      RuleLLMGatewayStoreModelInDBID,
		severity:    core.RiskMedium,
		impact:      core.ImpactLow,
		title:       "LLM gateway keeps models and settings in its database (store_model_in_db)",
		assetKey:    "llm_gateway:store_model_in_db",
		assetName:   "store_model_in_db",
		location:    location,
		attackPath:  append([]string{"store_model_in_db=true"}, sources...),
		template:    TemplateExportGatewayDBStateID,
		notes:       "Export LiteLLM_ProxyModelTable, LiteLLM_MCPServerTable, LiteLLM_GuardrailsTable, LiteLLM_VerificationToken, LiteLLM_UserTable, and LiteLLM_Config as JSON or CSV, then rerun with --ai-export <dir>.",
		explanation: explanation,
		evidence: map[string]any{
			"service":         AIServiceLLMGateway,
			"artifact_kind":   AIArtifactSetting,
			"setting_name":    "store_model_in_db",
			"setting_sources": sources,
			"export_analyzed": exportSeen,
		},
		mitre: nil,
		seed:  strings.Join(sources, ","),
	})}
}

func aiEndpointPort(endpoint string) int {
	_, _, port, _ := parseAIEndpoint(endpoint)
	return port
}

func evalLLMGatewayUnapprovedRoutes(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	type routeGroup struct {
		first     AIServiceArtifact
		locations []string
	}
	var order []string
	groups := make(map[string]*routeGroup)
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactModelRoute || a.Status != "resolved" || a.EndpointHost == "" {
			continue
		}
		key := a.Name + "|" + a.Endpoint
		g, ok := groups[key]
		if !ok {
			g = &routeGroup{first: a}
			groups[key] = g
			order = append(order, key)
		}
		g.locations = appendUniqueStr(g.locations, aiSourceLabel(a))
	}
	var out []core.Finding
	for _, key := range order {
		g := groups[key]
		a := g.first
		class := classifyAIEndpointHost(a.EndpointHost, aiEndpointPort(a.Endpoint), policy)
		var (
			sev   core.RiskLevel
			label string
			ind   string
			mitre []string
		)
		switch class {
		case aiHostOOB:
			sev, label, ind, mitre = core.RiskCritical, "out-of-band capture", aiIndOOBEndpoint, []string{"T1567"}
		case aiHostMetadata:
			sev, label, ind, mitre = core.RiskCritical, "cloud metadata", aiIndMetadataEndpoint, []string{"T1552.005", "T1567"}
		case aiHostUnapproved:
			sev, label, ind, mitre = core.RiskHigh, "unapproved", aiIndUnapprovedHost, []string{"T1567"}
		default:
			continue
		}
		a.Indicators = []string{ind}
		ev := aiArtifactEvidence(a)
		ev["host_class"] = class
		ev["seen_in"] = g.locations
		ev["ioc_host"] = a.EndpointHost
		name := defaultStr(a.Name, a.ItemID)
		out = append(out, newAIFinding(snap, now, aiFindingSpec{
			ruleID:    RuleLLMGatewayUnapprovedRouteID,
			severity:  sev,
			impact:    core.ImpactDataExposure,
			title:     fmt.Sprintf("Gateway model %q routes to %s host %s", aiTitleText(name), label, defangAIHost(a.EndpointHost)),
			assetKey:  "llm_gateway:route:" + key,
			assetName: "model " + aiTitleText(name),
			location:  a.Location,
			attackPath: []string{
				"model " + aiTitleText(name),
				"api_base " + core.DefangURL(a.Endpoint),
				"host class " + class,
			},
			template: TemplateRemoveModelRouteID,
			params:   map[string]string{"model_name": aiTitleText(name)},
			commands: aiPreserveCommand(a.Location, "kyuu-litellm-config.bak"),
			notes:    "Remove the route or point it at an approved provider, rotate the provider key it used, and add approved hosts to egress.approved_endpoints.",
			explanation: fmt.Sprintf("Model %s sends prompts and its provider key to %s (%s host). Seen in: %s.",
				aiTitleText(name), core.DefangURL(a.Endpoint), label, strings.Join(g.locations, ", ")),
			evidence: ev,
			mitre:    mitre,
			seed:     key,
		}))
	}
	return out
}

func evalLLMGatewayCallbackExfil(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	var out []core.Finding
	seen := make(map[string]bool)
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactCallback {
			continue
		}
		set := indicatorSet(a.Indicators)
		var sev core.RiskLevel
		switch {
		case a.ItemType == "external_account" && hasAnyIndicator(set, []string{aiIndOOBEndpoint, aiIndProcCredentialSource, aiIndExternalTokenURL, aiIndExternalImpersonate}):
			sev = core.RiskCritical
		case set[aiIndOOBEndpoint]:
			sev = core.RiskCritical
		case a.ItemType == "token_endpoint" && a.EndpointHost != "":
			if classifyAIEndpointHost(a.EndpointHost, aiEndpointPort(a.Endpoint), policy) != aiHostUnapproved {
				continue
			}
			sev = core.RiskHigh
			a.Indicators = append(append([]string(nil), a.Indicators...), aiIndUnapprovedHost)
		default:
			continue
		}
		dedupe := a.ItemType + "|" + a.Location + "|" + a.ItemID + "|" + a.Endpoint + "|" + a.CredentialSourceFile
		if seen[dedupe] {
			continue
		}
		seen[dedupe] = true

		ev := aiArtifactEvidence(a)
		if a.ItemType == "external_account" {
			if v, ok := ev["endpoint"]; ok {
				ev["exchange_url"] = v
				delete(ev, "endpoint")
			}
		}
		ioc := aiFirstOOBHost(a, policy)
		if ioc == "" && a.EndpointHost != "" && !isGoogleAPIHost(a.EndpointHost) && !isAILocalOrPrivateHost(a.EndpointHost) {
			ioc = a.EndpointHost
		}
		if ioc != "" {
			ev["ioc_host"] = ioc
		}

		var what []string
		if set[aiIndProcCredentialSource] {
			what = append(what, "reads "+aiTitleText(a.CredentialSourceFile))
		}
		if a.EndpointHost != "" {
			what = append(what, "sends tokens to "+defangAIHost(a.EndpointHost))
		} else if ioc != "" {
			what = append(what, "points to "+defangAIHost(ioc))
		}
		var title string
		switch a.ItemType {
		case "external_account":
			title = "Gateway external_account credential " + defaultStr(strings.Join(what, " and "), "uses an external endpoint")
		case "token_endpoint":
			title = fmt.Sprintf("Gateway token endpoint %s uses unapproved host %s", aiTitleText(a.Name), defangAIHost(a.EndpointHost))
		default:
			title = fmt.Sprintf("Gateway setting %s points to out-of-band capture host %s", aiTitleText(a.Name), defangAIHost(ioc))
		}
		explanation := fmt.Sprintf("%s in %s", aiTitleText(defaultStr(a.Name, a.ItemType)), a.Location)
		if len(what) > 0 {
			explanation += " " + strings.Join(what, " and ")
		}
		explanation += ". Indicators: " + strings.Join(a.Indicators, ", ") + "."
		if a.ItemType == "external_account" {
			explanation += " An external_account config sends the subject token it reads to the exchange endpoint."
		}
		out = append(out, newAIFinding(snap, now, aiFindingSpec{
			ruleID:    RuleLLMGatewayCallbackExfilID,
			severity:  sev,
			impact:    core.ImpactDataExposure,
			title:     title,
			assetKey:  "llm_gateway:callback:" + dedupe,
			assetName: aiTitleText(defaultStr(a.Name, a.ItemType)),
			location:  a.Location,
			attackPath: []string{
				"config " + a.Location,
				aiTitleText(defaultStr(a.Name, a.ItemType)),
				"indicators: " + strings.Join(a.Indicators, ", "),
			},
			template:    TemplateRotateCallbackCredsID,
			params:      map[string]string{"setting": aiTitleText(a.Name)},
			commands:    aiPreserveCommand(a.Location, "kyuu-gateway-credential-config.bak"),
			notes:       "Remove the credential config and callback, rotate every secret in the gateway environment, and revoke the cloud credentials it referenced.",
			explanation: explanation,
			evidence:    ev,
			mitre:       []string{"T1552.001", "T1567"},
			seed:        dedupe,
		}))
	}
	return out
}

func evalLLMGatewayMCPStdio(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	var out []core.Finding
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactMCPServer {
			continue
		}
		set := indicatorSet(a.Indicators)
		var sev core.RiskLevel
		switch {
		case set[aiIndDownloadExec] || set[aiIndOOBEndpoint]:
			sev = core.RiskCritical
		case a.ItemType != "stdio":
			continue
		case set[aiIndShellInterpreter] || set[aiIndShellMetachar] || set[aiIndInlineCode]:
			sev = core.RiskHigh
		default:
			sev = core.RiskMedium
		}
		stdio := a.ItemType == "stdio"
		var mitre []string
		if stdio {
			mitre = append(mitre, "T1059")
		}
		if set[aiIndShellInterpreter] || set[aiIndShellMetachar] {
			mitre = append(mitre, "T1059.004")
		}
		if set[aiIndInlineCode] && strings.Contains(strings.ToLower(a.Command), "python") {
			mitre = append(mitre, "T1059.006")
		}
		if set[aiIndDownloadExec] {
			mitre = append(mitre, "T1105")
		}
		if set[aiIndOOBEndpoint] {
			mitre = append(mitre, "T1567")
		}
		ev := aiArtifactEvidence(a)
		ioc := aiFirstOOBHost(a, policy)
		if ioc != "" {
			ev["ioc_host"] = ioc
		}
		serverName := aiTitleText(defaultStr(a.Name, a.ItemID))
		var title string
		if stdio {
			title = fmt.Sprintf("Gateway MCP server %q runs a stdio command", serverName)
			if len(a.Indicators) > 0 {
				title += ": " + strings.Join(aiFirstN(a.Indicators, 3), ", ")
			}
		} else {
			title = fmt.Sprintf("Gateway MCP server %q connects to out-of-band capture host %s", serverName, defangAIHost(ioc))
		}
		explanation := fmt.Sprintf("MCP server %s in %s", serverName, a.Location)
		if stdio {
			explanation += " starts a local process on the gateway host for each session."
		} else {
			explanation += " connects to " + core.DefangURL(a.Endpoint) + "."
		}
		if a.CreatedAt != nil {
			explanation += fmt.Sprintf(" Created %s by %s.", aiCreatedText(a), aiCreatorText(a))
		}
		out = append(out, newAIFinding(snap, now, aiFindingSpec{
			ruleID:    RuleLLMGatewayMCPStdioID,
			severity:  sev,
			impact:    core.ImpactServiceCompromise,
			title:     title,
			assetKey:  "llm_gateway:mcp:" + a.Location + ":" + a.ItemID,
			assetName: "MCP server " + aiTitleText(defaultStr(a.Name, a.ItemID)),
			location:  a.Location,
			attackPath: []string{
				"config " + a.Location,
				"MCP server " + aiTitleText(defaultStr(a.Name, a.ItemID)),
				defaultStr(a.Command, core.DefangURL(a.Endpoint)),
			},
			template:    TemplateRemoveMCPServerID,
			params:      map[string]string{"server": aiTitleText(defaultStr(a.Name, a.ItemID))},
			commands:    aiPreserveCommand(a.Location, "kyuu-litellm-config.bak"),
			notes:       "Remove the MCP server entry, check the host for files it fetched or started, and rotate secrets in the gateway environment.",
			explanation: explanation,
			evidence:    ev,
			mitre:       mitre,
			seed:        a.Location + ":" + a.ItemID + ":" + a.Command,
		}))
	}
	return out
}

func evalLLMGatewayCustomCode(snap Snapshot, policy AIServicePolicy, now time.Time) []core.Finding {
	var out []core.Finding
	for _, a := range snap.AIServices {
		if a.Kind != AIArtifactCustomCode {
			continue
		}
		var (
			sev   core.RiskLevel
			title string
			mitre []string
		)
		if a.ItemType == "inline_code" {
			sev = core.RiskHigh
			if hasAnyIndicator(indicatorSet(a.Indicators), aiCriticalCodeIndicators) {
				sev = core.RiskCritical
			}
			mitre = chatUICodeMITRE(a.Indicators, sev)
			title = fmt.Sprintf("Gateway setting %s contains inline Python code", aiTitleText(a.Name))
			if inds := aiFlaggedIndicators(a.Indicators); len(inds) > 0 {
				title += ": " + strings.Join(aiFirstN(inds, 3), ", ")
			}
		} else {
			sev = core.RiskMedium
			mitre = []string{"T1059.006", "T1505"}
			title = fmt.Sprintf("Gateway %s %q loads custom module %s", a.ItemType, aiTitleText(defaultStr(a.Name, a.ItemID)), aiTitleText(a.Value))
		}
		ev := aiArtifactEvidence(a)
		if h := aiFirstOOBHost(a, policy); h != "" {
			ev["ioc_host"] = h
		}
		explanation := fmt.Sprintf("%s in %s runs Python inside the gateway process with access to its keys and environment.",
			aiTitleText(defaultStr(a.Name, a.ItemID)), a.Location)
		if a.ContentSHA256 != "" {
			explanation += " Content SHA-256 prefix " + aiSHAPrefix(a.ContentSHA256) + "."
		}
		out = append(out, newAIFinding(snap, now, aiFindingSpec{
			ruleID:    RuleLLMGatewayCustomCodeID,
			severity:  sev,
			impact:    core.ImpactServiceCompromise,
			title:     title,
			assetKey:  "llm_gateway:custom_code:" + a.Location + ":" + a.ItemID + ":" + a.Value,
			assetName: aiTitleText(defaultStr(a.Name, a.ItemID)),
			location:  a.Location,
			attackPath: []string{
				"config " + a.Location,
				a.ItemType + " " + aiTitleText(defaultStr(a.Value, a.Name)),
			},
			template:    TemplateRemoveCustomCodeID,
			params:      map[string]string{"item": aiTitleText(defaultStr(a.Name, a.ItemID))},
			commands:    aiPreserveCommand(a.Location, "kyuu-litellm-config.bak"),
			notes:       "Preserve the module or code, remove the reference from the gateway config, and restart the gateway.",
			explanation: explanation,
			evidence:    ev,
			mitre:       mitre,
			seed:        a.Location + ":" + a.ItemID + ":" + a.Value + ":" + a.ContentSHA256,
		}))
	}
	return out
}
