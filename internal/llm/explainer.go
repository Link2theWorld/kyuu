package llm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const (
	defaultFindingMaxCompletionTokens   = 320
	defaultIntrusionMaxCompletionTokens = 256
)

var sessionSeq uint64

func nextRedactionSessionID(prefix, id string) string {
	seq := atomic.AddUint64(&sessionSeq, 1)
	return fmt.Sprintf("%s:%s:%d:%d", prefix, id, time.Now().UTC().UnixNano(), seq)
}

// ExplainerConfig configures the LLM explanation engine, token budgets, encrypted redaction store, and template registry.
type ExplainerConfig struct {
	LLM                core.LLMConfig
	Client             Client
	Store              *store.Store
	Vault              *security.Vault
	Registry           *core.Registry
	AllowedTemplateIDs []string
}

// Explainer enriches already-ranked deterministic findings and intrusion alerts with human-readable prose
// while enforcing all PRD Section 5.1 & 6.1–6.4 red lines:
// - Never alters finding existence, severity, reachability, ranking, visibility, or deterministic commands.
// - Enforces Layer 1 + Layer 2 semantic placeholder redaction and Vault-encrypted redaction map round-trip.
// - Enforces daily/monthly token budgets and content-hash deduplication for unchanged findings.
// - Falls back cleanly to deterministic template prose on --no-llm, budget exhaustion, HTTP error, or schema rejection.
type Explainer struct {
	cfg        core.LLMConfig
	client     Client
	store      *store.Store
	vault      *security.Vault
	registry   *core.Registry
	allowedIDs []string

	mu    sync.Mutex
	cache map[string]cachedExplanation
}

type cachedExplanation struct {
	templateID  string
	explanation string
}

// NewExplainer constructs an Explainer.
func NewExplainer(opts ExplainerConfig) *Explainer {
	var allowed []string
	allowed = append(allowed, opts.AllowedTemplateIDs...)
	if opts.Registry != nil {
		for _, t := range opts.Registry.RemediationTemplates() {
			allowed = append(allowed, t.ID())
		}
	}
	return &Explainer{
		cfg:        opts.LLM,
		client:     opts.Client,
		store:      opts.Store,
		vault:      opts.Vault,
		registry:   opts.Registry,
		allowedIDs: uniqueNonEmptySorted(allowed),
		cache:      make(map[string]cachedExplanation),
	}
}

// Enabled reports whether live LLM calls are active (false when --no-llm or client is nil).
func (e *Explainer) Enabled() bool {
	return e != nil && e.cfg.Enabled() && e.client != nil
}

// ComputeFindingFactHash computes a deterministic SHA-256 digest over a finding's structured facts
// so unchanged findings skip redundant LLM calls across scans (PRD Section 5.1).
func ComputeFindingFactHash(f core.Finding) string {
	payload := struct {
		Fingerprint string            `json:"fp"`
		RuleID      string            `json:"rule_id"`
		Module      string            `json:"module"`
		Title       string            `json:"title"`
		Severity    core.RiskLevel    `json:"severity"`
		Impact      core.ImpactLevel  `json:"impact"`
		Asset       core.Asset        `json:"asset"`
		Reach       core.Reachability `json:"reach"`
		Vuln        *core.VulnIntel   `json:"vuln,omitempty"`
		Evidence    map[string]any    `json:"evidence,omitempty"`
		AttackPath  []string          `json:"attack_path,omitempty"`
		HistoryDays *int              `json:"history_days,omitempty"`
		TemplateID  string            `json:"template_id,omitempty"`
	}{
		Fingerprint: f.ShortID(),
		RuleID:      f.RuleID,
		Module:      f.Module,
		Title:       f.Title,
		Severity:    f.Severity,
		Impact:      f.EffectiveImpact(),
		Asset:       f.Asset,
		Reach:       f.Reachability,
		Vuln:        f.Vuln,
		Evidence:    core.SanitizeEvidence(f.Evidence),
		AttackPath:  f.AttackPath,
		HistoryDays: f.HistoryDays,
		TemplateID:  f.Remediation.TemplateID,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// DeterministicFindingExplanation generates factual PRD 11.9-compliant fallback prose without calling any LLM.
func DeterministicFindingExplanation(f core.Finding) string {
	var parts []string

	title := ui.SanitizeCopy(strings.TrimSpace(f.Title))
	host := strings.TrimSpace(f.Asset.Host)
	if host == "" {
		host = strings.TrimSpace(f.Asset.ID)
	}
	reach := string(f.Reachability.Level)
	if reach == "" {
		reach = string(core.ReachUnknown)
	}

	if title != "" && host != "" {
		parts = append(parts, fmt.Sprintf("%s on %s (%s).", title, host, strings.ReplaceAll(reach, "_", " ")))
	} else if title != "" {
		parts = append(parts, title+".")
	}

	if f.Vuln != nil {
		var vbits []string
		if f.Vuln.CVE != "" {
			vbits = append(vbits, f.Vuln.CVE)
		} else if f.Vuln.ID != "" {
			vbits = append(vbits, f.Vuln.ID)
		}
		if f.Vuln.KEV {
			vbits = append(vbits, "listed in CISA KEV")
		}
		if f.Vuln.EPSS > 0 {
			vbits = append(vbits, fmt.Sprintf("EPSS %.2f", f.Vuln.EPSS))
		}
		if f.Vuln.FixedVersion != "" {
			vbits = append(vbits, fmt.Sprintf("fix available in %s", f.Vuln.FixedVersion))
		}
		if len(vbits) > 0 {
			parts = append(parts, strings.Join(vbits, ", ")+".")
		}
	}

	if len(f.AttackPath) > 0 {
		cleanHops := make([]string, 0, len(f.AttackPath))
		for _, hop := range f.AttackPath {
			if h := ui.SanitizeCopy(strings.TrimSpace(hop)); h != "" {
				cleanHops = append(cleanHops, h)
			}
		}
		if len(cleanHops) > 0 {
			parts = append(parts, "Path: "+strings.Join(cleanHops, " -> ")+".")
		}
	}

	if f.HistoryDays != nil {
		parts = append(parts, fmt.Sprintf("Observed login window: history %d d.", *f.HistoryDays))
	}

	out := ui.SanitizeCopy(strings.Join(parts, " "))
	if out == "" {
		return "Deterministic finding identified."
	}
	return out
}

// DeterministicIntrusionBrief produces a <= 5 line factual Attacker Intel Brief from deterministic fields (PRD 5.2 & 11.9).
func DeterministicIntrusionBrief(alert core.IntrusionAlert) string {
	host := strings.TrimSpace(alert.Event.Host)
	if host == "" {
		host = strings.TrimSpace(alert.Trap.Host)
	}
	if host == "" {
		host = i18n.T(i18n.KeyStatusUnknown)
	}
	decoy := strings.TrimSpace(alert.Trap.PluginID)
	if decoy == "" {
		decoy = "internal_decoy"
	}
	srcIP := strings.TrimSpace(alert.Event.SourceIP)
	if srcIP == "" {
		srcIP = i18n.T(i18n.KeyStatusUnknown)
	}
	asn := strings.TrimSpace(alert.Event.ASN)
	if asn == "" {
		asn = i18n.T(i18n.KeyStatusUnknown)
	}

	var lines []string
	lines = append(lines, ui.SanitizeCopy(fmt.Sprintf("Internal decoy %s triggered on %s.", decoy, host)))
	lines = append(lines, ui.SanitizeCopy(fmt.Sprintf("Source %s (%s).", srcIP, asn)))
	if cred := strings.TrimSpace(alert.Event.CredentialUsed); cred != "" {
		lines = append(lines, ui.SanitizeCopy(fmt.Sprintf("Canary credential presented: %s.", SanitizeAttackerPayload(cred, 64))))
	}
	if ua := strings.TrimSpace(alert.Event.UserAgent); ua != "" {
		lines = append(lines, ui.SanitizeCopy(fmt.Sprintf("Client User-Agent: %s.", SanitizeAttackerPayload(ua, 96))))
	}
	if req := strings.TrimSpace(alert.Event.RequestSummary); req != "" {
		lines = append(lines, ui.SanitizeCopy(fmt.Sprintf("Request: %s.", SanitizeAttackerPayload(core.DefangURL(req), 96))))
	}
	if len(lines) > 5 {
		lines = lines[:5]
	}
	return strings.Join(lines, "\n")
}

// ExplainFindings populates Explanations (and AIExplanations when LLM is enabled and within budget)
// while guaranteeing identical finding count, order, severity, reachability, and deterministic commands as --no-llm.
func (e *Explainer) ExplainFindings(ctx context.Context, findings []core.Finding, now time.Time) ([]core.Finding, bool) {
	if len(findings) == 0 {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	out := make([]core.Finding, len(findings))
	copy(out, findings)

	anyLLMUsed := false
	for i := range out {
		enriched, used := e.ExplainFinding(ctx, out[i], now)
		out[i] = enriched
		if used {
			anyLLMUsed = true
		}
	}
	return out, anyLLMUsed
}

// ExplainFinding explains a single Finding with hash deduplication, budget checks, semantic redaction,
// Vault-encrypted redaction map persistence, strict schema validation, and deterministic fallback.
func (e *Explainer) ExplainFinding(ctx context.Context, finding core.Finding, now time.Time) (core.Finding, bool) {
	f := finding
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Always ensure deterministic baseline explanation is available.
	if strings.TrimSpace(f.Explanation) == "" {
		f.Explanation = DeterministicFindingExplanation(f)
	} else {
		f.Explanation = ui.SanitizeCopy(f.Explanation)
	}

	if !e.Enabled() {
		f.AIExplanation = ""
		return f, false
	}

	factHash := ComputeFindingFactHash(f)

	// Step 1: Deduplication check (in-memory content-hash cache).
	e.mu.Lock()
	cached, inCache := e.cache[factHash]
	e.mu.Unlock()
	if inCache && cached.explanation != "" {
		f.AIExplanation = cached.explanation
		e.applyDeterministicTemplateIfUnset(&f, cached.templateID)
		return f, false
	}

	// Step 2: Deduplication check against SQLite Store for unchanged findings across scans.
	if e.store != nil {
		lookupKey := f.Fingerprint
		if lookupKey == "" {
			lookupKey = f.ID
		}
		if lookupKey != "" {
			if stored, err := e.store.GetFinding(ctx, lookupKey); err == nil && stored != nil {
				if strings.TrimSpace(stored.AIExplanation) != "" && ComputeFindingFactHash(*stored) == factHash {
					cleanPrev := FlattenCommandFormatting(stored.AIExplanation)
					if cleanPrev != "" {
						e.mu.Lock()
						e.cache[factHash] = cachedExplanation{
							templateID:  stored.Remediation.TemplateID,
							explanation: cleanPrev,
						}
						e.mu.Unlock()
						f.AIExplanation = cleanPrev
						return f, false
					}
				}
			}
		}
	}

	// Step 3: Build Layer 1 + Layer 2 redacted payload & allowed template list.
	redactor := NewRedactor()
	redactedFacts := redactor.RedactFinding(f)

	allowed := e.allowedTemplatesForFinding(f)
	sysPrompt := FindingSystemPrompt(allowed)
	userBlock, err := WrapUntrustedDataJSON(redactedFacts)
	if err != nil {
		return f, false
	}

	// Step 4: Check daily and monthly token budgets BEFORE calling external LLM (PRD Section 5.1).
	estimatedTokens := EstimateTokens(sysPrompt) + EstimateTokens(userBlock) + defaultFindingMaxCompletionTokens
	if !e.withinBudget(ctx, now, estimatedTokens) {
		return f, false
	}

	// Step 5: Persist semantic placeholder mapping encrypted in SQLite via security.Vault (PRD Section 6.4).
	sessionID := nextRedactionSessionID("finding", f.ShortID())
	persistedInVault := false
	if e.store != nil && e.vault != nil {
		if err := redactor.SaveRedactionMap(ctx, e.store, e.vault, sessionID, DefaultRedactionMapTTL); err != nil {
			return f, false
		}
		persistedInVault = true
	}

	// Step 6: Execute LLM HTTP call and record consumed tokens immediately.
	resp, err := e.client.Complete(ctx, CompletionRequest{
		SystemPrompt: sysPrompt,
		UserPrompt:   userBlock,
		MaxTokens:    defaultFindingMaxCompletionTokens,
	})
	if err != nil {
		return f, false
	}
	e.recordUsage(ctx, now, resp)

	// Step 7: Validate strict JSON schema, allowed template_id, and flatten command-like formatting (PRD 6.3).
	validated, err := ValidateFindingResponse(resp.Content, allowed)
	if err != nil {
		return f, false
	}

	// Step 8: Decrypt placeholder mapping locally from SQLite+Vault (when configured) and restore real identifiers.
	restorer := redactor
	if persistedInVault {
		loaded, err := LoadRedactionMap(ctx, e.store, e.vault, sessionID)
		if err != nil {
			return f, false
		}
		restorer = loaded
	}
	restoredProse := ui.SanitizeCopy(FlattenCommandFormatting(restorer.Restore(validated.Explanation)))
	if restoredProse == "" {
		return f, false
	}

	f.AIExplanation = restoredProse
	e.applyDeterministicTemplateIfUnset(&f, validated.TemplateID)

	e.mu.Lock()
	e.cache[factHash] = cachedExplanation{
		templateID:  validated.TemplateID,
		explanation: restoredProse,
	}
	e.mu.Unlock()

	return f, true
}

// ExplainIntrusion generates an Attacker Intel Brief (<= 5 lines) for an internal canary alert (PRD 5.2 & 6.3).
// Falls back cleanly to DeterministicIntrusionBrief on --no-llm, budget exhaustion, or validation failure.
func (e *Explainer) ExplainIntrusion(ctx context.Context, alert core.IntrusionAlert, now time.Time) (core.IntrusionAlert, bool) {
	out := alert
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(out.IntelBrief) == "" {
		out.IntelBrief = DeterministicIntrusionBrief(out)
	} else {
		out.IntelBrief = ui.SanitizeCopy(out.IntelBrief)
	}

	if !e.Enabled() {
		out.AIIntelBrief = ""
		return out, false
	}

	redactor := NewRedactor()
	redacted := redactor.RedactIntrusion(out)
	sysPrompt := IntrusionSystemPrompt()
	userBlock, err := WrapUntrustedDataJSON(redacted)
	if err != nil {
		return out, false
	}

	estimatedTokens := EstimateTokens(sysPrompt) + EstimateTokens(userBlock) + defaultIntrusionMaxCompletionTokens
	if !e.withinBudget(ctx, now, estimatedTokens) {
		return out, false
	}

	alertID := strings.TrimSpace(out.ID)
	if alertID == "" {
		alertID = "intrusion"
	}
	sessionID := nextRedactionSessionID("intrusion", alertID)
	persistedInVault := false
	if e.store != nil && e.vault != nil {
		if err := redactor.SaveRedactionMap(ctx, e.store, e.vault, sessionID, DefaultRedactionMapTTL); err != nil {
			return out, false
		}
		persistedInVault = true
	}

	resp, err := e.client.Complete(ctx, CompletionRequest{
		SystemPrompt: sysPrompt,
		UserPrompt:   userBlock,
		MaxTokens:    defaultIntrusionMaxCompletionTokens,
	})
	if err != nil {
		return out, false
	}
	e.recordUsage(ctx, now, resp)

	lines, err := ValidateIntrusionResponse(resp.Content)
	if err != nil {
		return out, false
	}

	restorer := redactor
	if persistedInVault {
		loaded, err := LoadRedactionMap(ctx, e.store, e.vault, sessionID)
		if err != nil {
			return out, false
		}
		restorer = loaded
	}

	restoredLines := make([]string, 0, len(lines))
	for _, l := range lines {
		rl := ui.SanitizeCopy(FlattenCommandFormatting(restorer.Restore(l)))
		if rl != "" {
			restoredLines = append(restoredLines, rl)
		}
	}
	if len(restoredLines) == 0 {
		return out, false
	}
	if len(restoredLines) > maxIntelLines {
		restoredLines = restoredLines[:maxIntelLines]
	}

	out.AIIntelBrief = strings.Join(restoredLines, "\n")
	return out, true
}

func (e *Explainer) allowedTemplatesForFinding(f core.Finding) []string {
	list := make([]string, 0, len(e.allowedIDs)+1)
	list = append(list, e.allowedIDs...)
	if cur := strings.TrimSpace(f.Remediation.TemplateID); cur != "" {
		list = append(list, cur)
	}
	return uniqueNonEmptySorted(list)
}

// applyDeterministicTemplateIfUnset lets the LLM select a registered RemediationTemplate ID ONLY when
// the finding did not already carry deterministic commands, rendering commands strictly via the deterministic
// core.RemediationTemplate engine (never from LLM prose).
func (e *Explainer) applyDeterministicTemplateIfUnset(f *core.Finding, selectedID string) {
	if selectedID == "" || e.registry == nil {
		return
	}
	if f.Remediation.TemplateID != "" && len(f.Remediation.Commands) > 0 {
		return
	}
	tmpl, ok := e.registry.RemediationTemplate(selectedID)
	if !ok || tmpl == nil {
		return
	}
	plan, err := tmpl.Render(*f, f.Remediation.Params)
	if err == nil {
		f.Remediation = plan
	}
}

func (e *Explainer) withinBudget(ctx context.Context, now time.Time, estimatedTokens int) bool {
	if e.store == nil {
		return true
	}
	if e.cfg.DailyTokenBudget <= 0 && e.cfg.MonthlyTokenBudget <= 0 {
		return true
	}
	ok, _, err := e.store.CheckTokenBudget(ctx, now, estimatedTokens, e.cfg.DailyTokenBudget, e.cfg.MonthlyTokenBudget)
	if err != nil {
		return false
	}
	return ok
}

func (e *Explainer) recordUsage(ctx context.Context, now time.Time, resp CompletionResponse) {
	if e.store == nil || e.client == nil {
		return
	}
	model := resp.Model
	if model == "" {
		model = e.client.Model()
	}
	_ = e.store.RecordTokenUsage(ctx, now, e.client.Provider(), model, resp.PromptTokens, resp.CompletionTokens)
}
