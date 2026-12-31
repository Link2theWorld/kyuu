package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/i18n"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const defaultAskMaxCompletionTokens = 256

// ErrEmptyQuery is returned when `kyuu ask` receives a blank query string.
var ErrEmptyQuery = errors.New("llm: ask query cannot be empty")

// ReadOnlyStore restricts `kyuu ask` at compile time to pure read-only queries over findings, facts, and trap events.
// Zero write methods exist on this interface, guaranteeing that queries never trigger writes.
type ReadOnlyStore interface {
	ListFindings(ctx context.Context, filter store.FindingFilter) ([]core.Finding, error)
	ListFacts(ctx context.Context, targetID, kind string) ([]core.Fact, error)
	ListTrapEvents(ctx context.Context, filter store.TrapEventFilter) ([]core.TrapTriggerEvent, error)
	Coverage(ctx context.Context) (core.Coverage, error)
}

// BudgetTracker exposes ONLY token budget checks and token usage counters for optional LLM filter translation.
type BudgetTracker interface {
	CheckTokenBudget(ctx context.Context, at time.Time, estimatedTokens, dailyBudget, monthlyBudget int) (bool, store.TokenUsageSummary, error)
	RecordTokenUsage(ctx context.Context, at time.Time, provider, model string, promptTokens, completionTokens int) error
}

// AskClause represents a single conjunctive filter facet; an AskFilterPlan matches the union of its Clauses.
type AskClause struct {
	Severities     []string `json:"severities,omitempty"`
	Reachabilities []string `json:"reachabilities,omitempty"`
	PublicOnly     bool     `json:"public_only,omitempty"`
	KEVOnly        bool     `json:"kev_only,omitempty"`
	Modules        []string `json:"modules,omitempty"`
	Hosts          []string `json:"hosts,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	Statuses       []string `json:"statuses,omitempty"`
	Categories     []string `json:"categories,omitempty"`
	CVEs           []string `json:"cves,omitempty"`
	Ports          []int    `json:"ports,omitempty"`
	Keywords       []string `json:"keywords,omitempty"`
}

// IsEmpty reports whether the clause specifies zero filter constraints.
func (c AskClause) IsEmpty() bool {
	return len(c.Severities) == 0 &&
		len(c.Reachabilities) == 0 &&
		!c.PublicOnly &&
		!c.KEVOnly &&
		len(c.Modules) == 0 &&
		len(c.Hosts) == 0 &&
		len(c.Scopes) == 0 &&
		len(c.Statuses) == 0 &&
		len(c.Categories) == 0 &&
		len(c.CVEs) == 0 &&
		len(c.Ports) == 0 &&
		len(c.Keywords) == 0
}

// AskFilterPlan holds one or more disjunctive AskClauses derived deterministically or via validated LLM filter JSON.
type AskFilterPlan struct {
	Clauses []AskClause `json:"clauses"`
}

// AskResult returns read-only query matches deterministically ordered via core.RankFindings.
type AskResult struct {
	Query        string         `json:"query"`
	Plan         AskFilterPlan  `json:"plan"`
	Findings     []core.Finding `json:"findings"`
	MatchedFacts []core.Fact    `json:"matched_facts,omitempty"`
	Summary      string         `json:"summary"`
	LLMUsed      bool           `json:"llm_used"`
	ReadOnly     bool           `json:"read_only"`

	// Audited is false when no audit stored results yet.
	Audited bool `json:"audited"`
	// FailedSources and Unread list what the answer does not cover.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
	Unread        []core.UnreadPart    `json:"unread,omitempty"`
}

// AskEngine executes strictly read-only natural language queries (`kyuu ask "..."`) with full `--no-llm` support.
type AskEngine struct {
	cfg    core.LLMConfig
	client Client
	ro     ReadOnlyStore
	budget BudgetTracker
	store  *store.Store
	vault  *security.Vault
}

// AskConfig configures an AskEngine.
type AskConfig struct {
	LLM    core.LLMConfig
	Client Client
	Store  *store.Store
	ReadDB ReadOnlyStore
	Vault  *security.Vault
}

// NewAskEngine creates a read-only AskEngine.
func NewAskEngine(opts AskConfig) *AskEngine {
	ro := opts.ReadDB
	if ro == nil && opts.Store != nil {
		ro = opts.Store
	}
	var bt BudgetTracker
	if opts.Store != nil {
		bt = opts.Store
	}
	return &AskEngine{
		cfg:    opts.LLM,
		client: opts.Client,
		ro:     ro,
		budget: bt,
		store:  opts.Store,
		vault:  opts.Vault,
	}
}

// Ask executes a read-only natural-language search over findings and facts.
// When --no-llm is set (or LLM fails / exceeds budget), it uses the deterministic structured intent parser.
func (a *AskEngine) Ask(ctx context.Context, query string, now time.Time) (AskResult, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return AskResult{ReadOnly: true}, ErrEmptyQuery
	}
	if a.ro == nil {
		return AskResult{ReadOnly: true}, errors.New("llm: read-only store is required for ask")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	plan := ParseAskQuery(trimmed)
	llmUsed := false

	if a.cfg.Enabled() && a.client != nil {
		if llmPlan, ok := a.translateWithLLM(ctx, trimmed, now); ok {
			plan = llmPlan
			llmUsed = true
		}
	}

	allFacts, err := a.ro.ListFacts(ctx, "", "")
	if err != nil {
		return AskResult{ReadOnly: true}, err
	}
	matchedFacts := filterFactsByPlan(allFacts, plan)

	cov, err := a.ro.Coverage(ctx)
	if err != nil {
		return AskResult{ReadOnly: true}, err
	}

	allFindings, err := a.ro.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return AskResult{ReadOnly: true}, err
	}

	matched := FilterFindingsByPlan(allFindings, plan)
	ranked := core.RankFindings(matched)
	cov = coverageOfPlan(cov, plan, allFindings, allFacts)

	cat := i18n.Default()
	var summary string
	switch {
	case len(ranked) == 1:
		summary = cat.T(i18n.KeyAskHeaderOne)
	case len(ranked) > 1:
		summary = cat.T(i18n.KeyAskHeaderMany, len(ranked))
	case !cov.Audited:
		summary = cat.T(i18n.KeyAskNotAudited)
	case len(cov.FailedSources) > 0:
		summary = cat.T(i18n.KeyAskNoMatchesChecked)
	default:
		summary = cat.T(i18n.KeyAskNoMatches)
	}
	summary = ui.SanitizeCopy(summary)

	return AskResult{
		Query:         trimmed,
		Plan:          plan,
		Findings:      ranked,
		MatchedFacts:  matchedFacts,
		Summary:       summary,
		LLMUsed:       llmUsed,
		ReadOnly:      true,
		Audited:       cov.Audited,
		FailedSources: cov.FailedSources,
		Unread:        cov.Unread,
	}, nil
}

// coverageOfPlan narrows cov to the hosts a query names. A clause without hosts asks about every source.
func coverageOfPlan(cov core.Coverage, plan AskFilterPlan, findings []core.Finding, facts []core.Fact) core.Coverage {
	stored := make(map[string]bool)
	for _, f := range facts {
		stored[strings.ToLower(f.TargetID)] = true
	}
	for _, f := range findings {
		stored[strings.ToLower(f.Asset.Host)] = true
	}
	isStored := func(host string) bool { return stored[strings.ToLower(host)] }
	isFailed := func(host string) bool {
		return slices.ContainsFunc(cov.FailedSources, func(f core.SourceFailure) bool {
			return f.Kind == core.SourceKindTarget && strings.EqualFold(f.ID, host)
		})
	}

	var hosts []string
	for _, cl := range plan.Clauses {
		named := len(hosts)
		hosts = append(hosts, cl.Hosts...)
		for _, kw := range cl.Keywords {
			if isStored(kw) || isFailed(kw) {
				hosts = append(hosts, kw)
			}
		}
		if len(hosts) == named {
			return cov
		}
	}
	return cov.ForHosts(hosts, isStored)
}

func (a *AskEngine) translateWithLLM(ctx context.Context, query string, now time.Time) (AskFilterPlan, bool) {
	redactor := NewRedactor()
	redactedQuery := redactor.RedactText(SanitizeAttackerPayload(core.RedactSecrets(query), 400))
	sysPrompt := AskSystemPrompt()
	userBlock := WrapUntrustedText(redactedQuery, 450)

	estimated := EstimateTokens(sysPrompt) + EstimateTokens(userBlock) + defaultAskMaxCompletionTokens
	if a.budget != nil && (a.cfg.DailyTokenBudget > 0 || a.cfg.MonthlyTokenBudget > 0) {
		ok, _, err := a.budget.CheckTokenBudget(ctx, now, estimated, a.cfg.DailyTokenBudget, a.cfg.MonthlyTokenBudget)
		if err != nil || !ok {
			return AskFilterPlan{}, false
		}
	}

	sessionID := nextRedactionSessionID("ask", "query")
	persisted := false
	if a.store != nil && a.vault != nil {
		if err := redactor.SaveRedactionMap(ctx, a.store, a.vault, sessionID, DefaultRedactionMapTTL); err != nil {
			return AskFilterPlan{}, false
		}
		persisted = true
	}

	resp, err := a.client.Complete(ctx, CompletionRequest{
		SystemPrompt: sysPrompt,
		UserPrompt:   userBlock,
		MaxTokens:    defaultAskMaxCompletionTokens,
	})
	if err != nil {
		return AskFilterPlan{}, false
	}
	if a.budget != nil {
		model := resp.Model
		if model == "" {
			model = a.client.Model()
		}
		_ = a.budget.RecordTokenUsage(ctx, now, a.client.Provider(), model, resp.PromptTokens, resp.CompletionTokens)
	}

	var parsed AskFilterPlan
	if err := decodeStrictJSON(unwrapOptionalJSONFence(resp.Content), &parsed); err != nil {
		return AskFilterPlan{}, false
	}

	restorer := redactor
	if persisted {
		loaded, err := LoadRedactionMap(ctx, a.store, a.vault, sessionID)
		if err != nil {
			return AskFilterPlan{}, false
		}
		restorer = loaded
	}

	cleanClauses := make([]AskClause, 0, len(parsed.Clauses))
	for _, cl := range parsed.Clauses {
		sanitized := sanitizeAndRestoreAskClause(cl, restorer)
		if !sanitized.IsEmpty() {
			cleanClauses = append(cleanClauses, sanitized)
		}
	}
	if len(cleanClauses) == 0 {
		return AskFilterPlan{}, false
	}
	return AskFilterPlan{Clauses: cleanClauses}, true
}

func sanitizeAndRestoreAskClause(cl AskClause, restorer *Redactor) AskClause {
	var out AskClause
	for _, sev := range cl.Severities {
		rl := core.RiskLevel(strings.ToUpper(strings.TrimSpace(sev)))
		if rl.Valid() {
			out.Severities = append(out.Severities, string(rl))
		}
	}
	for _, r := range cl.Reachabilities {
		lvl := core.ReachabilityLevel(strings.ToLower(strings.TrimSpace(r)))
		if lvl.Valid() {
			out.Reachabilities = append(out.Reachabilities, string(lvl))
		}
	}
	out.PublicOnly = cl.PublicOnly
	out.KEVOnly = cl.KEVOnly
	for _, m := range cl.Modules {
		if t := strings.ToLower(strings.TrimSpace(m)); t != "" {
			out.Modules = append(out.Modules, t)
		}
	}
	for _, h := range cl.Hosts {
		if t := strings.TrimSpace(restorer.Restore(h)); t != "" {
			out.Hosts = append(out.Hosts, t)
		}
	}
	for _, sc := range cl.Scopes {
		as := core.AssetScope(strings.ToLower(strings.TrimSpace(sc)))
		if as.Valid() {
			out.Scopes = append(out.Scopes, string(as))
		}
	}
	for _, st := range cl.Statuses {
		fs := core.FindingStatus(strings.ToLower(strings.TrimSpace(st)))
		if fs.Valid() {
			out.Statuses = append(out.Statuses, string(fs))
		}
	}
	validCats := map[string]bool{
		"ssh_key": true, "stale_account": true, "database": true,
		"secret": true, "container": true, "vuln": true, "sudo": true, "ssh": true,
	}
	for _, cat := range cl.Categories {
		c := strings.ToLower(strings.TrimSpace(cat))
		if validCats[c] {
			out.Categories = append(out.Categories, c)
		}
	}
	for _, cve := range cl.CVEs {
		upper := strings.ToUpper(strings.TrimSpace(cve))
		if reCVE.MatchString(upper) {
			out.CVEs = append(out.CVEs, upper)
		}
	}
	for _, p := range cl.Ports {
		if p > 0 && p <= 65535 {
			out.Ports = append(out.Ports, p)
		}
	}
	for _, kw := range cl.Keywords {
		restored := strings.ToLower(strings.TrimSpace(restorer.Restore(kw)))
		if restored != "" && !askStopWords[restored] {
			out.Keywords = append(out.Keywords, restored)
		}
	}
	return out
}

var (
	reAskSplitOr  = regexp.MustCompile(`(?i)\s+(?:or|;|,|\bplus\b|\bas\s+well\s+as\b)\s+`)
	reAskSplitAnd = regexp.MustCompile(`(?i)\s+\band\b\s+`)
	reAskToken    = regexp.MustCompile(`[a-zA-Z0-9_./:-]+`)
	rePortNumber  = regexp.MustCompile(`^(?:22|80|443|2375|2376|3000|3306|5432|6379|8000|8080|8443|9000|9200|27017)$`)
)

var askStopWords = map[string]bool{
	"find": true, "show": true, "list": true, "get": true, "search": true,
	"query": true, "what": true, "which": true, "where": true, "are": true,
	"is": true, "the": true, "a": true, "an": true, "any": true, "all": true,
	"me": true, "my": true, "on": true, "in": true, "with": true, "for": true,
	"of": true, "to": true, "from": true, "that": true, "have": true, "has": true,
	"there": true, "please": true, "findings": true, "finding": true,
	"issues": true, "issue": true, "risks": true, "risk": true,
}

// ParseAskQuery deterministically parses a natural language query (e.g. "Find stale SSH keys and any public databases")
// into structured read-only filter clauses without requiring an LLM.
func ParseAskQuery(query string) AskFilterPlan {
	orParts := reAskSplitOr.Split(strings.TrimSpace(query), -1)
	var clauses []AskClause

	for _, part := range orParts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// Split on "and" when both sides carry independent target subjects (e.g. "stale SSH keys" AND "any public databases"),
		// while keeping single-subject compound modifiers ("public and critical findings") as one conjunctive clause.
		andSegments := splitCompoundSubjectsOnAnd(part)
		for _, seg := range andSegments {
			cl := parseSingleAskClause(seg)
			if !cl.IsEmpty() {
				clauses = append(clauses, cl)
			}
		}
	}

	if len(clauses) == 0 {
		// Fallback keyword clause if user typed only stop-words like "list all findings".
		return AskFilterPlan{
			Clauses: []AskClause{{}},
		}
	}
	return AskFilterPlan{Clauses: clauses}
}

func splitCompoundSubjectsOnAnd(segment string) []string {
	parts := reAskSplitAnd.Split(segment, -1)
	if len(parts) <= 1 {
		return []string{segment}
	}
	var out []string
	acc := parts[0]
	for i := 1; i < len(parts); i++ {
		next := parts[i]
		if hasSubjectNoun(acc) && hasSubjectNoun(next) {
			out = append(out, acc)
			acc = next
		} else {
			acc = acc + " and " + next
		}
	}
	out = append(out, acc)
	return out
}

func hasSubjectNoun(fragment string) bool {
	lower := strings.ToLower(fragment)
	subjectMarkers := []string{
		"key", "keys", "ssh", "account", "accounts", "user", "users", "sudo",
		"database", "databases", "db", "redis", "postgres", "postgresql", "mysql", "mongo",
		"secret", "secrets", "password", "passwords", "token", "tokens", "credential", "credentials", "env",
		"container", "containers", "docker", "compose", "privileged",
		"cve-", "kev", "vuln", "vulnerabilities", "vulnerability", "package", "packages", "dependency", "dependencies",
	}
	for _, m := range subjectMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func parseSingleAskClause(fragment string) AskClause {
	var cl AskClause
	lower := strings.ToLower(fragment)

	// Extract explicit CVEs first.
	for _, cve := range reCVE.FindAllString(fragment, -1) {
		cl.CVEs = appendUniqueStr(cl.CVEs, strings.ToUpper(cve))
	}
	withoutCVEs := reCVE.ReplaceAllString(lower, " ")

	// Multi-word phrase intents
	hasSSHKey := (strings.Contains(withoutCVEs, "ssh") && (strings.Contains(withoutCVEs, "key") || strings.Contains(withoutCVEs, "keys"))) ||
		strings.Contains(withoutCVEs, "authorized_keys") ||
		strings.Contains(withoutCVEs, "orphan key") || strings.Contains(withoutCVEs, "orphan keys")
	if hasSSHKey {
		cl.Categories = appendUniqueStr(cl.Categories, "ssh_key")
	}

	hasStale := strings.Contains(withoutCVEs, "stale") ||
		strings.Contains(withoutCVEs, "orphan") ||
		strings.Contains(withoutCVEs, "inactive") ||
		strings.Contains(withoutCVEs, "legacy") ||
		strings.Contains(withoutCVEs, "unused")
	if hasStale && !hasSSHKey && (strings.Contains(withoutCVEs, "account") || strings.Contains(withoutCVEs, "user")) {
		cl.Categories = appendUniqueStr(cl.Categories, "stale_account")
	} else if hasStale && !hasSSHKey {
		// e.g. "stale credentials" or standalone "orphan"
		cl.Categories = appendUniqueStr(cl.Categories, "stale_account")
	}

	if strings.Contains(withoutCVEs, "not running") {
		cl.Reachabilities = appendUniqueStr(cl.Reachabilities, string(core.ReachInstalledNotRunning))
		withoutCVEs = strings.ReplaceAll(withoutCVEs, "not running", " ")
	}

	rawTokens := reAskToken.FindAllString(withoutCVEs, -1)
	for i := 0; i < len(rawTokens); i++ {
		tok := strings.Trim(rawTokens[i], ".,:;?")
		if tok == "" || askStopWords[tok] {
			continue
		}

		// Handle "port 6379"
		if (tok == "port" || tok == "ports") && i+1 < len(rawTokens) {
			if p, err := strconv.Atoi(rawTokens[i+1]); err == nil && p > 0 && p <= 65535 {
				cl.Ports = appendUniqueInt(cl.Ports, p)
				i++
				continue
			}
		}
		if rePortNumber.MatchString(tok) {
			if p, err := strconv.Atoi(tok); err == nil {
				cl.Ports = appendUniqueInt(cl.Ports, p)
				continue
			}
		}

		// Host patterns like "host-01"
		if strings.HasPrefix(tok, "host-") {
			cl.Hosts = appendUniqueStr(cl.Hosts, tok)
			continue
		}

		switch tok {
		// Severities
		case "intrusion", "intrusions":
			cl.Severities = appendUniqueStr(cl.Severities, string(core.RiskIntrusion))
		case "critical":
			cl.Severities = appendUniqueStr(cl.Severities, string(core.RiskCritical))
		case "high":
			cl.Severities = appendUniqueStr(cl.Severities, string(core.RiskHigh))
		case "medium":
			cl.Severities = appendUniqueStr(cl.Severities, string(core.RiskMedium))
		case "low":
			cl.Severities = appendUniqueStr(cl.Severities, string(core.RiskLow))

		// Reachability
		case "public", "publicly", "internet", "exposed", "external", "open":
			cl.PublicOnly = true
		case "internal", "intranet", "tailscale", "private":
			cl.Reachabilities = appendUniqueStr(cl.Reachabilities, string(core.ReachInternalOnly))
		case "local", "localhost":
			cl.Reachabilities = appendUniqueStr(cl.Reachabilities, string(core.ReachLocalOnly))

		// Lifecycle statuses
		case "fixed", "resolved":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusFixed))
		case "new":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusNew))
		case "regressed":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusRegressed))
		case "accepted":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusAccepted))
		case "allowlisted":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusAllowlisted))
		case "ticketed":
			cl.Statuses = appendUniqueStr(cl.Statuses, string(core.StatusTicketed))

		// Asset scopes
		case "repo", "repository", "repositories", "code", "sarif":
			cl.Scopes = appendUniqueStr(cl.Scopes, string(core.AssetScopeRepo))

		// KEV / Vulnerabilities
		case "kev":
			cl.KEVOnly = true
		case "vuln", "vulns", "vulnerability", "vulnerabilities", "nday", "n-day", "cve", "cves", "dependency", "dependencies":
			cl.Categories = appendUniqueStr(cl.Categories, "vuln")

		// Databases
		case "database", "databases", "db", "dbs":
			cl.Categories = appendUniqueStr(cl.Categories, "database")
		case "redis", "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb":
			cl.Categories = appendUniqueStr(cl.Categories, "database")
			cl.Keywords = appendUniqueStr(cl.Keywords, tok)

		// SSH / Identity / Sudo
		case "ssh":
			if !hasSSHKey {
				cl.Categories = appendUniqueStr(cl.Categories, "ssh")
			}
		case "key", "keys", "pubkey", "pubkeys", "authorized_keys":
			cl.Categories = appendUniqueStr(cl.Categories, "ssh_key")
		case "stale", "orphan", "orphaned", "inactive", "legacy", "unused":
			// Handled at category level above; avoid requiring the literal word "stale" when finding says "Orphan" or "inactive 98 d".
		case "account", "accounts", "user", "users":
			if !hasSSHKey {
				cl.Categories = appendUniqueStr(cl.Categories, "stale_account")
			}
		case "sudo", "nopasswd", "passwordless":
			cl.Categories = appendUniqueStr(cl.Categories, "sudo")

		// Secrets
		case "secret", "secrets", "plaintext", "password", "passwords", "token", "tokens", "credential", "credentials", ".env", "env":
			cl.Categories = appendUniqueStr(cl.Categories, "secret")

		// Containers / Docker
		case "container", "containers", "privileged":
			cl.Categories = appendUniqueStr(cl.Categories, "container")
		case "docker.sock":
			cl.Categories = appendUniqueStr(cl.Categories, "container")
			cl.Keywords = appendUniqueStr(cl.Keywords, "docker.sock")

		default:
			cl.Keywords = appendUniqueStr(cl.Keywords, tok)
		}
	}

	return cl
}

// FilterFindingsByPlan evaluates findings against plan (union across Clauses, intersection within each AskClause).
func FilterFindingsByPlan(findings []core.Finding, plan AskFilterPlan) []core.Finding {
	if len(findings) == 0 {
		return nil
	}
	// If plan has a single empty clause (e.g. "list all findings"), return all active findings.
	if len(plan.Clauses) == 1 && plan.Clauses[0].IsEmpty() {
		out := make([]core.Finding, 0, len(findings))
		for _, f := range findings {
			if f.Status == "" || f.Status.IsActive() {
				out = append(out, f)
			}
		}
		return out
	}

	var matched []core.Finding
	for _, f := range findings {
		for _, cl := range plan.Clauses {
			if matchesAskClause(f, cl) {
				matched = append(matched, f)
				break
			}
		}
	}
	return matched
}

func matchesAskClause(f core.Finding, cl AskClause) bool {
	// Status check: default to active findings unless specific statuses were requested.
	if len(cl.Statuses) > 0 {
		if !containsCI(cl.Statuses, string(f.Status)) {
			return false
		}
	} else if f.Status != "" && !f.Status.IsActive() {
		return false
	}

	if len(cl.Severities) > 0 && !containsCI(cl.Severities, string(f.Severity)) {
		return false
	}
	if cl.PublicOnly && !f.Reachability.IsPublic() {
		return false
	}
	if len(cl.Reachabilities) > 0 && !containsCI(cl.Reachabilities, string(f.Reachability.Level)) {
		return false
	}
	if cl.KEVOnly && !f.IsKEV() {
		return false
	}
	if len(cl.Scopes) > 0 && !containsCI(cl.Scopes, string(f.Asset.Scope)) {
		return false
	}
	if len(cl.Hosts) > 0 {
		hostMatch := false
		for _, h := range cl.Hosts {
			if strings.EqualFold(f.Asset.Host, h) || strings.Contains(strings.ToLower(f.Asset.ID), strings.ToLower(h)) {
				hostMatch = true
				break
			}
		}
		if !hostMatch {
			return false
		}
	}
	if len(cl.Modules) > 0 {
		modMatch := false
		for _, m := range cl.Modules {
			if strings.Contains(strings.ToLower(f.Module), strings.ToLower(m)) {
				modMatch = true
				break
			}
		}
		if !modMatch {
			return false
		}
	}
	if len(cl.CVEs) > 0 {
		if f.Vuln == nil {
			return false
		}
		cveMatch := false
		others := strings.Fields(strings.Trim(fmt.Sprint(f.Evidence["holes"]), "[]"))
		for _, want := range cl.CVEs {
			if strings.EqualFold(f.Vuln.CVE, want) || strings.EqualFold(f.Vuln.ID, want) || containsCI(f.Vuln.Aliases, want) || containsCI(others, want) {
				cveMatch = true
				break
			}
		}
		if !cveMatch {
			return false
		}
	}

	haystack := buildFindingSearchBlob(f)

	for _, port := range cl.Ports {
		pStr := strconv.Itoa(port)
		if !strings.Contains(haystack, pStr) {
			return false
		}
	}

	for _, cat := range cl.Categories {
		if !matchesCategory(f, haystack, cat) {
			return false
		}
	}

	for _, kw := range cl.Keywords {
		if !strings.Contains(haystack, strings.ToLower(kw)) {
			return false
		}
	}

	return true
}

func matchesCategory(f core.Finding, haystack, category string) bool {
	ruleLower := strings.ToLower(f.RuleID)
	modLower := strings.ToLower(f.Module)
	titleLower := strings.ToLower(f.Title)

	switch category {
	case "ssh_key":
		return strings.Contains(ruleLower, "ssh_key") ||
			strings.Contains(ruleLower, "authorized_keys") ||
			(strings.Contains(titleLower, "ssh") && strings.Contains(titleLower, "key")) ||
			strings.Contains(haystack, "authorized_keys") ||
			strings.Contains(haystack, "key_fingerprint")
	case "stale_account":
		return strings.Contains(modLower, "identity") ||
			strings.Contains(ruleLower, "orphan") ||
			strings.Contains(ruleLower, "legacy_account") ||
			strings.Contains(ruleLower, "stale") ||
			strings.Contains(haystack, "inactive_days") ||
			f.HistoryDays != nil
	case "ssh":
		return strings.Contains(ruleLower, "ssh") || strings.Contains(titleLower, "ssh") || strings.Contains(haystack, ":22")
	case "sudo":
		return strings.Contains(ruleLower, "sudo") || strings.Contains(titleLower, "sudo") || strings.Contains(haystack, "nopasswd")
	case "database":
		dbTerms := []string{"database", "redis", "postgres", "postgresql", "mysql", "mariadb", "mongo", "mongodb", "6379", "5432", "3306", "27017"}
		for _, dt := range dbTerms {
			if strings.Contains(ruleLower, dt) || strings.Contains(titleLower, dt) || strings.Contains(strings.ToLower(f.Asset.ID), dt) {
				return true
			}
		}
		return false
	case "secret":
		return strings.Contains(modLower, "secret") ||
			strings.Contains(ruleLower, "secret") ||
			strings.Contains(ruleLower, "plaintext") ||
			strings.Contains(ruleLower, "token") ||
			strings.Contains(titleLower, "password") ||
			strings.Contains(titleLower, "token") ||
			strings.Contains(titleLower, "secret")
	case "container":
		return strings.Contains(ruleLower, "container") ||
			strings.Contains(ruleLower, "docker") ||
			strings.Contains(titleLower, "container") ||
			strings.Contains(titleLower, "privileged") ||
			strings.Contains(titleLower, "docker.sock")
	case "vuln":
		return f.Vuln != nil || strings.Contains(modLower, "nday") || strings.Contains(ruleLower, "nday") || strings.Contains(ruleLower, "vuln")
	default:
		return true
	}
}

func buildFindingSearchBlob(f core.Finding) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(f.RuleID))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Module))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Title))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Asset.ID))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Asset.Name))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Asset.Host))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Asset.Location))
	b.WriteByte(' ')
	b.WriteString(strings.ToLower(f.Reachability.Detail))
	if f.Vuln != nil {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(f.Vuln.ID))
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(f.Vuln.CVE))
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(f.Vuln.Package))
	}
	for _, hop := range f.AttackPath {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(hop))
	}
	if len(f.Evidence) > 0 {
		evBytes, _ := json.Marshal(core.SanitizeEvidence(f.Evidence))
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(string(evBytes)))
	}
	return b.String()
}

func filterFactsByPlan(facts []core.Fact, plan AskFilterPlan) []core.Fact {
	if len(facts) == 0 {
		return nil
	}
	var out []core.Fact
	for _, fact := range facts {
		safeFact := fact
		safeFact.Data = core.SanitizeEvidence(fact.Data)
		rawBytes, _ := json.Marshal(safeFact.Data)
		blob := strings.ToLower(fact.TargetID + " " + fact.Kind + " " + fact.Key + " " + string(rawBytes))

		for _, cl := range plan.Clauses {
			if cl.IsEmpty() {
				continue
			}
			if len(cl.Hosts) > 0 && !containsCI(cl.Hosts, fact.TargetID) {
				continue
			}
			matchedAnyFacet := false
			facetsOK := true
			for _, kw := range cl.Keywords {
				matchedAnyFacet = true
				if !strings.Contains(blob, strings.ToLower(kw)) {
					facetsOK = false
					break
				}
			}
			if !facetsOK {
				continue
			}
			for _, cat := range cl.Categories {
				matchedAnyFacet = true
				if !factMatchesCategory(fact, blob, cat) {
					facetsOK = false
					break
				}
			}
			if facetsOK && matchedAnyFacet {
				out = append(out, safeFact)
				break
			}
		}
	}
	return out
}

func factMatchesCategory(fact core.Fact, blob, category string) bool {
	switch category {
	case "ssh_key":
		return strings.Contains(blob, "authorized_keys") || strings.Contains(blob, "ssh_key") || strings.Contains(blob, "ssh-ed25519") || strings.Contains(blob, "ssh-rsa")
	case "stale_account":
		return strings.Contains(fact.Kind, "user") || strings.Contains(fact.Kind, "account") || strings.Contains(fact.Kind, "login")
	case "database":
		return strings.Contains(blob, "redis") || strings.Contains(blob, "postgres") || strings.Contains(blob, "mysql") || strings.Contains(blob, "6379") || strings.Contains(blob, "5432")
	case "secret":
		return strings.Contains(fact.Kind, "secret") || strings.Contains(blob, "secret_kind")
	case "container":
		return strings.Contains(fact.Kind, "container") || strings.Contains(fact.Kind, "docker") || strings.Contains(blob, "privileged")
	case "vuln":
		return strings.Contains(fact.Kind, "package") || strings.Contains(fact.Kind, "vuln") || strings.Contains(fact.Kind, "sbom")
	default:
		return false
	}
}

func appendUniqueStr(slice []string, val string) []string {
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

func appendUniqueInt(slice []int, val int) []int {
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

func containsCI(slice []string, target string) bool {
	for _, item := range slice {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}
