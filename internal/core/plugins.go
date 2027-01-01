package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Collector reads structured facts from a target source without holding write credentials.
type Collector interface {
	ID() string
	Collect(ctx context.Context, target TargetConfig) ([]Fact, error)
}

// CollectorFunc adapts a plain function into a Collector plugin.
type CollectorFunc struct {
	PluginID string
	Fn       func(ctx context.Context, target TargetConfig) ([]Fact, error)
}

func (f CollectorFunc) ID() string { return f.PluginID }
func (f CollectorFunc) Collect(ctx context.Context, target TargetConfig) ([]Fact, error) {
	return f.Fn(ctx, target)
}

// EvalContext supplies deterministic inputs to Rule plugins during evaluation.
type EvalContext struct {
	Now              time.Time
	Config           *Config
	Facts            []Fact
	LoginHistoryDays map[string]int // key: targetID or targetID+":"+username -> observed history span in days
	factsByKind      map[string][]Fact
	factsByTarget    map[string][]Fact
}

// NewEvalContext indexes facts by Kind and TargetID for ergonomic O(1) lookup inside rules.
func NewEvalContext(facts []Fact, cfg *Config, now time.Time) EvalContext {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	byKind := make(map[string][]Fact)
	byTarget := make(map[string][]Fact)
	for _, f := range facts {
		byKind[f.Kind] = append(byKind[f.Kind], f)
		byTarget[f.TargetID] = append(byTarget[f.TargetID], f)
	}
	return EvalContext{
		Now:              now,
		Config:           cfg,
		Facts:            facts,
		LoginHistoryDays: make(map[string]int),
		factsByKind:      byKind,
		factsByTarget:    byTarget,
	}
}

// FactsOfKind returns all facts matching kind.
func (e EvalContext) FactsOfKind(kind string) []Fact {
	if e.factsByKind != nil {
		return e.factsByKind[kind]
	}
	var res []Fact
	for _, f := range e.Facts {
		if f.Kind == kind {
			res = append(res, f)
		}
	}
	return res
}

// TargetFacts returns facts for a specific targetID and kind (or all kinds if kind == "").
func (e EvalContext) TargetFacts(targetID, kind string) []Fact {
	var src []Fact
	if e.factsByTarget != nil {
		src = e.factsByTarget[targetID]
	} else {
		for _, f := range e.Facts {
			if f.TargetID == targetID {
				src = append(src, f)
			}
		}
	}
	if kind == "" {
		return src
	}
	var res []Fact
	for _, f := range src {
		if f.Kind == kind {
			res = append(res, f)
		}
	}
	return res
}

// Rule deterministically evaluates facts into Findings.
type Rule interface {
	ID() string
	Module() string
	Evaluate(ctx context.Context, eval EvalContext) ([]Finding, error)
}

// RuleFunc adapts a plain function into a Rule plugin.
type RuleFunc struct {
	RuleID     string
	ModuleName string
	Fn         func(ctx context.Context, eval EvalContext) ([]Finding, error)
}

func (r RuleFunc) ID() string     { return r.RuleID }
func (r RuleFunc) Module() string { return r.ModuleName }
func (r RuleFunc) Evaluate(ctx context.Context, eval EvalContext) ([]Finding, error) {
	return r.Fn(ctx, eval)
}

// NotificationKind discriminates outbound notification payloads.
type NotificationKind string

const (
	NotifyAuditSummary   NotificationKind = "audit_summary"
	NotifyIntrusionAlert NotificationKind = "intrusion_alert"
	NotifyReconDigest    NotificationKind = "recon_digest"
	NotifyEnforcement    NotificationKind = "enforcement"
	NotifyLiveFinding    NotificationKind = "live_finding" // what the logs show, see Finding.Live
	NotifyUpkeep         NotificationKind = "upkeep"
	NotifyDigest         NotificationKind = "digest"
)

// NotificationEvent wraps an audit summary, immediate intrusion alert, daily recon digest, enforcement notice, live finding, upkeep notice or daily summary.
type NotificationEvent struct {
	Kind          NotificationKind `json:"kind"`
	MinimalDetail bool             `json:"minimal_detail,omitempty"`
	Language      string           `json:"language,omitempty"` // one of MessageLanguages, English when empty
	Report        *AuditReport     `json:"report,omitempty"`
	Rest          []Finding        `json:"-"` // what Report only counts, for an audit whose next message does not name it
	Intrusion     *IntrusionAlert  `json:"intrusion,omitempty"`
	Late          bool             `json:"late,omitempty"` // Intrusion is not from the last hour
	Recon         *ReconDigest     `json:"recon,omitempty"`

	Enforcement *EnforcementNotice `json:"enforcement,omitempty"`
	Finding     *Finding           `json:"finding,omitempty"` // of NotifyLiveFinding
	Upkeep      *UpkeepNotice      `json:"upkeep,omitempty"`  // of NotifyUpkeep
	Digest      *DigestNotice      `json:"digest,omitempty"`  // of NotifyDigest
}

// DigestNotice is a daily summary, in the language that its owner reads on the page.
type DigestNotice struct {
	Language string   `json:"language"` // one of MessageLanguages
	Title    string   `json:"title"`    // with numbers and no names, like Count
	Text     string   `json:"text,omitempty"`
	By       string   `json:"by,omitempty"` // the AI that wrote Text
	Lines    []string `json:"lines"`
	Count    []string `json:"-"` // Lines for a channel with MinimalDetail
}

// UpkeepNotice is about KYUU itself: a new version is out, KYUU did not run for a while, or a channel is tried out.
type UpkeepNotice struct {
	Release  string    `json:"release,omitempty"` // the new version
	Security bool      `json:"security,omitempty"`
	URL      string    `json:"url,omitempty"`
	From     time.Time `json:"from,omitzero"` // of the pause
	To       time.Time `json:"to,omitzero"`
	Why      string    `json:"why,omitempty"`  // stopped, crashed or slept
	Test     bool      `json:"test,omitempty"` // the owner tries a channel
}

// Notifier delivers findings or alerts to external notification/ticketing systems.
type Notifier interface {
	ID() string
	Notify(ctx context.Context, event NotificationEvent) error
}

// Says returns what n tells about event, and false when that is nothing. Notify returns no error then either. A Notifier
// with a Narrow method leaves something out.
func Says(n Notifier, event NotificationEvent) (NotificationEvent, bool) {
	if some, ok := n.(interface {
		Narrow(NotificationEvent) (NotificationEvent, bool)
	}); ok {
		return some.Narrow(event)
	}
	return event, true
}

// NotifierFunc adapts a plain function into a Notifier plugin.
type NotifierFunc struct {
	PluginID string
	Fn       func(ctx context.Context, event NotificationEvent) error
}

func (n NotifierFunc) ID() string { return n.PluginID }
func (n NotifierFunc) Notify(ctx context.Context, event NotificationEvent) error {
	return n.Fn(ctx, event)
}

// RemediationTemplate deterministically renders remediation commands/scripts from finding facts.
type RemediationTemplate interface {
	ID() string
	Render(finding Finding, params map[string]string) (RemediationPlan, error)
}

// StaticRemediationTemplate provides a declarative RemediationTemplate implementation using {{param}} placeholders.
type StaticRemediationTemplate struct {
	TemplateID      string
	CommandPatterns []string
	NotesPattern    string
}

func (t StaticRemediationTemplate) ID() string { return t.TemplateID }

func (t StaticRemediationTemplate) Render(_ Finding, params map[string]string) (RemediationPlan, error) {
	copied := make(map[string]string, len(params))
	replacements := make([]string, 0, len(params)*2)
	for k, v := range params {
		safeVal := SanitizeUntrustedText(v, 256)
		copied[k] = safeVal
		replacements = append(replacements, "{{"+k+"}}", safeVal)
	}
	replacer := strings.NewReplacer(replacements...)
	cmds := make([]string, len(t.CommandPatterns))
	for i, pat := range t.CommandPatterns {
		cmds[i] = replacer.Replace(pat)
	}
	return RemediationPlan{
		TemplateID: t.TemplateID,
		Params:     copied,
		Commands:   cmds,
		Notes:      replacer.Replace(t.NotesPattern),
	}, nil
}

// TrapPlugin issues decoy artifacts and parses incoming canary trigger callbacks.
type TrapPlugin interface {
	ID() string
	Tier() TrapTier
	Issue(spec TrapSpec) (IssuedTrap, []TrapBundleFile, error)
	ParseTrigger(rawPayload []byte, headers map[string]string) (*TrapTriggerEvent, error)
}

// Registry provides a thread-safe plugin container for KYUU's 5 open extension points.
type Registry struct {
	mu           sync.RWMutex
	collectorIDs []string
	collectors   map[string]Collector

	ruleIDs []string
	rules   map[string]Rule

	notifierIDs []string
	notifiers   map[string]Notifier

	templateIDs []string
	templates   map[string]RemediationTemplate

	trapIDs []string
	traps   map[string]TrapPlugin
}

// NewRegistry creates an empty thread-safe plugin Registry.
func NewRegistry() *Registry {
	return &Registry{
		collectors: make(map[string]Collector),
		rules:      make(map[string]Rule),
		notifiers:  make(map[string]Notifier),
		templates:  make(map[string]RemediationTemplate),
		traps:      make(map[string]TrapPlugin),
	}
}

func validatePluginID(kind, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("core: %s plugin ID cannot be empty", kind)
	}
	return nil
}

// RegisterCollector registers a Collector plugin, returning an error on nil or duplicate ID.
func (r *Registry) RegisterCollector(c Collector) error {
	if c == nil {
		return errors.New("core: nil collector")
	}
	if err := validatePluginID("collector", c.ID()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.collectors[c.ID()]; exists {
		return fmt.Errorf("core: duplicate collector %q", c.ID())
	}
	r.collectors[c.ID()] = c
	r.collectorIDs = append(r.collectorIDs, c.ID())
	return nil
}

// Collector looks up a registered Collector by ID.
func (r *Registry) Collector(id string) (Collector, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.collectors[id]
	return c, ok
}

// Collectors returns all registered Collector plugins in registration order.
func (r *Registry) Collectors() []Collector {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Collector, 0, len(r.collectorIDs))
	for _, id := range r.collectorIDs {
		out = append(out, r.collectors[id])
	}
	return out
}

// RegisterRule registers a Rule plugin, returning an error on nil or duplicate ID.
func (r *Registry) RegisterRule(rule Rule) error {
	if rule == nil {
		return errors.New("core: nil rule")
	}
	if err := validatePluginID("rule", rule.ID()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.rules[rule.ID()]; exists {
		return fmt.Errorf("core: duplicate rule %q", rule.ID())
	}
	r.rules[rule.ID()] = rule
	r.ruleIDs = append(r.ruleIDs, rule.ID())
	return nil
}

// Rule looks up a registered Rule by ID.
func (r *Registry) Rule(id string) (Rule, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rule, ok := r.rules[id]
	return rule, ok
}

// Rules returns all registered Rule plugins in registration order.
func (r *Registry) Rules() []Rule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Rule, 0, len(r.ruleIDs))
	for _, id := range r.ruleIDs {
		out = append(out, r.rules[id])
	}
	return out
}

// RegisterNotifier registers a Notifier plugin, returning an error on nil or duplicate ID.
func (r *Registry) RegisterNotifier(n Notifier) error {
	if n == nil {
		return errors.New("core: nil notifier")
	}
	if err := validatePluginID("notifier", n.ID()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.notifiers[n.ID()]; exists {
		return fmt.Errorf("core: duplicate notifier %q", n.ID())
	}
	r.notifiers[n.ID()] = n
	r.notifierIDs = append(r.notifierIDs, n.ID())
	return nil
}

// Notifier looks up a registered Notifier by ID.
func (r *Registry) Notifier(id string) (Notifier, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n, ok := r.notifiers[id]
	return n, ok
}

// Notifiers returns all registered Notifier plugins in registration order.
func (r *Registry) Notifiers() []Notifier {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Notifier, 0, len(r.notifierIDs))
	for _, id := range r.notifierIDs {
		out = append(out, r.notifiers[id])
	}
	return out
}

// RegisterRemediationTemplate registers a RemediationTemplate plugin, returning an error on nil or duplicate ID.
func (r *Registry) RegisterRemediationTemplate(t RemediationTemplate) error {
	if t == nil {
		return errors.New("core: nil remediation template")
	}
	if err := validatePluginID("remediation_template", t.ID()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.templates[t.ID()]; exists {
		return fmt.Errorf("core: duplicate remediation template %q", t.ID())
	}
	r.templates[t.ID()] = t
	r.templateIDs = append(r.templateIDs, t.ID())
	return nil
}

// RemediationTemplate looks up a registered RemediationTemplate by ID.
func (r *Registry) RemediationTemplate(id string) (RemediationTemplate, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.templates[id]
	return t, ok
}

// RemediationTemplates returns all registered RemediationTemplate plugins in registration order.
func (r *Registry) RemediationTemplates() []RemediationTemplate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RemediationTemplate, 0, len(r.templateIDs))
	for _, id := range r.templateIDs {
		out = append(out, r.templates[id])
	}
	return out
}

// RegisterTrapPlugin registers a TrapPlugin, returning an error on nil or duplicate ID.
func (r *Registry) RegisterTrapPlugin(p TrapPlugin) error {
	if p == nil {
		return errors.New("core: nil trap plugin")
	}
	if err := validatePluginID("trap", p.ID()); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.traps[p.ID()]; exists {
		return fmt.Errorf("core: duplicate trap plugin %q", p.ID())
	}
	r.traps[p.ID()] = p
	r.trapIDs = append(r.trapIDs, p.ID())
	return nil
}

// TrapPlugin looks up a registered TrapPlugin by ID.
func (r *Registry) TrapPlugin(id string) (TrapPlugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.traps[id]
	return p, ok
}

// TrapPlugins returns all registered TrapPlugin instances in registration order.
func (r *Registry) TrapPlugins() []TrapPlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TrapPlugin, 0, len(r.trapIDs))
	for _, id := range r.trapIDs {
		out = append(out, r.traps[id])
	}
	return out
}
