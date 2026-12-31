package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/secrets/credfile"
	"github.com/Link2theWorld/kyuu/internal/security"
)

var (
	// ErrLocalWAFDisabled is returned when local reverse-proxy WAF hot-reload is not enabled.
	ErrLocalWAFDisabled = errors.New("cloudflare: local reverse-proxy WAF hot-reload is disabled")
	// ErrLocalWAFUnsafeDir is returned when SnippetDir points to a critical system root or main config directory.
	ErrLocalWAFUnsafeDir = errors.New("cloudflare: unsafe local WAF snippet directory")
	// ErrLocalWAFValidationFailed indicates nginx -t / caddy validate failed and the snippet was rolled back.
	ErrLocalWAFValidationFailed = errors.New("cloudflare: local WAF config syntax validation failed; rolled back")
	// ErrLocalWAFReloadFailed indicates graceful proxy reload failed and the prior config was restored.
	ErrLocalWAFReloadFailed = errors.New("cloudflare: local WAF graceful reload failed; rolled back")
	// ErrLocalWAFNotRead means that the proxy checked its configuration and the new rule is not in it.
	ErrLocalWAFNotRead = errors.New("cloudflare: the proxy does not read the rule directory")
	// ErrLocalWAFRemovalPending means that the proxy has not confirmed a reload without the rule. RevokeExpired tries again.
	ErrLocalWAFRemovalPending = errors.New("cloudflare: the proxy has not confirmed that the rule is gone")
)

// localWAFTimeout bounds one run of the proxy's program.
const localWAFTimeout = 30 * time.Second

var allowedLocalWAFBinaries = map[string]string{
	"/usr/sbin/nginx":       WAFBackendLocalNginx,
	"/usr/bin/nginx":        WAFBackendLocalNginx,
	"/usr/local/sbin/nginx": WAFBackendLocalNginx,
	"/usr/local/bin/nginx":  WAFBackendLocalNginx,
	"/usr/bin/caddy":        WAFBackendLocalCaddy,
	"/usr/sbin/caddy":       WAFBackendLocalCaddy,
	"/usr/local/bin/caddy":  WAFBackendLocalCaddy,
}

var forbiddenLocalWAFDirs = map[string]bool{
	"/":          true,
	"/etc":       true,
	"/etc/nginx": true,
	"/etc/caddy": true,
	"/usr":       true,
	"/var":       true,
	"/root":      true,
	"/home":      true,
}

// LocalWAFRunner executes strictly allowlisted reverse-proxy binaries without shell interpolation.
type LocalWAFRunner interface {
	Run(ctx context.Context, binary string, args ...string) ([]byte, error)
}

type execLocalWAFRunner struct{}

func (execLocalWAFRunner) Run(ctx context.Context, binary string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, ok := allowedLocalWAFBinaries[binary]; !ok {
		return nil, fmt.Errorf("cloudflare: binary %q is not in local WAF binary allowlist", binary)
	}
	for i, a := range args {
		if strings.ContainsRune(a, 0) {
			return nil, fmt.Errorf("cloudflare: NUL byte in argv[%d]", i)
		}
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.WaitDelay = time.Second
	return cmd.CombinedOutput()
}

// LocalWAFConfig configures the atomic local Nginx/Caddy WAF drop-in driver.
type LocalWAFConfig struct {
	Enabled    bool
	Engine     string // "local_nginx" ("nginx"), "local_caddy" ("caddy"), or "auto"
	SnippetDir string // Dedicated drop-in directory (e.g. /etc/nginx/kyuu-waf.d)
	ConfigPath string // Optional main config file passed to nginx -t -c / caddy validate --config
	BinaryPath string // Optional allowlisted absolute binary path
	Decoy      string // Address and port of the decoy site for WAFActionDecoy
	Runner     LocalWAFRunner
	Ledger     *security.Ledger
	Clock      func() time.Time
}

type localWAFMeta struct {
	RuleID              string            `json:"rule_id"`
	RequestID           string            `json:"request_id"`
	Backend             string            `json:"backend"`
	Action              WAFAction         `json:"action"`
	Expression          string            `json:"expression"`
	Description         string            `json:"description,omitempty"`
	Reason              string            `json:"reason,omitempty"`
	Actor               string            `json:"actor,omitempty"`
	TargetID            string            `json:"target_id,omitempty"`
	AppliedAt           time.Time         `json:"applied_at"`
	ExpiresAt           time.Time         `json:"expires_at"`
	WasUpdated          bool              `json:"was_updated,omitempty"`
	PreviousSnippet     string            `json:"previous_snippet,omitempty"`
	PreviousExpression  string            `json:"previous_expression,omitempty"`
	PreviousAction      WAFAction         `json:"previous_action,omitempty"`
	PreviousDescription string            `json:"previous_description,omitempty"`
	PreviousExpiresAt   time.Time         `json:"previous_expires_at,omitempty"`
	RateLimit           *WAFRateLimitSpec `json:"rate_limit,omitempty"`
	// ReloadPending is set when the rule file was removed or put back and the proxy has not confirmed a reload since.
	ReloadPending bool `json:"reload_pending,omitempty"`
}

func (m localWAFMeta) over(now time.Time) bool { return !now.Before(m.ExpiresAt) }

// restores reports whether the removal of the rule puts back the version that an update replaced.
func (m localWAFMeta) restores(now time.Time) bool {
	return m.WasUpdated && m.PreviousSnippet != "" && now.Before(m.PreviousExpiresAt)
}

// previous describes the version that an update replaced.
func (m localWAFMeta) previous() localWAFMeta {
	m.WasUpdated, m.ReloadPending = false, false
	m.Expression, m.Action, m.Description, m.ExpiresAt = m.PreviousExpression, m.PreviousAction, m.PreviousDescription, m.PreviousExpiresAt
	m.PreviousSnippet, m.PreviousExpiresAt = "", time.Time{}
	return m
}

// LocalWAFDriver manages atomic Nginx/Caddy drop-in WAF rule snippets with syntax validation,
// zero-downtime reload, snapshot rollback on failure, TTL auto-expiry, and SHA-256 Audit Ledger logging.
type LocalWAFDriver struct {
	mu      sync.Mutex
	cfg     LocalWAFConfig
	backend string
	binary  string
	runner  LocalWAFRunner
	ledger  *security.Ledger
	clock   func() time.Time
}

// NewLocalWAFDriver constructs and validates a LocalWAFDriver.
// When cfg.Enabled is false, it writes no rule: UpsertRule returns ErrLocalWAFDisabled. It still removes what it wrote
// before, as long as cfg names the directory.
func NewLocalWAFDriver(cfg LocalWAFConfig) (*LocalWAFDriver, error) {
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	runner := cfg.Runner
	if runner == nil {
		runner = execLocalWAFRunner{}
	}
	d := &LocalWAFDriver{
		cfg:    cfg,
		runner: runner,
		ledger: cfg.Ledger,
		clock:  clock,
	}
	if !cfg.Enabled && strings.TrimSpace(cfg.SnippetDir) == "" {
		return d, nil
	}
	if cfg.Ledger == nil {
		return nil, ErrLedgerRequired
	}
	dir := filepath.Clean(strings.TrimSpace(cfg.SnippetDir))
	if dir == "" || !filepath.IsAbs(dir) || forbiddenLocalWAFDirs[dir] || strings.Contains(cfg.SnippetDir, "..") {
		return nil, fmt.Errorf("%w: %q must be a dedicated non-root drop-in directory", ErrLocalWAFUnsafeDir, cfg.SnippetDir)
	}
	d.cfg.SnippetDir = dir

	if cfg.ConfigPath != "" {
		cp := filepath.Clean(strings.TrimSpace(cfg.ConfigPath))
		if !filepath.IsAbs(cp) || strings.Contains(cfg.ConfigPath, "..") {
			return nil, fmt.Errorf("%w: invalid config_path %q", ErrInvalidWAFRuleSpec, cfg.ConfigPath)
		}
		d.cfg.ConfigPath = cp
	}

	backend, bin, err := resolveLocalWAFEngine(cfg.Engine, cfg.BinaryPath)
	if err != nil {
		return nil, err
	}
	d.backend = backend
	d.binary = bin
	return d, nil
}

// Enabled reports whether local reverse-proxy WAF hot-reload is active.
func (d *LocalWAFDriver) Enabled() bool {
	return d != nil && d.cfg.Enabled
}

// CanRemove reports whether rules can be removed, which does not take Enabled.
func (d *LocalWAFDriver) CanRemove() bool {
	return d != nil && d.binary != ""
}

// HasDecoy reports whether the proxy can send a client to the decoy site.
func (d *LocalWAFDriver) HasDecoy() bool { return d.Enabled() && d.cfg.Decoy != "" }

// Backend returns the resolved local WAF engine ("local_nginx" or "local_caddy").
func (d *LocalWAFDriver) Backend() string {
	if d == nil {
		return ""
	}
	return d.backend
}

// Inspect returns all KYUU-managed rules currently stored in SnippetDir.
func (d *LocalWAFDriver) Inspect(ctx context.Context) ([]WAFLiveRule, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !d.CanRemove() {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	metas, err := d.readAllMetaLocked()
	if err != nil {
		return nil, err
	}
	out := make([]WAFLiveRule, 0, len(metas))
	for _, m := range metas {
		if _, err := os.Stat(d.snippetPath(m.RuleID)); errors.Is(err, os.ErrNotExist) {
			continue // removed; the proxy still has to confirm it
		}
		exp := m.ExpiresAt.UTC()
		out = append(out, WAFLiveRule{
			RuleID:      m.RuleID,
			TargetID:    m.TargetID,
			Phase:       WAFPhaseCustom,
			Backend:     m.Backend,
			Action:      m.Action,
			Expression:  m.Expression,
			Description: m.Description,
			Enabled:     true,
			KYUUManaged: true,
			RequestID:   m.RequestID,
			ExpiresAt:   &exp,
			RateLimit:   m.RateLimit,
		})
	}
	return out, nil
}

// UpsertRule validates, renders, syntax-tests, and gracefully reloads a local Nginx/Caddy WAF rule snippet.
// On any syntax check or reload error, the previous snippet state is automatically restored.
func (d *LocalWAFDriver) UpsertRule(ctx context.Context, spec WAFRuleSpec, guard WAFRuleGuard, actor string) (WAFAppliedRule, error) {
	if err := ctx.Err(); err != nil {
		return WAFAppliedRule{}, err
	}
	if !d.Enabled() {
		return WAFAppliedRule{}, ErrLocalWAFDisabled
	}

	spec.Backend = d.backend
	norm, _, err := ValidateWAFRuleSpec(spec, guard)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	expr, err := CompileCloudflareExpression(norm)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	if norm.Decoy = d.cfg.Decoy; norm.Action == WAFActionDecoy && norm.Decoy == "" {
		return WAFAppliedRule{}, fmt.Errorf("%w: enforcement.local_waf.decoy is not set", ErrInvalidWAFRuleSpec)
	}

	now := d.clock().UTC()
	expiresAt := now.Add(norm.TTL)
	cleanActor := core.SanitizeUntrustedText(firstCFString(actor, norm.Actor, AutoDefenseApproverID), 80)

	ruleID := norm.RuleID
	if ruleID == "" {
		seed := fmt.Sprintf("%s:%s:%s:%s", d.backend, norm.TargetID, expr, now.Format(time.RFC3339Nano))
		ruleID = "lwaf_" + core.ComputeFingerprint("local.waf.rule", d.backend, seed)[:12]
	}
	if norm.Predicate.Crowd != nil && !isLocalCrowdRule(ruleID) {
		ruleID = LocalCrowdRuleID(ruleID)
	}
	reqID := "wafreq_" + core.ComputeFingerprint("local.waf.req", ruleID, now.Format(time.RFC3339Nano))[:16]

	var snippet string
	if d.backend == WAFBackendLocalCaddy {
		address := "remote_ip"
		if config, err := d.run(ctx, "adapt"); err == nil && strings.Contains(config, `"trusted_proxies":{`) {
			address = "client_ip"
		}
		snippet = compileCaddyWAFRule(ruleID, norm, expiresAt, address)
	} else {
		snippet = CompileNginxWAFRule(ruleID, norm, expiresAt)
	}

	if norm.DryRun {
		if _, err := d.ledger.Append("local_waf.dry_run", cleanActor, firstCFString(norm.TargetID, d.backend), map[string]string{
			"request_id": reqID,
			"rule_id":    ruleID,
			"backend":    d.backend,
			"action":     string(norm.Action),
			"expression": expr,
			"expires_at": expiresAt.Format(time.RFC3339),
			"reason":     norm.Reason,
		}); err != nil {
			return WAFAppliedRule{}, err
		}
		return WAFAppliedRule{
			RequestID:  reqID,
			RuleID:     ruleID,
			SourceIP:   firstSliceElem(norm.Predicate.SourceCIDRs),
			Action:     norm.Action,
			Expression: expr,
			ApproverID: cleanActor,
			AppliedAt:  now,
			ExpiresAt:  expiresAt,
			Phase:      norm.EffectiveCloudflarePhase(),
			Backend:    d.backend,
		}, nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return WAFAppliedRule{}, err
	}

	if norm.Predicate.Crowd != nil {
		if err := d.CheckCrowdRule(ctx); err != nil {
			return WAFAppliedRule{}, err
		}
	}

	if err := os.MkdirAll(d.cfg.SnippetDir, 0o755); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: create local WAF snippet dir: %w", err)
	}
	d.openDir()

	snippetPath := d.snippetPath(ruleID)
	metaPath := d.metaPath(ruleID)

	prevSnippetBytes, prevSnippetExists, err := readOptionalFile(snippetPath)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	prevMetaBytes, prevMetaExists, err := readOptionalFile(metaPath)
	if err != nil {
		return WAFAppliedRule{}, err
	}
	var prevMeta localWAFMeta
	if prevMetaExists {
		_ = json.Unmarshal(prevMetaBytes, &prevMeta)
	}

	op := "create"
	ledgerAction := "local_waf.apply"
	if prevSnippetExists {
		op = "update"
		ledgerAction = "local_waf.update"
	}

	// Write Audit Ledger entry BEFORE mutating filesystem or reloading proxy.
	if _, err := d.ledger.Append(ledgerAction, cleanActor, firstCFString(norm.TargetID, d.backend), map[string]string{
		"request_id":   reqID,
		"rule_id":      ruleID,
		"backend":      d.backend,
		"op":           op,
		"action":       string(norm.Action),
		"expression":   expr,
		"snippet_path": snippetPath,
		"expires_at":   expiresAt.Format(time.RFC3339),
		"anomaly_id":   norm.AnomalyID,
		"reason":       norm.Reason,
	}); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: append local WAF ledger entry: %w", err)
	}

	meta := localWAFMeta{
		RuleID:      ruleID,
		RequestID:   reqID,
		Backend:     d.backend,
		Action:      norm.Action,
		Expression:  expr,
		Description: firstCFString(norm.Reason, norm.Name, "KYUU auto-defense local WAF rule"),
		Reason:      norm.Reason,
		Actor:       cleanActor,
		TargetID:    norm.TargetID,
		AppliedAt:   now,
		ExpiresAt:   expiresAt,
		WasUpdated:  prevSnippetExists,
		RateLimit:   norm.RateLimit,
	}
	if prevSnippetExists {
		meta.PreviousSnippet = string(prevSnippetBytes)
		meta.PreviousExpression = prevMeta.Expression
		meta.PreviousAction = prevMeta.Action
		meta.PreviousDescription = prevMeta.Description
		meta.PreviousExpiresAt = prevMeta.ExpiresAt
	}

	restoreFiles := func() {
		if prevSnippetExists {
			_ = d.writeSnippet(snippetPath, prevSnippetBytes)
		} else {
			_ = os.Remove(snippetPath)
		}
		if prevMetaExists {
			_ = atomicWriteLocalWAFFile(metaPath, prevMetaBytes, 0o600, -1, -1)
		} else {
			_ = os.Remove(metaPath)
		}
	}

	// The description comes first. Without one, nothing would end the rule.
	if err := d.writeMeta(meta); err != nil {
		restoreFiles()
		return WAFAppliedRule{}, err
	}
	if err := d.writeSnippet(snippetPath, []byte(snippet)); err != nil {
		restoreFiles()
		return WAFAppliedRule{}, err
	}

	// Gate 1: Syntax test before reload.
	if err := d.testConfig(ctx, ruleID); err != nil {
		restoreFiles()
		_, _ = d.ledger.Append("local_waf.rollback_on_error", cleanActor, ruleID, map[string]string{
			"stage":   "syntax_test",
			"backend": d.backend,
			"error":   core.SanitizeUntrustedText(err.Error(), 200),
		})
		if errors.Is(err, ErrLocalWAFNotRead) {
			return WAFAppliedRule{}, err
		}
		return WAFAppliedRule{}, fmt.Errorf("%w: %w", ErrLocalWAFValidationFailed, err)
	}

	// Gate 2: Zero-downtime graceful reload.
	if err := d.reloadProxy(ctx); err != nil {
		restoreFiles()
		if d.reloadProxy(context.Background()) != nil {
			// The proxy can hold the new rule in spite of the error.
			left := prevMeta
			if !prevMetaExists {
				left = meta
			}
			left.RuleID, left.ReloadPending = ruleID, true
			_ = d.writeMeta(left)
		}
		_, _ = d.ledger.Append("local_waf.rollback_on_error", cleanActor, ruleID, map[string]string{
			"stage":   "reload",
			"backend": d.backend,
			"error":   core.SanitizeUntrustedText(err.Error(), 200),
		})
		return WAFAppliedRule{}, fmt.Errorf("%w: %w", ErrLocalWAFReloadFailed, err)
	}

	return WAFAppliedRule{
		RequestID:           reqID,
		RuleID:              ruleID,
		SourceIP:            firstSliceElem(norm.Predicate.SourceCIDRs),
		Action:              norm.Action,
		Expression:          expr,
		ApproverID:          cleanActor,
		AppliedAt:           now,
		ExpiresAt:           expiresAt,
		Phase:               norm.EffectiveCloudflarePhase(),
		Backend:             d.backend,
		Description:         meta.Description,
		WasUpdated:          meta.WasUpdated,
		PreviousExpression:  meta.PreviousExpression,
		PreviousAction:      meta.PreviousAction,
		PreviousDescription: meta.PreviousDescription,
	}, nil
}

// RollbackRule removes the rule, or puts back the version that an update replaced, and reloads the proxy.
func (d *LocalWAFDriver) RollbackRule(ctx context.Context, ruleID, actor string) (restoredPrev bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !d.CanRemove() {
		return false, ErrLocalWAFDisabled
	}
	cleanID := strings.TrimSpace(ruleID)
	if !safeRuleIDRe.MatchString(cleanID) {
		return false, fmt.Errorf("%w: invalid rule_id %q", ErrInvalidWAFRuleSpec, ruleID)
	}
	cleanActor := core.SanitizeUntrustedText(firstCFString(actor, "operator"), 80)

	d.mu.Lock()
	defer d.mu.Unlock()

	_, snippetExists, err := readOptionalFile(d.snippetPath(cleanID))
	if err != nil {
		return false, err
	}
	rawMeta, metaExists, err := readOptionalFile(d.metaPath(cleanID))
	if err != nil {
		return false, err
	}
	if !snippetExists && !metaExists {
		return false, nil
	}
	var meta localWAFMeta
	_ = json.Unmarshal(rawMeta, &meta)
	meta.RuleID = cleanID

	now := d.clock().UTC()
	if _, err := d.takeAway(ctx, []localWAFMeta{meta}, now); err != nil {
		return false, err
	}
	restoredPrev = meta.restores(now)
	return restoredPrev, recordRemoval(d.ledger, "local_waf.rollback", cleanActor, cleanID, map[string]string{
		"rule_id":           cleanID,
		"backend":           d.backend,
		"restored_previous": fmt.Sprintf("%t", restoredPrev),
	})
}

// RevokeExpired ends all rules that are over with one syntax test and one reload. It also repeats a reload that the
// proxy has not confirmed.
func (d *LocalWAFDriver) RevokeExpired(ctx context.Context, now time.Time) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !d.CanRemove() {
		return nil, nil
	}
	if now.IsZero() {
		now = d.clock().UTC()
	} else {
		now = now.UTC()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	metas, err := d.readAllMetaLocked()
	if err != nil {
		return nil, err
	}
	var due, unconfirmed []localWAFMeta
	for _, m := range metas {
		switch {
		case m.over(now):
			due = append(due, m)
		case m.ReloadPending:
			unconfirmed = append(unconfirmed, m)
		default:
			d.reopen(d.snippetPath(m.RuleID))
		}
	}
	if len(due) == 0 && len(unconfirmed) == 0 {
		return nil, nil
	}

	gone, err := d.takeAway(ctx, due, now)
	if errors.Is(err, ErrLocalWAFRemovalPending) {
		return nil, err
	}
	errs := []error{err}
	for _, m := range unconfirmed {
		m.ReloadPending = false
		if _, err := os.Stat(d.snippetPath(m.RuleID)); err == nil {
			errs = append(errs, d.writeMeta(m))
		} else {
			_ = os.Remove(d.metaPath(m.RuleID))
		}
	}
	var expiredIDs []string
	for _, m := range gone {
		expiredIDs = append(expiredIDs, m.RuleID)
		errs = append(errs, recordRemoval(d.ledger, "local_waf.expire_revoke", "system", m.RuleID, map[string]string{
			"rule_id":           m.RuleID,
			"backend":           d.backend,
			"expired_at":        m.ExpiresAt.UTC().Format(time.RFC3339),
			"restored_previous": fmt.Sprintf("%t", m.restores(now)),
		}))
	}
	return expiredIDs, errors.Join(errs...)
}

// takeAway removes the rules, or puts back the versions that updates replaced, reloads the proxy and returns the rules
// that are gone. A removed file does not come back when the reload fails, because the proxy can need that to start. The
// description of the rule then stays, and the reload is repeated.
func (d *LocalWAFDriver) takeAway(ctx context.Context, rules []localWAFMeta, now time.Time) ([]localWAFMeta, error) {
	var gone []localWAFMeta
	var errs []error
	updated := make(map[string][]byte)
	for _, m := range rules {
		path := d.snippetPath(m.RuleID)
		if m.restores(now) {
			current, _, err := readOptionalFile(path)
			if err == nil {
				err = d.writeSnippet(path, []byte(m.PreviousSnippet))
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			updated[path] = current
		} else {
			if !m.ReloadPending {
				m.ReloadPending = true
				_ = d.writeMeta(m)
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
				continue
			}
		}
		gone = append(gone, m)
	}

	err := d.testConfig(ctx, "")
	if err == nil {
		err = d.reloadProxy(ctx)
	}
	if err != nil {
		for path, current := range updated {
			_ = d.writeSnippet(path, current)
		}
		return nil, errors.Join(append(errs, fmt.Errorf("%w: %w", ErrLocalWAFRemovalPending, err))...)
	}
	for _, m := range gone {
		if m.restores(now) {
			errs = append(errs, d.writeMeta(m.previous()))
		} else {
			_ = os.Remove(d.metaPath(m.RuleID))
		}
	}
	return gone, errors.Join(errs...)
}

func (d *LocalWAFDriver) snippetPath(ruleID string) string {
	ext := ".conf"
	if d.backend == WAFBackendLocalCaddy {
		ext = ".caddy"
	} else if isLocalCrowdRule(ruleID) {
		ext = ".limit"
	}
	return filepath.Join(d.cfg.SnippetDir, "kyuu-waf-"+sanitizeCleanLabel(ruleID, "rule")+ext)
}

func (d *LocalWAFDriver) metaPath(ruleID string) string {
	return filepath.Join(d.cfg.SnippetDir, "kyuu-waf-"+sanitizeCleanLabel(ruleID, "rule")+".meta.json")
}

func (d *LocalWAFDriver) readAllMetaLocked() ([]localWAFMeta, error) {
	entries, err := os.ReadDir(d.cfg.SnippetDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []localWAFMeta
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".meta.json") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(d.cfg.SnippetDir, entry.Name()))
		if rerr != nil {
			continue
		}
		var m localWAFMeta
		if err := json.Unmarshal(raw, &m); err == nil && m.RuleID != "" {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppliedAt.Before(out[j].AppliedAt) })
	return out, nil
}

// testConfig has the proxy check its configuration. A rule that was just written has to be part of it.
func (d *LocalWAFDriver) testConfig(ctx context.Context, writtenID string) error {
	var config string
	var err error
	include := "include " + d.cfg.SnippetDir + "/*.conf; in the server block"
	if d.backend == WAFBackendLocalCaddy {
		include = "import " + d.cfg.SnippetDir + "/*.caddy in the site"
		if _, err = d.run(ctx, "validate"); err == nil && writtenID != "" {
			config, err = d.run(ctx, "adapt")
		}
	} else {
		if isLocalCrowdRule(writtenID) {
			include = d.limitInclude()
		}
		config, err = d.run(ctx, "-T") // checks like -t, and prints the configuration
	}
	printed := strings.Contains(config, "{") // a stand-in for the proxy prints none
	if err != nil || writtenID == "" || !printed ||
		strings.Contains(config, localWAFName(writtenID)) || strings.Contains(config, sanitizeCleanLabel(writtenID, "rule")) {
		return err
	}
	return fmt.Errorf("%w; put %s", ErrLocalWAFNotRead, include)
}

func (d *LocalWAFDriver) reloadProxy(ctx context.Context) error {
	args := []string{"-s", "reload"}
	if d.backend == WAFBackendLocalCaddy {
		args = []string{"reload"}
	}
	_, err := d.run(ctx, args...)
	return err
}

// run starts the proxy's program. The end of ctx does not stop it, because a reload that is cut off can leave the proxy
// with a rule that the directory does not show. A deadline counts.
func (d *LocalWAFDriver) run(ctx context.Context, args ...string) (string, error) {
	switch {
	case d.cfg.ConfigPath == "", args[0] == "version":
	case d.backend == WAFBackendLocalCaddy:
		args = append(args, "--config", d.cfg.ConfigPath)
	default:
		args = append([]string{"-c", d.cfg.ConfigPath}, args...)
	}
	limit := localWAFTimeout
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(end))
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	out, err := d.runner.Run(ctx, d.binary, args...)
	if err != nil {
		return "", fmt.Errorf("%w (%s)", err, proxyErrors(string(out)))
	}
	return string(out), nil
}

// proxyErrors returns the output of a failed run without the log that Caddy writes there as well.
func proxyErrors(out string) string {
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var entry struct{ Level, Msg string }
		if json.Unmarshal([]byte(line), &entry) == nil {
			if entry.Level != "error" {
				continue
			}
			line = entry.Msg
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func (d *LocalWAFDriver) mainConfig() string {
	switch {
	case d.cfg.ConfigPath != "":
		return d.cfg.ConfigPath
	case d.backend == WAFBackendLocalCaddy:
		return "/etc/caddy/Caddyfile"
	default:
		return "/etc/nginx/nginx.conf"
	}
}

// access returns the mode and the owner that a rule file needs: those of the main configuration. The proxy can run as an
// account of its own, and it does not start with a file that it cannot read.
func (d *LocalWAFDriver) access() (mode os.FileMode, uid, gid int) {
	info, err := os.Stat(d.mainConfig())
	if err != nil {
		return 0o644, -1, -1
	}
	uid, gid = credfile.OwnerOf(info)
	return info.Mode().Perm() &^ 0o111, uid, gid
}

func (d *LocalWAFDriver) writeSnippet(path string, content []byte) error {
	mode, uid, gid := d.access()
	return atomicWriteLocalWAFFile(path, content, mode, uid, gid)
}

func (d *LocalWAFDriver) writeMeta(m localWAFMeta) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteLocalWAFFile(d.metaPath(m.RuleID), append(raw, '\n'), 0o600, -1, -1)
}

// openDir lets the proxy into a directory that only KYUU can read, as earlier versions made it.
func (d *LocalWAFDriver) openDir() {
	info, err := os.Stat(d.cfg.SnippetDir)
	if err != nil || info.Mode().Perm()&0o005 == 0o005 {
		return
	}
	if uid, gid := credfile.OwnerOf(info); uid == os.Geteuid() && gid == os.Getegid() {
		_ = os.Chmod(d.cfg.SnippetDir, 0o755)
	}
}

// reopen gives a rule file of an earlier version, which has mode 0640, to the readers of the main configuration.
func (d *LocalWAFDriver) reopen(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != 0o640 {
		return
	}
	mode, uid, gid := d.access()
	if u, g := credfile.OwnerOf(info); mode == 0o640 && u == uid && g == gid {
		return
	}
	d.openDir()
	if raw, ok, _ := readOptionalFile(path); ok {
		_ = d.writeSnippet(path, raw)
	}
}

func resolveLocalWAFEngine(engineRaw, binaryPath string) (string, string, error) {
	normEng, err := NormalizeWAFBackend(engineRaw)
	if err != nil {
		return "", "", err
	}
	if normEng == WAFBackendCloudflare {
		return "", "", fmt.Errorf("%w: cloudflare is not a local WAF engine", ErrInvalidWAFRuleSpec)
	}
	if bp := strings.TrimSpace(binaryPath); bp != "" {
		cleanBin := filepath.Clean(bp)
		inferred, ok := allowedLocalWAFBinaries[cleanBin]
		if !ok {
			return "", "", fmt.Errorf("%w: binary %q is not in allowlist", ErrInvalidWAFRuleSpec, bp)
		}
		if normEng != WAFBackendAuto && normEng != inferred {
			return "", "", fmt.Errorf("%w: binary %q does not match engine %q", ErrInvalidWAFRuleSpec, bp, normEng)
		}
		return inferred, cleanBin, nil
	}

	candidates := []struct {
		backend string
		path    string
	}{
		{WAFBackendLocalNginx, "/usr/sbin/nginx"},
		{WAFBackendLocalNginx, "/usr/bin/nginx"},
		{WAFBackendLocalNginx, "/usr/local/sbin/nginx"},
		{WAFBackendLocalCaddy, "/usr/bin/caddy"},
		{WAFBackendLocalCaddy, "/usr/sbin/caddy"},
		{WAFBackendLocalCaddy, "/usr/local/bin/caddy"},
	}
	for _, c := range candidates {
		if normEng != WAFBackendAuto && c.backend != normEng {
			continue
		}
		if info, statErr := os.Stat(c.path); statErr == nil && !info.IsDir() {
			return c.backend, c.path, nil
		}
	}
	// Default canonical path if binary is injected via a test runner or not yet installed on control plane.
	if normEng == WAFBackendLocalCaddy {
		return WAFBackendLocalCaddy, "/usr/bin/caddy", nil
	}
	return WAFBackendLocalNginx, "/usr/sbin/nginx", nil
}

func readOptionalFile(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

// atomicWriteLocalWAFFile writes a file with the mode and the owner given. Where KYUU may not give files away, everyone can
// read it instead.
func atomicWriteLocalWAFFile(path string, content []byte, perm os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kyuu-waf-tmp-*")
	if err != nil {
		return fmt.Errorf("cloudflare: create temp snippet in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if uid >= 0 && tmp.Chown(uid, gid) != nil {
		perm |= 0o044
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
