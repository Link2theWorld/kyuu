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
)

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
	return cmd.CombinedOutput()
}

// LocalWAFConfig configures the atomic local Nginx/Caddy WAF drop-in driver.
type LocalWAFConfig struct {
	Enabled    bool
	Engine     string // "local_nginx" ("nginx"), "local_caddy" ("caddy"), or "auto"
	SnippetDir string // Dedicated drop-in directory (e.g. /etc/nginx/kyuu-waf.d)
	ConfigPath string // Optional main config file passed to nginx -t -c / caddy validate --config
	BinaryPath string // Optional allowlisted absolute binary path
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

	now := d.clock().UTC()
	expiresAt := now.Add(norm.TTL)
	cleanActor := core.SanitizeUntrustedText(firstCFString(actor, norm.Actor, AutoDefenseApproverID), 80)

	ruleID := norm.RuleID
	if ruleID == "" {
		seed := fmt.Sprintf("%s:%s:%s:%s", d.backend, norm.TargetID, expr, now.Format(time.RFC3339Nano))
		ruleID = "lwaf_" + core.ComputeFingerprint("local.waf.rule", d.backend, seed)[:12]
	}
	reqID := "wafreq_" + core.ComputeFingerprint("local.waf.req", ruleID, now.Format(time.RFC3339Nano))[:16]

	var snippet string
	if d.backend == WAFBackendLocalCaddy {
		snippet = CompileCaddyWAFRule(ruleID, norm, expiresAt)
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

	if err := os.MkdirAll(d.cfg.SnippetDir, 0o750); err != nil {
		return WAFAppliedRule{}, fmt.Errorf("cloudflare: create local WAF snippet dir: %w", err)
	}

	snippetPath := d.snippetPath(ruleID)
	metaPath := d.metaPath(ruleID)

	prevSnippetBytes, prevSnippetExists := readOptionalFile(snippetPath)
	prevMetaBytes, prevMetaExists := readOptionalFile(metaPath)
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
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return WAFAppliedRule{}, err
	}

	restoreFiles := func() {
		if prevSnippetExists {
			_ = atomicWriteLocalWAFFile(snippetPath, prevSnippetBytes, 0o640)
		} else {
			_ = os.Remove(snippetPath)
		}
		if prevMetaExists {
			_ = atomicWriteLocalWAFFile(metaPath, prevMetaBytes, 0o600)
		} else {
			_ = os.Remove(metaPath)
		}
	}

	if err := atomicWriteLocalWAFFile(snippetPath, []byte(snippet), 0o640); err != nil {
		restoreFiles()
		return WAFAppliedRule{}, err
	}
	if err := atomicWriteLocalWAFFile(metaPath, append(metaJSON, '\n'), 0o600); err != nil {
		restoreFiles()
		return WAFAppliedRule{}, err
	}

	// Gate 1: Syntax test before reload.
	if out, err := d.testConfig(ctx); err != nil {
		restoreFiles()
		_, _ = d.ledger.Append("local_waf.rollback_on_error", cleanActor, ruleID, map[string]string{
			"stage":   "syntax_test",
			"backend": d.backend,
			"error":   core.SanitizeUntrustedText(err.Error()+" "+string(out), 200),
		})
		return WAFAppliedRule{}, fmt.Errorf("%w: %v (%s)", ErrLocalWAFValidationFailed, err, strings.TrimSpace(string(out)))
	}

	// Gate 2: Zero-downtime graceful reload.
	if out, err := d.reloadProxy(ctx); err != nil {
		restoreFiles()
		_, _ = d.reloadProxy(ctx)
		_, _ = d.ledger.Append("local_waf.rollback_on_error", cleanActor, ruleID, map[string]string{
			"stage":   "reload",
			"backend": d.backend,
			"error":   core.SanitizeUntrustedText(err.Error()+" "+string(out), 200),
		})
		return WAFAppliedRule{}, fmt.Errorf("%w: %v (%s)", ErrLocalWAFReloadFailed, err, strings.TrimSpace(string(out)))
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

// RollbackRule restores the previous snippet (if rule was updated) or removes the snippet, tests config, and reloads.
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

	snippetPath := d.snippetPath(cleanID)
	metaPath := d.metaPath(cleanID)

	curSnippet, curSnippetExists := readOptionalFile(snippetPath)
	curMetaBytes, curMetaExists := readOptionalFile(metaPath)
	if !curSnippetExists && !curMetaExists {
		return false, nil
	}

	var meta localWAFMeta
	if curMetaExists {
		_ = json.Unmarshal(curMetaBytes, &meta)
	}

	if _, err := d.ledger.Append("local_waf.rollback", cleanActor, cleanID, map[string]string{
		"rule_id":           cleanID,
		"backend":           d.backend,
		"restored_previous": fmt.Sprintf("%t", meta.WasUpdated && meta.PreviousSnippet != ""),
	}); err != nil {
		return false, err
	}

	restoreCur := func() {
		if curSnippetExists {
			_ = atomicWriteLocalWAFFile(snippetPath, curSnippet, 0o640)
		}
		if curMetaExists {
			_ = atomicWriteLocalWAFFile(metaPath, curMetaBytes, 0o600)
		}
	}

	if meta.WasUpdated && meta.PreviousSnippet != "" {
		restoredPrev = true
		if err := atomicWriteLocalWAFFile(snippetPath, []byte(meta.PreviousSnippet), 0o640); err != nil {
			restoreCur()
			return false, err
		}
		meta.WasUpdated = false
		meta.Expression = meta.PreviousExpression
		meta.Action = meta.PreviousAction
		meta.Description = meta.PreviousDescription
		meta.ExpiresAt = meta.PreviousExpiresAt
		meta.PreviousSnippet = ""
		meta.PreviousExpiresAt = time.Time{}
		if raw, merr := json.MarshalIndent(meta, "", "  "); merr == nil {
			_ = atomicWriteLocalWAFFile(metaPath, append(raw, '\n'), 0o600)
		}
	} else {
		_ = os.Remove(snippetPath)
		_ = os.Remove(metaPath)
	}

	if out, err := d.testConfig(ctx); err != nil {
		restoreCur()
		return false, fmt.Errorf("%w: %v (%s)", ErrLocalWAFValidationFailed, err, strings.TrimSpace(string(out)))
	}
	if out, err := d.reloadProxy(ctx); err != nil {
		restoreCur()
		_, _ = d.reloadProxy(ctx)
		return false, fmt.Errorf("%w: %v (%s)", ErrLocalWAFReloadFailed, err, strings.TrimSpace(string(out)))
	}
	return restoredPrev, nil
}

// RevokeExpired deletes all expired local WAF snippets and executes a single atomic syntax test + graceful reload.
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
	var due []localWAFMeta
	for _, m := range metas {
		if !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt) {
			due = append(due, m)
		}
	}
	if len(due) == 0 {
		return nil, nil
	}

	type backup struct {
		path   string
		data   []byte
		exists bool
		perm   os.FileMode
	}
	var backups []backup
	var expiredIDs []string

	restoreAll := func() {
		for _, bk := range backups {
			if bk.exists {
				_ = atomicWriteLocalWAFFile(bk.path, bk.data, bk.perm)
			} else {
				_ = os.Remove(bk.path)
			}
		}
	}

	for _, m := range due {
		restoredPrev := m.WasUpdated && m.PreviousSnippet != ""
		if _, err := d.ledger.Append("local_waf.expire_revoke", "system", m.RuleID, map[string]string{
			"rule_id":           m.RuleID,
			"backend":           d.backend,
			"expired_at":        m.ExpiresAt.UTC().Format(time.RFC3339),
			"restored_previous": fmt.Sprintf("%t", restoredPrev),
		}); err != nil {
			restoreAll()
			return nil, err
		}
		sp := d.snippetPath(m.RuleID)
		mp := d.metaPath(m.RuleID)
		sb, sok := readOptionalFile(sp)
		backups = append(backups, backup{path: sp, data: sb, exists: sok, perm: 0o640})
		mb, mok := readOptionalFile(mp)
		backups = append(backups, backup{path: mp, data: mb, exists: mok, perm: 0o600})

		if restoredPrev {
			if err := atomicWriteLocalWAFFile(sp, []byte(m.PreviousSnippet), 0o640); err != nil {
				restoreAll()
				return nil, err
			}
			m.WasUpdated = false
			m.Expression = m.PreviousExpression
			m.Action = m.PreviousAction
			m.Description = m.PreviousDescription
			m.ExpiresAt = m.PreviousExpiresAt
			m.PreviousSnippet = ""
			m.PreviousExpiresAt = time.Time{}
			if raw, merr := json.MarshalIndent(m, "", "  "); merr == nil {
				if err := atomicWriteLocalWAFFile(mp, append(raw, '\n'), 0o600); err != nil {
					restoreAll()
					return nil, err
				}
			}
		} else {
			_ = os.Remove(sp)
			_ = os.Remove(mp)
		}
		expiredIDs = append(expiredIDs, m.RuleID)
	}

	if out, err := d.testConfig(ctx); err != nil {
		restoreAll()
		return nil, fmt.Errorf("%w: %v (%s)", ErrLocalWAFValidationFailed, err, strings.TrimSpace(string(out)))
	}
	if out, err := d.reloadProxy(ctx); err != nil {
		restoreAll()
		_, _ = d.reloadProxy(ctx)
		return nil, fmt.Errorf("%w: %v (%s)", ErrLocalWAFReloadFailed, err, strings.TrimSpace(string(out)))
	}
	return expiredIDs, nil
}

func (d *LocalWAFDriver) snippetPath(ruleID string) string {
	ext := ".conf"
	if d.backend == WAFBackendLocalCaddy {
		ext = ".caddy"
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

func (d *LocalWAFDriver) testConfig(ctx context.Context) ([]byte, error) {
	if d.backend == WAFBackendLocalCaddy {
		args := []string{"validate"}
		if d.cfg.ConfigPath != "" {
			args = append(args, "--config", d.cfg.ConfigPath)
		}
		return d.runner.Run(ctx, d.binary, args...)
	}
	args := []string{"-t"}
	if d.cfg.ConfigPath != "" {
		args = append(args, "-c", d.cfg.ConfigPath)
	}
	return d.runner.Run(ctx, d.binary, args...)
}

func (d *LocalWAFDriver) reloadProxy(ctx context.Context) ([]byte, error) {
	if d.backend == WAFBackendLocalCaddy {
		args := []string{"reload"}
		if d.cfg.ConfigPath != "" {
			args = append(args, "--config", d.cfg.ConfigPath)
		}
		return d.runner.Run(ctx, d.binary, args...)
	}
	args := []string{"-s", "reload"}
	if d.cfg.ConfigPath != "" {
		args = append([]string{"-c", d.cfg.ConfigPath}, args...)
	}
	return d.runner.Run(ctx, d.binary, args...)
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

func readOptionalFile(path string) ([]byte, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	return b, true
}

func atomicWriteLocalWAFFile(path string, content []byte, perm os.FileMode) error {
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
