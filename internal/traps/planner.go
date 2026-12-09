package traps

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// CallbackMode enumerates the 3 canary callback endpoint modes from PRD Section 5.2.
type CallbackMode string

const (
	// CallbackModeCloudflareWorker deploys a passive relay Worker in the user's Cloudflare account (recommended, PRD 5.2a).
	CallbackModeCloudflareWorker CallbackMode = "cloudflare_worker"
	// CallbackModeThinkstCanarytokens connects to a self-hosted Thinkst Canarytokens instance (required for DNS canaries, PRD 5.2b).
	CallbackModeThinkstCanarytokens CallbackMode = "thinkst_canarytokens"
	// CallbackModeDirectServe receives canary callbacks directly on a publicly reachable `kyuu serve` endpoint (PRD 5.2c).
	CallbackModeDirectServe CallbackMode = "direct_serve"
)

// Valid reports whether m is one of the 3 supported callback endpoint modes.
func (m CallbackMode) Valid() bool {
	switch m {
	case CallbackModeCloudflareWorker, CallbackModeThinkstCanarytokens, CallbackModeDirectServe:
		return true
	default:
		return false
	}
}

// CallbackEndpointConfig configures one of the 3 callback endpoint modes during `kyuu init` or `kyuu trap plan`.
// Note: No Cloudflare API token field is persisted; wrangler authentication uses an ephemeral interactive session
// or process environment variable in the operator's shell without writing the token to disk (PRD 5.2).
type CallbackEndpointConfig struct {
	Mode              CallbackMode `json:"mode" yaml:"mode"`
	PublicCallbackURL string       `json:"public_callback_url" yaml:"public_callback_url"`
	KyuuWebhookURL    string       `json:"kyuu_webhook_url,omitempty" yaml:"kyuu_webhook_url,omitempty"`
	WorkerConfigPath  string       `json:"worker_config_path,omitempty" yaml:"worker_config_path,omitempty"`
	WorkerName        string       `json:"worker_name,omitempty" yaml:"worker_name,omitempty"`
	RequiresDNS       bool         `json:"requires_dns,omitempty" yaml:"requires_dns,omitempty"`
}

// CallbackEndpointPlan describes the validated callback URL, defanged display URL, factual tradeoffs,
// and optional one-time operator commands (never containing or persisting Cloudflare API tokens).
type CallbackEndpointPlan struct {
	Mode                CallbackMode `json:"mode" yaml:"mode"`
	CallbackURL         string       `json:"callback_url" yaml:"callback_url"`
	DefangedCallbackURL string       `json:"defanged_callback_url" yaml:"defanged_callback_url"`
	SupportsDNS         bool         `json:"supports_dns" yaml:"supports_dns"`
	Tradeoffs           string       `json:"tradeoffs" yaml:"tradeoffs"`
	DeployCommands      []string     `json:"deploy_commands,omitempty" yaml:"deploy_commands,omitempty"`
}

// CallbackModeOptions returns factual PRD 11.9 cost/capability summaries for the 3 callback endpoint modes.
func CallbackModeOptions() []CallbackEndpointPlan {
	return []CallbackEndpointPlan{
		{
			Mode:        CallbackModeCloudflareWorker,
			SupportsDNS: false,
			Tradeoffs:   "Cloudflare Worker · free tier · public HTTPS · one-time token not stored",
		},
		{
			Mode:        CallbackModeThinkstCanarytokens,
			SupportsDNS: true,
			Tradeoffs:   "Thinkst Canarytokens · self-hosted · authoritative DNS · supports DNS and AWS tokens",
		},
		{
			Mode:        CallbackModeDirectServe,
			SupportsDNS: false,
			Tradeoffs:   "Direct kyuu serve · zero external relay · requires public HTTPS host",
		},
	}
}

// BuildCallbackEndpoint validates callback mode selection and produces a zero-stored-token setup plan.
func BuildCallbackEndpoint(cfg CallbackEndpointConfig) (CallbackEndpointPlan, error) {
	if !cfg.Mode.Valid() {
		return CallbackEndpointPlan{}, fmt.Errorf("traps: unsupported callback mode %q", cfg.Mode)
	}
	if cfg.RequiresDNS && cfg.Mode != CallbackModeThinkstCanarytokens {
		return CallbackEndpointPlan{}, errors.New("traps: DNS canaries require thinkst_canarytokens mode with authoritative DNS (PRD 5.2)")
	}

	callbackURL, err := validateCallbackBaseURL(cfg.PublicCallbackURL)
	if err != nil {
		return CallbackEndpointPlan{}, err
	}
	if rejectEmbeddedCloudflareToken(callbackURL) || rejectEmbeddedCloudflareToken(cfg.KyuuWebhookURL) {
		return CallbackEndpointPlan{}, errors.New("traps: Cloudflare API token must never be embedded in URLs or persisted config")
	}

	plan := CallbackEndpointPlan{
		Mode:                cfg.Mode,
		CallbackURL:         callbackURL,
		DefangedCallbackURL: core.DefangURL(callbackURL),
	}

	switch cfg.Mode {
	case CallbackModeCloudflareWorker:
		webhookURL := strings.TrimSpace(cfg.KyuuWebhookURL)
		if webhookURL == "" {
			return CallbackEndpointPlan{}, errors.New("traps: kyuu_webhook_url is required for cloudflare_worker forwarding")
		}
		if _, err := validateCallbackBaseURL(webhookURL); err != nil {
			return CallbackEndpointPlan{}, fmt.Errorf("traps: invalid kyuu_webhook_url: %w", err)
		}
		wranglerCfg := strings.TrimSpace(cfg.WorkerConfigPath)
		if wranglerCfg == "" {
			wranglerCfg = "workers/cloudflare-canary/wrangler.toml"
		}
		if strings.ContainsAny(wranglerCfg, "\x00\r\n`$;|&<>") {
			return CallbackEndpointPlan{}, errors.New("traps: invalid worker_config_path")
		}
		workerNameArgs := ""
		if name := strings.TrimSpace(cfg.WorkerName); name != "" {
			if !safeTokenIDRe.MatchString(name) {
				return CallbackEndpointPlan{}, fmt.Errorf("traps: invalid worker_name %q", name)
			}
			workerNameArgs = " --name " + shellQuote(name)
		}
		// Ephemeral CLOUDFLARE_API_TOKEN is read directly by wrangler from the operator's transient shell
		// session and is never written into wrangler.toml, KYUU config, SQLite, scripts, or ledger.
		plan.SupportsDNS = false
		plan.Tradeoffs = "Cloudflare Worker · free tier · public HTTPS · one-time token not stored"
		plan.DeployCommands = []string{
			fmt.Sprintf("npx wrangler secret put KYUU_WEBHOOK_HMAC_SECRET --config %s%s", shellQuote(wranglerCfg), workerNameArgs),
			fmt.Sprintf("npx wrangler deploy --config %s%s --var %s", shellQuote(wranglerCfg), workerNameArgs, shellQuote("KYUU_WEBHOOK_URL:"+webhookURL)),
		}

	case CallbackModeThinkstCanarytokens:
		plan.SupportsDNS = true
		plan.Tradeoffs = "Thinkst Canarytokens · self-hosted · authoritative DNS · supports DNS and AWS tokens"

	case CallbackModeDirectServe:
		plan.SupportsDNS = false
		plan.Tradeoffs = "Direct kyuu serve · zero external relay · requires public HTTPS host"
	}

	return plan, nil
}

func rejectEmbeddedCloudflareToken(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "cloudflare_api_token") || strings.Contains(lower, "cf_api_token")
}

// CandidatesToSpecs converts recommended TrapCandidates into deployable TrapSpecs bound to callbackURL.
func CandidatesToSpecs(candidates []core.TrapCandidate, callbackURL, hmacSecretRef string) []core.TrapSpec {
	specs := make([]core.TrapSpec, 0, len(candidates))
	for _, c := range candidates {
		specs = append(specs, core.TrapSpec{
			PluginID:      ResolvePluginID(c.PluginID),
			Tier:          c.Tier,
			TargetID:      c.TargetID,
			Host:          c.Host,
			Location:      c.Location,
			CallbackURL:   callbackURL,
			HMACSecretRef: hmacSecretRef,
		})
	}
	return specs
}

// PlanOptions configures a read-only `kyuu trap plan` deployment bundle generation run.
type PlanOptions struct {
	Registry      *core.Registry
	Store         *store.Store
	Ledger        *security.Ledger
	Actor         string
	Specs         []core.TrapSpec
	Candidates    []core.TrapCandidate
	CallbackURL   string
	HMACSecretRef string
	ExistingFiles map[string]string // optional target path -> pre-existing content for line-by-line unified diff
	OutputDir     string            // optional local directory to write bundle files for operator review
	Now           time.Time
}

// Planner orchestrates decoy issuance, passive shell script generation, unified diff previews,
// SQLite trap persistence, and tamper-evident Audit Ledger logging without holding target write credentials.
type Planner struct {
	registry *core.Registry
	store    *store.Store
	ledger   *security.Ledger
}

// NewPlanner constructs a Planner backed by reg, st, and ledger.
// If reg is nil, a fresh Registry populated with RegisterAll is used.
func NewPlanner(reg *core.Registry, st *store.Store, ledger *security.Ledger) (*Planner, error) {
	if reg == nil {
		reg = core.NewRegistry()
		if err := RegisterAll(reg); err != nil {
			return nil, err
		}
	}
	return &Planner{
		registry: reg,
		store:    st,
		ledger:   ledger,
	}, nil
}

// Plan issues the requested traps and produces a human-executed deployment bundle.
func (p *Planner) Plan(ctx context.Context, opts PlanOptions) (*core.TrapBundle, error) {
	opts.Registry = p.registry
	if opts.Store == nil {
		opts.Store = p.store
	}
	if opts.Ledger == nil {
		opts.Ledger = p.ledger
	}
	return PlanBundle(ctx, opts)
}

// PlanBundle issues selected traps, generates `sh -n`-valid passive deploy/rollback scripts and unified diff preview,
// defangs all URLs in display metadata, saves IssuedTraps in Store, and records a hash-chain entry in Ledger.
func PlanBundle(ctx context.Context, opts PlanOptions) (*core.TrapBundle, error) {
	reg := opts.Registry
	if reg == nil {
		reg = core.NewRegistry()
		if err := RegisterAll(reg); err != nil {
			return nil, err
		}
	}

	specs := opts.Specs
	if len(specs) == 0 && len(opts.Candidates) > 0 {
		specs = CandidatesToSpecs(opts.Candidates, opts.CallbackURL, opts.HMACSecretRef)
	}
	if len(specs) == 0 {
		return nil, errors.New("traps: at least one trap spec or candidate is required to plan bundle")
	}

	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}

	issuedTraps := make([]core.IssuedTrap, 0, len(specs))
	var bundleFiles []core.TrapBundleFile
	seenPaths := make(map[string]bool)

	for _, spec := range specs {
		if spec.CallbackURL == "" && opts.CallbackURL != "" {
			spec.CallbackURL = opts.CallbackURL
		}
		if spec.HMACSecretRef == "" && opts.HMACSecretRef != "" {
			spec.HMACSecretRef = opts.HMACSecretRef
		}
		if rejectEmbeddedCloudflareToken(spec.CallbackURL) {
			return nil, errors.New("traps: Cloudflare API token prohibited in trap spec")
		}
		for k, v := range spec.Params {
			if rejectEmbeddedCloudflareToken(k) || rejectEmbeddedCloudflareToken(v) {
				return nil, errors.New("traps: Cloudflare API token prohibited in trap spec params")
			}
		}

		pluginID := ResolvePluginID(spec.PluginID)
		plugin, ok := reg.TrapPlugin(pluginID)
		if !ok {
			return nil, fmt.Errorf("traps: unregistered trap plugin %q", spec.PluginID)
		}

		trap, files, err := plugin.Issue(spec)
		if err != nil {
			return nil, err
		}
		trap.CreatedAt = now
		trap.DefangedURL = core.DefangURL(trap.CallbackURL)
		trap.Metadata = defangMetadataMap(trap.Metadata)

		for _, bf := range files {
			if err := validateTargetFilePath(bf.Path); err != nil {
				return nil, err
			}
			if seenPaths[bf.Path] {
				return nil, fmt.Errorf("traps: duplicate target file path %q in bundle", bf.Path)
			}
			seenPaths[bf.Path] = true
			if bf.Mode == "" {
				bf.Mode = "0600"
			}
			bundleFiles = append(bundleFiles, bf)
		}
		issuedTraps = append(issuedTraps, trap)
	}

	bundleSeed := make([]string, 0, len(issuedTraps))
	for _, t := range issuedTraps {
		bundleSeed = append(bundleSeed, t.ID+":"+t.TokenID)
	}
	bundleID := "bundle_" + core.ComputeFingerprint("trap.bundle", strings.Join(bundleSeed, ","), now.Format(time.RFC3339Nano))[:16]

	deployScript, err := buildDeployScript(bundleID, bundleFiles)
	if err != nil {
		return nil, err
	}
	rollbackScript, err := buildRollbackScript(bundleID, bundleFiles)
	if err != nil {
		return nil, err
	}
	diffPreview := buildUnifiedDiffPreview(bundleFiles, opts.ExistingFiles)

	bundle := &core.TrapBundle{
		ID:             bundleID,
		Traps:          issuedTraps,
		Files:          bundleFiles,
		DeployScript:   deployScript,
		RollbackScript: rollbackScript,
		DiffPreview:    diffPreview,
		CreatedAt:      now,
	}

	if opts.Store != nil {
		for _, trap := range issuedTraps {
			if err := opts.Store.SaveTrap(ctx, trap); err != nil {
				return nil, fmt.Errorf("traps: save issued trap %s: %w", trap.ID, err)
			}
		}
	}

	if opts.Ledger != nil {
		actor := strings.TrimSpace(opts.Actor)
		if actor == "" {
			actor = "operator"
		}
		trapIDs := make([]string, 0, len(issuedTraps))
		hostsSet := make(map[string]bool)
		var hosts []string
		defangedURLs := make([]string, 0, len(issuedTraps))
		locations := make([]string, 0, len(issuedTraps))

		for _, t := range issuedTraps {
			trapIDs = append(trapIDs, t.ID)
			if t.Host != "" && !hostsSet[t.Host] {
				hostsSet[t.Host] = true
				hosts = append(hosts, t.Host)
			}
			defangedURLs = append(defangedURLs, core.DefangURL(t.CallbackURL))
			locations = append(locations, t.Location)
		}
		targetSummary := strings.Join(hosts, ",")
		if targetSummary == "" {
			targetSummary = "local"
		}

		details := map[string]string{
			"bundle_id":     bundleID,
			"trap_count":    strconv.Itoa(len(issuedTraps)),
			"file_count":    strconv.Itoa(len(bundleFiles)),
			"trap_ids":      strings.Join(trapIDs, ","),
			"locations":     strings.Join(locations, ";"),
			"defanged_urls": strings.Join(defangedURLs, ","),
		}
		if _, err := opts.Ledger.Append("trap.bundle.plan", actor, targetSummary, details); err != nil {
			return nil, fmt.Errorf("traps: append audit ledger: %w", err)
		}
	}

	if strings.TrimSpace(opts.OutputDir) != "" {
		if err := writeBundleToDisk(opts.OutputDir, bundle); err != nil {
			return nil, err
		}
	}

	return bundle, nil
}

var validFileModeRe = map[string]bool{
	"0600": true,
	"0640": true,
	"0644": true,
	"0400": true,
	"0440": true,
}

func buildDeployScript(bundleID string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU passive decoy deployment script (%s)\n", bundleID)
	b.WriteString("# Review diff preview before running on target host. Zero active probing or network calls.\n")
	b.WriteString("set -eu\n")
	b.WriteString("umask 077\n\n")

	for i, f := range files {
		if err := validateTargetFilePath(f.Path); err != nil {
			return "", err
		}
		mode := f.Mode
		if !validFileModeRe[mode] {
			mode = "0600"
		}
		parentDir := path.Dir(f.Path)
		backupPath := f.Path + ".kyuu.bak"
		quotedDir := shellQuote(parentDir)
		quotedPath := shellQuote(f.Path)
		quotedBackup := shellQuote(backupPath)
		delim := chooseHeredocDelimiter(f.Content, i+1)

		content := f.Content
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}

		fmt.Fprintf(&b, "mkdir -p %s\n", quotedDir)
		fmt.Fprintf(&b, "if [ -e %s ] && [ ! -e %s ]; then\n", quotedPath, quotedBackup)
		fmt.Fprintf(&b, "  cp -p %s %s\n", quotedPath, quotedBackup)
		b.WriteString("fi\n")
		fmt.Fprintf(&b, "cat <<'%s' > %s\n", delim, quotedPath)
		b.WriteString(content)
		fmt.Fprintf(&b, "%s\n", delim)
		fmt.Fprintf(&b, "chmod %s %s\n\n", mode, quotedPath)
	}

	return b.String(), nil
}

func buildRollbackScript(bundleID string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU passive decoy rollback script (%s)\n", bundleID)
	b.WriteString("set -eu\n\n")

	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if err := validateTargetFilePath(f.Path); err != nil {
			return "", err
		}
		quotedPath := shellQuote(f.Path)
		quotedBackup := shellQuote(f.Path + ".kyuu.bak")

		fmt.Fprintf(&b, "if [ -e %s ]; then\n", quotedBackup)
		fmt.Fprintf(&b, "  mv -f %s %s\n", quotedBackup, quotedPath)
		b.WriteString("else\n")
		fmt.Fprintf(&b, "  rm -f %s\n", quotedPath)
		b.WriteString("fi\n\n")
	}

	return b.String(), nil
}

// buildUnifiedDiffPreview renders a unified diff (+ / - lines) with embedded decoy URLs defanged
// so rendering or sharing the diff preview in chat/PRs never triggers a canary callback.
func buildUnifiedDiffPreview(files []core.TrapBundleFile, existing map[string]string) string {
	var b strings.Builder
	for i, f := range files {
		if i > 0 {
			b.WriteByte('\n')
		}
		relPath := strings.TrimPrefix(f.Path, "/")
		newLines := splitLinesTrimFinalNewline(defangAnyEmbeddedURLs(f.Content))

		oldContent, hasOld := existing[f.Path]
		if hasOld {
			oldLines := splitLinesTrimFinalNewline(defangAnyEmbeddedURLs(oldContent))
			fmt.Fprintf(&b, "--- a/%s\n", relPath)
			fmt.Fprintf(&b, "+++ b/%s\n", relPath)
			fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
			for _, ol := range oldLines {
				fmt.Fprintf(&b, "-%s\n", ol)
			}
			for _, nl := range newLines {
				fmt.Fprintf(&b, "+%s\n", nl)
			}
		} else {
			b.WriteString("--- /dev/null\n")
			fmt.Fprintf(&b, "+++ b/%s\n", relPath)
			fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(newLines))
			for _, nl := range newLines {
				fmt.Fprintf(&b, "+%s\n", nl)
			}
		}
	}
	return b.String()
}

func splitLinesTrimFinalNewline(s string) []string {
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func chooseHeredocDelimiter(content string, idx int) string {
	base := fmt.Sprintf("KYUU_DECOY_EOF_%d", idx)
	delim := base
	attempt := 0
	for strings.Contains(content, delim) {
		attempt++
		delim = fmt.Sprintf("%s_%d", base, attempt)
	}
	return delim
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func writeBundleToDisk(outDir string, bundle *core.TrapBundle) error {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("traps: mkdir bundle dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "deploy.sh"), []byte(bundle.DeployScript), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "rollback.sh"), []byte(bundle.RollbackScript), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "diff.patch"), []byte(bundle.DiffPreview), 0o600); err != nil {
		return err
	}

	// Sanitize manifest traps before writing display metadata to disk so live callback URLs are defanged.
	displayTraps := make([]core.IssuedTrap, len(bundle.Traps))
	for i, t := range bundle.Traps {
		cp := t
		cp.DefangedURL = core.DefangURL(t.CallbackURL)
		cp.CallbackURL = cp.DefangedURL
		cp.Metadata = defangMetadataMap(t.Metadata)
		displayTraps[i] = cp
	}
	manifestBytes, err := json.MarshalIndent(map[string]any{
		"bundle_id":  bundle.ID,
		"created_at": bundle.CreatedAt,
		"traps":      displayTraps,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "manifest.json"), manifestBytes, 0o600)
}
