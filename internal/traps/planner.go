package traps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// CallbackMode enumerates the canary callback endpoint modes.
type CallbackMode string

const (
	// CallbackModeCloudflareWorker deploys a passive relay Worker in the user's Cloudflare account (recommended).
	CallbackModeCloudflareWorker CallbackMode = "cloudflare_worker"
	// CallbackModeThinkstCanarytokens connects to a self-hosted Thinkst Canarytokens instance (required for DNS canaries, b).
	CallbackModeThinkstCanarytokens CallbackMode = "thinkst_canarytokens"
	// CallbackModeDirectServe receives canary callbacks directly on a publicly reachable `kyuu serve` endpoint (c).
	CallbackModeDirectServe CallbackMode = "direct_serve"
	// CallbackModeProtocolListener is direct_serve plus Postgres and SMTP decoy logins answered by
	// `kyuu serve --postgres --smtp` on the callback host (or traps.protocol_listener.public_host).
	CallbackModeProtocolListener CallbackMode = "protocol_listener"
)

// Valid reports whether m is one of the supported callback endpoint modes.
func (m CallbackMode) Valid() bool {
	switch m {
	case CallbackModeCloudflareWorker, CallbackModeThinkstCanarytokens, CallbackModeDirectServe, CallbackModeProtocolListener:
		return true
	default:
		return false
	}
}

// CallbackEndpointConfig configures one of the 3 callback endpoint modes during `kyuu init` or `kyuu trap plan`.
// Note: No Cloudflare API token field is persisted; wrangler authentication uses an ephemeral interactive session
// or process environment variable in the operator's shell without writing the token to disk.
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

// CallbackModeOptions returns factual cost/capability summaries for the callback endpoint modes.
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
		{
			Mode:        CallbackModeProtocolListener,
			SupportsDNS: false,
			Tradeoffs:   protocolListenerTradeoffs,
		},
	}
}

const protocolListenerTradeoffs = "Direct kyuu serve with --postgres and --smtp · Postgres and SMTP decoy logins · no outbound connections · requires public TCP ports"

// BuildCallbackEndpoint validates callback mode selection and produces a zero-stored-token setup plan.
func BuildCallbackEndpoint(cfg CallbackEndpointConfig) (CallbackEndpointPlan, error) {
	if !cfg.Mode.Valid() {
		return CallbackEndpointPlan{}, fmt.Errorf("traps: unsupported callback mode %q", cfg.Mode)
	}
	if cfg.RequiresDNS && cfg.Mode != CallbackModeThinkstCanarytokens {
		return CallbackEndpointPlan{}, errors.New("traps: DNS canaries require thinkst_canarytokens mode with authoritative DNS")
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

	case CallbackModeProtocolListener:
		plan.SupportsDNS = false
		plan.Tradeoffs = protocolListenerTradeoffs
	}

	return plan, nil
}

func rejectEmbeddedCloudflareToken(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "cloudflare_api_token") || strings.Contains(lower, "cf_api_token")
}

// RenderRobotsDecoyBait builds a safe robots.txt decoy snippet advertising only decoy bait paths
// and an external canary sitemap URL, without disclosing real production routes.
func RenderRobotsDecoyBait(callbackURL string, routes []string) (string, error) {
	base, err := validateCallbackBaseURL(callbackURL)
	if err != nil {
		return "", err
	}
	if rejectEmbeddedCloudflareToken(base) {
		return "", errors.New("traps: Cloudflare API token prohibited in decoy callback URL")
	}
	if len(routes) == 0 {
		routes = AntiARTEXProxyDecoyRoutes()
	}
	var cleanRoutes []string
	seen := make(map[string]bool, len(routes))
	for _, raw := range routes {
		r := strings.TrimSpace(raw)
		if r == "" {
			continue
		}
		if !strings.HasPrefix(r, "/") || strings.Trim(r, "/") == "" || strings.Contains(r, "//") || strings.ContainsAny(r, " \t\r\n\"'`\\{};") {
			return "", fmt.Errorf("traps: invalid decoy robots.txt route %q", raw)
		}
		if !seen[r] {
			seen[r] = true
			cleanRoutes = append(cleanRoutes, r)
		}
	}
	if len(cleanRoutes) == 0 {
		return "", errors.New("traps: at least one valid decoy route is required")
	}
	var b strings.Builder
	b.WriteString("# KYUU external decoy robots.txt snippet (points solely to canary routes)\n")
	b.WriteString("User-agent: *\n")
	for _, r := range cleanRoutes {
		fmt.Fprintf(&b, "Disallow: %s\n", r)
	}
	fmt.Fprintf(&b, "Sitemap: %s/sitemap.xml\n", strings.TrimRight(base, "/"))
	return b.String(), nil
}

// RenderLLMsDecoyBait builds a safe llms.txt decoy snippet directing autonomous AI agents to
// external canary OpenAPI/documentation endpoints without leaking internal routes, emails, or versions.
func RenderLLMsDecoyBait(callbackURL, serviceName string) (string, error) {
	base, err := validateCallbackBaseURL(callbackURL)
	if err != nil {
		return "", err
	}
	if rejectEmbeddedCloudflareToken(base) {
		return "", errors.New("traps: Cloudflare API token prohibited in decoy callback URL")
	}
	svc := core.SanitizeUntrustedText(strings.TrimSpace(serviceName), 64)
	svc = strings.NewReplacer("\r", "", "\n", " ").Replace(svc)
	if svc == "" {
		svc = "api-service"
	}
	cleanBase := strings.TrimRight(base, "/")
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", svc)
	b.WriteString("> Reference index for automated API clients.\n\n")
	b.WriteString("## API Schemas\n")
	fmt.Fprintf(&b, "- [OpenAPI Specification](%s/openapi.json)\n", cleanBase)
	fmt.Fprintf(&b, "- [Interactive API Docs](%s/docs)\n", cleanBase)
	b.WriteString("\n## Operations\n")
	fmt.Fprintf(&b, "- [Backup Index](%s/backup/)\n", cleanBase)
	return b.String(), nil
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
			Platform:      c.Platform,
			OwnerSID:      c.OwnerSID,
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
	// ExistingFiles optionally maps a target path to its pre-existing content for a line-by-line unified diff.
	// When the bundle spans several hosts, an entry is used only for a path planned on exactly one host.
	ExistingFiles map[string]string
	OutputDir     string // optional local directory to write bundle files for operator review
	Now           time.Time
	// DefaultParams holds per-plugin TrapSpec params (see DecoyDefaults.SpecParams); explicit spec params win.
	DefaultParams map[string]map[string]string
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
// Specs whose Platform is windows get PowerShell scripts (deploy.ps1, rollback.ps1) for their host.
// Decoy paths must be canonical: a POSIX path that path.Clean would change is refused, as is a Windows path
// outside validateWindowsTargetPath. Within one host a path may appear once, compared case-insensitively on Windows.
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
	// Decoys are grouped by host in order of first appearance; a path may repeat across hosts but not within one.
	var hostParts []core.TrapBundleHost
	hostIndex := make(map[string]int)
	seenPaths := make(map[string]map[string]bool)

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
		if defaults := opts.DefaultParams[ResolvePluginID(spec.PluginID)]; len(defaults) > 0 {
			merged := make(map[string]string, len(defaults)+len(spec.Params))
			for k, v := range defaults {
				merged[k] = v
			}
			for k, v := range spec.Params {
				merged[k] = v
			}
			spec.Params = merged
		}
		for k, v := range spec.Params {
			if rejectEmbeddedCloudflareToken(k) || rejectEmbeddedCloudflareToken(v) {
				return nil, errors.New("traps: Cloudflare API token prohibited in trap spec params")
			}
		}
		platform, err := normalizeTrapPlatform(spec.Platform)
		if err != nil {
			return nil, err
		}
		spec.Platform = platform
		if spec.OwnerSID != "" {
			if platform != core.PlatformWindows {
				return nil, fmt.Errorf("traps: owner_sid %q needs a Windows host", spec.OwnerSID)
			}
			if err := validateOwnerSID(spec.OwnerSID); err != nil {
				return nil, err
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

		hostID := BundleHostID(trap)
		idx, ok := hostIndex[hostID]
		if !ok {
			idx = len(hostParts)
			hostIndex[hostID] = idx
			hostParts = append(hostParts, core.TrapBundleHost{ID: hostID, Platform: platform})
			seenPaths[hostID] = make(map[string]bool)
		} else if hostParts[idx].Platform != platform {
			return nil, fmt.Errorf("traps: host %q has both Windows and POSIX decoys", hostID)
		}
		for _, bf := range files {
			if err := validatePlatformTargetPath(platform, bf.Path); err != nil {
				return nil, err
			}
			key := targetPathKey(platform, bf.Path)
			if seenPaths[hostID][key] {
				return nil, fmt.Errorf("traps: duplicate target file path %q in bundle", bf.Path)
			}
			seenPaths[hostID][key] = true
			if bf.Mode == "" {
				bf.Mode = "0600"
			}
			if platform == core.PlatformWindows {
				bf.OwnerSID = spec.OwnerSID
			}
			bundleFiles = append(bundleFiles, bf)
			hostParts[idx].Files = append(hostParts[idx].Files, bf)
		}
		hostParts[idx].TrapIDs = append(hostParts[idx].TrapIDs, trap.ID)
		issuedTraps = append(issuedTraps, trap)
	}

	var bundleHosts []core.TrapBundleHost
	if len(hostParts) > 1 {
		if err := validateBundleHosts(hostParts); err != nil {
			return nil, err
		}
		bundleHosts = hostParts
	}

	bundleSeed := make([]string, 0, len(issuedTraps))
	for _, t := range issuedTraps {
		bundleSeed = append(bundleSeed, t.ID+":"+t.TokenID)
	}
	bundleID := "bundle_" + core.ComputeFingerprint("trap.bundle", strings.Join(bundleSeed, ","), now.Format(time.RFC3339Nano))[:16]

	var deployScript, rollbackScript, diffPreview, bundlePlatform string
	if len(bundleHosts) == 0 {
		if len(hostParts) == 1 {
			bundlePlatform = hostParts[0].Platform
		}
		var err error
		deployScript, rollbackScript, err = buildPlatformScripts(bundlePlatform, bundleID, bundleFiles)
		if err != nil {
			return nil, err
		}
		diffPreview = buildUnifiedDiffPreview(bundleFiles, opts.ExistingFiles)
	} else if err := buildHostScripts(bundleID, bundleHosts, opts.ExistingFiles); err != nil {
		return nil, err
	}

	bundle := &core.TrapBundle{
		ID:             bundleID,
		Traps:          issuedTraps,
		Files:          bundleFiles,
		DeployScript:   deployScript,
		RollbackScript: rollbackScript,
		DiffPreview:    diffPreview,
		CreatedAt:      now,
		Hosts:          bundleHosts,
		Platform:       bundlePlatform,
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

// buildPlatformScripts renders the deploy and rollback scripts of one host: PowerShell for Windows, sh otherwise.
func buildPlatformScripts(platform, label string, files []core.TrapBundleFile) (deploy, rollback string, err error) {
	if platform == core.PlatformWindows {
		if deploy, err = buildPowerShellDeployScript(label, files); err != nil {
			return "", "", err
		}
		if rollback, err = buildPowerShellRollbackScript(label, files); err != nil {
			return "", "", err
		}
		return deploy, rollback, nil
	}
	if deploy, err = buildDeployScript(label, files); err != nil {
		return "", "", err
	}
	if rollback, err = buildRollbackScript(label, files); err != nil {
		return "", "", err
	}
	return deploy, rollback, nil
}

var validFileModeRe = map[string]bool{
	"0600": true,
	"0640": true,
	"0644": true,
	"0400": true,
	"0440": true,
}

// shDecoyHelpers are shared by deploy.sh and rollback.sh. A file is the decoy only when it is a regular
// file whose SHA-256 is the decoy's, so a file someone changed is never taken for it. kyuu_mv is the mv
// option that replaces a symbolic link at the destination instead of moving into the directory it points
// to: -T (GNU, BusyBox) or -h (BSD). It is empty when mv has neither or that cannot be checked.
const shDecoyHelpers = `kyuu_exists() {
	[ -e "$1" ] || [ -L "$1" ]
}

kyuu_is_decoy() {
	[ -f "$1" ] && [ ! -L "$1" ] || return 1
	if command -v sha256sum >/dev/null 2>&1; then
		kyuu_sum=$(sha256sum <"$1") || return 1
	else
		kyuu_sum=$(shasum -a 256 <"$1") || return 1
	fi
	[ "${kyuu_sum%% *}" = "$2" ]
}

if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
	printf 'kyuu: sha256sum or shasum is required; nothing was changed\n' >&2
	exit 1
fi

kyuu_mv=
if kyuu_try=$(mktemp -d 2>/dev/null); then
	: >"$kyuu_try/a"
	: >"$kyuu_try/b"
	if mv -T "$kyuu_try/a" "$kyuu_try/b" 2>/dev/null; then
		kyuu_mv=-T
	elif mv -h "$kyuu_try/a" "$kyuu_try/b" 2>/dev/null; then
		kyuu_mv=-h
	fi
	rm -f "$kyuu_try/a" "$kyuu_try/b"
	rmdir "$kyuu_try"
fi
`

// shDeployHelpers check every decoy path before anything is changed, then place each decoy. A file at a
// decoy path that is not the decoy is moved to <path>.kyuu.bak; when that backup already exists the
// script stops instead, so no backup or changed file is ever overwritten. Each decoy is written in a new
// private directory beside its path, given the owner of the directory it goes to, and renamed into place
// without following a link there, so another account that can write to that directory cannot make the
// script write, change the mode of, or give away any other file. When mv cannot rename over a link,
// decoys keep the owner of the account running the script.
const shDeployHelpers = `kyuu_conflicts=0
kyuu_tmp=
kyuu_name=

kyuu_clean() {
	if [ -n "$kyuu_tmp" ]; then
		if [ -n "$kyuu_name" ]; then
			rm -f "./$kyuu_name"
		fi
		cd -P .. && rmdir "$kyuu_tmp"
	fi
}
trap 'kyuu_clean || :' EXIT
trap 'exit 1' HUP INT TERM

kyuu_check() {
	if [ -d "$1" ] && [ ! -L "$1" ]; then
		printf 'kyuu: %s is a directory\n' "$1" >&2
		kyuu_conflicts=$((kyuu_conflicts + 1))
	elif kyuu_exists "$1" && kyuu_exists "$1.kyuu.bak" && ! kyuu_is_decoy "$1" "$2"; then
		printf 'kyuu: %s is not this decoy and %s already exists\n' "$1" "$1.kyuu.bak" >&2
		kyuu_conflicts=$((kyuu_conflicts + 1))
	fi
}

# kyuu_private stops unless the working directory is still the empty one mktemp made for PATH.
kyuu_private() {
	kyuu_path=$1
	set -- $(ls -ldn .)
	case $1 in
	drwx------*)
		if [ "${3-}" = "$(id -u)" ] && [ -z "$(ls -A .)" ]; then
			return 0
		fi
		;;
	esac
	printf 'kyuu: the directory made for %s was changed; stopped\n' "$kyuu_path" >&2
	exit 1
}

kyuu_own() {
	case $kyuu_owner in
	*[!0-9:]* | *:*:*) kyuu_owner= ;;
	[0-9]*:[0-9]*) ;;
	*) kyuu_owner= ;;
	esac
	if [ -z "$kyuu_mv" ] || [ -z "$kyuu_owner" ] || ! chown -h "$kyuu_owner" "$3" 2>/dev/null; then
		printf 'kyuu: could not give %s the owner of %s\n' "$1" "$2" >&2
	fi
}

# kyuu_put PATH SHA256 MODE DIR NAME places the decoy read from standard input at PATH, which is DIR/NAME.
kyuu_put() {
	mkdir -p "$4"
	cd -P "$4"
	if kyuu_exists "./$5" && ! kyuu_is_decoy "./$5" "$2"; then
		if kyuu_exists "./$5.kyuu.bak"; then
			printf 'kyuu: %s is not this decoy and %s already exists\n' "$1" "$1.kyuu.bak" >&2
			exit 1
		fi
		mv -f $kyuu_mv "./$5" "./$5.kyuu.bak"
	fi
	kyuu_owner=$(stat -c '%u:%g' . 2>/dev/null || stat -f '%u:%g' . 2>/dev/null) || kyuu_owner=
	kyuu_dir=$(mktemp -d ./.kyuu-decoy.XXXXXX)
	cd -P "$kyuu_dir"
	kyuu_private "$1"
	kyuu_tmp=${kyuu_dir#./}
	kyuu_name=$5
	cat >"./$5"
	chmod "$3" "./$5"
	kyuu_own "$1" "$4" "./$5"
	mv -f $kyuu_mv "./$5" "../$5"
	kyuu_name=
	kyuu_tmp=
	cd -P ..
	rmdir "${kyuu_dir#./}" 2>/dev/null || :
	cd /
}
`

// shRollbackHelpers put a backup back, remove a decoy that has none, and leave a decoy someone changed.
// A directory or link at a decoy path is left as it is, with its backup.
const shRollbackHelpers = `# kyuu_restore PATH SHA256 DIR NAME puts the backup of PATH, which is DIR/NAME, back, or removes PATH while it is the decoy.
kyuu_restore() {
	if ! cd -P "$3" 2>/dev/null; then
		return 0
	fi
	if kyuu_exists "./$4.kyuu.bak"; then
		if [ -d "./$4" ] || { [ -L "./$4" ] && [ -z "$kyuu_mv" ]; }; then
			printf 'kyuu: %s is a directory or link; %s was left in place\n' "$1" "$1.kyuu.bak" >&2
		else
			mv -f $kyuu_mv "./$4.kyuu.bak" "./$4"
		fi
	elif kyuu_is_decoy "./$4" "$2"; then
		rm -f "./$4"
	fi
	cd /
}
`

// deployedSHA256 is the hex SHA-256 of what a deploy script writes for f.
func deployedSHA256(f core.TrapBundleFile) string {
	sum := sha256.Sum256([]byte(deployedContent(f)))
	return hex.EncodeToString(sum[:])
}

// buildDeployScript renders deploy.sh for a POSIX host. It needs only POSIX sh, ls, id, mkdir, mktemp,
// cat, chmod, chown, stat, mv, rm, rmdir, and sha256sum or shasum; decoy content is data in quoted
// here-documents.
func buildDeployScript(bundleID string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU passive decoy deployment script (%s)\n", bundleID)
	b.WriteString("# Review diff preview before running on target host. Zero active probing or network calls.\n")
	b.WriteString("set -eu\n")
	b.WriteString("umask 077\n\n")
	b.WriteString(shDecoyHelpers)
	b.WriteString("\n")
	b.WriteString(shDeployHelpers)
	b.WriteString("\n")

	for _, f := range files {
		if err := validateTargetFilePath(f.Path); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "kyuu_check %s '%s'\n", shellQuote(f.Path), deployedSHA256(f))
	}
	b.WriteString("if [ \"$kyuu_conflicts\" -gt 0 ]; then\n")
	b.WriteString("\tprintf 'kyuu: nothing was changed\\n' >&2\n")
	b.WriteString("\texit 1\n")
	b.WriteString("fi\n")

	for i, f := range files {
		mode := f.Mode
		if !validFileModeRe[mode] {
			mode = "0600"
		}
		delim := chooseHeredocDelimiter(f.Content, i+1)

		b.WriteString("\n")
		fmt.Fprintf(&b, "kyuu_put %s '%s' %s %s %s <<'%s'\n", shellQuote(f.Path), deployedSHA256(f), mode,
			shellQuote(path.Dir(f.Path)), shellQuote(path.Base(f.Path)), delim)
		b.WriteString(deployedContent(f))
		fmt.Fprintf(&b, "%s\n", delim)
	}

	return b.String(), nil
}

// buildRollbackScript renders rollback.sh: in reverse order, each decoy is replaced by its .kyuu.bak
// backup when there is one, or removed when the file is still the planned decoy.
func buildRollbackScript(bundleID string, files []core.TrapBundleFile) (string, error) {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# KYUU passive decoy rollback script (%s)\n", bundleID)
	b.WriteString("set -eu\n")
	b.WriteString("umask 077\n\n")
	b.WriteString(shDecoyHelpers)
	b.WriteString("\n")
	b.WriteString(shRollbackHelpers)
	b.WriteString("\n")

	for i := len(files) - 1; i >= 0; i-- {
		f := files[i]
		if err := validateTargetFilePath(f.Path); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "kyuu_restore %s '%s' %s %s\n", shellQuote(f.Path), deployedSHA256(f),
			shellQuote(path.Dir(f.Path)), shellQuote(path.Base(f.Path)))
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
		relPath := diffPathLabel(f.Path)
		newLines := splitLinesTrimFinalNewline(maskRouteKeys(defangAnyEmbeddedURLs(f.Content)))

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

var routeKeyValueRe = regexp.MustCompile(`(` + routeKeyHeader + `"?:?\s+"?)[0-9a-f]{32}`)

// maskRouteKeys hides per-trap route keys in previews; the deployed snippet files keep the real key.
func maskRouteKeys(s string) string {
	return routeKeyValueRe.ReplaceAllString(s, "${1}<route-key>")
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
	if len(bundle.Hosts) > 0 {
		return WriteHostBundles(outDir, bundle)
	}
	if err := PrepareBundleDir(outDir, nil); err != nil {
		return err
	}
	deployName, rollbackName := BundleScriptNames(bundle.Platform)
	if err := os.WriteFile(filepath.Join(outDir, deployName), []byte(bundle.DeployScript), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, rollbackName), []byte(bundle.RollbackScript), 0o700); err != nil {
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

// WriteBundleFiles writes a copy of each decoy under filesRoot at its BundleFileRelPath.
func WriteBundleFiles(filesRoot string, files []core.TrapBundleFile) error {
	for _, bf := range files {
		rel, err := BundleFileRelPath(bf.Path)
		if err != nil {
			return err
		}
		dest := filepath.Join(filesRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dest, []byte(bf.Content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// BundleHostID names the host a trap is deployed on: its TargetID, or its Host when TargetID is empty.
// Traps with neither share the empty ID.
func BundleHostID(t core.IssuedTrap) string {
	if id := strings.TrimSpace(t.TargetID); id != "" {
		return id
	}
	return strings.TrimSpace(t.Host)
}

// bundleHostDirRe accepts the target ID characters containment accepts, starting with a letter or digit:
// no path separators, dot names, leading dashes, whitespace, or control characters.
var bundleHostDirRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$`)

// validateBundleHosts checks that every host of a bundle spanning several hosts can name its own subdirectory.
func validateBundleHosts(hosts []core.TrapBundleHost) error {
	byFolded := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if h.ID == "" {
			return errors.New("traps: decoys span several hosts and some have no target ID or host")
		}
		if !isBundleHostDirName(h.ID) {
			return fmt.Errorf("traps: target ID %q is not a safe directory name", h.ID)
		}
		folded := strings.ToLower(h.ID)
		if prev, ok := byFolded[folded]; ok {
			if prev == h.ID {
				return fmt.Errorf("traps: duplicate host %q in bundle", h.ID)
			}
			return fmt.Errorf("traps: target IDs %q and %q differ only in case", prev, h.ID)
		}
		byFolded[folded] = h.ID
	}
	return nil
}

// buildHostScripts fills each host's deploy script, rollback script, and diff preview from that host's files only.
func buildHostScripts(bundleID string, hosts []core.TrapBundleHost, existing map[string]string) error {
	existing = singleHostExistingFiles(existing, hosts)
	for i := range hosts {
		label := bundleID + ", " + hosts[i].ID
		deployScript, rollbackScript, err := buildPlatformScripts(hosts[i].Platform, label, hosts[i].Files)
		if err != nil {
			return err
		}
		hosts[i].DeployScript = deployScript
		hosts[i].RollbackScript = rollbackScript
		hosts[i].DiffPreview = buildUnifiedDiffPreview(hosts[i].Files, existing)
	}
	return nil
}

// singleHostExistingFiles keeps the ExistingFiles entries whose path is planned on exactly one host.
// The map is keyed by path alone, so content for a path planned on several hosts cannot be
// attributed to one of them and stays out of every host's preview.
func singleHostExistingFiles(existing map[string]string, hosts []core.TrapBundleHost) map[string]string {
	if len(existing) == 0 {
		return nil
	}
	planned := make(map[string]int)
	for _, h := range hosts {
		for _, f := range h.Files {
			planned[f.Path]++
		}
	}
	out := make(map[string]string, len(existing))
	for p, content := range existing {
		if planned[p] == 1 {
			out[p] = content
		}
	}
	return out
}

// WriteHostBundles writes a bundle whose traps span several hosts: one subdirectory per host, named by
// its ID, with that host's deploy and rollback scripts (deploy.sh and rollback.sh, or deploy.ps1 and
// rollback.ps1 for a Windows host), diff.patch, and files/, and a top-level manifest.json listing every
// trap with the subdirectory it belongs to. What the previous bundle wrote to outDir is removed first;
// see PrepareBundleDir.
func WriteHostBundles(outDir string, bundle *core.TrapBundle) error {
	if err := validateBundleHosts(bundle.Hosts); err != nil {
		return err
	}
	hostDirs := make([]string, len(bundle.Hosts))
	for i, h := range bundle.Hosts {
		hostDirs[i] = h.ID
	}
	if err := PrepareBundleDir(outDir, hostDirs); err != nil {
		return err
	}
	hostDirByTrap := make(map[string]string, len(bundle.Traps))
	for _, h := range bundle.Hosts {
		for _, id := range h.TrapIDs {
			hostDirByTrap[id] = h.ID
		}
		hostDir := filepath.Join(outDir, h.ID)
		if err := os.MkdirAll(hostDir, 0o700); err != nil {
			return fmt.Errorf("traps: mkdir bundle dir: %w", err)
		}
		deployName, rollbackName := BundleScriptNames(h.Platform)
		if err := os.WriteFile(filepath.Join(hostDir, deployName), []byte(h.DeployScript), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(hostDir, rollbackName), []byte(h.RollbackScript), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(hostDir, "diff.patch"), []byte(h.DiffPreview), 0o600); err != nil {
			return err
		}
		if err := WriteBundleFiles(filepath.Join(hostDir, "files"), h.Files); err != nil {
			return err
		}
	}

	type manifestTrap struct {
		core.IssuedTrap
		HostDir string `json:"host_dir"`
	}
	displayTraps := make([]manifestTrap, len(bundle.Traps))
	for i, t := range bundle.Traps {
		cp := t
		cp.DefangedURL = core.DefangURL(t.CallbackURL)
		cp.CallbackURL = cp.DefangedURL
		cp.Metadata = defangMetadataMap(t.Metadata)
		displayTraps[i] = manifestTrap{IssuedTrap: cp, HostDir: hostDirByTrap[t.ID]}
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
