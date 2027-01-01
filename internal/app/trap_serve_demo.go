package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/decoyinference"
	"github.com/Link2theWorld/kyuu/internal/identity"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/secrets"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/seo"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/ui"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// TrapPlanOptions configures `kyuu trap plan`.
type TrapPlanOptions struct {
	OutputDir    string
	CallbackMode string
	CallbackURL  string
}

// TrapPlanResult reports the generated decoy deployment bundle and output directory.
type TrapPlanResult struct {
	Bundle       *core.TrapBundle
	OutputDir    string
	CallbackPlan traps.CallbackEndpointPlan
	Candidates   []core.TrapCandidate
	// FailedSources lists what the plan does not cover.
	FailedSources []core.SourceFailure `json:"failed_sources,omitempty"`
}

// TrapTestOptions configures `kyuu trap test`.
type TrapTestOptions struct {
	TrapID      string
	CallbackURL string
}

// ServeOptions configures `kyuu serve`.
type ServeOptions struct {
	ListenAddr           string
	Interval             string
	Once                 bool
	FlushRecon           bool
	Dashboard            bool
	DashboardAddr        string
	DashboardInteractive bool
	ChatOps              bool
	AutoContain          string
	ForensicsDir         string
	OnAutoResponse       func(IntrusionResponseSummary)
	ReadyCh              chan<- string
	DashboardReadyCh     chan<- string
	// EnforcementChannel overrides the kyuu-enforce SSH channel (tests).
	EnforcementChannel containment.HostChannel
	// PostgresAddr and SMTPAddr answer Postgres and SMTP decoy logins in this process, so their INTRUSIONs
	// reach direct blocking and auto-containment. "off" disables one; the defaults are
	// traps.protocol_listener.postgres_addr and smtp_addr, and neither listener runs when both are empty.
	PostgresAddr string
	SMTPAddr     string
	// DecoyListen overrides net.Listen for the Postgres and SMTP decoy listeners (tests).
	DecoyListen func(network, address string) (net.Listener, error)

	// Autonomous anomaly detection & Kyuu wakeup -> WAF/firewall hot-deploy options.
	AutoDefend               bool
	AutoDefenseMode          string
	AllowWAFModify           bool
	AllowFirewallHotDeploy   bool
	TarpitDBPath             string
	AccessLogPaths           []string
	SSHLogPaths              []string
	LogPollInterval          time.Duration
	LogStartAtEnd            *bool
	AutoDefenseWebhookSecret []byte
	AutoDefenseLLMClient     llm.Client
	AutoDefenseHotDeployOpts HotDeployOptions
	OnWakeCompleted          func(anomaly.WakeRecord)
}

// DemoOptions configures `kyuu demo`.
type DemoOptions struct {
	WorkDir           string
	SimulateIntrusion bool
	Team              bool
	Docker            bool
}

// DemoResult summarizes an offline `kyuu demo` execution for programmatic verification.
type DemoResult struct {
	WorkDir        string
	Report         *core.AuditReport
	Bundle         *core.TrapBundle
	SelfTest       *traps.SelfTestResult
	ReconDigest    *core.ReconDigest
	IntrusionAlert *core.IntrusionAlert
	Egress         *EgressResult
}

// RunTrapPlan recommends decoy placements from stored findings/facts, writes the deployment bundle
// (deploy and rollback scripts, diff.patch, manifest.json, and decoy files), renders the Myntra DiffPreview,
// prints zero-stored-token Cloudflare Worker deploy commands, saves traps in SQLite, and logs to Ledger.
// A plan that misses sources comes with a *PartialAuditError.
func RunTrapPlan(ctx context.Context, g GlobalOptions, opts TrapPlanOptions) (*TrapPlanResult, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	cbURL := cmp.Or(strings.TrimSpace(opts.CallbackURL), strings.TrimSpace(cfg.Serve.CanaryCallbackURL))
	if cbURL == "" {
		return nil, errNoCallbackAddress
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	findings, err := st.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return nil, err
	}
	facts, err := st.ListFacts(ctx, "", "")
	if err != nil {
		return nil, err
	}

	if len(findings) == 0 && len(facts) == 0 && hasAuditSources(cfg) {
		_ = st.Close()
		// A round that missed some sources stored the rest.
		var partial *PartialAuditError
		if _, err := RunAuditWithConfig(ctx, g, cfg, AuditOptions{NoNotify: true, Quiet: true, Unexplained: true}); err != nil && !errors.As(err, &partial) {
			return nil, err
		}
		st, err = store.Open(cfg.Storage.DBPath)
		if err != nil {
			return nil, err
		}
		defer st.Close()
		findings, err = st.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
		if err != nil {
			return nil, err
		}
		facts, err = st.ListFacts(ctx, "", "")
		if err != nil {
			return nil, err
		}
	}

	cov, err := resultStore{st, cfg}.Coverage(ctx)
	if err != nil {
		return nil, err
	}
	incomplete := coverageError(cov.Audited, cov.FailedSources)

	candidates := traps.RecommendTraps(findings, facts)
	if len(candidates) == 0 {
		reason := "app: no active findings available for trap placement"
		if len(findings) > 0 {
			reason = "app: no active findings on host targets available for trap placement"
		}
		if incomplete != nil {
			return nil, fmt.Errorf("%s: %w", reason, incomplete)
		}
		return nil, errors.New(reason)
	}
	if dir := strings.TrimSpace(opts.OutputDir); dir != "" {
		if err := traps.CheckBundleDir(dir, trapPlanHostDirs(candidates)); err != nil {
			return nil, err
		}
	}

	// Without --callback-url the decoys call kyuu serve itself, at serve.canary_callback_url.
	own := strings.TrimSpace(opts.CallbackURL) == ""
	mode := traps.CallbackMode(strings.ToLower(strings.TrimSpace(opts.CallbackMode)))
	switch {
	case mode == "" && own:
		mode = traps.CallbackModeDirectServe
	case mode == "":
		mode = traps.CallbackModeCloudflareWorker
	case !mode.Valid():
		return nil, fmt.Errorf("app: unsupported --callback-mode %q (want cloudflare_worker, thinkst_canarytokens, direct_serve, or protocol_listener)", opts.CallbackMode)
	case mode == traps.CallbackModeCloudflareWorker && own:
		return nil, errors.New("app: --callback-mode cloudflare_worker needs --callback-url, the address of the Worker")
	}

	cbPlan, err := traps.BuildCallbackEndpoint(traps.CallbackEndpointConfig{
		Mode:              mode,
		PublicCallbackURL: cbURL,
		KyuuWebhookURL:    workerWebhookURL(cfg.Serve.CanaryCallbackURL),
	})
	if err != nil {
		return nil, err
	}
	decoyParams, err := trapDecoyParams(cfg, mode, cbPlan.CallbackURL)
	if err != nil {
		return nil, err
	}

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}

	reg := core.NewRegistry()
	if err := traps.RegisterAll(reg); err != nil {
		return nil, err
	}

	planner, err := traps.NewPlanner(reg, st, ledger)
	if err != nil {
		return nil, err
	}

	bundle, err := planner.Plan(ctx, traps.PlanOptions{
		Actor:         "operator",
		Candidates:    candidates,
		CallbackURL:   cbPlan.CallbackURL,
		HMACSecretRef: cfg.Serve.CanaryHMACVaultRef,
		Now:           g.nowUTC(),
		DefaultParams: decoyParams,
	})
	if err != nil {
		return nil, err
	}

	outDir := strings.TrimSpace(opts.OutputDir)
	if outDir == "" {
		outDir = filepath.Join("trap-bundles", bundle.ID)
	}
	if err := writeFullTrapBundle(outDir, bundle); err != nil {
		return nil, err
	}

	renderer := NewRenderer(g, false)
	out := g.stdout()
	if len(cov.FailedSources) > 0 {
		_, _ = fmt.Fprintln(out, renderer.RenderSourceFailures(cov.FailedSources))
	}
	if len(bundle.Hosts) == 0 {
		_, _ = fmt.Fprintf(out, " Trap plan · %s · %s\n\n", bundle.ID, placementCount(len(bundle.Traps)))
		for i, t := range bundle.Traps {
			printTrapPlacement(out, i+1, t)
		}
		_, _ = fmt.Fprintf(out, "\n Bundle · %s\n", outDir)
		printTrapBundleScripts(out, outDir, bundle.Platform)
	} else {
		printHostTrapPlan(out, bundle, outDir)
	}
	_, _ = fmt.Fprintf(out, "\n Callback · %s\n", ui.SanitizeCopy(cbPlan.Tradeoffs))
	if len(cbPlan.DeployCommands) > 0 {
		_, _ = fmt.Fprintln(out, " One-time Cloudflare Worker deploy (uses transient shell CLOUDFLARE_API_TOKEN; token is never stored on disk):")
		for _, cmd := range cbPlan.DeployCommands {
			_, _ = fmt.Fprintf(out, "   %s\n", cmd)
		}
		if strings.TrimSpace(cfg.Serve.CanaryCallbackURL) == "" {
			_, _ = fmt.Fprintf(out, "   %s stands for the public address of kyuu serve.\n", exampleServeHost)
		}
	}
	if word := traps.Telltale(cbPlan.CallbackURL); word != "" {
		_, _ = fmt.Fprintf(out, " The address contains %q · an intruder who reads a decoy sees it\n", word)
	}

	if len(bundle.Hosts) == 0 {
		_, _ = fmt.Fprintln(out, "\n Diff preview")
		_, _ = fmt.Fprintln(out, renderer.RenderDiffPreview(bundle.DiffPreview))
	}
	for _, h := range bundle.Hosts {
		_, _ = fmt.Fprintf(out, "\n Diff preview · %s\n", h.ID)
		_, _ = fmt.Fprintln(out, renderer.RenderDiffPreview(h.DiffPreview))
	}

	return &TrapPlanResult{
		Bundle:        bundle,
		OutputDir:     outDir,
		CallbackPlan:  cbPlan,
		Candidates:    candidates,
		FailedSources: cov.FailedSources,
	}, incomplete
}

var errNoCallbackAddress = errors.New("app: decoys need an address that receives their requests: set --callback-url or serve.canary_callback_url")

const exampleServeHost = "kyuu.example.com"

// workerWebhookURL is where the Cloudflare Worker sends what it receives. An address of kyuu serve without a
// path gets the one of the callbacks: the dashboard answers every other path.
func workerWebhookURL(serveURL string) string {
	u, err := url.Parse(cmp.Or(strings.TrimSpace(serveURL), "https://"+exampleServeHost))
	if err != nil {
		return serveURL
	}
	if strings.Trim(u.Path, "/") == "" {
		u.Path = "/api/v1/traps/callback"
	}
	return u.String()
}

func printTrapPlacement(out io.Writer, n int, t core.IssuedTrap) {
	_, _ = fmt.Fprintf(out, " %d. %-8s  %-18s  %-8s  %s\n",
		n, t.Tier, t.PluginID, ui.SanitizeCopy(t.Host), ui.SanitizeCopy(t.Location))
	_, _ = fmt.Fprintf(out, "    Endpoint  %s\n", t.DefangedURL)
	printTrapValueLines(out, t)
}

func printTrapBundleScripts(out io.Writer, dir, platform string) {
	deployName, rollbackName := traps.BundleScriptNames(platform)
	_, _ = fmt.Fprintf(out, "   Deploy script    %s\n", filepath.Join(dir, deployName))
	_, _ = fmt.Fprintf(out, "   Rollback script  %s\n", filepath.Join(dir, rollbackName))
	_, _ = fmt.Fprintf(out, "   Decoy files      %s\n", filepath.Join(dir, "files"))
}

// placementCount renders "1 placement" or "<n> placements".
func placementCount(n int) string {
	if n == 1 {
		return "1 placement"
	}
	return fmt.Sprintf("%d placements", n)
}

// trapPlanHostDirs lists the host subdirectories a bundle planned from candidates is written to,
// or nil when the candidates are on one host.
func trapPlanHostDirs(candidates []core.TrapCandidate) []string {
	var dirs []string
	seen := make(map[string]bool)
	for _, c := range candidates {
		id := traps.BundleHostID(core.IssuedTrap{TargetID: c.TargetID, Host: c.Host})
		if !seen[id] {
			seen[id] = true
			dirs = append(dirs, id)
		}
	}
	if len(dirs) < 2 {
		return nil
	}
	return dirs
}

// printHostTrapPlan prints a bundle that spans several hosts as one block per host:
// the host's placements and the scripts in its subdirectory.
func printHostTrapPlan(out io.Writer, bundle *core.TrapBundle, outDir string) {
	_, _ = fmt.Fprintf(out, " Trap plan · %s · %s · %d hosts\n", bundle.ID, placementCount(len(bundle.Traps)), len(bundle.Hosts))
	byID := make(map[string]core.IssuedTrap, len(bundle.Traps))
	for _, t := range bundle.Traps {
		byID[t.ID] = t
	}
	n := 0
	for _, h := range bundle.Hosts {
		hostDir := filepath.Join(outDir, h.ID)
		_, _ = fmt.Fprintf(out, "\n Host · %s · %s\n", h.ID, hostDir)
		for _, id := range h.TrapIDs {
			n++
			printTrapPlacement(out, n, byID[id])
		}
		printTrapBundleScripts(out, hostDir, h.Platform)
	}
	_, _ = fmt.Fprintf(out, "\n Bundle · %s\n", outDir)
	_, _ = fmt.Fprintf(out, "   Manifest         %s\n", filepath.Join(outDir, "manifest.json"))
}

// writeFullTrapBundle writes bundle to outDir after removing what the previous KYUU bundle wrote there
// (traps.PrepareBundleDir).
func writeFullTrapBundle(outDir string, bundle *core.TrapBundle) error {
	if len(bundle.Hosts) > 0 {
		return traps.WriteHostBundles(outDir, bundle)
	}
	if err := traps.PrepareBundleDir(outDir, nil); err != nil {
		return err
	}
	deployName, rollbackName := traps.BundleScriptNames(bundle.Platform)
	if err := os.WriteFile(filepath.Join(outDir, deployName), []byte(bundle.DeployScript), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, rollbackName), []byte(bundle.RollbackScript), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "diff.patch"), []byte(bundle.DiffPreview), 0o600); err != nil {
		return err
	}
	if err := traps.WriteBundleFiles(filepath.Join(outDir, "files"), bundle.Files); err != nil {
		return err
	}

	displayTraps := make([]core.IssuedTrap, len(bundle.Traps))
	for i, t := range bundle.Traps {
		cp := t
		cp.DefangedURL = core.DefangURL(t.CallbackURL)
		cp.CallbackURL = cp.DefangedURL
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

// RunTrapTest executes an authenticated self-test probe via traps.RunSelfTest against the callback address
// of each trap, confirming recording as self_test. A trap whose address was not contacted is tested against
// an ephemeral local traps.Receiver handler, and the results come with a *PartialAuditError.
func RunTrapTest(ctx context.Context, g GlobalOptions, opts TrapTestOptions) ([]traps.SelfTestResult, error) {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}

	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return nil, err
	}
	hmacSecret, err := canaryHMACSecret(cfg, vault)
	if err != nil {
		return nil, err
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	var targetTraps []core.IssuedTrap
	if idArg := strings.TrimSpace(opts.TrapID); idArg != "" {
		found, err := lookupTrapFlexible(ctx, st, idArg)
		if err != nil {
			return nil, err
		}
		targetTraps = []core.IssuedTrap{*found}
	} else {
		active, err := st.ListTraps(ctx, "", true)
		if err != nil {
			return nil, err
		}
		if len(active) == 0 {
			return nil, errors.New("app: no active traps found; run kyuu trap plan first")
		}
		targetTraps = active
	}
	// Nobody calls KYUU about a fake login of the page.
	targetTraps = slices.DeleteFunc(targetTraps, func(t core.IssuedTrap) bool { return t.PluginID == traps.PluginIDLogin })
	if len(targetTraps) == 0 {
		return nil, errors.New("app: these decoys are tested on the page of " + g.commandLine("serve") + ", with Test")
	}

	explicitURL := strings.TrimSpace(opts.CallbackURL)
	var localSrv *httptest.Server
	ensureLocalReceiver := func() (string, error) {
		if localSrv != nil {
			return localSrv.URL, nil
		}
		reg := core.NewRegistry()
		if err := traps.RegisterAll(reg); err != nil {
			return "", err
		}
		rec, err := traps.NewReceiver(traps.ReceiverConfig{
			Store:         st,
			Registry:      reg,
			MinimalDetail: cfg.Notifiers.MinimalDetail,
			HMACSecret:    hmacSecret,
			Now:           g.Now,
		})
		if err != nil {
			return "", err
		}
		localSrv = httptest.NewServer(rec)
		return localSrv.URL, nil
	}
	defer func() {
		if localSrv != nil {
			localSrv.Close()
		}
	}()

	results := make([]traps.SelfTestResult, 0, len(targetTraps))
	var missed []core.SourceFailure // one per callback address
	listed := make(map[string]bool)
	listNotTested := func(address, reason string) {
		line := " Not tested · " + address + " · " + ui.SanitizeCopy(reason)
		if !listed[line] {
			listed[line] = true
			_, _ = fmt.Fprintln(g.stdout(), line)
		}
	}
	for _, trap := range targetTraps {
		base := explicitURL
		var skipped error
		if base == "" {
			if skipped = callbackNotContacted(trap.CallbackURL); skipped != nil {
				if base, err = ensureLocalReceiver(); err != nil {
					return results, err
				}
			}
		}
		probeTrap := trap
		if base != "" {
			if probeTrap.CallbackURL, err = rewriteTrapCallbackBase(trap.CallbackURL, base, trap); err != nil {
				return results, err
			}
		}

		res, err := traps.RunSelfTest(ctx, g.HTTPClient, st, probeTrap, hmacSecret)
		if err != nil {
			return results, err
		}
		if skipped != nil {
			f := core.NewSourceFailure(core.SourceKindCallback, callbackAddress(trap.CallbackURL), "", skipped)
			if !slices.Contains(missed, f) {
				missed = append(missed, f)
			}
			res.DefangedURL, res.NotTested = core.DefangURL(trap.CallbackURL), f.Error
			listNotTested(f.ID, f.Error)
			_, _ = fmt.Fprintf(g.stdout(), " Self-test passed · %s · local receiver · recorded as self_test\n", res.TrapID)
		} else {
			_, _ = fmt.Fprintf(g.stdout(), " Self-test passed · %s · HTTP %d · recorded as self_test (%s)\n",
				res.TrapID, res.StatusCode, res.DefangedURL)
		}
		results = append(results, res)

		protoResults, err := traps.RunProtocolSelfTest(ctx, st, trap, hmacSecret)
		if err != nil {
			return results, err
		}
		for _, pr := range protoResults {
			results = append(results, pr)
			listNotTested(pr.DefangedURL, pr.NotTested)
			_, _ = fmt.Fprintf(g.stdout(), " Self-test passed · %s · %s login · local listener · recorded as self_test\n",
				pr.TrapID, pr.Kind)
		}
	}
	if len(missed) > 0 {
		return results, &PartialAuditError{Task: "self-test", Failed: missed}
	}
	return results, nil
}

func lookupTrapFlexible(ctx context.Context, st *store.Store, query string) (*core.IssuedTrap, error) {
	q := strings.TrimSpace(query)
	if t, err := st.GetTrap(ctx, q); err == nil && t != nil {
		return t, nil
	}
	if t, err := st.GetTrapByToken(ctx, q); err == nil && t != nil {
		return t, nil
	}
	all, err := st.ListTraps(ctx, "", false)
	if err != nil {
		return nil, err
	}
	var matches []core.IssuedTrap
	for _, item := range all {
		if strings.HasPrefix(item.ID, q) || strings.HasPrefix(item.TokenID, q) {
			matches = append(matches, item)
		}
	}
	if len(matches) == 1 {
		return &matches[0], nil
	}
	if len(matches) > 1 {
		return nil, fmt.Errorf("app: ambiguous trap ID prefix %q", q)
	}
	return nil, fmt.Errorf("app: trap %q not found", q)
}

func rewriteTrapCallbackBase(existingURL, newBase string, trap core.IssuedTrap) (string, error) {
	nb, err := url.Parse(strings.TrimSpace(newBase))
	if err != nil || (nb.Scheme != "http" && nb.Scheme != "https") || nb.Host == "" {
		return "", fmt.Errorf("app: invalid --callback-url %q", newBase)
	}
	if _, ok := traps.CutCallbackPath(nb.Path); ok {
		return nb.String(), nil
	}
	if ex, err := url.Parse(strings.TrimSpace(existingURL)); err == nil && ex.Path != "" && ex.Path != "/" {
		nb.Path = strings.TrimRight(nb.Path, "/") + "/" + strings.TrimLeft(ex.Path, "/")
		return nb.String(), nil
	}
	sub := "internal"
	if trap.Tier == core.TrapTierExternal {
		sub = "external"
	}
	nb.Path = strings.TrimRight(nb.Path, "/") + traps.CallbackPath(sub, trap.TokenID)
	return nb.String(), nil
}

// callbackNotContacted returns why the self-test does not send its probe to rawURL, or nil when it does.
func callbackNotContacted(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return errors.New("the trap has no callback address")
	}
	hostLower := strings.ToLower(u.Hostname())
	if hostLower == "kyuu-canary.workers.dev" { // what v0.7.1 and before planned with when no address was set
		return errors.New("planned without an address of yours; run kyuu trap plan with --callback-url")
	}
	if strings.HasSuffix(hostLower, ".example") || strings.Contains(hostLower, ".example.") {
		return errors.New("contacted only with --callback-url")
	}
	if hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1" {
		conn, err := net.DialTimeout("tcp", u.Host, 150*time.Millisecond)
		if err != nil {
			return fmt.Errorf("%w; start kyuu serve", err)
		}
		_ = conn.Close()
	}
	return nil
}

// callbackAddress is the defanged scheme and host of a callback URL.
func callbackAddress(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	return core.DefangURL(u.Scheme + "://" + u.Host)
}

// canaryHMACSecret returns the secret that signs the reports of the decoys, or nil when kyuu.yaml names none. Without
// it a receiver takes any report for a signed one.
func canaryHMACSecret(cfg *core.Config, vault *security.Vault) ([]byte, error) {
	ref := strings.TrimSpace(cfg.Serve.CanaryHMACVaultRef)
	if ref == "" {
		return nil, nil
	}
	val, err := vault.Get(ref)
	if err != nil {
		return nil, fmt.Errorf("app: serve.canary_hmac_vault_ref: %w (kyuu vault set %s)", err, ref)
	}
	return []byte(strings.TrimSpace(val)), nil
}

// intrusionExplainer has the AI explain an intrusion, and prints it, before the channels get the alert.
type intrusionExplainer struct {
	explainer *llm.Explainer
	renderer  *ui.Renderer
	out       func(string)
	nowFn     func() time.Time
	ending    <-chan struct{} // closed when KYUU ends: alerts wait for no AI then
}

// explainBeforeAlert is how long an alert waits for the AI.
const explainBeforeAlert = 30 * time.Second

func (n *intrusionExplainer) explain(ctx context.Context, alert core.IntrusionAlert) core.IntrusionAlert {
	now := time.Now().UTC()
	if n.nowFn != nil {
		now = n.nowFn().UTC()
	}
	if n.explainer != nil && n.explainer.Enabled() {
		aiCtx, cancel := context.WithTimeout(ctx, explainBeforeAlert)
		explained := make(chan struct{})
		go func() {
			select {
			case <-n.ending: // nil in a test: this waits for the other
				cancel()
			case <-explained:
			}
		}()
		alert, _ = n.explainer.ExplainIntrusion(aiCtx, alert, now)
		close(explained)
		cancel()
	}
	n.out(n.renderer.RenderIntrusionAlert(alert))
	return alert
}

// notSentLine says that a message did not get through.
func notSentLine(err error) string {
	return " KYUU · notification not sent · " + core.SanitizeUntrustedText(err.Error(), 240)
}

// listenError says what to do when another program has the address. That is mostly KYUU itself.
func listenError(what, addr, flag string, err error) error {
	err = fmt.Errorf("app: %s %s: %w", what, addr, err)
	if !errors.Is(err, syscall.EADDRINUSE) {
		return err
	}
	return fmt.Errorf("%w. KYUU may already run: open http://%s, or choose another address with %s", err, addr, flag)
}

// RunServe serves until ctx is done. When kyuu.yaml names other servers or trusted login keys, it starts again with
// that file at the same address, or goes on with the old one when the new one does not work.
func RunServe(ctx context.Context, g GlobalOptions, opts ServeOptions) error {
	load := LoadEffectiveConfig
	if opts.Dashboard && !opts.Once {
		load = loadOptionalConfig // the console explains KYUU and how to connect the first server
	}
	cfg, err := load(g)
	if err != nil {
		return err
	}
	var works *core.Config // the last config that serve got to run with
	var read fileVersion   // of the config that KYUU changed to last
	var restored *restore  // the data comes from it, and serve did not get to run with that yet
	run := &serveRun{ready: func(addr, consoleAddr string) {
		if works = cfg; restored != nil {
			restored.end(g, nil)
			restored = nil
		}
		opts.ListenAddr, opts.DashboardAddr, opts.FlushRecon = addr, consoleAddr, false
	}}
	for {
		run.watch, run.next = &configWatch{load: load, uses: auditsOf(cfg), read: read}, nil
		err := serve(ctx, g, cfg, opts, run)
		switch {
		case restored != nil && err != nil:
			restored.back(g, err)
			cfg, restored = works, nil
		case run.next != nil:
			cfg, g.Passphrase, read = run.next.cfg, run.next.passphrase, run.next.read
			if r := run.next.restore; r != nil {
				if cfg = r.install(ctx, g, cfg, load); r.undo != nil {
					restored = r
				}
			}
		case err != nil && works != nil && cfg != works:
			_, _ = fmt.Fprintln(g.stdout(), configNotUsed(g, err))
			cfg = works
		default:
			return err
		}
	}
}

// serve starts an audit now and at every interval, the canary callback HTTP server (traps.Receiver),
// daily external ReconDigest push, and 90-day retention pruning with graceful shutdown.
func serve(ctx context.Context, g GlobalOptions, cfg *core.Config, opts ServeOptions, run *serveRun) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if strings.TrimSpace(opts.ListenAddr) != "" {
		cfg.Serve.ListenAddr = strings.TrimSpace(opts.ListenAddr)
	}
	if strings.TrimSpace(opts.Interval) != "" {
		cfg.Serve.AuditInterval = strings.TrimSpace(opts.Interval)
	}

	intervalDur, err := time.ParseDuration(cfg.Serve.AuditInterval)
	if err != nil || intervalDur <= 0 {
		return fmt.Errorf("app: invalid --interval duration %q", cfg.Serve.AuditInterval)
	}

	vault, passphrase, err := openVaultIfNeeded(g, cfg, false)
	if err != nil {
		return err
	}
	g.Passphrase = firstNonEmpty(passphrase, g.Passphrase) // every audit opens the vault again
	hmacSecret, err := canaryHMACSecret(cfg, vault)
	if err != nil {
		return err
	}

	release, err := holdState(cfg, false)
	if errors.Is(err, errServeRuns) {
		return errors.New("app: a backup is being restored into this data")
	}
	if err != nil {
		return store.OnFullDisk(upkeepDir(cfg), err)
	}
	defer release()
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	reg, cleanupIntel, err := BuildRegistry(withoutOwnChannel(cfg), vault, g.HTTPClient, g.ExtraPlugins)
	if err != nil {
		return err
	}
	defer cleanupIntel()
	own := newOwnChannel(g, cfg, envFallbackSecretGetter{vault: vault})

	var explainer *llm.Explainer
	if cfg.LLM.Enabled() {
		llmClient, err := llm.NewClient(cfg.LLM, vault, g.HTTPClient)
		if err != nil {
			return err
		}
		explainer = llm.NewExplainer(llm.ExplainerConfig{
			LLM:      cfg.LLM,
			Client:   llmClient,
			Store:    st,
			Vault:    vault,
			Registry: reg,
			Language: cfg.Notifiers.Language,
		})
	}

	renderer := NewRenderer(g, false)
	var outMu sync.Mutex
	writeOut := func(line string) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = fmt.Fprintln(g.stdout(), line)
	}

	notSent := func(err error) { writeOut(notSentLine(err)) }

	var keeper *upkeeper
	prune := func() error {
		days := keeper.retention(cfg)
		if ahead, err := st.ClockAhead(ctx, days, g.nowUTC()); err != nil || ahead {
			return err
		}
		_, err := st.PruneRetention(ctx, days, g.nowUTC())
		return err
	}
	if err := prune(); err != nil && !store.Passing(err) { // a full disk is no reason to watch nothing
		return err
	}

	// With a broken ledger, KYUU still ends what is in effect and puts nothing new there.
	ledger := security.OpenLedgerForRemoval(cfg.Storage.LedgerPath)
	if line := brokenLedger(ledger); line != "" {
		writeOut(strings.TrimSuffix(line, "\n"))
	}

	// checkRT compares the servers with the records. The actions of `kyuu enforce apply` need that without any
	// enforcement in kyuu.yaml too.
	blocks := newBlockBoard(g.nowUTC, append(slices.Clip(reg.Notifiers()), own), cfg.Notifiers.MinimalDetail, func(err error) {
		writeOut(" KYUU enforce · notification not sent · " + core.SanitizeUntrustedText(err.Error(), 240))
	})
	blocks.onPage = (opts.Dashboard || firstNonEmpty(opts.DashboardAddr, cfg.Dashboard.ListenAddr) != "") && (opts.DashboardInteractive || cfg.Dashboard.Interactive)
	enforceOpts := enforcementOptions{Vault: vault, Ledger: ledger, Notify: blocks.add, Host: opts.EnforcementChannel}
	checkRT, err := newEnforcementRuntime(g, cfg, enforceOpts)
	if err != nil {
		return err
	}
	defer checkRT.Close()
	if checkRT.crawlers != nil {
		writeOut(" KYUU enforce · KYUU_TARPIT_CRAWLER_RANGES is not in use · " + core.SanitizeUntrustedText(checkRT.crawlers.Error(), 200))
	}
	blocks.store = checkRT.store // --once closes st before the audit
	blocks.start(ctx, checkRT.enforcer)
	defer blocks.close() // after everything that acts has stopped

	var autoResponder *IntrusionAutoResponder
	if strings.TrimSpace(opts.AutoContain) != "" || strings.TrimSpace(opts.ForensicsDir) != "" || opts.OnAutoResponse != nil {
		respVault := vault
		if respVault == nil {
			respVault, _ = OpenVaultIfNeeded(g, cfg, true)
		}
		// --auto-contain auto is about whoever broke in. What the audits find still waits for a person.
		enforceOpts.Mode = core.EnforcementModeAuto
		intrusionRT, err := newEnforcementRuntime(g, cfg, enforceOpts)
		if err != nil {
			return err
		}
		defer intrusionRT.Close()
		autoResponder, err = NewIntrusionAutoResponder(IntrusionAutoResponderConfig{
			AutoContainMode: opts.AutoContain,
			ForensicsDir:    opts.ForensicsDir,
			AppConfig:       cfg,
			Vault:           respVault,
			Ledger:          ledger,
			HTTPClient:      g.HTTPClient,
			Enforcer:        intrusionRT.enforcer,
			Clock:           g.nowUTC,
			Out:             writeOut,
			OnCompleted:     opts.OnAutoResponse,
		})
		if err != nil {
			return err
		}
	}

	// Without a way to act on any server, the audits propose no action. The working mode can be chosen all the same: it
	// also says what the agents may do.
	var enforceRT *enforcementRuntime
	if cfg.EnforcementEnabled() {
		enforceRT = checkRT
	}
	var (
		dashMu    sync.RWMutex
		dashSrv   *dashboard.Server
		dashChats *dashboardChat
	)
	publishDashEvent := func(ev dashboard.StreamEvent) {
		dashMu.RLock()
		srv, chats := dashSrv, dashChats
		dashMu.RUnlock()
		if srv != nil {
			srv.PublishEvent(ev)
		}
		if chats != nil && ev.Kind == "intrusion" {
			chats.noticed()
		}
	}

	var enforceWG sync.WaitGroup
	defer enforceWG.Wait()
	logEnforcement := func(rep containment.EnforcementReport, err error) {
		for _, o := range rep.Outcomes {
			writeOut(renderEnforcementOutcome(o))
			publishDashEvent(dashboard.StreamEvent{
				Kind:     "enforcement_update",
				Target:   o.Record.TargetID,
				Severity: string(core.RiskMedium),
				Summary:  fmt.Sprintf("%s %s (%s)", o.Record.Kind, o.Record.Subject, o.Record.Status),
				Data: map[string]any{
					"action_id": o.Record.ID,
					"status":    string(o.Record.Status),
				},
			})
		}
		for _, e := range rep.Errors {
			writeOut(" KYUU enforce · error · " + core.SanitizeUntrustedText(e, 240))
		}
		if err != nil {
			writeOut(" KYUU enforce · error · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
	}
	sweepEnforcement := func(ctx context.Context, findings bool) {
		if findings && enforceRT != nil {
			logEnforcement(enforceRT.sweep(ctx))
		} else {
			logEnforcement(checkRT.enforcer.ExpireDue(ctx))
		}
		logEnforcement(containment.EnforcementReport{}, checkRT.enforcer.SettleAttacks(ctx))
	}

	var autoDefSvc *AutoDefenseService
	webhookOptIn := cfg.AutoDefense.WebhookEnabled || len(opts.AutoDefenseWebhookSecret) > 0
	autoDefEnabled := cfg.AutoDefense.Enabled ||
		opts.AutoDefend ||
		opts.AllowWAFModify ||
		opts.AllowFirewallHotDeploy ||
		strings.TrimSpace(opts.AutoDefenseMode) != ""
	// The logs that the command line names are read in any case. Without auto-defense KYUU only looks.
	onlyLooks := !autoDefEnabled && len(mergeNonEmptyPaths(opts.AccessLogPaths, opts.SSHLogPaths)) > 0
	wantAutoDefense := autoDefEnabled || webhookOptIn || onlyLooks
	if wantAutoDefense {
		adPolicy, err := anomaly.PolicyFromConfig(cfg.AutoDefense)
		if err != nil {
			return err
		}
		switch {
		case autoDefEnabled:
			adPolicy.Enabled = true
		case onlyLooks:
			adPolicy.Enabled, adPolicy.Mode = true, core.AutoDefenseModeObserve
			adPolicy.AllowWAFModify, adPolicy.AllowFirewallHotDeploy = false, false
		}
		if strings.TrimSpace(opts.AutoDefenseMode) != "" {
			parsedMode, err := ParseAutoDefenseMode(opts.AutoDefenseMode)
			if err != nil {
				return err
			}
			adPolicy.Mode = parsedMode
		}
		if opts.AllowWAFModify {
			adPolicy.AllowWAFModify = true
		}
		if opts.AllowFirewallHotDeploy {
			adPolicy.AllowFirewallHotDeploy = true
		}
		_, _, tarpitPoll, _ := cfg.AutoDefense.EffectiveTimings()
		logPoll := opts.LogPollInterval
		if logPoll <= 0 {
			logPoll, _ = cfg.AutoDefense.EffectiveLogPollInterval()
		}
		logStartAtEnd := true
		if opts.LogStartAtEnd != nil {
			logStartAtEnd = *opts.LogStartAtEnd
		}
		accessLogs := mergeNonEmptyPaths(opts.AccessLogPaths, cfg.AutoDefense.AccessLogPaths)
		sshLogs := mergeNonEmptyPaths(opts.SSHLogPaths, cfg.AutoDefense.SSHLogPaths)

		hdOpts := opts.AutoDefenseHotDeployOpts
		if hdOpts.Host == nil && opts.EnforcementChannel != nil {
			hdOpts.Host = opts.EnforcementChannel
		}
		adVault := vault
		if adVault == nil {
			adVault, _ = OpenVaultIfNeeded(g, cfg, false)
		}
		var webhookSecret []byte
		if webhookOptIn {
			webhookSecret = resolveAutoDefenseWebhookSecret(cfg, adVault, opts.AutoDefenseWebhookSecret)
		}
		autoDefSvc, err = NewAutoDefenseService(AutoDefenseServiceConfig{
			Global:             g,
			Config:             cfg,
			Store:              st,
			Vault:              adVault,
			Ledger:             ledger,
			Policy:             adPolicy,
			TarpitSnapshotPath: firstNonEmpty(opts.TarpitDBPath, cfg.AutoDefense.TarpitSnapshotPath),
			TarpitPollInterval: tarpitPoll,
			AccessLogPaths:     accessLogs,
			SSHLogPaths:        sshLogs,
			LogPollInterval:    logPoll,
			LogStartAtEnd:      logStartAtEnd,
			WebhookEnabled:     webhookOptIn,
			WebhookSecret:      webhookSecret,
			HotDeployOptions:   hdOpts,
			LLMClient:          opts.AutoDefenseLLMClient,
			Out:                writeOut,
			Notify:             blocks.add,
			TellLive: func(ctx context.Context, f core.Finding) error {
				writeOut(liveFindingLine(f))
				publishDashEvent(dashboard.StreamEvent{Kind: "info", Target: f.Asset.Host, Severity: string(f.Severity), Summary: f.Title})
				to := own.with(reg.Notifiers())
				if len(to) == 0 {
					return errNobodyToTell
				}
				disp := &notifiers.Dispatcher{MinimalDetail: cfg.Notifiers.MinimalDetail, Notifiers: to}
				sent, err := disp.Deliver(ctx, core.NotificationEvent{Kind: core.NotifyLiveFinding, MinimalDetail: cfg.Notifiers.MinimalDetail, Finding: &f})
				if len(sent) == 0 {
					return cmp.Or(err, errNobodyToTell)
				}
				if err != nil {
					notSent(err)
				}
				return nil
			},
			OnWakeCompleted: func(rec anomaly.WakeRecord) {
				publishDashEvent(dashboard.StreamEvent{
					Kind:     "anomaly_wake",
					Target:   firstNonEmpty(rec.Bundle.TargetID, rec.Bundle.Hostname, "local"),
					Severity: string(rec.Bundle.Severity),
					Summary:  fmt.Sprintf("Wake %s · %s", rec.Outcome(), firstNonEmpty(rec.Bundle.Summary, string(rec.Bundle.Category))),
					Data: map[string]any{
						"wake_id":  rec.WakeID,
						"category": string(rec.Bundle.Category),
						"status":   string(rec.Status),
					},
				})
				if opts.OnWakeCompleted != nil {
					opts.OnWakeCompleted(rec)
				}
			},
		})
		if err != nil {
			return err
		}
		defer func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = autoDefSvc.Stop(stopCtx)
		}()
	}

	// ownerRT carries out what a person decides in the console and in chat, about the blocks of auto-defense too.
	ownerRT := enforceRT
	if autoDefSvc != nil {
		if mode, acts := autoDefSvc.acts(); acts {
			ownerRT = checkRT
			if mode == core.AutoDefenseModeAuto && strings.TrimSpace(cfg.Enforcement.Mode) == "" {
				enforceOpts.Mode = mode // for a person who wants to be asked, and changes the mind
				if ownerRT, err = newEnforcementRuntime(g, cfg, enforceOpts); err != nil {
					return err
				}
				defer ownerRT.Close()
			}
		}
	}

	dashboardAddr := firstNonEmpty(opts.DashboardAddr, cfg.Dashboard.ListenAddr)
	enableDashboard := opts.Dashboard || dashboardAddr != ""
	var onIntrusionHook func(core.IntrusionAlert)
	if autoResponder != nil || enforceRT != nil || autoDefSvc != nil || enableDashboard {
		onIntrusionHook = func(alert core.IntrusionAlert) {
			publishDashEvent(dashboard.StreamEvent{
				Kind:     "intrusion",
				Target:   alert.Trap.Host,
				Severity: string(core.RiskIntrusion),
				Summary:  fmt.Sprintf("Decoy used on %s from %s", firstNonEmpty(alert.Trap.Host, "host"), firstNonEmpty(alert.Event.SourceIP, "unknown")),
				Data: map[string]any{
					"alert_id":  alert.ID,
					"source_ip": alert.Event.SourceIP,
					"plugin_id": alert.Trap.PluginID,
				},
			})
			if !blocksLogin(alert, g.nowUTC()) {
				return
			}
			if enforceRT != nil {
				enforceWG.Add(1)
				go func() {
					defer enforceWG.Done()
					logEnforcement(enforceRT.processIntrusion(ctx, alert))
				}()
			}
			if autoResponder != nil {
				_, _ = autoResponder.HandleIntrusion(ctx, alert)
			}
			if autoDefSvc != nil {
				autoDefSvc.SubmitTrapEvent(ctx, alert.Event, &alert)
			}
		}
	}

	loginsPlaced := make(chan struct{}, 1)
	handled := func(core.IntrusionAlert) bool { return false }
	receiver, err := traps.NewReceiver(traps.ReceiverConfig{
		Store:         st,
		Registry:      reg,
		Notifiers:     append(slices.Clip(reg.Notifiers()), own),
		Explain:       (&intrusionExplainer{explainer: explainer, renderer: renderer, out: writeOut, nowFn: g.Now, ending: ctx.Done()}).explain,
		OnNotSent:     notSent,
		Handled:       func(alert core.IntrusionAlert) bool { return handled(alert) },
		MinimalDetail: cfg.Notifiers.MinimalDetail,
		HMACSecret:    hmacSecret,
		Now:           g.Now,
		OnIntrusion:   onIntrusionHook,

		InferenceBaseURL: cfg.Traps.InferenceDecoy.KeyBaseURL(),
		OnEvent:          externalUseHook(ctx, autoDefSvc),
	})
	if err != nil {
		return err
	}

	// The decoy inference service shares the receiver too. Its captures expire also after it is turned off.
	if err := purgeInferenceCaptures(ctx, cfg, st, g.nowUTC()); err != nil && !store.Passing(err) {
		return err
	}
	inferenceAddr := cfg.Traps.InferenceDecoy.ServeAddr()
	var (
		inferenceSvc   *decoyinference.Service
		inferenceLines []string
	)
	if !opts.Once && inferenceAddr != "" {
		if inferenceSvc, inferenceLines, err = newInferenceService(ctx, g, cfg, vault, st, receiver, 0, writeOut); err != nil {
			return err
		}
		receiver.AttachInference(inferenceSvc)
	}

	// Postgres and SMTP decoy logins share the receiver, so they reach enforcement like HTTP decoys.
	pl := cfg.Traps.ProtocolListener
	decoyPGAddr := trapListenAddr(opts.PostgresAddr, pl.PostgresAddr, "")
	decoySMTPAddr := trapListenAddr(opts.SMTPAddr, pl.SMTPAddr, "")
	var decoyListener *traps.ProtocolListener
	if !opts.Once && (decoyPGAddr != "" || decoySMTPAddr != "") {
		decoyListener, err = traps.NewProtocolListener(traps.ListenerConfig{
			Receiver:   receiver,
			MaxConns:   pl.MaxConns,
			DailyBytes: pl.DailyBytes,
		})
		if err != nil {
			return err
		}
	}

	flushRecon := func(alwaysPrint bool) error {
		digest, err := traps.BuildReconDigest(ctx, st, g.nowUTC())
		if err != nil {
			return err
		}
		hasIntel := digest.TotalHits > 0 || len(digest.ValueUses) > 0
		if alwaysPrint || hasIntel {
			writeOut(renderer.RenderReconDigest(*digest))
		}
		if hasIntel && len(reg.Notifiers()) > 0 {
			disp := &notifiers.Dispatcher{
				MinimalDetail: cfg.Notifiers.MinimalDetail,
				Notifiers:     reg.Notifiers(),
			}
			return disp.Dispatch(ctx, core.NotificationEvent{
				Kind:          core.NotifyReconDigest,
				MinimalDetail: cfg.Notifiers.MinimalDetail,
				Recon:         digest,
			})
		}
		return nil
	}

	wafGate, err := newWAFGate(g, cfg, vault, ledger)
	if err != nil {
		return err
	}
	var wafSwept time.Time
	sweepWAF := func(ctx context.Context) {
		now := g.nowUTC()
		_, err := revokeExpiredWAFRules(ctx, cfg, wafGate, now)
		if wafGate.CanRemove() && now.Sub(wafSwept) >= time.Hour {
			wafSwept = now
			_, sweepErr := wafGate.RemoveForgotten(ctx, now)
			err = errors.Join(err, sweepErr)
		}
		if err != nil && ctx.Err() == nil {
			_, _ = fmt.Fprintf(g.stderr(), "Cloudflare expiry: %v\n", err)
		}
	}

	auditCtx, stopAudit := context.WithCancel(ctx)
	explains := &lateExplainer{ctx: auditCtx, ai: explainer, st: st, now: g.nowUTC, changed: func() {
		publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Findings explained"})
	}}
	defer func() {
		stopAudit()
		explains.wait()
	}()
	var cfWG sync.WaitGroup
	var cfRefresh *cloudflareRefresher
	if cfg.Cloudflare.Enabled {
		cfRefresh = &cloudflareRefresher{
			g:     g,
			cfg:   cfg,
			vault: vault,
			st:    st,
			say:   writeOut,
			changed: func() {
				publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Cloudflare attack data updated"})
			},
		}
	}
	hasSources := hasAuditSources(cfg)
	var outage auditOutage
	audits := &serveAudits{ctx: auditCtx, now: g.nowUTC, done: make(chan error, 1), run: func(ctx context.Context) error {
		if !hasSources {
			return nil
		}
		auditG, auditCfg := keeper.audit(g, cfg)
		report, err := RunAuditWithConfig(ctx, auditG, auditCfg, AuditOptions{OnlyNew: true, Quiet: true, NotSent: notSent, Unexplained: true, CountTold: true})
		if err != nil && report == nil && ctx.Err() == nil {
			disp := &notifiers.Dispatcher{MinimalDetail: cfg.Notifiers.MinimalDetail, Notifiers: reg.Notifiers()}
			noted, more := outage.record(ctx, st, disp, g.nowUTC(), err)
			err = stoppedAudit{errors.Join(err, more), noted}
		} else if report != nil {
			outage.told = false
		}
		// Refresh Cloudflare attack aggregates alongside audits; a failure never fails the audit.
		cfRefresh.refresh(ctx, true)
		return err
	}}
	var locked atomic.Bool // the terminal asks for the passphrase of a vault
	if !opts.Once && !isSample(cfg) {
		keeper = &upkeeper{g: g, cfg: cfg, st: st, audits: audits, own: own, choice: cfg.Upkeep, days: cfg.Storage.RetentionDays, wake: make(chan struct{}, 1), say: writeOut, tell: func(ctx context.Context, n core.UpkeepNotice) error {
			if len(reg.Notifiers()) == 0 {
				return nil
			}
			disp := &notifiers.Dispatcher{MinimalDetail: cfg.Notifiers.MinimalDetail, Notifiers: reg.Notifiers()}
			return disp.Dispatch(ctx, core.NotificationEvent{Kind: core.NotifyUpkeep, MinimalDetail: cfg.Notifiers.MinimalDetail, Upkeep: &n})
		}, changed: func() {
			publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "KYUU itself changed"})
		}, auditEvery: intervalDur, channels: func() []core.Notifier { return own.with(reg.Notifiers()) }}
		defer keeper.keep(cfg)
	}
	var consoleAudits dashboard.Audits // stays nil without sources: the console then offers no audit
	if hasSources {
		audits.state.First = true
		consoleAudits = audits
	}

	abuseSvc := newAbuseService(ctx, g, cfg, st, AbuseOptions{AccessLogs: opts.AccessLogPaths, SSHLogs: opts.SSHLogPaths}, writeOut, func() {
		publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Abuse reports changed"})
	})
	defer abuseSvc.Close()

	next := make(chan *serveConfig, 2) // the config to start again with: one of run.watch, one of the console
	var dashConsole *dashboardConsoleController
	if enableDashboard {
		dashboardInteractive := opts.DashboardInteractive || cfg.Dashboard.Interactive
		dashConsole = newDashboardConsoleController(dashboardConsoleConfig{
			ParentCtx:   ctx,
			Global:      g,
			Config:      cfg,
			Store:       st,
			Ledger:      ledger,
			EnforceRT:   ownerRT,
			Enforcer:    checkRT.enforcer,
			AutoDefSvc:  autoDefSvc,
			Interactive: dashboardInteractive,
			Publish:     publishDashEvent,
			Explain:     explains.start,
		})
		defer dashConsole.Close()

		var builtDash *dashboard.Server
		// A nil interface keeps the chat routes closed on a read-only console.
		var chat dashboard.ChatController
		if dashboardInteractive {
			dashChat, err := newDashboardChat(dashboardChatConfig{
				ParentCtx: ctx,
				Global:    g,
				Config:    cfg,
				Store:     st,
				Vault:     vault,
				Ledger:    ledger,
				EnforceRT: ownerRT,
				Enforcer:  checkRT.enforcer,
				Publish:   publishDashEvent,
				Explain:   explains.start,
				Abuse:     abuseSvc,
				Home:      func(ctx context.Context) (dashboard.HomeResponse, error) { return builtDash.Home(ctx) },
			})
			if err != nil {
				return err
			}
			defer dashChat.Close()
			chat = dashChat
			handled = dashChat.handled
			abuseSvc.writer = func() AbuseWriter {
				ai, _, err := dashChat.lead("")
				dashChat.dropSession("")
				if err != nil || ai == nil || ai.Client == nil {
					return nil
				}
				return NewAbuseWriter(ai.Client)
			}
			if keeper != nil {
				keeper.digestAI = func() (llm.Client, core.LLMConfig, error) {
					ai, limits, err := dashChat.lead("")
					dashChat.dropSession("")
					if err != nil || ai == nil {
						return nil, limits, err
					}
					return ai.Client, limits, nil
				}
			}
		}
		var (
			servers dashboard.ServerDesk
			cfDesk  dashboard.CloudflareDesk
			trust   dashboard.TrustDesk
			upkeeps dashboard.UpkeepDesk
			sites   dashboard.SiteDesk
		)
		if dashboardInteractive {
			desk := &siteDesk{ctx: ctx, st: st, ledger: ledger, dir: sitesDir(cfg), now: g.nowUTC,
				check: func(ctx context.Context, site string) (*seo.Report, error) { return seo.Check(ctx, site, nil) },
				coder: func(engine string) (llm.Client, error) {
					if c, ok := chat.(*dashboardChat); ok {
						return c.coder(engine)
					}
					return nil, nil
				},
				changed: func() { publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Sites changed"}) },
			}
			if isSample(cfg) {
				desk.sample()
			} else if err := desk.load(ctx); err != nil {
				return err
			}
			defer desk.Close()
			sites = desk
		}
		if dashboardInteractive && !isSample(cfg) {
			shared := &setupDesk{key: abuseSvc.key, g: g, cfg: cfg, st: st, load: run.watch.load, say: writeOut, restart: func(c *serveConfig) {
				select {
				case next <- c:
				default: // it starts again already, and then looks at kyuu.yaml
				}
			}, changed: func() {
				publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Server setup changed"})
			}}
			cfDesk = &cloudflareDesk{setupDesk: shared}
			trust = &trustDesk{shared}
			if keeper != nil {
				keeper.desk = shared
				upkeeps = keeper
			}
			if runtime.GOOS != "windows" { // its ssh cannot share a login
				desk := &serverDesk{setupDesk: shared, enforcer: checkRT.enforcer, placed: func() {
					select {
					case loginsPlaced <- struct{}{}:
					default:
					}
				}}
				desk.resume()
				desk.resumeDecoys(ctx)
				desk.resumeBring()
				go desk.watch(ctx)
				servers = desk
				if keeper != nil {
					keeper.setups = desk.unused
				}
			}
		}

		var dErr error
		builtDash, dErr = dashboard.NewServer(dashboard.Config{
			Store:             st,
			Vault:             vault,
			Ledger:            ledger,
			AuthTokenVaultRef: cfg.Dashboard.AuthTokenVaultRef,
			AppConfig:         cfg,
			Locale:            cfg.Dashboard.Locale,
			Theme:             cfg.Dashboard.Theme,
			Accent:            ui.AccentName(cfg.Dashboard.Accent),
			AccentStyle:       ui.AccentStyle(cfg.Dashboard.AccentStyle),
			Now:               g.Now,
			EnableInteractive: dashboardInteractive,
			Console:           dashConsole,
			Chat:              chat,
			Audits:            consoleAudits,
			Abuse:             abuseSvc,
			Servers:           servers,
			LoginDecoys:       loginDecoys(st, cfg, g.nowUTC),
			Cloudflare:        cfDesk,
			Sites:             sites,
			Trust:             trust,
			Upkeep:            upkeeps,
			Sample:            isSample(cfg),
			Locked:            locked.Load,
			Coverage:          autoDefSvc.coverage(keeper.coverage(resultStore{st, cfg})),
			OnUse:             noteConsoleUse(ctx, st, g.nowUTC),
			Command:           g.commandLine,
			Reverse:           net.DefaultResolver.LookupAddr,
			PicturesDir:       picturesDir(cfg),
			ZeroTrustEvaluator: func(eval core.EvalContext, fs []core.Finding) core.ZeroTrustScore {
				return ztv2.EvaluateAllLaws(ctx, eval, fs)
			},
		})
		if dErr != nil {
			return dErr
		}
		if keeper != nil {
			keeper.digestOf = builtDash.Digest
		}
		dashMu.Lock()
		dashSrv = builtDash
		if c, ok := chat.(*dashboardChat); ok {
			dashChats = c
			c.watch()
		}
		dashMu.Unlock()
	}

	var chatRuntime *chatopsRuntime
	if opts.ChatOps {
		chatRuntime, err = buildChatOpsRuntime(g, cfg, st, vault, ledger)
		if err != nil {
			return err
		}
		attachEnforcementCallbacks(chatRuntime, g, cfg, vault, ledger, ownerRT)
		chatRuntime.discord.Lost = func(err error) { writeOut(lostChat("Discord", err)) }
		chatRuntime.slack.Lost = func(err error) { writeOut(lostChat("Slack", err)) }
		defer func() {
			cancel()
			chatRuntime.discord.Close()
		}()
	}

	if opts.Once {
		sweepWAF(ctx)
		if strings.TrimSpace(cfg.Serve.ListenAddr) != "" {
			ln, err := net.Listen("tcp", cfg.Serve.ListenAddr)
			if err != nil {
				return fmt.Errorf("app: bind %s: %w", cfg.Serve.ListenAddr, err)
			}
			boundAddr := ln.Addr().String()
			_ = ln.Close()
			if opts.ReadyCh != nil {
				select {
				case opts.ReadyCh <- boundAddr:
				default:
				}
			}
			if enableDashboard && (dashboardAddr == "" || dashboardAddr == cfg.Serve.ListenAddr) && opts.DashboardReadyCh != nil {
				select {
				case opts.DashboardReadyCh <- boundAddr:
				default:
				}
			}
		}
		if enableDashboard && dashboardAddr != "" && dashboardAddr != cfg.Serve.ListenAddr {
			dLn, err := net.Listen("tcp", dashboardAddr)
			if err != nil {
				return fmt.Errorf("app: bind dashboard %s: %w", dashboardAddr, err)
			}
			dBound := dLn.Addr().String()
			_ = dLn.Close()
			if opts.DashboardReadyCh != nil {
				select {
				case opts.DashboardReadyCh <- dBound:
				default:
				}
			}
		}
		// A round that missed some sources still stored the rest: finish the cycle, then report it.
		var partialErr *PartialAuditError
		if hasAuditSources(cfg) {
			_ = st.Close()
			if _, err := RunAuditWithConfig(ctx, g, cfg, AuditOptions{OnlyNew: true, NotSent: notSent}); err != nil && !errors.As(err, &partialErr) {
				return err
			}
			st, err = store.Open(cfg.Storage.DBPath)
			if err != nil {
				return err
			}
			defer st.Close()
			cfRefresh.refreshWithStore(ctx, st, true)
		}
		sweepEnforcement(ctx, true)
		if opts.FlushRecon {
			if err := flushRecon(true); err != nil {
				return err
			}
		}
		if partialErr != nil {
			return partialErr
		}
		writeOut(fmt.Sprintf(" KYUU serve cycle complete · retention %d d", cfg.Storage.RetentionDays))
		return nil
	}

	ln, err := net.Listen("tcp", cfg.Serve.ListenAddr)
	if err != nil {
		return listenError("listen on", cfg.Serve.ListenAddr, "--listen", err)
	}
	var decoys decoyListeners
	if decoyListener != nil {
		if decoys, err = bindDecoyListeners(opts.DecoyListen, decoyPGAddr, decoySMTPAddr); err != nil {
			_ = ln.Close()
			return err
		}
		defer decoys.close()
	}
	var inferenceLn net.Listener
	if inferenceSvc != nil {
		if inferenceLn, err = net.Listen("tcp", inferenceAddr); err != nil {
			_ = ln.Close()
			return decoyListenError("inference", inferenceAddr, "traps.inference_decoy.listen_addr", err)
		}
		defer func() { _ = inferenceLn.Close() }()
	}
	boundAddr := ln.Addr().String()
	if opts.ReadyCh != nil {
		select {
		case opts.ReadyCh <- boundAddr:
		default:
		}
	}
	writeOut(fmt.Sprintf(" KYUU serve · listening on %s · interval %s", boundAddr, cfg.Serve.AuditInterval))
	if ownerRT != nil {
		writeOut(enforceModeLine(ctx, cfg, ownerRT))
	}
	if decoyListener != nil {
		for _, line := range decoyListenLines(ctx, " KYUU serve · decoy logins", decoys.addrs(), st, hmacSecret) {
			writeOut(line)
		}
	}
	if inferenceSvc != nil {
		writeOut(" KYUU serve · decoy inference on " + inferenceLn.Addr().String() + " · " + inferenceLines[0])
		for _, line := range inferenceLines[1:] {
			writeOut(line)
		}
	}

	if opts.FlushRecon {
		if err := flushRecon(true); err != nil {
			writeOut(" KYUU serve · error · " + core.SanitizeUntrustedText(err.Error(), 240))
		}
	}

	if autoDefSvc != nil {
		autoDefSvc.Start(ctx)
		writeOut(fmt.Sprintf(" KYUU auto-defense · enabled=%t · mode=%s · waf_modify=%t · firewall_hot_deploy=%t",
			autoDefSvc.Stats().Enabled, autoDefSvc.Stats().Mode, autoDefSvc.Stats().AllowWAFModify, autoDefSvc.Stats().AllowFirewallDeploy))
	} else if len(mergeNonEmptyPaths(cfg.AutoDefense.AccessLogPaths, cfg.AutoDefense.SSHLogPaths)) > 0 {
		writeOut(" KYUU auto-defense · off, logs not read · set auto_defense.enabled to true")
	}

	separateDashboard := enableDashboard && dashboardAddr != "" && dashboardAddr != cfg.Serve.ListenAddr
	var dLn net.Listener
	if separateDashboard {
		if dLn, err = net.Listen("tcp", dashboardAddr); err != nil {
			_ = ln.Close()
			return listenError("listen dashboard on", dashboardAddr, "--dashboard-addr", err)
		}
	} else if enableDashboard && strangersCall(cfg, chatRuntime != nil, webhookOptIn) && strings.TrimSpace(cfg.Dashboard.AuthTokenVaultRef) == "" {
		if dLn, err = listenBeside(ln.Addr()); err != nil {
			_ = ln.Close()
			return fmt.Errorf("app: the console needs a port that nobody calls from the internet, set dashboard.listen_addr: %w", err)
		}
		separateDashboard = true
	}
	primaryHandler := buildServeHTTPHandler(receiver, dashSrv, !separateDashboard, chatRuntime, autoDefSvc)
	if separateDashboard && strangersCall(cfg, chatRuntime != nil, webhookOptIn) && isLoopbackRemoteAddr(dLn.Addr().String()) {
		primaryHandler = leadToConsole(dLn.Addr().String(), primaryHandler)
	}

	httpSrv := &http.Server{
		Handler:           primaryHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext:       dashboard.ConnContext,
	}
	errCh := make(chan error, 4)
	go func() {
		if sErr := httpSrv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			errCh <- sErr
		}
	}()

	// Decoy login handlers finish before serve returns: they may still start enforcement.
	decoyCtx, stopDecoys := context.WithCancel(ctx)
	var decoyWG sync.WaitGroup
	defer decoyWG.Wait()
	defer stopDecoys()
	decoys.serve(decoyCtx, &decoyWG, decoyListener, errCh)
	serveInferenceDecoy(decoyCtx, &decoyWG, inferenceSvc, inferenceLn, errCh)
	if !isSample(cfg) {
		logins := &loginWatch{g: g, targets: cfg.Targets, st: st, receiver: receiver, logins: newLoginReader(g, vault), say: writeOut, placed: loginsPlaced, changed: func() {
			publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Decoys changed"})
		}, renew: func() (loginReader, bool) {
			vault, err := abuseSvc.key.open(cfg, "", false)
			return newLoginReader(g, vault), err == nil
		}}
		decoyWG.Go(func() { logins.run(decoyCtx) })
	}

	var dashHTTPSrv *http.Server
	var activeDashAddr string
	if enableDashboard {
		activeDashAddr = boundAddr
		httpSrv.RegisterOnShutdown(dashSrv.CloseStreams)
		if separateDashboard {
			activeDashAddr = dLn.Addr().String()
			dashHTTPSrv = &http.Server{
				Handler:           dashSrv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
				ConnContext:       dashboard.ConnContext,
			}
			go func() {
				if dServeErr := dashHTTPSrv.Serve(dLn); dServeErr != nil && !errors.Is(dServeErr, http.ErrServerClosed) {
					errCh <- dServeErr
				}
			}()
		}
		if opts.DashboardReadyCh != nil {
			select {
			case opts.DashboardReadyCh <- activeDashAddr:
			default:
			}
		}
		if cfg.Notifiers.MinimalDetail {
			writeOut(fmt.Sprintf(" KYUU dashboard · http://%s · minimal detail references kyuu show <id> and /findings/<id>", activeDashAddr))
		} else {
			writeOut(fmt.Sprintf(" KYUU dashboard · http://%s", activeDashAddr))
		}
		if !hasSources && blocks.onPage {
			writeOut(" KYUU serve · no servers yet · open the page to connect one")
		} else if !hasSources {
			writeOut(" KYUU serve · no servers yet · " + g.commandLine("init") + " connects one")
		}
	}

	if chatRuntime != nil {
		if cfg.ChatOps.Slack.Enabled {
			writeOut(" KYUU chatops · Slack Socket Mode outbound session active")
			go func() {
				sErr := chatRuntime.slack.RunSocketMode(ctx)
				switch {
				case errors.Is(sErr, chatops.ErrSlackRefused): // a token that was reset does not end the rest
					writeOut(" KYUU chatops · no connection to Slack · " + core.SanitizeUntrustedText(sErr.Error(), 200))
				case sErr != nil && !errors.Is(sErr, context.Canceled):
					errCh <- sErr
				}
			}()
		}
		if cfg.ChatOps.Discord.Enabled {
			writeOut(" KYUU chatops · Discord Gateway outbound session active")
			go func() {
				dErr := chatRuntime.discord.RunGateway(ctx)
				switch {
				case errors.Is(dErr, chatops.ErrDiscordRefused): // a token that was reset does not end the rest
					writeOut(" KYUU chatops · no connection to Discord · " + core.SanitizeUntrustedText(dErr.Error(), 200))
				case dErr != nil && !errors.Is(dErr, context.Canceled):
					errCh <- dErr
				}
			}()
		}
	}

	auditTicker := time.NewTicker(intervalDur)
	defer auditTicker.Stop()
	cfTicker := time.NewTicker(cloudflareRefreshInterval)
	defer cfTicker.Stop()
	dailyTicker := time.NewTicker(24 * time.Hour)
	defer dailyTicker.Stop()

	// The servers are read beside this loop, one round at a time: one that does not answer holds up nothing else.
	sweepCtx, stopSweeps := context.WithCancel(ctx)
	defer stopSweeps()
	audited := make(chan struct{}, 1)
	enforceWG.Go(func() {
		minute := time.NewTicker(time.Minute)
		defer minute.Stop()
		renewals := time.NewTicker(checkRT.sweepInterval())
		defer renewals.Stop()
		sweepEnforcement(sweepCtx, true)
		for {
			select {
			case <-sweepCtx.Done():
				return
			case <-minute.C:
				sweepEnforcement(sweepCtx, false)
			case <-renewals.C:
				sweepEnforcement(sweepCtx, true)
			case <-audited:
				sweepEnforcement(sweepCtx, true)
			}
		}
	})

	finishAudit := func(err error) {
		if err != nil {
			for _, line := range serveAuditErrorLines(err) {
				writeOut(line)
			}
			publishDashEvent(dashboard.StreamEvent{
				Kind:     "info",
				Severity: string(core.RiskMedium),
				Summary:  "Delta audit incomplete",
			})
		} else if hasSources {
			publishDashEvent(dashboard.StreamEvent{
				Kind:     "audit_complete",
				Severity: string(core.RiskPass),
				Summary:  "Delta audit completed",
			})
		}
		if autoDefSvc != nil {
			if fs, fErr := st.ListFindings(ctx, store.FindingFilter{ActiveOnly: true}); fErr == nil {
				autoDefSvc.SubmitFindings(ctx, fs)
			}
			if cfFacts, cErr := st.ListFacts(ctx, "", "cloudflare.security_event_correlation"); cErr == nil {
				autoDefSvc.SubmitFacts(ctx, cfFacts)
			}
		}
		select {
		case audited <- struct{}{}:
		default:
		}
		explains.start()
		if keeper != nil {
			keeper.audited(ctx)
		}
	}

	shutdownAll := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stopAudit()
		stopDecoys()
		if autoDefSvc != nil {
			_ = autoDefSvc.Stop(shutCtx)
		}
		for _, srv := range []*http.Server{httpSrv, dashHTTPSrv} {
			if srv != nil && srv.Shutdown(shutCtx) != nil {
				_ = srv.Close()
			}
		}
		sent := make(chan struct{})
		go func() {
			decoyWG.Wait() // an open login is on record, and an alert, once it is over
			receiver.Close()
			close(sent)
		}()
		select {
		case <-sent:
		case <-shutCtx.Done():
		}
		audits.wait(shutCtx)
		cfWG.Wait()
	}

	run.ready(boundAddr, activeDashAddr)
	go sendUnsent(ctx, receiver)
	audits.start()
	cfWG.Go(func() { _ = st.DropEdgeEvents(auditCtx) })
	cfWG.Go(func() { // Cloudflare can answer late, or never: neither the console nor an audit waits for it
		minute := time.NewTicker(time.Minute)
		defer minute.Stop()
		for {
			sweepWAF(auditCtx)
			select {
			case <-auditCtx.Done():
				return
			case <-minute.C:
			}
			if autoDefSvc != nil {
				_ = autoDefSvc.ExpireWAF(auditCtx)
			}
		}
	})
	if keeper != nil {
		keeper.start(ctx, vault)
		defer func() {
			cancel()
			keeper.stop()
		}()
	}
	watch := run.watch // run gets another one when serve starts again
	go func() {
		c := watch.next(ctx, g, abuseSvc.key, writeOut, func(asks bool) {
			locked.Store(asks)
			publishDashEvent(dashboard.StreamEvent{Kind: "info", Summary: "Passphrase prompt in the terminal"})
		})
		select {
		case next <- c:
		case <-ctx.Done():
		}
	}()

	for {
		select {
		case <-ctx.Done():
			shutdownAll()
			return nil
		case run.next = <-next:
			shutdownAll()
			return nil
		case sErr := <-errCh:
			shutdownAll()
			return sErr
		case <-auditTicker.C:
			if keeper == nil || keeper.woke.mayAudit(g.nowUTC()) {
				audits.start()
			}
		case <-cfTicker.C:
			if cfRefresh != nil {
				cfWG.Go(func() { cfRefresh.refresh(auditCtx, false) })
			}
		case err := <-audits.done:
			audits.finish(err)
			if ctx.Err() == nil {
				finishAudit(err)
			}
		case <-dailyTicker.C:
			_ = prune()
			cfWG.Go(func() { _ = st.DropEdgeEvents(auditCtx) })
			_ = purgeInferenceCaptures(ctx, cfg, st, g.nowUTC())
			_ = flushRecon(false)
		}
	}
}

// auditOutage records that audits stopped, and sends one message per outage.
type auditOutage struct {
	told bool // while the store takes no notes, as on a full disk
}

// record keeps that an audit stopped with err. The store still has the results of an earlier audit, which must not pass for
// those of this one. noted reports whether the store took that.
func (o *auditOutage) record(ctx context.Context, st *store.Store, disp *notifiers.Dispatcher, now time.Time, err error) (noted bool, _ error) {
	stopped := []core.SourceFailure{core.NewSourceFailure(core.SourceKindAudit, "", "", err)}
	due, storeErr := false, st.ReplaceFailedSources(ctx, stopped, nil)
	if storeErr == nil {
		due, storeErr = st.FailedSourcesToNotify(ctx)
	}
	if storeErr != nil {
		due = !o.told
	}
	noted = storeErr == nil
	if !due || len(disp.Notifiers) == 0 {
		return noted, storeErr
	}
	sent, err := disp.Deliver(ctx, core.NotificationEvent{
		Kind:          core.NotifyAuditSummary,
		MinimalDetail: disp.MinimalDetail,
		Report:        &core.AuditReport{GeneratedAt: now, FailedSources: stopped},
	})
	if len(sent) > 0 {
		o.told = true
		if noted {
			storeErr = st.MarkFailedSourcesNotified(ctx)
		}
	}
	return noted, errors.Join(storeErr, err)
}

// serveAuditErrorLines renders an audit error for the serve log: one line per failed
// source, or one line when the round did not complete.
func serveAuditErrorLines(err error) []string {
	var partial *PartialAuditError
	if errors.As(err, &partial) {
		lines := make([]string, 0, len(partial.Failed))
		for _, f := range partial.Failed {
			lines = append(lines, serveSourceFailedLine(f))
		}
		return lines
	}
	return []string{" KYUU serve · audit failed · " + ui.SanitizeCopy(core.SourceErrorText(err.Error()))}
}

func serveSourceFailedLine(f core.SourceFailure) string {
	return " KYUU serve · source failed · " + ui.SanitizeCopy(f.Label()) + " · " + ui.SanitizeCopy(core.SourceErrorText(f.Error))
}

// strangersCall reports whether decoys on servers, the buttons of Slack and Discord, or programs that report anomalies call
// kyuu serve itself. A proxy or a forwarded port then leads from the internet to its address, and it can make every visitor
// look like somebody on this computer.
func strangersCall(cfg *core.Config, chat, anomalies bool) bool {
	d := cfg.ChatOps.Discord
	if anomalies || chat && cmp.Or(cfg.ChatOps.Slack.SigningSecretVaultRef, d.PublicKeyHex, d.PublicKeyVaultRef) != "" {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Serve.CanaryCallbackURL))
	return err == nil && u.Hostname() != "" && !isLoopbackRemoteAddr(u.Hostname()) && !strings.EqualFold(u.Hostname(), "localhost")
}

// listenBeside takes the first free port after that of addr, on this computer only.
func listenBeside(addr net.Addr) (net.Listener, error) {
	_, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, err
	}
	first, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	var ln net.Listener
	for n := first + 1; n <= first+10; n++ {
		if ln, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n))); err == nil {
			return ln, nil
		}
	}
	return nil, err
}

// leadToConsole sends the browser of this computer on to the console, which had this address before it got its own.
func leadToConsole(console string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Path == "/" || r.URL.Path == "/levels" || strings.HasPrefix(r.URL.Path, "/findings/")
		if page && r.Method == http.MethodGet && dashboard.OnThisComputer(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "http://"+console+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func buildServeHTTPHandler(receiver http.Handler, dashSrv *dashboard.Server, mountDashboard bool, chatRuntime *chatopsRuntime, autoDefSvc *AutoDefenseService) http.Handler {
	if (!mountDashboard || dashSrv == nil) && chatRuntime == nil && autoDefSvc == nil {
		return receiver
	}
	dashHandler := http.Handler(nil)
	if mountDashboard && dashSrv != nil {
		dashHandler = dashSrv.Handler()
	}
	autoDefHandler := http.Handler(nil)
	if autoDefSvc != nil {
		autoDefHandler = autoDefSvc.HTTPHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if autoDefHandler != nil && (p == "/_kyuu/anomalies" || p == "/_kyuu/auto-defense/status") {
			autoDefHandler.ServeHTTP(w, r)
			return
		}
		if chatRuntime != nil && (p == "/slack/interactions" || p == "/slack" || p == "/discord/interactions" || p == "/discord") {
			chatRuntime.handler.ServeHTTP(w, r)
			return
		}
		if _, isCallback := traps.CutCallbackPath(p); isCallback || strings.HasPrefix(p, "/_kyuu/") || p == "/api/v1/traps/callback" {
			receiver.ServeHTTP(w, r)
			return
		}
		if dashHandler != nil {
			dashHandler.ServeHTTP(w, r)
			return
		}
		receiver.ServeHTTP(w, r)
	})
}

var fakeEnvKeyPattern = regexp.MustCompile(`INTERNAL_VAULT_API_KEY=(\S+)`)

// demoTransport routes the simulated callbacks through the real receiver without
// opening a listener or resolving the reserved demo hostname.
type demoTransport struct{ receiver http.Handler }

func (d demoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	in := req.Clone(req.Context())
	if in.Body == nil {
		in.Body = http.NoBody
	}
	in.RemoteAddr = "127.0.0.1:0"
	in.RequestURI = in.URL.RequestURI()
	recorder := httptest.NewRecorder()
	d.receiver.ServeHTTP(recorder, in)
	resp := recorder.Result()
	resp.Request = req
	return resp, nil
}

// RunDemo launches the out-of-the-box 3-host target lab walkthrough using golden fixtures
// (or prints/launches demo/docker-compose.yml when --docker is selected).
func RunDemo(ctx context.Context, g GlobalOptions, opts DemoOptions) (*DemoResult, error) {
	if opts.Team {
		return runTeamDemo(ctx, g, opts)
	}
	out := g.stdout()
	renderer := NewRenderer(g, false)

	if opts.Docker {
		composePath := ResolveDemoComposePath()
		_, _ = fmt.Fprintln(out, " KYUU demo target lab · Docker Compose")
		_, _ = fmt.Fprintf(out, "   Compose file  %s\n", composePath)
		_, _ = fmt.Fprintf(out, "   Start         docker compose -f %s up -d\n", composePath)
		_, _ = fmt.Fprintf(out, "   Stop          docker compose -f %s down -v\n", composePath)

		if os.Getenv("KYUU_DEMO_LAUNCH_DOCKER") == "1" {
			if dockerBin, err := exec.LookPath("docker"); err == nil {
				cmd := exec.CommandContext(ctx, dockerBin, "compose", "-f", composePath, "up", "-d")
				cmd.Stdout = out
				cmd.Stderr = g.stderr()
				if err := cmd.Run(); err != nil {
					return nil, fmt.Errorf("app: docker compose up failed: %w", err)
				}
			}
		}
		return &DemoResult{}, nil
	}

	workDir := strings.TrimSpace(opts.WorkDir)
	cleanupWork := func() {}
	if workDir == "" {
		tmp, err := os.MkdirTemp("", "kyuu-demo-work-*")
		if err != nil {
			return nil, err
		}
		workDir = tmp
		cleanupWork = func() { _ = os.RemoveAll(tmp) }
	} else {
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			return nil, err
		}
	}
	defer cleanupWork()

	fixturesDir, cleanupFixtures, err := resolveDemoFixturesDir(strings.TrimSpace(opts.WorkDir))
	if err != nil {
		return nil, err
	}
	defer cleanupFixtures()

	intelDir, cleanupIntel, err := resolveIntelDir(nil, strings.TrimSpace(opts.WorkDir))
	if err != nil {
		return nil, err
	}
	defer cleanupIntel()

	rawMF, err := os.ReadFile(filepath.Join(fixturesDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("app: read demo manifest.json: %w", err)
	}
	var mf struct {
		ReferenceTime string `json:"reference_time"`
		TrustedConfig struct {
			GitHubUsers    []string `json:"github_users"`
			TrustedSSHKeys []struct {
				PublicKey   string `json:"public_key"`
				Fingerprint string `json:"fingerprint"`
			} `json:"trusted_ssh_keys"`
		} `json:"trusted_config"`
		Hosts []struct {
			ID         string `json:"id"`
			PublicIP   string `json:"public_ip"`
			FixtureDir string `json:"fixture_dir"`
		} `json:"hosts"`
	}
	if err := json.Unmarshal(rawMF, &mf); err != nil {
		return nil, fmt.Errorf("app: parse demo manifest.json: %w", err)
	}

	refNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if ts, err := time.Parse(time.RFC3339, mf.ReferenceTime); err == nil {
		refNow = ts.UTC()
	}

	demoGlobal := g
	demoGlobal.ConfigPath = filepath.Join(workDir, "kyuu.yaml")
	demoGlobal.Passphrase = "kyuu-demo-ephemeral-passphrase"
	demoGlobal.Now = func() time.Time { return refNow }

	cfg := core.DefaultConfig()
	anchorStoragePaths(&cfg, demoGlobal.ConfigPath)
	cfg.Storage.IntelDir = intelDir
	cfg.ExternalView.Mode = core.ExternalViewExternalProbe
	cfg.Trust.GitHubUsers = mf.TrustedConfig.GitHubUsers
	for _, tk := range mf.TrustedConfig.TrustedSSHKeys {
		cfg.Trust.TrustedSSHPublicKeys = append(cfg.Trust.TrustedSSHPublicKeys, tk.PublicKey)
		cfg.Trust.TrustedSSHKeyFingerprints = append(cfg.Trust.TrustedSSHKeyFingerprints, tk.Fingerprint)
	}
	for _, h := range mf.Hosts {
		cfg.Targets = append(cfg.Targets, core.TargetConfig{
			ID:          h.ID,
			Name:        h.ID,
			Type:        core.TargetTypeFixture,
			PublicIP:    h.PublicIP,
			FixturePath: filepath.Join(fixturesDir, h.FixtureDir),
		})
	}

	vault, err := OpenVaultIfNeeded(demoGlobal, &cfg, true)
	if err != nil {
		return nil, err
	}
	hmacHex, err := randomHexBytes(32)
	if err != nil {
		return nil, err
	}
	if err := vault.Set("canary_hmac_secret", hmacHex); err != nil {
		return nil, err
	}
	cfg.Serve.CanaryHMACVaultRef = "canary_hmac_secret"
	if err := core.SaveConfig(demoGlobal.ConfigPath, &cfg); err != nil {
		return nil, err
	}

	// Force offline GitHubKeysCollector during demo so synthetic fixture runs never depend on internet access.
	origExtra := demoGlobal.ExtraPlugins
	demoGlobal.ExtraPlugins = func(reg *core.Registry) error {
		if col, ok := reg.Collector(identity.CollectorIDGitHubKeys); ok {
			if ghc, ok := col.(*identity.GitHubKeysCollector); ok {
				ghc.Offline = true
			}
		}
		if origExtra != nil {
			return origExtra(reg)
		}
		return nil
	}

	report, err := RunAuditWithConfig(ctx, demoGlobal, &cfg, AuditOptions{
		NoNotify: true,
		Quiet:    true,
	})
	if err != nil {
		return nil, err
	}

	// Render Audit Summary (3 hosts, Zero trust 47/100 · 3/6, Top 5 push slice + +10).
	_, _ = fmt.Fprintln(out, renderer.RenderAuditSummary(*report))

	// Render full 15-finding ranked inventory.
	_, _ = fmt.Fprintf(out, "\n Findings · %d detected\n", len(report.Findings))
	printFindings(out, report.Findings)

	// Render 3 recommended trap placements.
	_, _ = fmt.Fprintf(out, "\n Recommended traps · %s\n", placementCount(len(report.TrapCandidates)))
	for i, tc := range report.TrapCandidates {
		_, _ = fmt.Fprintf(out, " %d. %-8s  %-18s  %-7s  %s\n",
			i+1, tc.Tier, tc.PluginID, tc.Host, ui.SanitizeCopy(tc.Location))
	}

	result := &DemoResult{
		WorkDir: workDir,
		Report:  report,
	}

	if !opts.SimulateIntrusion {
		return result, nil
	}

	// Full intrusion & two-tier canary simulation walkthrough.
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()

	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}

	trapReg := core.NewRegistry()
	if err := traps.RegisterAll(trapReg); err != nil {
		return nil, err
	}

	hmacBytes := []byte(hmacHex)
	simNow := time.Now().UTC()
	var capturedIntrusions []core.IntrusionAlert
	var intrMu sync.Mutex
	rec, err := traps.NewReceiver(traps.ReceiverConfig{
		Store:         st,
		Registry:      trapReg,
		MinimalDetail: false,
		HMACSecret:    hmacBytes,
		Now:           func() time.Time { return time.Now().UTC() },
		OnIntrusion: func(a core.IntrusionAlert) {
			intrMu.Lock()
			capturedIntrusions = append(capturedIntrusions, a)
			intrMu.Unlock()
		},
	})
	if err != nil {
		return nil, err
	}
	const callbackURL = "https://demo.invalid"
	client := &http.Client{Transport: demoTransport{receiver: rec}}

	planner, err := traps.NewPlanner(trapReg, st, ledger)
	if err != nil {
		return nil, err
	}
	bundle, err := planner.Plan(ctx, traps.PlanOptions{
		Actor:         "demo-operator",
		Candidates:    report.TrapCandidates,
		CallbackURL:   callbackURL,
		HMACSecretRef: cfg.Serve.CanaryHMACVaultRef,
		Now:           simNow,
	})
	if err != nil {
		return nil, err
	}
	bundleDir := filepath.Join(workDir, "trap-bundles", bundle.ID)
	if err := writeFullTrapBundle(bundleDir, bundle); err != nil {
		return nil, err
	}
	result.Bundle = bundle
	_, _ = fmt.Fprintf(out, "\n Trap bundle planned · %s · %d files\n", bundle.ID, len(bundle.Files))

	// Locate internal fake_env trap and external proxy_route trap from issued bundle.
	var internalTrap core.IssuedTrap
	var externalTrap core.IssuedTrap
	for _, t := range bundle.Traps {
		if t.PluginID == traps.PluginIDFakeEnv && internalTrap.ID == "" {
			internalTrap = t
		}
		if t.PluginID == traps.PluginIDProxyRoute && externalTrap.ID == "" {
			externalTrap = t
		}
	}
	if internalTrap.ID == "" && len(bundle.Traps) > 0 {
		internalTrap = bundle.Traps[0]
	}

	// 1. Authenticated self-test -> verified as self_test, zero false red alert, zero recon pollution.
	stRes, err := traps.RunSelfTest(ctx, client, st, internalTrap, hmacBytes)
	if err != nil {
		return nil, err
	}
	result.SelfTest = &stRes
	_, _ = fmt.Fprintf(out, "\n Self-test · %s · HTTP %d · self_test excluded from alerts and recon\n",
		stRes.TrapID, stRes.StatusCode)

	// 2. External decoy route hits -> aggregated silently into daily ReconDigest (zero INTRUSION alerts).
	if externalTrap.ID != "" {
		extProbes := []struct {
			ip      string
			asn     int
			org     string
			country string
			route   string
		}{
			{"198.51.100.81", 14061, "DigitalOcean", "US", "/.env"},
			{"198.51.100.82", 14061, "DigitalOcean", "US", "/.env"},
			{"203.0.113.199", 24940, "Hetzner Online", "DE", "/backup/"},
		}
		for idx, p := range extProbes {
			payload, _ := json.Marshal(map[string]any{
				"schema_version": "1.0",
				"event_id":       fmt.Sprintf("demo_recon_%d", idx+1),
				"timestamp":      simNow.Add(-time.Duration(10-idx) * time.Minute).Format(time.RFC3339),
				"tier":           "external",
				"decoy_kind":     "proxy_decoy_route",
				"decoy_id":       externalTrap.TokenID,
				"self_test":      false,
				"source": map[string]any{
					"ip":              p.ip,
					"asn":             p.asn,
					"as_organization": p.org,
					"country":         p.country,
				},
				"user_agent": "Mozilla/5.0 (compatible; Masscan/1.3)",
				"request_summary": map[string]any{
					"method": "GET",
					"path":   p.route,
					"host":   "app.acme.example",
				},
			})
			tsSec := strconv.FormatInt(simNow.Unix(), 10)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURL+"/_kyuu/webhook", bytes.NewReader(payload))
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Kyuu-Timestamp", tsSec)
			req.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(hmacBytes, tsSec, payload))
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			_ = resp.Body.Close()
		}
	}

	digest, err := traps.BuildReconDigest(ctx, st, simNow.Add(1*time.Minute))
	if err != nil {
		return nil, err
	}
	result.ReconDigest = digest
	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, renderer.RenderReconDigest(*digest))

	// 3. Internal decoy credential actively used by intruder -> immediate INTRUSION alert card.
	fakeKey := "svc_live_" + internalTrap.TokenID + "_demo"
	for _, bf := range bundle.Files {
		if m := fakeEnvKeyPattern.FindStringSubmatch(bf.Content); len(m) == 2 {
			fakeKey = m[1]
			break
		}
	}
	intrPayload, _ := json.Marshal(map[string]any{
		"schema_version": "1.0",
		"event_id":       "demo_intrusion_01",
		"timestamp":      simNow.Format(time.RFC3339),
		"tier":           "internal",
		"decoy_kind":     "fake_env",
		"decoy_id":       internalTrap.TokenID,
		"self_test":      false,
		"source": map[string]any{
			"ip":              "198.51.100.44",
			"asn":             64512,
			"as_organization": "Transit-Edge-Net",
			"country":         "NL",
		},
		"user_agent": "python-requests/2.31.0",
		"credential_used": map[string]any{
			"prefix": fakeKey[:min(16, len(fakeKey))],
			"sha256": secrets.HashSecretValue(fakeKey),
			"source": "authorization_bearer",
		},
		"request_summary": map[string]any{
			"method": "POST",
			"path":   traps.CallbackPath("internal", internalTrap.TokenID) + "/sync",
			"host":   "vault.acme.internal",
		},
	})
	tsSec := strconv.FormatInt(simNow.Unix(), 10)
	intrReq, err := http.NewRequestWithContext(ctx, http.MethodPost, callbackURL+"/_kyuu/webhook", bytes.NewReader(intrPayload))
	if err != nil {
		return nil, err
	}
	intrReq.Header.Set("Content-Type", "application/json")
	intrReq.Header.Set("X-Kyuu-Timestamp", tsSec)
	intrReq.Header.Set("X-Kyuu-Signature", traps.SignWorkerPayload(hmacBytes, tsSec, intrPayload))
	intrResp, err := client.Do(intrReq)
	if err != nil {
		return nil, err
	}
	_ = intrResp.Body.Close()

	intrMu.Lock()
	var finalAlert *core.IntrusionAlert
	if len(capturedIntrusions) > 0 {
		cp := capturedIntrusions[len(capturedIntrusions)-1]
		finalAlert = &cp
	}
	intrMu.Unlock()
	if finalAlert == nil {
		return nil, errors.New("app: expected internal decoy trigger to produce IntrusionAlert")
	}
	result.IntrusionAlert = finalAlert

	_, _ = fmt.Fprintln(out)
	_, _ = fmt.Fprintln(out, renderer.RenderIntrusionAlert(*finalAlert))

	return result, nil
}
