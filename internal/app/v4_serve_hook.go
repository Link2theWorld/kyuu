package app

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// IntrusionAutoResponderConfig configures the canary INTRUSION auto-freeze & auto-contain pipeline for `kyuu serve`.
type IntrusionAutoResponderConfig struct {
	AutoContainMode    string
	ForensicsDir       string
	ContainmentDir     string
	AppConfig          *core.Config
	Vault              *security.Vault
	Ledger             *security.Ledger
	HTTPClient         *http.Client
	SSHRunner          target.SSHRunner
	ContainmentPolicy  *containment.Policy
	ContainmentDrivers *containment.Drivers
	CommandRunner      containment.CommandRunner
	Clock              func() time.Time
	Out                func(string)
	OnCompleted        func(IntrusionResponseSummary)
}

// IntrusionResponseSummary reports the forensic bundle freeze receipt and containment outcome for a canary INTRUSION event.
type IntrusionResponseSummary struct {
	AlertID        string                       `json:"alert_id"`
	TargetID       string                       `json:"target_id"`
	ForensicBundle *agents.ForensicBundleSummary `json:"forensic_bundle,omitempty"`
	Containment    *containment.ResponseOutcome `json:"containment,omitempty"`
}

// IntrusionAutoResponder automatically freezes a cryptographic DFIR evidence bundle FIRST and invokes
// containment.Engine.RespondToIntrusion whenever an internal Tier-1 canary triggers a confirmed INTRUSION alert.
type IntrusionAutoResponder struct {
	mu          sync.Mutex
	cfg         *core.Config
	mode        containment.Mode
	forensics   *V4ForensicsProvider
	engine      *containment.Engine
	clock       func() time.Time
	out         func(string)
	onCompleted func(IntrusionResponseSummary)

	activeFreeze *containment.FreezeReceipt
}

// NewIntrusionAutoResponder validates the requested containment mode and constructs a thread-safe IntrusionAutoResponder.
func NewIntrusionAutoResponder(opts IntrusionAutoResponderConfig) (*IntrusionAutoResponder, error) {
	mode, err := ParseContainmentMode(opts.AutoContainMode)
	if err != nil {
		return nil, err
	}
	clock := opts.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}

	baseStateDir := ".kyuu"
	if opts.AppConfig != nil && strings.TrimSpace(opts.AppConfig.Storage.DBPath) != "" {
		baseStateDir = filepath.Dir(opts.AppConfig.Storage.DBPath)
	}
	forensicsDir := strings.TrimSpace(opts.ForensicsDir)
	if forensicsDir == "" {
		forensicsDir = filepath.Join(baseStateDir, "forensics")
	}
	containmentDir := strings.TrimSpace(opts.ContainmentDir)
	if containmentDir == "" {
		containmentDir = filepath.Join(baseStateDir, "containment")
	}

	sshCol := buildV4SSHCollector(V4ProviderOptions{
		Vault:      opts.Vault,
		HTTPClient: opts.HTTPClient,
		SSHRunner:  opts.SSHRunner,
	}, clock)

	fProv := &V4ForensicsProvider{
		OutputDir:    forensicsDir,
		Vault:        opts.Vault,
		Ledger:       opts.Ledger,
		HTTPClient:   opts.HTTPClient,
		SSHCollector: sshCol,
		Clock:        clock,
		Config:       opts.AppConfig,
		snapshots:    make(map[string]forensics.Snapshot),
		byTargetID:   make(map[string]string),
	}

	policy := containment.DefaultPolicy()
	if opts.ContainmentPolicy != nil {
		policy = *opts.ContainmentPolicy
	}
	policy.Mode = mode
	policy.RequireForensicFreeze = true

	var drv containment.Drivers
	if opts.ContainmentDrivers != nil {
		drv = *opts.ContainmentDrivers
	} else {
		runner := opts.CommandRunner
		if runner == nil {
			runner = containment.NewExecCommandRunner()
		}
		drv = containment.Drivers{
			Firewall:  containment.NewLocalFirewallDriver(policy, runner),
			Container: containment.NewLocalContainerDriver(policy, runner),
			Account:   containment.NewLocalAccountDriver(policy),
		}
	}

	resp := &IntrusionAutoResponder{
		cfg:         opts.AppConfig,
		mode:        mode,
		forensics:   fProv,
		clock:       clock,
		out:         opts.Out,
		onCompleted: opts.OnCompleted,
	}

	eng, err := containment.NewEngine(containment.EngineConfig{
		Policy:    policy,
		Freezer:   containment.ForensicFreezerFunc(resp.freezeBeforeContain),
		Drivers:   drv,
		Ledger:    opts.Ledger,
		BundleDir: containmentDir,
		Actor:     "kyuu-serve-auto-contain",
		Clock:     clock,
	})
	if err != nil {
		return nil, err
	}
	resp.engine = eng
	return resp, nil
}

// Engine returns the underlying containment.Engine so callers can inspect active actions, expire TTLs, or Rollback.
func (r *IntrusionAutoResponder) Engine() *containment.Engine {
	return r.engine
}

func (r *IntrusionAutoResponder) freezeBeforeContain(ctx context.Context, freq containment.FreezeRequest) (containment.FreezeReceipt, error) {
	if r.activeFreeze != nil && r.activeFreeze.BundleID != "" {
		return *r.activeFreeze, nil
	}
	bundle, err := r.freezeTargetBundle(ctx, freq.TargetID, freq.Host, freq.Reason, nil)
	if err != nil {
		return containment.FreezeReceipt{}, err
	}
	return containment.FreezeReceipt{
		BundleID:    bundle.BundleID,
		MerkleRoot:  bundle.MerkleRoot,
		BundlePath:  bundle.BundlePath,
		CompletedAt: bundle.SealedAt,
	}, nil
}

// HandleIntrusion freezes a cryptographic forensic bundle FIRST (including the canary TrapTriggerEvent in the UTC timeline)
// and then invokes containment.Engine.RespondToIntrusion.
func (r *IntrusionAutoResponder) HandleIntrusion(ctx context.Context, alert core.IntrusionAlert) (*IntrusionResponseSummary, error) {
	if alert.Severity != core.RiskIntrusion || alert.Event.SelfTest || alert.Event.PublicScanner ||
		alert.Event.Tier == core.TrapTierExternal || alert.Trap.Tier == core.TrapTierExternal {
		return nil, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	targetID := firstNonEmpty(alert.Trap.TargetID, alert.Event.Host, alert.Trap.Host, "local")
	host := firstNonEmpty(alert.Event.Host, alert.Trap.Host, targetID)
	reason := firstNonEmpty(alert.Title, "internal canary INTRUSION auto-freeze")
	contain := containmentTarget(targetID, r.resolveAlertTargetSpec(targetID, host))

	bundleSummary, freezeErr := r.freezeTargetBundle(ctx, targetID, host, reason, []core.TrapTriggerEvent{alert.Event})
	if freezeErr != nil {
		r.activeFreeze = nil
		// Engine.RespondToIntrusion will invoke freezeBeforeContain and enforce RequireForensicFreeze failure handling & ledger logging.
		out, err := r.engine.RespondToIntrusion(ctx, contain, alert)
		return &IntrusionResponseSummary{
			AlertID:     alert.ID,
			TargetID:    targetID,
			Containment: out,
		}, err
	}

	r.activeFreeze = &containment.FreezeReceipt{
		BundleID:    bundleSummary.BundleID,
		MerkleRoot:  bundleSummary.MerkleRoot,
		BundlePath:  bundleSummary.BundlePath,
		CompletedAt: bundleSummary.SealedAt,
	}
	defer func() { r.activeFreeze = nil }()

	outcome, err := r.engine.RespondToIntrusion(ctx, contain, alert)
	summary := IntrusionResponseSummary{
		AlertID:        alert.ID,
		TargetID:       targetID,
		ForensicBundle: &bundleSummary,
		Containment:    outcome,
	}

	if r.out != nil {
		r.out(renderIntrusionAutoResponseLine(summary))
	}
	if r.onCompleted != nil {
		r.onCompleted(summary)
	}
	return &summary, err
}

func (r *IntrusionAutoResponder) freezeTargetBundle(
	ctx context.Context,
	targetID string,
	host string,
	reason string,
	trapEvents []core.TrapTriggerEvent,
) (agents.ForensicBundleSummary, error) {
	tSpec := r.resolveAlertTargetSpec(targetID, host)
	snap, _, _, err := r.forensics.CaptureRawSnapshot(ctx, tSpec)
	if err != nil {
		return agents.ForensicBundleSummary{}, err
	}
	analysis := forensics.AnalyzeSnapshotWithConfig(snap, nil, trapEvents, r.cfg)
	analysis.Findings = remediation.AttachRemediations(nil, analysis.Findings, nil)

	sealed, err := forensics.SealEvidenceBundle(forensics.BundleOptions{
		TargetID:       tSpec.TargetID,
		OutputDir:      r.forensics.OutputDir,
		Snapshot:       snap,
		Analysis:       &analysis,
		Vault:          r.forensics.Vault,
		EncryptAtRest:  false,
		Ledger:         r.forensics.Ledger,
		CollectorActor: "kyuu-serve-intrusion-hook",
		ChainOfCustody: map[string]string{
			"trigger": "canary_intrusion_alert",
			"reason":  core.SanitizeUntrustedText(reason, 160),
		},
	})
	if err != nil {
		return agents.ForensicBundleSummary{}, err
	}

	return agents.ForensicBundleSummary{
		BundleID:        sealed.BundleID,
		BundlePath:      sealed.BundlePath,
		MerkleRoot:      sealed.MerkleRoot,
		ManifestSHA256:  sealed.ManifestSHA256,
		Ed25519PubKeyFP: sealed.PubKeyFingerprint,
		SignatureHex:    sealed.SignatureHex,
		Encrypted:       sealed.Encrypted,
		LedgerAnchored:  sealed.LedgerEntry != nil,
		SealedAt:        sealed.Manifest.SealedAt,
		Timeline:        convertTimelineToAgents(sealed.Analysis.Timeline),
		Findings:        sealed.Analysis.Findings,
	}, nil
}

func (r *IntrusionAutoResponder) resolveAlertTargetSpec(targetID, host string) agents.TargetSpec {
	if r.cfg != nil {
		for _, tc := range r.cfg.Targets {
			if tc.ID == targetID || tc.Name == targetID || (host != "" && (tc.Host == host || tc.ID == host)) {
				cfgCopy := *r.cfg
				cfgCopy.Targets = []core.TargetConfig{tc}
				switch tc.Type {
				case core.TargetTypeFixture:
					return agents.TargetSpec{
						Raw:       tc.FixturePath,
						TargetID:  tc.ID,
						Kind:      agents.TargetKindFixture,
						Host:      firstNonEmpty(tc.Host, tc.ID),
						LocalPath: tc.FixturePath,
						Config:    &cfgCopy,
					}
				case core.TargetTypeLocal:
					return agents.TargetSpec{
						Raw:       tc.LocalRoot,
						TargetID:  tc.ID,
						Kind:      agents.TargetKindLocal,
						Host:      firstNonEmpty(tc.Host, tc.ID),
						LocalPath: tc.LocalRoot,
						Config:    &cfgCopy,
					}
				case core.TargetTypeSSH:
					return agents.TargetSpec{
						Raw:      tc.Host,
						TargetID: tc.ID,
						Kind:     agents.TargetKindSSH,
						Host:     tc.Host,
						Port:     tc.SSHPort,
						SSHUser:  tc.SSHUser,
						Config:   &cfgCopy,
					}
				}
			}
		}
	}

	if spec, err := target.Resolve(firstNonEmpty(host, targetID)); err == nil {
		return convertTargetSpecToAgents(spec, r.cfg)
	}
	return agents.TargetSpec{
		Raw:      firstNonEmpty(targetID, host, "local"),
		TargetID: firstNonEmpty(targetID, "local"),
		Kind:     agents.TargetKindDomain,
		Host:     firstNonEmpty(host, targetID, "local"),
		Config:   r.cfg,
	}
}

func renderIntrusionAutoResponseLine(s IntrusionResponseSummary) string {
	bundleID := ""
	merkle := ""
	if s.ForensicBundle != nil {
		bundleID = s.ForensicBundle.BundleID
		if len(s.ForensicBundle.MerkleRoot) >= 16 {
			merkle = s.ForensicBundle.MerkleRoot[:16]
		} else {
			merkle = s.ForensicBundle.MerkleRoot
		}
	}
	mode, notRun := "", ""
	total, executed := 0, 0
	if s.Containment != nil {
		mode = string(s.Containment.Mode)
		total = len(s.Containment.Actions)
		for _, a := range s.Containment.Actions {
			if a.Status == containment.StatusExecuted {
				executed++
			} else if notRun == "" && a.NotRun != "" {
				notRun = " · " + a.NotRun
			}
		}
	}
	return fmt.Sprintf(" KYUU auto-response · bundle=%s (merkle=%s) · containment=%s (%d of %d action(s) executed)%s",
		ui.SanitizeCopy(bundleID), ui.SanitizeCopy(merkle), mode, executed, total, ui.SanitizeCopy(notRun))
}
