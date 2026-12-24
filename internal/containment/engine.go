package containment

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

// Canonical Audit Ledger action names emitted by the containment engine.
const (
	LedgerActionFreezeCompleted     = "containment.freeze_completed"
	LedgerActionFreezeFailed        = "containment.freeze_failed"
	LedgerActionRejectedSafetyGuard = "containment.rejected_safety_guard"
	LedgerActionDrafted             = "containment.drafted"
	LedgerActionExecuted            = "containment.executed"
	LedgerActionRolledBack          = "containment.rolled_back"
)

// ActionStatus tracks the lifecycle outcome of an evaluated containment action.
type ActionStatus string

const (
	StatusRejectedSafetyGuard ActionStatus = "rejected_safety_guard"
	StatusDrafted             ActionStatus = "drafted"
	StatusSimulated           ActionStatus = "simulated"
	StatusExecuted            ActionStatus = "executed"
	StatusFailed              ActionStatus = "failed"
	StatusRolledBack          ActionStatus = "rolled_back"
	StatusExpiredRevoked      ActionStatus = "expired_revoked"
)

// Target is the server an incident was found on.
type Target struct {
	ID string
	// Here is true when KYUU read that server as the machine it runs on. The engine changes no other.
	Here bool
}

// errLeftToPerson means that the automatic mode drafts an action and does not run it.
var errLeftToPerson = errors.New("not done automatically")

// FreezeRequest carries incident context into ForensicFreezer.FreezeBeforeContain.
type FreezeRequest struct {
	IncidentID  string            `json:"incident_id"`
	TargetID    string            `json:"target_id"`
	Host        string            `json:"host,omitempty"`
	Trigger     string            `json:"trigger"`
	Reason      string            `json:"reason"`
	AlertID     string            `json:"alert_id,omitempty"`
	FindingIDs  []string          `json:"finding_ids,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	RequestedAt time.Time         `json:"requested_at"`
}

// FreezeReceipt records the sealed evidence bundle produced by ForensicFreezer before mutation.
type FreezeReceipt struct {
	BundleID    string    `json:"bundle_id"`
	MerkleRoot  string    `json:"merkle_root"`
	BundlePath  string    `json:"bundle_path"`
	CompletedAt time.Time `json:"completed_at"`
}

// ForensicFreezer seals volatile host/container evidence (conntrack, /proc, docker diff) before containment mutates state.
type ForensicFreezer interface {
	FreezeBeforeContain(ctx context.Context, req FreezeRequest) (FreezeReceipt, error)
}

// ForensicFreezerFunc adapts an ordinary function into a ForensicFreezer.
type ForensicFreezerFunc func(ctx context.Context, req FreezeRequest) (FreezeReceipt, error)

func (f ForensicFreezerFunc) FreezeBeforeContain(ctx context.Context, req FreezeRequest) (FreezeReceipt, error) {
	return f(ctx, req)
}

// Drivers aggregates the pluggable execution backends wired into an Engine.
type Drivers struct {
	Firewall  FirewallDriver
	Container ContainerDriver
	Account   AccountDriver
	Edge      EdgeMitigationDriver
}

// EngineConfig configures an emergency containment Engine.
type EngineConfig struct {
	Policy    Policy
	Freezer   ForensicFreezer
	Drivers   Drivers
	Ledger    *security.Ledger
	BundleDir string
	Actor     string
	Clock     func() time.Time
}

// ActionRecord captures the validation, script-drafting, execution, or rollback state of one containment action.
type ActionRecord struct {
	ActionID           string                 `json:"action_id"`
	IncidentID         string                 `json:"incident_id"`
	Kind               ActionKind             `json:"kind"`
	Target             string                 `json:"target"`
	Summary            string                 `json:"summary"`
	Status             ActionStatus           `json:"status"`
	Mode               Mode                   `json:"mode"`
	Driver             string                 `json:"driver,omitempty"`
	EdgeDriver         string                 `json:"edge_driver,omitempty"`
	RollbackToken      string                 `json:"rollback_token,omitempty"`
	ForensicBundleID   string                 `json:"forensic_bundle_id,omitempty"`
	ForensicMerkleRoot string                 `json:"forensic_merkle_root,omitempty"`
	RejectReason       string                 `json:"reject_reason,omitempty"`
	NotRun             string                 `json:"not_run,omitempty"` // why the automatic mode left the action to a person
	Error              string                 `json:"error,omitempty"`
	ExecutedAt         *time.Time             `json:"executed_at,omitempty"`
	ExpiresAt          *time.Time             `json:"expires_at,omitempty"`
	RolledBackAt       *time.Time             `json:"rolled_back_at,omitempty"`
	RolledBackBy       string                 `json:"rolled_back_by,omitempty"`
	Commands           [][]string             `json:"commands,omitempty"`
	RollbackCommands   [][]string             `json:"rollback_commands,omitempty"`
	BlockIP            *BlockIPSpec           `json:"block_ip,omitempty"`
	Container          *ContainerActionSpec   `json:"container,omitempty"`
	Account            *AccountQuarantineSpec `json:"account,omitempty"`
	Spec               ActionSpec             `json:"-"`
}

// ResponseOutcome summarizes the end-to-end result of evaluating an intrusion alert or critical compromise finding batch.
type ResponseOutcome struct {
	IncidentID     string           `json:"incident_id"`
	TargetID       string           `json:"target_id"`
	Mode           Mode             `json:"mode"`
	Eligible       bool             `json:"eligible"`
	SkipReason     string           `json:"skip_reason,omitempty"`
	FreezeExecuted bool             `json:"freeze_executed"`
	FreezeReceipt  *FreezeReceipt   `json:"freeze_receipt,omitempty"`
	FreezeError    string           `json:"freeze_error,omitempty"`
	Actions        []ActionRecord   `json:"actions,omitempty"`
	Bundle         *EmergencyBundle `json:"bundle,omitempty"`
	Warnings       []string         `json:"warnings,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
}

type trackedAction struct {
	record      ActionRecord
	spec        ActionSpec
	receipt     DriverReceipt
	edgeApplied bool
	edgeReceipt DriverReceipt
}

// Engine coordinates trigger eligibility, forensic-freeze-before-contain ordering, anti-lockout policy validation,
// deterministic script bundle generation, TTL expiry, rollback, and tamper-evident Audit Ledger logging.
type Engine struct {
	mu          sync.Mutex
	policy      Policy
	freezer     ForensicFreezer
	drivers     Drivers
	ledger      *security.Ledger
	bundleDir   string
	actor       string
	clock       func() time.Time
	seq         atomic.Uint64
	byActionID  map[string]*trackedAction
	byToken     map[string]string
	actionOrder []string
}

// NewEngine validates cfg.Policy and constructs a ready containment Engine.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if err := cfg.Policy.Validate(); err != nil {
		return nil, err
	}
	actor := strings.TrimSpace(cfg.Actor)
	if actor == "" {
		actor = "kyuu-containment"
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	return &Engine{
		policy:     cfg.Policy,
		freezer:    cfg.Freezer,
		drivers:    cfg.Drivers,
		ledger:     cfg.Ledger,
		bundleDir:  strings.TrimSpace(cfg.BundleDir),
		actor:      actor,
		clock:      clock,
		byActionID: make(map[string]*trackedAction),
		byToken:    make(map[string]string),
	}, nil
}

// Policy returns the Engine's configured containment Policy.
func (e *Engine) Policy() Policy {
	return e.policy
}

func (e *Engine) now() time.Time {
	return e.clock().UTC()
}

// RespondToIntrusion evaluates a high-confidence canary IntrusionAlert, freezes forensic evidence first,
// enforces anti-lockout guards, generates contain.sh/rollback.sh, and executes stop-bleeding containment when in ModeAutoContain.
func (e *Engine) RespondToIntrusion(ctx context.Context, target Target, alert core.IntrusionAlert) (*ResponseOutcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := e.now()
	if id := alert.Trap.TargetID; id != "" && id != target.ID {
		target = Target{ID: id}
	}
	targetID := firstNonEmpty(target.ID, alert.Event.Host, alert.Trap.Host, "local")
	target.ID = targetID
	incidentID := e.nextIncidentID("intrusion", firstNonEmpty(alert.ID, alert.Event.ID, targetID), now)

	eligible, skipReason := evaluateIntrusionEligibility(alert)
	if !eligible {
		return &ResponseOutcome{
			IncidentID: incidentID,
			TargetID:   targetID,
			Mode:       e.policy.EffectiveMode(),
			Eligible:   false,
			SkipReason: skipReason,
			CreatedAt:  now,
		}, nil
	}

	candidates := e.extractIntrusionCandidates(alert)
	freezeReq := FreezeRequest{
		IncidentID:  incidentID,
		TargetID:    targetID,
		Host:        firstNonEmpty(alert.Event.Host, alert.Trap.Host),
		Trigger:     "intrusion_alert",
		Reason:      core.SanitizeUntrustedText(firstNonEmpty(alert.Title, "Internal canary intrusion alert"), 160),
		AlertID:     alert.ID,
		Metadata:    map[string]string{"trap_id": alert.Trap.ID, "event_id": alert.Event.ID},
		RequestedAt: now,
	}

	return e.executePipeline(ctx, incidentID, target, freezeReq, candidates, now)
}

// RespondToCriticalFindings evaluates findings for active intrusion or opted-in critical active compromise,
// runs ForensicFreezer.FreezeBeforeContain first, validates candidates against Policy, drafts scripts, and executes approved actions.
func (e *Engine) RespondToCriticalFindings(ctx context.Context, target Target, findings []core.Finding) (*ResponseOutcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := e.now()
	cleanTarget := firstNonEmpty(strings.TrimSpace(target.ID), "local")
	target.ID = cleanTarget

	var qualifying []core.Finding
	var findingIDs []string
	host := ""
	for _, f := range findings {
		if isFindingEligible(f, e.policy) {
			qualifying = append(qualifying, f)
			findingIDs = append(findingIDs, f.ShortID())
			if host == "" && strings.TrimSpace(f.Asset.Host) != "" {
				host = strings.TrimSpace(f.Asset.Host)
			}
		}
	}

	incidentSeed := cleanTarget
	if len(findingIDs) > 0 {
		incidentSeed += ":" + strings.Join(findingIDs, ",")
	}
	incidentID := e.nextIncidentID("findings", incidentSeed, now)

	if len(qualifying) == 0 {
		return &ResponseOutcome{
			IncidentID: incidentID,
			TargetID:   cleanTarget,
			Mode:       e.policy.EffectiveMode(),
			Eligible:   false,
			SkipReason: "no qualifying INTRUSION or opted-in active CRITICAL compromise findings",
			CreatedAt:  now,
		}, nil
	}

	var candidates []ActionSpec
	for _, f := range qualifying {
		candidates = append(candidates, e.extractFindingCandidates(f)...)
	}

	freezeReq := FreezeRequest{
		IncidentID:  incidentID,
		TargetID:    cleanTarget,
		Host:        host,
		Trigger:     "critical_findings",
		Reason:      fmt.Sprintf("%d active compromise finding(s) detected", len(qualifying)),
		FindingIDs:  findingIDs,
		RequestedAt: now,
	}

	return e.executePipeline(ctx, incidentID, target, freezeReq, candidates, now)
}

// ExecuteActions runs explicit typed ActionSpec candidates through the mandatory Forensic Freeze -> Policy Guard -> Bundle & Driver pipeline.
func (e *Engine) ExecuteActions(ctx context.Context, target Target, reason string, candidates []ActionSpec) (*ResponseOutcome, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := e.now()
	cleanTarget := firstNonEmpty(strings.TrimSpace(target.ID), "local")
	target.ID = cleanTarget
	incidentID := e.nextIncidentID("plan", cleanTarget+":"+reason, now)

	freezeReq := FreezeRequest{
		IncidentID:  incidentID,
		TargetID:    cleanTarget,
		Trigger:     "explicit_plan",
		Reason:      core.SanitizeUntrustedText(firstNonEmpty(reason, "explicit emergency containment plan"), 160),
		RequestedAt: now,
	}
	return e.executePipeline(ctx, incidentID, target, freezeReq, candidates, now)
}

func (e *Engine) executePipeline(
	ctx context.Context,
	incidentID string,
	target Target,
	freezeReq FreezeRequest,
	rawCandidates []ActionSpec,
	now time.Time,
) (*ResponseOutcome, error) {
	mode := e.policy.EffectiveMode()
	targetID := target.ID
	policy := e.policy
	if !target.Here {
		policy.UIDLookup = nil // the accounts of this machine say nothing about another
	}
	outcome := &ResponseOutcome{
		IncidentID: incidentID,
		TargetID:   targetID,
		Mode:       mode,
		Eligible:   true,
		CreatedAt:  now,
	}

	// STEP 2: FORENSIC FREEZE FIRST — strictly precedes any firewall, container, or account mutation!
	var bundleID, merkleRoot string
	if e.freezer != nil {
		receipt, err := e.freezer.FreezeBeforeContain(ctx, freezeReq)
		if err != nil {
			outcome.FreezeError = err.Error()
			_ = e.appendLedger(LedgerActionFreezeFailed, targetID, map[string]string{
				"incident_id": incidentID,
				"trigger":     freezeReq.Trigger,
				"mode":        string(mode),
				"error":       core.SanitizeUntrustedText(err.Error(), 160),
			})
			if e.policy.RequireForensicFreeze && !e.policy.AllowContainOnFreezeError {
				return outcome, fmt.Errorf("%w: %v", ErrForensicFreezeFailed, err)
			}
			outcome.Warnings = append(outcome.Warnings, "forensic freeze failed; proceeding due to policy override")
		} else {
			outcome.FreezeExecuted = true
			outcome.FreezeReceipt = &receipt
			bundleID = receipt.BundleID
			merkleRoot = receipt.MerkleRoot
			if err := e.appendLedger(LedgerActionFreezeCompleted, targetID, map[string]string{
				"incident_id":          incidentID,
				"trigger":              freezeReq.Trigger,
				"bundle_id":            receipt.BundleID,
				"forensic_bundle_id":   receipt.BundleID,
				"bundle_path":          receipt.BundlePath,
				"merkle_root":          receipt.MerkleRoot,
				"forensic_merkle_root": receipt.MerkleRoot,
			}); err != nil {
				return outcome, err
			}
		}
	} else if e.policy.RequireForensicFreeze && !e.policy.AllowContainOnFreezeError && mode == ModeAutoContain {
		outcome.FreezeError = ErrForensicFreezerRequired.Error()
		_ = e.appendLedger(LedgerActionFreezeFailed, targetID, map[string]string{
			"incident_id": incidentID,
			"trigger":     freezeReq.Trigger,
			"mode":        string(mode),
			"error":       ErrForensicFreezerRequired.Error(),
		})
		return outcome, ErrForensicFreezerRequired
	}

	// STEP 3: VALIDATE EVERY CANDIDATE ACTION AGAINST POLICY ANTI-LOCKOUT GUARDS.
	candidates := deduplicateCandidates(rawCandidates)
	var approvedSpecs []ActionSpec
	var approvedIndices []int

	for _, spec := range candidates {
		actionID := e.nextActionID(incidentID, spec)
		rec := buildBaseRecord(actionID, incidentID, mode, spec, bundleID, merkleRoot)

		if err := spec.Validate(policy); err != nil {
			rec.Status = StatusRejectedSafetyGuard
			rec.RejectReason = err.Error()
			outcome.Actions = append(outcome.Actions, rec)

			if lErr := e.appendLedger(LedgerActionRejectedSafetyGuard, rec.Target, map[string]string{
				"incident_id":          incidentID,
				"action_id":            rec.ActionID,
				"kind":                 string(rec.Kind),
				"mode":                 string(mode),
				"reject_reason":        core.SanitizeUntrustedText(err.Error(), 200),
				"forensic_bundle_id":   bundleID,
				"merkle_root":          merkleRoot,
				"forensic_merkle_root": merkleRoot,
			}); lErr != nil {
				return outcome, lErr
			}
			continue
		}

		rec.Commands = spec.ArgvPreview()
		rec.RollbackCommands = spec.RollbackArgvPreview()
		approvedIndices = append(approvedIndices, len(outcome.Actions))
		outcome.Actions = append(outcome.Actions, rec)
		approvedSpecs = append(approvedSpecs, spec)
	}

	// STEP 4: ALWAYS GENERATE DETERMINISTIC contain.sh + rollback.sh ARTIFACTS (0700).
	outDir := ""
	if e.bundleDir != "" {
		outDir = filepath.Join(e.bundleDir, sanitizeHeaderLabel(incidentID, "incident"))
	}
	bundle, err := RenderEmergencyBundle(outDir, policy, approvedSpecs, BundleMeta{
		IncidentID:         incidentID,
		TargetID:           targetID,
		Mode:               mode,
		ForensicBundleID:   bundleID,
		ForensicMerkleRoot: merkleRoot,
		GeneratedAt:        now,
	})
	if err != nil {
		return outcome, err
	}
	outcome.Bundle = bundle

	drafted := func(rec ActionRecord) error {
		return e.appendLedger(LedgerActionDrafted, rec.Target, map[string]string{
			"incident_id":            incidentID,
			"action_id":              rec.ActionID,
			"kind":                   string(rec.Kind),
			"mode":                   string(mode),
			"simulated":              strconv.FormatBool(rec.Status == StatusSimulated),
			"not_run":                rec.NotRun,
			"contain_script_sha256":  bundle.ContainScriptSHA256,
			"rollback_script_sha256": bundle.RollbackScriptSHA256,
			"forensic_bundle_id":     bundleID,
			"merkle_root":            merkleRoot,
			"forensic_merkle_root":   merkleRoot,
		})
	}

	switch mode {
	case ModeObserve, ModeDryRun:
		status := StatusDrafted
		if mode == ModeDryRun {
			status = StatusSimulated
		}
		for _, idx := range approvedIndices {
			outcome.Actions[idx].Status = status
			if err := drafted(outcome.Actions[idx]); err != nil {
				return outcome, err
			}
		}
		return outcome, nil

	case ModeAutoContain:
		var execErrs []error
		for i, idx := range approvedIndices {
			spec := approvedSpecs[i]
			rec := &outcome.Actions[idx]

			receipt, edgeApplied, edgeReceipt, expiresAt, runErr := e.dispatchDriver(ctx, target, spec, now)
			if errors.Is(runErr, errLeftToPerson) {
				rec.Status = StatusDrafted
				rec.NotRun = runErr.Error()
				if err := drafted(*rec); err != nil {
					return outcome, err
				}
				continue
			}
			if runErr != nil {
				rec.Status = StatusFailed
				rec.Error = runErr.Error()
				execErrs = append(execErrs, runErr)
				continue
			}

			execAt := now
			token := computeRollbackToken(incidentID, rec.ActionID, rec.Target, execAt)
			rec.Status = StatusExecuted
			rec.Driver = receipt.Driver
			if edgeApplied {
				rec.EdgeDriver = edgeReceipt.Driver
			}
			rec.RollbackToken = token
			rec.ExecutedAt = &execAt
			rec.ExpiresAt = expiresAt

			e.trackExecutedAction(*rec, spec, receipt, edgeApplied, edgeReceipt)

			expStr := ""
			if expiresAt != nil {
				expStr = expiresAt.UTC().Format(time.RFC3339)
			}
			if err := e.appendLedger(LedgerActionExecuted, rec.Target, map[string]string{
				"incident_id":            incidentID,
				"action_id":              rec.ActionID,
				"rollback_token":         token,
				"kind":                   string(rec.Kind),
				"driver":                 rec.Driver,
				"edge_driver":            rec.EdgeDriver,
				"expires_at":             expStr,
				"contain_script_sha256":  bundle.ContainScriptSHA256,
				"rollback_script_sha256": bundle.RollbackScriptSHA256,
				"forensic_bundle_id":     bundleID,
				"merkle_root":            merkleRoot,
				"forensic_merkle_root":   merkleRoot,
			}); err != nil {
				return outcome, err
			}
		}
		if len(execErrs) > 0 {
			return outcome, errors.Join(execErrs...)
		}
		return outcome, nil

	default:
		return outcome, fmt.Errorf("containment: unsupported mode %q", mode)
	}
}

func (e *Engine) dispatchDriver(
	ctx context.Context,
	target Target,
	spec ActionSpec,
	now time.Time,
) (receipt DriverReceipt, edgeApplied bool, edgeReceipt DriverReceipt, expiresAt *time.Time, err error) {
	if !target.Here {
		return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: KYUU does not run on %s, contain.sh is for that server", errLeftToPerson, target.ID)
	}
	switch s := spec.(type) {
	case BlockIPSpec:
		if e.drivers.Firewall == nil {
			return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: FirewallDriver", ErrDriverNotConfigured)
		}
		receipt, err = e.drivers.Firewall.BlockIP(ctx, s)
		if err != nil {
			return DriverReceipt{}, false, DriverReceipt{}, nil, err
		}
		exp := now.Add(s.TTL)
		expiresAt = &exp

		if (s.UseCloudflareEdge || e.policy.EnableCloudflareEdge) && e.drivers.Edge != nil {
			edgeReceipt, err = e.drivers.Edge.MitigateIP(ctx, s)
			if err != nil {
				// Best-effort rollback of host firewall rule if required edge mitigation fails, or surface clean error.
				_ = e.drivers.Firewall.UnblockIP(ctx, s, receipt)
				return DriverReceipt{}, false, DriverReceipt{}, nil, err
			}
			edgeApplied = edgeReceiptApplied(edgeReceipt)
		}
		return receipt, edgeApplied, edgeReceipt, expiresAt, nil

	case ContainerActionSpec:
		if e.drivers.Container == nil {
			return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: ContainerDriver", ErrDriverNotConfigured)
		}
		receipt, err = e.drivers.Container.ContainContainer(ctx, s)
		return receipt, false, DriverReceipt{}, nil, err

	case AccountQuarantineSpec:
		if s.Operation == AccountOpLockSession {
			return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: sh contain.sh lock=%s locks the account and ends its sessions", errLeftToPerson, s.Username)
		}
		if e.drivers.Account == nil {
			return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: AccountDriver", ErrDriverNotConfigured)
		}
		receipt, err = e.drivers.Account.QuarantineAccount(ctx, s)
		return receipt, false, DriverReceipt{}, nil, err

	default:
		return DriverReceipt{}, false, DriverReceipt{}, nil, fmt.Errorf("%w: unsupported ActionSpec type %T", ErrInvalidSpec, spec)
	}
}

// edgeReceiptApplied distinguishes an actually applied edge rule from a receipt that
// only queued a human-approval request. Missing status preserves compatibility with
// simple EdgeMitigationDriver implementations whose successful return means applied.
func edgeReceiptApplied(receipt DriverReceipt) bool {
	status := strings.ToLower(strings.TrimSpace(receipt.Metadata["status"]))
	return status == "" || status == "applied" || status == "executed"
}

func (e *Engine) undoDriver(ctx context.Context, item *trackedAction) error {
	var errs []error
	switch s := item.spec.(type) {
	case BlockIPSpec:
		if item.edgeApplied && e.drivers.Edge != nil {
			if err := e.drivers.Edge.RevokeIP(ctx, s, item.edgeReceipt); err != nil {
				errs = append(errs, err)
			}
		}
		if e.drivers.Firewall == nil {
			errs = append(errs, fmt.Errorf("%w: FirewallDriver", ErrDriverNotConfigured))
		} else if err := e.drivers.Firewall.UnblockIP(ctx, s, item.receipt); err != nil {
			errs = append(errs, err)
		}
	case ContainerActionSpec:
		if e.drivers.Container == nil {
			errs = append(errs, fmt.Errorf("%w: ContainerDriver", ErrDriverNotConfigured))
		} else if err := e.drivers.Container.RestoreContainer(ctx, s, item.receipt); err != nil {
			errs = append(errs, err)
		}
	case AccountQuarantineSpec:
		if e.drivers.Account == nil {
			errs = append(errs, fmt.Errorf("%w: AccountDriver", ErrDriverNotConfigured))
		} else if err := e.drivers.Account.RestoreAccount(ctx, s, item.receipt); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("%w: unknown spec type %T", ErrInvalidSpec, item.spec))
	}
	return errors.Join(errs...)
}

// Rollback executes the inverse driver operation for actionID (or its RollbackToken) and appends containment.rolled_back to the Audit Ledger.
func (e *Engine) Rollback(ctx context.Context, actionID string, actor string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key := strings.TrimSpace(actionID)
	if key == "" {
		return ErrActionNotFound
	}
	cleanActor := strings.TrimSpace(actor)
	if cleanActor == "" {
		cleanActor = "operator"
	}

	e.mu.Lock()
	resolvedID := key
	if mapped, ok := e.byToken[key]; ok {
		resolvedID = mapped
	}
	item, exists := e.byActionID[resolvedID]
	if !exists {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrActionNotFound, key)
	}
	if item.record.Status == StatusRolledBack || item.record.Status == StatusExpiredRevoked {
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrAlreadyRolledBack, resolvedID)
	}
	snapshot := *item
	e.mu.Unlock()

	if err := e.undoDriver(ctx, &snapshot); err != nil {
		return err
	}

	rolledAt := e.now()
	e.mu.Lock()
	if cur, ok := e.byActionID[resolvedID]; ok {
		cur.record.Status = StatusRolledBack
		cur.record.RolledBackAt = &rolledAt
		cur.record.RolledBackBy = cleanActor
	}
	e.mu.Unlock()

	return e.appendLedgerWithActor(LedgerActionRolledBack, cleanActor, snapshot.record.Target, map[string]string{
		"incident_id":          snapshot.record.IncidentID,
		"action_id":            snapshot.record.ActionID,
		"rollback_token":       snapshot.record.RollbackToken,
		"kind":                 string(snapshot.record.Kind),
		"reason":               "manual_rollback",
		"forensic_bundle_id":   snapshot.record.ForensicBundleID,
		"merkle_root":          snapshot.record.ForensicMerkleRoot,
		"forensic_merkle_root": snapshot.record.ForensicMerkleRoot,
	})
}

// RevokeExpired automatically rolls back any executed actions whose TTL ExpiresAt has elapsed at or before now,
// logging each revocation to the Audit Ledger.
func (e *Engine) RevokeExpired(ctx context.Context, now time.Time) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = e.now()
	} else {
		now = now.UTC()
	}

	e.mu.Lock()
	var due []trackedAction
	for _, id := range e.actionOrder {
		item := e.byActionID[id]
		if item == nil || item.record.Status != StatusExecuted || item.record.ExpiresAt == nil {
			continue
		}
		if !now.Before(*item.record.ExpiresAt) {
			due = append(due, *item)
		}
	}
	e.mu.Unlock()

	var revoked []string
	for i := range due {
		snap := due[i]
		if err := e.undoDriver(ctx, &snap); err != nil {
			return revoked, err
		}

		e.mu.Lock()
		if cur, ok := e.byActionID[snap.record.ActionID]; ok {
			t := now
			cur.record.Status = StatusExpiredRevoked
			cur.record.RolledBackAt = &t
			cur.record.RolledBackBy = "ttl_expiry"
		}
		e.mu.Unlock()

		expStr := ""
		if snap.record.ExpiresAt != nil {
			expStr = snap.record.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if err := e.appendLedgerWithActor(LedgerActionRolledBack, "system", snap.record.Target, map[string]string{
			"incident_id":          snap.record.IncidentID,
			"action_id":            snap.record.ActionID,
			"rollback_token":       snap.record.RollbackToken,
			"kind":                 string(snap.record.Kind),
			"reason":               "ttl_expired",
			"expired_at":           expStr,
			"forensic_bundle_id":   snap.record.ForensicBundleID,
			"merkle_root":          snap.record.ForensicMerkleRoot,
			"forensic_merkle_root": snap.record.ForensicMerkleRoot,
		}); err != nil {
			return revoked, err
		}
		revoked = append(revoked, snap.record.ActionID)
	}
	return revoked, nil
}

// ActiveActions returns a defensive copy of currently active (StatusExecuted) containment records.
func (e *Engine) ActiveActions() []ActionRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []ActionRecord
	for _, id := range e.actionOrder {
		if item := e.byActionID[id]; item != nil && item.record.Status == StatusExecuted {
			out = append(out, item.record)
		}
	}
	return out
}

// GetAction retrieves an action record by ActionID or RollbackToken.
func (e *Engine) GetAction(idOrToken string) (ActionRecord, bool) {
	key := strings.TrimSpace(idOrToken)
	e.mu.Lock()
	defer e.mu.Unlock()
	if mapped, ok := e.byToken[key]; ok {
		key = mapped
	}
	item, ok := e.byActionID[key]
	if !ok {
		return ActionRecord{}, false
	}
	return item.record, true
}

func (e *Engine) trackExecutedAction(rec ActionRecord, spec ActionSpec, receipt DriverReceipt, edgeApplied bool, edgeReceipt DriverReceipt) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.byActionID[rec.ActionID] = &trackedAction{
		record:      rec,
		spec:        spec,
		receipt:     receipt,
		edgeApplied: edgeApplied,
		edgeReceipt: edgeReceipt,
	}
	if rec.RollbackToken != "" {
		e.byToken[rec.RollbackToken] = rec.ActionID
	}
	e.actionOrder = append(e.actionOrder, rec.ActionID)
}

func (e *Engine) appendLedger(action, target string, details map[string]string) error {
	return e.appendLedgerWithActor(action, e.actor, target, details)
}

func (e *Engine) appendLedgerWithActor(action, actor, target string, details map[string]string) error {
	if e.ledger == nil {
		return nil
	}
	_, err := e.ledger.Append(action, actor, target, details)
	return err
}

func (e *Engine) nextIncidentID(prefix, seed string, now time.Time) string {
	n := e.seq.Add(1)
	raw := fmt.Sprintf("%s:%s:%d:%d", prefix, seed, now.UnixNano(), n)
	sum := sha256.Sum256([]byte(raw))
	return "inc_" + prefix + "_" + hex.EncodeToString(sum[:6])
}

func (e *Engine) nextActionID(incidentID string, spec ActionSpec) string {
	n := e.seq.Add(1)
	raw := fmt.Sprintf("%s:%s:%s:%d", incidentID, spec.Kind(), spec.TargetKey(), n)
	sum := sha256.Sum256([]byte(raw))
	return "act_" + hex.EncodeToString(sum[:8])
}

func computeRollbackToken(incidentID, actionID, target string, at time.Time) string {
	raw := fmt.Sprintf("%s:%s:%s:%d", incidentID, actionID, target, at.UnixNano())
	sum := sha256.Sum256([]byte(raw))
	return "rbt_" + hex.EncodeToString(sum[:12])
}

func buildBaseRecord(actionID, incidentID string, mode Mode, spec ActionSpec, bundleID, merkleRoot string) ActionRecord {
	rec := ActionRecord{
		ActionID:           actionID,
		IncidentID:         incidentID,
		Kind:               spec.Kind(),
		Target:             spec.TargetKey(),
		Summary:            spec.Summary(),
		Mode:               mode,
		ForensicBundleID:   bundleID,
		ForensicMerkleRoot: merkleRoot,
		Spec:               spec,
	}
	switch s := spec.(type) {
	case BlockIPSpec:
		cp := s
		rec.BlockIP = &cp
	case ContainerActionSpec:
		cp := s
		rec.Container = &cp
	case AccountQuarantineSpec:
		cp := s
		rec.Account = &cp
	}
	return rec
}

func evaluateIntrusionEligibility(alert core.IntrusionAlert) (bool, string) {
	if alert.Severity != core.RiskIntrusion {
		return false, fmt.Sprintf("alert severity %q is below INTRUSION threshold", alert.Severity)
	}
	if alert.Event.SelfTest || alert.Event.Kind == core.TrapEventSelfTest {
		return false, "canary self-test event is excluded from containment"
	}
	if alert.Event.PublicScanner || alert.Event.Kind == core.TrapEventPublicLeak {
		return false, "public scanner / leaked canary noise is excluded from containment"
	}
	if alert.Event.Kind == core.TrapEventRecon || alert.Event.Tier == core.TrapTierExternal || alert.Trap.Tier == core.TrapTierExternal {
		return false, "external recon decoy hit does not trigger emergency containment"
	}
	return true, ""
}

func isFindingEligible(f core.Finding, policy Policy) bool {
	if f.Status != "" && !f.Status.IsActive() {
		return false
	}
	if f.Severity == core.RiskIntrusion {
		return true
	}
	if f.Severity != core.RiskCritical || !policy.AllowCriticalCompromise {
		return false
	}

	if b, ok := f.Evidence["active_compromise"].(bool); ok {
		return b
	}

	lowerRule := strings.ToLower(strings.TrimSpace(f.RuleID))
	lowerMod := strings.ToLower(strings.TrimSpace(f.Module))
	lowerTitle := strings.ToLower(f.Title)

	if strings.HasPrefix(lowerRule, "nday") || lowerMod == "nday" {
		return false
	}
	if lowerMod == "forensics" || lowerMod == "intrusion" || lowerMod == "traps" {
		return true
	}

	compromiseMarkers := []string{
		"forensics.", "intrusion", "backdoor", "reverse_shell", "reverse-shell",
		"reverse shell", "deleted", "memfd", "webshell", "ld_preload",
		"ld.so.preload", "c2", "layer_tamper", "shell_lineage", "rogue_ssh",
		"compromise", "rootkit",
	}
	for _, kw := range compromiseMarkers {
		if strings.Contains(lowerRule, kw) || strings.Contains(lowerTitle, kw) {
			return true
		}
	}
	return false
}

func (e *Engine) extractIntrusionCandidates(alert core.IntrusionAlert) []ActionSpec {
	var out []ActionSpec
	ttl := e.policy.ResolvedBlockTTL()

	// IMPORTANT: Never read attacker-spoofable HTTP headers (alert.Event.Headers) for block targets;
	// strictly inspect alert.Event.SourceIP and operator-controlled alert.Trap.Metadata. A source address
	// reported by a third party (an unauthenticated webhook, a DNS resolver) is not blocked.
	if rawIP := strings.TrimSpace(alert.Event.SourceIP); rawIP != "" && alert.Event.SourceVerified {
		out = append(out, BlockIPSpec{
			IP:                normalizeSocketHostOrRaw(rawIP),
			TTL:               ttl,
			Direction:         DirectionBoth,
			UseCloudflareEdge: e.policy.EnableCloudflareEdge,
			CloudflareAction:  cloudflare.WAFActionManagedChallenge,
			Reason:            firstNonEmpty(alert.Title, "internal canary intrusion trigger"),
		})
	}

	if cid, ok := alert.Trap.Metadata["container_id"]; ok && strings.TrimSpace(cid) != "" {
		op := strings.TrimSpace(alert.Trap.Metadata["container_operation"])
		if op == "" {
			op = ContainerOpPause
		}
		out = append(out, ContainerActionSpec{
			ContainerID:   normalizeDockerLeadingSlash(cid),
			ContainerName: normalizeDockerLeadingSlash(alert.Trap.Metadata["container_name"]),
			Operation:     op,
			Reason:        "container associated with triggered internal canary",
		})
	}

	user := strings.TrimSpace(alert.Trap.Metadata["username"])
	fp := strings.TrimSpace(alert.Trap.Metadata["ssh_key_fingerprint"])
	if user != "" && fp != "" {
		out = append(out, AccountQuarantineSpec{
			Username:          user,
			Operation:         AccountOpQuarantineSSHKey,
			SSHKeyFingerprint: fp,
			Reason:            "SSH key linked to internal canary trigger",
		})
	} else if user != "" && alert.Trap.Metadata["lock_session"] == "true" {
		out = append(out, AccountQuarantineSpec{
			Username:  user,
			Operation: AccountOpLockSession,
			Reason:    "user session linked to internal canary trigger",
		})
	}

	return out
}

func (e *Engine) extractFindingCandidates(f core.Finding) []ActionSpec {
	var out []ActionSpec
	ttl := e.policy.ResolvedBlockTTL()
	reason := core.SanitizeUntrustedText(firstNonEmpty(f.Title, f.RuleID), 120)
	useEdge := e.policy.EnableCloudflareEdge
	if b, ok := f.Evidence["use_cloudflare_edge"].(bool); ok && b {
		useEdge = true
	}

	for _, key := range []string{"source_ip", "attacker_ip", "c2_ip", "remote_ip", "remote_addr", "peer_ip"} {
		if raw := evString(f.Evidence, key); raw != "" {
			out = append(out, BlockIPSpec{
				IP:                normalizeSocketHostOrRaw(raw),
				TTL:               ttl,
				Direction:         DirectionBoth,
				UseCloudflareEdge: useEdge,
				CloudflareAction:  cloudflare.WAFActionManagedChallenge,
				Reason:            reason,
			})
		}
	}

	cid := evString(f.Evidence, "container_id")
	cname := evString(f.Evidence, "container_name")
	if cid == "" && strings.EqualFold(f.Asset.Type, "container") {
		cid = f.Asset.ID
		if cname == "" {
			cname = f.Asset.Name
		}
	}
	if cid != "" {
		op := firstNonEmpty(evString(f.Evidence, "container_operation"), evString(f.Evidence, "container_action"))
		if op == "" {
			lowerRule := strings.ToLower(f.RuleID)
			if (strings.Contains(lowerRule, "c2") || strings.Contains(lowerRule, "outbound")) &&
				e.policy.IsActionAllowed(ActionIsolateContainerNetwork) {
				op = ContainerOpNetworkDisconnect
			} else if !e.policy.IsActionAllowed(ActionPauseContainer) && e.policy.IsActionAllowed(ActionIsolateContainerNetwork) {
				op = ContainerOpNetworkDisconnect
			} else {
				op = ContainerOpPause
			}
		}
		var nets []string
		if rawNets, ok := f.Evidence["networks"].([]string); ok {
			nets = append(nets, rawNets...)
		} else if singleNet := evString(f.Evidence, "network"); singleNet != "" {
			nets = append(nets, singleNet)
		}
		out = append(out, ContainerActionSpec{
			ContainerID:   normalizeDockerLeadingSlash(cid),
			ContainerName: normalizeDockerLeadingSlash(cname),
			Operation:     op,
			Networks:      nets,
			Reason:        reason,
		})
	}

	username := firstNonEmpty(evString(f.Evidence, "username"), evString(f.Evidence, "user"), evString(f.Evidence, "account"))
	if username == "" && (strings.EqualFold(f.Asset.Type, "user") || strings.EqualFold(f.Asset.Type, "account")) {
		username = firstNonEmpty(f.Asset.Name, f.Asset.ID)
	}
	fp := firstNonEmpty(
		evString(f.Evidence, "ssh_key_fingerprint"),
		evString(f.Evidence, "key_fingerprint"),
		evString(f.Evidence, "pubkey_fingerprint"),
	)
	uidPtr := evIntPtr(f.Evidence, "uid")
	authPath := evString(f.Evidence, "authorized_keys_path")

	if username != "" && fp != "" {
		out = append(out, AccountQuarantineSpec{
			Username:           username,
			UID:                uidPtr,
			Operation:          AccountOpQuarantineSSHKey,
			SSHKeyFingerprint:  fp,
			AuthorizedKeysPath: authPath,
			Reason:             reason,
		})
	} else if username != "" {
		out = append(out, AccountQuarantineSpec{
			Username:           username,
			UID:                uidPtr,
			Operation:          AccountOpLockSession,
			AuthorizedKeysPath: authPath,
			Reason:             reason,
		})
	}

	return out
}

func deduplicateCandidates(specs []ActionSpec) []ActionSpec {
	seen := make(map[string]bool, len(specs))
	var out []ActionSpec
	for _, s := range specs {
		if s == nil {
			continue
		}
		key := string(s.Kind()) + "\x00" + s.TargetKey()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

// normalizeSocketHostOrRaw extracts the IP from a valid "ip:port" pair while leaving malformed/injection strings intact
// so BlockIPSpec.Validate explicitly catches and logs them as StatusRejectedSafetyGuard.
func normalizeSocketHostOrRaw(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return trimmed
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap().String()
	}
	return raw
}

// normalizeDockerLeadingSlash trims Docker inspect's single leading '/' only when the remainder is a clean identifier,
// preserving any shell metacharacter payload intact so ContainerActionSpec.Validate catches and rejects it.
func normalizeDockerLeadingSlash(raw string) string {
	if strings.HasPrefix(raw, "/") {
		rest := strings.TrimPrefix(raw, "/")
		if containerIdentRe.MatchString(rest) {
			return rest
		}
	}
	return raw
}

func evString(ev map[string]any, key string) string {
	if len(ev) == 0 {
		return ""
	}
	v, ok := ev[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func evIntPtr(ev map[string]any, key string) *int {
	if len(ev) == 0 {
		return nil
	}
	v, ok := ev[key]
	if !ok || v == nil {
		return nil
	}
	switch n := v.(type) {
	case int:
		val := n
		return &val
	case int64:
		val := int(n)
		return &val
	case float64:
		val := int(n)
		return &val
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return &parsed
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
