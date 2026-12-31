package containment

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
)

// DriverReceipt says what a driver did, so that it can be undone.
type DriverReceipt struct {
	Driver   string            `json:"driver"`
	Target   string            `json:"target"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// EdgeMitigationDriver provides a pluggable adapter hook for Cloudflare edge challenge/block integration.
type EdgeMitigationDriver interface {
	Name() string
	// Enabled reports whether MitigateIP may write new rules. RevokeIP removes them either way.
	Enabled() bool
	MitigateIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error)
	RevokeIP(ctx context.Context, spec BlockIPSpec, receipt DriverReceipt) error
}

// CloudflareEdgeAdapter bridges containment IP blocks with internal/cloudflare's WAFApprovalGate.
// Without a PolicyApprover it only creates a pending human-review WAFMitigationRequest (managed_challenge).
type CloudflareEdgeAdapter struct {
	Policy Policy
	Gate   *cloudflare.WAFApprovalGate
	// PolicyApprover, when set, approves every request under this approver ID (which must be in the gate's
	// AllowedApprovers). Enforcement sets it after its classifier or a human approved the action, so the gate ledger
	// records the policy approval before the API call.
	PolicyApprover string
	// OnApplied receives each applied rule, e.g. to persist it for expiry by `kyuu serve`.
	OnApplied func(rule cloudflare.WAFAppliedRule)
}

func (a *CloudflareEdgeAdapter) Name() string { return "cloudflare_waf_edge" }

func (a *CloudflareEdgeAdapter) Enabled() bool { return a.Gate.Enabled() }

func (a *CloudflareEdgeAdapter) MitigateIP(ctx context.Context, spec BlockIPSpec) (DriverReceipt, error) {
	if err := spec.validateEdge(a.Policy); err != nil {
		return DriverReceipt{}, err
	}
	if !a.Enabled() {
		return DriverReceipt{}, cloudflare.ErrWAFActionDisabled
	}
	now := time.Now().UTC()
	req, err := a.Gate.CreateRequest(cloudflare.WAFMitigationRequest{
		RequestID:   spec.RequestID,
		SourceIP:    spec.CanonicalIP(),
		Action:      spec.EffectiveCloudflareAction(),
		Reason:      spec.Reason,
		RequestedBy: "kyuu-containment",
		RequestedAt: now,
		ExpiresAt:   now.Add(spec.TTL),
	})
	if err != nil {
		return DriverReceipt{}, err
	}

	meta := map[string]string{
		"request_id": req.RequestID,
		"action":     string(req.Action),
		"status":     "queued_for_approval",
	}

	if id := strings.TrimSpace(a.PolicyApprover); id != "" {
		applied, err := a.Gate.ApproveAndExecute(ctx, req, cloudflare.HumanApproval{
			RequestID:  req.RequestID,
			ApproverID: id,
			ApprovedAt: now,
			Channel:    "policy",
			Note:       spec.Reason,
		})
		if err != nil {
			return DriverReceipt{}, err
		}
		meta["status"] = "applied"
		meta["zone_id"] = applied.ZoneID
		meta["ruleset_id"] = applied.RulesetID
		meta["rule_id"] = applied.RuleID
		if applied.ListID != "" {
			meta["list_id"] = applied.ListID
			meta["list_account_id"] = applied.ListAccountID
		}
		if a.OnApplied != nil {
			a.OnApplied(applied)
		}
	}

	return DriverReceipt{
		Driver:   a.Name(),
		Target:   spec.CanonicalIP(),
		Metadata: meta,
	}, nil
}

// RevokeIP returns nil only when the rule is gone. Without the ID of the rule in the receipt it goes by spec.RequestID.
func (a *CloudflareEdgeAdapter) RevokeIP(ctx context.Context, spec BlockIPSpec, receipt DriverReceipt) error {
	rule := cloudflare.WAFAppliedRule{
		RequestID:     firstNonEmpty(receipt.Metadata["request_id"], spec.RequestID),
		ZoneID:        receipt.Metadata["zone_id"],
		RulesetID:     receipt.Metadata["ruleset_id"],
		RuleID:        receipt.Metadata["rule_id"],
		SourceIP:      spec.CanonicalIP(),
		Action:        cloudflare.WAFAction(receipt.Metadata["action"]),
		ListID:        receipt.Metadata["list_id"],
		ListAccountID: receipt.Metadata["list_account_id"],
	}
	if rule.RuleID == "" {
		if rule.RequestID == "" {
			return errors.New("containment: the receipt names no edge rule")
		}
		found := false
		for _, r := range a.Gate.AppliedRules() {
			if r.RequestID == rule.RequestID {
				rule, found = r, true
			}
		}
		if !found {
			live, ok, err := a.Gate.FindRule(ctx, "", cloudflare.WAFPhaseCustom, func(r cloudflare.WAFLiveRule) bool {
				return r.KYUUManaged && r.RequestID == rule.RequestID
			})
			if err != nil || !ok {
				return err
			}
			rule.ZoneID, rule.RulesetID, rule.RuleID, rule.Action = live.ZoneID, live.RulesetID, live.RuleID, live.Action
		}
	}
	return a.Gate.Revoke(ctx, rule, firstNonEmpty(a.PolicyApprover, "kyuu-containment"))
}
