package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// ApproveOptions configures `kyuu approve`.
type ApproveOptions struct {
	IP             string
	Approver       string
	Action         string
	TTL            string
	Reason         string
	SubmitCrowdSec bool
}

// ApproveResult summarizes an approved and executed Cloudflare WAF mitigation.
type ApproveResult struct {
	Request        cloudflare.WAFMitigationRequest
	Applied        cloudflare.WAFAppliedRule
	CrowdSecSignal *cloudflare.CrowdSecSignal
}

// maxWAFTTL is the PRD 5.2 ceiling: approved IP mitigations expire automatically within 7 days.
const maxWAFTTL = cloudflare.DefaultWAFTTL

// wafRuleTracker is satisfied by WAFApprovalGate versions that can restore persisted applied rules,
// allowing a long-running `kyuu serve` to revoke rules applied by one-shot `kyuu approve` runs.
type wafRuleTracker interface {
	TrackAppliedRules(rules []cloudflare.WAFAppliedRule)
	AppliedRules() []cloudflare.WAFAppliedRule
}

// newWAFGate builds the opt-in WAF approval gate from configuration (disabled unless cloudflare.waf.enabled).
func newWAFGate(g GlobalOptions, cfg *core.Config, vault *security.Vault, ledger *security.Ledger) (*cloudflare.WAFApprovalGate, error) {
	var ttl time.Duration
	if raw := strings.TrimSpace(cfg.Cloudflare.WAF.DefaultTTL); raw != "" {
		d, err := parseFlexibleDuration(raw)
		if err != nil || d <= 0 || d > maxWAFTTL {
			return nil, fmt.Errorf("app: cloudflare.waf.default_ttl %q must be a positive duration of at most 168h", raw)
		}
		ttl = d
	}
	return cloudflare.NewWAFApprovalGate(cloudflare.WAFApprovalConfig{
		Enabled:               cfg.Cloudflare.WAF.Enabled,
		BaseURL:               cfg.Cloudflare.APIBaseURL,
		ZoneID:                cfg.Cloudflare.WAF.ZoneID,
		WAFTokenVaultRef:      cfg.Cloudflare.WAF.WAFTokenVaultRef,
		ReadOnlyTokenVaultRef: cfg.Cloudflare.ReadOnlyTokenVaultRef,
		AllowedApprovers:      cfg.Cloudflare.WAF.AllowedApprovers,
		DefaultAction:         cloudflare.WAFAction(strings.TrimSpace(cfg.Cloudflare.WAF.DefaultAction)),
		DefaultTTL:            ttl,
		HTTPClient:            g.HTTPClient,
	}, vault, ledger)
}

// RunApprove executes a human-approved Cloudflare WAF rule through cloudflare.WAFApprovalGate:
// default-off opt-in, separate minimal-privilege token, approver allowlist, managed_challenge default,
// at most 7-day expiry, and request / approval / execution Ledger entries written before the API call.
func RunApprove(ctx context.Context, g GlobalOptions, opts ApproveOptions) (*ApproveResult, error) {
	if strings.TrimSpace(opts.IP) == "" {
		return nil, errors.New("app: --ip <ip> is required")
	}
	if strings.TrimSpace(opts.Approver) == "" {
		return nil, errors.New("app: --approver <id> is required")
	}
	action := cloudflare.WAFAction(strings.ToLower(strings.TrimSpace(opts.Action)))
	if action == "" {
		action = cloudflare.WAFActionManagedChallenge
	}
	if action != cloudflare.WAFActionManagedChallenge && action != cloudflare.WAFActionBlock {
		return nil, fmt.Errorf("app: --action %q must be managed_challenge or block", opts.Action)
	}
	ttl := maxWAFTTL
	if raw := strings.TrimSpace(opts.TTL); raw != "" {
		d, err := parseFlexibleDuration(raw)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("app: invalid --ttl %q", raw)
		}
		if d > maxWAFTTL {
			return nil, fmt.Errorf("app: --ttl %s exceeds the 168h automatic expiry ceiling", raw)
		}
		ttl = d
	}

	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return nil, err
	}
	if !cfg.Cloudflare.WAF.Enabled {
		return nil, fmt.Errorf("%w (set cloudflare.waf.enabled, zone_id, waf_token_vault_ref, and allowed_approvers in kyuu.yaml)", cloudflare.ErrWAFActionDisabled)
	}
	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return nil, err
	}
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		return nil, err
	}
	gate, err := newWAFGate(g, cfg, vault, ledger)
	if err != nil {
		return nil, err
	}

	now := g.nowUTC()
	reason := firstNonEmpty(opts.Reason, "operator-approved mitigation via kyuu approve")
	req, err := gate.CreateRequest(cloudflare.WAFMitigationRequest{
		SourceIP:    opts.IP,
		Action:      action,
		Reason:      reason,
		RequestedBy: strings.TrimSpace(opts.Approver),
		RequestedAt: now,
		ExpiresAt:   now.Add(ttl),
	})
	if err != nil {
		return nil, err
	}
	applied, err := gate.ApproveAndExecute(ctx, req, cloudflare.HumanApproval{
		RequestID:  req.RequestID,
		ApproverID: strings.TrimSpace(opts.Approver),
		ApprovedAt: now,
		Channel:    "cli",
		Note:       reason,
	})
	if err != nil {
		return nil, err
	}
	if err := appendWAFRuleRecord(cfg, applied); err != nil {
		return nil, err
	}
	res := &ApproveResult{Request: req, Applied: applied}

	if opts.SubmitCrowdSec {
		sig, err := submitCrowdSecForIP(ctx, cfg, vault, ledger, applied.SourceIP)
		if err != nil {
			return nil, err
		}
		res.CrowdSecSignal = sig
	}

	out := g.stdout()
	_, _ = fmt.Fprintf(out, " Cloudflare WAF rule applied · %s · %s\n", applied.SourceIP, applied.Action)
	_, _ = fmt.Fprintf(out, "   Request       %s\n", applied.RequestID)
	_, _ = fmt.Fprintf(out, "   Rule          %s · zone %s\n", applied.RuleID, applied.ZoneID)
	_, _ = fmt.Fprintf(out, "   Approver      %s\n", applied.ApproverID)
	_, _ = fmt.Fprintf(out, "   Expires       %s · revoked by kyuu serve\n", applied.ExpiresAt.UTC().Format(time.RFC3339))
	_, _ = fmt.Fprintln(out, "   Ledger        request · approval · execution recorded before the API call")
	if res.CrowdSecSignal != nil {
		_, _ = fmt.Fprintf(out, "   CrowdSec      passive signal submitted · scenario %s\n", res.CrowdSecSignal.Scenario)
	}
	return res, nil
}

// submitCrowdSecForIP shares a passive CrowdSec signal only for a confirmed internal canary intrusion
// originating from ip (never for recon noise, self-tests, or IPs without an intrusion record).
func submitCrowdSecForIP(ctx context.Context, cfg *core.Config, vault *security.Vault, ledger *security.Ledger, ip string) (*cloudflare.CrowdSecSignal, error) {
	cs := cfg.Cloudflare.CrowdSec
	if !cs.Enabled {
		return nil, fmt.Errorf("%w (set cloudflare.crowdsec.enabled in kyuu.yaml)", cloudflare.ErrCrowdSecDisabled)
	}
	client, err := cloudflare.NewCrowdSecClient(cloudflare.CrowdSecConfig{
		Enabled:          true,
		LAPIURL:          cs.LAPIURL,
		MachineID:        cs.MachineID,
		PasswordVaultRef: cs.PasswordVaultRef,
		TokenVaultRef:    cs.TokenVaultRef,
		Scenario:         cs.Scenario,
	}, vault, ledger)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	events, err := st.ListTrapEvents(ctx, store.TrapEventFilter{
		Tier:            core.TrapTierInternal,
		Kind:            core.TrapEventIntrusion,
		ExcludeSelfTest: true,
	})
	if err != nil {
		return nil, err
	}
	for i := len(events) - 1; i >= 0; i-- {
		if strings.TrimSpace(events[i].SourceIP) == ip {
			sig, err := client.SubmitCanarySignal(ctx, events[i])
			if err != nil {
				return nil, err
			}
			return &sig, nil
		}
	}
	return nil, fmt.Errorf("%w: no internal canary intrusion recorded for %s", cloudflare.ErrNonIntrusionSignalRejected, ip)
}

// wafRulesPath stores applied rule metadata next to the SQLite database (no tokens are written).
func wafRulesPath(cfg *core.Config) string {
	return filepath.Join(filepath.Dir(cfg.Storage.DBPath), "cloudflare_waf_rules.json")
}

func loadWAFRuleRecords(cfg *core.Config) ([]cloudflare.WAFAppliedRule, error) {
	raw, err := os.ReadFile(wafRulesPath(cfg))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rules []cloudflare.WAFAppliedRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("app: parse %s: %w", filepath.Base(wafRulesPath(cfg)), err)
	}
	return rules, nil
}

func saveWAFRuleRecords(cfg *core.Config, rules []cloudflare.WAFAppliedRule) error {
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].AppliedAt.Before(rules[j].AppliedAt) })
	raw, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	p := wafRulesPath(cfg)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

func appendWAFRuleRecord(cfg *core.Config, rule cloudflare.WAFAppliedRule) error {
	rules, err := loadWAFRuleRecords(cfg)
	if err != nil {
		return err
	}
	rules = append(rules, rule)
	return saveWAFRuleRecords(cfg, rules)
}

// revokeExpiredWAFRules restores persisted rules into the gate (when supported), revokes expired ones
// through gate.RevokeExpired, and rewrites the persisted record set. It is a no-op when the gate is disabled.
func revokeExpiredWAFRules(ctx context.Context, cfg *core.Config, gate *cloudflare.WAFApprovalGate, now time.Time) ([]string, error) {
	if gate == nil || !gate.Enabled() {
		return nil, nil
	}
	persisted, err := loadWAFRuleRecords(cfg)
	if err != nil {
		return nil, err
	}
	tracker, canTrack := any(gate).(wafRuleTracker)
	if canTrack && len(persisted) > 0 {
		tracker.TrackAppliedRules(persisted)
	}
	revoked, err := gate.RevokeExpired(ctx, now)
	if err != nil {
		return revoked, err
	}
	if canTrack {
		return revoked, saveWAFRuleRecords(cfg, tracker.AppliedRules())
	}
	return revoked, nil
}
