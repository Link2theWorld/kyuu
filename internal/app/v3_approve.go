package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
	Rollback       string
}

// ApproveResult summarizes an approved and executed Cloudflare WAF mitigation.
type ApproveResult struct {
	Request        cloudflare.WAFMitigationRequest
	Applied        cloudflare.WAFAppliedRule
	CrowdSecSignal *cloudflare.CrowdSecSignal
}

// maxWAFTTL is the ceiling: approved IP mitigations expire automatically within 7 days.
const maxWAFTTL = cloudflare.DefaultWAFTTL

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
		IPList: cloudflare.IPListConfig{
			Enabled:       cfg.Cloudflare.WAF.IPList.Enabled,
			AccountID:     strings.TrimSpace(cfg.Cloudflare.WAF.IPList.AccountID),
			ID:            strings.TrimSpace(cfg.Cloudflare.WAF.IPList.ListID),
			Name:          strings.TrimSpace(cfg.Cloudflare.WAF.IPList.ListName),
			TokenVaultRef: cfg.Cloudflare.WAF.IPList.TokenVaultRef,
		},
		UnderAttack: cloudflare.UnderAttackConfig{
			Enabled:       cfg.Cloudflare.WAF.UnderAttack.Enabled,
			TokenVaultRef: cfg.Cloudflare.WAF.UnderAttack.TokenVaultRef,
		},
		NetworkAllowed: func(p netip.Prefix) error { return blockAllowed(cfg, p) },
		SavePending:    func(rule cloudflare.WAFAppliedRule) error { return writePendingWAFRule(cfg, rule, true) },
		UpdatePending:  func(rule cloudflare.WAFAppliedRule) error { return writePendingWAFRule(cfg, rule, false) },
		CurrentPending: func(rule cloudflare.WAFAppliedRule) (cloudflare.WAFAppliedRule, error) {
			return currentPendingWAFRule(cfg, rule)
		},
		DeletePending:       func(rule cloudflare.WAFAppliedRule) error { return deletePendingWAFRule(cfg, rule) },
		WithPendingMutation: func(ctx context.Context, fn func() error) error { return withPendingWAFMutation(ctx, cfg, fn) },
	}, vault, ledger)
}

// blockAllowed refuses the addresses of the owner, of the servers, and the others that KYUU never blocks.
func blockAllowed(cfg *core.Config, p netip.Prefix) error {
	guard, _, err := enforcementGuard(cfg, maxWAFTTL)
	guard.HostIPs = slices.Concat(guard.HostIPs, enforcementTargetAddrs(cfg.Targets))
	return errors.Join(err, guard.CheckSourceAllowed(p))
}

// RunApprove executes a human-approved Cloudflare WAF rule through cloudflare.WAFApprovalGate:
// default-off opt-in, separate minimal-privilege token, approver allowlist, managed_challenge default,
// at most 7-day expiry, and request / approval / execution Ledger entries written before the API call.
func RunApprove(ctx context.Context, g GlobalOptions, opts ApproveOptions) (*ApproveResult, error) {
	if strings.TrimSpace(opts.Approver) == "" {
		return nil, errors.New("app: --approver <id> is required")
	}
	action := cloudflare.WAFAction(strings.ToLower(strings.TrimSpace(opts.Action)))
	if action == "" {
		action = cloudflare.WAFActionManagedChallenge
	}
	switch {
	case opts.Rollback != "":
		if opts.IP != "" || opts.Action != "" || opts.TTL != "" || opts.SubmitCrowdSec {
			return nil, errors.New("app: --rollback cannot be combined with --ip, --action, --ttl or --submit-crowdsec")
		}
	case action == cloudflare.WAFActionUnderAttack:
		if opts.IP != "" || opts.SubmitCrowdSec || strings.TrimSpace(opts.TTL) == "" {
			return nil, errors.New("app: under_attack requires explicit --ttl and disallows --ip and --submit-crowdsec")
		}
	case action != cloudflare.WAFActionManagedChallenge && action != cloudflare.WAFActionBlock:
		return nil, fmt.Errorf("app: --action %q must be managed_challenge, block or under_attack", opts.Action)
	case strings.TrimSpace(opts.IP) == "":
		return nil, errors.New("app: --ip <ip> is required")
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
	if !cfg.Cloudflare.WAF.Enabled && opts.Rollback == "" {
		return nil, fmt.Errorf("%w (set cloudflare.waf.enabled, zone_id, waf_token_vault_ref, and allowed_approvers in kyuu.yaml)", cloudflare.ErrWAFActionDisabled)
	}
	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return nil, err
	}
	ledger := security.OpenLedgerForRemoval(cfg.Storage.LedgerPath) // a broken one takes no new rule
	gate, err := newWAFGate(g, cfg, vault, ledger)
	if err != nil {
		return nil, err
	}
	if opts.Rollback != "" {
		rules, err := loadPendingWAFRules(cfg)
		for _, rule := range rules {
			if rule.RequestID == opts.Rollback {
				if err := gate.Rollback(ctx, rule, strings.TrimSpace(opts.Approver)); errors.Is(err, cloudflare.ErrRemovalUnrecorded) {
					_, _ = fmt.Fprintf(g.stdout(), " %s\n", core.SanitizeUntrustedText(err.Error(), 240)) // it is gone all the same
				} else if err != nil {
					return nil, err
				}
				_, _ = fmt.Fprintf(g.stdout(), " Cloudflare mitigation rolled back · %s\n", rule.RequestID)
				return &ApproveResult{Applied: rule}, nil
			}
		}
		return nil, errors.Join(errors.New("app: no tracked IP List or Under Attack mitigation with that request ID"), err)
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
	if ip, err := netip.ParseAddr(req.SourceIP); err == nil { // the gate looks at a network itself
		if err := blockAllowed(cfg, netip.PrefixFrom(ip, ip.BitLen())); err != nil {
			return nil, err
		}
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
	// The rule is in place from here on, so a later error does not hide it.
	res := &ApproveResult{Request: req, Applied: applied}
	err = appendWAFRuleRecord(cfg, applied)
	if opts.SubmitCrowdSec {
		sig, sigErr := submitCrowdSecForIP(ctx, cfg, vault, ledger, applied.SourceIP)
		res.CrowdSecSignal, err = sig, errors.Join(err, sigErr)
	}

	out := g.stdout()
	if applied.SeparatelyPersisted() {
		_, _ = fmt.Fprintf(out, " Cloudflare mitigation applied · %s · %s\n", firstNonEmpty(applied.SourceIP, applied.ZoneID), applied.Action)
	} else {
		_, _ = fmt.Fprintf(out, " Cloudflare WAF rule applied · %s · %s\n", applied.SourceIP, applied.Action)
	}
	_, _ = fmt.Fprintf(out, "   Request       %s\n", applied.RequestID)
	_, _ = fmt.Fprintf(out, "   Rule          %s · zone %s\n", applied.RuleID, applied.ZoneID)
	_, _ = fmt.Fprintf(out, "   Approver      %s\n", applied.ApproverID)
	_, _ = fmt.Fprintf(out, "   Expires       %s · revoked by kyuu serve\n", applied.ExpiresAt.UTC().Format(time.RFC3339))
	_, _ = fmt.Fprintln(out, "   Ledger        request · approval · execution recorded before the API call")
	if res.CrowdSecSignal != nil {
		_, _ = fmt.Fprintf(out, "   CrowdSec      passive signal submitted · scenario %s\n", res.CrowdSecSignal.Scenario)
	}
	return res, err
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

// errWAFRecordsDamaged is the state of a list that KYUU cannot read. The next change moves it aside.
var errWAFRecordsDamaged = errors.New("app: the list of Cloudflare rules is damaged; KYUU keeps it as cloudflare_waf_rules.json.damaged")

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
		return nil, fmt.Errorf("%w: %w", errWAFRecordsDamaged, err)
	}
	return rules, nil
}

// changeWAFRuleRecords rewrites the list while no other process does. The rules of a damaged list still end, because
// their descriptions in the zone hold the expiry as well.
func changeWAFRuleRecords(cfg *core.Config, change func([]cloudflare.WAFAppliedRule) []cloudflare.WAFAppliedRule) error {
	return withPendingWAFMutation(context.Background(), cfg, func() error {
		path := wafRulesPath(cfg)
		rules, err := loadWAFRuleRecords(cfg)
		if errors.Is(err, errWAFRecordsDamaged) {
			err = os.Rename(path, path+".damaged")
		}
		if err != nil {
			return err
		}
		before := len(rules)
		if rules = change(rules); len(rules) == before {
			return nil
		}
		sort.SliceStable(rules, func(i, j int) bool { return rules[i].AppliedAt.Before(rules[j].AppliedAt) })
		raw, err := json.MarshalIndent(rules, "", "  ")
		if err != nil {
			return err
		}
		return replaceFile(path, append(raw, '\n'))
	})
}

func appendWAFRuleRecord(cfg *core.Config, rule cloudflare.WAFAppliedRule) error {
	if rule.SeparatelyPersisted() {
		return nil
	}
	return changeWAFRuleRecords(cfg, func(rules []cloudflare.WAFAppliedRule) []cloudflare.WAFAppliedRule {
		return append(rules, rule)
	})
}

func removeWAFRuleRecords(cfg *core.Config, ruleIDs ...string) error {
	if len(ruleIDs) == 0 {
		return nil
	}
	return changeWAFRuleRecords(cfg, func(rules []cloudflare.WAFAppliedRule) []cloudflare.WAFAppliedRule {
		return slices.DeleteFunc(rules, func(r cloudflare.WAFAppliedRule) bool { return slices.Contains(ruleIDs, r.RuleID) })
	})
}

// revokeExpiredWAFRules makes the gate track the recorded rules, revokes the expired ones and drops their records. A
// record or a rule that fails does not hold up the others.
func revokeExpiredWAFRules(ctx context.Context, cfg *core.Config, gate *cloudflare.WAFApprovalGate, now time.Time) ([]string, error) {
	persisted, persistedErr := loadWAFRuleRecords(cfg)
	if errors.Is(persistedErr, errWAFRecordsDamaged) {
		persistedErr = errors.Join(persistedErr, changeWAFRuleRecords(cfg, func(kept []cloudflare.WAFAppliedRule) []cloudflare.WAFAppliedRule { return kept }))
	}
	pending, pendingErr := loadPendingWAFRules(cfg)
	gate.TrackAppliedRules(append(persisted, pending...))
	revoked, revokeErr := gate.RevokeExpired(ctx, now)
	return revoked, errors.Join(persistedErr, pendingErr, revokeErr,
		closeRevokedWAFRecords(ctx, cfg, revoked, now), removeWAFRuleRecords(cfg, revoked...))
}
