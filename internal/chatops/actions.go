package chatops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

// IssueActionRequest describes an approved request to create a GitHub or Linear issue from a chat.
type IssueActionRequest struct {
	Platform   string // "slack" or "discord"
	Provider   string // "github" or "linear"
	FindingID  string
	ApproverID string
	ChannelID  string
}

// IssueActionResult holds the created issue metadata returned to the chat.
type IssueActionResult struct {
	Identifier string
	URL        string
}

// CloudflareBlockRequest describes a human-approved 7-day Cloudflare Managed Challenge request.
type CloudflareBlockRequest struct {
	Platform   string // "slack" or "discord"
	SourceIP   string
	AlertID    string
	Mode       string
	TTL        time.Duration
	ExpiresAt  time.Time
	ApproverID string
}

// CloudflareBlockResult summarizes the applied Cloudflare WAF rule.
type CloudflareBlockResult struct {
	RuleID    string
	Mode      string
	ExpiresAt time.Time
}

// AllowlistActionRequest describes a human-approved temporary finding allowlist with mandatory expiry.
type AllowlistActionRequest struct {
	FindingID  string
	ExpiresAt  time.Time
	TTL        time.Duration
	ApproverID string
}

// AllowlistActionResult summarizes the recorded allowlist suppression.
type AllowlistActionResult struct {
	FindingID string
	ExpiresAt time.Time
}

// ActionCallbacks binds what approvers press in a chat to domain handlers without holding write credentials directly in chatops.
type ActionCallbacks struct {
	CreateIssue            func(ctx context.Context, req IssueActionRequest) (IssueActionResult, error)
	ApproveCloudflareBlock func(ctx context.Context, req CloudflareBlockRequest) (CloudflareBlockResult, error)
	AllowlistFinding       func(ctx context.Context, req AllowlistActionRequest) (AllowlistActionResult, error)
	ApproveEnforcement     func(ctx context.Context, req EnforcementDecisionRequest) (EnforcementDecisionResult, error)
	RejectEnforcement      func(ctx context.Context, req EnforcementDecisionRequest) (EnforcementDecisionResult, error)
	EnforcementDecision    func(ctx context.Context, id string) (EnforcementDecision, error)
}

// actions carries out what somebody pressed under a message, alike on every platform.
type actions struct {
	platform     string // "slack" or "discord"
	authorizer   *Authorizer
	callbacks    ActionCallbacks
	allowlistTTL time.Duration
	now          func() time.Time
	lang         wording.Lang
}

// press is a click on a button.
type press struct{ actionID, value, userID, channelID string }

func (a actions) err(text string) error { return fmt.Errorf("chatops(%s): %s", a.platform, text) }

// run authorizes the user against AllowedApprovers, logs to security.Ledger BEFORE execution, and invokes the callback. It
// returns what to tell the user.
func (a actions) run(ctx context.Context, p press) (string, error) {
	l := a.lang
	switch p.actionID {
	case SlackActionCreateGitHubIssue, SlackActionCreateLinearIssue, SlackActionCreateIssue:
		provider, findingID := parseProviderValue(p.actionID, p.value)
		if err := a.authorizer.AuthorizeMutation(a.platform, p.userID, MutationCreateIssue, findingID, map[string]string{
			"provider":  provider,
			"action_id": p.actionID,
		}); err != nil {
			return l.Say("notApprover", nil), err
		}
		if a.callbacks.CreateIssue == nil {
			return l.Say("noIssues", nil), a.err("CreateIssue callback nil")
		}
		res, err := a.callbacks.CreateIssue(ctx, IssueActionRequest{
			Platform:   a.platform,
			Provider:   provider,
			FindingID:  findingID,
			ApproverID: p.userID,
			ChannelID:  p.channelID,
		})
		if err != nil {
			return wording.Join(l.Say("issueFailed", nil), shortID(findingID)), err
		}
		return wording.Join(l.Say("issueMade", wording.Vars{"name": firstNonEmpty(res.Identifier, provider+" issue")}), res.URL), nil

	case SlackActionApproveCFBlock:
		alertID, srcIP := parsePipePair(p.value)
		if srcIP == "" {
			return l.Say("noSource", nil), a.err("source IP required for Cloudflare block")
		}
		now := a.now()
		expiresAt := now.Add(DefaultCloudflareBlockTTL)
		if err := a.authorizer.AuthorizeMutation(a.platform, p.userID, MutationApproveCloudflareBlock, srcIP, map[string]string{
			"alert_id":   alertID,
			"mode":       DefaultCloudflareBlockMode,
			"expires_at": expiresAt.Format(time.RFC3339),
		}); err != nil {
			return l.Say("notApprover", nil), err
		}
		if a.callbacks.ApproveCloudflareBlock == nil {
			return l.Say("noEdge", nil), a.err("ApproveCloudflareBlock callback nil")
		}
		res, err := a.callbacks.ApproveCloudflareBlock(ctx, CloudflareBlockRequest{
			Platform:   a.platform,
			SourceIP:   srcIP,
			AlertID:    alertID,
			Mode:       DefaultCloudflareBlockMode,
			TTL:        DefaultCloudflareBlockTTL,
			ExpiresAt:  expiresAt,
			ApproverID: p.userID,
		})
		if err != nil {
			return l.Say("edgeFailed", nil), err
		}
		mode := firstNonEmpty(res.Mode, DefaultCloudflareBlockMode)
		exp := res.ExpiresAt
		if exp.IsZero() {
			exp = expiresAt
		}
		return l.Say("edgeDone", wording.Vars{"mode": mode, "x": srcIP, "date": exp.Local().Format("2006-01-02")}), nil

	case SlackActionAllowlist:
		findingID, ttl, err := a.parseAllowlistValue(p.value)
		if err != nil {
			return l.Say("badExpiry", nil), err
		}
		expiresAt := a.now().Add(ttl)
		if err := a.authorizer.AuthorizeMutation(a.platform, p.userID, MutationAllowlist, findingID, map[string]string{
			"expires_at": expiresAt.Format(time.RFC3339),
		}); err != nil {
			return l.Say("notApprover", nil), err
		}
		if a.callbacks.AllowlistFinding == nil {
			return l.Say("noAllowlist", nil), a.err("AllowlistFinding callback nil")
		}
		res, err := a.callbacks.AllowlistFinding(ctx, AllowlistActionRequest{
			FindingID:  findingID,
			TTL:        ttl,
			ExpiresAt:  expiresAt,
			ApproverID: p.userID,
		})
		if err != nil {
			return wording.Join(l.Say("allowFailed", nil), shortID(findingID)), err
		}
		exp := res.ExpiresAt
		if exp.IsZero() {
			exp = expiresAt
		}
		return l.Say("allowDone", wording.Vars{"id": firstNonEmpty(res.FindingID, findingID), "date": exp.Local().Format("2006-01-02")}), nil

	case notifiers.ActionEnforceApprove, notifiers.ActionEnforceDeny:
		return a.decide(ctx, p)

	default:
		return l.Say("unknownAction", nil), a.err(fmt.Sprintf("unsupported action_id %q", p.actionID))
	}
}

// shortID is how messages name a finding.
func shortID(findingID string) string { return core.Finding{Fingerprint: findingID}.ShortID() }

func parseProviderValue(actionID, val string) (provider, findingID string) {
	v := strings.TrimSpace(val)
	if p, id, ok := strings.Cut(v, ":"); ok && (p == "github" || p == "linear") {
		return p, strings.TrimSpace(id)
	}
	if actionID == SlackActionCreateLinearIssue {
		return "linear", v
	}
	return "github", v
}

func parsePipePair(val string) (first, second string) {
	v := strings.TrimSpace(val)
	if a, b, ok := strings.Cut(v, "|"); ok {
		return strings.TrimSpace(a), strings.TrimSpace(b)
	}
	return "", v
}

func (a actions) parseAllowlistValue(val string) (string, time.Duration, error) {
	v := strings.TrimSpace(val)
	defaultTTL := a.allowlistTTL
	if defaultTTL <= 0 {
		defaultTTL = DefaultAllowlistTTL
	}
	id, rawDur, hasDur := strings.Cut(v, ":")
	id = strings.TrimSpace(id)
	if id == "" {
		return "", 0, a.err("finding ID is required")
	}
	if !hasDur || strings.TrimSpace(rawDur) == "" {
		return id, defaultTTL, nil
	}
	dStr := strings.ToLower(strings.TrimSpace(rawDur))
	if strings.HasSuffix(dStr, "d") {
		var days int
		if _, err := fmt.Sscanf(strings.TrimSuffix(dStr, "d"), "%d", &days); err != nil || days <= 0 {
			return "", 0, a.err("allowlist expiry days must be positive")
		}
		return id, time.Duration(days) * 24 * time.Hour, nil
	}
	dur, err := time.ParseDuration(dStr)
	if err != nil || dur <= 0 {
		return "", 0, a.err("allowlist expiry duration must be positive")
	}
	return id, dur, nil
}
