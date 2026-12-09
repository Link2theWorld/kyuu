package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ticketing"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Default Vault key names for v0.2 ticketing credentials (environment fallbacks apply in CI).
const (
	defaultLinearKeyRef = "linear_api_key"
	defaultGitLabRef    = "gitlab_token"
	defaultJiraRef      = "jira_token"
)

// auditV3Result captures the outcome of optional v0.2 / v0.3 audit actions for terminal rendering.
type auditV3Result struct {
	Lines           []string
	LinearCreated   []ticketing.LinearIssue
	LinearClosed    []ticketing.LinearIssue
	GitLabIssue     *ticketing.GitLabIssue
	JiraIssue       *ticketing.JiraIssue
	MitigationDraft *cloudflare.MitigationDraft
}

// hasAuditV3Actions reports whether any optional v0.2 / v0.3 audit action was requested.
func (o AuditOptions) hasAuditV3Actions() bool {
	return o.SyncLinear || strings.TrimSpace(o.CreateGitLabIssueID) != "" ||
		strings.TrimSpace(o.CreateJiraIssueID) != "" || strings.TrimSpace(o.MitigationDraftID) != ""
}

// validateAuditV3Options rejects incomplete flag combinations before any collection starts.
func validateAuditV3Options(cfg *core.Config, opts AuditOptions) error {
	if strings.TrimSpace(opts.CreateGitLabIssueID) != "" && firstNonEmpty(opts.GitLabProject, cfg.Ticketing.GitLab.ProjectID) == "" {
		return errors.New("app: --gitlab-project <id> is required with --create-gitlab-issue")
	}
	if strings.TrimSpace(opts.CreateJiraIssueID) != "" {
		if firstNonEmpty(opts.JiraProject, cfg.Ticketing.Jira.ProjectKey) == "" {
			return errors.New("app: --jira-project <key> is required with --create-jira-issue")
		}
		if strings.TrimSpace(cfg.Ticketing.Jira.BaseURL) == "" {
			return errors.New("app: ticketing.jira.base_url is required in kyuu.yaml for --create-jira-issue")
		}
	}
	if opts.SyncLinear && strings.TrimSpace(cfg.Ticketing.Linear.TeamID) == "" {
		return errors.New("app: ticketing.linear.team_id is required in kyuu.yaml for --sync-linear")
	}
	return nil
}

// runAuditV3Actions executes Linear sync, GitLab / Jira issue creation, and mitigation draft rendering.
// Every ticket mutation is appended to the Audit Ledger and mirrored to SQLite lifecycle state.
func runAuditV3Actions(ctx context.Context, g GlobalOptions, cfg *core.Config, opts AuditOptions, st *store.Store, ledger *security.Ledger, vault *security.Vault, report *core.AuditReport) (*auditV3Result, error) {
	res := &auditV3Result{}
	secrets := envFallbackSecretGetter{vault: vault}

	markTicketed := func(f core.Finding, system, url string, extra map[string]string) error {
		details := map[string]string{
			"fingerprint": f.Fingerprint,
			"system":      system,
			"ticket_url":  url,
		}
		for k, v := range extra {
			details[k] = v
		}
		if _, err := ledger.Append("finding.ticketed", "operator", f.ShortID(), details); err != nil {
			return err
		}
		if err := st.MarkFindingTicketed(ctx, f.Fingerprint, url); err != nil {
			return err
		}
		for _, list := range [][]core.Finding{report.Findings, report.PushFindings} {
			for i := range list {
				if list[i].Fingerprint == f.Fingerprint {
					list[i].Status = core.StatusTicketed
					list[i].TicketURL = url
				}
			}
		}
		return nil
	}

	if opts.SyncLinear {
		lc := ticketing.NewLinearClient(cfg.Ticketing.Linear.TeamID, firstNonEmpty(cfg.Ticketing.Linear.APIKeyVaultRef, defaultLinearKeyRef), secrets, g.HTTPClient)
		if ep := strings.TrimSpace(cfg.Ticketing.Linear.Endpoint); ep != "" {
			lc.Endpoint = ep
		}
		if ds := strings.TrimSpace(cfg.Ticketing.Linear.DoneStateID); ds != "" {
			lc.DoneStateID = ds
		}
		for _, f := range report.PushFindings {
			if f.Status == core.StatusTicketed || ticketing.LinearPriorityForFinding(f) > ticketing.LinearPriorityHigh {
				continue
			}
			fc := f
			issue, err := lc.CreateIssueAndAttach(ctx, &fc)
			if err != nil {
				return nil, fmt.Errorf("app: linear issue for %s: %w", f.ShortID(), err)
			}
			if err := markTicketed(fc, "linear", issue.URL, map[string]string{"identifier": issue.Identifier}); err != nil {
				return nil, err
			}
			res.LinearCreated = append(res.LinearCreated, *issue)
			res.Lines = append(res.Lines, fmt.Sprintf(" Linear issue · %s · %s · %s", issue.Identifier, f.ShortID(), issue.URL))
		}
		fixed, err := st.ListFindings(ctx, store.FindingFilter{Statuses: []core.FindingStatus{core.StatusFixed}})
		if err != nil {
			return nil, err
		}
		if len(fixed) > 0 {
			closed, err := lc.SyncFixedToDone(ctx, fixed)
			if err != nil {
				return nil, fmt.Errorf("app: linear sync fixed findings: %w", err)
			}
			for _, iss := range closed {
				if _, err := ledger.Append("finding.ticket_closed", "system", iss.Identifier, map[string]string{
					"fingerprint": iss.Fingerprint,
					"system":      "linear",
					"state":       iss.StateName,
				}); err != nil {
					return nil, err
				}
				res.Lines = append(res.Lines, fmt.Sprintf(" Linear issue closed · %s · fixed", iss.Identifier))
			}
			res.LinearClosed = closed
		}
		res.Lines = append(res.Lines, fmt.Sprintf(" Linear sync · %d created · %d closed", len(res.LinearCreated), len(res.LinearClosed)))
	}

	if id := strings.TrimSpace(opts.CreateGitLabIssueID); id != "" {
		f, err := st.GetFinding(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("app: lookup finding %q for GitLab issue: %w", id, err)
		}
		project := firstNonEmpty(opts.GitLabProject, cfg.Ticketing.GitLab.ProjectID)
		gc := ticketing.NewGitLabIssuesClient(project, firstNonEmpty(cfg.Ticketing.GitLab.TokenVaultRef, defaultGitLabRef), secrets, g.HTTPClient)
		if base := strings.TrimSpace(cfg.Ticketing.GitLab.BaseURL); base != "" {
			gc.BaseURL = base
		}
		gc.Confidential = cfg.Ticketing.GitLab.Confidential
		issue, err := gc.CreateIssueAndAttach(ctx, f)
		if err != nil {
			return nil, err
		}
		if err := markTicketed(*f, "gitlab", issue.WebURL, map[string]string{"project": project}); err != nil {
			return nil, err
		}
		res.GitLabIssue = issue
		res.Lines = append(res.Lines, fmt.Sprintf(" GitLab issue · %s", issue.WebURL))
	}

	if id := strings.TrimSpace(opts.CreateJiraIssueID); id != "" {
		f, err := st.GetFinding(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("app: lookup finding %q for Jira issue: %w", id, err)
		}
		project := firstNonEmpty(opts.JiraProject, cfg.Ticketing.Jira.ProjectKey)
		jc := ticketing.NewJiraClient(cfg.Ticketing.Jira.BaseURL, project, cfg.Ticketing.Jira.Email,
			firstNonEmpty(cfg.Ticketing.Jira.TokenVaultRef, defaultJiraRef), secrets, g.HTTPClient)
		if it := strings.TrimSpace(cfg.Ticketing.Jira.IssueType); it != "" {
			jc.IssueType = it
		}
		issue, err := jc.CreateIssueAndAttach(ctx, f)
		if err != nil {
			return nil, err
		}
		if err := markTicketed(*f, "jira", issue.BrowseURL, map[string]string{"project": project, "key": issue.Key}); err != nil {
			return nil, err
		}
		res.JiraIssue = issue
		res.Lines = append(res.Lines, fmt.Sprintf(" Jira issue · %s · %s", issue.Key, issue.BrowseURL))
	}

	if id := strings.TrimSpace(opts.MitigationDraftID); id != "" {
		f, err := st.GetFinding(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("app: lookup finding %q for mitigation draft: %w", id, err)
		}
		draft, err := cloudflare.GenerateMitigationDraft(*f, cloudflare.MitigationOptions{Ledger: ledger, Actor: "operator"})
		if err != nil {
			return nil, err
		}
		res.MitigationDraft = &draft
		res.Lines = append(res.Lines, renderMitigationDraft(draft)...)
	}
	return res, nil
}

// renderMitigationDraft prints deterministic, human-review-only virtual patch drafts. Nothing is applied.
func renderMitigationDraft(d cloudflare.MitigationDraft) []string {
	lines := []string{
		fmt.Sprintf(" Temporary mitigation draft · %s · %s · %s", d.FindingID, firstNonEmpty(d.CVE, "no CVE"), d.Service),
		fmt.Sprintf("   Template      %s · profile %s", d.TemplateID, d.Profile),
		"   Review        human review required · not applied automatically",
		fmt.Sprintf("   Cloudflare    action %s", d.RecommendedWAFAction),
		"",
		" Caddy",
	}
	lines = append(lines, indentBlock(d.CaddySnippet)...)
	lines = append(lines, "", " Nginx")
	lines = append(lines, indentBlock(d.NginxSnippet)...)
	lines = append(lines, "", " Cloudflare WAF expression")
	lines = append(lines, indentBlock(d.CloudflareWAFExpression)...)
	if n := strings.TrimSpace(d.Notes); n != "" {
		lines = append(lines, "", " Notes · "+ui.SanitizeCopy(n))
	}
	return lines
}

func indentBlock(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		out = append(out, "   "+l)
	}
	return out
}
