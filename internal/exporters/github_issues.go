package exporters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"
	githubAPIVersion     = "2022-11-28"
	defaultExportTimeout = 15 * time.Second
)

// GitHubLabel represents a repository label definition synced via GitHub REST API (PRD 11.10).
type GitHubLabel struct {
	Name        string `json:"name"`
	Color       string `json:"color"`
	Description string `json:"description,omitempty"`
}

// AllKyuuLabels returns the canonical PRD 11.10 GitHub Issue labels using PRD 11.3 light-theme hex values.
func AllKyuuLabels() []GitHubLabel {
	return []GitHubLabel{
		{Name: "kyuu:intrusion", Color: "BA1A1A", Description: "KYUU active canary intrusion alert"},
		{Name: "kyuu:critical", Color: "8B5000", Description: "KYUU critical severity finding"},
		{Name: "kyuu:high", Color: "8B5000", Description: "KYUU high severity finding"},
		{Name: "kyuu:medium", Color: "564148", Description: "KYUU medium severity finding"},
		{Name: "kyuu:low", Color: "564148", Description: "KYUU low severity finding"},
	}
}

// LabelForRisk maps a core.RiskLevel to its PRD 11.10 GitHub Issue label and hex color.
func LabelForRisk(level core.RiskLevel) GitHubLabel {
	switch level {
	case core.RiskIntrusion:
		return GitHubLabel{Name: "kyuu:intrusion", Color: "BA1A1A", Description: "KYUU active canary intrusion alert"}
	case core.RiskCritical:
		return GitHubLabel{Name: "kyuu:critical", Color: "8B5000", Description: "KYUU critical severity finding"}
	case core.RiskHigh:
		return GitHubLabel{Name: "kyuu:high", Color: "8B5000", Description: "KYUU high severity finding"}
	case core.RiskMedium:
		return GitHubLabel{Name: "kyuu:medium", Color: "564148", Description: "KYUU medium severity finding"}
	case core.RiskLow:
		return GitHubLabel{Name: "kyuu:low", Color: "564148", Description: "KYUU low severity finding"}
	default:
		return GitHubLabel{Name: "kyuu:low", Color: "564148", Description: "KYUU security finding"}
	}
}

// CreatedIssue records the created GitHub Issue metadata returned by POST /repos/{owner}/{repo}/issues.
type CreatedIssue struct {
	Number      int      `json:"number"`
	HTMLURL     string   `json:"html_url"`
	APIURL      string   `json:"url"`
	Title       string   `json:"title"`
	Labels      []string `json:"labels"`
	Fingerprint string   `json:"fingerprint"`
}

// GitHubIssuesClient creates sanitized GitHub Issues and syncs PRD 11.10 kyuu:* labels (PRD 3.2).
type GitHubIssuesClient struct {
	BaseURL        string
	Owner          string
	Repo           string
	SecretVaultRef string
	Vault          notifiers.SecretGetter
	ExtraLabels    []string
	HTTPClient     *http.Client

	mu           sync.Mutex
	syncedLabels map[string]bool
}

// NewGitHubIssuesClient creates a GitHubIssuesClient resolving its API token from Vault.
func NewGitHubIssuesClient(owner, repo, secretVaultRef string, vault notifiers.SecretGetter, httpClient *http.Client) *GitHubIssuesClient {
	return &GitHubIssuesClient{
		BaseURL:        defaultGitHubAPIBase,
		Owner:          strings.TrimSpace(owner),
		Repo:           strings.TrimSpace(repo),
		SecretVaultRef: strings.TrimSpace(secretVaultRef),
		Vault:          vault,
		HTTPClient:     httpClient,
		syncedLabels:   make(map[string]bool),
	}
}

// NewGitHubIssuesClientFromSlug creates a GitHubIssuesClient from an "owner/repo" slug.
func NewGitHubIssuesClientFromSlug(slug, secretVaultRef string, vault notifiers.SecretGetter, httpClient *http.Client) (*GitHubIssuesClient, error) {
	parts := strings.Split(strings.Trim(strings.TrimSpace(slug), "/"), "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return nil, fmt.Errorf("exporters(github): invalid owner/repo slug %q", slug)
	}
	return NewGitHubIssuesClient(parts[0], parts[1], secretVaultRef, vault, httpClient), nil
}

// SyncLabels creates or updates all 5 canonical PRD 11.10 kyuu:* labels in the target repository.
func (c *GitHubIssuesClient) SyncLabels(ctx context.Context) error {
	for _, lbl := range AllKyuuLabels() {
		if err := c.EnsureLabel(ctx, lbl); err != nil {
			return err
		}
	}
	return nil
}

// EnsureLabel idempotently creates or updates a single kyuu:* label on GitHub.
func (c *GitHubIssuesClient) EnsureLabel(ctx context.Context, label GitHubLabel) error {
	if err := c.validateTarget(); err != nil {
		return err
	}
	c.mu.Lock()
	already := c.syncedLabels[label.Name]
	c.mu.Unlock()
	if already {
		return nil
	}

	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return fmt.Errorf("exporters(github): %w", err)
	}

	labelsURL := fmt.Sprintf("%s/repos/%s/%s/labels", c.apiBase(), url.PathEscape(c.Owner), url.PathEscape(c.Repo))
	status, _, err := c.doGitHubJSON(ctx, token, http.MethodPost, labelsURL, label)
	if err != nil {
		return err
	}
	if status == http.StatusUnprocessableEntity || status == http.StatusConflict {
		patchURL := labelsURL + "/" + url.PathEscape(label.Name)
		patchPayload := map[string]string{
			"color":       label.Color,
			"description": label.Description,
		}
		patchStatus, respBody, patchErr := c.doGitHubJSON(ctx, token, http.MethodPatch, patchURL, patchPayload)
		if patchErr != nil {
			return patchErr
		}
		if patchStatus < 200 || patchStatus >= 300 {
			return fmt.Errorf("exporters(github): update label %q failed with status %d: %s",
				label.Name, patchStatus, core.SanitizeUntrustedText(string(respBody), 160))
		}
	} else if status < 200 || status >= 300 {
		return fmt.Errorf("exporters(github): create label %q failed with status %d", label.Name, status)
	}

	c.mu.Lock()
	if c.syncedLabels == nil {
		c.syncedLabels = make(map[string]bool)
	}
	c.syncedLabels[label.Name] = true
	c.mu.Unlock()
	return nil
}

// CreateFindingIssue syncs the finding's kyuu:* severity label and creates a GitHub Issue with sanitized evidence,
// attack path, deterministic remediation commands, and fingerprint ID.
func (c *GitHubIssuesClient) CreateFindingIssue(ctx context.Context, finding core.Finding) (*CreatedIssue, error) {
	if err := c.validateTarget(); err != nil {
		return nil, err
	}
	clean := sanitizeFindingForExport(finding)
	lbl := LabelForRisk(clean.Severity)
	if err := c.EnsureLabel(ctx, lbl); err != nil {
		return nil, err
	}

	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("exporters(github): %w", err)
	}

	labels := dedupeStrings(append([]string{lbl.Name}, c.ExtraLabels...))
	title := FormatFindingIssueTitle(clean)
	body := FormatFindingIssueBody(clean)

	return c.postIssue(ctx, token, title, body, labels, clean.Fingerprint)
}

// CreateIssueAndAttach creates a GitHub Issue for finding and records TicketURL + StatusTicketed on finding.
func (c *GitHubIssuesClient) CreateIssueAndAttach(ctx context.Context, finding *core.Finding) (*CreatedIssue, error) {
	if finding == nil {
		return nil, errors.New("exporters(github): nil finding")
	}
	created, err := c.CreateFindingIssue(ctx, *finding)
	if err != nil {
		return nil, err
	}
	finding.EnsureFingerprint("")
	finding.TicketURL = created.HTMLURL
	finding.Status = core.StatusTicketed
	return created, nil
}

// CreateIntrusionIssue syncs kyuu:intrusion (BA1A1A) and creates a GitHub Issue with defanged decoy URLs
// and sanitized attacker telemetry.
func (c *GitHubIssuesClient) CreateIntrusionIssue(ctx context.Context, alert core.IntrusionAlert) (*CreatedIssue, error) {
	if err := c.validateTarget(); err != nil {
		return nil, err
	}
	lbl := LabelForRisk(core.RiskIntrusion)
	if err := c.EnsureLabel(ctx, lbl); err != nil {
		return nil, err
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("exporters(github): %w", err)
	}

	rendered := notifiers.FormatNotification(core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: &alert,
	}, false, notifiers.PlainRiskLabel)

	title := fmt.Sprintf("[INTRUSION] %s", rendered.Title)
	var b strings.Builder
	b.WriteString("## Intrusion Alert\n\n")
	for _, f := range rendered.Fields {
		fmt.Fprintf(&b, "- **%s:** %s\n", f.Name, f.Value)
	}
	if len(rendered.SummaryLines) > 0 {
		b.WriteString("\n### Intel Brief\n\n")
		for _, line := range rendered.SummaryLines {
			b.WriteString(line + "\n")
		}
	}
	if rendered.ActionsLine != "" {
		b.WriteString("\n### Response Actions\n\n")
		for _, act := range strings.Split(rendered.ActionsLine, " · ") {
			fmt.Fprintf(&b, "- [ ] %s\n", act)
		}
	}
	fp := alert.ID
	if fp == "" {
		fp = core.ComputeFingerprint("intrusion", alert.Trap.ID, alert.Event.ID)
	}
	fmt.Fprintf(&b, "\n---\nAlert ID: `%s`\n", core.SanitizeUntrustedText(fp, 80))

	labels := dedupeStrings(append([]string{lbl.Name}, c.ExtraLabels...))
	return c.postIssue(ctx, token, title, b.String(), labels, fp)
}

func (c *GitHubIssuesClient) postIssue(ctx context.Context, token, title, body string, labels []string, fp string) (*CreatedIssue, error) {
	issuesURL := fmt.Sprintf("%s/repos/%s/%s/issues", c.apiBase(), url.PathEscape(c.Owner), url.PathEscape(c.Repo))
	reqPayload := map[string]any{
		"title":  title,
		"body":   body,
		"labels": labels,
	}
	status, respBody, err := c.doGitHubJSON(ctx, token, http.MethodPost, issuesURL, reqPayload)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("exporters(github): create issue failed with status %d: %s",
			status, core.SanitizeUntrustedText(string(respBody), 160))
	}

	var ghResp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
		URL     string `json:"url"`
		Title   string `json:"title"`
		Labels  []struct {
			Name string `json:"name"`
		} `json:"labels"`
	}
	if err := json.Unmarshal(respBody, &ghResp); err != nil {
		return nil, fmt.Errorf("exporters(github): decode response: %w", err)
	}

	outLabels := make([]string, 0, len(ghResp.Labels))
	for _, l := range ghResp.Labels {
		outLabels = append(outLabels, l.Name)
	}
	if len(outLabels) == 0 {
		outLabels = labels
	}
	outTitle := ghResp.Title
	if outTitle == "" {
		outTitle = title
	}
	return &CreatedIssue{
		Number:      ghResp.Number,
		HTMLURL:     ghResp.HTMLURL,
		APIURL:      ghResp.URL,
		Title:       outTitle,
		Labels:      outLabels,
		Fingerprint: fp,
	}, nil
}

// FormatFindingIssueTitle builds a restrained factual GitHub Issue title (PRD 11.9).
func FormatFindingIssueTitle(f core.Finding) string {
	sev := notifiers.PlainRiskLabel(f.Severity)
	cleanTitle := notifiers.CleanCopy(redactSecretText(f.Title))
	if cleanTitle == "" {
		cleanTitle = notifiers.CleanCopy(f.RuleID)
	}
	prefix := "[" + sev + "]"
	if strings.HasPrefix(cleanTitle, prefix) {
		return cleanTitle
	}
	return prefix + " " + cleanTitle
}

// FormatFindingIssueBody renders sanitized Markdown containing summary metadata, explanation,
// deterministic attack path, sanitized evidence, deterministic remediation commands, and fingerprint ID.
func FormatFindingIssueBody(f core.Finding) string {
	clean := sanitizeFindingForExport(f)
	var b strings.Builder

	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "- **Severity:** `%s`\n", notifiers.PlainRiskLabel(clean.Severity))
	if clean.RuleID != "" {
		if clean.Module != "" {
			fmt.Fprintf(&b, "- **Rule:** `%s` (`%s`)\n", clean.RuleID, clean.Module)
		} else {
			fmt.Fprintf(&b, "- **Rule:** `%s`\n", clean.RuleID)
		}
	}
	assetLabel := firstNonEmptyStr(clean.Asset.ID, clean.Asset.Name, "Unknown")
	fmt.Fprintf(&b, "- **Asset:** `%s`", assetLabel)
	if clean.Asset.Host != "" {
		fmt.Fprintf(&b, " · host `%s`", clean.Asset.Host)
	}
	if clean.Asset.Scope != "" {
		fmt.Fprintf(&b, " · scope `%s`", clean.Asset.Scope)
	}
	if clean.Asset.Location != "" {
		fmt.Fprintf(&b, " · `%s`", clean.Asset.Location)
	}
	b.WriteString("\n")

	reachLevel := string(clean.Reachability.Level)
	if reachLevel == "" {
		reachLevel = "unknown"
	}
	fmt.Fprintf(&b, "- **Reachability:** `%s`", reachLevel)
	if clean.Reachability.Verified {
		b.WriteString(" · verified")
	}
	if len(clean.Reachability.Sources) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(clean.Reachability.Sources, ", "))
	}
	b.WriteString("\n")

	if clean.Vuln != nil {
		vulnID := firstNonEmptyStr(clean.Vuln.CVE, clean.Vuln.ID)
		if vulnID != "" {
			fmt.Fprintf(&b, "- **Vulnerability:** `%s` · KEV `%t` · EPSS `%.4f` · CVSS `%.1f`",
				vulnID, clean.Vuln.KEV, clean.EPSSScore(), clean.CVSSScore())
			if clean.Vuln.Package != "" {
				fmt.Fprintf(&b, " · package `%s`", clean.Vuln.Package)
				if clean.Vuln.InstalledVersion != "" {
					fmt.Fprintf(&b, " (`%s`", clean.Vuln.InstalledVersion)
					if clean.Vuln.FixedVersion != "" {
						fmt.Fprintf(&b, " -> `%s`", clean.Vuln.FixedVersion)
					}
					b.WriteString(")")
				}
			}
			b.WriteString("\n")
		}
	}
	if clean.HistoryDays != nil && *clean.HistoryDays > 0 && *clean.HistoryDays < 90 {
		fmt.Fprintf(&b, "- **Login history:** Last login: unknown · history %d d\n", *clean.HistoryDays)
	}

	if clean.Explanation != "" || clean.AIExplanation != "" {
		b.WriteString("\n## Explanation\n\n")
		if clean.Explanation != "" {
			b.WriteString(clean.Explanation + "\n")
		}
		if clean.AIExplanation != "" {
			if clean.Explanation != "" {
				b.WriteString("\n")
			}
			b.WriteString("`AI` " + clean.AIExplanation + "\n")
		}
	}

	if len(clean.AttackPath) > 0 {
		b.WriteString("\n## Attack path\n\n")
		for i, hop := range clean.AttackPath {
			fmt.Fprintf(&b, "%d. %s\n", i+1, hop)
		}
	}

	if len(clean.Evidence) > 0 {
		if rawEv, err := marshalCleanJSONIndent(clean.Evidence); err == nil {
			b.WriteString("\n## Evidence\n\n```json\n")
			b.WriteString(rawEv)
			b.WriteString("\n```\n")
		}
	}

	if clean.Remediation.TemplateID != "" || len(clean.Remediation.Commands) > 0 || clean.Remediation.Notes != "" {
		b.WriteString("\n## Remediation\n\n")
		if clean.Remediation.TemplateID != "" {
			fmt.Fprintf(&b, "Template: `%s`\n\n", clean.Remediation.TemplateID)
		}
		if len(clean.Remediation.Commands) > 0 {
			b.WriteString("```sh\n")
			for _, cmd := range clean.Remediation.Commands {
				b.WriteString(cmd + "\n")
			}
			b.WriteString("```\n")
		}
		if clean.Remediation.Notes != "" {
			b.WriteString("\n" + clean.Remediation.Notes + "\n")
		}
	}

	firstSeen := "Unknown"
	if !clean.FirstSeenAt.IsZero() {
		firstSeen = clean.FirstSeenAt.UTC().Format("2006-01-02")
	}
	fmt.Fprintf(&b, "\n---\nFingerprint: `%s` · Short ID: `%s` · First seen: `%s`\n",
		clean.Fingerprint, clean.ShortID(), firstSeen)
	return b.String()
}

func (c *GitHubIssuesClient) validateTarget() error {
	if c == nil {
		return errors.New("exporters(github): nil client")
	}
	if strings.TrimSpace(c.Owner) == "" || strings.TrimSpace(c.Repo) == "" {
		return errors.New("exporters(github): repository owner and repo are required")
	}
	return nil
}

func (c *GitHubIssuesClient) apiBase() string {
	base := strings.TrimSpace(c.BaseURL)
	if base == "" {
		base = defaultGitHubAPIBase
	}
	return strings.TrimRight(base, "/")
}

func (c *GitHubIssuesClient) doGitHubJSON(ctx context.Context, token, method, targetURL string, payload any) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, fmt.Errorf("exporters(github): encode payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, fmt.Errorf("exporters(github): build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kyuu/0.1")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultExportTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			return 0, nil, fmt.Errorf("exporters(github): request failed: %w", uerr.Err)
		}
		return 0, nil, errors.New("exporters(github): request failed")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("exporters(github): read response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

func sanitizeFindingForExport(f core.Finding) core.Finding {
	out := f
	out.EnsureFingerprint("")
	out.Evidence = core.SanitizeEvidence(f.Evidence)
	out.Title = notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(f.Title)))
	out.Explanation = notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(f.Explanation)))
	out.AIExplanation = notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(f.AIExplanation)))
	if len(f.AttackPath) > 0 {
		hops := make([]string, len(f.AttackPath))
		for i, h := range f.AttackPath {
			hops[i] = notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(h)))
		}
		out.AttackPath = hops
	}
	if len(f.Remediation.Params) > 0 {
		sanParams := core.SanitizeEvidence(stringMapToAny(f.Remediation.Params))
		cleanParams := make(map[string]string, len(sanParams))
		for k, v := range sanParams {
			cleanParams[k] = fmt.Sprint(v)
		}
		out.Remediation.Params = cleanParams
	}
	out.Remediation.Notes = notifiers.CleanCopy(notifiers.DefangURLsInText(redactSecretText(f.Remediation.Notes)))
	return out
}

func redactSecretText(s string) string {
	if s == "" {
		return ""
	}
	san := core.SanitizeEvidence(map[string]any{"msg": s})
	if v, ok := san["msg"].(string); ok {
		return v
	}
	return s
}

func stringMapToAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func marshalCleanJSONIndent(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	return out
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
