package ticketing

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

// JiraIssue represents a Jira Cloud issue created or updated via REST API v3.
type JiraIssue struct {
	ID          string   `json:"id"`
	Key         string   `json:"key"`
	BrowseURL   string   `json:"browse_url"`
	SelfURL     string   `json:"self"`
	Summary     string   `json:"summary"`
	Labels      []string `json:"labels"`
	Fingerprint string   `json:"fingerprint"`
}

// JiraClient creates ADF-formatted Jira Cloud v3 issues and executes workflow status transitions.
type JiraClient struct {
	BaseURL        string
	ProjectKey     string
	IssueType      string
	Email          string // When set (or when Vault secret is "email:token"), uses Basic Auth; otherwise Bearer Auth.
	SecretVaultRef string
	Vault          notifiers.SecretGetter
	ExtraLabels    []string
	HTTPClient     *http.Client
}

// NewJiraClient constructs a JiraClient backed by encrypted Vault credentials.
func NewJiraClient(baseURL, projectKey, email, secretVaultRef string, vault notifiers.SecretGetter, httpClient *http.Client) *JiraClient {
	return &JiraClient{
		BaseURL:        strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		ProjectKey:     strings.TrimSpace(projectKey),
		IssueType:      "Task",
		Email:          strings.TrimSpace(email),
		SecretVaultRef: strings.TrimSpace(secretVaultRef),
		Vault:          vault,
		HTTPClient:     httpClient,
	}
}

// JiraPriorityForFinding maps KYUU severity / KEV to standard Jira Cloud priority names.
func JiraPriorityForFinding(f core.Finding) string {
	if f.IsKEV() {
		return "Highest"
	}
	switch f.Severity {
	case core.RiskIntrusion, core.RiskCritical:
		return "Highest"
	case core.RiskHigh:
		return "High"
	case core.RiskMedium:
		return "Medium"
	default:
		return "Low"
	}
}

// BuildFindingADF builds a deeply sanitized Atlassian Document Format (ADF v1) document for Jira Cloud REST API v3.
func BuildFindingADF(finding core.Finding) map[string]any {
	clean := SanitizeFindingForTicket(finding)
	content := make([]map[string]any, 0, 12)

	content = append(content, adfHeading(2, "Summary"))
	bullets := []string{
		fmt.Sprintf("Severity: %s", notifiers.PlainRiskLabel(clean.Severity)),
	}
	if clean.RuleID != "" {
		if clean.Module != "" {
			bullets = append(bullets, fmt.Sprintf("Rule: %s (%s)", clean.RuleID, clean.Module))
		} else {
			bullets = append(bullets, fmt.Sprintf("Rule: %s", clean.RuleID))
		}
	}
	assetStr := firstNonEmpty(clean.Asset.ID, clean.Asset.Name, "Unknown")
	if clean.Asset.Host != "" {
		assetStr += " · host " + clean.Asset.Host
	}
	if clean.Asset.Location != "" {
		assetStr += " · " + clean.Asset.Location
	}
	bullets = append(bullets, "Asset: "+assetStr)

	reach := string(clean.Reachability.Level)
	if reach == "" {
		reach = "unknown"
	}
	if clean.Reachability.Verified {
		reach += " · verified"
	}
	bullets = append(bullets, "Reachability: "+reach)

	if clean.Vuln != nil {
		if vid := firstNonEmpty(clean.Vuln.CVE, clean.Vuln.ID); vid != "" {
			bullets = append(bullets, fmt.Sprintf("Vulnerability: %s · KEV %t · EPSS %.4f · CVSS %.1f",
				vid, clean.Vuln.KEV, clean.EPSSScore(), clean.CVSSScore()))
		}
	}
	if clean.HistoryDays != nil && *clean.HistoryDays > 0 && *clean.HistoryDays < 90 {
		bullets = append(bullets, fmt.Sprintf("Login history: Last login: unknown · history %d d", *clean.HistoryDays))
	}
	content = append(content, adfBulletList(bullets))

	if clean.Explanation != "" || clean.AIExplanation != "" {
		content = append(content, adfHeading(2, "Explanation"))
		if clean.Explanation != "" {
			content = append(content, adfParagraph(clean.Explanation))
		}
		if clean.AIExplanation != "" {
			content = append(content, adfParagraph("AI · "+clean.AIExplanation))
		}
	}

	if len(clean.AttackPath) > 0 {
		content = append(content, adfHeading(2, "Attack path"))
		content = append(content, adfBulletList(clean.AttackPath))
	}

	if len(clean.Evidence) > 0 {
		if rawEv, err := marshalIndentedJSON(clean.Evidence); err == nil {
			content = append(content, adfHeading(2, "Evidence"))
			content = append(content, adfCodeBlock("json", rawEv))
		}
	}

	if !clean.Remediation.Empty() {
		content = append(content, adfHeading(2, "Remediation"))
		if clean.Remediation.TemplateID != "" {
			content = append(content, adfParagraph("Template: "+clean.Remediation.TemplateID))
		}
		for _, part := range clean.Remediation.Parts() {
			content = append(content, adfHeading(3, part.Kind.Label()))
			for _, n := range part.Notes {
				content = append(content, adfParagraph(n.Text))
			}
			if len(part.Commands) > 0 {
				content = append(content, adfCodeBlock("sh", strings.Join(part.Commands, "\n")))
			}
		}
		if clean.Remediation.Notes != "" {
			content = append(content, adfParagraph(clean.Remediation.Notes))
		}
	}

	firstSeen := "Unknown"
	if !clean.FirstSeenAt.IsZero() {
		firstSeen = clean.FirstSeenAt.UTC().Format("2006-01-02")
	}
	content = append(content, map[string]any{"type": "rule"})
	content = append(content, adfParagraph(fmt.Sprintf("Fingerprint: %s · Short ID: %s · First seen: %s · Tag: %s",
		clean.Fingerprint, clean.ShortID(), firstSeen, FingerprintMarker(clean.Fingerprint))))

	return map[string]any{
		"type":    "doc",
		"version": 1,
		"content": content,
	}
}

// CreateFindingIssue creates an ADF-formatted Jira Cloud v3 issue via POST /rest/api/3/issue.
func (c *JiraClient) CreateFindingIssue(ctx context.Context, finding core.Finding) (*JiraIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	authHdr, err := c.resolveAuthHeader()
	if err != nil {
		return nil, err
	}

	clean := SanitizeFindingForTicket(finding)
	summary := FormatTicketTitle(clean)
	adfDoc := BuildFindingADF(clean)
	labels := dedupeNonEmpty(append([]string{
		KyuuSeverityLabel(clean.Severity),
		"security",
		"zero-trust",
	}, c.ExtraLabels...))

	issueType := strings.TrimSpace(c.IssueType)
	if issueType == "" {
		issueType = "Task"
	}

	fields := map[string]any{
		"project":     map[string]string{"key": c.ProjectKey},
		"summary":     summary,
		"description": adfDoc,
		"issuetype":   map[string]string{"name": issueType},
		"priority":    map[string]string{"name": JiraPriorityForFinding(clean)},
		"labels":      labels,
	}
	endpoint := c.BaseURL + "/rest/api/3/issue"
	status, raw, err := c.doJSON(ctx, authHdr, http.MethodPost, endpoint, map[string]any{"fields": fields})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("ticketing(jira): create issue status %d: %s", status, core.SanitizeUntrustedText(string(raw), 160))
	}

	var resp struct {
		ID   string `json:"id"`
		Key  string `json:"key"`
		Self string `json:"self"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("ticketing(jira): decode response: %w", err)
	}
	browseURL := ""
	if resp.Key != "" {
		browseURL = c.BaseURL + "/browse/" + resp.Key
	}
	return &JiraIssue{
		ID:          resp.ID,
		Key:         resp.Key,
		BrowseURL:   browseURL,
		SelfURL:     resp.Self,
		Summary:     summary,
		Labels:      labels,
		Fingerprint: clean.Fingerprint,
	}, nil
}

// CreateIssueAndAttach creates a Jira Cloud issue and updates TicketURL + StatusTicketed on finding.
func (c *JiraClient) CreateIssueAndAttach(ctx context.Context, finding *core.Finding) (*JiraIssue, error) {
	if finding == nil {
		return nil, errors.New("ticketing(jira): nil finding")
	}
	iss, err := c.CreateFindingIssue(ctx, *finding)
	if err != nil {
		return nil, err
	}
	finding.EnsureFingerprint("")
	finding.TicketURL = iss.BrowseURL
	finding.Status = core.StatusTicketed
	return iss, nil
}

// TransitionIssue queries available workflow transitions on issueKeyOrID and transitions it to targetStatus (e.g. "Done").
func (c *JiraClient) TransitionIssue(ctx context.Context, issueKeyOrID, targetStatus string) error {
	if err := c.validate(); err != nil {
		return err
	}
	key := strings.TrimSpace(issueKeyOrID)
	if key == "" {
		return errors.New("ticketing(jira): issue key or ID is required")
	}
	authHdr, err := c.resolveAuthHeader()
	if err != nil {
		return err
	}

	transURL := fmt.Sprintf("%s/rest/api/3/issue/%s/transitions", c.BaseURL, url.PathEscape(key))
	status, raw, err := c.doJSON(ctx, authHdr, http.MethodGet, transURL, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("ticketing(jira): list transitions status %d: %s", status, core.SanitizeUntrustedText(string(raw), 160))
	}

	var listResp struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				Name           string `json:"name"`
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := json.Unmarshal(raw, &listResp); err != nil {
		return fmt.Errorf("ticketing(jira): decode transitions: %w", err)
	}

	want := strings.TrimSpace(targetStatus)
	var chosenID string
	for _, tr := range listResp.Transitions {
		if want != "" && (strings.EqualFold(tr.To.Name, want) || strings.EqualFold(tr.Name, want)) {
			chosenID = tr.ID
			break
		}
		if (want == "" || strings.EqualFold(want, "done")) && strings.EqualFold(tr.To.StatusCategory.Key, "done") && chosenID == "" {
			chosenID = tr.ID
		}
	}
	if chosenID == "" {
		return fmt.Errorf("ticketing(jira): no matching transition %q available for %s", want, key)
	}

	pStatus, pRaw, err := c.doJSON(ctx, authHdr, http.MethodPost, transURL, map[string]any{
		"transition": map[string]string{"id": chosenID},
	})
	if err != nil {
		return err
	}
	if pStatus < 200 || pStatus >= 300 {
		return fmt.Errorf("ticketing(jira): execute transition status %d: %s", pStatus, core.SanitizeUntrustedText(string(pRaw), 160))
	}
	return nil
}

func (c *JiraClient) resolveAuthHeader() (string, error) {
	secret, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return "", fmt.Errorf("ticketing(jira): %w", err)
	}
	if strings.TrimSpace(c.Email) != "" {
		cred := strings.TrimSpace(c.Email) + ":" + secret
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(cred)), nil
	}
	if strings.Contains(secret, ":") && !strings.HasPrefix(strings.ToLower(secret), "bearer ") {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(secret)), nil
	}
	if strings.HasPrefix(secret, "Bearer ") || strings.HasPrefix(secret, "Basic ") {
		return secret, nil
	}
	return "Bearer " + secret, nil
}

func (c *JiraClient) validate() error {
	if c == nil {
		return errors.New("ticketing(jira): nil client")
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		return errors.New("ticketing(jira): base_url is required")
	}
	if strings.TrimSpace(c.ProjectKey) == "" {
		return errors.New("ticketing(jira): project_key is required")
	}
	return nil
}

func (c *JiraClient) doJSON(ctx context.Context, authHdr, method, targetURL string, payload any) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("ticketing(jira): encode payload: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("ticketing(jira): build request: %w", err)
	}
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "kyuu/0.3")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTicketTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			return 0, nil, fmt.Errorf("ticketing(jira): send request: %w", uerr.Err)
		}
		return 0, nil, errors.New("ticketing(jira): send request failed")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("ticketing(jira): read response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

func adfHeading(level int, text string) map[string]any {
	return map[string]any{
		"type":  "heading",
		"attrs": map[string]any{"level": level},
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	}
}

func adfParagraph(text string) map[string]any {
	return map[string]any{
		"type": "paragraph",
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
	}
}

func adfCodeBlock(lang, code string) map[string]any {
	return map[string]any{
		"type":  "codeBlock",
		"attrs": map[string]any{"language": lang},
		"content": []map[string]any{
			{"type": "text", "text": code},
		},
	}
}

func adfBulletList(items []string) map[string]any {
	listItems := make([]map[string]any, 0, len(items))
	for _, it := range items {
		listItems = append(listItems, map[string]any{
			"type": "listItem",
			"content": []map[string]any{
				adfParagraph(it),
			},
		})
	}
	return map[string]any{
		"type":    "bulletList",
		"content": listItems,
	}
}
