package ticketing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const defaultGitLabBaseURL = "https://gitlab.com"

// GitLabIssue represents a GitLab project issue returned by REST API v4.
type GitLabIssue struct {
	ID          int      `json:"id"`
	IID         int      `json:"iid"`
	Title       string   `json:"title"`
	WebURL      string   `json:"web_url"`
	State       string   `json:"state"`
	Labels      []string `json:"labels"`
	Fingerprint string   `json:"fingerprint"`
}

// GitLabIssuesClient creates and closes sanitized GitLab REST v4 issues with kyuu:* labels (PRD 3.2 P2).
type GitLabIssuesClient struct {
	BaseURL        string
	ProjectID      string
	SecretVaultRef string
	Vault          notifiers.SecretGetter
	UseBearer      bool
	Confidential   bool
	ExtraLabels    []string
	HTTPClient     *http.Client
}

// NewGitLabIssuesClient constructs a GitLabIssuesClient resolving its API token from Vault.
func NewGitLabIssuesClient(projectID, secretVaultRef string, vault notifiers.SecretGetter, httpClient *http.Client) *GitLabIssuesClient {
	return &GitLabIssuesClient{
		BaseURL:        defaultGitLabBaseURL,
		ProjectID:      strings.TrimSpace(projectID),
		SecretVaultRef: strings.TrimSpace(secretVaultRef),
		Vault:          vault,
		Confidential:   true,
		HTTPClient:     httpClient,
	}
}

// CreateFindingIssue posts a deeply sanitized remediation issue to /api/v4/projects/:id/issues with kyuu:* labels.
func (c *GitLabIssuesClient) CreateFindingIssue(ctx context.Context, finding core.Finding) (*GitLabIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("ticketing(gitlab): %w", err)
	}

	clean := SanitizeFindingForTicket(finding)
	labels := dedupeNonEmpty(append([]string{KyuuSeverityLabel(clean.Severity)}, c.ExtraLabels...))
	title := FormatTicketTitle(clean)
	desc := FormatTicketMarkdown(clean)

	payload := map[string]any{
		"title":        title,
		"description":  desc,
		"labels":       strings.Join(labels, ","),
		"confidential": c.Confidential,
	}
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/issues", c.baseURL(), url.PathEscape(c.ProjectID))
	status, raw, err := c.doJSON(ctx, token, http.MethodPost, endpoint, payload)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("ticketing(gitlab): create issue status %d: %s", status, core.SanitizeUntrustedText(string(raw), 160))
	}

	var resp struct {
		ID     int      `json:"id"`
		IID    int      `json:"iid"`
		Title  string   `json:"title"`
		WebURL string   `json:"web_url"`
		State  string   `json:"state"`
		Labels []string `json:"labels"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("ticketing(gitlab): decode response: %w", err)
	}
	outLabels := resp.Labels
	if len(outLabels) == 0 {
		outLabels = labels
	}
	outTitle := resp.Title
	if outTitle == "" {
		outTitle = title
	}
	return &GitLabIssue{
		ID:          resp.ID,
		IID:         resp.IID,
		Title:       outTitle,
		WebURL:      resp.WebURL,
		State:       resp.State,
		Labels:      outLabels,
		Fingerprint: clean.Fingerprint,
	}, nil
}

// CreateIssueAndAttach creates a GitLab issue and records TicketURL + StatusTicketed on finding.
func (c *GitLabIssuesClient) CreateIssueAndAttach(ctx context.Context, finding *core.Finding) (*GitLabIssue, error) {
	if finding == nil {
		return nil, errors.New("ticketing(gitlab): nil finding")
	}
	iss, err := c.CreateFindingIssue(ctx, *finding)
	if err != nil {
		return nil, err
	}
	finding.EnsureFingerprint("")
	finding.TicketURL = iss.WebURL
	finding.Status = core.StatusTicketed
	return iss, nil
}

// CloseIssue transitions a GitLab issue IID to closed via PUT /api/v4/projects/:id/issues/:iid.
func (c *GitLabIssuesClient) CloseIssue(ctx context.Context, iid int) (*GitLabIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if iid <= 0 {
		return nil, errors.New("ticketing(gitlab): valid issue iid is required")
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("ticketing(gitlab): %w", err)
	}
	endpoint := fmt.Sprintf("%s/api/v4/projects/%s/issues/%s", c.baseURL(), url.PathEscape(c.ProjectID), strconv.Itoa(iid))
	status, raw, err := c.doJSON(ctx, token, http.MethodPut, endpoint, map[string]any{"state_event": "close"})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("ticketing(gitlab): close issue status %d: %s", status, core.SanitizeUntrustedText(string(raw), 160))
	}
	var iss GitLabIssue
	if err := json.Unmarshal(raw, &iss); err != nil {
		return nil, fmt.Errorf("ticketing(gitlab): decode response: %w", err)
	}
	return &iss, nil
}

func (c *GitLabIssuesClient) validate() error {
	if c == nil {
		return errors.New("ticketing(gitlab): nil client")
	}
	if strings.TrimSpace(c.ProjectID) == "" {
		return errors.New("ticketing(gitlab): project_id is required")
	}
	return nil
}

func (c *GitLabIssuesClient) baseURL() string {
	b := strings.TrimSpace(c.BaseURL)
	if b == "" {
		b = defaultGitLabBaseURL
	}
	return strings.TrimRight(b, "/")
}

func (c *GitLabIssuesClient) doJSON(ctx context.Context, token, method, targetURL string, payload any) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("ticketing(gitlab): encode payload: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("ticketing(gitlab): build request: %w", err)
	}
	if c.UseBearer {
		req.Header.Set("Authorization", "Bearer "+token)
	} else {
		req.Header.Set("PRIVATE-TOKEN", token)
	}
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
			return 0, nil, fmt.Errorf("ticketing(gitlab): send request: %w", uerr.Err)
		}
		return 0, nil, errors.New("ticketing(gitlab): send request failed")
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("ticketing(gitlab): read response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}
