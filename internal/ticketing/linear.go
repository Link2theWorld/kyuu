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
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const (
	defaultLinearEndpoint = "https://api.linear.app/graphql"
	defaultTicketTimeout  = 15 * time.Second
)

// Linear priority levels: 1 = Urgent, 2 = High, 3 = Normal, 4 = Low.
const (
	LinearPriorityUrgent = 1
	LinearPriorityHigh   = 2
	LinearPriorityNormal = 3
	LinearPriorityLow    = 4
)

// LinearIssue represents a Linear remediation ticket managed by KYUU (PRD 3.2 & 4.2).
type LinearIssue struct {
	ID          string   `json:"id"`
	Identifier  string   `json:"identifier"`
	Title       string   `json:"title"`
	URL         string   `json:"url"`
	Priority    int      `json:"priority"`
	StateID     string   `json:"state_id,omitempty"`
	StateName   string   `json:"state_name,omitempty"`
	StateType   string   `json:"state_type,omitempty"`
	Labels      []string `json:"labels,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

// LinearClient synchronizes KYUU findings with Linear GraphQL issues and auto-closes fixed items (PRD 3.2 P1).
type LinearClient struct {
	Endpoint       string
	TeamID         string
	SecretVaultRef string
	Vault          notifiers.SecretGetter
	ExtraLabels    []string
	DoneStateID    string
	HTTPClient     *http.Client

	mu         sync.Mutex
	labelCache map[string]string
	cachedDone string
}

// NewLinearClient creates a LinearClient resolving its GraphQL API key from Vault.
func NewLinearClient(teamID, secretVaultRef string, vault notifiers.SecretGetter, httpClient *http.Client) *LinearClient {
	return &LinearClient{
		Endpoint:       defaultLinearEndpoint,
		TeamID:         strings.TrimSpace(teamID),
		SecretVaultRef: strings.TrimSpace(secretVaultRef),
		Vault:          vault,
		HTTPClient:     httpClient,
		labelCache:     make(map[string]string),
	}
}

// LinearPriorityForFinding maps finding severity & KEV status to Linear priority:
// 1 (Urgent) for INTRUSION / CRITICAL / KEV; 2 (High) for HIGH; 3 for MEDIUM; 4 for LOW.
func LinearPriorityForFinding(f core.Finding) int {
	if f.IsKEV() {
		return LinearPriorityUrgent
	}
	switch f.Severity {
	case core.RiskIntrusion, core.RiskCritical:
		return LinearPriorityUrgent
	case core.RiskHigh:
		return LinearPriorityHigh
	case core.RiskMedium:
		return LinearPriorityNormal
	default:
		return LinearPriorityLow
	}
}

const (
	linearQueryTeamMetadata = `query TeamMetadata($teamId: String!) {
  team(id: $teamId) {
    states { nodes { id name type } }
    labels { nodes { id name } }
  }
}`

	linearMutationCreateLabel = `mutation IssueLabelCreate($input: IssueLabelCreateInput!) {
  issueLabelCreate(input: $input) {
    success
    issueLabel { id name }
  }
}`

	linearMutationIssueCreate = `mutation IssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      title
      url
      priority
      state { id name type }
      labels { nodes { id name } }
    }
  }
}`

	linearQueryIssuesByFingerprint = `query IssuesByFingerprint($teamId: ID!, $marker: String!) {
  issues(filter: { team: { id: { eq: $teamId } }, description: { contains: $marker } }, first: 10) {
    nodes {
      id
      identifier
      title
      url
      priority
      description
      state { id name type }
      labels { nodes { id name } }
    }
  }
}`

	linearMutationIssueUpdate = `mutation IssueUpdate($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) {
    success
    issue {
      id
      identifier
      title
      url
      priority
      state { id name type }
      labels { nodes { id name } }
    }
  }
}`
)

type linearIssueNode struct {
	ID          string `json:"id"`
	Identifier  string `json:"identifier"`
	Title       string `json:"title"`
	URL         string `json:"url"`
	Priority    int    `json:"priority"`
	Description string `json:"description"`
	State       struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"state"`
	Labels struct {
		Nodes []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"nodes"`
	} `json:"labels"`
}

func (n linearIssueNode) toIssue(fp string) LinearIssue {
	lbls := make([]string, 0, len(n.Labels.Nodes))
	for _, l := range n.Labels.Nodes {
		if strings.TrimSpace(l.Name) != "" {
			lbls = append(lbls, l.Name)
		}
	}
	return LinearIssue{
		ID:          n.ID,
		Identifier:  n.Identifier,
		Title:       n.Title,
		URL:         n.URL,
		Priority:    n.Priority,
		StateID:     n.State.ID,
		StateName:   n.State.Name,
		StateType:   n.State.Type,
		Labels:      lbls,
		Fingerprint: fp,
	}
}

func isClosedLinearState(stateType, stateName string) bool {
	st := strings.ToLower(strings.TrimSpace(stateType))
	if st == "completed" || st == "canceled" || st == "cancelled" {
		return true
	}
	sn := strings.ToLower(strings.TrimSpace(stateName))
	return sn == "done" || sn == "completed" || sn == "canceled" || sn == "cancelled"
}

// CreateRemediationIssue creates (or returns an existing open) Linear remediation issue with priority 1/2,
// labels ("security", "zero-trust"), embedded finding Fingerprint, and sanitized deterministic remediation commands.
func (c *LinearClient) CreateRemediationIssue(ctx context.Context, finding core.Finding) (*LinearIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("ticketing(linear): %w", err)
	}

	clean := SanitizeFindingForTicket(finding)
	existing, err := c.findOpenIssueByFingerprint(ctx, token, clean.Fingerprint)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}

	wantLabels := dedupeNonEmpty(append([]string{"security", "zero-trust"}, c.ExtraLabels...))
	labelIDs, err := c.resolveLabelIDs(ctx, token, wantLabels)
	if err != nil {
		return nil, err
	}

	title := FormatTicketTitle(clean)
	desc := FormatTicketMarkdown(clean)
	prio := LinearPriorityForFinding(clean)

	input := map[string]any{
		"teamId":      c.TeamID,
		"title":       title,
		"description": desc,
		"priority":    prio,
	}
	if len(labelIDs) > 0 {
		input["labelIds"] = labelIDs
	}

	var resp struct {
		IssueCreate struct {
			Success bool            `json:"success"`
			Issue   linearIssueNode `json:"issue"`
		} `json:"issueCreate"`
	}
	if err := c.doGraphQL(ctx, token, linearMutationIssueCreate, map[string]any{"input": input}, &resp); err != nil {
		return nil, err
	}
	if !resp.IssueCreate.Success || resp.IssueCreate.Issue.ID == "" {
		return nil, errors.New("ticketing(linear): issueCreate returned unsuccessful result")
	}
	issue := resp.IssueCreate.Issue.toIssue(clean.Fingerprint)
	if len(issue.Labels) == 0 {
		issue.Labels = wantLabels
	}
	if issue.Priority == 0 {
		issue.Priority = prio
	}
	return &issue, nil
}

// CreateIssueAndAttach creates a Linear issue for finding and updates TicketURL and StatusTicketed.
func (c *LinearClient) CreateIssueAndAttach(ctx context.Context, finding *core.Finding) (*LinearIssue, error) {
	if finding == nil {
		return nil, errors.New("ticketing(linear): nil finding")
	}
	issue, err := c.CreateRemediationIssue(ctx, *finding)
	if err != nil {
		return nil, err
	}
	finding.EnsureFingerprint("")
	finding.TicketURL = issue.URL
	finding.Status = core.StatusTicketed
	return issue, nil
}

// FindIssueByFingerprint looks up an open Linear issue matching fingerprint.
func (c *LinearClient) FindIssueByFingerprint(ctx context.Context, fingerprint string) (*LinearIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		return nil, errors.New("ticketing(linear): fingerprint is required")
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("ticketing(linear): %w", err)
	}
	return c.findOpenIssueByFingerprint(ctx, token, fp)
}

// SyncFixedToDone automatically transitions open Linear issues matching fixed findings
// to the team's completed / Done workflow state (PRD 3.2 & 4.2).
func (c *LinearClient) SyncFixedToDone(ctx context.Context, fixedFindings []core.Finding) ([]LinearIssue, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if len(fixedFindings) == 0 {
		return nil, nil
	}
	token, err := notifiers.ResolveVaultSecret(c.Vault, c.SecretVaultRef)
	if err != nil {
		return nil, fmt.Errorf("ticketing(linear): %w", err)
	}

	var doneStateID string
	var transitioned []LinearIssue
	seenFP := make(map[string]bool)

	for _, f := range fixedFindings {
		if f.Status != "" && f.Status != core.StatusFixed {
			continue
		}
		cp := f
		fp := strings.TrimSpace(cp.EnsureFingerprint(""))
		if fp == "" || seenFP[fp] {
			continue
		}
		seenFP[fp] = true

		openIssues, err := c.listOpenIssuesByFingerprint(ctx, token, fp)
		if err != nil {
			return transitioned, err
		}
		if len(openIssues) == 0 {
			continue
		}
		if doneStateID == "" {
			doneStateID, err = c.resolveDoneStateID(ctx, token)
			if err != nil {
				return transitioned, err
			}
		}
		for _, openIss := range openIssues {
			updated, err := c.transitionIssue(ctx, token, openIss.ID, doneStateID, fp)
			if err != nil {
				return transitioned, err
			}
			transitioned = append(transitioned, *updated)
		}
	}
	return transitioned, nil
}

func (c *LinearClient) findOpenIssueByFingerprint(ctx context.Context, token, fp string) (*LinearIssue, error) {
	list, err := c.listOpenIssuesByFingerprint(ctx, token, fp)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	first := list[0]
	return &first, nil
}

func (c *LinearClient) listOpenIssuesByFingerprint(ctx context.Context, token, fp string) ([]LinearIssue, error) {
	marker := FingerprintMarker(fp)
	var resp struct {
		Issues struct {
			Nodes []linearIssueNode `json:"nodes"`
		} `json:"issues"`
	}
	vars := map[string]any{
		"teamId": c.TeamID,
		"marker": marker,
	}
	if err := c.doGraphQL(ctx, token, linearQueryIssuesByFingerprint, vars, &resp); err != nil {
		return nil, err
	}
	var out []LinearIssue
	for _, node := range resp.Issues.Nodes {
		if isClosedLinearState(node.State.Type, node.State.Name) {
			continue
		}
		if node.Description != "" && !strings.Contains(node.Description, fp) {
			continue
		}
		out = append(out, node.toIssue(fp))
	}
	return out, nil
}

func (c *LinearClient) transitionIssue(ctx context.Context, token, issueID, stateID, fp string) (*LinearIssue, error) {
	var resp struct {
		IssueUpdate struct {
			Success bool            `json:"success"`
			Issue   linearIssueNode `json:"issue"`
		} `json:"issueUpdate"`
	}
	vars := map[string]any{
		"id":    issueID,
		"input": map[string]any{"stateId": stateID},
	}
	if err := c.doGraphQL(ctx, token, linearMutationIssueUpdate, vars, &resp); err != nil {
		return nil, err
	}
	if !resp.IssueUpdate.Success {
		return nil, fmt.Errorf("ticketing(linear): issueUpdate failed for %q", issueID)
	}
	iss := resp.IssueUpdate.Issue.toIssue(fp)
	return &iss, nil
}

func (c *LinearClient) loadTeamMetadata(ctx context.Context, token string) error {
	var resp struct {
		Team struct {
			States struct {
				Nodes []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
					Type string `json:"type"`
				} `json:"nodes"`
			} `json:"states"`
			Labels struct {
				Nodes []struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"nodes"`
			} `json:"labels"`
		} `json:"team"`
	}
	if err := c.doGraphQL(ctx, token, linearQueryTeamMetadata, map[string]any{"teamId": c.TeamID}, &resp); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.labelCache == nil {
		c.labelCache = make(map[string]string)
	}
	for _, lbl := range resp.Team.Labels.Nodes {
		if lbl.ID != "" && lbl.Name != "" {
			c.labelCache[strings.ToLower(strings.TrimSpace(lbl.Name))] = lbl.ID
		}
	}
	var fallbackCompleted string
	for _, st := range resp.Team.States.Nodes {
		if st.ID == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(st.Type), "completed") {
			if strings.EqualFold(strings.TrimSpace(st.Name), "Done") {
				c.cachedDone = st.ID
				break
			}
			if fallbackCompleted == "" {
				fallbackCompleted = st.ID
			}
		} else if strings.EqualFold(strings.TrimSpace(st.Name), "Done") && fallbackCompleted == "" {
			fallbackCompleted = st.ID
		}
	}
	if c.cachedDone == "" && fallbackCompleted != "" {
		c.cachedDone = fallbackCompleted
	}
	return nil
}

func (c *LinearClient) resolveDoneStateID(ctx context.Context, token string) (string, error) {
	if strings.TrimSpace(c.DoneStateID) != "" {
		return strings.TrimSpace(c.DoneStateID), nil
	}
	c.mu.Lock()
	cached := c.cachedDone
	c.mu.Unlock()
	if cached != "" {
		return cached, nil
	}
	if err := c.loadTeamMetadata(ctx, token); err != nil {
		return "", err
	}
	c.mu.Lock()
	cached = c.cachedDone
	c.mu.Unlock()
	if cached == "" {
		return "", errors.New("ticketing(linear): no completed/Done workflow state found for team")
	}
	return cached, nil
}

func (c *LinearClient) resolveLabelIDs(ctx context.Context, token string, names []string) ([]string, error) {
	if err := c.loadTeamMetadata(ctx, token); err != nil {
		return nil, err
	}
	var ids []string
	for _, name := range names {
		key := strings.ToLower(strings.TrimSpace(name))
		c.mu.Lock()
		id := c.labelCache[key]
		c.mu.Unlock()
		if id != "" {
			ids = append(ids, id)
			continue
		}
		var createResp struct {
			IssueLabelCreate struct {
				Success    bool `json:"success"`
				IssueLabel struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"issueLabel"`
			} `json:"issueLabelCreate"`
		}
		input := map[string]any{"teamId": c.TeamID, "name": name}
		if err := c.doGraphQL(ctx, token, linearMutationCreateLabel, map[string]any{"input": input}, &createResp); err == nil &&
			createResp.IssueLabelCreate.Success && createResp.IssueLabelCreate.IssueLabel.ID != "" {
			newID := createResp.IssueLabelCreate.IssueLabel.ID
			c.mu.Lock()
			c.labelCache[key] = newID
			c.mu.Unlock()
			ids = append(ids, newID)
		}
	}
	return ids, nil
}

func (c *LinearClient) validate() error {
	if c == nil {
		return errors.New("ticketing(linear): nil client")
	}
	if strings.TrimSpace(c.TeamID) == "" {
		return errors.New("ticketing(linear): team_id is required")
	}
	return nil
}

func (c *LinearClient) endpointURL() string {
	if ep := strings.TrimSpace(c.Endpoint); ep != "" {
		return ep
	}
	return defaultLinearEndpoint
}

func (c *LinearClient) doGraphQL(ctx context.Context, token, query string, variables map[string]any, out any) error {
	reqBody, err := json.Marshal(map[string]any{
		"query":     query,
		"variables": variables,
	})
	if err != nil {
		return fmt.Errorf("ticketing(linear): encode graphql: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpointURL(), bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("ticketing(linear): build request: %w", err)
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kyuu/0.2")

	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultTicketTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			return fmt.Errorf("ticketing(linear): send request: %w", uerr.Err)
		}
		return errors.New("ticketing(linear): send request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("ticketing(linear): read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ticketing(linear): status %d: %s", resp.StatusCode, core.SanitizeUntrustedText(string(raw), 160))
	}

	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("ticketing(linear): decode envelope: %w", err)
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("ticketing(linear): graphql error: %s", core.SanitizeUntrustedText(env.Errors[0].Message, 160))
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("ticketing(linear): decode data: %w", err)
		}
	}
	return nil
}
