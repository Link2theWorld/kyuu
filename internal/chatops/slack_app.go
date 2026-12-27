package chatops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	defaultSlackAPIBase = "https://slack.com/api"

	// Canonical Slack Block Kit action IDs.
	SlackActionCreateGitHubIssue = notifiers.ActionCreateGitHubIssue
	SlackActionCreateLinearIssue = notifiers.ActionCreateLinearIssue
	SlackActionCreateIssue       = notifiers.ActionCreateIssue
	SlackActionApproveCFBlock    = notifiers.ActionApproveCFBlock
	SlackActionAllowlist         = notifiers.ActionAllowlist

	// DefaultCloudflareBlockMode is the default non-destructive WAF action ("managed_challenge").
	DefaultCloudflareBlockMode = "managed_challenge"
	// DefaultCloudflareBlockTTL is the mandatory 7-day automatic expiration.
	DefaultCloudflareBlockTTL = 7 * 24 * time.Hour
	// DefaultAllowlistTTL is the default finite allowlist expiration duration.
	DefaultAllowlistTTL = 30 * 24 * time.Hour
)

// SlackApp implements Slack Socket Mode (outbound WebSocket via apps.connections.open, zero public callback URL)
// and verified HTTP Block Kit interaction routing with AllowedApprovers + security.Ledger enforcement.
type SlackApp struct {
	APIBaseURL            string
	AppTokenVaultRef      string // App-level token (xapp-...) for Socket Mode apps.connections.open
	SigningSecretVaultRef string // Signing secret for HTTP X-Slack-Signature verification
	Vault                 notifiers.SecretGetter
	Authorizer            *Authorizer
	Callbacks             ActionCallbacks
	MinimalDetail         bool
	Language              string // see notifiers.language
	AllowlistTTL          time.Duration
	NowFunc               func() time.Time
	HTTPClient            *http.Client
	Lost                  func(error) // called when the connection is lost and does not come back at once
}

// ErrSlackRefused means that Slack does not let the app in, and that trying again changes nothing.
var ErrSlackRefused = errors.New("chatops(slack): Slack refuses the app")

// slackPassing are the errors of apps.connections.open that end by themselves.
var slackPassing = map[string]bool{
	"internal_error": true, "fatal_error": true, "service_unavailable": true, "request_timeout": true,
	"ratelimited": true, "rate_limited": true, "team_added_to_org": true,
}

// Waits between two connections.
var (
	slackRetryFirst = time.Second
	slackRetryMost  = 5 * time.Minute
)

// BuildInteractiveFindingCard renders a Slack Block Kit payload for a finding with interactive buttons:
// "Create GitHub issue", "Sync to Linear", and "Allowlist".
func BuildInteractiveFindingCard(f core.Finding, minimal bool, language string) map[string]any {
	l := wording.Of(language)
	fid := f.ShortID()
	if minimal {
		fid = safeMinimalToken(fid, "finding", f.Asset.Host, f.Asset.Location, f.Asset.Name)
	}
	ev := core.NotificationEvent{
		Kind:          core.NotifyAuditSummary,
		MinimalDetail: minimal,
		Language:      language,
		Report:        &core.AuditReport{Findings: []core.Finding{f}, PushFindings: []core.Finding{f}},
	}
	sev := l.Level(f.Severity)
	var sectionText, fallbackText string
	if minimal {
		sectionText = fmt.Sprintf("*%s*\n%s", sev, l.Say("locally", wording.Vars{"cmd": "`kyuu show " + fid + "`"}))
		fallbackText = fmt.Sprintf("KYUU · %s · %s", sev, l.Say("locally", wording.Vars{"cmd": "kyuu show " + fid}))
	} else {
		item := notifiers.FormatNotification(ev, false, notifiers.PlainRiskLabel).Findings[0]
		host := notifiers.CleanCopy(firstNonEmpty(f.Asset.Host, f.Asset.Name, f.Asset.ID, l.Say("unknown", nil)))
		fallbackText = notifiers.TruncateRunes(item.Title, 72)
		sectionText = fmt.Sprintf("*%s*  %s\n%s · %s · `%s`", sev, notifiers.EscapeSlack(fallbackText), notifiers.EscapeSlack(host), l.Reach(f.Reachability.Level), fid)
		if next := item.Next(); next != "" {
			sectionText += "\n" + l.Say("fix", nil) + " · " + notifiers.EscapeSlack(next)
		}
	}

	actionTargetID := f.Fingerprint
	if actionTargetID == "" {
		actionTargetID = fid
	}
	if minimal {
		actionTargetID = safeMinimalToken(actionTargetID, "finding", f.Asset.Host, f.Asset.Location, f.Asset.Name)
	}
	blocks := []map[string]any{
		{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": sectionText}},
		{
			"type": "actions",
			"elements": []map[string]any{
				slackButton(l.Say("createIssue", nil), SlackActionCreateGitHubIssue, "github:"+actionTargetID),
				slackButton(l.Say("syncLinear", nil), SlackActionCreateLinearIssue, "linear:"+actionTargetID),
				slackButton(l.Say("allowlist", nil), SlackActionAllowlist, actionTargetID+":30d"),
			},
		},
	}

	payload := map[string]any{"text": notifiers.EscapeSlack(fallbackText)}
	if color := notifiers.SlackColor(ev); color != "" {
		payload["attachments"] = []map[string]any{{"color": color, "blocks": blocks}}
	} else {
		payload["blocks"] = blocks
	}
	return payload
}

// BuildInteractiveIntrusionCard renders a Slack Block Kit intrusion alert card with buttons:
// "Approve Cloudflare block" (7-day managed_challenge) and "Create GitHub issue".
func BuildInteractiveIntrusionCard(alert core.IntrusionAlert, minimal bool, language string) map[string]any {
	l := wording.Of(language)
	ev := core.NotificationEvent{
		Kind:          core.NotifyIntrusionAlert,
		MinimalDetail: minimal,
		Language:      language,
		Intrusion:     &alert,
	}
	rendered := notifiers.FormatNotification(ev, minimal, notifiers.PlainRiskLabel)
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": notifiers.TruncateRunes(rendered.Title, 150)}},
	}
	for _, f := range rendered.Fields {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{"type": "mrkdwn", "text": fmt.Sprintf("*%s*\n%s", f.Name, notifiers.EscapeSlack(f.Value))},
		})
	}
	alertID := firstNonEmpty(alert.ID, "intrusion")
	if minimal {
		alertID = safeMinimalToken(alertID, "intrusion", alert.Trap.Host, alert.Event.Host, alert.Event.SourceIP, alert.Trap.Location)
	}
	var btns []map[string]any
	if !minimal && strings.TrimSpace(alert.Event.SourceIP) != "" {
		btns = append(btns, slackButton(l.Say("blockEdge", nil), SlackActionApproveCFBlock, alertID+"|"+strings.TrimSpace(alert.Event.SourceIP)))
	}
	btns = append(btns,
		slackButton(l.Say("createIssue", nil), SlackActionCreateGitHubIssue, "github:"+alertID),
		slackButton(l.Say("syncLinear", nil), SlackActionCreateLinearIssue, "linear:"+alertID),
	)
	blocks = append(blocks, map[string]any{"type": "actions", "elements": btns})
	return map[string]any{
		"text":        notifiers.EscapeSlack(rendered.PlainText),
		"attachments": []map[string]any{{"color": notifiers.SlackColorIntrusion, "blocks": blocks}},
	}
}

func safeMinimalToken(rawID, kind string, forbidden ...string) string {
	t := strings.TrimSpace(rawID)
	clean := t != "" && !strings.ContainsAny(t, "/\\:@ \t\r\n")
	if clean {
		lower := strings.ToLower(t)
		for _, bad := range forbidden {
			b := strings.ToLower(strings.TrimSpace(bad))
			if b != "" && strings.Contains(lower, b) {
				clean = false
				break
			}
		}
	}
	if clean {
		return t
	}
	return core.ComputeFingerprint("kyuu.chatops."+kind, t, strings.Join(forbidden, "|"))[:8]
}

func slackButton(label, actionID, value string) map[string]any {
	return map[string]any{
		"type":      "button",
		"text":      map[string]any{"type": "plain_text", "text": notifiers.CleanCopy(label)},
		"action_id": actionID,
		"value":     value,
	}
}

// OpenConnectionURL calls Slack's POST apps.connections.open with the Vault App-Level Token
// to obtain an outbound Socket Mode WebSocket URL (requiring zero public callback URL).
func (s *SlackApp) OpenConnectionURL(ctx context.Context) (string, error) {
	if s == nil {
		return "", errors.New("chatops(slack): nil app")
	}
	appToken, err := notifiers.ResolveVaultSecret(s.Vault, s.AppTokenVaultRef)
	if err != nil {
		return "", fmt.Errorf("chatops(slack): %w", err)
	}
	endpoint := s.apiBase() + "/apps.connections.open"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+appToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("chatops(slack): apps.connections.open failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("chatops(slack): apps.connections.open status %d", resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", errors.Join(ErrSlackRefused, err)
		}
		return "", err
	}
	var parsed struct {
		OK    bool   `json:"ok"`
		URL   string `json:"url"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("chatops(slack): decode apps.connections.open: %w", err)
	}
	if !parsed.OK || strings.TrimSpace(parsed.URL) == "" {
		err := fmt.Errorf("chatops(slack): apps.connections.open error: %s", core.SanitizeUntrustedText(parsed.Error, 120))
		if parsed.Error != "" && !slackPassing[parsed.Error] {
			return "", errors.Join(ErrSlackRefused, err)
		}
		return "", err
	}
	return strings.TrimSpace(parsed.URL), nil
}

type slackSocketEnvelope struct {
	EnvelopeID string          `json:"envelope_id"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
}

// RunSocketMode opens an outbound WebSocket via apps.connections.open, acknowledges Socket Mode envelopes,
// and dispatches interactive Block Kit actions (zero public callback URL required). It connects again after
// a lost connection, and returns only when ctx ends or Slack refuses the app.
func (s *SlackApp) RunSocketMode(ctx context.Context) error {
	if s == nil {
		return errors.New("chatops(slack): nil app")
	}
	if _, err := notifiers.ResolveVaultSecret(s.Vault, s.AppTokenVaultRef); err != nil {
		return fmt.Errorf("chatops(slack): %w", err)
	}
	told := false
	for wait := slackRetryFirst; ; wait = min(2*wait, slackRetryMost) {
		began := time.Now()
		wsURL, err := s.OpenConnectionURL(ctx)
		if err == nil {
			err = s.serveSocketConn(ctx, wsURL)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrSlackRefused) {
			return err
		}
		if time.Since(began) > slackRetryMost {
			wait, told = slackRetryFirst, false
		}
		if err != nil && wait > slackRetryFirst && !told && s.Lost != nil {
			told = true
			s.Lost(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait/2 + rand.N(wait)):
		}
	}
}

// serveSocketConn serves one connection until it ends. nil means that Slack asked for a new one.
func (s *SlackApp) serveSocketConn(ctx context.Context, wsURL string) error {
	ws, err := DialWebSocket(ctx, wsURL, nil)
	if err != nil {
		return err
	}
	defer ws.Close()

	for {
		msg, err := ws.ReadMessage(ctx)
		if err != nil {
			return err
		}
		var env slackSocketEnvelope
		if err := json.Unmarshal(msg, &env); err != nil {
			continue
		}
		if strings.TrimSpace(env.EnvelopeID) != "" {
			_ = ws.WriteJSON(map[string]string{"envelope_id": env.EnvelopeID})
		}
		switch env.Type {
		case "hello":
			continue
		case "disconnect":
			return nil
		case "interactive", "block_actions":
			reply, _ := s.HandleInteractionPayload(ctx, env.Payload)
			s.postResponseURLIfPresent(ctx, env.Payload, reply)
		}
	}
}

// ServeHTTP verifies X-Slack-Signature + 5-minute replay guard and routes HTTP interaction requests.
func (s *SlackApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	signingSecret, err := notifiers.ResolveVaultSecret(s.Vault, s.SigningSecretVaultRef)
	if err != nil {
		http.Error(w, "signing secret unavailable", http.StatusInternalServerError)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := VerifySlackRequest(r, rawBody, signingSecret, s.now()); err != nil {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	payloadJSON := rawBody
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/x-www-form-urlencoded") || bytes.HasPrefix(bytes.TrimSpace(rawBody), []byte("payload=")) {
		vals, err := url.ParseQuery(string(rawBody))
		if err != nil || strings.TrimSpace(vals.Get("payload")) == "" {
			http.Error(w, "missing payload", http.StatusBadRequest)
			return
		}
		payloadJSON = []byte(vals.Get("payload"))
	}

	msg, actErr := s.HandleInteractionPayload(r.Context(), payloadJSON)
	w.Header().Set("Content-Type", "application/json")
	if errors.Is(actErr, ErrUnauthorizedApprover) {
		w.WriteHeader(http.StatusForbidden)
	} else if actErr != nil && !errors.Is(actErr, ErrAlreadyHandled) {
		w.WriteHeader(http.StatusBadRequest)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"response_type":    "ephemeral",
		"replace_original": false,
		"text":             notifiers.CleanCopy(msg),
	})
}

type slackInteractionPayload struct {
	Type string `json:"type"`
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	Channel struct {
		ID string `json:"id"`
	} `json:"channel"`
	ResponseURL string `json:"response_url"`
	Actions     []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
	} `json:"actions"`
}

// HandleInteractionPayload authorizes the acting Slack user against AllowedApprovers, logs to security.Ledger
// BEFORE execution, and invokes the corresponding callback.
func (s *SlackApp) HandleInteractionPayload(ctx context.Context, payloadJSON []byte) (string, error) {
	l := wording.Of(s.Language)
	var p slackInteractionPayload
	if err := json.Unmarshal(payloadJSON, &p); err != nil {
		return l.Say("badPayload", nil), err
	}
	if len(p.Actions) == 0 {
		return l.Say("noAction", nil), errors.New("chatops(slack): empty actions")
	}
	act := actions{platform: "slack", authorizer: s.Authorizer, callbacks: s.Callbacks, allowlistTTL: s.AllowlistTTL, now: s.now, lang: l}
	return act.run(ctx, press{actionID: p.Actions[0].ActionID, value: p.Actions[0].Value, userID: strings.TrimSpace(p.User.ID), channelID: p.Channel.ID})
}

func (s *SlackApp) postResponseURLIfPresent(ctx context.Context, payloadJSON []byte, text string) {
	var meta struct {
		ResponseURL string `json:"response_url"`
	}
	if err := json.Unmarshal(payloadJSON, &meta); err != nil || strings.TrimSpace(meta.ResponseURL) == "" {
		return
	}
	u := strings.TrimSpace(meta.ResponseURL)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://127.0.0.1") && !strings.HasPrefix(u, "http://localhost") {
		return
	}
	raw, _ := json.Marshal(map[string]any{
		"response_type":    "ephemeral",
		"replace_original": false,
		"text":             notifiers.CleanCopy(text),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient().Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func (s *SlackApp) apiBase() string {
	if b := strings.TrimSpace(s.APIBaseURL); b != "" {
		return strings.TrimRight(b, "/")
	}
	return defaultSlackAPIBase
}

func (s *SlackApp) httpClient() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (s *SlackApp) now() time.Time {
	if s.NowFunc != nil {
		return s.NowFunc().UTC()
	}
	return time.Now().UTC()
}
