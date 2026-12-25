package notifiers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// SlackNotifier delivers KYUU Block Kit cards with color bars and GitHub Issue links.
type SlackNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Buttons        bool // the webhook belongs to the Slack app that kyuu serve --chatops connects to
	Client         *http.Client
}

// NewSlackNotifier constructs a SlackNotifier from NotifierChannelConfig.
func NewSlackNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *SlackNotifier {
	return &SlackNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Buttons:        strings.EqualFold(ch.Options["buttons"], "true"),
		Client:         client,
	}
}

func (n *SlackNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "slack"
}

func (n *SlackNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	webhookURL, err := ResolveWebhookURL(n.Endpoint, n.SecretVaultRef, n.Vault)
	if err != nil {
		return err
	}
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	blocks := []map[string]any{
		{"type": "header", "text": map[string]any{"type": "plain_text", "text": TruncateRunes(rendered.Title, 150)}},
	}
	if len(rendered.SummaryLines) > 0 {
		blocks = append(blocks, slackMrkdwnSection(strings.Join(rendered.SummaryLines, "\n")))
	}
	if !rendered.Minimal && len(rendered.Findings) > 0 {
		for _, item := range rendered.Findings {
			line := fmt.Sprintf("*%s*  %s\n%s", PlainRiskLabel(item.Severity), item.Title, item.Meta)
			if item.History != "" {
				line += " · " + item.History
			}
			if item.Fix != "" {
				line += "\nFix · `" + item.Fix + "`"
			}
			if item.TicketURL != "" {
				line += fmt.Sprintf("\n<%s|GitHub Issue>", item.TicketURL)
			}
			blocks = append(blocks, slackMrkdwnSection(line))
		}
	} else {
		for _, f := range rendered.Fields {
			blocks = append(blocks, slackMrkdwnSection(fmt.Sprintf("*%s*\n%s", f.Name, f.Value)))
		}
	}
	if tail := strings.TrimSpace(strings.Join([]string{rendered.ActionsLine, rendered.Footer}, "  ")); tail != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []map[string]any{{"type": "mrkdwn", "text": tail}}})
	}
	if n.Buttons {
		blocks = append(blocks, enforcementButtons(ev.Enforcement)...)
	}
	payload := map[string]any{"text": rendered.PlainText}
	if rendered.SlackColor != "" {
		payload["attachments"] = []map[string]any{{"color": rendered.SlackColor, "blocks": blocks}}
	} else {
		payload["blocks"] = blocks
	}
	return postJSON(ctx, n.Client, "slack", webhookURL, nil, payload)
}

func slackMrkdwnSection(text string) map[string]any {
	return map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": text}}
}
