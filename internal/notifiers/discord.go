package notifiers

import (
	"context"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// DiscordNotifier delivers KYUU alerts via Discord Webhook Embeds with PRD 11.10 sidebar colors.
type DiscordNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
}

type discordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Color       *int                `json:"color,omitempty"`
	Fields      []discordEmbedField `json:"fields,omitempty"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

// NewDiscordNotifier constructs a DiscordNotifier from NotifierChannelConfig.
func NewDiscordNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *DiscordNotifier {
	return &DiscordNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *DiscordNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "discord"
}

func (n *DiscordNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	webhookURL, err := ResolveWebhookURL(n.Endpoint, n.SecretVaultRef, n.Vault)
	if err != nil {
		return err
	}
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	fields := make([]discordEmbedField, 0, len(rendered.Fields)+1)
	for _, f := range rendered.Fields {
		fields = append(fields, discordEmbedField{Name: f.Name, Value: f.Value, Inline: f.Inline})
	}
	if rendered.ActionsLine != "" {
		fields = append(fields, discordEmbedField{Name: "Actions", Value: rendered.ActionsLine})
	}
	embed := discordEmbed{
		Title:       rendered.Title,
		Description: strings.Join(rendered.SummaryLines, "\n"),
		Color:       rendered.DiscordColor,
		Fields:      fields,
	}
	if rendered.Footer != "" {
		embed.Footer = &discordEmbedFooter{Text: rendered.Footer}
	}
	return postJSON(ctx, n.Client, "discord", webhookURL, nil, map[string]any{"embeds": []discordEmbed{embed}})
}
