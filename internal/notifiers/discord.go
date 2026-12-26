package notifiers

import (
	"context"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// DiscordNotifier delivers KYUU alerts via Discord Webhook Embeds with sidebar colors.
type DiscordNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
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
	return postJSON(ctx, n.Client, "discord", webhookURL, nil, map[string]any{"embeds": []discordEmbed{newDiscordEmbed(rendered)}})
}
