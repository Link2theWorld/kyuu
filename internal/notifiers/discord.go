package notifiers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// DiscordNotifier delivers KYUU alerts as embeds with sidebar colors: through an incoming webhook, or with ChannelID as the
// bot, whose messages can have buttons.
type DiscordNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	ChannelID      string
	Buttons        map[string]bool // see parseDiscordButtons
	Client         *http.Client
}

// NewDiscordNotifier constructs a DiscordNotifier from NotifierChannelConfig.
func NewDiscordNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) (*DiscordNotifier, error) {
	channel := strings.TrimSpace(ch.Options["channel_id"])
	if strings.Trim(channel, "0123456789") != "" {
		return nil, fmt.Errorf("notifiers(discord): options.channel_id %q is not the number of a channel", channel)
	}
	buttons, err := parseDiscordButtons(ch.Options["buttons"])
	if err != nil {
		return nil, err
	}
	if channel == "" && len(buttons) > 0 {
		return nil, errors.New("notifiers(discord): options.buttons needs options.channel_id, since only a bot can send buttons")
	}
	return &DiscordNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		ChannelID:      channel,
		Buttons:        buttons,
		Client:         client,
	}, nil
}

func (n *DiscordNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "discord"
}

func (n *DiscordNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	if n.ChannelID != "" {
		return n.sendAsBot(ctx, ev, rendered)
	}
	webhookURL, err := ResolveWebhookURL(n.Endpoint, n.SecretVaultRef, n.Vault)
	if err != nil {
		return err
	}
	return postJSON(ctx, n.Client, "discord", webhookURL, nil, map[string]any{"embeds": []DiscordEmbed{NewDiscordEmbed(rendered, 0)}})
}

func (n *DiscordNotifier) sendAsBot(ctx context.Context, ev core.NotificationEvent, rendered RenderedNotification) error {
	token, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
	if err != nil {
		return err
	}
	if strings.Contains(token, "://") {
		return errors.New("notifiers(discord): with options.channel_id, secret_vault_ref must name the token of the bot, not a webhook")
	}
	payload := map[string]any{"embeds": []DiscordEmbed{NewDiscordEmbed(rendered, DiscordResultRoom)}, "allowed_mentions": map[string]any{"parse": []string{}}}
	if rows := discordButtons(ev, n.Buttons, rendered.Minimal); len(rows) > 0 {
		payload["components"] = rows
	}
	base := cmp.Or(strings.TrimRight(strings.TrimSpace(n.Endpoint), "/"), DiscordAPIBase)
	return postJSON(ctx, n.Client, "discord", base+"/channels/"+n.ChannelID+"/messages",
		map[string]string{"Authorization": "Bot " + token, "User-Agent": DiscordUserAgent}, payload)
}
