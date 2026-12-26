package notifiers

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const defaultTelegramAPIBase = "https://api.telegram.org"

// TelegramNotifier delivers KYUU alerts via Telegram Bot API sendMessage.
type TelegramNotifier struct {
	PluginID       string
	Endpoint       string
	ChatID         string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
}

// NewTelegramNotifier constructs a TelegramNotifier from NotifierChannelConfig.
func NewTelegramNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *TelegramNotifier {
	return &TelegramNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		ChatID:         ch.Options["chat_id"],
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *TelegramNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "telegram"
}

func (n *TelegramNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if strings.TrimSpace(n.ChatID) == "" {
		return errors.New("notifiers(telegram): chat_id is required")
	}
	token, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
	if err != nil {
		return err
	}
	base := strings.TrimSpace(n.Endpoint)
	if base == "" {
		base = defaultTelegramAPIBase
	}
	targetURL := strings.TrimRight(base, "/") + "/bot" + token + "/sendMessage"
	if strings.HasSuffix(base, "/sendMessage") {
		targetURL = base
	}

	rendered := FormatNotification(ev, n.MinimalDetail, TelegramLabel)
	payload := map[string]any{
		"chat_id":                  strings.TrimSpace(n.ChatID),
		"text":                     fitText(rendered.PlainText, maxTelegramText, utf16Len),
		"disable_web_page_preview": true,
	}
	return postJSON(ctx, n.Client, "telegram", targetURL, nil, payload)
}
