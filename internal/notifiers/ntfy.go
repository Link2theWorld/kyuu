package notifiers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const defaultNtfyEndpoint = "https://ntfy.sh"

// NtfyNotifier delivers KYUU alerts to self-hosted ntfy or ntfy.sh with Priority headers.
type NtfyNotifier struct {
	PluginID       string
	Endpoint       string
	Topic          string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
}

// NewNtfyNotifier constructs an NtfyNotifier from NotifierChannelConfig.
func NewNtfyNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *NtfyNotifier {
	return &NtfyNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		Topic:          ch.Options["topic"],
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *NtfyNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "ntfy"
}

func (n *NtfyNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	headers := map[string]string{"Content-Type": "text/plain; charset=utf-8"}
	base := strings.TrimSpace(n.Endpoint)
	if strings.TrimSpace(n.SecretVaultRef) != "" {
		token, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
		if err != nil {
			return err
		}
		if strings.HasPrefix(token, "http://") || strings.HasPrefix(token, "https://") {
			base = token // whoever knows the topic can read it, so the vault may hold its address
		} else if strings.HasPrefix(token, "Bearer ") || strings.HasPrefix(token, "Basic ") {
			headers["Authorization"] = token
		} else {
			headers["Authorization"] = "Bearer " + token
		}
	}
	if base == "" {
		base = defaultNtfyEndpoint
	}
	topic := strings.Trim(strings.TrimSpace(n.Topic), "/")
	targetURL := strings.TrimRight(base, "/")
	if topic != "" {
		targetURL += "/" + topic
	} else if u, err := url.Parse(targetURL); err != nil || strings.Trim(u.Path, "/") == "" {
		return errors.New("notifiers(ntfy): topic is required")
	}

	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	headers["Title"] = sanitizeMailHeader(rendered.Title)
	headers["Priority"] = rendered.NtfyPriority
	return postRaw(ctx, n.Client, "ntfy", targetURL, headers, []byte(fitText(rendered.PlainText, maxNtfyBody, byteLen)))
}
