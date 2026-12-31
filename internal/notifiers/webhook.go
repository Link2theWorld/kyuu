package notifiers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// WebhookNotifier signs and delivers sanitized JSON payloads with X-Kyuu-Signature.
type WebhookNotifier struct {
	PluginID, Endpoint, SecretVaultRef, HMACVaultRef string
	Vault                                            SecretGetter
	MinimalDetail                                    bool
	Client                                           *http.Client
}

// NewWebhookNotifier constructs a WebhookNotifier from NotifierChannelConfig.
func NewWebhookNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *WebhookNotifier {
	return &WebhookNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		HMACVaultRef:   ch.Options["hmac_vault_ref"],
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *WebhookNotifier) ID() string {
	if id := strings.TrimSpace(n.PluginID); id != "" {
		return id
	}
	return "webhook"
}

// SignWebhookPayload computes the canonical X-Kyuu-Signature header value ("sha256=<hex>").
func SignWebhookPayload(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (n *WebhookNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	targetURL, hmacKey, err := n.resolveEndpointAndHMAC()
	if err != nil {
		return err
	}
	r := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	payload := map[string]any{
		"kind": r.Kind, "minimal_detail": r.Minimal, "severity": PlainRiskLabel(r.DominantRisk),
		"title": r.Title, "text": r.PlainText, "summary": r.SummaryLines,
		"fields": r.Fields, "findings": r.Findings, "show_commands": r.ShowCommands,
		"actions": r.ActionsLine, "footer": r.Footer,
	}
	if ev.Enforcement != nil && !r.Minimal {
		payload["enforcement"] = ev.Enforcement
	}
	if ev.Upkeep != nil && !r.Minimal {
		payload["upkeep"] = ev.Upkeep
	}
	if ev.Digest != nil && !r.Minimal {
		payload["digest"] = cleanDigest(ev.Digest, false)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return fmt.Errorf("notifiers(webhook): encode json: %w", err)
	}
	body := bytes.TrimRight(buf.Bytes(), "\n")
	hdrs := map[string]string{"Content-Type": "application/json", "X-Kyuu-Signature": SignWebhookPayload(hmacKey, body)}
	return unlessTaken(postRaw(ctx, n.Client, "webhook", targetURL, hdrs, body))
}

func (n *WebhookNotifier) resolveEndpointAndHMAC() (string, string, error) {
	if strings.TrimSpace(n.HMACVaultRef) != "" {
		u, err := ResolveWebhookURL(n.Endpoint, n.SecretVaultRef, n.Vault)
		if err != nil {
			return "", "", err
		}
		k, err := ResolveVaultSecret(n.Vault, n.HMACVaultRef)
		return u, k, err
	}
	if strings.TrimSpace(n.Endpoint) == "" {
		return "", "", errors.New("notifiers(webhook): endpoint or hmac_vault_ref is required")
	}
	k, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
	return strings.TrimSpace(n.Endpoint), k, err
}
