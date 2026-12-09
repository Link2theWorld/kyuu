package notifiers

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/smtp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const defaultResendEndpoint = "https://api.resend.com/emails"

// EmailNotifier delivers alerts over standard net/smtp or Resend HTTP API with PRD 11.10 subject tags.
type EmailNotifier struct {
	PluginID       string
	Provider       string // "smtp" or "resend"
	Endpoint       string
	From           string
	To             []string
	SMTPUser       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
	SendMail       func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
}

// NewEmailNotifier constructs an EmailNotifier from NotifierChannelConfig.
func NewEmailNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *EmailNotifier {
	return &EmailNotifier{
		PluginID:       ch.ID,
		Provider:       ch.Options["provider"],
		Endpoint:       ch.Endpoint,
		From:           ch.Options["from"],
		To:             splitRecipients(ch.Options["to"]),
		SMTPUser:       ch.Options["smtp_user"],
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *EmailNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "email"
}

func (n *EmailNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(n.From) == "" || len(n.To) == 0 {
		return errors.New("notifiers(email): from and to addresses are required")
	}
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	ep := strings.TrimSpace(n.Endpoint)
	prov := strings.ToLower(strings.TrimSpace(n.Provider))
	if prov == "resend" || strings.HasPrefix(ep, "http://") || strings.HasPrefix(ep, "https://") {
		apiKey, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
		if err != nil {
			return err
		}
		if ep == "" {
			ep = defaultResendEndpoint
		}
		payload := map[string]any{"from": n.From, "to": n.To, "subject": rendered.EmailSubject, "text": rendered.PlainText}
		return postJSON(ctx, n.Client, "email", ep, map[string]string{"Authorization": "Bearer " + apiKey}, payload)
	}
	if ep == "" {
		return errors.New("notifiers(email): smtp host:port endpoint is required")
	}
	host, _, err := net.SplitHostPort(ep)
	if err != nil {
		return err
	}
	var auth smtp.Auth
	if strings.TrimSpace(n.SecretVaultRef) != "" {
		pass, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
		if err != nil {
			return err
		}
		auth = smtp.PlainAuth("", n.SMTPUser, pass, host)
	}
	sendFn := n.SendMail
	if sendFn == nil {
		sendFn = smtp.SendMail
	}
	return sendFn(ep, auth, n.From, n.To, buildRFC5322Message(n.From, n.To, rendered.EmailSubject, rendered.PlainText))
}
