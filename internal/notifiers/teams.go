package notifiers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// TeamsNotifier delivers Adaptive Cards v1.4 via Microsoft Teams Workflows (Power Automate) webhooks.
type TeamsNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
}

// NewTeamsNotifier constructs a TeamsNotifier from NotifierChannelConfig.
func NewTeamsNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *TeamsNotifier {
	return &TeamsNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *TeamsNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "teams"
}

func (n *TeamsNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if strings.TrimSpace(n.SecretVaultRef) == "" {
		return fmt.Errorf("notifiers(teams): secret_vault_ref is required")
	}
	webhookURL, err := ResolveWebhookURL(n.Endpoint, n.SecretVaultRef, n.Vault)
	if err != nil {
		return err
	}
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	header := map[string]any{"type": "TextBlock", "text": rendered.Title, "weight": "Bolder", "size": "Medium", "wrap": true}
	if c := teamsTitleColor(rendered.DominantRisk); c != "" {
		header["color"] = c
	}
	body := []map[string]any{header}
	if len(rendered.SummaryLines) > 0 {
		body = append(body, map[string]any{"type": "TextBlock", "text": strings.Join(rendered.SummaryLines, "\n"), "wrap": true})
	}
	facts := make([]map[string]string, 0, len(rendered.Fields)+len(rendered.Findings))
	if !rendered.Minimal && len(rendered.Findings) > 0 {
		for _, item := range rendered.Findings {
			val := item.Meta
			if item.History != "" {
				val += " · " + item.History
			}
			if item.Next() != "" {
				val += " · " + rendered.Lang.Label(rendered.Lang.Say("fix", nil), item.Next())
			}
			if item.TicketURL != "" {
				val += " · " + item.TicketURL
			}
			facts = append(facts, map[string]string{"title": item.Label + "  " + item.Title, "value": val})
		}
	} else {
		for _, f := range rendered.Fields {
			facts = append(facts, map[string]string{"title": f.Name, "value": f.Value})
		}
	}
	if len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	if tail := strings.TrimSpace(strings.Join([]string{rendered.ActionsLine, rendered.Footer}, "  ")); tail != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": tail, "isSubtle": true, "wrap": true})
	}
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	envelope := map[string]any{"type": "message", "attachments": []map[string]any{{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": nil, "content": card}}}
	return postJSON(ctx, n.Client, "teams", webhookURL, nil, envelope)
}

func teamsTitleColor(risk core.RiskLevel) string {
	switch risk {
	case core.RiskIntrusion:
		return "Attention"
	case core.RiskCritical, core.RiskHigh:
		return "Warning"
	default:
		return ""
	}
}
