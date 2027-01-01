package notifiers

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const defaultPagerDutyEndpoint = "https://events.pagerduty.com/v2/enqueue"

// PagerDutyNotifier triggers PagerDuty Events API v2 strictly on NotifyIntrusionAlert only.
type PagerDutyNotifier struct {
	PluginID       string
	Endpoint       string
	SecretVaultRef string
	Vault          SecretGetter
	MinimalDetail  bool
	Client         *http.Client
}

// NewPagerDutyNotifier constructs a PagerDutyNotifier from NotifierChannelConfig.
func NewPagerDutyNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) *PagerDutyNotifier {
	return &PagerDutyNotifier{
		PluginID:       ch.ID,
		Endpoint:       ch.Endpoint,
		SecretVaultRef: ch.SecretVaultRef,
		Vault:          vault,
		MinimalDetail:  ch.EffectiveMinimalDetail(globalMinimal),
		Client:         client,
	}
}

func (n *PagerDutyNotifier) ID() string {
	if strings.TrimSpace(n.PluginID) != "" {
		return strings.TrimSpace(n.PluginID)
	}
	return "pagerduty"
}

// Narrow is for core.Says. CRITICAL RULE: Only internal canary intrusion alerts wake on-call engineers.
func (n *PagerDutyNotifier) Narrow(ev core.NotificationEvent) (core.NotificationEvent, bool) {
	return ev, EffectiveKind(ev) == core.NotifyIntrusionAlert && ev.Intrusion != nil
}

func (n *PagerDutyNotifier) Notify(ctx context.Context, ev core.NotificationEvent) error {
	if _, wanted := n.Narrow(ev); !wanted {
		return nil
	}
	routingKey, err := ResolveVaultSecret(n.Vault, n.SecretVaultRef)
	if err != nil {
		return err
	}
	rendered := FormatNotification(ev, n.MinimalDetail, PlainRiskLabel)
	alert := ev.Intrusion
	dedup := safeOpaqueID(alert.ID, "intrusion", alert.Trap.Host, alert.Event.Host, alert.Event.SourceIP, alert.Trap.Location)
	source := "kyuu"
	details := map[string]any{"counts": strings.Join(rendered.SummaryLines, " · "), "inspect": strings.Join(rendered.ShowCommands, "\n")}
	if !rendered.Minimal {
		source = CleanCopy(firstNonEmpty(alert.Trap.Host, alert.Event.Host, "kyuu"))
		details = make(map[string]any, len(rendered.Fields)+2)
		for _, f := range rendered.Fields {
			details[f.Name] = f.Value
		}
		if len(rendered.SummaryLines) > 0 {
			details["Intel"] = strings.Join(rendered.SummaryLines, "\n")
		}
		if rendered.ActionsLine != "" {
			details[rendered.ActionsLabel] = rendered.ActionsLine
		}
	}
	pdPayload := map[string]any{
		"summary":        TruncateRunes(rendered.Lang.Level(core.RiskIntrusion)+"  "+rendered.Title, 1024),
		"source":         source,
		"severity":       "critical",
		"custom_details": details,
	}
	ts := alert.Event.TriggeredAt
	if ts.IsZero() {
		ts = alert.CreatedAt
	}
	if !ts.IsZero() {
		pdPayload["timestamp"] = ts.UTC().Format(time.RFC3339)
	}
	target := strings.TrimSpace(n.Endpoint)
	if target == "" {
		target = defaultPagerDutyEndpoint
	}
	body := map[string]any{"routing_key": routingKey, "event_action": "trigger", "dedup_key": dedup, "payload": pdPayload}
	return postJSON(ctx, n.Client, "pagerduty", target, nil, body)
}
