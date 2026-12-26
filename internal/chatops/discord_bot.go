package chatops

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	// Discord Interaction types.
	DiscordInteractionPing               = 1
	DiscordInteractionApplicationCommand = 2
	DiscordInteractionMessageComponent   = 3

	// Discord Interaction response types.
	DiscordResponsePong                   = 1
	DiscordResponseChannelMessageWithData = 4
	DiscordResponseUpdateMessage          = 7

	// Ephemeral message flag (1 << 6) so security summaries do not broadcast publicly by accident.
	DiscordFlagEphemeral = 64
)

// StatusProvider supplies read-only Zero Trust and active finding state for `/kyuu status`.
type StatusProvider interface {
	CurrentStatus(ctx context.Context) (*core.AuditReport, error)
}

// StatusProviderFunc adapts a function into StatusProvider.
type StatusProviderFunc func(ctx context.Context) (*core.AuditReport, error)

func (f StatusProviderFunc) CurrentStatus(ctx context.Context) (*core.AuditReport, error) {
	return f(ctx)
}

// TrapProvider supplies read-only issued trap metadata for `/kyuu trap`.
type TrapProvider interface {
	ActiveTraps(ctx context.Context) ([]core.IssuedTrap, error)
}

// TrapProviderFunc adapts a function into TrapProvider.
type TrapProviderFunc func(ctx context.Context) ([]core.IssuedTrap, error)

func (f TrapProviderFunc) ActiveTraps(ctx context.Context) ([]core.IssuedTrap, error) {
	return f(ctx)
}

// DiscordInteractionResponse models Discord's interaction callback JSON response.
type DiscordInteractionResponse struct {
	Type int                     `json:"type"`
	Data *DiscordInteractionData `json:"data,omitempty"`
}

// DiscordInteractionData holds message content and embeds for an interaction response.
type DiscordInteractionData struct {
	Content    string                   `json:"content,omitempty"`
	Embeds     []notifiers.DiscordEmbed `json:"embeds,omitempty"`
	Components *[]notifiers.DiscordRow  `json:"components,omitempty"` // an empty list takes the buttons away
	Flags      int                      `json:"flags,omitempty"`

	AllowedMentions map[string][]string `json:"allowed_mentions,omitempty"`
}

// DiscordBot implements outbound Discord Gateway connection (zero public callback URL required)
// and Ed25519-verified HTTP interactions: `/kyuu status`, `/kyuu trap`, and the buttons under the messages of the bot.
type DiscordBot struct {
	APIBaseURL        string
	BotTokenVaultRef  string
	PublicKeyHex      string
	PublicKeyVaultRef string
	Vault             notifiers.SecretGetter
	Status            StatusProvider
	Traps             TrapProvider
	Authorizer        *Authorizer
	Callbacks         ActionCallbacks
	MinimalDetail     bool
	Language          string // see notifiers.language
	AllowlistTTL      time.Duration
	NowFunc           func() time.Time
	HTTPClient        *http.Client
	Lost              func(error) // called when the connection to the gateway is lost and does not come back at once

	presses discordPresses
}

type discordInteraction struct {
	ID            string `json:"id"`
	ApplicationID string `json:"application_id"`
	Type          int    `json:"type"`
	Token         string `json:"token"`
	ChannelID     string `json:"channel_id"`
	Data          struct {
		Name     string `json:"name"`
		CustomID string `json:"custom_id"`
		Options  []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
		} `json:"options"`
	} `json:"data"`
	Message *discordMessage `json:"message,omitempty"` // whose button was pressed
	Member  *struct {
		User struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"user"`
	} `json:"member,omitempty"`
	User *struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user,omitempty"`
}

func (i discordInteraction) actorID() string {
	if i.Member != nil && strings.TrimSpace(i.Member.User.ID) != "" {
		return strings.TrimSpace(i.Member.User.ID)
	}
	if i.User != nil {
		return strings.TrimSpace(i.User.ID)
	}
	return ""
}

// ServeHTTP verifies Discord's Ed25519 request signature and handles HTTP webhook interactions.
func (b *DiscordBot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pubKeyHex, err := b.resolvePublicKey()
	if err != nil {
		http.Error(w, "public key unavailable", http.StatusInternalServerError)
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := VerifyDiscordRequest(r, rawBody, pubKeyHex); err != nil {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	var inter discordInteraction
	if err := json.Unmarshal(rawBody, &inter); err != nil {
		http.Error(w, "invalid interaction json", http.StatusBadRequest)
		return
	}
	resp, rest := b.HandleInteraction(r.Context(), inter)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
	if rest != nil {
		_ = http.NewResponseController(w).Flush()
		b.presses.begin(context.WithoutCancel(r.Context()), func(ctx context.Context) { rest(ctx, nil) })
	}
}

// HandleInteraction routes Discord Ping, `/kyuu status`, `/kyuu trap`, and buttons. The answer goes to Discord first, within
// three seconds, and rest, if there is any, does the work after it. sent is the error of that answer.
func (b *DiscordBot) HandleInteraction(ctx context.Context, inter discordInteraction) (resp DiscordInteractionResponse, rest func(ctx context.Context, sent error)) {
	switch inter.Type {
	case DiscordInteractionPing:
		return DiscordInteractionResponse{Type: DiscordResponsePong}, nil
	case DiscordInteractionMessageComponent:
		return b.pressed(ctx, inter)
	}
	return b.handleCommand(ctx, inter), nil
}

func (b *DiscordBot) handleCommand(ctx context.Context, inter discordInteraction) DiscordInteractionResponse {
	l := wording.Of(b.Language)
	if inter.Type != DiscordInteractionApplicationCommand || !strings.EqualFold(inter.Data.Name, "kyuu") {
		return ephemeralTextResponse(l.Say("badCommand", nil))
	}

	sub := "status"
	if len(inter.Data.Options) > 0 && strings.TrimSpace(inter.Data.Options[0].Name) != "" {
		sub = strings.ToLower(strings.TrimSpace(inter.Data.Options[0].Name))
	}

	switch sub {
	case "status":
		return b.handleStatusCommand(ctx)
	case "trap":
		return b.handleTrapCommand(ctx)
	default:
		return ephemeralTextResponse(l.Say("badSub", nil))
	}
}

func (b *DiscordBot) handleStatusCommand(ctx context.Context) DiscordInteractionResponse {
	l := wording.Of(b.Language)
	if b.Status == nil {
		return ephemeralTextResponse(l.Say("noStatus", nil))
	}
	report, err := b.Status.CurrentStatus(ctx)
	if err != nil {
		return ephemeralTextResponse(l.Say("statusFailed", nil))
	}
	ev := core.NotificationEvent{
		Kind:          core.NotifyAuditSummary,
		MinimalDetail: b.MinimalDetail,
		Language:      b.Language,
		Report:        report,
	}
	rendered := notifiers.FormatNotification(ev, b.MinimalDetail, notifiers.PlainRiskLabel)
	rendered.ActionsLine = ""
	embed := notifiers.NewDiscordEmbed(rendered, 0)
	return DiscordInteractionResponse{
		Type: DiscordResponseChannelMessageWithData,
		Data: &DiscordInteractionData{
			Embeds: []notifiers.DiscordEmbed{embed},
			Flags:  DiscordFlagEphemeral,
		},
	}
}

func (b *DiscordBot) handleTrapCommand(ctx context.Context) DiscordInteractionResponse {
	l := wording.Of(b.Language)
	if b.Traps == nil {
		return ephemeralTextResponse(l.Say("noDecoys", nil))
	}
	traps, err := b.Traps.ActiveTraps(ctx)
	if err != nil {
		return ephemeralTextResponse(l.Say("decoysFailed", nil))
	}

	if b.MinimalDetail {
		internalActive, externalActive, inactive := 0, 0, 0
		for _, tr := range traps {
			if !tr.Active {
				inactive++
				continue
			}
			if tr.Tier == core.TrapTierInternal {
				internalActive++
			} else {
				externalActive++
			}
		}
		summary := l.Say("decoyCounts", wording.Vars{"in": internalActive, "out": externalActive, "off": inactive})
		return DiscordInteractionResponse{
			Type: DiscordResponseChannelMessageWithData,
			Data: &DiscordInteractionData{
				Embeds: []notifiers.DiscordEmbed{
					{
						Title:       l.Say("decoyTitle", nil),
						Description: summary,
						Fields: []notifiers.DiscordEmbedField{
							{Name: l.Say("local", nil), Value: l.Say("locally", wording.Vars{"cmd": "kyuu trap plan"})},
						},
					},
				},
				Flags: DiscordFlagEphemeral,
			},
		}
	}

	if len(traps) == 0 {
		return DiscordInteractionResponse{
			Type: DiscordResponseChannelMessageWithData,
			Data: &DiscordInteractionData{
				Embeds: []notifiers.DiscordEmbed{
					{Title: l.Say("decoyTitle", nil), Description: l.Say("decoysNone", nil)},
				},
				Flags: DiscordFlagEphemeral,
			},
		}
	}

	fields := make([]notifiers.DiscordEmbedField, 0, len(traps))
	activeCount := 0
	for _, tr := range traps {
		state := l.Say("inactive", nil)
		if tr.Active {
			state = l.Say("active", nil)
			activeCount++
		}
		tier := l.Say(firstNonEmpty(string(tr.Tier), string(core.TrapTierInternal)), nil)
		host := notifiers.CleanCopy(firstNonEmpty(tr.Host, tr.TargetID, l.Say("unknown", nil)))
		loc := notifiers.CleanCopy(notifiers.DefangURLsInText(firstNonEmpty(tr.Location, l.Say("unknown", nil))))
		valParts := []string{state, tier, host, loc}
		if rawURL := firstNonEmpty(tr.DefangedURL, tr.CallbackURL); rawURL != "" {
			valParts = append(valParts, core.DefangURL(rawURL))
		}
		name := notifiers.CleanCopy(firstNonEmpty(tr.PluginID, "trap")) + " · " + notifiers.CleanCopy(firstNonEmpty(tr.ID, tr.TokenID, "id"))
		fields = append(fields, notifiers.DiscordEmbedField{
			Name:  notifiers.EscapeDiscord(name),
			Value: notifiers.EscapeDiscord(strings.Join(valParts, " · ")),
		})
	}

	return DiscordInteractionResponse{
		Type: DiscordResponseChannelMessageWithData,
		Data: &DiscordInteractionData{
			Embeds: []notifiers.DiscordEmbed{notifiers.DiscordEmbed{
				Title:       l.Say("decoysActive", wording.Vars{"n": activeCount}),
				Description: l.Say("decoysAll", wording.Vars{"n": len(traps)}),
				Fields:      fields,
			}.Fit(0, 0)},
			Flags: DiscordFlagEphemeral,
		},
	}
}

func (b *DiscordBot) resolvePublicKey() (string, error) {
	if pk := strings.TrimSpace(b.PublicKeyHex); pk != "" {
		return pk, nil
	}
	if strings.TrimSpace(b.PublicKeyVaultRef) != "" {
		return notifiers.ResolveVaultSecret(b.Vault, b.PublicKeyVaultRef)
	}
	return "", errors.New("chatops(discord): missing Ed25519 public key")
}

func (b *DiscordBot) apiBase() string {
	if a := strings.TrimSpace(b.APIBaseURL); a != "" {
		return strings.TrimRight(a, "/")
	}
	return notifiers.DiscordAPIBase
}

func (b *DiscordBot) httpClient() *http.Client {
	if b.HTTPClient != nil {
		return b.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func ephemeralTextResponse(msg string) DiscordInteractionResponse {
	return DiscordInteractionResponse{
		Type: DiscordResponseChannelMessageWithData,
		Data: &DiscordInteractionData{
			Content: notifiers.CleanCopy(msg),
			Flags:   DiscordFlagEphemeral,
		},
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
