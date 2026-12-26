package chatops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	defaultDiscordAPIBase = "https://discord.com/api/v10"

	// Discord Interaction types.
	DiscordInteractionPing               = 1
	DiscordInteractionApplicationCommand = 2
	DiscordInteractionMessageComponent   = 3

	// Discord Interaction response types.
	DiscordResponsePong                   = 1
	DiscordResponseChannelMessageWithData = 4

	// Ephemeral message flag (1 << 6) so security summaries do not broadcast publicly by accident.
	DiscordFlagEphemeral = 64

	// Discord Gateway Opcodes.
	discordGatewayOpDispatch  = 0
	discordGatewayOpHeartbeat = 1
	discordGatewayOpIdentify  = 2
	discordGatewayOpReconnect = 7
	discordGatewayOpHello     = 10
	discordGatewayOpAck       = 11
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

// DiscordEmbed represents a restrained Discord message embed.
type DiscordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Color       *int                `json:"color,omitempty"`
	Fields      []DiscordEmbedField `json:"fields,omitempty"`
	Footer      *DiscordEmbedFooter `json:"footer,omitempty"`
}

// DiscordEmbedField holds one embed key-value entry.
type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// DiscordEmbedFooter holds optional embed footer text.
type DiscordEmbedFooter struct {
	Text string `json:"text"`
}

// DiscordInteractionResponse models Discord's interaction callback JSON response.
type DiscordInteractionResponse struct {
	Type int                     `json:"type"`
	Data *DiscordInteractionData `json:"data,omitempty"`
}

// DiscordInteractionData holds message content and embeds for an interaction response.
type DiscordInteractionData struct {
	Content string         `json:"content,omitempty"`
	Embeds  []DiscordEmbed `json:"embeds,omitempty"`
	Flags   int            `json:"flags,omitempty"`
}

// DiscordBot implements outbound Discord Gateway connection (zero public callback URL required)
// and Ed25519-verified HTTP slash command routing for `/kyuu status` and `/kyuu trap`.
type DiscordBot struct {
	APIBaseURL        string
	BotTokenVaultRef  string
	PublicKeyHex      string
	PublicKeyVaultRef string
	Vault             notifiers.SecretGetter
	Status            StatusProvider
	Traps             TrapProvider
	Authorizer        *Authorizer
	MinimalDetail     bool
	Language          string // see notifiers.language
	HTTPClient        *http.Client
}

type discordInteraction struct {
	ID    string `json:"id"`
	Type  int    `json:"type"`
	Token string `json:"token"`
	Data  struct {
		Name     string `json:"name"`
		CustomID string `json:"custom_id"`
		Options  []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
		} `json:"options"`
	} `json:"data"`
	Member *struct {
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

// OpenGatewayURL queries Discord's GET /gateway/bot with the Vault bot token to obtain an outbound WebSocket URL.
func (b *DiscordBot) OpenGatewayURL(ctx context.Context) (string, error) {
	if b == nil {
		return "", errors.New("chatops(discord): nil bot")
	}
	token, err := notifiers.ResolveVaultSecret(b.Vault, b.BotTokenVaultRef)
	if err != nil {
		return "", fmt.Errorf("chatops(discord): %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.apiBase()+"/gateway/bot", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bot "+token)

	resp, err := b.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("chatops(discord): gateway/bot failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("chatops(discord): gateway/bot status %d", resp.StatusCode)
	}
	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || strings.TrimSpace(parsed.URL) == "" {
		return "", errors.New("chatops(discord): missing gateway url in response")
	}
	gw := strings.TrimSpace(parsed.URL)
	if u, err := url.Parse(gw); err == nil && !strings.Contains(gw, "?") {
		if u.Path == "" {
			gw += "/?v=10&encoding=json"
		} else {
			gw += "?v=10&encoding=json"
		}
	}
	return gw, nil
}

type discordGatewayPacket struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
	S  *int64          `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

// RunGateway maintains an outbound Discord Gateway WebSocket session (zero public callback URL required),
// identifies with zero privileged message-content intents, sends heartbeats, and answers `/kyuu` slash commands.
func (b *DiscordBot) RunGateway(ctx context.Context) error {
	token, err := notifiers.ResolveVaultSecret(b.Vault, b.BotTokenVaultRef)
	if err != nil {
		return fmt.Errorf("chatops(discord): %w", err)
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		gwURL, err := b.OpenGatewayURL(ctx)
		if err != nil {
			return err
		}
		reconnect, err := b.serveGatewayConn(ctx, gwURL, token)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if reconnect {
			continue
		}
		return err
	}
}

func (b *DiscordBot) serveGatewayConn(ctx context.Context, gwURL, token string) (bool, error) {
	ws, err := DialWebSocket(ctx, gwURL, nil)
	if err != nil {
		return false, err
	}
	defer ws.Close()

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var lastSeq atomic.Int64
	heartbeatStarted := false

	for {
		msg, err := ws.ReadMessage(connCtx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		var pkt discordGatewayPacket
		if err := json.Unmarshal(msg, &pkt); err != nil {
			continue
		}
		if pkt.S != nil {
			lastSeq.Store(*pkt.S)
		}

		switch pkt.Op {
		case discordGatewayOpHello:
			var hello struct {
				HeartbeatInterval int `json:"heartbeat_interval"`
			}
			_ = json.Unmarshal(pkt.D, &hello)
			if err := ws.WriteJSON(map[string]any{
				"op": discordGatewayOpIdentify,
				"d": map[string]any{
					"token":   token,
					"intents": 0, // Slash commands require zero privileged message-content intents.
					"properties": map[string]string{
						"os":      "linux",
						"browser": "kyuu",
						"device":  "kyuu",
					},
				},
			}); err != nil {
				return false, err
			}
			if !heartbeatStarted && hello.HeartbeatInterval > 0 {
				heartbeatStarted = true
				interval := time.Duration(hello.HeartbeatInterval) * time.Millisecond
				if interval < 25*time.Millisecond {
					interval = 25 * time.Millisecond
				}
				go func() {
					ticker := time.NewTicker(interval)
					defer ticker.Stop()
					for {
						select {
						case <-connCtx.Done():
							return
						case <-ticker.C:
							_ = ws.WriteJSON(map[string]any{"op": discordGatewayOpHeartbeat, "d": lastSeq.Load()})
						}
					}
				}()
			}

		case discordGatewayOpHeartbeat:
			_ = ws.WriteJSON(map[string]any{"op": discordGatewayOpHeartbeat, "d": lastSeq.Load()})

		case discordGatewayOpReconnect:
			return true, nil

		case discordGatewayOpDispatch:
			if pkt.T == "INTERACTION_CREATE" {
				var inter discordInteraction
				if err := json.Unmarshal(pkt.D, &inter); err == nil {
					resp := b.HandleInteraction(connCtx, inter)
					_ = b.postInteractionCallback(connCtx, inter.ID, inter.Token, resp)
				}
			}
		}
	}
}

func (b *DiscordBot) postInteractionCallback(ctx context.Context, interactionID, interactionToken string, resp DiscordInteractionResponse) error {
	if strings.TrimSpace(interactionID) == "" || strings.TrimSpace(interactionToken) == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/interactions/%s/%s/callback",
		b.apiBase(), url.PathEscape(interactionID), url.PathEscape(interactionToken))
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	httpResp, err := b.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return fmt.Errorf("chatops(discord): callback status %d", httpResp.StatusCode)
	}
	return nil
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
	resp := b.HandleInteraction(r.Context(), inter)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// HandleInteraction routes Discord Ping, `/kyuu status`, `/kyuu trap`, and interactive components.
func (b *DiscordBot) HandleInteraction(ctx context.Context, inter discordInteraction) DiscordInteractionResponse {
	if inter.Type == DiscordInteractionPing {
		return DiscordInteractionResponse{Type: DiscordResponsePong}
	}
	l := wording.Of(b.Language)
	if inter.Type == DiscordInteractionMessageComponent {
		uid := inter.actorID()
		cid := strings.TrimSpace(inter.Data.CustomID)
		if b.Authorizer == nil {
			return ephemeralTextResponse(l.Say("noLedger", nil))
		}
		if err := b.Authorizer.AuthorizeMutation("discord", uid, cid, cid, nil); err != nil {
			return ephemeralTextResponse(l.Say("notApprover", nil))
		}
		return ephemeralTextResponse("Action recorded · " + notifiers.CleanCopy(cid))
	}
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
	fields := make([]DiscordEmbedField, 0, len(rendered.Fields))
	for _, f := range rendered.Fields {
		fields = append(fields, DiscordEmbedField{
			Name:   f.Name,
			Value:  f.Value,
			Inline: f.Inline,
		})
	}
	embed := DiscordEmbed{
		Title:       rendered.Title,
		Description: strings.Join(rendered.SummaryLines, "\n"),
		Color:       rendered.DiscordColor,
		Fields:      fields,
	}
	if rendered.Footer != "" {
		embed.Footer = &DiscordEmbedFooter{Text: rendered.Footer}
	}
	return DiscordInteractionResponse{
		Type: DiscordResponseChannelMessageWithData,
		Data: &DiscordInteractionData{
			Embeds: []DiscordEmbed{embed},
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
				Embeds: []DiscordEmbed{
					{
						Title:       l.Say("decoyTitle", nil),
						Description: summary,
						Fields: []DiscordEmbedField{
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
				Embeds: []DiscordEmbed{
					{Title: l.Say("decoyTitle", nil), Description: l.Say("decoysNone", nil)},
				},
				Flags: DiscordFlagEphemeral,
			},
		}
	}

	fields := make([]DiscordEmbedField, 0, len(traps))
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
		fields = append(fields, DiscordEmbedField{
			Name:  name,
			Value: strings.Join(valParts, " · "),
		})
	}

	return DiscordInteractionResponse{
		Type: DiscordResponseChannelMessageWithData,
		Data: &DiscordInteractionData{
			Embeds: []DiscordEmbed{
				{
					Title:       l.Say("decoysActive", wording.Vars{"n": activeCount}),
					Description: l.Say("decoysAll", wording.Vars{"n": len(traps)}),
					Fields:      fields,
				},
			},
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
	return defaultDiscordAPIBase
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
