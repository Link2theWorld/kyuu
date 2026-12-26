package chatops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

// Discord Gateway Opcodes.
const (
	discordGatewayOpDispatch       = 0
	discordGatewayOpHeartbeat      = 1
	discordGatewayOpIdentify       = 2
	discordGatewayOpResume         = 6
	discordGatewayOpReconnect      = 7
	discordGatewayOpInvalidSession = 9
	discordGatewayOpHello          = 10
	discordGatewayOpAck            = 11
)

// ErrDiscordRefused means that Discord does not let the bot in, and that trying again changes nothing.
var ErrDiscordRefused = errors.New("chatops(discord): Discord refuses the bot")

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
	req.Header.Set("User-Agent", notifiers.DiscordUserAgent)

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
		err := fmt.Errorf("chatops(discord): gateway/bot status %d", resp.StatusCode)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", errors.Join(ErrDiscordRefused, err)
		}
		return "", err
	}
	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || strings.TrimSpace(parsed.URL) == "" {
		return "", errors.New("chatops(discord): missing gateway url in response")
	}
	return gatewayAddress(parsed.URL), nil
}

// gatewayAddress adds the version and the encoding to an address of the gateway.
func gatewayAddress(address string) string {
	gw := strings.TrimSpace(address)
	if u, err := url.Parse(gw); err == nil && !strings.Contains(gw, "?") {
		if u.Path == "" {
			gw += "/?v=10&encoding=json"
		} else {
			gw += "?v=10&encoding=json"
		}
	}
	return gw
}

type discordGatewayPacket struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
	S  *int64          `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

// discordSession is what a new connection needs to go on where the last one ended.
type discordSession struct {
	id, resumeURL string
	seq           atomic.Int64
}

func (s *discordSession) forget() {
	s.id, s.resumeURL = "", ""
	s.seq.Store(0)
}

// Waits between two connections. Discord lets a bot identify itself 1000 times a day.
var (
	discordRetryFirst = time.Second
	discordRetryMost  = 5 * time.Minute
)

// RunGateway maintains an outbound Discord Gateway WebSocket session (zero public callback URL required),
// identifies with zero privileged message-content intents, sends heartbeats, and answers `/kyuu` slash commands and buttons.
// It connects again after a lost connection, and returns only when ctx ends or Discord refuses the bot. Call Close after it.
func (b *DiscordBot) RunGateway(ctx context.Context) error {
	token, err := notifiers.ResolveVaultSecret(b.Vault, b.BotTokenVaultRef)
	if err != nil {
		return fmt.Errorf("chatops(discord): %w", err)
	}
	var session discordSession
	told := false
	for wait := discordRetryFirst; ; wait = min(2*wait, discordRetryMost) {
		began := time.Now()
		gwURL := session.resumeURL
		if gwURL == "" {
			gwURL, err = b.OpenGatewayURL(ctx)
		}
		if gwURL != "" {
			err = b.serveGatewayConn(ctx, gwURL, token, &session)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrDiscordRefused) {
			return err
		}
		if time.Since(began) > discordRetryMost {
			wait, told = discordRetryFirst, false
		}
		if err != nil && wait > discordRetryFirst && !told && b.Lost != nil {
			told = true
			b.Lost(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait/2 + rand.N(wait)):
		}
	}
}

// serveGatewayConn serves one connection until it ends. session then tells whether the next one can go on from there.
func (b *DiscordBot) serveGatewayConn(ctx context.Context, gwURL, token string, session *discordSession) error {
	ws, err := DialWebSocket(ctx, gwURL, nil)
	if err != nil {
		session.resumeURL = "" // ask for the address again
		return err
	}
	defer func() {
		if ctx.Err() != nil {
			_ = ws.Close()
		}
		ws.Drop()
	}()

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var answered atomic.Bool // the last heartbeat
	heartbeat := func() {
		var last any
		if n := session.seq.Load(); n > 0 {
			last = n
		}
		_ = ws.WriteJSON(map[string]any{"op": discordGatewayOpHeartbeat, "d": last})
	}
	beating := false

	for {
		msg, err := ws.ReadMessage(connCtx)
		if err != nil {
			var closed wsClosed
			if errors.As(err, &closed) {
				switch closed {
				case 4004, 4010, 4011, 4012, 4013, 4014:
					return errors.Join(ErrDiscordRefused, err)
				case 1000, 1001, 4003, 4007, 4009:
					session.forget()
				}
			}
			return err
		}
		var pkt discordGatewayPacket
		if err := json.Unmarshal(msg, &pkt); err != nil {
			continue
		}
		if pkt.S != nil {
			session.seq.Store(*pkt.S)
		}

		switch pkt.Op {
		case discordGatewayOpHello:
			var hello struct {
				HeartbeatInterval int `json:"heartbeat_interval"`
			}
			_ = json.Unmarshal(pkt.D, &hello)
			first := map[string]any{
				"op": discordGatewayOpIdentify,
				"d": map[string]any{
					"token":   token,
					"intents": 0, // Slash commands and buttons require zero privileged message-content intents.
					"properties": map[string]string{
						"os":      "linux",
						"browser": "kyuu",
						"device":  "kyuu",
					},
				},
			}
			if session.id != "" {
				first = map[string]any{
					"op": discordGatewayOpResume,
					"d":  map[string]any{"token": token, "session_id": session.id, "seq": session.seq.Load()},
				}
			}
			if err := ws.WriteJSON(first); err != nil {
				return err
			}
			if !beating && hello.HeartbeatInterval > 0 {
				beating = true
				interval := max(time.Duration(hello.HeartbeatInterval)*time.Millisecond, 25*time.Millisecond)
				answered.Store(true)
				go func() {
					next := time.NewTimer(rand.N(interval))
					defer next.Stop()
					for {
						select {
						case <-connCtx.Done():
							return
						case <-next.C:
							if !answered.Swap(false) { // nobody is there any more
								ws.Drop()
								return
							}
							heartbeat()
							next.Reset(interval)
						}
					}
				}()
			}

		case discordGatewayOpAck:
			answered.Store(true)

		case discordGatewayOpHeartbeat:
			heartbeat()

		case discordGatewayOpReconnect:
			return nil

		case discordGatewayOpInvalidSession:
			var goOn bool
			if _ = json.Unmarshal(pkt.D, &goOn); !goOn {
				session.forget()
			}
			return nil

		case discordGatewayOpDispatch:
			switch pkt.T {
			case "READY":
				var ready struct {
					SessionID string `json:"session_id"`
					ResumeURL string `json:"resume_gateway_url"`
				}
				_ = json.Unmarshal(pkt.D, &ready)
				if ready.SessionID != "" && ready.ResumeURL != "" {
					session.id, session.resumeURL = ready.SessionID, gatewayAddress(ready.ResumeURL)
				}
			case "INTERACTION_CREATE":
				var inter discordInteraction
				if err := json.Unmarshal(pkt.D, &inter); err == nil {
					// The work outlasts this connection.
					b.presses.begin(ctx, func(ctx context.Context) { b.answer(ctx, inter) })
				}
			}
		}
	}
}
