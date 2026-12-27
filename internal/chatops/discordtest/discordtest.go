// Package discordtest is a local stand-in for Discord: the REST API that a bot needs, and the gateway. It holds the bot to
// the documented rules and refuses what Discord refuses.
package discordtest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
)

const applicationID = "700000000000000001"

// Message is a message in a channel.
type Message struct {
	ID         string                   `json:"id"`
	ChannelID  string                   `json:"channel_id"`
	Embeds     []notifiers.DiscordEmbed `json:"embeds"`
	Components []notifiers.DiscordRow   `json:"components"`
}

// Text is what a person reads in the message.
func (m Message) Text() string {
	var out []string
	for _, e := range m.Embeds {
		out = append(out, e.Title, e.Description)
		for _, f := range e.Fields {
			out = append(out, f.Name+": "+f.Value)
		}
	}
	return strings.Join(out, "\n")
}

// Buttons lists what the buttons say.
func (m Message) Buttons() []string {
	var out []string
	for _, row := range m.Components {
		for _, b := range row.Components {
			out = append(out, b.Label)
		}
	}
	return out
}

// Reply is the first answer to a click.
type Reply struct {
	Type int
	Data struct {
		Content string
		Flags   int
	}
}

type click struct {
	message  string
	sent     time.Time
	answered chan Reply
	done     bool
}

// Server is the stand-in.
type Server struct {
	URL string

	t     *testing.T
	token string

	mu       sync.Mutex
	next     int
	messages []*Message
	clicks   map[string]*click // by token
	conn     *chatops.WSConn
	seq      int
	missed   []map[string]any // events for a session that is away
	identify int
	resumed  int
	refuse   uint16
	answers  int // the status of first answers, when they fail
	endpoint string
	key      ed25519.PrivateKey
}

// New starts a stand-in that lets in the bot with token.
func New(t *testing.T, token string) *Server {
	s := &Server{t: t, token: token, clicks: map[string]*click{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v10/gateway/bot", s.asBot(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"url": "ws" + strings.TrimPrefix(s.URL, "http")})
	}))
	mux.HandleFunc("POST /api/v10/channels/{channel}/messages", s.asBot(s.create))
	mux.HandleFunc("PATCH /api/v10/channels/{channel}/messages/{id}", s.asBot(func(w http.ResponseWriter, r *http.Request) { s.change(w, r, r.PathValue("id")) }))
	mux.HandleFunc("POST /api/v10/interactions/{id}/{token}/callback", s.callback)
	mux.HandleFunc("PATCH /api/v10/webhooks/{app}/{token}/messages/@original", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		c := s.clicks[r.PathValue("token")]
		answered := c != nil && c.done
		s.mu.Unlock()
		if r.PathValue("app") != applicationID || !answered {
			refuse(w, http.StatusNotFound, 10015)
			return
		}
		s.change(w, r, c.message)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		s.gateway(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		s.Disconnect(0)
		srv.Close()
	})
	s.URL = srv.URL
	return s
}

// API is the address of the REST API.
func (s *Server) API() string { return s.URL + "/api/v10" }

func refuse(w http.ResponseWriter, status, code int) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "message": "refused"})
}

var userAgent = regexp.MustCompile(`^DiscordBot \(https://\S+, \S+\)`)

func (s *Server) asBot(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userAgent.MatchString(r.Header.Get("User-Agent")) {
			s.t.Errorf("%s %s: User-Agent %q", r.Method, r.URL.Path, r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bot "+s.token {
			refuse(w, http.StatusUnauthorized, 0)
			return
		}
		next(w, r)
	}
}

type body struct {
	Embeds     *[]notifiers.DiscordEmbed
	Components *[]notifiers.DiscordRow
}

func size(s string) int { return len(utf16.Encode([]rune(s))) }

// check returns what Discord would object to.
func (b body) check() string {
	total := 0
	if b.Embeds != nil {
		for _, e := range *b.Embeds {
			total += size(e.Title) + size(e.Description)
			if size(e.Title) > 256 || size(e.Description) > 4096 || len(e.Fields) > 25 {
				return "embed too long"
			}
			for _, f := range e.Fields {
				total += size(f.Name) + size(f.Value)
				if f.Name == "" || f.Value == "" || size(f.Name) > 256 || size(f.Value) > 1024 {
					return "field " + f.Name
				}
			}
			if e.Footer != nil {
				total += size(e.Footer.Text)
			}
		}
	}
	if total > 6000 {
		return "embeds of " + strconv.Itoa(total)
	}
	if b.Components != nil {
		ids := map[string]bool{}
		if len(*b.Components) > 5 {
			return "more than five rows"
		}
		for _, row := range *b.Components {
			if row.Type != 1 || len(row.Components) == 0 || len(row.Components) > 5 {
				return "a row"
			}
			for _, c := range row.Components {
				if c.Type != 2 || c.Style < 1 || c.Style > 4 || c.Label == "" || size(c.Label) > 80 || c.CustomID == "" || size(c.CustomID) > 100 || ids[c.CustomID] {
					return "button " + c.CustomID
				}
				ids[c.CustomID] = true
			}
		}
	}
	return ""
}

func (s *Server) read(w http.ResponseWriter, r *http.Request, b *body) bool {
	raw, _ := io.ReadAll(r.Body)
	err := json.Unmarshal(raw, b)
	if why := b.check(); err != nil || why != "" {
		s.t.Errorf("%s %s: %v %s\n%s", r.Method, r.URL.Path, err, why, raw)
		refuse(w, http.StatusBadRequest, 50035)
		return false
	}
	return true
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var b body
	if !s.read(w, r, &b) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	m := &Message{ID: fmt.Sprintf("8%017d", s.next), ChannelID: r.PathValue("channel")}
	if b.Embeds != nil {
		m.Embeds = *b.Embeds
	}
	if b.Components != nil {
		m.Components = *b.Components
	}
	s.messages = append(s.messages, m)
	_ = json.NewEncoder(w).Encode(m)
}

func (s *Server) change(w http.ResponseWriter, r *http.Request, id string) {
	var b body
	if !s.read(w, r, &b) {
		return
	}
	if !s.apply(id, b) {
		refuse(w, http.StatusNotFound, 10008)
	}
}

func (s *Server) apply(id string, b body) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.messages {
		if m.ID == id {
			if b.Embeds != nil {
				m.Embeds = *b.Embeds
			}
			if b.Components != nil {
				m.Components = *b.Components
			}
			return true
		}
	}
	return false
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	c, fails := s.clicks[r.PathValue("token")], s.answers
	old := c == nil || time.Since(c.sent) > 3*time.Second
	done := c != nil && c.done
	s.mu.Unlock()
	switch {
	case old:
		refuse(w, http.StatusNotFound, 10062)
	case done:
		refuse(w, http.StatusBadRequest, 40060)
	case fails != 0:
		refuse(w, fails, 0)
	case !s.first(raw, c):
		refuse(w, http.StatusBadRequest, 50035)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// RefuseAnswers makes the first answers to clicks fail with a status, until it is called with 0.
func (s *Server) RefuseAnswers(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers = status
}

// Messages returns copies of what the channels hold.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Message, len(s.messages))
	for i, m := range s.messages {
		out[i] = *m
	}
	return out
}

// Sessions counts how often the bot identified itself and how often it went on with a session.
func (s *Server) Sessions() (identified, resumed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identify, s.resumed
}

// WaitForBot returns when the bot is connected.
func (s *Server) WaitForBot() {
	s.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		connected := s.conn != nil
		s.mu.Unlock()
		if connected {
			return
		}
	}
	s.t.Fatal("the bot does not connect")
}

// Wait returns a message as soon as there is one that ok accepts.
func (s *Server) Wait(what string, ok func(Message) bool) Message {
	s.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, m := range s.Messages() {
			if ok(m) {
				return m
			}
		}
	}
	s.t.Fatalf("no message: %s\n%+v", what, s.Messages())
	return Message{}
}

// Click presses the button of m that says label, as user, and returns where the first answer comes in. m may be older than
// what the channel holds.
func (s *Server) Click(m Message, label, user string) <-chan Reply {
	s.t.Helper()
	customID := ""
	for _, row := range m.Components {
		for _, b := range row.Components {
			if b.Label == label {
				customID = b.CustomID
			}
		}
	}
	if customID == "" {
		s.t.Fatalf("no button %q in %q", label, m.Buttons())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	token := fmt.Sprintf("click-token-%d", s.next)
	c := &click{message: m.ID, sent: time.Now(), answered: make(chan Reply, 1)}
	s.clicks[token] = c
	s.seq++
	event := map[string]any{"op": 0, "t": "INTERACTION_CREATE", "s": s.seq, "d": map[string]any{
		"id": fmt.Sprintf("9%017d", s.next), "application_id": applicationID, "type": 3, "token": token, "version": 1, "channel_id": m.ChannelID,
		"data": map[string]any{"custom_id": customID, "component_type": 2}, "message": m,
		"member": map[string]any{"user": map[string]any{"id": user, "username": "someone"}},
	}}
	if s.endpoint != "" {
		raw, _ := json.Marshal(event["d"])
		go s.post(s.endpoint, s.key, raw, c)
		return c.answered
	}
	if s.conn == nil || s.conn.WriteJSON(event) != nil {
		s.missed = append(s.missed, event)
	}
	return c.answered
}

// PostTo sends clicks to the interactions endpoint of the bot from now on, signed with key, and not over the gateway.
func (s *Server) PostTo(endpoint string, key ed25519.PrivateKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpoint, s.key = endpoint, key
}

func (s *Server) post(endpoint string, key ed25519.PrivateKey, raw []byte, c *click) {
	req, _ := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	at := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Signature-Timestamp", at)
	req.Header.Set("X-Signature-Ed25519", hex.EncodeToString(ed25519.Sign(key, append([]byte(at), raw...))))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Errorf("interactions endpoint: %v", err)
		return
	}
	defer resp.Body.Close()
	if answer, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || !s.first(answer, c) {
		s.t.Errorf("interactions endpoint: %d %s", resp.StatusCode, answer)
	}
}

// first takes the first answer to a click.
func (s *Server) first(raw []byte, c *click) bool {
	var got struct {
		Type int
		Data struct {
			body
			Content string
			Flags   int
		}
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.Data.check() != "" {
		s.t.Errorf("answer to a click: %v %s\n%s", err, got.Data.check(), raw)
		return false
	}
	if got.Type == chatops.DiscordResponseUpdateMessage {
		s.apply(c.message, got.Data.body)
	}
	s.mu.Lock()
	c.done = true
	s.mu.Unlock()
	reply := Reply{Type: got.Type}
	reply.Data.Content, reply.Data.Flags = got.Data.Content, got.Data.Flags
	c.answered <- reply
	return true
}

// Disconnect drops the connection of the bot. Unless refuse is 0, every later one ends with that close code.
func (s *Server) Disconnect(refuse uint16) {
	s.mu.Lock()
	conn := s.conn
	s.conn, s.refuse = nil, refuse
	s.mu.Unlock()
	if conn != nil {
		conn.Drop()
	}
}

func (s *Server) gateway(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("v") != "10" || r.URL.Query().Get("encoding") != "json" {
		s.t.Errorf("gateway address %s", r.URL)
	}
	ws, err := chatops.NewServerWSConn(w, r)
	if err != nil {
		return
	}
	defer ws.Drop()
	_ = ws.WriteJSON(map[string]any{"op": 10, "d": map[string]any{"heartbeat_interval": 200}})
	for {
		raw, err := ws.ReadMessage(r.Context())
		if err != nil {
			return
		}
		var p struct {
			Op int
			D  json.RawMessage
		}
		_ = json.Unmarshal(raw, &p)
		var who struct {
			Token     string
			SessionID string `json:"session_id"`
			Seq       *int
		}
		_ = json.Unmarshal(p.D, &who)
		s.mu.Lock()
		switch p.Op {
		case 1:
			_ = ws.WriteJSON(map[string]any{"op": 11})
		case 2, 6:
			if who.Token != s.token || s.refuse != 0 {
				code := s.refuse
				if code == 0 {
					code = 4004
				}
				s.mu.Unlock()
				_ = ws.CloseWith(code)
				return
			}
			s.conn = ws
			if p.Op == 2 {
				s.identify++
				s.seq++
				_ = ws.WriteJSON(map[string]any{"op": 0, "t": "READY", "s": s.seq, "d": map[string]any{
					"session_id": "session-1", "resume_gateway_url": "ws" + strings.TrimPrefix(s.URL, "http") + "/resume",
				}})
				break
			}
			if who.SessionID != "session-1" || who.Seq == nil || r.URL.Path != "/resume" && r.URL.Path != "/resume/" {
				s.t.Errorf("resume %s at %s", p.D, r.URL.Path)
			}
			s.resumed++
			for _, event := range s.missed {
				_ = ws.WriteJSON(event)
			}
			s.missed = nil
		}
		s.mu.Unlock()
	}
}
