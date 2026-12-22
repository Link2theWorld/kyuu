package dashboard

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxChatTextRunes caps one message typed in the Web Console.
	MaxChatTextRunes   = 2000
	maxChatBodyBytes   = 16 * 1024
	intrusionStepCount = 4
)

// Chat topics the Web Console can request directly. A topic may carry an ID after a colon.
const (
	ChatTopicCheck     = "check"
	ChatTopicTop       = "top"
	ChatTopicIntrusion = "intrusion"
	ChatTopicFix       = "fix"
	ChatTopicAlert     = "alert"
)

// Agent states shown on the team panel.
const (
	ChatAgentIdle = "idle"
	ChatAgentWork = "work"
	ChatAgentAsk  = "ask"
	ChatAgentDone = "done"
	ChatAgentFail = "fail"
)

// Chat message kinds.
const (
	ChatKindMe     = "me"     // what the person typed
	ChatKindTeam   = "team"   // which agents started
	ChatKindUpdate = "update" // one agent's result
	ChatKindLead   = "lead"   // the lead agent's answer
	ChatKindAction = "action" // an enforcement action; its status comes from HomeResponse.Actions
)

var (
	// ErrChatNotFound reports an unknown chat ID.
	ErrChatNotFound = errors.New("chat not found")
	// ErrChatBusy reports a chat whose agents are still working.
	ErrChatBusy = errors.New("chat is still running")
	// ErrChatInvalid reports a request the controller cannot act on.
	ErrChatInvalid = errors.New("invalid chat request")
)

// ChatText is either a copy key with its variables, or raw text.
type ChatText struct {
	Key  string            `json:"k,omitempty"`
	Vars map[string]string `json:"vars,omitempty"`
	Raw  string            `json:"raw,omitempty"`
}

// ChatAgent is the live state of one agent. Tools lists the tools it has called, in order.
type ChatAgent struct {
	State string    `json:"s"`
	Text  *ChatText `json:"text,omitempty"`
	Tools []string  `json:"tools,omitempty"`
}

// ChatMessage is one entry in a conversation.
type ChatMessage struct {
	Kind   string    `json:"k"`
	Role   string    `json:"role,omitempty"`
	Roles  []string  `json:"roles,omitempty"`
	Text   *ChatText `json:"text,omitempty"`
	Link   string    `json:"to,omitempty"`    // page to open
	Alert  string    `json:"alert,omitempty"` // alert whose commands to show
	Action string    `json:"action,omitempty"`
	At     string    `json:"at"`
}

// ChatSummary is one row in the conversation list.
type ChatSummary struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Topic     string   `json:"topic,omitempty"`
	Running   bool     `json:"running"`
	Actions   []string `json:"actions,omitempty"`
	UpdatedAt string   `json:"updated_at"`
}

// Chat is one full conversation.
type Chat struct {
	ChatSummary
	Agents   map[string]ChatAgent `json:"agents"`
	Messages []ChatMessage        `json:"messages"`
}

// ChatEngine is one AI the lead agent can use. State is "ready", "set", "local", "missing", "key" or "none".
type ChatEngine struct {
	ID    string `json:"id"`
	State string `json:"state"`
}

// ChatRequest is one message from the Web Console. ChatID is empty for a new conversation.
type ChatRequest struct {
	ChatID string `json:"chat_id,omitempty"`
	Text   string `json:"text"`
	Topic  string `json:"topic,omitempty"`
	Lang   string `json:"lang,omitempty"`
}

// ChatController runs Web Console conversations. It is separate from ConsoleController so a
// read-only dashboard can leave it nil.
type ChatController interface {
	Engines() (current string, engines []ChatEngine)
	SetEngine(ctx context.Context, id, actor string) error
	SetBlockingMode(ctx context.Context, mode, actor string) error
	IntrusionSteps() map[string]IntrusionProgress
	SetIntrusionStep(ctx context.Context, id string, step int, done bool, actor string) error
	Chats() []ChatSummary
	Chat(id string) (Chat, error)
	Send(ctx context.Context, req ChatRequest, actor string) (Chat, error)
	Stop(id string) (Chat, error)
}

func (s *Server) chatEnabled() bool {
	return s.interactiveEnabled() && s.cfg.Chat != nil
}

// allowMutation applies the checks shared by every Web Console write route.
func (s *Server) allowMutation(w http.ResponseWriter, r *http.Request) bool {
	if !s.chatEnabled() {
		w.Header().Set("Allow", "GET, HEAD")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Interactive controls are disabled")
		return false
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		s.writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return false
	}
	if !checkMutationOrigin(r, s.resolveExpectedToken() == "") {
		s.writeJSONError(w, http.StatusForbidden, "Cross-origin write request rejected")
		return false
	}
	return true
}

func (s *Server) writeChatError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrChatNotFound):
		s.writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrChatBusy):
		s.writeJSONError(w, http.StatusConflict, err.Error())
	default:
		s.writeJSONError(w, http.StatusBadRequest, cleanSafeProse(err.Error()))
	}
}

// handleAPIChats serves GET and POST /api/v1/chats, GET /api/v1/chats/{id} and POST /api/v1/chats/{id}/stop.
func (s *Server) handleAPIChats(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/chats"), "/")
	id, verb, _ := strings.Cut(rest, "/")

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		switch {
		case s.cfg.Chat == nil && id == "":
			s.writeJSON(w, http.StatusOK, map[string]any{"chats": []ChatSummary{}})
		case id == "":
			s.writeJSON(w, http.StatusOK, map[string]any{"chats": s.cfg.Chat.Chats()})
		case s.cfg.Chat == nil || verb != "":
			s.writeJSONError(w, http.StatusNotFound, "Not found")
		default:
			c, err := s.cfg.Chat.Chat(id)
			if err != nil {
				s.writeChatError(w, err)
				return
			}
			s.writeJSON(w, http.StatusOK, c)
		}
		return
	}

	if !s.allowMutation(w, r) {
		return
	}
	actor := requestAuditActor(r)
	switch {
	case id == "":
		var req ChatRequest
		if err := decodeJSONBody(w, r, &req, maxChatBodyBytes); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		req.Text = CleanChatText(req.Text)
		if req.Text == "" {
			s.writeJSONError(w, http.StatusBadRequest, "Message is empty")
			return
		}
		req.Topic = escapeUntrustedField(req.Topic, 120)
		if err := s.recordConsoleLedger("dashboard.chat.send", firstNonEmpty(req.ChatID, "new"), actor, map[string]string{"topic": req.Topic}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		c, err := s.cfg.Chat.Send(r.Context(), req, actor)
		if err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeJSON(w, http.StatusAccepted, c)
	case verb == "stop":
		if err := s.recordConsoleLedger("dashboard.chat.stop", id, actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		c, err := s.cfg.Chat.Stop(id)
		if err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeJSON(w, http.StatusOK, c)
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
	}
}

// handleAPISettings serves POST /api/v1/settings/engine and /api/v1/settings/blocking.
func (s *Server) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	var req struct {
		Value string `json:"value"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/settings/")
	var apply func(ctx context.Context, value, actor string) error
	switch name {
	case "engine":
		apply = s.cfg.Chat.SetEngine
	case "blocking":
		apply = s.cfg.Chat.SetBlockingMode
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	actor := requestAuditActor(r)
	if err := s.recordConsoleLedger("dashboard.settings."+name, name, actor, map[string]string{"value": req.Value}); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := apply(r.Context(), strings.TrimSpace(req.Value), actor); err != nil {
		s.writeChatError(w, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

// handleAPIIntrusionStep serves POST /api/v1/intrusions/{id}/steps/{0-3}.
func (s *Server) handleAPIIntrusionStep(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/intrusions/"), "/"), "/")
	if len(parts) != 3 || parts[1] != "steps" {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	step, err := strconv.Atoi(parts[2])
	if err != nil || step < 0 || step >= intrusionStepCount {
		s.writeJSONError(w, http.StatusBadRequest, "Unknown step")
		return
	}
	var req struct {
		Done bool `json:"done"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := requestAuditActor(r)
	if err := s.recordConsoleLedger("dashboard.intrusion.step", parts[0], actor, map[string]string{
		"step": strconv.Itoa(step + 1), "done": strconv.FormatBool(req.Done),
	}); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Chat.SetIntrusionStep(r.Context(), parts[0], step, req.Done, actor); err != nil {
		s.writeChatError(w, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

func (s *Server) writeHomeAfterChange(w http.ResponseWriter, r *http.Request) {
	home, err := s.buildHome(r.Context())
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	s.PublishEvent(StreamEvent{Kind: "info", Summary: "Console settings changed"})
	s.writeJSON(w, http.StatusOK, home)
}

// CleanChatText drops control characters and secrets and caps the length. Newlines stay.
func CleanChatText(raw string) string {
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	var b strings.Builder
	n := 0
	for _, r := range raw {
		if n >= MaxChatTextRunes {
			break
		}
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)) {
			if r == '\t' {
				r = ' '
			} else {
				continue
			}
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(scrubSecretString(b.String()))
}
