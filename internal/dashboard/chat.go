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
	ChatTopicIncident  = "incident" // every open intrusion of a HomeIncident
)

// Groups of the conversation list.
const (
	ChatGroupIncident = "incident"
	ChatGroupFix      = "fix"
	ChatGroupCheck    = "check"
	ChatGroupTalk     = "talk"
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
	ChatKindAsk    = "ask"    // a tool that waits for a person's answer
)

// States of a ChatAsk.
const (
	ChatAskWaiting = "waiting"
	ChatAskYes     = "yes"
	ChatAskNo      = "no"
	ChatAskOver    = "over" // timed out, or the run ended before an answer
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
	Now   *ChatStep `json:"now,omitempty"`
	By    *ChatBy   `json:"by,omitempty"`
}

// ChatStep is the tool that an agent uses at the moment. Look, Server and Arg are those of a look at a server.
type ChatStep struct {
	Tool   string `json:"tool"`
	Look   string `json:"look,omitempty"`
	Server string `json:"server,omitempty"`
	Arg    string `json:"arg,omitempty"`
}

// ChatBy is the model behind an answer, and how long it thinks.
type ChatBy struct {
	Model  string `json:"model"`
	Effort string `json:"effort,omitempty"`
}

// ChatMessage is one entry in a conversation.
type ChatMessage struct {
	Kind   string            `json:"k"`
	Role   string            `json:"role,omitempty"`
	Roles  []string          `json:"roles,omitempty"`
	Goals  map[string]string `json:"goals,omitempty"` // what each role has to find out, in the person's language
	Text   *ChatText         `json:"text,omitempty"`
	Link   string            `json:"to,omitempty"`    // page to open
	Alert  string            `json:"alert,omitempty"` // alert whose commands to show
	Action string            `json:"action,omitempty"`
	Ask    *ChatAsk          `json:"ask,omitempty"`
	By     *ChatBy           `json:"by,omitempty"`
	At     string            `json:"at"`
}

// ChatAsk is one question about a tool the team wants to run. Act is a core.AgentAct and Cost a copy key.
type ChatAsk struct {
	ID     string `json:"id"`
	Tool   string `json:"tool"`
	Server string `json:"server"`
	Act    string `json:"act"`
	Cost   string `json:"cost"`
	State  string `json:"state"`
}

// ChatSummary is one row in the conversation list.
type ChatSummary struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Topic     string   `json:"topic,omitempty"`
	Running   bool     `json:"running"`
	Failed    bool     `json:"failed,omitempty"` // the last run ended before its answer
	Actions   []string `json:"actions,omitempty"`
	UpdatedAt string   `json:"updated_at"`
	Group     string   `json:"group"`
	Archived  bool     `json:"archived,omitempty"`
	Kept      bool     `json:"kept,omitempty"`    // a person took it out of the archive, so only a person puts it back
	Over      bool     `json:"over,omitempty"`    // the incident was dealt with
	Ask       bool     `json:"ask,omitempty"`     // a question in the conversation waits for an answer
	Attacks   []string `json:"attacks,omitempty"` // intrusions of the incident that the conversation has told about
}

// Chat is one full conversation.
type Chat struct {
	ChatSummary
	Agents   map[string]ChatAgent `json:"agents"`
	Messages []ChatMessage        `json:"messages"`
	Code     string               `json:"code,omitempty"` // the folder with source code that the agents may read
}

// ChatEngine is one AI the lead agent can use. State is "ready", "set", "local", "missing", "key" or "none".
type ChatEngine struct {
	ID       string `json:"id"`
	State    string `json:"state"`
	Provider string `json:"provider,omitempty"` // whose API key is set
	Own      bool   `json:"own,omitempty"`      // the key was entered on the page
	Daily    int    `json:"daily,omitempty"`    // tokens a day, for an API
	// Models are those to choose from, for the AI in use, and Model is the one that looks and judges.
	Models []ChatModel `json:"models,omitempty"`
	Model  string      `json:"model,omitempty"`
}

// ChatModel is one model of an AI. One without an ID stands for the default of an AI that does not name it.
type ChatModel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ChatAPI is the API key a person enters on the page. An empty provider is detected from the key.
type ChatAPI struct {
	Provider string `json:"provider"`
	Key      string `json:"key"`
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	Daily    int    `json:"daily"` // tokens a day, 0 for the limit of kyuu.yaml
	Remove   bool   `json:"remove"`
}

// ChatRequest is one message from the Web Console. ChatID is empty for a new conversation.
type ChatRequest struct {
	ChatID string `json:"chat_id,omitempty"`
	Text   string `json:"text"`
	Topic  string `json:"topic,omitempty"`
	Lang   string `json:"lang,omitempty"`
	// Code is a folder with source code that the agents may read from now on. Nil keeps what the chat has, and an empty
	// one takes it away.
	Code *string `json:"code,omitempty"`
}

// ChatController runs Web Console conversations. It is separate from ConsoleController so a
// read-only dashboard can leave it nil.
type ChatController interface {
	Engines() (current string, engines []ChatEngine)
	SetEngine(ctx context.Context, id, actor string) error
	// SetModel chooses for the AI in use. KYUU chooses how long it thinks, for each task.
	SetModel(ctx context.Context, id, actor string) error
	// SetAPI tries an API key, keeps it in the vault and uses it from then on.
	SetAPI(ctx context.Context, api ChatAPI) error
	SetBlockingMode(ctx context.Context, mode, actor string) error
	// SetHold takes "on" or "off": whether KYUU blocks an attacker for a short time while it asks.
	SetHold(ctx context.Context, value, actor string) error
	IntrusionSteps() map[string]IntrusionProgress
	SetIntrusionStep(ctx context.Context, id string, step int, done bool, actor string) error
	// SetIntrusionApart takes an intrusion out of its incident, or puts it back.
	SetIntrusionApart(ctx context.Context, id string, apart bool) error
	// BlockIntrusion asks to block the address of an intrusion. The request then waits for an answer like the others.
	BlockIntrusion(ctx context.Context, id, actor string) error
	AnswerAsk(ctx context.Context, chatID, askID string, yes bool, actor string) error
	Chats() []ChatSummary
	Chat(id string) (Chat, error)
	Send(ctx context.Context, req ChatRequest, actor string) (Chat, error)
	Stop(id string) (Chat, error)
	Archive(id string, on bool) (Chat, error)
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
		s.writeCodedError(w, http.StatusNotFound, err)
	case errors.Is(err, ErrChatBusy):
		s.writeCodedError(w, http.StatusConflict, err)
	default:
		s.writeCodedError(w, http.StatusBadRequest, err)
	}
}

// handleAPIChats serves GET and POST /api/v1/chats, GET /api/v1/chats/{id}, POST /api/v1/chats/{id}/stop
// and POST /api/v1/chats/{id}/archive.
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
		if req.Code != nil && *req.Code != "" && !s.takesAPIKey(r) {
			s.writeJSONError(w, http.StatusForbidden, "A folder is chosen on the computer that runs KYUU")
			return
		}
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
	case strings.HasPrefix(verb, "asks/"):
		askID := strings.TrimPrefix(verb, "asks/")
		if askID == "" || strings.Contains(askID, "/") {
			s.writeJSONError(w, http.StatusNotFound, "Not found")
			return
		}
		var req struct {
			Yes bool `json:"yes"`
		}
		if err := decodeJSONBody(w, r, &req, maxChatBodyBytes); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.recordConsoleLedger("dashboard.chat.ask", id, actor, map[string]string{"ask": askID, "yes": strconv.FormatBool(req.Yes)}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Chat.AnswerAsk(r.Context(), id, askID, req.Yes, actor); err != nil {
			s.writeChatError(w, err)
			return
		}
		c, err := s.cfg.Chat.Chat(id)
		if err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeJSON(w, http.StatusOK, c)
	case verb == "archive":
		var req struct {
			Done bool `json:"done"`
		}
		if err := decodeOptionalJSONBody(w, r, &req); err != nil {
			s.writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		c, err := s.cfg.Chat.Archive(id, req.Done)
		if err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeJSON(w, http.StatusOK, c)
	default:
		s.writeJSONError(w, http.StatusNotFound, "Not found")
	}
}

// takesAPIKey reports whether this page may enter an API key: it crosses no network. The vault of the sample data has
// a public passphrase.
func (s *Server) takesAPIKey(r *http.Request) bool {
	return s.chatEnabled() && !s.cfg.Sample && onThisComputer(r)
}

func (s *Server) handleAPIKey(w http.ResponseWriter, r *http.Request) {
	if !s.takesAPIKey(r) {
		s.writeJSONError(w, http.StatusForbidden, "API keys are entered on the computer that runs KYUU")
		return
	}
	var req ChatAPI
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, "Invalid request")
		return
	}
	if err := s.recordConsoleLedger("dashboard.settings.api", "api", requestAuditActor(r), map[string]string{
		"provider": escapeUntrustedField(req.Provider, 32), "remove": strconv.FormatBool(req.Remove),
	}); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Chat.SetAPI(r.Context(), req); err != nil {
		s.writeChatError(w, err)
		return
	}
	s.writeHomeAfterChange(w, r)
}

// handleAPISettings serves POST /api/v1/settings/engine, model, blocking, hold and api.
func (s *Server) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	if r.URL.Path == "/api/v1/settings/api" {
		s.handleAPIKey(w, r)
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
	case "model":
		apply = s.cfg.Chat.SetModel
	case "blocking":
		apply = s.cfg.Chat.SetBlockingMode
	case "hold":
		apply = s.cfg.Chat.SetHold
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

// handleAPIIntrusionStep serves POST /api/v1/intrusions/{id}/steps/{0-3}, /api/v1/intrusions/{id}/apart and
// /api/v1/intrusions/{id}/block.
func (s *Server) handleAPIIntrusionStep(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/intrusions/"), "/"), "/")
	if len(parts) == 2 && parts[1] == "block" {
		actor := requestAuditActor(r)
		if err := s.recordConsoleLedger("dashboard.intrusion.block", parts[0], actor, nil); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Chat.BlockIntrusion(r.Context(), parts[0], actor); err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeHomeAfterChange(w, r)
		return
	}
	apart := len(parts) == 2 && parts[1] == "apart"
	if !apart && (len(parts) != 3 || parts[1] != "steps") {
		s.writeJSONError(w, http.StatusNotFound, "Not found")
		return
	}
	step := 0
	if !apart {
		var err error
		if step, err = strconv.Atoi(parts[2]); err != nil || step < 0 || step >= intrusionStepCount {
			s.writeJSONError(w, http.StatusBadRequest, "Unknown step")
			return
		}
	}
	var req struct {
		Done bool `json:"done"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if apart {
		if err := s.recordConsoleLedger("dashboard.intrusion.apart", parts[0], requestAuditActor(r), map[string]string{"apart": strconv.FormatBool(req.Done)}); err != nil {
			s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
			return
		}
		if err := s.cfg.Chat.SetIntrusionApart(r.Context(), parts[0], req.Done); err != nil {
			s.writeChatError(w, err)
			return
		}
		s.writeHomeAfterChange(w, r)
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
	s.PublishEvent(StreamEvent{Kind: "info", Summary: "Console settings changed"})
	s.writeHome(w, r, http.StatusOK)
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
