package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	consoleStateFile      = "console.json"
	maxChats              = 50
	maxChatMessages       = 200
	maxChatTitleRunes     = 60
	maxRunningChats       = 3
	maxIntrusionSteps     = 500
	defaultChatRunTimeout = 20 * time.Minute
	chatFlushInterval     = 250 * time.Millisecond
	chatStopWait          = 3 * time.Second
)

// Engine IDs that are not llm.provider values.
const (
	chatEngineAPI   = "api"
	chatEngineRules = "rules"
)

var (
	errChatStopped = errors.New("stopped")
	intrusionIDRe  = regexp.MustCompile(`^[0-9a-f]{12}$`)
	findingIDRe    = regexp.MustCompile(`^[0-9a-f]{6,16}$`)
)

// dashboardChatConfig wires the Web Console conversations.
type dashboardChatConfig struct {
	ParentCtx context.Context
	Global    GlobalOptions
	Config    *core.Config
	Store     *store.Store
	Vault     *security.Vault
	Ledger    *security.Ledger
	EnforceRT *enforcementRuntime
	Publish   func(dashboard.StreamEvent)
	// Home returns the data the console pages draw, so answers match what the person sees.
	Home    func(context.Context) (dashboard.HomeResponse, error)
	Timeout time.Duration

	// Injectable hooks for offline deterministic testing.
	RunAuditFn func(context.Context) (missed []string, err error)
	LLMClient  llm.Client
}

// consoleState is what the Web Console keeps between restarts.
type consoleState struct {
	Engine string                                 `json:"engine,omitempty"`
	Steps  map[string]dashboard.IntrusionProgress `json:"steps,omitempty"`
	Chats  []*dashboard.Chat                      `json:"chats,omitempty"` // newest first
}

// dashboardChat implements dashboard.ChatController.
type dashboardChat struct {
	cfg  dashboardChatConfig
	path string
	wg   sync.WaitGroup

	mu      sync.Mutex
	state   consoleState
	runs    map[string]*chatRun
	dirty   map[string]bool
	flushes *time.Timer
	saveErr error
	saveMu  sync.Mutex
	flushMu sync.Mutex
}

func newDashboardChat(cfg dashboardChatConfig) (*dashboardChat, error) {
	if cfg.ParentCtx == nil {
		cfg.ParentCtx = context.Background()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultChatRunTimeout
	}
	c := &dashboardChat{cfg: cfg, runs: make(map[string]*chatRun), dirty: make(map[string]bool)}
	if cfg.Config != nil {
		if db := strings.TrimSpace(cfg.Config.Storage.DBPath); db != "" && !strings.Contains(db, ":memory:") {
			c.path = filepath.Join(filepath.Dir(db), consoleStateFile)
		}
	}
	if err := c.load(); err != nil {
		return nil, err
	}
	return c, nil
}

// Close stops every run, waits for it and writes the state.
func (c *dashboardChat) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	for _, r := range c.runs {
		r.cancel(context.Canceled)
	}
	c.mu.Unlock()
	c.wg.Wait()
	c.flush()
}

func (c *dashboardChat) now() time.Time { return c.cfg.Global.nowUTC() }

func (c *dashboardChat) stamp() string { return c.now().Format(time.RFC3339) }

/* ---------- State file ---------- */

func (c *dashboardChat) load() error {
	c.state.Steps = make(map[string]dashboard.IntrusionProgress)
	if c.path == "" {
		return nil
	}
	raw, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("app: read console state: %w", err)
	}
	if err := json.Unmarshal(raw, &c.state); err != nil {
		// Chat history must not keep the defences from starting. The file stays for inspection.
		c.state = consoleState{}
		kept := c.path + ".damaged"
		if err := os.Rename(c.path, kept); err != nil {
			return fmt.Errorf("app: move damaged console state: %w", err)
		}
		_, _ = fmt.Fprintf(c.cfg.Global.stderr(), " KYUU console · chat history was damaged, kept as %s\n", kept)
	}
	if c.state.Steps == nil {
		c.state.Steps = make(map[string]dashboard.IntrusionProgress)
	}
	for _, ch := range c.state.Chats {
		if ch.Running {
			c.endLocked(ch, &dashboard.ChatText{Key: "lCut"})
		}
	}
	return nil
}

func (c *dashboardChat) save() error {
	if c.path == "" {
		return nil
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	raw, err := json.Marshal(c.state)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.path), consoleStateFile+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	// CreateTemp makes the file 0600.
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.path)
}

// touchLocked schedules one save and one push for a burst of changes.
func (c *dashboardChat) touchLocked(id string) {
	c.dirty[id] = true
	if c.flushes == nil {
		c.flushes = time.AfterFunc(chatFlushInterval, c.flush)
	}
}

// flush saves and pushes the changes so far. It waits for a flush that already took them, so Close returns after the
// last one.
func (c *dashboardChat) flush() {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.mu.Lock()
	c.flushes = nil
	changed := c.dirty
	c.dirty = make(map[string]bool)
	running := make(map[string]bool, len(changed))
	for id := range changed {
		if ch := c.findLocked(id); ch != nil {
			running[id] = ch.Running
		}
	}
	c.mu.Unlock()
	if len(changed) == 0 {
		return
	}
	err := c.save()
	c.mu.Lock()
	first := err != nil && c.saveErr == nil
	c.saveErr = err
	c.mu.Unlock()
	if first {
		_, _ = fmt.Fprintf(c.cfg.Global.stderr(), " KYUU console · chats are not saved: %v\n", err)
	}
	if c.cfg.Publish == nil {
		return
	}
	for id, on := range running {
		c.cfg.Publish(dashboard.StreamEvent{Kind: "chat", Summary: "Chat updated", Data: map[string]any{"chat_id": id, "running": on}})
	}
}

/* ---------- AI engines ---------- */

// Engines lists the AIs the lead agent can use. Installed coding CLIs use the person's own login.
func (c *dashboardChat) Engines() (string, []dashboard.ChatEngine) {
	c.mu.Lock()
	current := c.engineLocked()
	c.mu.Unlock()
	return current, c.engines()
}

func (c *dashboardChat) configuredEngine() string {
	if c.cfg.Config == nil || c.cfg.Global.NoLLM || !c.cfg.Config.LLM.Enabled() {
		return chatEngineRules
	}
	switch p := llm.NormalizeProvider(c.cfg.Config.LLM.Provider); {
	case llm.CLIExecutable(p) != "", p == llm.ProviderOllama:
		return p
	default:
		return chatEngineAPI
	}
}

func (c *dashboardChat) engineLocked() string {
	if c.cfg.Global.NoLLM {
		return chatEngineRules
	}
	return firstNonEmpty(c.state.Engine, c.configuredEngine())
}

func (c *dashboardChat) engines() []dashboard.ChatEngine {
	rules := dashboard.ChatEngine{ID: chatEngineRules, State: "none"}
	if c.cfg.Global.NoLLM {
		return []dashboard.ChatEngine{rules}
	}
	installed := func(binary, state string) string {
		if path, err := exec.LookPath(binary); err == nil && filepath.IsAbs(path) {
			return state
		}
		return "missing"
	}
	configured := c.configuredEngine()
	out := make([]dashboard.ChatEngine, 0, 6)
	for _, p := range []string{llm.ProviderClaudeCode, llm.ProviderCodex, llm.ProviderAntigravity} {
		out = append(out, dashboard.ChatEngine{ID: p, State: installed(llm.CLIExecutable(p), "ready")})
	}
	ollama := installed("ollama", "local")
	if configured == llm.ProviderOllama {
		ollama = "local"
	}
	api := "key"
	if configured == chatEngineAPI {
		api = "set"
	}
	return append(out, dashboard.ChatEngine{ID: llm.ProviderOllama, State: ollama}, dashboard.ChatEngine{ID: chatEngineAPI, State: api}, rules)
}

// SetEngine chooses the AI for new messages.
func (c *dashboardChat) SetEngine(_ context.Context, id, _ string) error {
	for _, e := range c.engines() {
		if e.ID != id {
			continue
		}
		if e.State == "missing" || e.State == "key" {
			return fmt.Errorf("%w: %s is not set up", dashboard.ErrChatInvalid, id)
		}
		c.mu.Lock()
		c.state.Engine = id
		c.mu.Unlock()
		return c.save()
	}
	return fmt.Errorf("%w: unknown AI %q", dashboard.ErrChatInvalid, id)
}

// lead builds the AI for one run. A nil Chat means the built-in rules.
func (c *dashboardChat) lead() (*llm.Chat, core.LLMConfig, error) {
	c.mu.Lock()
	engine := c.engineLocked()
	c.mu.Unlock()
	off := core.LLMConfig{NoLLM: true}
	if engine == chatEngineRules || c.cfg.Config == nil {
		return nil, off, nil
	}
	cfg := c.cfg.Config.LLM
	cfg.NoLLM = false
	if engine != chatEngineAPI && llm.NormalizeProvider(cfg.Provider) != engine {
		// Another provider's key, endpoint and model do not carry over.
		cfg.Provider, cfg.BaseURL, cfg.APIKeyVaultRef, cfg.Model = engine, "", "", ""
	}
	client := c.cfg.LLMClient
	if client == nil {
		var err error
		if client, err = llm.NewClient(cfg, c.cfg.Vault, c.cfg.Global.HTTPClient); err != nil {
			return nil, off, err
		}
	}
	if client == nil {
		return nil, off, nil
	}
	return &llm.Chat{Client: client, Config: cfg, Budget: c.cfg.Store, Now: c.now}, cfg, nil
}

/* ---------- Blocking and response steps ---------- */

// SetBlockingMode changes the runtime enforcement mode within the limit set by kyuu.yaml.
func (c *dashboardChat) SetBlockingMode(ctx context.Context, mode, actor string) error {
	if c.cfg.EnforceRT == nil {
		return &dashboard.CodedError{Code: dashboard.CodeNoRuntime, Err: fmt.Errorf("%w: enforcement is not enabled in kyuu.yaml", dashboard.ErrChatInvalid)}
	}
	enforcer := c.cfg.EnforceRT.enforcer
	switch m := containment.Mode(mode); m {
	case containment.ModeObserve:
		rep, err := enforcer.Off(ctx, actor)
		if err == nil && len(rep.Errors) > 0 {
			err = errors.New(strings.Join(rep.Errors, "; "))
		}
		return err
	case containment.ModeApproveOnly, containment.ModeAuto:
		return enforcer.SetMode(ctx, m, actor)
	default:
		return fmt.Errorf("%w: unknown blocking mode %q", dashboard.ErrChatInvalid, mode)
	}
}

// IntrusionSteps returns the response steps people marked done, by intrusion ID.
func (c *dashboardChat) IntrusionSteps() map[string]dashboard.IntrusionProgress {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]dashboard.IntrusionProgress, len(c.state.Steps))
	for id, p := range c.state.Steps {
		out[id] = p
	}
	return out
}

// SetIntrusionStep marks one response step.
func (c *dashboardChat) SetIntrusionStep(ctx context.Context, id string, step int, done bool, _ string) error {
	home, err := c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	x, ok := intrusionByID(home, id)
	if !ok || step < 0 || step >= len(x.Steps) {
		return fmt.Errorf("%w: unknown intrusion", dashboard.ErrChatNotFound)
	}
	c.mu.Lock()
	p := c.state.Steps[id]
	copy(p.Done[:], x.Steps)
	p.Done[step] = done
	p.UpdatedAt = c.now()
	c.state.Steps[id] = p
	for len(c.state.Steps) > maxIntrusionSteps {
		oldest := id
		for k, v := range c.state.Steps {
			if v.UpdatedAt.Before(c.state.Steps[oldest].UpdatedAt) {
				oldest = k
			}
		}
		delete(c.state.Steps, oldest)
	}
	c.mu.Unlock()
	return c.save()
}

func intrusionByID(home dashboard.HomeResponse, id string) (dashboard.HomeIntrusion, bool) {
	for _, x := range home.Intrusions {
		if x.ID == id {
			return x, true
		}
	}
	return dashboard.HomeIntrusion{}, false
}

func openIntrusion(home dashboard.HomeResponse) (dashboard.HomeIntrusion, bool) {
	for _, x := range home.Intrusions {
		for _, done := range x.Steps {
			if !done {
				return x, true
			}
		}
	}
	return dashboard.HomeIntrusion{}, false
}

/* ---------- Conversations ---------- */

func (c *dashboardChat) findLocked(id string) *dashboard.Chat {
	for _, ch := range c.state.Chats {
		if ch.ID == id {
			return ch
		}
	}
	return nil
}

func copyChat(ch *dashboard.Chat) dashboard.Chat {
	out := *ch
	out.Actions = append([]string(nil), ch.Actions...)
	out.Messages = append([]dashboard.ChatMessage{}, ch.Messages...)
	out.Agents = make(map[string]dashboard.ChatAgent, len(ch.Agents))
	for role, a := range ch.Agents {
		a.Tools = append([]string(nil), a.Tools...)
		out.Agents[role] = a
	}
	return out
}

// Chats lists conversations, newest first.
func (c *dashboardChat) Chats() []dashboard.ChatSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]dashboard.ChatSummary, 0, len(c.state.Chats))
	for _, ch := range c.state.Chats {
		out = append(out, copyChat(ch).ChatSummary)
	}
	return out
}

// Chat returns one conversation.
func (c *dashboardChat) Chat(id string) (dashboard.Chat, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.findLocked(id)
	if ch == nil {
		return dashboard.Chat{}, dashboard.ErrChatNotFound
	}
	return copyChat(ch), nil
}

func validChatTopic(topic string) bool {
	kind, id, hasID := strings.Cut(topic, ":")
	switch kind {
	case "", dashboard.ChatTopicCheck, dashboard.ChatTopicTop, dashboard.ChatTopicFix:
		return !hasID
	case dashboard.ChatTopicIntrusion:
		return !hasID || intrusionIDRe.MatchString(id)
	case dashboard.ChatTopicAlert:
		return findingIDRe.MatchString(id)
	default:
		return false
	}
}

func chatTitle(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	if runes := []rune(line); len(runes) > maxChatTitleRunes {
		return string(runes[:maxChatTitleRunes-1]) + "…"
	}
	return line
}

// Send adds a message and starts the agents. The answer arrives through the chat event stream.
func (c *dashboardChat) Send(_ context.Context, req dashboard.ChatRequest, actor string) (dashboard.Chat, error) {
	text := dashboard.CleanChatText(req.Text)
	if text == "" || !validChatTopic(req.Topic) {
		return dashboard.Chat{}, dashboard.ErrChatInvalid
	}
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return dashboard.Chat{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.cfg.ParentCtx.Err(); err != nil {
		return dashboard.Chat{}, err
	}
	var ch *dashboard.Chat
	if req.ChatID != "" {
		if ch = c.findLocked(req.ChatID); ch == nil {
			return dashboard.Chat{}, dashboard.ErrChatNotFound
		}
	}
	if (ch != nil && ch.Running) || len(c.runs) >= maxRunningChats {
		return dashboard.Chat{}, dashboard.ErrChatBusy
	}
	if ch == nil {
		ch = &dashboard.Chat{ChatSummary: dashboard.ChatSummary{ID: "c" + hex.EncodeToString(suffix[:]), Title: chatTitle(text), Topic: req.Topic}}
	}
	ch.Running = true
	ch.Agents = make(map[string]dashboard.ChatAgent)
	c.promoteLocked(ch)
	c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindMe, Text: &dashboard.ChatText{Raw: text}})

	ctx, stopTimer := context.WithTimeout(c.cfg.ParentCtx, c.cfg.Timeout)
	runCtx, cancel := context.WithCancelCause(ctx)
	run := &chatRun{c: c, id: ch.ID, text: text, lang: req.Lang, actor: actor, cancel: cancel, done: make(chan struct{})}
	c.runs[ch.ID] = run
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(run.done)
		defer stopTimer()
		defer cancel(nil)
		c.finish(run, runCtx, run.start(runCtx, req.Topic))
	}()
	return copyChat(ch), nil
}

// Stop ends a run. Actions already applied stay in effect and can be undone one by one.
func (c *dashboardChat) Stop(id string) (dashboard.Chat, error) {
	c.mu.Lock()
	known := c.findLocked(id) != nil
	run := c.runs[id]
	c.mu.Unlock()
	if !known {
		return dashboard.Chat{}, dashboard.ErrChatNotFound
	}
	if run != nil {
		run.cancel(errChatStopped)
		select {
		case <-run.done:
		case <-time.After(chatStopWait):
		}
	}
	return c.Chat(id)
}

func (c *dashboardChat) promoteLocked(ch *dashboard.Chat) {
	list := make([]*dashboard.Chat, 0, len(c.state.Chats)+1)
	list = append(list, ch)
	for _, other := range c.state.Chats {
		if other != ch && (len(list) < maxChats || other.Running) {
			list = append(list, other)
		}
	}
	c.state.Chats = list
}

func (c *dashboardChat) addLocked(ch *dashboard.Chat, m dashboard.ChatMessage) {
	m.At = c.stamp()
	ch.UpdatedAt = m.At
	ch.Messages = append(ch.Messages, m)
	if extra := len(ch.Messages) - maxChatMessages; extra > 0 {
		ch.Messages = append([]dashboard.ChatMessage(nil), ch.Messages[extra:]...)
	}
	c.touchLocked(ch.ID)
}

// endLocked closes a run that did not finish: agents still working are marked incomplete.
func (c *dashboardChat) endLocked(ch *dashboard.Chat, why *dashboard.ChatText) {
	ch.Running = false
	for role, a := range ch.Agents {
		if a.State == dashboard.ChatAgentWork {
			a.State = dashboard.ChatAgentFail
			ch.Agents[role] = a
		}
	}
	if why != nil {
		c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: why})
	}
	c.touchLocked(ch.ID)
}

func (c *dashboardChat) finish(run *chatRun, ctx context.Context, err error) {
	c.mu.Lock()
	delete(c.runs, run.id)
	ch := c.findLocked(run.id)
	if ch != nil {
		var why *dashboard.ChatText
		switch {
		case err == nil:
		case errors.Is(context.Cause(ctx), errChatStopped):
			why = &dashboard.ChatText{Key: "stopped"}
		case c.cfg.ParentCtx.Err() != nil || errors.Is(context.Cause(ctx), context.Canceled):
			why = &dashboard.ChatText{Key: "lCut"}
		default:
			why = &dashboard.ChatText{Key: "lError", Vars: map[string]string{"why": core.SanitizeUntrustedText(err.Error(), 240)}}
		}
		c.endLocked(ch, why)
	}
	c.mu.Unlock()
	c.flush()
}
