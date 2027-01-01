package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	consoleStateFile      = "console.json"
	maxChats              = 100
	maxChatMessages       = 200
	maxChatTitleRunes     = 60
	maxRunningChats       = 3
	maxChatMore           = 10 // messages while the agents work
	maxToldAttacks        = 5  // on one server, in words
	maxIntrusionSteps     = 500
	stepBlockAddress      = 1 // the others are about the server
	defaultChatRunTimeout = 20 * time.Minute
	chatFlushInterval     = 250 * time.Millisecond
	chatWriteInterval     = 80 * time.Millisecond
	chatStopWait          = 3 * time.Second
)

// Engine IDs that are not llm.provider values.
const (
	chatEngineAPI   = "api"
	chatEngineRules = "rules"
)

const consoleAPIKeyRef = "llm/console_api_key"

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
	// Enforcer keeps the working mode. kyuu serve has it without EnforceRT too. The default is that of EnforceRT.
	Enforcer *containment.Enforcer
	Publish  func(dashboard.StreamEvent)
	Explain  func()        // has the AI explain what an audit found
	Abuse    *abuseService // nil without reports
	// Home returns the data the console pages draw, so answers match what the person sees.
	Home       func(context.Context) (dashboard.HomeResponse, error)
	Timeout    time.Duration
	AskTimeout time.Duration

	// Injectable hooks for offline deterministic testing.
	RunAuditFn func(context.Context) error
	LLMClient  llm.Client
}

// consoleState is what the Web Console keeps between restarts.
type consoleState struct {
	Engine string                                 `json:"engine,omitempty"`
	API    *consoleAPI                            `json:"api,omitempty"`
	Picks  map[string]chatPick                    `json:"picks,omitempty"` // by engine
	Steps  map[string]dashboard.IntrusionProgress `json:"steps,omitempty"`
	Chats  []*dashboard.Chat                      `json:"chats,omitempty"` // newest first
}

// consoleAPI is the model API somebody set up on the page. The vault holds its key.
type consoleAPI struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"base_url,omitempty"`
	Model    string `json:"model,omitempty"`
	Daily    int    `json:"daily,omitempty"`
}

// dashboardChat implements dashboard.ChatController.
type dashboardChat struct {
	cfg  dashboardChatConfig
	path string
	wg   sync.WaitGroup

	mu         sync.Mutex
	state      consoleState
	runs       map[string]*chatRun
	askTurns   map[string]chan struct{} // one question at a time per conversation
	askWaiters map[string]*askWaiter
	names      map[string]*llm.Redactor // placeholders of each conversation, kept in memory only
	knownFrom  map[string]int           // first message index whose names have placeholders
	// What a CLI remembers of a conversation holds these placeholders, so it is not used after a restart either.
	sessions map[string]chatSession
	models   map[string]modelList // by engine
	vault    *security.Vault      // with the key of state.API
	dirty    map[string]bool
	flushes  *time.Timer
	closed   bool
	saveErr  error
	saveMu   sync.Mutex
	flushMu  sync.Mutex
	blockMu  sync.Mutex    // two clicks make one request
	news     chan struct{} // see watch
	unwatch  func()
}

func newDashboardChat(cfg dashboardChatConfig) (*dashboardChat, error) {
	if cfg.ParentCtx == nil {
		cfg.ParentCtx = context.Background()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultChatRunTimeout
	}
	c := &dashboardChat{cfg: cfg, runs: make(map[string]*chatRun), names: make(map[string]*llm.Redactor), knownFrom: make(map[string]int), sessions: make(map[string]chatSession), models: make(map[string]modelList), vault: cfg.Vault, dirty: make(map[string]bool), news: make(chan struct{}, 1)}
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
	if c.unwatch != nil {
		c.unwatch()
	}
	c.mu.Lock()
	c.closed = true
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
		if id, ok := strings.CutPrefix(ch.Topic, dashboard.ChatTopicIntrusion+":"); ok { // before there were incidents
			ch.Topic, ch.Attacks = incidentTopic+id, []string{id}
		}
		if ch.Group == "" {
			ch.Group = chatGroup(ch.Topic)
			if ch.Group == dashboard.ChatGroupTalk && slices.ContainsFunc(ch.Messages, func(m dashboard.ChatMessage) bool { return m.Kind == dashboard.ChatKindTeam }) {
				ch.Group = dashboard.ChatGroupCheck
			}
		}
		if ch.Running {
			c.endLocked(ch, &dashboard.ChatText{Key: "lCut"})
		}
		// A question from before the restart has nobody left to answer it in a run.
		for i := range ch.Messages {
			if a := ch.Messages[i].Ask; a != nil && a.State == dashboard.ChatAskWaiting {
				a.State = dashboard.ChatAskOver
			}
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
	if !c.closed && c.flushes == nil {
		c.flushes = time.AfterFunc(chatFlushInterval, c.flush)
	}
}

// flush saves and pushes the changes so far. It waits for a flush that already took them, so Close returns after the
// last one.
func (c *dashboardChat) flush() {
	c.flushMu.Lock()
	defer c.flushMu.Unlock()
	c.mu.Lock()
	if c.flushes != nil {
		c.flushes.Stop()
		c.flushes = nil
	}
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
	go c.loadModels(c.cfg.ParentCtx, current) // the page draws them once they are there
	list := c.engines()
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range list {
		if list[i].ID != current {
			continue
		}
		list[i].Models, list[i].Model = c.modelsOfLocked(current)
	}
	return current, list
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
	api := dashboard.ChatEngine{ID: chatEngineAPI, State: "key"}
	if c.cfg.Config != nil {
		api.Daily = c.cfg.Config.LLM.DailyTokenBudget
	}
	if configured == chatEngineAPI {
		api.State, api.Provider = "set", llm.NormalizeProvider(c.cfg.Config.LLM.Provider)
	}
	c.mu.Lock()
	if own := c.state.API; own != nil {
		api.State, api.Provider, api.Own = "set", own.Provider, true
		if own.Daily > 0 {
			api.Daily = own.Daily
		}
	}
	c.mu.Unlock()
	return append(out, dashboard.ChatEngine{ID: llm.ProviderOllama, State: ollama}, api, rules)
}

// SetEngine chooses the AI for new messages.
func (c *dashboardChat) SetEngine(ctx context.Context, id, _ string) error {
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
		c.loadModels(ctx, id)
		return c.save()
	}
	return fmt.Errorf("%w: unknown AI %q", dashboard.ErrChatInvalid, id)
}

// SetAPI tries a key with one short question before it keeps it, so that a wrong one shows up here and not in the
// middle of a conversation.
func (c *dashboardChat) SetAPI(ctx context.Context, api dashboard.ChatAPI) error {
	if c.cfg.Global.NoLLM || c.cfg.Config == nil {
		return fmt.Errorf("%w: KYUU runs with --no-llm", dashboard.ErrChatInvalid)
	}
	own := consoleAPI{Provider: llm.NormalizeProvider(api.Provider), BaseURL: strings.TrimSpace(api.BaseURL), Model: strings.TrimSpace(api.Model), Daily: max(0, api.Daily)}
	if own.BaseURL != "" && !strings.Contains(own.BaseURL, "://") {
		own.BaseURL = "https://" + own.BaseURL
	}
	key := strings.TrimSpace(api.Key)
	if !api.Remove {
		if own.Provider == "" || own.Provider == llm.ProviderAuto {
			detected, err := llm.DetectProvider(key)
			if err != nil {
				return &dashboard.CodedError{Code: dashboard.CodeUnknownKey, Err: fmt.Errorf("%w: %w", dashboard.ErrChatInvalid, err)}
			}
			own.Provider = detected
		}
		if err := tryAPI(ctx, own, key, c.cfg.Global.HTTPClient); err != nil {
			code := dashboard.CodeNoAnswer
			var status *llm.StatusError
			if errors.As(err, &status) && (status.Code == http.StatusUnauthorized || status.Code == http.StatusForbidden) {
				code = dashboard.CodeKeyRefused
			}
			return &dashboard.CodedError{Code: code, Err: fmt.Errorf("%w: %w", dashboard.ErrChatInvalid, err)}
		}
	}

	g := c.cfg.Global
	g.NonInteractive = true
	vault, _, err := openVaultIfNeeded(g, c.cfg.Config, true)
	if err != nil {
		return &dashboard.CodedError{Code: dashboard.CodePassphrase, Err: fmt.Errorf("%w: %w", dashboard.ErrChatInvalid, err)}
	}
	if api.Remove {
		if vault.Has(consoleAPIKeyRef) {
			err = vault.Delete(consoleAPIKeyRef)
		}
	} else {
		err = vault.Set(consoleAPIKeyRef, key)
	}
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.vault = vault
	delete(c.models, chatEngineAPI) // those of the other key
	delete(c.state.Picks, chatEngineAPI)
	if api.Remove {
		c.state.API = nil
		if c.state.Engine == chatEngineAPI {
			c.state.Engine = ""
		}
	} else {
		c.state.API, c.state.Engine = &own, chatEngineAPI
	}
	c.mu.Unlock()
	return c.save()
}

func tryAPI(ctx context.Context, own consoleAPI, key string, client *http.Client) error {
	switch own.Provider {
	case llm.ProviderAnthropic, llm.ProviderOpenAI, llm.ProviderGemini, llm.ProviderDeepSeek, llm.ProviderOpenAICompatible:
	default:
		return fmt.Errorf("unknown provider %q", own.Provider)
	}
	if own.BaseURL != "" {
		u, err := url.Parse(own.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("the address of the API is not a URL")
		}
		if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsPrivate()) {
			return errors.New("the key would cross the internet unencrypted, use https")
		}
	}
	ai, err := llm.NewAPIClient(core.LLMConfig{Provider: own.Provider, BaseURL: own.BaseURL, Model: own.Model}, key, client)
	if err != nil {
		return err
	}
	_, err = ai.Complete(ctx, llm.CompletionRequest{SystemPrompt: "Reply with one JSON object and nothing else.", UserPrompt: `Reply with {"answer":"ok"}`, MaxTokens: 20})
	return err
}

// llmConfigLocked is what kyuu.yaml and the page say about the AI of an engine.
func (c *dashboardChat) llmConfigLocked(engine string) core.LLMConfig {
	cfg := c.cfg.Config.LLM
	cfg.NoLLM = false
	if engine != chatEngineAPI && llm.NormalizeProvider(cfg.Provider) != engine {
		// Another provider's key, endpoint and model do not carry over.
		cfg.Provider, cfg.BaseURL, cfg.APIKeyVaultRef, cfg.Model = engine, "", "", ""
	}
	if own := c.state.API; engine == chatEngineAPI && own != nil {
		cfg.Provider, cfg.BaseURL, cfg.APIKeyVaultRef, cfg.Model = own.Provider, own.BaseURL, consoleAPIKeyRef, own.Model
		if own.Daily > 0 {
			cfg.DailyTokenBudget, cfg.MonthlyTokenBudget = own.Daily, 31*own.Daily
		}
	}
	if llm.CLIExecutable(cfg.Provider) != "" { // the subscription of the person has its own limits
		cfg.DailyTokenBudget, cfg.MonthlyTokenBudget = 0, 0
	}
	return cfg
}

// lead builds the AI for one run. A nil Chat means the built-in rules.
func (c *dashboardChat) lead(chatID string) (*llm.Chat, core.LLMConfig, error) {
	c.mu.Lock()
	engine := c.engineLocked()
	off := core.LLMConfig{NoLLM: true}
	if engine == chatEngineRules || c.cfg.Config == nil {
		c.mu.Unlock()
		return nil, off, nil
	}
	names, cfg, vault := c.names[chatID], c.llmConfigLocked(engine), c.vault
	c.mu.Unlock()
	client := c.cfg.LLMClient
	if client == nil {
		var err error
		if client, err = llm.NewClient(cfg, vault, c.cfg.Global.HTTPClient); err != nil {
			return nil, off, err
		}
	}
	if client == nil {
		return nil, off, nil
	}
	client = llm.WithChoice(client, func(level llm.Level) llm.Choice { return c.choice(engine, level) })
	return &llm.Chat{Client: client, Config: cfg, Budget: c.cfg.Store, Now: c.now, Redactor: names, Session: c.session(chatID, engine)}, cfg, nil
}

// dropSession makes the next question start a new conversation of the CLI, with all that was said here.
func (c *dashboardChat) dropSession(chatID string) {
	c.mu.Lock()
	delete(c.sessions, chatID)
	c.mu.Unlock()
}

type chatSession struct {
	*llm.Session
	engine string
}

// session is the conversation that the CLI of an engine keeps for a chat. It lasts as long as the placeholders in it do.
func (c *dashboardChat) session(chatID, engine string) *llm.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessions[chatID].engine != engine {
		c.sessions[chatID] = chatSession{engine: engine, Session: &llm.Session{}}
	}
	return c.sessions[chatID].Session
}

/* ---------- Blocking and response steps ---------- */

// modeKeeper returns what keeps the working mode, or nil.
func (c *dashboardChat) modeKeeper() *containment.Enforcer {
	if rt := c.cfg.EnforceRT; rt != nil {
		return rt.enforcer
	}
	return c.cfg.Enforcer
}

// SetBlockingMode changes the runtime enforcement mode within the limit set by kyuu.yaml.
func (c *dashboardChat) SetBlockingMode(ctx context.Context, mode, actor string) error {
	enforcer := c.modeKeeper()
	if enforcer == nil {
		return &dashboard.CodedError{Code: dashboard.CodeNoRuntime, Err: fmt.Errorf("%w: enforcement is not enabled in kyuu.yaml", dashboard.ErrChatInvalid)}
	}
	switch m := containment.Mode(mode); m {
	case containment.ModeObserve:
		_, err := enforcer.Off(ctx, actor) // the page shows what is left somewhere
		return err
	case containment.ModeApproveOnly, containment.ModeAuto:
		return enforcer.SetMode(ctx, m, actor)
	default:
		return fmt.Errorf("%w: unknown blocking mode %q", dashboard.ErrChatInvalid, mode)
	}
}

// SetHold switches the short block on or off that KYUU makes while it asks.
func (c *dashboardChat) SetHold(ctx context.Context, value, actor string) error {
	enforcer := c.modeKeeper()
	if enforcer == nil {
		return &dashboard.CodedError{Code: dashboard.CodeNoRuntime, Err: fmt.Errorf("%w: enforcement is not enabled in kyuu.yaml", dashboard.ErrChatInvalid)}
	}
	if value != "on" && value != "off" {
		return fmt.Errorf("%w: unknown value %q", dashboard.ErrChatInvalid, value)
	}
	return enforcer.SetHold(ctx, value == "on", actor)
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

// handled reports whether all response steps are done since alert.
func (c *dashboardChat) handled(alert core.IntrusionAlert) bool {
	_, _, id, ok := dashboard.DecoyUse(alert.Event, alert.Trap)
	return ok && !slices.Contains(c.IntrusionSteps()[id].Steps(alert.Event.TriggeredAt), false)
}

// SetIntrusionStep marks one response step. What was done to a server or against an address counts for every attack of
// the incident on that server or from that address.
func (c *dashboardChat) SetIntrusionStep(ctx context.Context, id string, step int, done bool, _ string) error {
	if step < 0 || step >= len(dashboard.IntrusionProgress{}.Done) {
		return fmt.Errorf("%w: unknown step", dashboard.ErrChatNotFound)
	}
	return c.setProgress(ctx, id, func(x, other dashboard.HomeIntrusion) bool {
		if other.Incident != x.Incident {
			return false
		}
		if step == stepBlockAddress {
			return other.IP == x.IP
		}
		return other.Host == x.Host
	}, func(p *dashboard.IntrusionProgress) { p.Done[step] = done })
}

// SetIntrusionApart takes an intrusion out of its incident, or puts it back.
func (c *dashboardChat) SetIntrusionApart(ctx context.Context, id string, apart bool) error {
	return c.setProgress(ctx, id, nil, func(p *dashboard.IntrusionProgress) { p.Apart = apart })
}

// setProgress changes what is known about an intrusion and about the others that too selects.
func (c *dashboardChat) setProgress(ctx context.Context, id string, too func(x, other dashboard.HomeIntrusion) bool, change func(*dashboard.IntrusionProgress)) error {
	home, err := c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	x, ok := intrusionByID(home, id)
	if !ok {
		return fmt.Errorf("%w: unknown intrusion", dashboard.ErrChatNotFound)
	}
	c.mu.Lock()
	for _, other := range home.Intrusions {
		if other.ID != id && (too == nil || !too(x, other)) {
			continue
		}
		p := c.state.Steps[other.ID]
		copy(p.Done[:], other.Steps)
		change(&p)
		p.UpdatedAt = c.now()
		c.state.Steps[other.ID] = p
	}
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
	c.noticed()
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

// openIntrusion returns the newest attack that nobody has dealt with, of one incident when it has any.
func openIntrusion(home dashboard.HomeResponse, incident string) (dashboard.HomeIntrusion, bool) {
	if open := openAttacks(home, incident); incident != "" && len(open) > 0 {
		return open[0], true
	}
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
	out.Attacks = append([]string(nil), ch.Attacks...)
	out.Messages = append([]dashboard.ChatMessage{}, ch.Messages...)
	for i, m := range out.Messages {
		if m.Ask != nil {
			a := *m.Ask
			out.Messages[i].Ask = &a
			if a.State == dashboard.ChatAskWaiting {
				out.Ask = true
			}
		}
	}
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
	case dashboard.ChatTopicIncident:
		return intrusionIDRe.MatchString(id)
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

func newChatID() string {
	var suffix [6]byte
	_, _ = rand.Read(suffix[:]) // never fails
	return "c" + hex.EncodeToString(suffix[:])
}

// Send adds a message and starts the agents. The answer arrives through the chat event stream.
func (c *dashboardChat) Send(_ context.Context, req dashboard.ChatRequest, actor string) (dashboard.Chat, error) {
	text := dashboard.CleanChatText(req.Text)
	if text == "" || !validChatTopic(req.Topic) {
		return dashboard.Chat{}, dashboard.ErrChatInvalid
	}
	folder := ""
	if req.Code != nil && strings.TrimSpace(*req.Code) != "" {
		var err error
		if folder, err = codecopy.Check(collectors.ExpandHome(strings.TrimSpace(*req.Code))); err != nil {
			return dashboard.Chat{}, &dashboard.CodedError{Code: dashboard.CodeNoFolder, Err: err}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return dashboard.Chat{}, context.Canceled
	}
	if err := c.cfg.ParentCtx.Err(); err != nil {
		return dashboard.Chat{}, err
	}
	var ch *dashboard.Chat
	if req.ChatID != "" {
		if ch = c.findLocked(req.ChatID); ch == nil {
			return dashboard.Chat{}, dashboard.ErrChatNotFound
		}
	}
	if id, ok := strings.CutPrefix(req.Topic, incidentTopic); ok && ch == nil {
		ch = c.incidentChatsLocked([]dashboard.HomeIncident{{ID: id, Intrusions: []string{id}}})[id]
	}
	if ch != nil && ch.Running && req.Topic == "" { // the run takes it in
		if run := c.runs[ch.ID]; run != nil && len(run.more) < maxChatMore {
			run.more = append(run.more, text)
			c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindMe, Text: &dashboard.ChatText{Raw: text}})
			return copyChat(ch), nil
		}
	}
	if (ch != nil && ch.Running) || len(c.runs) >= maxRunningChats {
		return dashboard.Chat{}, dashboard.ErrChatBusy
	}
	if ch == nil {
		ch = &dashboard.Chat{ChatSummary: dashboard.ChatSummary{ID: newChatID(), Title: chatTitle(text), Topic: req.Topic, Group: chatGroup(req.Topic)}}
	}
	if ch.Archived {
		ch.Archived, ch.Kept = false, true
	}
	if req.Code != nil {
		ch.Code = folder
	}
	c.promoteLocked(ch)
	if c.names[ch.ID] == nil {
		c.names[ch.ID] = llm.NewRedactor()
		c.knownFrom[ch.ID] = len(ch.Messages)
	}
	c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindMe, Text: &dashboard.ChatText{Raw: text}})

	c.runLocked(ch, &chatRun{text: text, lang: req.Lang, actor: actor}, req.Topic)
	return copyChat(ch), nil
}

// runLocked starts the agents on the last message of ch.
func (c *dashboardChat) runLocked(ch *dashboard.Chat, run *chatRun, topic string) {
	ch.Running, ch.Failed = true, false
	ch.Agents = make(map[string]dashboard.ChatAgent)
	ctx, stopTimer := context.WithTimeout(c.cfg.ParentCtx, c.cfg.Timeout)
	runCtx, cancel := context.WithCancelCause(ctx)
	run.c, run.id, run.folder, run.cancel, run.done = c, ch.ID, ch.Code, cancel, make(chan struct{})
	c.runs[ch.ID] = run
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(run.done)
		defer stopTimer()
		defer cancel(nil)
		c.finish(run, runCtx, run.start(runCtx, topic))
	}()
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
		} else if other != ch {
			delete(c.names, other.ID)
			delete(c.knownFrom, other.ID)
			delete(c.sessions, other.ID)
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
		if from := c.knownFrom[ch.ID]; from > 0 {
			c.knownFrom[ch.ID] = max(0, from-extra)
		}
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
		ch.Failed = true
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
			why = copyText("lError", "why", core.SanitizeUntrustedText(strings.ReplaceAll(err.Error(), "`", "'"), 240), "code", dashboard.FailureCode(err))
		}
		c.endLocked(ch, why)
		if err == nil && len(run.more) > 0 && !c.closed { // it came too late for this run
			c.runLocked(ch, &chatRun{text: strings.Join(run.more, "\n"), lang: run.lang, actor: run.actor}, "")
		}
	}
	c.mu.Unlock()
	c.flush()
	c.noticed()
}
