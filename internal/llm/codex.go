package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Codex reads text of attackers for KYUU, so it gets nothing that reaches further than the tools KYUU hands it: no shell,
// no files, no web, and none of the apps and plugins that the person connected to their account.
var codexOff = []string{
	"shell_tool", "unified_exec", "apps", "plugins", "remote_plugin", "browser_use", "browser_use_external", "computer_use", "in_app_browser",
	"image_generation", "view_image", "hooks", "memories", "goals", "multi_agent", "multi_agent_v2", "tool_suggest", "sleep_tool",
	"model_catalog_in_context", "model_catalog_lookup", "code_mode", "host_skills_read",
}

// codexMust holds those that reach the furthest. A Codex that has them under other names does not run.
var codexMust = []string{"shell_tool", "unified_exec", "apps", "plugins"}

var codexKnown struct {
	sync.Mutex
	at   string // path and date of the program
	args []string
}

// codexLimits returns the options that switch codexOff off. Codex refuses a name that its version does not know, so it is
// asked for its names first. Without an answer it does not run.
func codexLimits(ctx context.Context, path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	at := path + info.ModTime().String()
	codexKnown.Lock()
	defer codexKnown.Unlock()
	if codexKnown.at == at {
		return codexKnown.args, nil
	}
	cmd := exec.CommandContext(ctx, path, "features", "list")
	cmd.Env = cliEnvironment()
	cmd.WaitDelay = cliWaitDelay
	raw, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("llm: codex does not list its features, update it")
	}
	var args []string
	for line := range bytes.Lines(raw) {
		if f := strings.Fields(string(line)); len(f) > 1 && slices.Contains(codexOff, f[0]) {
			args = append(args, "--disable", f[0])
		}
	}
	for _, name := range codexMust {
		if !slices.Contains(args, name) {
			return nil, fmt.Errorf("llm: KYUU cannot switch off %q of this version of codex, update codex and KYUU", name)
		}
	}
	args = append(args, "-c", "agents.enabled=false") // of all versions, "multi_agent" leaves some of its tools
	codexKnown.at, codexKnown.args = at, args
	return args, nil
}

const (
	codexIdle    = 10 * time.Minute
	codexStart   = 20 * time.Second // of the program, and of a conversation
	maxCodexLine = 8 << 20
)

// errCodexServer says that a request did not reach the model: `codex exec` can still take it.
var errCodexServer = errors.New("llm: codex app-server is not usable")

// codexServer is a `codex app-server` that stays up between the messages of the conversations. It starts an answer
// about two seconds earlier than `codex exec`, and hands on the words while the model writes them.
type codexServer struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	dead chan struct{}

	mu     sync.Mutex
	next   int
	waits  map[string]chan codexMessage
	turns  map[string]chan codexMessage // by thread
	loaded map[string]bool              // threads that this process knows
	idle   *time.Timer
	at     time.Time // date of the program
}

type codexMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

var codexServers = struct {
	sync.Mutex
	byPath map[string]*codexServer
}{byPath: make(map[string]*codexServer)}

// codexServerAt returns the running server of a program, or starts it.
func codexServerAt(ctx context.Context, path string) (*codexServer, error) {
	var at time.Time
	if info, err := os.Stat(path); err == nil {
		at = info.ModTime()
	}
	codexServers.Lock()
	defer codexServers.Unlock()
	if s := codexServers.byPath[path]; s != nil {
		select {
		case <-s.dead:
		default:
			if s.at.Equal(at) || s.busy() {
				s.idle.Reset(codexIdle)
				return s, nil
			}
			s.close() // Codex was updated. An older one does not offer the newest models.
		}
	}
	limits, err := codexLimits(ctx, path)
	if err != nil {
		return nil, err
	}
	dir, _, err := cliDir(true)
	if err != nil {
		return nil, err
	}
	// It outlives the request. It ends when its input closes, so also with KYUU.
	cmd := exec.Command(path, append([]string{"app-server", "-c", `web_search="disabled"`, "-c", "notify=[]"}, limits...)...)
	cmd.Dir, cmd.Env = dir, cliEnvironment()
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := &codexServer{at: at, cmd: cmd, in: in, dead: make(chan struct{}), waits: make(map[string]chan codexMessage), turns: make(map[string]chan codexMessage), loaded: make(map[string]bool)}
	s.idle = time.AfterFunc(codexIdle, s.close)
	go s.read(out)
	if _, err := s.call(ctx, "initialize", map[string]any{"clientInfo": map[string]string{"name": "kyuu", "title": "KYUU", "version": "1"}, "capabilities": map[string]any{"experimentalApi": true}}); err != nil {
		s.close()
		return nil, err
	}
	if err := s.send(map[string]any{"method": "initialized"}); err != nil {
		s.close()
		return nil, err
	}
	codexServers.byPath[path] = s
	return s, nil
}

func (s *codexServer) busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.turns) > 0
}

func (s *codexServer) close() {
	_ = s.in.Close()
	go func() {
		select {
		case <-s.dead:
		case <-time.After(3 * time.Second):
			_ = s.cmd.Process.Kill()
		}
	}()
}

func (s *codexServer) read(out io.Reader) {
	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 64<<10), maxCodexLine)
	for lines.Scan() {
		var m codexMessage
		if json.Unmarshal(lines.Bytes(), &m) != nil {
			continue
		}
		switch {
		case m.Method != "" && m.ID != nil: // it asks a person for something. Nobody is there
			_ = s.send(map[string]any{"id": m.ID, "error": map[string]any{"code": -32601, "message": "not available"}})
		case m.Method != "":
			var of struct {
				Thread string `json:"threadId"`
			}
			_ = json.Unmarshal(m.Params, &of)
			s.mu.Lock()
			turn := s.turns[of.Thread]
			s.mu.Unlock()
			if turn != nil {
				select {
				case turn <- m:
				default: // nobody reads any more
				}
			}
		default:
			s.mu.Lock()
			wait := s.waits[string(m.ID)]
			delete(s.waits, string(m.ID))
			s.mu.Unlock()
			if wait != nil {
				wait <- m
			}
		}
	}
	_ = s.cmd.Process.Kill() // it ended, or it sent something unreadable
	_ = s.cmd.Wait()
	close(s.dead)
}

func (s *codexServer) send(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.in.Write(append(raw, '\n'))
	return err
}

func (s *codexServer) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	wait := make(chan codexMessage, 1)
	s.mu.Lock()
	s.next++
	id := s.next
	s.waits[strconv.Itoa(id)] = wait
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.waits, strconv.Itoa(id))
		s.mu.Unlock()
	}()
	if err := s.send(map[string]any{"id": id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	late := time.NewTimer(codexStart)
	defer late.Stop()
	select {
	case m := <-wait:
		if m.Error != nil {
			return nil, fmt.Errorf("llm: codex refused %s", method)
		}
		return m.Result, nil
	case <-s.dead:
		return nil, errors.New("llm: codex app-server ended")
	case <-late.C:
		return nil, fmt.Errorf("llm: codex did not answer %s", method)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// thread opens the conversation of a session, or a new one. The server reads the settings of the person, other than
// `codex exec` for KYUU, so the tool servers in them are switched off by name, and then counted.
func (s *codexServer) thread(ctx context.Context, id string) (string, error) {
	s.mu.Lock()
	known := s.loaded[id]
	s.mu.Unlock()
	if known {
		return id, nil
	}
	raw, err := s.call(ctx, "config/read", map[string]any{"includeLayers": false})
	if err != nil {
		return "", err
	}
	var read struct {
		Config struct {
			Servers map[string]json.RawMessage `json:"mcp_servers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &read); err != nil {
		return "", err
	}
	servers := make(map[string]any, len(read.Config.Servers))
	for name := range read.Config.Servers {
		servers[name] = map[string]any{"enabled": false}
	}
	params := map[string]any{"sandbox": "read-only", "approvalPolicy": "never", "config": map[string]any{"mcp_servers": servers}}
	method := "thread/start"
	if id != "" {
		method, params["threadId"], params["excludeTurns"] = "thread/resume", id, true
	}
	if raw, err = s.call(ctx, method, params); err != nil {
		return "", err
	}
	var started struct {
		Thread struct {
			ID string `json:"id"`
		} `json:"thread"`
	}
	if err := json.Unmarshal(raw, &started); err != nil || !cliSessionID.MatchString(started.Thread.ID) {
		return "", errCLIResponse
	}
	id = started.Thread.ID
	if raw, err = s.call(ctx, "mcpServerStatus/list", map[string]any{"threadId": id}); err != nil {
		return "", err
	}
	var status struct {
		Data []struct {
			Tools map[string]json.RawMessage `json:"tools"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &status); err != nil || status.Data == nil {
		return "", errCLIResponse
	}
	for _, x := range status.Data {
		if len(x.Tools) > 0 {
			return "", errors.New("llm: codex has tools of its own")
		}
	}
	s.mu.Lock()
	s.loaded[id] = true
	s.mu.Unlock()
	return id, nil
}

// completeOnServer asks the model in the conversation of req.Session.
func (c *cliClient) completeOnServer(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, cliTimeout)
	defer cancel()
	notReached := func(err error) (CompletionResponse, error) {
		if ctx.Err() != nil {
			return CompletionResponse{}, ctx.Err()
		}
		return CompletionResponse{}, fmt.Errorf("%w: %w", errCodexServer, err)
	}
	s, err := codexServerAt(ctx, c.path)
	if err != nil {
		return notReached(err)
	}
	id, err := s.thread(ctx, req.Session.ID)
	if err != nil {
		return notReached(err)
	}
	events := make(chan codexMessage, 4096)
	s.mu.Lock()
	s.turns[id] = events
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.turns, id)
		s.mu.Unlock()
	}()

	prompt, choice := c.prompt(req), c.choice(req)
	params := map[string]any{"threadId": id, "input": []any{map[string]any{"type": "text", "text": prompt, "text_elements": []any{}}}}
	if choice.Model != "" {
		params["model"] = choice.Model
	}
	if choice.Effort != "" {
		params["effort"] = choice.Effort
	}
	raw, err := s.call(ctx, "turn/start", params)
	if err != nil {
		return notReached(err)
	}
	var started struct {
		Turn struct {
			ID string `json:"id"`
		} `json:"turn"`
	}
	_ = json.Unmarshal(raw, &started)

	reply := cliReply{provider: c.provider, onText: req.OnText}
	for {
		select {
		case m := <-events:
			if of := turnOf(m); of != "" && started.Turn.ID != "" && of != started.Turn.ID {
				continue // left over from an answer that was stopped
			}
			if err := reply.readServer(m); err != nil {
				return CompletionResponse{}, err
			}
			if !reply.complete {
				continue
			}
			resp, err := reply.response(c.named(choice), prompt)
			if err == nil {
				req.Session.ID = id
			}
			return resp, err
		case <-s.dead:
			return CompletionResponse{}, errCLIResponse
		case <-ctx.Done():
			// The model would go on writing for nobody.
			stop, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			defer done()
			_, _ = s.call(stop, "turn/interrupt", map[string]any{"threadId": id, "turnId": started.Turn.ID})
			return CompletionResponse{}, ctx.Err()
		}
	}
}

func turnOf(m codexMessage) string {
	var p struct {
		ID   string `json:"turnId"`
		Turn struct {
			ID string `json:"id"`
		} `json:"turn"`
	}
	_ = json.Unmarshal(m.Params, &p)
	return firstText(p.ID, p.Turn.ID)
}

// readServer takes one event of a turn.
func (r *cliReply) readServer(m codexMessage) error {
	var p struct {
		Delta string `json:"delta"`
		Item  struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"item"`
		Usage struct {
			Last struct {
				Output int `json:"outputTokens"`
			} `json:"last"`
		} `json:"tokenUsage"`
		Turn struct {
			Status string `json:"status"`
		} `json:"turn"`
	}
	if err := json.Unmarshal(m.Params, &p); err != nil {
		return nil // an event of another kind
	}
	switch m.Method {
	case "item/started":
		if p.Item.Type == "agentMessage" {
			r.soFar.Reset() // the last message is the answer
		}
	case "item/agentMessage/delta":
		r.wrote(p.Delta)
	case "item/completed":
		if p.Item.Type == "agentMessage" {
			r.content = p.Item.Text
		}
	case "thread/tokenUsage/updated":
		r.usage.Output = p.Usage.Last.Output
	case "turn/completed":
		if p.Turn.Status != "completed" {
			return errCLIResponse
		}
		r.complete = true
	}
	return nil
}

// codexModels asks the server what the account of the person may use.
func codexModels(ctx context.Context, path string) ([]Model, error) {
	s, err := codexServerAt(ctx, path)
	if err != nil {
		return nil, err
	}
	raw, err := s.call(ctx, "model/list", map[string]any{"limit": 50})
	if err != nil {
		return nil, err
	}
	var list struct {
		Data []struct {
			Model   string `json:"model"`
			Name    string `json:"displayName"`
			Hidden  bool   `json:"hidden"`
			Default bool   `json:"isDefault"`
			Efforts []struct {
				Effort string `json:"reasoningEffort"`
			} `json:"supportedReasoningEfforts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	var out []Model
	for _, x := range list.Data {
		if x.Hidden || !cliSessionID.MatchString(x.Model) {
			continue
		}
		m := Model{ID: x.Model, Name: firstText(x.Name, x.Model)}
		for _, e := range x.Efforts {
			if slices.Contains(usualEfforts, e.Effort) { // the others start agents of Codex, or never stop
				m.Efforts = append(m.Efforts, e.Effort)
			}
		}
		if x.Default {
			out = slices.Insert(out, 0, m)
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

func firstText(texts ...string) string {
	for _, s := range texts {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
