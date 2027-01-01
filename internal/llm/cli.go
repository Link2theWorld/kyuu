package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// CLIExecutable is the shared allowlist for inference and MCP registration.
// A model, endpoint or value in kyuu.yaml can never supply an executable path.
func CLIExecutable(provider string) string {
	switch NormalizeProvider(provider) {
	case ProviderClaudeCode:
		return "claude"
	case ProviderCodex:
		return "codex"
	case ProviderAntigravity:
		return "agy"
	default:
		return ""
	}
}

const (
	bridgeName     = "kyuu"
	bridgeTokenEnv = "KYUU_BRIDGE_TOKEN"
	// toolCallTimeout leaves a person time to answer before a tool runs.
	toolCallTimeout = 12 * time.Minute
	cliTimeout      = 2 * time.Minute
)

type cliClient struct {
	provider string
	path     string
	model    string
}

// cliWaitDelay is how long KYUU waits for the output after the end of a CLI: what it started can hold that open for ever.
const cliWaitDelay = 2 * time.Second

func newCLIClient(provider, binary, model string) (*cliClient, error) {
	path, err := exec.LookPath(binary)
	if err != nil || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("llm: %s requires %s on PATH (use an absolute PATH entry)", provider, binary)
	}
	if strings.HasPrefix(model, "-") || strings.ContainsAny(model, "\r\n\x00") {
		return nil, errors.New("llm: invalid CLI model")
	}
	return &cliClient{provider: provider, path: path, model: model}, nil
}

func (c *cliClient) Provider() string { return c.provider }

func (c *cliClient) Model() string {
	if c.model == "" {
		return "default"
	}
	return c.model
}

// choice is what a request runs with: its own model, or else that of kyuu.yaml.
func (c *cliClient) choice(req CompletionRequest) Choice {
	out := req.Choice
	if out.Model == "" {
		out.Model = c.model
	}
	// Both end up in the arguments of a program.
	if strings.HasPrefix(out.Model, "-") || strings.ContainsAny(out.Model, "\r\n\x00") {
		out.Model = ""
	}
	if !slices.Contains(usualEfforts, out.Effort) {
		out.Effort = ""
	}
	return out
}

func (c *cliClient) named(choice Choice) string { return firstText(choice.Model, c.Model()) }

func (c *cliClient) prompt(req CompletionRequest) string {
	prompt := req.SystemPrompt
	if req.Tools == nil {
		prompt = "Answer only the supplied request. Do not use tools or read files.\n" + prompt
	}
	if req.MaxTokens > 0 {
		prompt += fmt.Sprintf("\nLimit the answer to %d tokens.", req.MaxTokens)
	}
	return prompt + "\n\n" + req.UserPrompt
}

// Build requests of one turn. Only the already-redacted prompt goes on stdin.
// Disable external tools, project instructions and session persistence where
// supported. The temporary working directory contains no KYUU files.
func (c *cliClient) request(req CompletionRequest, codexLimits []string) ([]string, []byte, error) {
	tools := req.Tools
	if tools != nil && !CanUseTools(c.provider) {
		return nil, nil, fmt.Errorf("llm: %s cannot use the tools of KYUU", c.provider)
	}
	prompt, choice := c.prompt(req), c.choice(req)
	input := []byte(prompt + "\n")
	var args []string
	switch c.provider {
	case ProviderClaudeCode:
		// dontAsk refuses whatever allowedTools does not name. Bash and the tools that write are not even there.
		builtin, allowed, turns, servers := "", []string(nil), 1, `{"mcpServers":{}}`
		if tools != nil {
			turns, servers = max(1, tools.Turns), tools.config
			if tools.Search {
				builtin, allowed = "WebSearch", []string{"WebSearch"}
			}
			for _, name := range tools.Names {
				allowed = append(allowed, "mcp__"+bridgeName+"__"+name)
			}
		}
		args = []string{"-p", "--output-format", "stream-json", "--verbose", "--tools", builtin,
			"--max-turns", strconv.Itoa(turns), "--permission-mode", "dontAsk", "--disable-slash-commands", "--restricted",
			"--strict-mcp-config", "--mcp-config", servers, "--settings", `{"disableAllHooks":true}`}
		if len(allowed) > 0 {
			args = append(args, "--allowedTools", strings.Join(allowed, ","))
		}
		if req.OnText != nil {
			args = append(args, "--include-partial-messages")
		}
		switch {
		case req.Session == nil:
			args = append(args, "--no-session-persistence")
		case req.Session.ID != "":
			args = append(args, "--resume", req.Session.ID)
		}
	case ProviderCodex:
		args = append([]string{"exec", "--skip-git-repo-check", "--sandbox", "read-only", "--ignore-user-config", "--json"}, codexLimits...)
		search := "disabled"
		if tools != nil {
			args = append(args, "-c", "mcp_servers."+bridgeName+".url="+strconv.Quote(tools.URL),
				"-c", "mcp_servers."+bridgeName+".bearer_token_env_var="+strconv.Quote(bridgeTokenEnv),
				"-c", "mcp_servers."+bridgeName+`.default_tools_approval_mode="approve"`,
				"-c", "mcp_servers."+bridgeName+".tool_timeout_sec="+strconv.Itoa(int(toolCallTimeout.Seconds())))
			if tools.Search {
				search = "live"
			}
		}
		args = append(args, "--web-search", search)
		if req.Session == nil {
			args = append(args, "--ephemeral")
		}
	case ProviderAntigravity:
		args = []string{"--input-format", "stream-json", "--output-format", "stream-json",
			"--disable-slash-commands", "--mode", "plan", "--sandbox", "--settings",
			`{"permissions":{"deny":["command(*)","read_file(*)","write_file(*)","read_url(*)","mcp(*)"]}}`}
		if req.Session != nil && req.Session.ID != "" {
			args = append(args, "--conversation", req.Session.ID)
		}
		// agy takes -p's value from argv. Its stream protocol accepts stdin instead.
		frame, err := json.Marshal(map[string]any{"event": "user", "message": map[string]string{"content": prompt}})
		if err != nil {
			return nil, nil, err
		}
		input = append(frame, '\n')
	default:
		return nil, nil, errors.New("llm: unknown CLI provider")
	}
	if choice.Model != "" {
		args = append(args, "--model", choice.Model)
	}
	if choice.Effort != "" && c.provider != ProviderCodex {
		args = append(args, "--effort", choice.Effort)
	}
	if c.provider == ProviderCodex {
		if choice.Effort != "" {
			args = append(args, "-c", "model_reasoning_effort="+strconv.Quote(choice.Effort))
		}
		if req.Session != nil && req.Session.ID != "" {
			args = append(args, "resume", req.Session.ID)
		}
		args = append(args, "-")
	}
	return args, input, nil
}

// Preserve local client sign-in locations, never KYUU_PASSPHRASE, deployment
// credentials, API keys or a parent agent's session identifiers.
// What the person wrote down for their own work with Claude Code is not meant for the runs of KYUU.
func cliEnvironment() []string {
	env := []string{"NO_COLOR=1", "CLAUDE_CODE_DISABLE_CLAUDE_MDS=1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1"}
	for _, name := range []string{
		"HOME", "PATH", "USER", "LOGNAME", "LANG", "LC_ALL", "SHELL", "TMPDIR", "TMP", "TEMP",
		"SystemRoot", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
		"CODEX_HOME", "CLAUDE_CONFIG_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// cliOutput hands on what a client prints line by line.
type cliOutput struct {
	line    func([]byte) error
	pending []byte
	size    int
}

func (o *cliOutput) Write(p []byte) (int, error) {
	if o.size += len(p); o.size > maxStreamBytes {
		return 0, errors.New("llm: CLI response too large")
	}
	o.pending = append(o.pending, p...)
	for {
		i := bytes.IndexByte(o.pending, '\n')
		if i < 0 {
			break
		}
		if err := o.take(o.pending[:i]); err != nil {
			return 0, err
		}
		o.pending = o.pending[i+1:]
	}
	if len(o.pending) > maxLLMResponseBytes {
		return 0, errors.New("llm: CLI response too large")
	}
	return len(p), nil
}

func (o *cliOutput) take(line []byte) error {
	if line = bytes.TrimSpace(line); len(line) == 0 {
		return nil
	}
	return o.line(line)
}

// cliDir is the empty folder that a client works in. Clients file their conversations by folder, so those have one of
// their own that stays.
func cliDir(session bool) (dir string, done func(), err error) {
	if session {
		if cache, err := os.UserCacheDir(); err == nil {
			dir = filepath.Join(cache, "kyuu", "chat")
			if err := os.MkdirAll(dir, 0o700); err == nil {
				return dir, func() {}, nil
			}
		}
	}
	dir, err = os.MkdirTemp("", "kyuu-inference-*")
	return dir, func() { _ = os.RemoveAll(dir) }, err
}

// writeConfig puts the address and the token of the bridge into a file: every user of the computer can read the
// arguments of a program.
func (t *ToolAccess) writeConfig() (file string, remove func(), err error) {
	dir, err := os.MkdirTemp("", "kyuu-bridge-*") // 0700
	if err != nil {
		return "", nil, err
	}
	remove = func() { _ = os.RemoveAll(dir) }
	raw, err := json.Marshal(map[string]any{"mcpServers": map[string]any{bridgeName: map[string]any{
		"type": "http", "url": t.URL, "headers": map[string]string{"Authorization": "Bearer " + t.Token},
	}}})
	if err == nil {
		file = filepath.Join(dir, "servers.json")
		err = os.WriteFile(file, raw, 0o600)
	}
	if err != nil {
		remove()
		return "", nil, err
	}
	return file, remove, nil
}

func (c *cliClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	var limits []string
	if c.provider == ProviderCodex {
		if req.Session != nil && req.Tools == nil {
			if resp, err := c.completeOnServer(ctx, req); !errors.Is(err, errCodexServer) {
				return resp, err
			}
		}
		var err error
		if limits, err = codexLimits(ctx, c.path); err != nil {
			return CompletionResponse{}, err
		}
	}
	limit, env := cliTimeout, cliEnvironment()
	if req.Tools != nil {
		access := *req.Tools // the caller's stays as it is
		file, remove, err := access.writeConfig()
		if err != nil {
			return CompletionResponse{}, err
		}
		defer remove()
		access.config, req.Tools = file, &access
		if access.Timeout > 0 {
			limit = access.Timeout
		}
		env = append(env, bridgeTokenEnv+"="+access.Token, fmt.Sprintf("MCP_TOOL_TIMEOUT=%d", toolCallTimeout.Milliseconds()))
	}
	args, input, err := c.request(req, limits)
	if err != nil {
		return CompletionResponse{}, err
	}
	dir, done, err := cliDir(req.Session != nil)
	if err != nil {
		return CompletionResponse{}, err
	}
	defer done()

	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	reply := cliReply{provider: c.provider, onText: req.OnText}
	output := cliOutput{line: reply.read}
	cmd := exec.CommandContext(ctx, c.path, args...)
	cmd.Dir, cmd.Env = dir, env
	cmd.Stdin, cmd.Stdout = bytes.NewReader(input), &output
	cmd.WaitDelay = cliWaitDelay
	// Don't echo errors, prompts or authentication links from the child.
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return CompletionResponse{}, ctx.Err()
		}
		return CompletionResponse{}, fmt.Errorf("llm: %s failed, check the local CLI version and sign-in", c.provider)
	}
	if err := output.take(output.pending); err != nil {
		return CompletionResponse{}, err
	}
	resp, err := reply.response(c.named(c.choice(req)), string(input))
	if err == nil && req.Session != nil && reply.session != "" {
		req.Session.ID = reply.session
	}
	return resp, err
}

type cliUsage struct {
	Output   int `json:"output_tokens"`
	Thinking int `json:"thinking_tokens"`
}

var errCLIResponse = errors.New("llm: missing or unsuccessful CLI response")

var cliSessionID = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,127}$`)

// cliReply collects the answer from the events that a client prints, one JSON object to a line.
type cliReply struct {
	provider string
	onText   func(string)
	soFar    strings.Builder
	content  string
	usage    cliUsage
	session  string
	complete bool
}

func (r *cliReply) read(line []byte) error {
	var event struct {
		Event        json.RawMessage `json:"event"` // a name from agy, an object from claude
		Type         string          `json:"type"`
		IsError      bool            `json:"is_error"`
		Usage        cliUsage        `json:"usage"`
		Result       json.RawMessage `json:"result"`
		Session      string          `json:"session_id"`
		Thread       string          `json:"thread_id"`
		Conversation string          `json:"conversation_id"`
		Item         struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"item"`
		StepUpdate struct {
			StepType string `json:"step_type"`
			Text     string `json:"text_delta"`
		} `json:"step_update"`
	}
	if err := json.Unmarshal(line, &event); err != nil || event.IsError || event.Type == "error" || event.Type == "turn.failed" {
		return errCLIResponse
	}
	for _, id := range []string{event.Session, event.Thread, event.Conversation} {
		if cliSessionID.MatchString(id) {
			r.session = id
		}
	}
	switch r.provider {
	case ProviderClaudeCode:
		switch event.Type {
		case "stream_event":
			var part struct {
				Delta struct {
					Text string `json:"text"`
				} `json:"delta"`
			}
			if json.Unmarshal(event.Event, &part) == nil {
				r.wrote(part.Delta.Text)
			}
		case "result":
			if json.Unmarshal(event.Result, &r.content) != nil {
				return errCLIResponse
			}
			r.usage, r.complete = event.Usage, true
		}
	case ProviderCodex:
		if event.Type == "item.completed" && event.Item.Type == "agent_message" {
			r.content = event.Item.Text
		}
		if event.Type == "turn.completed" {
			r.usage, r.complete = event.Usage, true
		}
	case ProviderAntigravity:
		var name string
		_ = json.Unmarshal(event.Event, &name)
		if name == "step_update" && event.StepUpdate.StepType == "agent_response" {
			r.wrote(event.StepUpdate.Text)
		}
		if name != "result" {
			return nil
		}
		var result struct {
			Status   string   `json:"status"`
			Response string   `json:"response"`
			Usage    cliUsage `json:"usage"`
		}
		if json.Unmarshal(event.Result, &result) != nil || result.Status != "SUCCESS" {
			return errCLIResponse
		}
		r.content, r.usage, r.complete = result.Response, result.Usage, true
	}
	return nil
}

func (r *cliReply) wrote(text string) {
	if r.onText == nil || text == "" {
		return
	}
	r.soFar.WriteString(text)
	r.onText(r.soFar.String())
}

func (r *cliReply) response(model, input string) (CompletionResponse, error) {
	content := strings.TrimSpace(r.content)
	if !r.complete || content == "" {
		return CompletionResponse{}, errCLIResponse
	}
	if r.usage.Output <= 0 {
		r.usage.Output = EstimateTokens(content)
	}
	return CompletionResponse{
		Content: content, Model: model,
		// Clients count their own instructions too, or leave out what they cached. This is what KYUU sent.
		PromptTokens:     EstimateTokens(input),
		CompletionTokens: r.usage.Output + max(0, r.usage.Thinking),
	}, nil
}
