package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

type cliClient struct {
	provider string
	path     string
	model    string
}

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

// Build single-turn requests. Only the already-redacted prompt goes on stdin.
// Disable external tools, project instructions and session persistence where
// supported. The temporary working directory contains no KYUU files.
func (c *cliClient) request(req CompletionRequest) ([]string, []byte, error) {
	prompt := "Answer only the supplied request. Do not use tools or read files.\n" + req.SystemPrompt
	if req.MaxTokens > 0 {
		prompt += fmt.Sprintf("\nLimit the answer to %d tokens.", req.MaxTokens)
	}
	prompt += "\n\n" + req.UserPrompt
	input := []byte(prompt + "\n")
	var args []string
	switch c.provider {
	case ProviderClaudeCode:
		args = []string{"-p", "--output-format", "json", "--tools", "", "--no-session-persistence",
			"--max-turns", "1", "--permission-mode", "dontAsk", "--disable-slash-commands",
			"--strict-mcp-config", "--mcp-config", `{"mcpServers":{}}`, "--settings", `{"disableAllHooks":true}`}
	case ProviderCodex:
		args = []string{"exec", "--skip-git-repo-check", "--ephemeral", "--sandbox", "read-only",
			"--ignore-user-config", "--json", "-c", "features.shell_tool=false", "-c", "features.unified_exec=false"}
	case ProviderAntigravity:
		args = []string{"--input-format", "stream-json", "--output-format", "stream-json",
			"--disable-slash-commands", "--mode", "plan", "--sandbox", "--settings",
			`{"permissions":{"deny":["command(*)","read_file(*)","write_file(*)","read_url(*)","mcp(*)"]}}`}
		// agy takes -p's value from argv. Its stream protocol accepts stdin instead.
		frame, err := json.Marshal(map[string]any{"event": "user", "message": map[string]string{"content": prompt}})
		if err != nil {
			return nil, nil, err
		}
		input = append(frame, '\n')
	default:
		return nil, nil, errors.New("llm: unknown CLI provider")
	}
	if c.model != "" {
		args = append(args, "--model", c.model)
	}
	if c.provider == ProviderCodex {
		args = append(args, "-")
	}
	return args, input, nil
}

// Preserve local client sign-in locations, never KYUU_PASSPHRASE, deployment
// credentials, API keys or a parent agent's session identifiers.
func cliEnvironment() []string {
	env := []string{"NO_COLOR=1"}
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

type cliOutput struct {
	buf bytes.Buffer
}

func (b *cliOutput) Write(p []byte) (int, error) {
	if len(p) > maxLLMResponseBytes-b.buf.Len() {
		return 0, errors.New("llm: CLI response too large")
	}
	return b.buf.Write(p)
}

func (c *cliClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	args, input, err := c.request(req)
	if err != nil {
		return CompletionResponse{}, err
	}
	dir, err := os.MkdirTemp("", "kyuu-inference-*")
	if err != nil {
		return CompletionResponse{}, err
	}
	defer os.RemoveAll(dir)

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var output cliOutput
	cmd := exec.CommandContext(ctx, c.path, args...)
	cmd.Dir, cmd.Env = dir, cliEnvironment()
	cmd.Stdin, cmd.Stdout = bytes.NewReader(input), &output
	cmd.WaitDelay = 2 * time.Second
	// Don't echo errors, prompts or authentication links from the child.
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return CompletionResponse{}, ctx.Err()
		}
		return CompletionResponse{}, fmt.Errorf("llm: %s failed, check the local CLI version and sign-in", c.provider)
	}
	return c.decode(output.buf.Bytes(), string(input))
}

type cliUsage struct {
	Input    int `json:"input_tokens"`
	Output   int `json:"output_tokens"`
	Thinking int `json:"thinking_tokens"`
}

var errCLIResponse = errors.New("llm: missing or unsuccessful CLI response")

func (c *cliClient) decode(raw []byte, input string) (CompletionResponse, error) {
	var content string
	var usage cliUsage
	var complete bool
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var event struct {
			Event   string          `json:"event"`
			Type    string          `json:"type"`
			IsError bool            `json:"is_error"`
			Usage   cliUsage        `json:"usage"`
			Result  json.RawMessage `json:"result"`
			Item    struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"item"`
		}
		if err := dec.Decode(&event); err == io.EOF {
			break
		} else if err != nil || event.IsError || event.Type == "error" || event.Type == "turn.failed" {
			return CompletionResponse{}, errCLIResponse
		}
		switch c.provider {
		case ProviderClaudeCode:
			if event.Type != "result" || json.Unmarshal(event.Result, &content) != nil {
				return CompletionResponse{}, errCLIResponse
			}
			usage, complete = event.Usage, true
		case ProviderCodex:
			if event.Type == "item.completed" && event.Item.Type == "agent_message" {
				content = event.Item.Text
			}
			if event.Type == "turn.completed" {
				usage, complete = event.Usage, true
			}
		case ProviderAntigravity:
			if event.Event != "result" {
				continue
			}
			var result struct {
				Status   string   `json:"status"`
				Response string   `json:"response"`
				Usage    cliUsage `json:"usage"`
			}
			if json.Unmarshal(event.Result, &result) != nil || result.Status != "SUCCESS" {
				return CompletionResponse{}, errCLIResponse
			}
			content, usage, complete = result.Response, result.Usage, true
		}
	}
	content = strings.TrimSpace(content)
	if !complete || content == "" {
		return CompletionResponse{}, errCLIResponse
	}
	// Clients count their own instructions too, or leave out what they cached. This is what KYUU sent.
	usage.Input = EstimateTokens(input)
	if usage.Output <= 0 {
		usage.Output = EstimateTokens(content)
	}
	return CompletionResponse{
		Content: content, Model: c.Model(), PromptTokens: usage.Input,
		CompletionTokens: usage.Output + max(0, usage.Thinking),
	}, nil
}
