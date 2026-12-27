package llm

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	defaultHTTPTimeout   = 30 * time.Second
	maxLLMResponseBytes  = 1 << 20 // 1 MiB cap lightweight memory guardrail
	maxStreamBytes       = 8 << 20 // every few characters of a stream come in an object of their own
	streamTimeout        = 2 * time.Minute
	defaultOllamaBaseURL = "http://127.0.0.1:11434"
	defaultOpenAIBaseURL = "https://api.openai.com"
	defaultOllamaModel   = "llama3.2"
	defaultOpenAIModel   = "gpt-6-luna" // until the list of models is there
	reasoningTokens      = 4000
)

// CompletionRequest describes a single deterministic temperature=0 structured JSON completion call.
type CompletionRequest struct {
	SystemPrompt string
	UserPrompt   string
	MaxTokens    int
	// OnText gets the text so far while the model writes. A client that cannot stream does not call it.
	OnText func(string)
	// Session continues a conversation that a CLI client keeps. Other clients ignore it.
	Session *Session
	// Tools lets a CLI client work in steps with the tools of KYUU. See CanUseTools.
	Tools *ToolAccess
	// Level tells WithChoice what the request deserves. Choice is what the client uses then.
	Level  Level
	Choice Choice
}

// ToolAccess is what a CLI client may use in one run, besides thinking.
type ToolAccess struct {
	URL     string // of the bridge, on loopback
	Token   string
	Names   []string // tools of the bridge
	Search  bool     // it may search the web. Not together with source code: a search could carry some of it away
	Turns   int
	Timeout time.Duration

	config string // file with URL and Token
}

// CanUseTools reports whether a provider is a CLI client that takes a ToolAccess.
func CanUseTools(provider string) bool {
	switch NormalizeProvider(provider) {
	case ProviderClaudeCode, ProviderCodex:
		return true
	default:
		return false
	}
}

// Session is a conversation that a CLI client keeps under its own sign-in. An empty ID starts one.
type Session struct {
	ID       string
	data     string    // what Chat sent last
	redactor *Redactor // whose placeholders the session holds
}

// CompletionResponse returns raw model content and token usage metrics.
type CompletionResponse struct {
	Content          string
	PromptTokens     int
	CompletionTokens int
	Model            string
}

// Client abstracts the configured model API or local coding CLI.
type Client interface {
	Provider() string
	Model() string
	Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
}

// EstimateTokens provides a fast conservative token estimate (~4 UTF-8 bytes per token) for pre-call budget checks.
func EstimateTokens(text string) int {
	n := len(text)
	if n == 0 {
		return 0
	}
	return (n + 3) / 4
}

// NewClient constructs a Client for cfg.Provider (see SupportedProviders). "auto" detects the provider
// from the API key format. Returns (nil, nil) when cfg.NoLLM is true or provider is "none"/empty.
func NewClient(cfg core.LLMConfig, vault *security.Vault, httpClient *http.Client) (Client, error) {
	if !cfg.Enabled() {
		return nil, nil
	}
	if binary := CLIExecutable(cfg.Provider); binary != "" {
		if cfg.APIKeyVaultRef != "" || cfg.BaseURL != "" {
			return nil, errors.New("llm: CLI providers use the local client login, remove llm.api_key_vault_ref and llm.base_url")
		}
		return newCLIClient(NormalizeProvider(cfg.Provider), binary, strings.TrimSpace(cfg.Model))
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	var apiKey string
	if ref := strings.TrimSpace(cfg.APIKeyVaultRef); ref != "" {
		if vault == nil {
			return nil, fmt.Errorf("llm: vault required to resolve api_key_vault_ref %q", ref)
		}
		secret, err := vault.Get(ref)
		if err != nil {
			return nil, fmt.Errorf("llm: load api key %q from vault: %w", ref, err)
		}
		apiKey = strings.TrimSpace(secret)
	}
	return NewAPIClient(cfg, apiKey, httpClient)
}

// StatusError is an answer of a model API other than success.
type StatusError struct {
	Provider string
	Code     int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("llm: %s endpoint status %d", e.Provider, e.Code)
}

// NewAPIClient constructs a client for a model API with a key that is not in the vault yet.
func NewAPIClient(cfg core.LLMConfig, apiKey string, httpClient *http.Client) (Client, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	provider := NormalizeProvider(cfg.Provider)
	if provider == ProviderAuto {
		detected, err := DetectProvider(apiKey)
		if err != nil {
			return nil, err
		}
		provider = detected
	}
	switch provider {
	case ProviderOllama:
		baseURL := strings.TrimSpace(cfg.BaseURL)
		if baseURL == "" {
			baseURL = defaultOllamaBaseURL
		}
		model := strings.TrimSpace(cfg.Model)
		if model == "" {
			model = defaultOllamaModel
		}
		return &OllamaClient{
			endpoint: resolveOllamaEndpoint(baseURL),
			model:    model,
			apiKey:   apiKey,
			http:     httpClient,
		}, nil

	case ProviderAnthropic:
		return NewAnthropicClient(cfg.BaseURL, cfg.Model, apiKey, httpClient), nil

	case ProviderOpenAI, ProviderGemini, ProviderDeepSeek, ProviderOpenAICompatible, ProviderVLLM:
		defaults := openAICompatibleDefaults[provider]
		baseURL := strings.TrimSpace(cfg.BaseURL)
		if baseURL == "" {
			baseURL = defaults.baseURL
		}
		if baseURL == "" {
			return nil, fmt.Errorf("llm: provider %q requires llm.base_url", provider)
		}
		model := strings.TrimSpace(cfg.Model)
		auto := model == ""
		if auto {
			model = defaults.model
		}
		if model == "" {
			return nil, fmt.Errorf("llm: provider %q requires llm.model", provider)
		}
		return &OpenAIClient{
			provider: provider,
			endpoint: resolveOpenAIEndpoint(baseURL),
			model:    model,
			auto:     auto,
			apiKey:   apiKey,
			http:     httpClient,
		}, nil

	default:
		return nil, fmt.Errorf("llm: unsupported provider %q", cfg.Provider)
	}
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func resolveOllamaEndpoint(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(trimmed, "/api/chat") {
		return trimmed
	}
	return trimmed + "/api/chat"
}

func resolveOpenAIEndpoint(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(trimmed, "/chat/completions") {
		return trimmed
	}
	// A base URL that already names an API version (/v1, /v1beta) or Gemini's /openai root takes the path as is.
	if versionedAPIPath.MatchString(trimmed) || strings.HasSuffix(trimmed, "/openai") {
		return trimmed + "/chat/completions"
	}
	return trimmed + "/v1/chat/completions"
}

var versionedAPIPath = regexp.MustCompile(`/v[0-9]+(alpha[0-9]*|beta[0-9]*)?$`)

// OpenAIClient calls any OpenAI-compatible /v1/chat/completions HTTP endpoint.
type OpenAIClient struct {
	provider string
	endpoint string
	model    string
	auto     bool // nobody chose the model
	apiKey   string
	http     *http.Client
}

// NewOpenAIClient creates an OpenAI-compatible client directly.
func NewOpenAIClient(baseURL, model, apiKey string, httpClient *http.Client) *OpenAIClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultOpenAIBaseURL
	}
	auto := strings.TrimSpace(model) == ""
	if auto {
		model = defaultOpenAIModel
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &OpenAIClient{
		provider: "openai",
		endpoint: resolveOpenAIEndpoint(baseURL),
		model:    model,
		auto:     auto,
		apiKey:   strings.TrimSpace(apiKey),
		http:     httpClient,
	}
}

func (c *OpenAIClient) Provider() string {
	if c.provider == "" {
		return "openai"
	}
	return c.provider
}

func (c *OpenAIClient) Model() string { return c.model }

func (c *OpenAIClient) listKey() string { return signIn(c.endpoint, c.apiKey) }

// signIn is a key for a map that does not hold the API key itself.
func signIn(endpoint, apiKey string) string {
	return fmt.Sprintf("%s %x", endpoint, sha256.Sum256([]byte(apiKey)))
}

// chatModels match the models for text among all that a provider has, without those of a fixed date.
var chatModels = map[string]*regexp.Regexp{
	ProviderOpenAI:   regexp.MustCompile(`^gpt-[0-9.]+-(luna|terra|sol|astra)$`),
	ProviderDeepSeek: regexp.MustCompile(`^deepseek-(v[0-9.]+-)?(flash|pro)$`),
}

func (c *OpenAIClient) list(ctx context.Context) ([]Model, error) {
	known := chatModels[c.Provider()]
	if known == nil {
		return nil, nil
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.endpoint, "/chat/completions")+"/models", nil)
	if err != nil {
		return nil, err
	}
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{Provider: c.Provider(), Code: resp.StatusCode}
	}
	type entry struct {
		ID      string `json:"id"`
		Created int64  `json:"created"`
	}
	var all struct {
		Data []entry `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxLLMResponseBytes)).Decode(&all); err != nil {
		return nil, err
	}
	slices.SortStableFunc(all.Data, func(a, b entry) int {
		return cmp.Or(cmp.Compare(b.Created, a.Created), strings.Compare(b.ID, a.ID))
	})
	var out []Model
	for _, m := range all.Data {
		if known.MatchString(m.ID) {
			out = append(out, Model{ID: m.ID, Name: m.ID})
		}
	}
	return out, nil
}

func (c *OpenAIClient) modelFor(ctx context.Context, req CompletionRequest) string {
	if req.Choice.Model != "" || !c.auto {
		return firstText(req.Choice.Model, c.model)
	}
	return newestFor(ctx, c, c.model, req.Level)
}

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponseFormat struct {
	Type string `json:"type"`
}

type openAIChatRequest struct {
	Model               string               `json:"model"`
	Messages            []openAIChatMessage  `json:"messages"`
	Temperature         *float64             `json:"temperature,omitempty"`
	MaxTokens           int                  `json:"max_tokens,omitempty"`
	MaxCompletionTokens int                  `json:"max_completion_tokens,omitempty"`
	ResponseFormat      openAIResponseFormat `json:"response_format"`
	Stream              bool                 `json:"stream,omitempty"`
	StreamOptions       *openAIStreamOptions `json:"stream_options,omitempty"`
}

type openAIStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type openAIChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message openAIChatMessage `json:"message"`
		Delta   openAIChatMessage `json:"delta"` // of a stream
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error json.RawMessage `json:"error"` // can come after the first text of a stream
}

func (c *OpenAIClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 512
	}
	zero := 0.0
	payload := openAIChatRequest{
		Model: c.modelFor(ctx, req),
		Messages: []openAIChatMessage{
			{Role: "system", Content: req.SystemPrompt},
			{Role: "user", Content: req.UserPrompt},
		},
		Temperature:    &zero,
		MaxTokens:      maxTok,
		ResponseFormat: openAIResponseFormat{Type: "json_object"},
	}
	badRequest := func(err error) bool {
		var status *StatusError
		return errors.As(err, &status) && status.Code == http.StatusBadRequest
	}
	send := func(stream bool) (CompletionResponse, error) {
		p := payload
		if stream {
			p.Stream, p.StreamOptions = true, &openAIStreamOptions{IncludeUsage: true}
		}
		// Reasoning models take no temperature and count their thinking against the limit, which has another name.
		reasons := func() { p.Temperature, p.MaxTokens, p.MaxCompletionTokens = nil, 0, maxTok+reasoningTokens }
		known := c.Provider() == ProviderOpenAI && chatModels[ProviderOpenAI].MatchString(p.Model)
		if known {
			reasons()
		}
		out, err := c.post(ctx, req, p)
		if c.Provider() == ProviderOpenAI && !known && badRequest(err) {
			reasons()
			out, err = c.post(ctx, req, p)
		}
		return out, err
	}
	if req.OnText != nil {
		out, err := send(true)
		if !badRequest(err) {
			return out, err
		}
	}
	return send(false)
}

func (c *OpenAIClient) post(ctx context.Context, req CompletionRequest, payload openAIChatRequest) (CompletionResponse, error) {
	bodyBytes, err := marshalJSONNoEscape(payload)
	if err != nil {
		return CompletionResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := streaming(c.http, payload.Stream).Do(httpReq)
	if err != nil {
		return CompletionResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CompletionResponse{}, &StatusError{Provider: "openai", Code: resp.StatusCode}
	}

	var parsed openAIChatResponse
	if payload.Stream && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		if parsed, err = readOpenAIStream(resp.Body, req.OnText); err != nil {
			return CompletionResponse{}, err
		}
	} else {
		rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
		if err != nil {
			return CompletionResponse{}, err
		}
		if err := json.Unmarshal(rawResp, &parsed); err != nil {
			return CompletionResponse{}, fmt.Errorf("llm: decode openai response: %w", err)
		}
	}
	if len(parsed.Choices) == 0 {
		return CompletionResponse{}, errors.New("llm: openai response contained zero choices")
	}

	content := parsed.Choices[0].Message.Content
	promptTok := parsed.Usage.PromptTokens
	if promptTok <= 0 {
		promptTok = EstimateTokens(req.SystemPrompt) + EstimateTokens(req.UserPrompt)
	}
	compTok := parsed.Usage.CompletionTokens
	if compTok <= 0 {
		compTok = EstimateTokens(content)
	}
	return CompletionResponse{
		Content:          content,
		PromptTokens:     promptTok,
		CompletionTokens: compTok,
		Model:            firstText(parsed.Model, payload.Model),
	}, nil
}

// OllamaClient calls local or self-hosted Ollama /api/chat endpoints.
type OllamaClient struct {
	endpoint string
	model    string
	apiKey   string
	http     *http.Client
}

// streaming gives a model more time to write when somebody reads along.
func streaming(client *http.Client, on bool) *http.Client {
	if !on || client.Timeout == 0 || client.Timeout > streamTimeout {
		return client
	}
	longer := *client
	longer.Timeout = streamTimeout
	return &longer
}

// streamLines calls line for each line of a stream.
func streamLines(body io.Reader, line func([]byte) error) error {
	scan := bufio.NewScanner(io.LimitReader(body, maxStreamBytes))
	scan.Buffer(nil, maxLLMResponseBytes)
	for scan.Scan() {
		if text := bytes.TrimSpace(scan.Bytes()); len(text) > 0 {
			if err := line(text); err != nil {
				return err
			}
		}
	}
	return scan.Err()
}

// readOpenAIStream puts the parts of a stream together to one response.
func readOpenAIStream(body io.Reader, onText func(string)) (openAIChatResponse, error) {
	var out openAIChatResponse
	var text strings.Builder
	var done bool
	err := streamLines(body, func(line []byte) error {
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if data = bytes.TrimSpace(data); !ok {
			return nil
		}
		if done = done || string(data) == "[DONE]"; done {
			return nil
		}
		var part openAIChatResponse
		if err := json.Unmarshal(data, &part); err != nil {
			return fmt.Errorf("llm: decode openai stream: %w", err)
		}
		if len(part.Error) > 0 && string(part.Error) != "null" {
			return errors.New("llm: openai stream ended with an error")
		}
		if part.Model != "" {
			out.Model = part.Model
		}
		if part.Usage.PromptTokens > 0 {
			out.Usage.PromptTokens = part.Usage.PromptTokens
		}
		if part.Usage.CompletionTokens > 0 {
			out.Usage.CompletionTokens = part.Usage.CompletionTokens
		}
		if len(part.Choices) > 0 && part.Choices[0].Delta.Content != "" {
			text.WriteString(part.Choices[0].Delta.Content)
			onText(text.String())
		}
		return nil
	})
	if err == nil && !done {
		err = errors.New("llm: openai stream ended early")
	}
	if text.Len() > 0 {
		out.Choices = append(out.Choices, struct {
			Message openAIChatMessage `json:"message"`
			Delta   openAIChatMessage `json:"delta"`
		}{Message: openAIChatMessage{Content: text.String()}})
	}
	return out, err
}

// NewOllamaClient creates an Ollama /api/chat client directly.
func NewOllamaClient(baseURL, model string, httpClient *http.Client) *OllamaClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultOllamaBaseURL
	}
	if strings.TrimSpace(model) == "" {
		model = defaultOllamaModel
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &OllamaClient{
		endpoint: resolveOllamaEndpoint(baseURL),
		model:    model,
		http:     httpClient,
	}
}

func (c *OllamaClient) Provider() string { return "ollama" }
func (c *OllamaClient) Model() string    { return c.model }

type ollamaChatRequest struct {
	Model    string              `json:"model"`
	Messages []openAIChatMessage `json:"messages"`
	Stream   bool                `json:"stream"`
	Format   string              `json:"format"`
	Options  map[string]any      `json:"options,omitempty"`
}

type ollamaChatResponse struct {
	Model           string            `json:"model"`
	Message         openAIChatMessage `json:"message"`
	PromptEvalCount int               `json:"prompt_eval_count"`
	EvalCount       int               `json:"eval_count"`
	Done            bool              `json:"done"`
	Error           string            `json:"error"`
}

func (c *OllamaClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	opts := map[string]any{
		"temperature": 0.0,
	}
	if req.MaxTokens > 0 {
		opts["num_predict"] = req.MaxTokens
	}
	payload := ollamaChatRequest{
		Model: c.model,
		Messages: []openAIChatMessage{
			{Role: "system", Content: req.SystemPrompt},
			{Role: "user", Content: req.UserPrompt},
		},
		Stream:  req.OnText != nil,
		Format:  "json",
		Options: opts,
	}
	bodyBytes, err := marshalJSONNoEscape(payload)
	if err != nil {
		return CompletionResponse{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return CompletionResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := streaming(c.http, payload.Stream).Do(httpReq)
	if err != nil {
		return CompletionResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CompletionResponse{}, fmt.Errorf("llm: ollama endpoint status %d", resp.StatusCode)
	}

	// One object, or one for each part of a stream. The last one counts the tokens.
	var parsed ollamaChatResponse
	var text strings.Builder
	for parts := json.NewDecoder(io.LimitReader(resp.Body, maxStreamBytes)); ; {
		var part ollamaChatResponse
		if err := parts.Decode(&part); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return CompletionResponse{}, fmt.Errorf("llm: decode ollama response: %w", err)
		}
		if part.Error != "" {
			return CompletionResponse{}, errors.New("llm: ollama answered with an error")
		}
		text.WriteString(part.Message.Content)
		if parsed = part; req.OnText != nil && part.Message.Content != "" {
			req.OnText(text.String())
		}
	}
	if req.OnText != nil && !parsed.Done {
		return CompletionResponse{}, errors.New("llm: ollama stream ended early")
	}
	parsed.Message.Content = text.String()

	content := parsed.Message.Content
	promptTok := parsed.PromptEvalCount
	if promptTok <= 0 {
		promptTok = EstimateTokens(req.SystemPrompt) + EstimateTokens(req.UserPrompt)
	}
	compTok := parsed.EvalCount
	if compTok <= 0 {
		compTok = EstimateTokens(content)
	}
	model := parsed.Model
	if model == "" {
		model = c.model
	}

	return CompletionResponse{
		Content:          content,
		PromptTokens:     promptTok,
		CompletionTokens: compTok,
		Model:            model,
	}, nil
}
