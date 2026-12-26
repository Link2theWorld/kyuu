package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const (
	defaultHTTPTimeout   = 30 * time.Second
	maxLLMResponseBytes  = 1 << 20 // 1 MiB cap lightweight memory guardrail
	defaultOllamaBaseURL = "http://127.0.0.1:11434"
	defaultOpenAIBaseURL = "https://api.openai.com"
	defaultOllamaModel   = "llama3.2"
	defaultOpenAIModel   = "gpt-4o-mini"
	reasoningTokens      = 4000
)

// CompletionRequest describes a single deterministic temperature=0 structured JSON completion call.
type CompletionRequest struct {
	SystemPrompt string
	UserPrompt   string
	MaxTokens    int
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
		if model == "" {
			model = defaults.model
		}
		if model == "" {
			return nil, fmt.Errorf("llm: provider %q requires llm.model", provider)
		}
		return &OpenAIClient{
			provider: provider,
			endpoint: resolveOpenAIEndpoint(baseURL),
			model:    model,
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
	apiKey   string
	http     *http.Client
}

// NewOpenAIClient creates an OpenAI-compatible client directly.
func NewOpenAIClient(baseURL, model, apiKey string, httpClient *http.Client) *OpenAIClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultOpenAIBaseURL
	}
	if strings.TrimSpace(model) == "" {
		model = defaultOpenAIModel
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	return &OpenAIClient{
		provider: "openai",
		endpoint: resolveOpenAIEndpoint(baseURL),
		model:    model,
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
}

type openAIChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message openAIChatMessage `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

func (c *OpenAIClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 512
	}
	zero := 0.0
	payload := openAIChatRequest{
		Model: c.model,
		Messages: []openAIChatMessage{
			{Role: "system", Content: req.SystemPrompt},
			{Role: "user", Content: req.UserPrompt},
		},
		Temperature:    &zero,
		MaxTokens:      maxTok,
		ResponseFormat: openAIResponseFormat{Type: "json_object"},
	}
	out, err := c.post(ctx, req, payload)
	var status *StatusError
	if c.Provider() == ProviderOpenAI && errors.As(err, &status) && status.Code == http.StatusBadRequest {
		// Reasoning models take no temperature and count their thinking against the limit, which has another name.
		payload.Temperature, payload.MaxTokens, payload.MaxCompletionTokens = nil, 0, maxTok+reasoningTokens
		out, err = c.post(ctx, req, payload)
	}
	return out, err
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

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return CompletionResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CompletionResponse{}, &StatusError{Provider: "openai", Code: resp.StatusCode}
	}

	var parsed openAIChatResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("llm: decode openai response: %w", err)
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

// OllamaClient calls local or self-hosted Ollama /api/chat endpoints.
type OllamaClient struct {
	endpoint string
	model    string
	apiKey   string
	http     *http.Client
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
		Stream:  false,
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

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return CompletionResponse{}, err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes))
	if err != nil {
		return CompletionResponse{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CompletionResponse{}, fmt.Errorf("llm: ollama endpoint status %d", resp.StatusCode)
	}

	var parsed ollamaChatResponse
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("llm: decode ollama response: %w", err)
	}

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
