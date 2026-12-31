package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	defaultAnthropicModel   = "claude-opus-5-6" // until the list of models is there
	// Current Claude models think before they answer, and thinking counts toward max_tokens.
	// Short structured answers get this floor so thinking cannot use up the whole budget.
	anthropicMinMaxTokens = 4096
)

// anthropicFallbackModels accept server-side refusal fallbacks ("fallbacks": "default").
var anthropicFallbackModels = map[string]bool{
	"claude-fable-5-2":  true,
	"claude-fable-5-1":  true,
	"claude-opus-5-6":   true,
	"claude-opus-5-5":   true,
	"claude-opus-5":     true,
	"claude-sonnet-5-6": true,
	"claude-sonnet-5-5": true,
}

// AnthropicClient calls the Claude Messages API through the official Anthropic Go SDK.
type AnthropicClient struct {
	client anthropic.Client
	http   *http.Client
	model  string
	auto   bool // nobody chose the model
	from   string
}

// NewAnthropicClient creates a Claude client. An empty baseURL means https://api.anthropic.com.
// An empty apiKey falls back to the SDK's own credential lookup (ANTHROPIC_API_KEY, then an `ant auth login` profile).
func NewAnthropicClient(baseURL, model, apiKey string, httpClient *http.Client) *AnthropicClient {
	auto := strings.TrimSpace(model) == ""
	if auto {
		model = defaultAnthropicModel
	}
	httpClient = core.SameServer(httpClient, defaultHTTPTimeout)
	opts := []option.RequestOption{option.WithHTTPClient(httpClient)}
	if key := strings.TrimSpace(apiKey); key != "" {
		opts = append(opts, option.WithAPIKey(key))
	}
	// Always pass the base URL so llm.base_url alone decides where prompts go, not ANTHROPIC_BASE_URL.
	base := strings.TrimSpace(baseURL)
	if base == "" {
		base = defaultAnthropicBaseURL
	}
	opts = append(opts, option.WithBaseURL(base))
	return &AnthropicClient{client: anthropic.NewClient(opts...), http: httpClient, model: strings.TrimSpace(model), auto: auto, from: signIn(base, apiKey)}
}

func (c *AnthropicClient) Provider() string { return ProviderAnthropic }
func (c *AnthropicClient) Model() string    { return c.model }

func (c *AnthropicClient) listKey() string { return c.from }

// list has the models that Anthropic does not plan to retire. The newest come first.
func (c *AnthropicClient) list(ctx context.Context) ([]Model, error) {
	page, err := c.client.Models.List(ctx, anthropic.ModelListParams{Limit: anthropic.Int(100)})
	if err != nil {
		return nil, err
	}
	var out []Model
	for _, m := range page.Data {
		if lineOf(m.ID) != "" && (m.Lifecycle == "" || m.Lifecycle == anthropic.ModelInfoLifecycleActive) {
			out = append(out, Model{ID: m.ID, Name: firstText(m.DisplayName, m.ID)})
		}
	}
	return out, nil
}

func (c *AnthropicClient) modelFor(ctx context.Context, req CompletionRequest) string {
	if req.Choice.Model != "" || !c.auto {
		return firstText(req.Choice.Model, c.model)
	}
	return newestFor(ctx, c, c.model, req.Level)
}

// message sends the request. With onText it streams.
func (c *AnthropicClient) message(ctx context.Context, params anthropic.BetaMessageNewParams, onText func(string)) (*anthropic.BetaMessage, error) {
	if onText == nil {
		return c.client.Beta.Messages.New(ctx, params)
	}
	stream := c.client.Beta.Messages.NewStreaming(ctx, params, option.WithHTTPClient(streaming(c.http, true)))
	defer stream.Close()
	msg := &anthropic.BetaMessage{}
	var text strings.Builder
	for stream.Next() {
		event := stream.Current()
		if err := msg.Accumulate(event); err != nil {
			return nil, err
		}
		if part, ok := event.AsAny().(anthropic.BetaRawContentBlockDeltaEvent); ok && part.Delta.Text != "" {
			text.WriteString(part.Delta.Text)
			onText(text.String())
		}
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	if msg.StopReason == "" {
		return nil, errors.New("stream ended early")
	}
	return msg, nil
}

func (c *AnthropicClient) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	maxTok := req.MaxTokens
	if maxTok < anthropicMinMaxTokens {
		maxTok = anthropicMinMaxTokens
	}
	model := c.modelFor(ctx, req)
	params := anthropic.BetaMessageNewParams{
		Model:     model,
		MaxTokens: int64(maxTok),
		Messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(req.UserPrompt)),
		},
	}
	if strings.TrimSpace(req.SystemPrompt) != "" {
		params.System = []anthropic.BetaTextBlockParam{{Text: req.SystemPrompt}}
	}
	if anthropicFallbackModels[model] {
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}

	msg, err := c.message(ctx, params, req.OnText)
	if err != nil {
		var apiErr *anthropic.Error
		if errors.As(err, &apiErr) {
			return CompletionResponse{}, &StatusError{Provider: "anthropic", Code: apiErr.StatusCode}
		}
		return CompletionResponse{}, fmt.Errorf("llm: anthropic request: %w", err)
	}
	if msg.StopReason == anthropic.BetaStopReasonRefusal {
		return CompletionResponse{}, fmt.Errorf("llm: anthropic declined the request (category %q)", msg.StopDetails.Category)
	}

	var text strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	content := strings.TrimSpace(text.String())
	if content == "" {
		if msg.StopReason == anthropic.BetaStopReasonMaxTokens {
			return CompletionResponse{}, errors.New("llm: anthropic response reached max_tokens before any text")
		}
		return CompletionResponse{}, errors.New("llm: anthropic response contained no text")
	}

	promptTok := int(msg.Usage.InputTokens + msg.Usage.CacheCreationInputTokens + msg.Usage.CacheReadInputTokens)
	if promptTok <= 0 {
		promptTok = EstimateTokens(req.SystemPrompt) + EstimateTokens(req.UserPrompt)
	}
	compTok := int(msg.Usage.OutputTokens)
	if compTok <= 0 {
		compTok = EstimateTokens(content)
	}
	return CompletionResponse{
		Content:          content,
		PromptTokens:     promptTok,
		CompletionTokens: compTok,
		Model:            firstText(string(msg.Model), model),
	}, nil
}
