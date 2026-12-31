package llm_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/llm"
)

type capturedAnthropicRequest struct {
	path, auth, beta string
	body             map[string]any
}

func newAnthropicTestServer(t *testing.T, status int, response string) (*httptest.Server, *capturedAnthropicRequest) {
	t.Helper()
	captured := &capturedAnthropicRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		captured.path = r.URL.Path
		captured.auth = r.Header.Get("Authorization")
		if k := r.Header.Get("X-Api-Key"); k != "" {
			captured.auth = "Bearer " + k
		}
		captured.beta = r.Header.Get("Anthropic-Beta")
		_ = json.Unmarshal(raw, &captured.body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	return srv, captured
}

const anthropicOKResponse = `{
  "id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
  "content": [
    {"type": "thinking", "thinking": "", "signature": "sig"},
    {"type": "text", "text": "{\"title\":\"ok\"}"}
  ],
  "stop_reason": "end_turn", "stop_sequence": null, "stop_details": null,
  "usage": {"input_tokens": 120, "output_tokens": 45, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 30}
}`

func TestAnthropicClientComplete(t *testing.T) {
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
	srv, got := newAnthropicTestServer(t, http.StatusOK, anthropicOKResponse)
	c := llm.NewAnthropicClient(srv.URL, "", "sk-ant-api03-test-key", nil)

	resp, err := c.Complete(context.Background(), llm.CompletionRequest{
		SystemPrompt: "Return strict JSON.",
		UserPrompt:   "Explain finding HOST_01.",
		MaxTokens:    220,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Content != `{"title":"ok"}` || resp.PromptTokens != 150 || resp.CompletionTokens != 45 || resp.Model != "claude-opus-5-5" {
		t.Errorf("unexpected response: %+v", resp)
	}

	if got.path != "/v1/messages" || got.auth != "Bearer sk-ant-api03-test-key" {
		t.Errorf("request path %q / credential %q", got.path, got.auth)
	}
	if !strings.Contains(got.beta, "server-side-fallback-2026-07-01") || got.body["fallbacks"] != "default" {
		t.Errorf("refusal fallbacks not requested for claude-opus-5-5: beta=%q fallbacks=%v", got.beta, got.body["fallbacks"])
	}
	if got.body["model"] != "claude-opus-5-6" {
		t.Errorf("model = %v, want the default without a list of models", got.body["model"])
	}
	if mt, _ := got.body["max_tokens"].(float64); mt < 4096 {
		t.Errorf("max_tokens = %v, want the 4096 floor that leaves room for thinking", got.body["max_tokens"])
	}
	if _, ok := got.body["temperature"]; ok {
		t.Error("temperature must not be sent to the Messages API")
	}
	sys, _ := json.Marshal(got.body["system"])
	if !strings.Contains(string(sys), "Return strict JSON.") {
		t.Errorf("system prompt missing: %s", sys)
	}
}

func TestAnthropicClientSkipsFallbacksForOtherModels(t *testing.T) {
	srv, got := newAnthropicTestServer(t, http.StatusOK, strings.Replace(anthropicOKResponse, "claude-opus-5-5", "claude-haiku-5-5", 1))
	c := llm.NewAnthropicClient(srv.URL, "claude-haiku-5-5", "sk-ant-api03-test-key", nil)
	if _, err := c.Complete(context.Background(), llm.CompletionRequest{UserPrompt: "hi"}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if strings.Contains(got.beta, "server-side-fallback") {
		t.Errorf("unexpected fallback beta for claude-haiku-5-5: %q", got.beta)
	}
	if _, ok := got.body["fallbacks"]; ok {
		t.Error("fallbacks sent for a model that does not accept them")
	}
}

func TestAnthropicClientRefusalAndErrors(t *testing.T) {
	refusal := `{"id":"msg_r","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],
	  "stop_reason":"refusal","stop_sequence":null,"stop_details":{"type":"refusal","category":"cyber","explanation":"x"},
	  "usage":{"input_tokens":10,"output_tokens":0}}`
	srv, _ := newAnthropicTestServer(t, http.StatusOK, refusal)
	_, err := llm.NewAnthropicClient(srv.URL, "", "sk-ant-api03-test-key", nil).Complete(context.Background(), llm.CompletionRequest{UserPrompt: "x"})
	if err == nil || !strings.Contains(err.Error(), "declined") || !strings.Contains(err.Error(), "cyber") {
		t.Errorf("refusal err = %v, want declined (cyber)", err)
	}

	srv401, _ := newAnthropicTestServer(t, http.StatusUnauthorized,
		`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key sk-ant-api03-test-key"}}`)
	_, err = llm.NewAnthropicClient(srv401.URL, "", "sk-ant-api03-test-key", nil).Complete(context.Background(), llm.CompletionRequest{UserPrompt: "x"})
	if err == nil || !strings.Contains(err.Error(), "status 401") {
		t.Errorf("401 err = %v, want status 401", err)
	}
	if err != nil && strings.Contains(err.Error(), "sk-ant-api03") {
		t.Errorf("error leaks the response body: %v", err)
	}
}
