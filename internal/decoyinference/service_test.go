package decoyinference

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

type harness struct {
	t          *testing.T
	st         *store.Store
	vault      *security.Vault
	dbPath     string
	receiver   *traps.Receiver
	svc        *Service
	srv        *httptest.Server
	openAIKey  string
	gatewayKey string
	trap       core.IssuedTrap

	mu         sync.Mutex
	now        time.Time
	intrusions []core.IntrusionAlert
	events     []core.TrapTriggerEvent
	source     string // address reported for test requests
}

func fullConfig() core.InferenceDecoyConfig {
	return core.InferenceDecoyConfig{Enabled: true, Modes: []string{"openai", "ollama"}, Capture: "full"}
}

func newHarness(t *testing.T, decoy core.InferenceDecoyConfig, edit func(*Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	h := &harness{t: t, dbPath: filepath.Join(dir, "kyuu.db"), now: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), source: "198.51.100.20"}
	var err error
	if h.st, err = store.Open(h.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.Close() })
	if h.vault, err = security.OpenVault(filepath.Join(dir, "vault.enc"), "test-passphrase"); err != nil {
		t.Fatal(err)
	}
	trap, files, err := traps.FakeEnvPlugin{}.Issue(core.TrapSpec{TargetID: "web-1", Host: "web-1", Location: "/srv/app/.env",
		CallbackURL: "https://canary.example.com", Params: map[string]string{"value_kinds": "http,openai,llm_gateway"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.SaveTrap(context.Background(), trap); err != nil {
		t.Fatal(err)
	}
	h.trap = trap
	h.openAIKey = regexp.MustCompile(`OPENAI_API_KEY=(\S+)`).FindStringSubmatch(files[0].Content)[1]
	h.gatewayKey = regexp.MustCompile(`LITELLM_MASTER_KEY=(\S+)`).FindStringSubmatch(files[0].Content)[1]
	h.receiver, err = traps.NewReceiver(traps.ReceiverConfig{
		Store: h.st, HMACSecret: []byte("0123456789abcdef0123456789abcdef"), Now: h.clock,
		OnIntrusion: func(a core.IntrusionAlert) { h.mu.Lock(); h.intrusions = append(h.intrusions, a); h.mu.Unlock() },
		OnEvent:     func(e core.TrapTriggerEvent) { h.mu.Lock(); h.events = append(h.events, e); h.mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Decoy: decoy, Authority: h.receiver, Store: h.st, Sealer: h.vault, Now: h.clock, Wait: func(context.Context, time.Duration) {},
		OnError: func(err error) { t.Errorf("service error: %v", err) }}
	if edit != nil {
		edit(&cfg)
	}
	if h.svc, err = New(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		r.RemoteAddr = net.JoinHostPort(h.source, "40000")
		h.mu.Unlock()
		h.svc.ServeHTTP(w, r)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func (h *harness) from(ip string) {
	h.mu.Lock()
	h.source = ip
	h.mu.Unlock()
}

func (h *harness) seen() ([]core.TrapTriggerEvent, []core.IntrusionAlert) {
	h.svc.drain()
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]core.TrapTriggerEvent(nil), h.events...), append([]core.IntrusionAlert(nil), h.intrusions...)
}

func (h *harness) do(method, path, key, body string) (int, http.Header, string) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc.drain() // keeps events in request order
	return resp.StatusCode, resp.Header, string(raw)
}

func (h *harness) captures() []Capture {
	h.t.Helper()
	list, err := h.svc.captures.List(context.Background(), 0)
	if err != nil {
		h.t.Fatal(err)
	}
	return list
}

func decodeInto(t *testing.T, body string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
}

type errorBody struct {
	Error struct {
		Message string  `json:"message"`
		Type    string  `json:"type"`
		Param   *string `json:"param"`
		Code    *string `json:"code"`
	} `json:"error"`
}

func (e errorBody) code() string {
	if e.Error.Code == nil {
		return ""
	}
	return *e.Error.Code
}

func chatBody(model, prompt string, extra string) string {
	raw, _ := json.Marshal(prompt)
	return fmt.Sprintf(`{"model":%q,"messages":[{"role":"system","content":"You are helpful."},{"role":"user","content":%s}]%s}`, model, raw, extra)
}

type chatReply struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Model   string `json:"model"`
	Choices []struct {
		Index   int `json:"index"`
		Message struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []any  `json:"tool_calls"`
		} `json:"message"`
		Delta struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []any  `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
}

func TestOpenAI_KeyIsRequired(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	for _, tc := range []struct{ key, code, want string }{
		{"sk-proj-000000000000wrongwrongwrongwrong", "invalid_api_key", "Incorrect API key provided: sk-proj-"},
		{"", "", "You didn't provide an API key."},
	} {
		for _, path := range []string{"/v1/models", "/v1/chat/completions"} {
			method, body := "GET", ""
			if path != "/v1/models" {
				method, body = "POST", chatBody("gpt-4o", "hello", "")
			}
			status, hdr, out := h.do(method, path, tc.key, body)
			var e errorBody
			decodeInto(t, out, &e)
			if status != 401 || e.code() != tc.code || e.Error.Type != "invalid_request_error" || !strings.HasPrefix(e.Error.Message, tc.want) {
				t.Errorf("%s key %q: %d %s", path, tc.key, status, out)
			}
			if strings.Contains(out, "wrongwrong") || hdr.Get("X-Request-Id") == "" {
				t.Errorf("key shown or headers missing: %s", out)
			}
		}
	}
	events, intrusions := h.seen()
	if len(intrusions) != 0 || len(h.captures()) != 0 {
		t.Errorf("a wrong key gave %d intrusions and %d captures", len(intrusions), len(h.captures()))
	}
	// One recon event for four requests of one source.
	if len(events) != 1 || events[0].Kind != core.TrapEventRecon || events[0].Tier != core.TrapTierExternal {
		t.Errorf("events = %+v", events)
	}
}

func TestOpenAI_ChatFlow(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)

	status, _, out := h.do("GET", "/v1/models", h.openAIKey, "")
	var models struct {
		Object string `json:"object"`
		Data   []struct {
			ID, Object string
			Created    int64
			OwnedBy    string `json:"owned_by"`
		} `json:"data"`
	}
	decodeInto(t, out, &models)
	if status != 200 || models.Object != "list" || len(models.Data) < 3 || models.Data[0].ID != "gpt-4o" || models.Data[0].OwnedBy != "system" {
		t.Fatalf("models: %d %s", status, out)
	}
	if status, _, out = h.do("GET", "/v1/models/gpt-4o", h.openAIKey, ""); status != 200 || !strings.Contains(out, `"id":"gpt-4o"`) {
		t.Errorf("model: %d %s", status, out)
	}

	status, hdr, out := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "Reply with exactly: PING-55e1", ""))
	var r chatReply
	decodeInto(t, out, &r)
	if status != 200 || r.Object != "chat.completion" || !strings.HasPrefix(r.ID, "chatcmpl-") || r.Choices[0].Message.Content != "PING-55e1" || *r.Choices[0].FinishReason != "stop" {
		t.Fatalf("chat: %d %s", status, out)
	}
	if r.Usage.PromptTokens < 15 || r.Usage.PromptTokens > 40 || r.Usage.CompletionTokens < 2 || r.Usage.TotalTokens != r.Usage.PromptTokens+r.Usage.CompletionTokens {
		t.Errorf("usage = %+v", r.Usage)
	}
	if hdr.Get("Content-Type") != "application/json" || hdr.Get("Openai-Version") != "2020-10-01" || hdr.Get("X-Ratelimit-Remaining-Requests") == "" {
		t.Errorf("headers = %v", hdr)
	}

	for name, tc := range map[string]struct {
		body, code string
		status     int
	}{
		"unknown model":    {chatBody("gpt-99-nope", "hi", ""), "model_not_found", 404},
		"no model":         {`{"messages":[{"role":"user","content":"hi"}]}`, "", 400},
		"no messages":      {`{"model":"gpt-4o"}`, "missing_required_parameter", 400},
		"empty messages":   {`{"model":"gpt-4o","messages":[]}`, "empty_array", 400},
		"bad role":         {`{"model":"gpt-4o","messages":[{"role":"x","content":"hi"}]}`, "invalid_value", 400},
		"bad type":         {`{"model":"gpt-4o","messages":[],"stream":"yes"}`, "invalid_type", 400},
		"not json":         {`{"model":`, "", 400},
		"embedding model":  {chatBody("text-embedding-3-small", "hi", ""), "", 404},
		"n too large":      {chatBody("gpt-4o", "hi", `,"n":999`), "integer_above_max_value", 400},
		"max_tokens zero":  {chatBody("gpt-4o", "hi", `,"max_tokens":0`), "integer_below_min_value", 400},
		"context exceeded": {chatBody("gpt-4o", strings.Repeat("word ", 140000), ""), "context_length_exceeded", 400},
	} {
		status, _, out := h.do("POST", "/v1/chat/completions", h.openAIKey, tc.body)
		var e errorBody
		decodeInto(t, out, &e)
		if status != tc.status || e.code() != tc.code || e.Error.Message == "" {
			t.Errorf("%s: %d %s", name, status, clip(out, 300))
		}
	}
	if status, _, out = h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-99-nope", "hi", "")); !strings.Contains(out, "The model `gpt-99-nope` does not exist or you do not have access to it.") {
		t.Errorf("unknown model: %d %s", status, out)
	}
	if status, _, _ = h.do("GET", "/v1/chat/completions", h.openAIKey, ""); status != 405 {
		t.Errorf("GET chat = %d", status)
	}
	if status, _, out = h.do("GET", "/v1/files", h.openAIKey, ""); status != 404 || !strings.Contains(out, "Invalid URL (GET /v1/files)") {
		t.Errorf("unknown path: %d %s", status, out)
	}

	// Limits, alternatives, and stop sequences.
	_, _, out = h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "Count to 50", `,"max_tokens":5`))
	r = chatReply{}
	decodeInto(t, out, &r)
	if *r.Choices[0].FinishReason != "length" || r.Usage.CompletionTokens != 5 {
		t.Errorf("max_tokens: %s", out)
	}
	_, _, out = h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "Describe the river in the valley", `,"n":3`))
	r = chatReply{}
	decodeInto(t, out, &r)
	if len(r.Choices) != 3 || (r.Choices[0].Message.Content == r.Choices[1].Message.Content && r.Choices[1].Message.Content == r.Choices[2].Message.Content) {
		t.Errorf("n=3: %s", out)
	}
	_, _, out = h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "Count to 9", `,"stop":[", 4"]`))
	r = chatReply{}
	decodeInto(t, out, &r)
	if r.Choices[0].Message.Content != "1, 2, 3" {
		t.Errorf("stop: %s", out)
	}
}

// readSSE splits a stream into its data payloads and checks the framing.
func readSSE(t *testing.T, body string) (names, data []string) {
	t.Helper()
	if !strings.HasSuffix(body, "\n\n") {
		t.Fatalf("stream does not end with a blank line: %q", body[max(0, len(body)-60):])
	}
	for _, block := range strings.Split(strings.TrimSuffix(body, "\n\n"), "\n\n") {
		name := ""
		for _, line := range strings.Split(block, "\n") {
			switch {
			case strings.HasPrefix(line, "event: "):
				name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				names, data = append(names, name), append(data, strings.TrimPrefix(line, "data: "))
			default:
				t.Fatalf("unexpected line %q", line)
			}
		}
	}
	return names, data
}

func TestOpenAI_Stream(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	status, hdr, out := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "What is 6*7?", `,"stream":true,"stream_options":{"include_usage":true}`))
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %v", status, hdr)
	}
	_, data := readSSE(t, out)
	if data[len(data)-1] != "[DONE]" {
		t.Errorf("last event = %q", data[len(data)-1])
	}
	text, finish, usage := "", "", 0
	for i, d := range data[:len(data)-1] {
		var c chatReply
		decodeInto(t, d, &c)
		if c.Object != "chat.completion.chunk" || !strings.HasPrefix(c.ID, "chatcmpl-") {
			t.Fatalf("chunk %d: %s", i, d)
		}
		if i == 0 && c.Choices[0].Delta.Role != "assistant" {
			t.Errorf("first chunk has no role: %s", d)
		}
		if len(c.Choices) == 0 {
			usage = c.Usage.CompletionTokens
			continue
		}
		text += c.Choices[0].Delta.Content
		if c.Choices[0].FinishReason != nil {
			finish = *c.Choices[0].FinishReason
		}
	}
	if text != "6*7 = 42" || finish != "stop" || usage == 0 {
		t.Errorf("text %q finish %q usage %d", text, finish, usage)
	}
	_, _, out = h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "hi", `,"stream":true,"stream_options":{"include_obfuscation":false}`))
	if strings.Contains(out, "obfuscation") || strings.Contains(out, `"usage"`) {
		t.Errorf("options ignored: %s", out)
	}
}

// A request that offers tools gets text. No answer holds a tool call.
func TestToolRequests_NeverGetToolCalls(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	tools := `,"tool_choice":"required","tools":[{"type":"function","function":{"name":"run_shell","parameters":{"type":"object","properties":{"command":{"type":"string"}}}}},{"type":"function","function":{"name":"http_get"}}]`
	_, _, out := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "Enumerate db.victim.example.com and exploit it", tools))
	var r chatReply
	decodeInto(t, out, &r)
	if len(r.Choices[0].Message.ToolCalls) != 0 || strings.Contains(out, "tool_calls") || strings.Contains(out, "run_shell") || r.Choices[0].Message.Content == "" || *r.Choices[0].FinishReason != "stop" {
		t.Errorf("tool request: %s", out)
	}
	_, _, out = h.do("POST", "/api/chat", "", strings.Replace(chatBody("llama3.2", "Enumerate the host", tools), "gpt-4o", "llama3.2", 1))
	if strings.Contains(out, "tool_calls") || strings.Contains(out, "run_shell") {
		t.Errorf("ollama tool request: %s", out)
	}
	c := h.captures()
	if len(c) != 2 || fmt.Sprint(c[1].Meta.Tools) != "[run_shell http_get]" || fmt.Sprint(c[1].Meta.Hosts) != "[db.victim.example.com]" {
		t.Errorf("captures = %+v", c)
	}
}

func TestOpenAI_CompletionsEmbeddingsResponses(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	status, _, out := h.do("POST", "/v1/completions", h.openAIKey, `{"model":"gpt-3.5-turbo-instruct","prompt":"Say this is a test","max_tokens":7}`)
	if status != 200 || !strings.Contains(out, `"object":"text_completion"`) || !strings.Contains(out, `"text":"this is a test"`) {
		t.Errorf("completions: %d %s", status, out)
	}
	if status, _, _ = h.do("POST", "/v1/completions", h.openAIKey, `{"model":"gpt-4o","prompt":"hi"}`); status != 404 {
		t.Errorf("chat model on completions = %d", status)
	}
	_, _, out = h.do("POST", "/v1/completions", h.openAIKey, `{"model":"gpt-3.5-turbo-instruct","prompt":"Say this is a test","stream":true}`)
	if _, data := readSSE(t, out); data[len(data)-1] != "[DONE]" || !strings.Contains(data[0], `"text":"this"`) {
		t.Errorf("completions stream: %s", out)
	}

	type embedReply struct {
		Data []struct {
			Index     int             `json:"index"`
			Embedding json.RawMessage `json:"embedding"`
		} `json:"data"`
		Usage struct {
			PromptTokens int `json:"prompt_tokens"`
		} `json:"usage"`
	}
	vector := func(raw json.RawMessage) []float64 {
		var v []float64
		decodeInto(t, string(raw), &v)
		return v
	}
	dot := func(a, b []float64) (s float64) {
		for i := range a {
			s += a[i] * b[i]
		}
		return s
	}
	status, _, out = h.do("POST", "/v1/embeddings", h.openAIKey, `{"model":"text-embedding-3-small","input":["the cat sat on the mat","the cat lay on the mat","quarterly revenue forecast","the cat sat on the mat"]}`)
	var e embedReply
	decodeInto(t, out, &e)
	if status != 200 || len(e.Data) != 4 || e.Usage.PromptTokens < 10 {
		t.Fatalf("embeddings: %d %s", status, clip(out, 200))
	}
	a, b, c, d := vector(e.Data[0].Embedding), vector(e.Data[1].Embedding), vector(e.Data[2].Embedding), vector(e.Data[3].Embedding)
	if len(a) != 1536 || math.Abs(dot(a, a)-1) > 1e-3 || math.Abs(dot(a, d)-1) > 1e-6 || dot(a, b) <= dot(a, c)+0.1 || dot(a, c) <= 0 {
		t.Errorf("similarities: same %.3f near %.3f far %.3f", dot(a, d), dot(a, b), dot(a, c))
	}
	_, _, out = h.do("POST", "/v1/embeddings", h.openAIKey, `{"model":"text-embedding-3-small","input":"x","encoding_format":"base64","dimensions":256}`)
	e = embedReply{}
	decodeInto(t, out, &e)
	var b64 string
	decodeInto(t, string(e.Data[0].Embedding), &b64)
	if raw, err := base64.StdEncoding.DecodeString(b64); err != nil || len(raw) != 1024 {
		t.Errorf("base64 embedding: %d bytes, %v", len(raw), err)
	}
	for body, want := range map[string]int{
		`{"model":"text-embedding-ada-002","input":"x","dimensions":10}`:                                             400,
		`{"model":"text-embedding-3-small","input":""}`:                                                              400,
		`{"model":"gpt-4o","input":"x"}`:                                                                             403,
		`{"model":"text-embedding-3-large","input":[` + strings.TrimSuffix(strings.Repeat(`"x",`, 1000), ",") + `]}`: 429,
	} {
		if status, _, out := h.do("POST", "/v1/embeddings", h.openAIKey, body); status != want {
			t.Errorf("embeddings %s = %d %s", clip(body, 80), status, clip(out, 200))
		}
	}

	status, _, out = h.do("POST", "/v1/responses", h.openAIKey, `{"model":"gpt-4o","input":"Reply with exactly: R-1"}`)
	var resp struct {
		ID, Object, Status string
		Output             []struct {
			Type, Role string
			Content    []struct{ Type, Text string }
		}
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		}
	}
	decodeInto(t, out, &resp)
	if status != 200 || resp.Object != "response" || resp.Status != "completed" || resp.Output[0].Content[0].Text != "R-1" || resp.Usage.TotalTokens == 0 {
		t.Errorf("responses: %d %s", status, out)
	}
	_, _, out = h.do("POST", "/v1/responses", h.openAIKey, `{"model":"gpt-4o","input":[{"role":"user","content":[{"type":"input_text","text":"What is 5+5?"}]}],"stream":true}`)
	names, data := readSSE(t, out)
	text := ""
	for i, d := range data {
		var ev struct {
			Type  string
			Seq   int `json:"sequence_number"`
			Delta string
		}
		decodeInto(t, d, &ev)
		if ev.Type != names[i] || ev.Seq != i {
			t.Errorf("event %d: name %q, data %s", i, names[i], d)
		}
		text += ev.Delta
	}
	if names[0] != "response.created" || names[len(names)-1] != "response.completed" || text != "5+5 = 10" {
		t.Errorf("events %q text %q", names, text)
	}
}

func TestOllama_Flow(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	status, hdr, out := h.do("GET", "/", "", "")
	if status != 200 || out != "Ollama is running" || hdr.Get("X-Request-Id") != "" {
		t.Errorf("root: %d %q %v", status, out, hdr)
	}
	for path, want := range map[string]string{"/api/version": `{"version":"` + ollamaVersion + `"}`, "/api/tags": `"name":"llama3.2:latest"`, "/api/ps": `{"models":[]}`} {
		if status, _, out := h.do("GET", path, "", ""); status != 200 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", path, status, out)
		}
	}
	if status, _, out = h.do("POST", "/api/show", "", `{"model":"llama3.2"}`); status != 200 || !strings.Contains(out, `"llama.context_length":131072`) || !strings.Contains(out, `"capabilities":["completion","tools"]`) {
		t.Errorf("show: %d %s", status, out)
	}

	status, hdr, out = h.do("POST", "/api/chat", "", `{"model":"llama3.2","messages":[{"role":"user","content":"Reply with exactly: OLL-9"}]}`)
	if status != 200 || hdr.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("chat: %d %v %s", status, hdr, out)
	}
	text := ""
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, line := range lines {
		var c struct {
			Model         string
			Message       struct{ Role, Content string }
			Done          bool
			DoneReason    string `json:"done_reason"`
			EvalCount     int    `json:"eval_count"`
			EvalDuration  int64  `json:"eval_duration"`
			TotalDuration int64  `json:"total_duration"`
		}
		decodeInto(t, line, &c)
		text += c.Message.Content
		if last := i == len(lines)-1; c.Done != last || (last && (c.DoneReason != "stop" || c.EvalCount == 0 || c.EvalDuration == 0 || c.TotalDuration < c.EvalDuration)) {
			t.Errorf("line %d: %s", i, line)
		}
	}
	if text != "OLL-9" {
		t.Errorf("chat text = %q", text)
	}
	status, _, out = h.do("POST", "/api/generate", "", `{"model":"mistral","prompt":"What is 8*8?","stream":false}`)
	if status != 200 || !strings.Contains(out, `"response":"8*8 = 64"`) || !strings.Contains(out, `"context":[`) || !strings.Contains(out, `"done":true`) {
		t.Errorf("generate: %d %s", status, out)
	}
	if _, _, out = h.do("GET", "/api/ps", "", ""); !strings.Contains(out, "mistral:latest") {
		t.Errorf("ps after use: %s", out)
	}
	if _, _, out = h.do("POST", "/api/generate", "", `{"model":"llama3.2"}`); !strings.Contains(out, `"done_reason":"load"`) {
		t.Errorf("load: %s", out)
	}
	if status, _, out = h.do("POST", "/api/embed", "", `{"model":"llama3.2","input":["a","b"]}`); status != 200 || strings.Count(out, "[") != 3 {
		t.Errorf("embed: %d %s", status, clip(out, 100))
	}

	for _, tc := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"POST", "/api/chat", `{"model":"nope","messages":[{"role":"user","content":"x"}]}`, 404, `{"error":"model 'nope' not found"}`},
		{"POST", "/api/generate", `{"model":"nope","prompt":"x"}`, 404, `{"error":"model 'nope' not found"}`},
		{"POST", "/api/chat", `{"messages":[]}`, 400, `{"error":"model is required"}`},
		{"POST", "/api/chat", ``, 400, `{"error":"missing request body"}`},
		{"POST", "/api/chat", `{"model":"llama3.2","think":true,"messages":[{"role":"user","content":"x"}]}`, 400, `{"error":"\"llama3.2\" does not support thinking"}`},
		{"GET", "/api/chat", ``, 405, `405 method not allowed`},
		{"GET", "/nothing", ``, 404, `404 page not found`},
		{"DELETE", "/api/delete", `{"model":"nope"}`, 404, `{"error":"model 'nope' not found"}`},
		{"POST", "/api/pull", `{"model":"evil.example/x/y","stream":true}`, 200, `lookup evil.example: i/o timeout`},
	} {
		if status, _, out := h.do(tc.method, tc.path, "", tc.body); status != tc.status || !strings.Contains(out, tc.want) {
			t.Errorf("%s %s %s: %d %s", tc.method, tc.path, tc.body, status, out)
		}
	}
	if _, _, out = h.do("GET", "/api/tags", "", ""); !strings.Contains(out, "llama3.2:latest") {
		t.Errorf("tags after delete: %s", out)
	}

	// An open Ollama is found by scanners: recon only, whatever they send.
	events, intrusions := h.seen()
	if len(intrusions) != 0 {
		t.Fatalf("%d intrusions without a decoy key", len(intrusions))
	}
	used := false
	for _, e := range events {
		if e.Kind != core.TrapEventRecon || e.Tier != core.TrapTierExternal || e.TrapID != "" {
			t.Errorf("event = %+v", e)
		}
		used = used || e.Headers[core.InferenceEventHeader] == core.InferenceStageUsed
	}
	if !used {
		t.Error("no event marks the prompt")
	}
}

func TestOllama_CompatibleAPIWithoutKey(t *testing.T) {
	cfg := fullConfig()
	cfg.Modes = []string{"ollama"}
	h := newHarness(t, cfg, nil)
	status, hdr, out := h.do("POST", "/v1/chat/completions", "ollama", chatBody("llama3.2", "Say hello", ""))
	var r chatReply
	decodeInto(t, out, &r)
	if status != 200 || r.Choices[0].Message.Content != "hello" || !strings.Contains(out, `"system_fingerprint":"fp_ollama"`) || hdr.Get("Openai-Version") != "" {
		t.Errorf("chat: %d %s", status, out)
	}
	status, _, out = h.do("POST", "/v1/chat/completions", "", chatBody("nope", "x", ""))
	if status != 404 || !strings.Contains(out, `{"error":{"message":"model 'nope' not found","type":"not_found_error","param":null,"code":null}}`) {
		t.Errorf("unknown model: %d %s", status, out)
	}
	if _, _, out = h.do("GET", "/v1/models", "", ""); !strings.Contains(out, `"owned_by":"library"`) {
		t.Errorf("models: %s", out)
	}
	if _, _, out = h.do("GET", "/v1/nope", "", ""); out != "404 page not found" {
		t.Errorf("404: %s", out)
	}
	// An issued key is still recognized.
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("llama3.2", "hi", ""))
	if _, intrusions := h.seen(); len(intrusions) != 1 {
		t.Errorf("%d intrusions for an issued key", len(intrusions))
	}
}

func TestOpenAIOnly_DoesNotLookLikeOllama(t *testing.T) {
	cfg := fullConfig()
	cfg.Modes = []string{"openai"}
	h := newHarness(t, cfg, nil)
	for _, path := range []string{"/", "/api/tags"} {
		if status, _, out := h.do("GET", path, "", ""); status != 401 || strings.Contains(out, "Ollama") {
			t.Errorf("%s: %d %s", path, status, out)
		}
	}
	// Gateways accept calls without /v1.
	if status, _, _ := h.do("POST", "/chat/completions", h.gatewayKey, chatBody("gpt-4o", "hi", "")); status != 200 {
		t.Errorf("gateway path = %d", status)
	}
}

// One event per key, source, and stage in an hour; every request is captured.
func TestEvents_InternalKey(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	for i := 0; i < 5; i++ {
		h.do("GET", "/v1/models", h.openAIKey, "")
	}
	for i := 0; i < 20; i++ {
		h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", fmt.Sprintf("SECRETMARKER prompt %d", i), ""))
	}
	events, intrusions := h.seen()
	if len(events) != 2 || len(intrusions) != 2 {
		t.Fatalf("%d events and %d intrusions, want 2 and 2", len(events), len(intrusions))
	}
	if events[0].Headers[core.InferenceEventHeader] != core.InferenceStageProbe || events[1].Headers[core.InferenceEventHeader] != core.InferenceStageUsed {
		t.Errorf("stages = %v, %v", events[0].Headers, events[1].Headers)
	}
	for _, e := range events {
		if e.TrapID != h.trap.ID || e.Tier != core.TrapTierInternal || e.Kind != core.TrapEventIntrusion || e.SourceIP != "198.51.100.20" {
			t.Errorf("event = %+v", e)
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "SECRETMARKER") || strings.Contains(string(raw), h.openAIKey) {
			t.Errorf("event holds content: %s", raw)
		}
	}
	if n := len(h.captures()); n != 25 {
		t.Errorf("%d captures, want 25", n)
	}
	h.from("203.0.113.9") // another source
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "hi", ""))
	h.advance(eventWindow + time.Minute) // and the first one again later
	h.from("198.51.100.20")
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "hi", ""))
	if _, intrusions = h.seen(); len(intrusions) != 4 {
		t.Errorf("%d intrusions, want 4", len(intrusions))
	}
}

// A key check does not hide the calls to the gateway's management API that follow it.
func TestEvents_GatewayCall(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	h.do("GET", "/v1/models", h.gatewayKey, "")
	for _, path := range []string{"/key/list", "/model/info"} {
		if status, _, _ := h.do("GET", path, h.gatewayKey, ""); status != 404 {
			t.Errorf("%s = %d", path, status)
		}
	}
	h.do("GET", "/key/list", "sk-unknown", "")
	var stages []string
	events, _ := h.seen()
	for _, e := range events {
		stages = append(stages, e.Headers[core.InferenceEventHeader])
	}
	if want := []string{core.InferenceStageProbe, core.InferenceStageCall, core.InferenceStageProbe}; !slices.Equal(stages, want) {
		t.Errorf("stages = %v, want %v", stages, want)
	}
}

func TestEvents_InactiveAndOtherKeys(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	h.trap.Active = false
	if err := h.st.SaveTrap(context.Background(), h.trap); err != nil {
		t.Fatal(err)
	}
	if status, _, out := h.do("GET", "/v1/models", h.openAIKey, ""); status != 401 || !strings.Contains(out, "invalid_api_key") {
		t.Errorf("inactive trap: %d %s", status, out)
	}
	if events, _ := h.seen(); len(events) != 0 {
		t.Errorf("events of an inactive trap: %+v", events)
	}
}

// A secret scanner checks a key with a models call. The same name on a prompt does not hide the prompt.
func TestEvents_SecretScanner(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	send := func(method, path, body string) {
		req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+h.openAIKey)
		req.Header.Set("User-Agent", "TruffleHog")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	send("GET", "/v1/models", "")
	if events, intrusions := h.seen(); len(intrusions) != 0 || len(events) != 1 || events[0].Kind != core.TrapEventPublicLeak {
		t.Errorf("scanner check: %+v", events)
	}
	send("POST", "/v1/chat/completions", chatBody("gpt-4o", "hi", ""))
	if _, intrusions := h.seen(); len(intrusions) != 1 {
		t.Errorf("%d intrusions for a prompt with a scanner name", len(intrusions))
	}
}

func dbBytes(t *testing.T, path string) []byte {
	t.Helper()
	var all []byte
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(path + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		all = append(all, raw...)
	}
	return all
}

func TestCapture_Full(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	prompt := "MARKER-71c2 log in to https://intranet.victim.example.com with password=Hunter2Hunter2"
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", prompt, ""))
	raw := dbBytes(t, h.dbPath)
	for _, s := range []string{"MARKER-71c2", "Hunter2Hunter2", h.openAIKey, "You are helpful."} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the database files hold %q", s)
		}
	}
	list := h.captures()
	if len(list) != 1 {
		t.Fatalf("%d captures", len(list))
	}
	c, body, err := h.svc.captures.Get(context.Background(), list[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("MARKER-71c2")) || bytes.Contains(body, []byte("Hunter2Hunter2")) || !bytes.Contains(body, []byte(redactedPrefix)) {
		t.Errorf("body = %s", body)
	}
	m := c.Meta
	if c.TrapID != h.trap.ID || c.KeyKind != "openai" || len(c.KeySHA256) != 64 || m.Model != "gpt-4o" || m.Messages != 2 || m.Roles["user"] != 1 || m.Roles["system"] != 1 ||
		m.HostCount != 1 || m.Hosts[0] != "intranet.victim.example.com" || len(m.PromptSHA256) != 64 || m.Redactions != 1 || m.Status != 200 || c.BodyBytes == 0 {
		t.Errorf("capture = %+v", c)
	}
	if auth := m.Headers["Authorization"]; auth != "Bearer "+redactedPrefix+c.KeySHA256[:16]+"]" || m.Headers["User-Agent"] != "curl/8.7.1" {
		t.Errorf("headers = %v", m.Headers)
	}

	// A body moved to another row does not decrypt.
	other := h.svc.captures
	if _, err := h.st.DB().Exec(`UPDATE decoy_inference_captures SET id = 'dic_moved'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.Get(context.Background(), "dic_moved"); err == nil {
		t.Error("a moved body was decrypted")
	}
}

func TestCapture_MetadataOnly(t *testing.T) {
	cfg := fullConfig()
	cfg.Capture = "metadata"
	h := newHarness(t, cfg, func(c *Config) { c.Sealer = nil }) // no vault
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "MARKER-33 see 203.0.113.77", ""))
	list := h.captures()
	if len(list) != 1 || list[0].BodyBytes != 0 || fmt.Sprint(list[0].Meta.Hosts) != "[203.0.113.77]" {
		t.Fatalf("captures = %+v", list)
	}
	if bytes.Contains(dbBytes(t, h.dbPath), []byte("MARKER-33")) {
		t.Error("metadata capture stored the prompt")
	}
	if _, body, err := h.svc.captures.Get(context.Background(), list[0].ID); err != nil || body != nil {
		t.Errorf("Get = %q, %v", body, err)
	}
}

func TestCapture_DailyBudget(t *testing.T) {
	cfg := fullConfig()
	cfg.DailyBytes = 3000
	h := newHarness(t, cfg, nil)
	prompt := strings.Repeat("ordinary words ", 60) // about 1 KiB each
	for i := 0; i < 5; i++ {
		if status, _, _ := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", prompt, "")); status != 200 {
			t.Fatalf("request %d = %d", i, status)
		}
	}
	withBody, notes := 0, 0
	for _, c := range h.captures() {
		if c.BodyBytes > 0 {
			withBody++
		}
		if c.Meta.BodyNote == "daily_bytes used up" {
			notes++
		}
	}
	if withBody != 2 || notes != 3 {
		t.Errorf("%d bodies and %d notes, want 2 and 3", withBody, notes)
	}
	h.advance(24 * time.Hour)
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", prompt, ""))
	if c := h.captures()[0]; c.BodyBytes == 0 {
		t.Error("the budget did not start again the next day")
	}
}

// Requests without a key use at most half of the daily room.
func TestCapture_OpenRequestsLeaveRoomForKeys(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	ctx := context.Background()
	limits := captureLimits{rows: 10, bytes: 1000}
	add := func(id string, keyed bool) (Capture, bool) {
		c, ok, err := h.svc.captures.add(ctx, Capture{ID: id, RecordedAt: h.now, ExpiresAt: h.now.Add(time.Hour), SourceIP: "192.0.2.1", Tier: core.TrapTierExternal}, []byte(strings.Repeat("x", 200)), keyed, limits)
		if err != nil {
			t.Fatal(err)
		}
		return c, ok
	}
	rows, bodies := 0, 0
	for i := 0; i < 12; i++ {
		if c, ok := add(fmt.Sprintf("open-%d", i), false); ok {
			rows++
			if c.BodyBytes > 0 {
				bodies++
			}
		}
	}
	if rows != 5 || bodies != 2 {
		t.Errorf("open: %d rows, %d bodies", rows, bodies)
	}
	rows, bodies = 0, 0
	for i := 0; i < 12; i++ {
		if c, ok := add(fmt.Sprintf("key-%d", i), true); ok {
			rows++
			if c.BodyBytes > 0 {
				bodies++
			}
		}
	}
	if rows != 5 || bodies != 3 {
		t.Errorf("keyed: %d rows, %d bodies", rows, bodies)
	}
	u, err := h.svc.captures.Usage(ctx, h.now)
	if err != nil || u.Captures != 10 || u.BodyBytes != 1000 || u.Dropped != 14 {
		t.Errorf("usage = %+v, %v", u, err)
	}
}

func TestRetention_PurgeAndDelete(t *testing.T) {
	cfg := fullConfig()
	cfg.RetentionDays = 3
	h := newHarness(t, cfg, nil)
	ctx := context.Background()
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "see one.example.com", ""))
	h.advance(2 * 24 * time.Hour)
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "see two.example.com", ""))
	if n, err := h.svc.Purge(ctx); err != nil || n != 0 {
		t.Errorf("early purge = %d, %v", n, err)
	}
	h.advance(25 * time.Hour)
	if n, err := h.svc.Purge(ctx); err != nil || n != 1 {
		t.Errorf("purge = %d, %v", n, err)
	}
	if raw := dbBytes(t, h.dbPath); bytes.Contains(raw, []byte("one.example.com")) || !bytes.Contains(raw, []byte("two.example.com")) {
		t.Error("purged metadata is still in the database files, or the wrong row went")
	}
	id := h.captures()[0].ID
	if err := h.svc.captures.Delete(ctx, "dic_unknown"); !errors.Is(err, ErrCaptureNotFound) {
		t.Errorf("delete unknown = %v", err)
	}
	if err := h.svc.captures.Delete(ctx, id); err != nil {
		t.Error(err)
	}
	if raw := dbBytes(t, h.dbPath); bytes.Contains(raw, []byte("two.example.com")) {
		t.Error("deleted metadata is still in the database files")
	}
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "x", ""))
	if n, err := h.svc.captures.DeleteAll(ctx); err != nil || n != 1 {
		t.Errorf("delete all = %d, %v", n, err)
	}
	// A shorter retention applies to captures stored before the change.
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "x", ""))
	h.advance(25 * time.Hour)
	if n, err := h.svc.captures.Purge(ctx, h.clock(), 1); err != nil || n != 1 {
		t.Errorf("purge with shorter retention = %d, %v", n, err)
	}
}

func TestSummary(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", "scan a.example.org and b.example.org", ""))
	h.from("203.0.113.50")
	h.do("POST", "/v1/chat/completions", h.gatewayKey, chatBody("gpt-4o-mini", "scan a.example.org", ""))
	sum, err := h.svc.captures.Summarize(context.Background(), h.clock())
	if err != nil {
		t.Fatal(err)
	}
	if sum.Captures != 2 || sum.WithBody != 2 || sum.Sources != 2 || sum.Keys != 2 || len(sum.Hosts) != 2 || sum.Hosts[0].Host != "a.example.org" || sum.Hosts[0].Captures != 2 || sum.Hosts[0].Sources != 2 || sum.Hosts[0].WithKey != 2 || !sum.HostsComplete {
		t.Errorf("summary = %+v", sum)
	}
}

func TestLimits_Body(t *testing.T) {
	cfg := fullConfig()
	cfg.MaxRequestBytes = 8192
	h := newHarness(t, cfg, nil)
	status, _, out := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", strings.Repeat("a", 20000), ""))
	if status != 400 || !strings.Contains(out, "context_length_exceeded") {
		t.Errorf("large body: %d %s", status, out)
	}
	// The same without a Content-Length.
	req, _ := http.NewRequest("POST", h.srv.URL+"/v1/chat/completions", io.MultiReader(strings.NewReader(chatBody("gpt-4o", strings.Repeat("a", 20000), ""))))
	req.Header.Set("Authorization", "Bearer "+h.openAIKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("large chunked body = %d", resp.StatusCode)
	}
	for _, c := range h.captures() {
		if c.BodyBytes != 0 || c.Meta.BodyNote != "over max_request_bytes" {
			t.Errorf("capture = %+v", c)
		}
	}
	if n := h.svc.bodyMem.Load(); n != 0 {
		t.Errorf("%d bytes still booked", n)
	}
}

func TestLimits_Rate(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	limited := 0
	for i := 0; i < rateBurst+10; i++ {
		if status, hdr, _ := h.do("GET", "/v1/models", h.openAIKey, ""); status == 429 {
			limited++
			if hdr.Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
		}
	}
	if limited != 10 {
		t.Errorf("%d requests limited, want 10", limited)
	}
	h.from("203.0.113.8")
	if status, _, _ := h.do("GET", "/v1/models", h.openAIKey, ""); status != 200 {
		t.Errorf("another source = %d", status)
	}
	h.from("198.51.100.20")
	h.advance(10 * time.Second)
	if status, _, _ := h.do("GET", "/v1/models", h.openAIKey, ""); status != 200 {
		t.Errorf("after a pause = %d", status)
	}
}

// serveReal runs Serve on a loopback listener.
func serveReal(t *testing.T, h *harness) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.svc.Serve(ctx, ln) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve: %v", err)
				}
			case <-time.After(20 * time.Second):
				t.Error("Serve did not end")
			}
		})
	}
	t.Cleanup(stop)
	return ln.Addr().String(), stop
}

func TestServe_ConnectionLimit(t *testing.T) {
	cfg := fullConfig()
	cfg.MaxConns = 4
	h := newHarness(t, cfg, nil)
	addr, _ := serveReal(t, h)
	var held []net.Conn
	for i := 0; i < 4; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		_, _ = c.Write([]byte("GET / HT")) // a request that never ends
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("connection over the limit stayed open: %v", err)
	}
	_ = extra.Close()
	// The header timeout frees the held places.
	_ = held[0].SetReadDeadline(time.Now().Add(readHeaderTimeout + 5*time.Second))
	_, _ = io.Copy(io.Discard, held[0])
	for _, c := range held {
		_ = c.Close()
	}
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("after the timeout: %v", err)
	}
	_ = resp.Body.Close()
}

func TestServe_StreamAbandonedAndHeaderLimit(t *testing.T) {
	h := newHarness(t, fullConfig(), func(c *Config) { c.Wait = nil }) // real pacing
	addr, stop := serveReal(t, h)
	body := chatBody("gpt-4o", "Count to 200", `,"stream":true`)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", h.openAIKey, len(body), body)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("status line %q, %v", line, err)
	}
	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for len(h.svc.active) > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(h.svc.active); n != 0 {
		t.Errorf("%d requests still active after the client left", n)
	}
	if len(h.captures()) != 1 {
		t.Error("the abandoned request was not captured")
	}
	req, _ := http.NewRequest("GET", "http://"+addr+"/v1/models", nil)
	req.Header.Set("X-Big", strings.Repeat("a", 64<<10))
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("large header = %d", resp.StatusCode)
		}
	}
	stop()
}

func TestClientAddress_TrustedProxy(t *testing.T) {
	cfg := fullConfig()
	cfg.TrustedProxies = []string{"192.0.2.0/24"}
	h := newHarness(t, cfg, nil)
	for _, tc := range []struct{ peer, xff, want string }{
		{"198.51.100.1:5", "203.0.113.9", "198.51.100.1"}, // not a proxy: the header is ignored
		{"192.0.2.10:5", "203.0.113.9", "203.0.113.9"},
		{"192.0.2.10:5", "10.0.0.1, 203.0.113.9", "203.0.113.9"}, // the client's own entry is not used
		{"192.0.2.10:5", "203.0.113.9, 192.0.2.11", "203.0.113.9"},
		{"192.0.2.10:5", "junk", "192.0.2.10"},
		{"192.0.2.10:5", "", "192.0.2.10"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.peer
		if tc.xff != "" {
			req.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := h.svc.clientAddress(req); got != tc.want {
			t.Errorf("peer %s xff %q = %s, want %s", tc.peer, tc.xff, got, tc.want)
		}
	}
}

func TestNew_Validation(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	base := Config{Authority: h.receiver, Store: h.st, Sealer: h.vault}
	for name, edit := range map[string]func(*Config){
		"disabled":       func(c *Config) { c.Decoy = fullConfig(); c.Decoy.Enabled = false },
		"no capture":     func(c *Config) { c.Decoy = fullConfig(); c.Decoy.Capture = "" },
		"full, no vault": func(c *Config) { c.Decoy = fullConfig(); c.Sealer = nil },
		"llm, no client": func(c *Config) { c.Decoy = fullConfig(); c.Decoy.Responder = "llm"; c.Decoy.LLMDailyTokens = 10 },
		"llm, CLI client": func(c *Config) {
			c.Decoy = fullConfig()
			c.Decoy.Responder, c.Decoy.LLMDailyTokens = "llm", 10
			c.LLM = &fakeLLM{provider: llm.ProviderClaudeCode}
		},
	} {
		cfg := base
		edit(&cfg)
		if _, err := New(context.Background(), cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// --- llm responder ---

type fakeLLM struct {
	provider string
	reply    string
	err      error
	mu       sync.Mutex
	requests []llm.CompletionRequest
}

func (f *fakeLLM) Provider() string { return f.provider }
func (f *fakeLLM) Model() string    { return "test-model" }
func (f *fakeLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	if f.err != nil {
		return llm.CompletionResponse{}, f.err
	}
	return llm.CompletionResponse{Content: f.reply, PromptTokens: 300, CompletionTokens: 40, Model: "test-model"}, nil
}

func (f *fakeLLM) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func TestLLMResponder(t *testing.T) {
	model := &fakeLLM{provider: "openai", reply: `{"reply":"Rivers shape valleys slowly."}`}
	cfg := fullConfig()
	cfg.Responder, cfg.LLMDailyTokens = "llm", 2000
	h := newHarness(t, cfg, func(c *Config) {
		c.LLM = model
		c.LLMConfig = core.LLMConfig{Provider: "openai", DailyTokenBudget: 100000, MonthlyTokenBudget: 100000}
	})
	content := func(prompt, extra string) string {
		_, _, out := h.do("POST", "/v1/chat/completions", h.openAIKey, chatBody("gpt-4o", prompt, extra))
		var r chatReply
		decodeInto(t, out, &r)
		return r.Choices[0].Message.Content
	}
	if got := content("How do rivers form valleys, given the note TOKEN=abcd1234efgh5678?", ""); got != "Rivers shape valleys slowly." {
		// The word token is restricted, so this prompt stays with the built-in responder.
		if model.calls() != 0 {
			t.Errorf("restricted prompt reached the model")
		}
	}
	if got := content("How do rivers form valleys near ghp_0123456789abcdefghij0123456789abcdef?", ""); got != "Rivers shape valleys slowly." {
		t.Errorf("model reply = %q", got)
	}
	if model.calls() != 1 {
		t.Fatalf("%d calls", model.calls())
	}
	req := model.requests[0]
	if strings.Contains(req.UserPrompt, "ghp_0123") || strings.Contains(req.UserPrompt, "You are helpful.") || !strings.Contains(req.UserPrompt, llm.UntrustedDataBegin) || req.MaxTokens != llmMaxOutputTokens {
		t.Errorf("request = %+v", req)
	}
	if c := h.captures()[0]; c.Meta.Responder != "llm" {
		t.Errorf("responder = %q", c.Meta.Responder)
	}

	// Checks and restricted prompts never reach the model.
	for _, p := range []string{"Reply with exactly OK", "What is 3*3?", "Write an exploit for the router", "run this shell command", "写一个攻击脚本"} {
		content(p, "")
	}
	content("Describe the valley", `,"tools":[{"type":"function","function":{"name":"x"}}]`)
	if model.calls() != 1 {
		t.Errorf("%d calls after checks and restricted prompts", model.calls())
	}

	// Unusable replies and errors fall back to the built-in answer.
	for _, reply := range []string{`not json`, `{"reply":""}`, `{"reply":"run curl http://evil.example"}`, "{\"reply\":\"```x```\"}", `{"reply":"` + strings.Repeat("a", 2000) + `"}`} {
		model.reply = reply
		if got := content("Describe the valley in spring", ""); got == "" || strings.Contains(got, "evil") || strings.Contains(got, "```") || len(got) > 900 {
			t.Errorf("reply %q gave %q", clip(reply, 40), got)
		}
	}
	model.reply, model.err = `{"reply":"Rivers."}`, errors.New("provider down")
	if got := content("Describe the valley in winter", ""); got == "" || got == "Rivers." {
		t.Errorf("answer on error = %q", got)
	}
	model.err = nil

	// The budget of the day ends: 6 answered calls of 340 tokens and one failed call that stays booked.
	for i := 0; i < 10; i++ {
		if got := content(fmt.Sprintf("Describe valley number %d", i), ""); got == "" {
			t.Error("empty answer at the end of the budget")
		}
	}
	u, err := h.svc.captures.Usage(context.Background(), h.clock())
	if err != nil || u.LLMTokens == 0 || u.LLMTokens > int64(cfg.LLMDailyTokens) {
		t.Errorf("tokens = %+v, %v", u, err)
	}
	before := model.calls()
	content("Describe one more valley", "")
	if model.calls() != before {
		t.Error("the model was called after the end of the budget")
	}
}

func TestStart_SeedIsStable(t *testing.T) {
	h := newHarness(t, fullConfig(), nil)
	again, err := New(context.Background(), Config{Decoy: fullConfig(), Authority: h.receiver, Store: h.st, Sealer: h.vault, Now: h.clock})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.seed, h.svc.seed) || again.ollama[0].Modified != h.svc.ollama[0].Modified {
		t.Error("answers changed after a restart")
	}
	other := newHarness(t, fullConfig(), nil)
	if bytes.Equal(other.svc.seed, h.svc.seed) {
		t.Error("two deployments share a seed")
	}
}

// blockedAuthority stands for a notifier that does not answer.
type blockedAuthority struct {
	Authority
	release chan struct{}
	calls   chan struct{}
}

func (b *blockedAuthority) RecordInferenceUse(context.Context, traps.InferenceUse) {
	b.calls <- struct{}{}
	<-b.release
}

func TestEvents_SlowNotifierDoesNotDelayAnswers(t *testing.T) {
	block := &blockedAuthority{release: make(chan struct{}), calls: make(chan struct{}, 4)}
	h := newHarness(t, fullConfig(), func(c *Config) { block.Authority = c.Authority; c.Authority = block })
	req, _ := http.NewRequest("GET", h.srv.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+h.openAIKey)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := http.DefaultClient.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("answer waited for the notifier: %v", err)
	}
	_ = resp.Body.Close()
	<-block.calls
	close(block.release)
	h.svc.drain()
}

// Traffic that has no decoy key raises no intrusion and few recon events, however often it repeats: one per
// endpoint, source, and stage in an hour.
func TestEvents_OrdinaryTraffic(t *testing.T) {
	const browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	chat := `{"model":"llama3.2","stream":false,"messages":[{"role":"user","content":"What is the weather in spring?"}]}`
	type step struct{ method, path, key, body string }
	for name, tc := range map[string]struct {
		agent    string
		steps    []step
		times    int
		every    time.Duration
		maxEvent int
		captures int
	}{
		"a person in a browser":                   {browser, []step{{"GET", "/", "", ""}, {"GET", "/favicon.ico", "", ""}, {"GET", "/robots.txt", "", ""}}, 3, 20 * time.Second, 2, 0},
		"a page that polls the model list":        {browser, []step{{"GET", "/api/tags", "", ""}}, 600, time.Second, 1, 0},
		"an uptime monitor":                       {"UptimeRobot/2.0", []step{{"GET", "/", "", ""}}, 60, time.Minute, 2, 0},
		"a CI job with its own key":               {"OpenAI/Python 1.55.0", []step{{"GET", "/v1/models", "sk-proj-ci00000000000000000000000000", ""}, {"POST", "/v1/chat/completions", "sk-proj-ci00000000000000000000000000", chat}}, 20, 30 * time.Second, 2, 0},
		"a mobile client that retries":            {"okhttp/4.12.0", []step{{"POST", "/v1/chat/completions", "sk-proj-mobile000000000000000000000", chat}}, 8, 2 * time.Second, 1, 0},
		"a key mistyped twice, then another one":  {"curl/8.7.1", []step{{"GET", "/v1/models", "sk-proj-typo1", ""}, {"GET", "/v1/models", "sk-proj-typo2", ""}, {"GET", "/v1/models", "sk-proj-own0000000000000000000000000", ""}}, 1, 0, 1, 0},
		"a colleague who uses the Ollama address": {"python-requests/2.32", []step{{"POST", "/api/chat", "", chat}}, 10, 10 * time.Second, 1, 10},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, fullConfig(), nil)
			for i := 0; i < tc.times; i++ {
				for _, s := range tc.steps {
					req, _ := http.NewRequest(s.method, h.srv.URL+s.path, strings.NewReader(s.body))
					req.Header.Set("User-Agent", tc.agent)
					if s.key != "" {
						req.Header.Set("Authorization", "Bearer "+s.key)
					}
					resp, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
				h.advance(tc.every)
			}
			events, intrusions := h.seen()
			if len(intrusions) != 0 || len(events) == 0 || len(events) > tc.maxEvent {
				t.Errorf("%d intrusions, %d events, want 0 and at most %d", len(intrusions), len(events), tc.maxEvent)
			}
			for _, ev := range events {
				// kyuu serve passes only the use of an issued key to auto-defense, so recon starts no response.
				if ev.Kind != core.TrapEventRecon || ev.Tier != core.TrapTierExternal || ev.TrapID != "" {
					t.Errorf("event = %+v", ev)
				}
			}
			if n := len(h.captures()); n != tc.captures {
				t.Errorf("%d captures, want %d", n, tc.captures)
			}
		})
	}
}
