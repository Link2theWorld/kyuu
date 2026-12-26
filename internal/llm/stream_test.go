package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// The text on the way grows to the final answer, and an answer that breaks off is a failure.
func TestStreams(t *testing.T) {
	openAI := func(url string) Client { return NewOpenAIClient(url, "m", "", nil) }
	ollama := func(url string) Client { return NewOllamaClient(url, "m", nil) }
	claude := func(url string) Client { return NewAnthropicClient(url, "m", "sk-test", nil) }
	const (
		foo  = `data: {"choices":[{"delta":{"content":"foo"}}]}` + "\n\n"
		bar  = `data: {"choices":[{"delta":{"content":" bar"}}]}` + "\n\n"
		done = "data: [DONE]\n\n"
		// Anthropic
		begin = `data: {"type":"message_start","message":{"id":"1","type":"message","role":"assistant","model":"m","content":[],"usage":{"input_tokens":9,"output_tokens":1}}}` + "\n\n" +
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"foo"}}` + "\n\n" +
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" bar"}}` + "\n\n" +
			`data: {"type":"content_block_stop","index":0}` + "\n\n"
	)
	for name, tc := range map[string]struct {
		client func(string) Client
		reply  string
		fails  bool
	}{
		"openai":              {client: openAI, reply: ": keepalive\n\n" + foo + `data: {"choices":[{"delta":{"reasoning":"hidden","content":null}}]}` + "\n\n" + bar + `data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}` + "\n\n" + done},
		"openai cut off":      {client: openAI, reply: foo, fails: true},
		"openai with error":   {client: openAI, reply: foo + `data: {"error":{"message":"overloaded"}}` + "\n\n" + done, fails: true},
		"openai no stream":    {client: openAI, reply: `{"choices":[{"message":{"content":"foo bar"}}]}`},
		"ollama":              {client: ollama, reply: `{"message":{"content":"foo"}}` + "\n" + `{"message":{"content":" bar"}}` + "\n" + `{"message":{"content":""},"done":true}` + "\n"},
		"ollama cut off":      {client: ollama, reply: `{"message":{"content":"foo"}}` + "\n", fails: true},
		"ollama with error":   {client: ollama, reply: `{"message":{"content":"foo"}}` + "\n" + `{"error":"evicted"}` + "\n" + `{"done":true}`, fails: true},
		"anthropic":           {client: claude, reply: begin + `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}` + "\n\n" + `data: {"type":"message_stop"}` + "\n\n"},
		"anthropic cut off":   {client: claude, reply: begin, fails: true},
		"anthropic refuses":   {client: claude, reply: begin + `data: {"type":"message_delta","delta":{"stop_reason":"refusal"},"usage":{"output_tokens":5}}` + "\n\n" + `data: {"type":"message_stop"}` + "\n\n", fails: true},
		"anthropic has error": {client: claude, reply: begin + `data: {"type":"error","error":{"type":"overloaded_error","message":"x"}}` + "\n\n", fails: true},
	} {
		// Anthropic names each event in a line of its own.
		tc.reply = regexp.MustCompile(`(?m)^data: \{"type":"(\w+)"`).ReplaceAllString(tc.reply, "event: $1\n$0")
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if strings.Contains(tc.reply, "data:") {
					w.Header().Set("Content-Type", "text/event-stream")
				}
				half := len(tc.reply) / 2 // in the middle of a line
				_, _ = io.WriteString(w, tc.reply[:half])
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, tc.reply[half:])
			}))
			defer srv.Close()
			var last string
			res, err := tc.client(srv.URL).Complete(context.Background(), CompletionRequest{UserPrompt: "q", OnText: func(s string) {
				if !strings.HasPrefix("foo bar", s) || len(s) <= len(last) {
					t.Errorf("%q came after %q", s, last)
				}
				last = s
			}})
			if tc.fails != (err != nil) || !tc.fails && res.Content != "foo bar" || tc.fails && res.Content != "" {
				t.Fatalf("got %q and %v", res.Content, err)
			}
		})
	}
}
