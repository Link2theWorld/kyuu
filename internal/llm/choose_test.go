package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestChoosePicksForTheLevel(t *testing.T) {
	codex := []Model{
		{ID: "gpt-6.3-astra", Efforts: usualEfforts}, {ID: "gpt-6.2-sol", Efforts: usualEfforts}, {ID: "gpt-6-luna", Efforts: usualEfforts},
	}
	for _, tc := range []struct {
		provider string
		models   []Model
		set      Choice
		level    Level
		want     Choice
	}{
		{ProviderCodex, codex, Choice{}, LevelRoute, Choice{"gpt-6-luna", "low"}},
		{ProviderCodex, codex, Choice{}, LevelNormal, Choice{"gpt-6.3-astra", "medium"}},
		{ProviderCodex, codex, Choice{}, LevelJudge, Choice{"gpt-6.3-astra", "medium"}},
		{ProviderCodex, codex, Choice{Model: "gpt-6.2-sol"}, LevelQuick, Choice{"gpt-6.2-sol", "low"}},
		{ProviderCodex, nil, Choice{}, LevelQuick, Choice{"", "low"}},
		{ProviderClaudeCode, claudeModels, Choice{}, LevelRoute, Choice{"haiku", "low"}},
		{ProviderClaudeCode, claudeModels, Choice{Model: "sonnet"}, LevelDeep, Choice{"sonnet", "high"}},
		{ProviderClaudeCode, claudeModels, Choice{}, LevelJudge, Choice{"opus", "medium"}},
		{ProviderAntigravity, nil, Choice{}, LevelRoute, Choice{"", "low"}},
		{ProviderOllama, nil, Choice{Model: "mine"}, LevelJudge, Choice{"mine", ""}},
	} {
		if got := Choose(tc.provider, tc.models, tc.set, tc.level); got != tc.want {
			t.Errorf("Choose(%s, %s) = %+v, want %+v", tc.provider, tc.level, got, tc.want)
		}
	}
}

// A model that came out after this KYUU is used without an update of KYUU.
func TestAPIClientsUseTheNewestModel(t *testing.T) {
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		claude := r.Header.Get("Anthropic-Version") != ""
		switch {
		case strings.HasSuffix(r.URL.Path, "/models") && claude:
			_, _ = io.WriteString(w, `{"data":[
				{"type":"model","id":"claude-opus-9-1","line":"opus","lifecycle":"deprecated"},
				{"type":"model","id":"claude-opus-9","line":"opus","lifecycle":"active"},
				{"type":"model","id":"claude-haiku-8","line":"haiku","lifecycle":"active"},
				{"type":"model","id":"claude-opus-5-6","line":"opus","lifecycle":"active"}]}`)
		case strings.HasSuffix(r.URL.Path, "/models"):
			_, _ = io.WriteString(w, `{"data":[
				{"id":"gpt-6-luna","created":10},{"id":"gpt-9-luna","created":90},{"id":"gpt-9-luna-2030-01-01","created":91},
				{"id":"gpt-image-9","created":95},{"id":"gpt-8.1-astra","created":80}]}`)
		default:
			var body struct{ Model string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			asked = body.Model
			if claude {
				_, _ = io.WriteString(w, `{"type":"message","role":"assistant","content":[{"type":"text","text":"{}"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
				return
			}
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{}"}}]}`)
		}
	}))
	defer srv.Close()
	for _, tc := range []struct {
		provider, model string
		level           Level
		want            string
	}{
		{ProviderOpenAI, "", "", "gpt-9-luna"},
		{ProviderOpenAI, "", LevelJudge, "gpt-8.1-astra"},
		{ProviderOpenAI, "", LevelRoute, "gpt-9-luna"},
		{ProviderOpenAI, "mine", LevelJudge, "mine"},
		{ProviderAnthropic, "", "", "claude-opus-9"},
		{ProviderAnthropic, "", LevelRoute, "claude-haiku-8"},
	} {
		c, err := NewAPIClient(core.LLMConfig{Provider: tc.provider, BaseURL: srv.URL, Model: tc.model}, "sk-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Complete(context.Background(), CompletionRequest{UserPrompt: "x", Level: tc.level}); err != nil {
			t.Fatal(err)
		}
		if asked != tc.want {
			t.Errorf("%s %q at level %q asked %s, want %s", tc.provider, tc.model, tc.level, asked, tc.want)
		}
	}
}
