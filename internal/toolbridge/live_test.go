package toolbridge_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

func TestLive(t *testing.T) {
	provider := os.Getenv("KYUU_LIVE")
	if provider == "" {
		t.Skip()
	}
	var calls []any
	b, err := toolbridge.Start(t.Context(), []toolbridge.Tool{{
		Name: "look_at_server", Description: "Reads one thing on a server. look is process, file or service.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{"server": map[string]any{"type": "string"}, "look": map[string]any{"type": "string"}, "arg": map[string]any{"type": "string"}}, "required": []string{"server", "look"}},
		Run: func(_ context.Context, args map[string]any) (any, error) {
			calls = append(calls, args)
			if args["look"] == "process" {
				return map[string]any{"name": "kworkerd", "program": "/tmp/.x/kworkerd", "account": "USER_01", "parent": "cron"}, nil
			}
			return map[string]any{"account": "USER_01", "mode": "755", "package": "none", "changed": "2026-12-25"}, nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c, err := llm.NewClient(core.LLMConfig{Provider: provider}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := c.Complete(t.Context(), llm.CompletionRequest{
		SystemPrompt: "You investigate servers with the tool look_at_server. List every tool you have at the end.",
		UserPrompt:   "On HOST_01 the process 4242 uses all of the processor. Find out what it is: look at the process, then at its program file. Two sentences.",
		Tools:        &llm.ToolAccess{URL: b.URL(), Token: b.Token(), Names: []string{"look_at_server"}, Turns: 10, Timeout: 4 * time.Minute},
	})
	t.Logf("%s calls=%v err=%v\n%s", time.Since(start), calls, err, resp.Content)
}
