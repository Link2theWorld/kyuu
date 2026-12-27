package llm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCLIProviders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX fixture executables")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KYUU_PASSPHRASE", "private-kyuu-fixture")
	for _, tc := range []struct {
		name, exe, reply string
		parts            string
	}{
		{"claude-code", "claude", `{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ans"}}}
{"type":"result","is_error":false,"result":"answer","usage":{"input_tokens":5,"output_tokens":3}}`, "ans"},
		{"codex", "codex", `{"type":"thread.started"}
{"type":"item.completed","item":{"type":"reasoning","text":"ignore"}}
{"type":"item.completed","item":{"type":"agent_message","text":"answer"}}
{"type":"turn.completed","usage":{"input_tokens":5,"output_tokens":3}}`, ""},
		{"antigravity", "agy", `{"event":"step_update","step_update":{"state":"ACTIVE","step_type":"agent_response","text_delta":"ans"}}
{"event":"result","result":{"status":"SUCCESS","response":"answer","usage":{"input_tokens":5,"output_tokens":2,"thinking_tokens":1}}}`, "ans"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !IsSupportedProvider(tc.name) || CLIExecutable(tc.name) != tc.exe {
				t.Fatal("provider missing from allowlist")
			}
			script := `#!/bin/sh
set -eu
test -z "${KYUU_PASSPHRASE:-}"
if test "$*" = "features list"; then printf '%s  stable  true\n' shell_tool unified_exec apps plugins undo; exit; fi
if test "${0##*/}" = codex; then case "$*" in *"--disable apps"*) ;; *) exit 23 ;; esac; fi
case "$*" in *fixture-input*|*fixture-system*) exit 20 ;; esac
case "$*" in *--model*demo-model*) ;; *) exit 21 ;; esac
payload=$(cat)
case "$payload" in *fixture-system*fixture-input*) ;; *) exit 22 ;; esac
cat <<'REPLY'
` + tc.reply + "\nREPLY\n"
			if err := os.WriteFile(filepath.Join(dir, tc.exe), []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			client, err := NewClient(core.LLMConfig{Provider: tc.name, Model: "demo-model"}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			req := CompletionRequest{SystemPrompt: "fixture-system", UserPrompt: "fixture-input\nline two", MaxTokens: 128}
			if tc.exe == "agy" {
				_, data, err := client.(*cliClient).request(req, nil)
				if err != nil || !json.Valid(data) || strings.Count(string(data), "\n") != 1 {
					t.Fatal("expected a single agy user frame")
				}
			}
			var parts string
			req.OnText = func(s string) { parts = s }
			res, err := client.Complete(context.Background(), req)
			if parts != tc.parts {
				t.Fatalf("the text on the way was %q", parts)
			}
			if err != nil || res.Content != "answer" || res.Model != "demo-model" || res.PromptTokens < 20 || res.CompletionTokens != 3 {
				t.Fatalf("response %+v, error %v", res, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := client.Complete(ctx, req); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled invocation returned %v", err)
			}
		})
	}
}

func TestCLIRejectsInvalidResponsesAndConflictingConfig(t *testing.T) {
	for name, raw := range map[string]string{
		ProviderClaudeCode:  `{"type":"result","is_error":true,"result":"secret-error"}`,
		ProviderCodex:       `{"type":"item.completed","item":{"type":"agent_message","text":"partial"}}`,
		ProviderAntigravity: `{"event":"result","result":{"status":"ERROR","response":"secret-error"}}`,
	} {
		r := cliReply{provider: name}
		err := r.read([]byte(raw))
		if err == nil {
			_, err = r.response("", "")
		}
		if !errors.Is(err, errCLIResponse) {
			t.Errorf("%s accepted an incomplete response", name)
		}
	}
	if client, err := NewClient(core.LLMConfig{Provider: "agy", NoLLM: true}, nil, nil); client != nil || err != nil {
		t.Fatal("--no-llm must short circuit before executable lookup")
	}
	if _, err := NewClient(core.LLMConfig{Provider: "codex", BaseURL: "unused"}, nil, nil); err == nil {
		t.Fatal("accepted API settings for CLI")
	}
	var dst cliOutput
	if _, err := dst.Write(make([]byte, maxLLMResponseBytes+1)); err == nil {
		t.Fatal("unbounded CLI output")
	}
}

// The server that stays up reads the settings of the person. It must not answer once a tool of theirs is within reach.
func TestCodexServerRefusesToolsOfThePerson(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX fixture executables")
	}
	for tools, want := range map[string]string{`{}`: "from the server", `{"read_mail":{}}`: "from exec"} {
		dir := t.TempDir()
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		script := `#!/bin/sh
case "$1" in
features) printf '%s  stable  true\n' shell_tool unified_exec apps plugins; exit ;;
exec)
	cat >/dev/null
	echo '{"type":"thread.started","thread_id":"t-exec"}'
	echo '{"type":"item.completed","item":{"type":"agent_message","text":"from exec"}}'
	echo '{"type":"turn.completed","usage":{"output_tokens":3}}'
	exit ;;
esac
case "$*" in *"--disable apps"*) ;; *) exit 23 ;; esac
say() { printf '{"id":%s,"result":%s}\n' "$id" "$1"; }
while read -r line; do
	id=${line#*\"id\":}; id=${id%%,*}
	case "$line" in
	*'"initialize"'*) say '{}' ;;
	*'"config/read"'*) say '{"config":{"mcp_servers":{"mail":{}}}}' ;;
	*'"thread/start"'*) case "$line" in *'"mail":{"enabled":false}'*) say '{"thread":{"id":"t-1"}}' ;; *) exit 24 ;; esac ;;
	*'"mcpServerStatus/list"'*) say '{"data":[{"tools":` + tools + `}]}' ;;
	*'"turn/start"'*)
		say '{"turn":{"id":"turn-2"}}'
		echo '{"method":"turn/completed","params":{"threadId":"t-1","turn":{"id":"turn-1","status":"interrupted"}}}'
		echo '{"method":"item/completed","params":{"threadId":"t-1","turnId":"turn-2","item":{"type":"agentMessage","text":"from the server"}}}'
		echo '{"method":"turn/completed","params":{"threadId":"t-1","turn":{"id":"turn-2","status":"completed"}}}' ;;
	esac
done
`
		if err := os.WriteFile(filepath.Join(dir, "codex"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		client, err := NewClient(core.LLMConfig{Provider: "codex"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Complete(context.Background(), CompletionRequest{UserPrompt: "hi", Session: &Session{}})
		if err != nil || res.Content != want {
			t.Fatalf("with the tools %s: %q, %v", tools, res.Content, err)
		}
	}
}
