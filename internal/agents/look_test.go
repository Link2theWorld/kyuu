package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/target"
)

type stubLookProvider struct {
	mu      sync.Mutex
	servers []string
	calls   []string
	res     target.LookResult
}

func (s *stubLookProvider) Servers() []string { return s.servers }

func (s *stubLookProvider) Look(_ context.Context, server, look, arg string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, server+"|"+look+"|"+arg)
	out := s.res
	out.Look = look
	out.Arg = arg
	return out, nil
}

type lookScriptLLM struct {
	mu      sync.Mutex
	systems []string
	prompts []string
	handler func(call int, sys, user string) string
}

func (m *lookScriptLLM) Provider() string { return "mock" }
func (m *lookScriptLLM) Model() string    { return "mock-v1" }
func (m *lookScriptLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	m.mu.Lock()
	m.systems = append(m.systems, req.SystemPrompt)
	m.prompts = append(m.prompts, req.UserPrompt)
	n := len(m.prompts)
	m.mu.Unlock()
	return llm.CompletionResponse{Content: m.handler(n, req.SystemPrompt, req.UserPrompt), PromptTokens: 50, CompletionTokens: 30, Model: "mock-v1"}, nil
}

func sampleLookResult() target.LookResult {
	return target.LookResult{
		Look: "connections",
		Values: []target.LookValue{
			{Name: "account", Value: "svc-acct-9"},
			{Name: "program", Value: "/usr/local/sbin/secret-daemon"},
			{Name: "link_to", Value: "/etc/hidden/link.conf"},
		},
		Tables: []target.LookTable{
			{
				Columns: []string{"protocol", "state", "local", "remote", "name", "pid"},
				Rows: [][]string{
					{"tcp", "ESTAB", "10.44.55.66:443", "198.51.100.77:51234", "secret-daemon", "321"},
					{"tcp", "ESTAB", "[2001:db8::77]:8080", "[2001:db8::88]:443", "other", "322"},
				},
			},
			{
				Columns: []string{"account", "name", "pattern"},
				Rows: [][]string{
					{"login-user-x", "/opt/private-dir/file.conf", "open by login-user-x from 198.51.100.77 under /opt/private-dir/file.conf"},
				},
			},
		},
		Unread: []target.LookValue{{Name: "everything", Value: "not_root"}},
	}
}

var forbiddenLookStrings = []string{
	"svc-acct-9", "login-user-x",
	"/usr/local/sbin/secret-daemon", "/etc/hidden/link.conf", "/opt/private-dir/file.conf",
	"10.44.55.66", "198.51.100.77", "2001:db8::77", "2001:db8::88",
}

func TestLookAtServerRedactionAndRestoreArgs(t *testing.T) {
	red := llm.NewRedactor()
	pathPH := red.RedactPath("/srv/private-app")
	hostPH := red.RedactHost("edge-gw-7")
	userPH := red.RedactUser("operator-jane")
	if !strings.HasPrefix(pathPH, "PATH_") || !strings.HasPrefix(hostPH, "HOST_") || !strings.HasPrefix(userPH, "USER_") {
		t.Fatalf("unexpected placeholders: %s %s %s", pathPH, hostPH, userPH)
	}

	p := &stubLookProvider{servers: []string{"srv-01", "edge-gw-7"}, res: sampleLookResult()}
	client := &lookScriptLLM{handler: func(call int, _, _ string) string {
		if call == 1 {
			return fmt.Sprintf(`{"thought":"look now","tool_calls":[`+
				`{"tool":"look_at_server","args":{"server":"srv-01","look":"file","arg":%q}},`+
				`{"tool":"look_at_server","args":{"server":"srv-01","look":"service","arg":%q}},`+
				`{"tool":"look_at_server","args":{"server":"srv-01","look":"log","arg":%q}}],`+
				`"done":false}`, pathPH, hostPH, userPH)
		}
		return `{"thought":"seen","done":true,"summary":"checked"}`
	}}

	rt := NewAgentRuntime(RuntimeConfig{
		LLM:      core.LLMConfig{Provider: "mock", Model: "mock-v1"},
		Client:   client,
		Redactor: red,
		Look:     p,
	})
	bb := NewBlackboard(BlackboardConfig{Target: TargetSpec{TargetID: "srv-01", Kind: TargetKindSSH, Host: "srv-01"}})
	if _, err := rt.RunAgent(context.Background(), AgentSpec{Role: RoleSurface, Instructions: "look", BuildTools: func(*Blackboard) *ToolRegistry { return NewToolRegistry() }}, "inspect server", bb); err != nil {
		t.Fatal(err)
	}

	wantCalls := []string{"srv-01|file|/srv/private-app", "srv-01|service|edge-gw-7", "srv-01|log|operator-jane"}
	if strings.Join(p.calls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("provider calls = %q, want %q (RestoreToolArgs must restore PATH_01, HOST_01, USER_01)", p.calls, wantCalls)
	}
	if len(client.prompts) != 2 {
		t.Fatalf("expected 2 LLM calls, got %d", len(client.prompts))
	}
	secondPrompt := client.prompts[1]
	for _, bad := range forbiddenLookStrings {
		if strings.Contains(secondPrompt, bad) {
			t.Errorf("raw value %q reached the model prompt", bad)
		}
	}
	// Ports stay readable next to placeholders, and column names stay intact for the model.
	for _, want := range []string{"IP_PRIV", ":51234", ":8080", "remote", "account", "USER_", "PATH_"} {
		if !strings.Contains(secondPrompt, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	// Server IDs listed in the tool description are also placeholders, not raw identifiers.
	for _, s := range client.systems {
		if strings.Contains(s, "edge-gw-7") {
			t.Errorf("raw server id leaked into system prompt")
		}
	}

	// RedactToolOutput directly on value and pointer forms must redact identically.
	resVal := sampleLookResult()
	for _, v := range []any{resVal, &resVal} {
		raw, err := json.Marshal(RedactToolOutput(red, v))
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range forbiddenLookStrings {
			if strings.Contains(string(raw), bad) {
				t.Errorf("RedactToolOutput leaked %q in %s", bad, string(raw))
			}
		}
	}
}

func TestLookAtServerRegistrationAndMaxSteps(t *testing.T) {
	roles := []AgentRole{RoleSurface, RoleIdentity, RoleDeception, RoleForensics, RoleResponse}
	for _, lookSet := range []bool{true, false} {
		for _, role := range append(append([]AgentRole{}, roles...), RoleCommander) {
			p := &stubLookProvider{}
			var lp LookProvider
			if lookSet {
				lp = p
			}
			client := &lookScriptLLM{handler: func(int, string, string) string {
				return `{"thought":"ok","done":true,"summary":"done"}`
			}}
			rt := NewAgentRuntime(RuntimeConfig{LLM: core.LLMConfig{Provider: "mock"}, Client: client, Look: lp})
			bb := NewBlackboard(BlackboardConfig{Target: TargetSpec{TargetID: "t"}})
			if _, err := rt.RunAgent(context.Background(), AgentSpec{Role: role, BuildTools: func(*Blackboard) *ToolRegistry { return NewToolRegistry() }}, "obj", bb); err != nil {
				t.Fatal(err)
			}
			hasTool := strings.Contains(client.systems[0], `"tool":"look_at_server"`)
			wantTool := lookSet && role != RoleCommander
			if hasTool != wantTool {
				t.Errorf("role %s lookSet=%v: tool registered=%v, want %v", role, lookSet, hasTool, wantTool)
			}
		}
	}

	// Default specialist max steps via Orchestrator: 12 with Look, 4 without, explicit SpecialistMaxSteps wins.
	oLook := NewOrchestrator(OrchestratorConfig{Providers: Providers{Look: &stubLookProvider{}}})
	spec, ok := oLook.buildSpecialistSpec(RoleSurface, nil, nil)
	if !ok || spec.MaxSteps != 12 {
		t.Fatalf("specialist MaxSteps with Look = %d, want 12", spec.MaxSteps)
	}
	oPlain := NewOrchestrator(OrchestratorConfig{})
	specPlain, _ := oPlain.buildSpecialistSpec(RoleSurface, nil, nil)
	if specPlain.MaxSteps != 4 {
		t.Fatalf("specialist MaxSteps without Look = %d, want 4", specPlain.MaxSteps)
	}
	oExplicit := NewOrchestrator(OrchestratorConfig{SpecialistMaxSteps: 7, Providers: Providers{Look: &stubLookProvider{}}})
	specExplicit, _ := oExplicit.buildSpecialistSpec(RoleSurface, nil, nil)
	if specExplicit.MaxSteps != 7 {
		t.Fatalf("explicit SpecialistMaxSteps = %d, want 7", specExplicit.MaxSteps)
	}
}

func TestLookAtServerMissionBudgetCacheAndPriorSteps(t *testing.T) {
	p := &stubLookProvider{servers: []string{"srv-01"}}
	// Each turn asks 3 distinct looks; turn 8 repeats the very first look after the 20-look budget is spent.
	client := &lookScriptLLM{handler: func(call int, _, _ string) string {
		if call == 8 {
			return `{"thought":"repeat","tool_calls":[{"tool":"look_at_server","args":{"server":"srv-01","look":"service","arg":"unit-0"}}],"done":false}`
		}
		var calls []string
		for i := 0; i < 3; i++ {
			n := (call-1)*3 + i
			calls = append(calls, fmt.Sprintf(`{"tool":"look_at_server","args":{"server":"srv-01","look":"service","arg":"unit-%d"}}`, n))
		}
		return `{"thought":"more","tool_calls":[` + strings.Join(calls, ",") + `],"done":false}`
	}}
	rt := NewAgentRuntime(RuntimeConfig{LLM: core.LLMConfig{Provider: "mock"}, Client: client, Look: p})
	bb := NewBlackboard(BlackboardConfig{Target: TargetSpec{TargetID: "srv-01"}})
	spec := AgentSpec{
		Role:         RoleSurface,
		MaxSteps:     12,
		BuildTools:   func(*Blackboard) *ToolRegistry { return NewToolRegistry() },
		Instructions: "look",
	}
	if _, err := rt.RunAgent(context.Background(), spec, "dig", bb); err != nil {
		t.Fatal(err)
	}
	if len(p.calls) != 20 {
		t.Fatalf("provider called %d times, want exactly 20 looks per mission", len(p.calls))
	}
	if len(client.prompts) != 12 {
		t.Fatalf("specialist ran %d steps, want 12", len(client.prompts))
	}
	// Turn 8 prompt carries tool results from turn 7, where the 21st look hit the budget.
	if !strings.Contains(client.prompts[7], "finish with what you already have") {
		t.Errorf("model did not get budget-exhausted instruction text in step 8 prompt")
	}
	// Call 8 repeated unit-0 and got the cached result, so prompt 9 has no second budget error and step 1 results are compacted out.
	if n := strings.Count(client.prompts[8], "finish with what you already have"); n != 1 {
		t.Errorf("cached repeat after budget produced extra errors (count=%d): %s", n, client.prompts[8])
	}
	if strings.Contains(client.prompts[8], `"arg":"unit-1"`) || !strings.Contains(client.prompts[8], `"arg":"unit-15"`) {
		t.Errorf("prior_steps in 12-step prompt did not keep only last 4 steps whole")
	}

	// A second specialist on the same mission runtime still shares the 20-look budget.
	client2 := &lookScriptLLM{handler: func(call int, _, _ string) string {
		if call == 1 {
			return `{"thought":"try","tool_calls":[{"tool":"look_at_server","args":{"server":"srv-01","look":"service","arg":"fresh"}}],"done":false}`
		}
		return `{"thought":"ok","done":true,"summary":"done"}`
	}}
	rt.client = client2
	bb2 := NewBlackboard(BlackboardConfig{Target: TargetSpec{TargetID: "srv-01"}})
	if _, err := rt.RunAgent(context.Background(), spec, "dig more", bb2); err != nil {
		t.Fatal(err)
	}
	if len(p.calls) != 20 || !strings.Contains(client2.prompts[1], "finish with what you already have") {
		t.Fatalf("mission look budget not shared across specialists: provider calls=%d", len(p.calls))
	}
}

func TestCompactPriorSteps(t *testing.T) {
	var hist []RedactedStepRecord
	for i := 1; i <= 6; i++ {
		hist = append(hist, RedactedStepRecord{
			Step:    i,
			Thought: fmt.Sprintf("thought-%d", i),
			ToolResults: []RedactedToolIO{
				{Tool: "look_at_server", Result: map[string]any{"v": fmt.Sprintf("result-%d", i)}, Error: ""},
			},
		})
	}
	compact := compactPriorSteps(hist)
	raw, _ := json.Marshal(compact)
	s := string(raw)
	for _, absent := range []string{"result-1", "result-2"} {
		if strings.Contains(s, absent) {
			t.Errorf("old step result leaked into compacted prior_steps: %s", s)
		}
	}
	for _, want := range []string{"thought-1", "thought-2", `"tool":"look_at_server"`, "result-3", "result-6"} {
		if !strings.Contains(s, want) {
			t.Errorf("compacted prior_steps missing %q: %s", want, s)
		}
	}
	if len(hist[0].ToolResults[0:1]) != 1 || hist[0].ToolResults[0].Result == nil {
		t.Fatal("compactPriorSteps mutated caller history")
	}
}
