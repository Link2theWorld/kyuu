package llm

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func TestDetectProvider(t *testing.T) {
	cases := []struct {
		key, want, errPart string
	}{
		{key: "sk-ant-api03-" + strings.Repeat("a", 40), want: ProviderAnthropic},
		{key: "  sk-ant-api03-abc  ", want: ProviderAnthropic},
		{key: "AIzaSy" + strings.Repeat("B", 33), want: ProviderGemini},
		{key: "sk-" + strings.Repeat("0123456789abcdef", 2), want: ProviderDeepSeek},
		{key: "sk-proj-" + strings.Repeat("x", 40), want: ProviderOpenAI},
		{key: "sk-" + strings.Repeat("Ab1", 16), want: ProviderOpenAI},
		{key: "sk-" + strings.Repeat("0123456789ABCDEF", 2), want: ProviderOpenAI},
		{key: "sk-ant-admin01-" + strings.Repeat("z", 30), errPart: "Admin API keys"},
		{key: "", errPart: "needs an API key"},
		{key: "gsk_" + strings.Repeat("q", 40), errPart: "cannot detect"},
	}
	for _, tc := range cases {
		got, err := DetectProvider(tc.key)
		if tc.errPart != "" {
			if err == nil || !strings.Contains(err.Error(), tc.errPart) {
				t.Errorf("DetectProvider(%.12q...) err = %v, want error containing %q", tc.key, err, tc.errPart)
			}
			if err != nil && tc.key != "" && strings.Contains(err.Error(), strings.TrimSpace(tc.key)) {
				t.Errorf("DetectProvider error echoes the API key: %v", err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("DetectProvider(%.12q...) = %q, %v; want %q", tc.key, got, err, tc.want)
		}
	}
}

func TestResolveOpenAIEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://api.openai.com":                                   "https://api.openai.com/v1/chat/completions",
		"https://api.openai.com/v1/":                               "https://api.openai.com/v1/chat/completions",
		"https://api.deepseek.com":                                 "https://api.deepseek.com/v1/chat/completions",
		"https://generativelanguage.googleapis.com/v1beta/openai":  "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
		"https://generativelanguage.googleapis.com/v1beta/openai/": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
		"http://10.0.0.5:8000/v1":                                  "http://10.0.0.5:8000/v1/chat/completions",
		"https://llm.internal/v2beta1":                             "https://llm.internal/v2beta1/chat/completions",
		"https://proxy.example/custom/chat/completions":            "https://proxy.example/custom/chat/completions",
	}
	for in, want := range cases {
		if got := resolveOpenAIEndpoint(in); got != want {
			t.Errorf("resolveOpenAIEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewClientProviderDefaults(t *testing.T) {
	cases := []struct {
		provider, baseURL, model           string
		wantProvider, wantModel, wantEndpt string
		wantErr                            string
	}{
		{provider: "openai", wantProvider: "openai", wantModel: "gpt-4o-mini", wantEndpt: "https://api.openai.com/v1/chat/completions"},
		{provider: "gemini", wantProvider: "gemini", wantModel: "gemini-flash-latest", wantEndpt: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"},
		{provider: "deepseek", wantProvider: "deepseek", wantModel: "deepseek-chat", wantEndpt: "https://api.deepseek.com/v1/chat/completions"},
		{provider: "DeepSeek", model: "deepseek-reasoner", wantProvider: "deepseek", wantModel: "deepseek-reasoner", wantEndpt: "https://api.deepseek.com/v1/chat/completions"},
		{provider: "vllm", baseURL: "http://10.0.0.5:8000/v1", model: "qwen3", wantProvider: "vllm", wantModel: "qwen3", wantEndpt: "http://10.0.0.5:8000/v1/chat/completions"},
		{provider: "openai-compatible", baseURL: "http://10.0.0.5:8000", model: "m", wantProvider: "openai_compatible", wantModel: "m", wantEndpt: "http://10.0.0.5:8000/v1/chat/completions"},
		{provider: "anthropic", wantProvider: "anthropic", wantModel: "claude-opus-5-5"},
		{provider: "claude", model: "claude-haiku-5-5", wantProvider: "anthropic", wantModel: "claude-haiku-5-5"},
		{provider: "openai_compatible", wantErr: "requires llm.base_url"},
		{provider: "vllm", baseURL: "http://10.0.0.5:8000/v1", wantErr: "requires llm.model"},
		{provider: "mistral", wantErr: "unsupported provider"},
	}
	for _, tc := range cases {
		c, err := NewClient(core.LLMConfig{Provider: tc.provider, BaseURL: tc.baseURL, Model: tc.model}, nil, nil)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("NewClient(%q) err = %v, want %q", tc.provider, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NewClient(%q): %v", tc.provider, err)
		}
		if c.Provider() != tc.wantProvider || c.Model() != tc.wantModel {
			t.Errorf("NewClient(%q) = %s/%s, want %s/%s", tc.provider, c.Provider(), c.Model(), tc.wantProvider, tc.wantModel)
		}
		if tc.wantEndpt != "" {
			oc, ok := c.(*OpenAIClient)
			if !ok {
				t.Fatalf("NewClient(%q) returned %T, want *OpenAIClient", tc.provider, c)
			}
			if oc.endpoint != tc.wantEndpt {
				t.Errorf("NewClient(%q) endpoint = %q, want %q", tc.provider, oc.endpoint, tc.wantEndpt)
			}
		}
	}
}

func TestNewClientAutoDetectsProviderFromVaultKey(t *testing.T) {
	vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault.enc"), "auto-detect-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	cases := map[string]string{
		"sk-ant-api03-" + strings.Repeat("k", 40): ProviderAnthropic,
		"AIzaSy" + strings.Repeat("G", 33):        ProviderGemini,
		"sk-" + strings.Repeat("a1b2c3d4", 4):     ProviderDeepSeek,
		"sk-proj-" + strings.Repeat("p", 40):      ProviderOpenAI,
	}
	for key, want := range cases {
		if err := vault.Set("llm_api_key", key); err != nil {
			t.Fatalf("vault.Set: %v", err)
		}
		c, err := NewClient(core.LLMConfig{Provider: "auto", APIKeyVaultRef: "llm_api_key"}, vault, nil)
		if err != nil {
			t.Fatalf("NewClient(auto) for %s key: %v", want, err)
		}
		if c.Provider() != want {
			t.Errorf("auto-detected provider = %q, want %q", c.Provider(), want)
		}
	}

	if _, err := NewClient(core.LLMConfig{Provider: "auto"}, nil, nil); err == nil {
		t.Error("NewClient(auto) without an API key succeeded, want error")
	}
}
