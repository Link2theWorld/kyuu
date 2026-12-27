package llm

import (
	"errors"
	"regexp"
	"strings"
)

// Provider identifiers accepted in llm.provider.
const (
	ProviderAuto             = "auto"
	ProviderAnthropic        = "anthropic"
	ProviderOpenAI           = "openai"
	ProviderGemini           = "gemini"
	ProviderDeepSeek         = "deepseek"
	ProviderOpenAICompatible = "openai_compatible"
	ProviderVLLM             = "vllm"
	ProviderOllama           = "ollama"
	ProviderClaudeCode       = "claude-code"
	ProviderCodex            = "codex"
	ProviderAntigravity      = "antigravity"
)

const (
	defaultDeepSeekBaseURL = "https://api.deepseek.com"
	defaultDeepSeekModel   = "deepseek-flash" // DeepSeek and Google move these two names to their newest model
	defaultGeminiBaseURL   = "https://generativelanguage.googleapis.com/v1beta/openai"
	defaultGeminiModel     = "gemini-flash-latest"
)

// openAICompatibleDefaults lists the base URL and model used when llm.base_url or llm.model is empty.
// An empty value means the setting is required for that provider.
var openAICompatibleDefaults = map[string]struct{ baseURL, model string }{
	ProviderOpenAI:           {defaultOpenAIBaseURL, defaultOpenAIModel},
	ProviderGemini:           {defaultGeminiBaseURL, defaultGeminiModel},
	ProviderDeepSeek:         {defaultDeepSeekBaseURL, defaultDeepSeekModel},
	ProviderOpenAICompatible: {"", ""},
	ProviderVLLM:             {"", ""},
}

var providerAliases = map[string]string{
	"claude":            ProviderAnthropic,
	"agy":               ProviderAntigravity,
	"antigravity-cli":   ProviderAntigravity,
	"codex-cli":         ProviderCodex,
	"openai-compatible": ProviderOpenAICompatible,
}

// SupportedProviders lists every llm.provider value KYUU accepts, excluding "none".
func SupportedProviders() []string {
	return []string{
		ProviderAuto, ProviderAnthropic, ProviderOpenAI, ProviderGemini, ProviderDeepSeek,
		ProviderOpenAICompatible, ProviderVLLM, ProviderOllama,
		ProviderClaudeCode, ProviderCodex, ProviderAntigravity,
	}
}

// NormalizeProvider lowercases a provider name and resolves aliases such as "claude".
func NormalizeProvider(name string) string {
	p := strings.ToLower(strings.TrimSpace(name))
	if alias, ok := providerAliases[p]; ok {
		return alias
	}
	return p
}

// IsSupportedProvider reports whether name (after normalization) is an accepted llm.provider value other than "none".
func IsSupportedProvider(name string) bool {
	p := NormalizeProvider(name)
	for _, s := range SupportedProviders() {
		if p == s {
			return true
		}
	}
	return false
}

var deepSeekKeyPattern = regexp.MustCompile(`^sk-[0-9a-f]{32}$`)

// DetectProvider infers the provider from the API key format alone.
// It never sends the key anywhere, so a key is only ever used with the provider that issued it.
func DetectProvider(apiKey string) (string, error) {
	key := strings.TrimSpace(apiKey)
	switch {
	case key == "":
		return "", errors.New("llm: provider auto needs an API key; for a local model set llm.provider to ollama")
	case strings.HasPrefix(key, "sk-ant-admin"):
		return "", errors.New("llm: Anthropic Admin API keys cannot call the Messages API; use a regular API key")
	case strings.HasPrefix(key, "sk-ant-"):
		return ProviderAnthropic, nil
	case strings.HasPrefix(key, "AIza"):
		return ProviderGemini, nil
	case deepSeekKeyPattern.MatchString(key):
		return ProviderDeepSeek, nil
	case strings.HasPrefix(key, "sk-"):
		return ProviderOpenAI, nil
	default:
		return "", errors.New("llm: cannot detect the provider from this API key; set llm.provider (and llm.base_url for self-hosted endpoints)")
	}
}
