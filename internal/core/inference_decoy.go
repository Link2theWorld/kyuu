package core

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Protocol modes of the decoy inference service (traps.inference_decoy.modes).
const (
	InferenceModeOpenAI = "openai"
	InferenceModeOllama = "ollama"
)

// Capture levels of the decoy inference service (traps.inference_decoy.capture).
const (
	InferenceCaptureMetadata = "metadata"
	InferenceCaptureFull     = "full"
)

// Responders of the decoy inference service (traps.inference_decoy.responder).
const (
	InferenceResponderBuiltin = "builtin"
	InferenceResponderLLM     = "llm"
)

const (
	// SignalDecoyInferenceUsed marks a trap event in which a prompt or an embedding input was sent to the
	// decoy inference service, as opposed to a key check or a model listing.
	SignalDecoyInferenceUsed = "decoy_inference_used"
	// InferenceEventHeader is the trap event header set by KYUU on requests answered by the decoy inference
	// service. Client headers in the kyuu.* namespace are dropped before it is set.
	InferenceEventHeader = "kyuu.inference"
	// InferenceStageProbe is an event for a key check, a model listing, or another request without a prompt.
	InferenceStageProbe = "probe"
	// InferenceStageCall is an event for a request with an issued key to a path that is not an inference
	// endpoint, such as the management API of an LLM gateway.
	InferenceStageCall = "call"
	// InferenceStageUsed is an event for a request that carried a prompt or an embedding input.
	InferenceStageUsed = "used"
)

// Defaults and bounds of the decoy inference service.
const (
	DefaultInferenceRetentionDays   = 14
	MaxInferenceRetentionDays       = 90
	DefaultInferenceMaxRequestBytes = 1 << 20
	MinInferenceMaxRequestBytes     = 4 << 10
	MaxInferenceMaxRequestBytes     = 8 << 20
	DefaultInferenceDailyBytes      = 16 << 20
	MaxInferenceDailyBytes          = 1 << 30
	DefaultInferenceMaxConns        = 32
	MaxInferenceMaxConns            = 1024
	maxInferenceModels              = 32
)

// InferenceDecoyConfig configures the decoy inference service (`kyuu trap inference listen`, `kyuu serve`):
// an HTTP service that answers like an OpenAI-compatible server and like Ollama, so the use of a stolen
// decoy key is recorded. Off by default.
type InferenceDecoyConfig struct {
	Enabled bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	// ListenAddr starts the service inside kyuu serve when set. Empty or "off" leaves it to another host or
	// to `kyuu trap inference listen`.
	ListenAddr string `json:"listen_addr,omitempty" yaml:"listen_addr,omitempty"`
	// PublicBaseURL is the address written into OpenAI and LLM gateway decoys, without /v1. Empty keeps the
	// trap callback URL.
	PublicBaseURL string `json:"public_base_url,omitempty" yaml:"public_base_url,omitempty"`
	// Modes lists the protocols to answer: openai, ollama. Required.
	Modes []string `json:"modes,omitempty" yaml:"modes,omitempty"`
	// Capture is required: metadata or full.
	// full: requests may contain data stolen from third parties; stored encrypted and deleted after
	// retention_days.
	Capture string `json:"capture,omitempty" yaml:"capture,omitempty"`
	// RetentionDays bounds how long captures are kept (default 14, maximum 90).
	RetentionDays int `json:"retention_days,omitempty" yaml:"retention_days,omitempty"`
	// MaxRequestBytes bounds one request body (default 1 MiB, maximum 8 MiB).
	MaxRequestBytes int64 `json:"max_request_bytes,omitempty" yaml:"max_request_bytes,omitempty"`
	// DailyBytes bounds the request bodies stored per UTC day (default 16 MiB). When it is used up the
	// service keeps answering and stores metadata only.
	DailyBytes int64 `json:"daily_bytes,omitempty" yaml:"daily_bytes,omitempty"`
	// MaxConns bounds concurrent connections (default 32).
	MaxConns int `json:"max_conns,omitempty" yaml:"max_conns,omitempty"`
	// Responder is builtin (default: no model, no network) or llm.
	// llm: spends tokens, and sends the intruder's prompts, which can include third-party data, to the
	// configured model provider.
	Responder string `json:"responder,omitempty" yaml:"responder,omitempty"`
	// LLMDailyTokens bounds the tokens spent per UTC day by responder llm. Required with responder llm.
	LLMDailyTokens int `json:"llm_daily_tokens,omitempty" yaml:"llm_daily_tokens,omitempty"`
	// OpenAIModels and OllamaModels replace the built-in model lists.
	OpenAIModels []string `json:"openai_models,omitempty" yaml:"openai_models,omitempty"`
	OllamaModels []string `json:"ollama_models,omitempty" yaml:"ollama_models,omitempty"`
	// TrustedProxies lists the CIDRs of reverse proxies in front of the service. The client address is read
	// from X-Forwarded-For only on connections from these networks.
	TrustedProxies []string `json:"trusted_proxies,omitempty" yaml:"trusted_proxies,omitempty"`
}

// HasMode reports whether mode is configured.
func (c InferenceDecoyConfig) HasMode(mode string) bool {
	for _, m := range c.Modes {
		if strings.EqualFold(strings.TrimSpace(m), mode) {
			return true
		}
	}
	return false
}

// CaptureFull reports whether request bodies are stored.
func (c InferenceDecoyConfig) CaptureFull() bool {
	return strings.EqualFold(strings.TrimSpace(c.Capture), InferenceCaptureFull)
}

// UsesLLM reports whether answers come from the configured model provider.
func (c InferenceDecoyConfig) UsesLLM() bool {
	return strings.EqualFold(strings.TrimSpace(c.Responder), InferenceResponderLLM)
}

// ServeAddr returns the address kyuu serve listens on, or "" when the service does not run there.
func (c InferenceDecoyConfig) ServeAddr() string {
	addr := strings.TrimSpace(c.ListenAddr)
	if !c.Enabled || strings.EqualFold(addr, "off") {
		return ""
	}
	return addr
}

// KeyBaseURL returns the base URL (without /v1) for OpenAI and LLM gateway decoy keys, or "" when decoys
// keep the trap callback URL.
func (c InferenceDecoyConfig) KeyBaseURL() string {
	if !c.Enabled || !c.HasMode(InferenceModeOpenAI) || strings.TrimSpace(c.PublicBaseURL) == "" {
		return ""
	}
	base, err := NormalizeInferenceBaseURL(c.PublicBaseURL)
	if err != nil {
		return ""
	}
	return base
}

// WithDefaults returns c with unset limits replaced by their defaults.
func (c InferenceDecoyConfig) WithDefaults() InferenceDecoyConfig {
	if c.RetentionDays <= 0 {
		c.RetentionDays = DefaultInferenceRetentionDays
	}
	if c.MaxRequestBytes <= 0 {
		c.MaxRequestBytes = DefaultInferenceMaxRequestBytes
	}
	if c.DailyBytes <= 0 {
		c.DailyBytes = DefaultInferenceDailyBytes
	}
	if c.MaxConns <= 0 {
		c.MaxConns = DefaultInferenceMaxConns
	}
	if strings.TrimSpace(c.Responder) == "" {
		c.Responder = InferenceResponderBuiltin
	}
	return c
}

// NormalizeInferenceBaseURL validates raw and strips a trailing slash and a trailing /v1.
func NormalizeInferenceBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(trimmed, " \t\r\n\"'`<>\\") {
		return "", fmt.Errorf("core: traps.inference_decoy.public_base_url %q must be an http or https URL without credentials, query, or fragment", raw)
	}
	base := strings.TrimRight(trimmed, "/")
	return strings.TrimRight(strings.TrimSuffix(base, "/v1"), "/"), nil
}

// Validate checks the section. Set values are checked even when the service is off; the required choices
// (modes, capture, and llm_daily_tokens with responder llm) only when it is on.
func (c InferenceDecoyConfig) Validate() error {
	const section = "core: traps.inference_decoy."
	for _, m := range c.Modes {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case InferenceModeOpenAI, InferenceModeOllama:
		default:
			return fmt.Errorf(section+"modes %q must be openai or ollama", m)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Capture)) {
	case "":
		if c.Enabled {
			return fmt.Errorf(section + "capture is required: metadata or full")
		}
	case InferenceCaptureMetadata, InferenceCaptureFull:
	default:
		return fmt.Errorf(section+"capture %q must be metadata or full", c.Capture)
	}
	if c.Enabled && len(c.Modes) == 0 {
		return fmt.Errorf(section + "modes is required: openai, ollama, or both")
	}
	if c.RetentionDays < 0 || c.RetentionDays > MaxInferenceRetentionDays {
		return fmt.Errorf(section+"retention_days %d must be between 1 and %d", c.RetentionDays, MaxInferenceRetentionDays)
	}
	if c.MaxRequestBytes != 0 && (c.MaxRequestBytes < MinInferenceMaxRequestBytes || c.MaxRequestBytes > MaxInferenceMaxRequestBytes) {
		return fmt.Errorf(section+"max_request_bytes %d must be between %d and %d", c.MaxRequestBytes, MinInferenceMaxRequestBytes, MaxInferenceMaxRequestBytes)
	}
	if c.DailyBytes < 0 || c.DailyBytes > MaxInferenceDailyBytes {
		return fmt.Errorf(section+"daily_bytes %d must be between 1 and %d", c.DailyBytes, MaxInferenceDailyBytes)
	}
	if c.MaxConns < 0 || c.MaxConns > MaxInferenceMaxConns {
		return fmt.Errorf(section+"max_conns %d must be between 1 and %d", c.MaxConns, MaxInferenceMaxConns)
	}
	switch strings.ToLower(strings.TrimSpace(c.Responder)) {
	case "", InferenceResponderBuiltin:
	case InferenceResponderLLM:
		if c.Enabled && c.LLMDailyTokens <= 0 {
			return fmt.Errorf(section + "llm_daily_tokens is required with responder llm")
		}
	default:
		return fmt.Errorf(section+"responder %q must be builtin or llm", c.Responder)
	}
	if c.LLMDailyTokens < 0 {
		return fmt.Errorf(section+"llm_daily_tokens %d must be positive", c.LLMDailyTokens)
	}
	if strings.TrimSpace(c.PublicBaseURL) != "" {
		if _, err := NormalizeInferenceBaseURL(c.PublicBaseURL); err != nil {
			return err
		}
	}
	for field, models := range map[string][]string{"openai_models": c.OpenAIModels, "ollama_models": c.OllamaModels} {
		if len(models) > maxInferenceModels {
			return fmt.Errorf(section+"%s lists %d models, maximum %d", field, len(models), maxInferenceModels)
		}
		for _, m := range models {
			if !validInferenceModelName(m) {
				return fmt.Errorf(section+"%s %q is not a model name", field, m)
			}
		}
	}
	for _, cidr := range c.TrustedProxies {
		if _, err := ParseInferenceProxy(cidr); err != nil {
			return fmt.Errorf(section+"trusted_proxies %q must be an IP address or CIDR", cidr)
		}
	}
	return nil
}

// ParseInferenceProxy parses an IP address or a CIDR from trusted_proxies.
func ParseInferenceProxy(raw string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(raw)
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

func validInferenceModelName(name string) bool {
	if name == "" || len(name) > 96 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && strings.IndexByte("._:/-", c) >= 0:
		default:
			return false
		}
	}
	return true
}
