package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInferenceDecoyConfig_Validate(t *testing.T) {
	ok := func() InferenceDecoyConfig {
		return InferenceDecoyConfig{Enabled: true, Modes: []string{"openai", "ollama"}, Capture: "metadata"}
	}
	if err := (InferenceDecoyConfig{}).Validate(); err != nil {
		t.Fatalf("zero value: %v", err)
	}
	if err := ok().Validate(); err != nil {
		t.Fatalf("minimal: %v", err)
	}
	for name, tc := range map[string]struct {
		edit func(*InferenceDecoyConfig)
		want string // named in the error, "" for valid
	}{
		"capture missing":        {func(c *InferenceDecoyConfig) { c.Capture = "" }, "traps.inference_decoy.capture"},
		"capture unknown":        {func(c *InferenceDecoyConfig) { c.Capture = "all" }, "capture"},
		"modes missing":          {func(c *InferenceDecoyConfig) { c.Modes = nil }, "modes"},
		"mode unknown":           {func(c *InferenceDecoyConfig) { c.Modes = []string{"grpc"} }, "modes"},
		"retention over bound":   {func(c *InferenceDecoyConfig) { c.RetentionDays = 91 }, "retention_days"},
		"retention at bound":     {func(c *InferenceDecoyConfig) { c.RetentionDays = 90 }, ""},
		"retention negative":     {func(c *InferenceDecoyConfig) { c.RetentionDays = -1 }, "retention_days"},
		"request bytes small":    {func(c *InferenceDecoyConfig) { c.MaxRequestBytes = 10 }, "max_request_bytes"},
		"request bytes large":    {func(c *InferenceDecoyConfig) { c.MaxRequestBytes = 1 << 30 }, "max_request_bytes"},
		"daily bytes large":      {func(c *InferenceDecoyConfig) { c.DailyBytes = 1 << 40 }, "daily_bytes"},
		"max conns large":        {func(c *InferenceDecoyConfig) { c.MaxConns = 5000 }, "max_conns"},
		"responder unknown":      {func(c *InferenceDecoyConfig) { c.Responder = "gpt" }, "responder"},
		"llm without tokens":     {func(c *InferenceDecoyConfig) { c.Responder = "llm" }, "llm_daily_tokens"},
		"llm with tokens":        {func(c *InferenceDecoyConfig) { c.Responder, c.LLMDailyTokens = "llm", 1000 }, ""},
		"base URL not http":      {func(c *InferenceDecoyConfig) { c.PublicBaseURL = "ftp://x.example.com" }, "public_base_url"},
		"base URL with password": {func(c *InferenceDecoyConfig) { c.PublicBaseURL = "https://a:b@x.example.com" }, "public_base_url"},
		"model name":             {func(c *InferenceDecoyConfig) { c.OpenAIModels = []string{"bad name"} }, "openai_models"},
		"proxy":                  {func(c *InferenceDecoyConfig) { c.TrustedProxies = []string{"example.com"} }, "trusted_proxies"},
		"proxies":                {func(c *InferenceDecoyConfig) { c.TrustedProxies = []string{"192.0.2.1", "2001:db8::/32"} }, ""},
	} {
		c := ok()
		tc.edit(&c)
		err := c.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: %v, want an error naming %s", name, err, tc.want)
		}
	}
}

func TestInferenceDecoyConfig_BaseURLAndAddress(t *testing.T) {
	for raw, want := range map[string]string{
		"https://ai.example.com":       "https://ai.example.com",
		"https://ai.example.com/":      "https://ai.example.com",
		"https://ai.example.com/v1":    "https://ai.example.com",
		"http://192.0.2.7:8088/v1/":    "http://192.0.2.7:8088",
		"https://ai.example.com/llm/":  "https://ai.example.com/llm",
		"https://ai.example.com/?q=1":  "",
		"https://ai.example.com/#frag": "",
		"ai.example.com":               "",
	} {
		got, err := NormalizeInferenceBaseURL(raw)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("NormalizeInferenceBaseURL(%q) = %q, %v", raw, got, err)
		}
	}
	c := InferenceDecoyConfig{Enabled: true, Modes: []string{"openai"}, PublicBaseURL: "https://ai.example.com/v1", ListenAddr: "127.0.0.1:8088"}
	if c.KeyBaseURL() != "https://ai.example.com" || c.ServeAddr() != "127.0.0.1:8088" {
		t.Errorf("enabled: %q %q", c.KeyBaseURL(), c.ServeAddr())
	}
	c.Enabled = false
	if c.KeyBaseURL() != "" || c.ServeAddr() != "" {
		t.Error("a disabled service changes decoys or listens")
	}
	c.Enabled, c.Modes, c.ListenAddr = true, []string{"ollama"}, "off"
	if c.KeyBaseURL() != "" || c.ServeAddr() != "" {
		t.Error("ollama mode takes no key, and off does not listen")
	}
}

// A configuration without the section is written back without it.
func TestInferenceDecoyConfig_OmittedWhenUnset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kyuu.yaml")
	base := DefaultConfig()
	cfg := &base
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "inference_decoy") {
		t.Errorf("unset section written:\n%s", raw)
	}
	cfg.Traps.InferenceDecoy = InferenceDecoyConfig{Enabled: true, Modes: []string{"openai"}, Capture: "full", RetentionDays: 7}
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Traps.InferenceDecoy; !d.Enabled || !d.CaptureFull() || d.RetentionDays != 7 || !d.HasMode("openai") {
		t.Errorf("round trip = %+v", d)
	}
	cfg.Traps.InferenceDecoy.Capture = ""
	if err := SaveConfig(path, cfg); err == nil {
		if _, err = LoadConfig(path); err == nil {
			t.Error("a configuration without capture was accepted")
		}
	}
}
