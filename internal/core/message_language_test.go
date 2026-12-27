package core

import (
	"strings"
	"testing"
)

func TestMessageLanguage(t *testing.T) {
	for tag, want := range map[string]string{"": "en", "en": "en", "zh-cn": "zh-CN", "zh": "zh-CN", " ko ": "ko", "JA": "ja", "fr": "", "zh-TW": ""} {
		if got := MessageLanguage(tag); got != want {
			t.Errorf("MessageLanguage(%q) = %q, want %q", tag, got, want)
		}
		cfg := DefaultConfig()
		cfg.ApplyDefaults()
		cfg.Notifiers.Language = tag
		err := cfg.Validate()
		if want == "" && (err == nil || !strings.Contains(err.Error(), "en, zh-CN, ko, ja")) || want != "" && err != nil {
			t.Errorf("language %q: %v", tag, err)
		}
	}
}
