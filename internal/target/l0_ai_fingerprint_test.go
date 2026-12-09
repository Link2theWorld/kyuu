package target

import (
	"strings"
	"testing"
)

func TestNormalizeAIVersion(t *testing.T) {
	for raw, want := range map[string]string{
		"1.55.3":                       "1.55.3",
		"v0.6.5":                       "0.6.5",
		" 0.6.3.post1 ":                "0.6.3.post1",
		"1.2.0-rc1":                    "1.2.0-rc1",
		"":                             "",
		"latest":                       "",
		"1.55.3\x1b[31m":               "",
		"1.2.3 <b>":                    "",
		strings.Repeat("1.", 30) + "1": "",
	} {
		if got := normalizeAIVersion(raw); got != want {
			t.Errorf("normalizeAIVersion(%q) = %q, want %q", raw, got, want)
		}
	}
}
