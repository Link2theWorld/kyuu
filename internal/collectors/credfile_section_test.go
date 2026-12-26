package collectors_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCollectorOutputCredentialSection(t *testing.T) {
	raw := strings.Join([]string{
		"===KYUU_META===",
		"host=host-a",
		"collected_at=2026-12-09T12:00:00Z",
		"===KYUU_SECTION:credential_files===",
		"scan|root",
		"dir|/root|0700|0|0|4096|1780000000",
		"dir|/root/.codex|0700|0|0|4096|1780000000",
		"file|/root/.codex/auth.json|codex_cli|root|0600|0|0|512|1780000000",
		"entry|/root/.codex/auth.json|3|inline|jwt|tokens.access_token|sha256:0123456789abcdef",
		"entry|/root/.codex/auth.json|4|inline|other|tokens.refresh_token|sk-" + "live-smuggled-value-000000000000",
		"end|/root/.codex/auth.json",
		"===KYUU_END===",
	}, "\n")
	facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "host-a", Type: core.TargetTypeSSH}, raw)
	if err != nil {
		t.Fatal(err)
	}
	var found *core.Fact
	for i := range facts {
		if facts[i].Kind == "secret.credential_file" {
			found = &facts[i]
		}
	}
	if found == nil || found.Key != "/root/.codex/auth.json" || found.Data["scan_mode"] != "root" || found.Data["inline_count"] != 2 {
		t.Fatalf("credential fact: %+v", found)
	}
	for _, f := range facts {
		for _, v := range f.Data {
			if strings.Contains(strings.ToLower(toString(v)), "smuggled") {
				t.Fatal("value from the section reached a fact")
			}
		}
	}
}

func toString(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case []any:
		var b strings.Builder
		for _, x := range tv {
			b.WriteString(toString(x))
		}
		return b.String()
	case map[string]any:
		var b strings.Builder
		for _, x := range tv {
			b.WriteString(toString(x))
		}
		return b.String()
	}
	return ""
}
