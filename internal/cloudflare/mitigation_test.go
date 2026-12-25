package cloudflare

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestDraftsMatchTheAttack(t *testing.T) {
	draft, err := GenerateMitigationFromSpec(MitigationSpec{Service: "legacy-web", CVE: "CVE-2026-4100"})
	if err != nil {
		t.Fatal(err)
	}
	// Caddy matches path_regexp against a path that no longer has the dots, and header_regexp takes the name of a header
	// before the expression.
	for _, want := range []string{"vars_regexp traversal {http.request.orig_uri} (?i)", "header_regexp injection User-Agent (?i)"} {
		if !strings.Contains(draft.CaddySnippet, want) {
			t.Errorf("the draft for Caddy does not hold %q:\n%s", want, draft.CaddySnippet)
		}
	}
}

func TestVirtualPatchIsMadeOnTheWebsite(t *testing.T) {
	f := core.Finding{Title: "Path traversal in legacy-web 1.2.0 (CVE-2026-4100)", Asset: core.Asset{Name: "legacy-web"}, Vuln: &core.VulnIntel{CVE: "CVE-2026-4100"}}
	f.SetEvidence(map[string]any{"hostname": "app.example.com"})
	plan, err := NewVirtualPatchTemplate().Render(f, nil)
	if err != nil || plan.TemplateID != TemplateVirtualPatchID || len(plan.Commands) > 0 || len(plan.Before) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	for _, want := range []string{"dash.cloudflare.com → app.example.com → Security → Security rules", `(http.host eq "app.example.com" and `, "Managed Challenge"} {
		if !strings.Contains(plan.Before[0].Text, want) {
			t.Errorf("the plan does not say %q: %s", want, plan.Before[0].Text)
		}
	}
}
