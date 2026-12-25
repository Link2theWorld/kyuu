package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// What the owner of a website has to know stands in the plan: the file, the setting and the place.
func TestPlansForAWebsite(t *testing.T) {
	for name, c := range map[string]struct {
		template string
		evidence map[string]any
		want     []string
	}{
		// Both rules were tried with nginx 1.31 and Caddy 2.11. In Caddy, respond alone does not reach a request that a
		// handle block of the website takes.
		"the description of an API": {remediation.TemplateReconHideMetadata,
			map[string]any{"exposed_openapi_paths": []any{"/docs", "/openapi.json"}},
			[]string{"at /docs, /openapi.json.", "\nlocation ~ ^(/docs|/openapi\\.json)$ { return 404; }\n", "\n@kyuu path /docs /openapi.json\nhandle @kyuu {\n    respond 404\n}"}},
		"versions": {remediation.TemplateReconHideMetadata,
			map[string]any{"origin": "https://shop.example.com", "health_leaked_fields": []any{"commit", "version"}},
			[]string{"https://shop.example.com/health tells everybody commit, version."}},
		"source maps of Vite": {remediation.TemplateReconRemoveSourceMaps, map[string]any{"bundler": "vite"},
			[]string{"where you build it: vite.config.js: build: { sourcemap: false }", "\nlocation ~ \\.map$ { return 404; }\n", "\n@kyuu path *.map\n"}},
		"source maps of an unknown program": {remediation.TemplateReconRemoveSourceMaps, map[string]any{"bundler": ""},
			[]string{"vite.config.js", "next.config.js", "webpack.config.js: devtool: false"}},
		"a key": {remediation.TemplateReconRotateBundleKey,
			map[string]any{"key_kind": "aws_secret_key", "key_locations": []any{"/assets/index.js.map (src/pay.ts) @120", "/assets/index.js @4410"}},
			[]string{"read the key in /assets/index.js.map (src/pay.ts).", "AWS (IAM > Users > Security credentials)"}},
		"a password": {remediation.TemplateReconRotateBundleKey, map[string]any{"key_kind": "hardcoded_password", "key_locations": []any{"/app.js @7"}},
			[]string{"in /app.js.", "Replace the key or password with a new one."}},
		"keys for browsers": {remediation.TemplateReconRestrictPublicKey, map[string]any{"client_keys": []any{
			map[string]any{"key_kind": "supabase_anon_key"}, map[string]any{"key_kind": "mapbox_public_token"},
			map[string]any{"key_kind": "jwt", "key_locations": []any{"/app.js @9"}}, map[string]any{"key_kind": "unclassified_client_key", "key_name": "searchKey"}}},
			[]string{"Row Level Security", "what it needs: Mapbox.", "/app.js holds a token", "whether searchKey may"}},
		"a file with settings": {remediation.TemplateReconCleanRuntimeConfig,
			map[string]any{"config_path": "/env.js", "internal_addresses": []any{"10.0.4.12", "10.0.4.13"}, "keys_found": []any{map[string]any{"key_kind": "ai_api_key"}}},
			[]string{"the key in /env.js.", "/env.js gives everybody these internal addresses: 10.0.4.12, 10.0.4.13."}},
		"a debug page": {remediation.TemplateReconDisableDebugErrors, map[string]any{"framework": "django", "disclosure": "debug_page"},
			[]string{"Let Django tell visitors", "DEBUG = False", "replace them"}},
		"addresses in the code": {remediation.TemplateReconReviewAPIDisclosure,
			map[string]any{"admin_path_examples": []any{"/api/admin/users"}, "api_path_examples": []any{"/a", "/b", "/c", "/d", "/e"}, "internal_hostnames": []any{"db.internal.example.com"}},
			[]string{"/api/admin/users, /a, /b, /c, /d.", "db.internal.example.com"}},
	} {
		plan := remediation.Plan(nil, core.Finding{Evidence: c.evidence, Remediation: core.RemediationPlan{TemplateID: c.template}})
		var text []string
		for _, n := range plan.Before {
			text = append(text, n.Text)
		}
		for _, want := range c.want {
			if !strings.Contains(strings.Join(text, "\n\n"), want) {
				t.Errorf("%s: %q is not in the plan:\n%s", name, want, strings.Join(text, "\n\n"))
			}
		}
		if len(plan.Commands) > 0 || plan.TemplateID != c.template {
			t.Errorf("%s: plan = %+v", name, plan)
		}
	}
}
