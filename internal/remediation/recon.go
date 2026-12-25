package remediation

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// The plans in this file are for what a website tells everybody who opens it. The change belongs in the code of the
// website, in the program behind it or with the provider of a key. The plans say where, and have no commands.

// webKey is a kind of key in the code of a website. place is where its provider replaces or limits it. This is a list
// and no map by kind: kyuu audit reads "..._api_key": "text" in a source file as a hardcoded credential.
type webKey struct{ kind, label, place string }

const googleKeys = "Google Cloud (APIs & Services > Credentials)"

var webKeys = []webKey{
	{"supabase_service_role_key", "Supabase service_role key", "Supabase (Project Settings > API Keys)"},
	{"supabase_secret_key", "Supabase secret key", "Supabase (Project Settings > API Keys)"},
	{"stripe_api_key", "Stripe or Clerk secret key", "Stripe (Developers > API keys), Clerk (API keys)"},
	{"ai_api_key", "AI provider API key", ""},
	{"gemini_api_key", "Gemini API key", googleKeys},
	{"aws_access_key", "AWS access key ID", "AWS (IAM > Users > Security credentials)"},
	{"aws_secret_key", "AWS secret access key", "AWS (IAM > Users > Security credentials)"},
	{"pem_private_key", "private key", ""},
	{"database_connection_uri", "database connection string", ""},
	{"github_token", "GitHub token", "GitHub (Settings > Developer settings)"},
	{"gitlab_token", "GitLab token", "GitLab"},
	{"npm_token", "npm token", "npm"},
	{"slack_token", "Slack token or webhook", "Slack"},
	{"sendgrid_api_key", "SendGrid API key", "SendGrid"},
	{"google_oauth_client_secret", "Google OAuth client secret", googleKeys},
	{"posthog_personal_api_key", "PostHog personal API key", "PostHog"},
	{"mapbox_secret_token", "Mapbox secret token", "Mapbox"},
	{"recaptcha_secret_key", "reCAPTCHA secret key", "Google reCAPTCHA"},
	{"hardcoded_password", "hardcoded password", ""},
	{"long_lived_jwt_secret", "JWT signing secret", ""},
	{"static_secret", "hardcoded secret", ""},
	{"api_secret", "API secret", ""},

	// Made for browsers. The others of this kind, such as those of Stripe and Sentry, only tell the provider which
	// website it is.
	{"supabase_anon_key", "Supabase anon key", ""},
	{"supabase_publishable_key", "Supabase publishable key", ""},
	{"firebase_web_api_key", "Firebase web API key", googleKeys},
	{"google_maps_browser_key", "Google Maps browser key", googleKeys},
	{"google_api_key", "Google API key", googleKeys},
	{"mapbox_public_token", "Mapbox public token", "Mapbox"},
	{"jwt", "JSON Web Token", ""},
	{"unclassified_client_key", "Unclassified client key", ""},
}

func webKeyOf(kind string) (webKey, bool) {
	i := slices.IndexFunc(webKeys, func(k webKey) bool { return k.kind == kind })
	if i < 0 {
		return webKey{kind: kind, label: strings.ReplaceAll(kind, "_", " ")}, false
	}
	return webKeys[i], true
}

// WebKeyLabel names a kind of key in the code of a website. known is false for keys that ask nothing of the owner.
func WebKeyLabel(kind string) (label string, known bool) {
	k, known := webKeyOf(kind)
	return k.label, known
}

func renderBundleKey(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	return core.RemediationPlan{TemplateID: TemplateReconRotateBundleKey, Before: []core.PlanNote{
		note("web_key_out", "file", firstPlace(f.Evidence)), note("web_key_prefix"), replaceWebKey(f.Evidence), note("clear_cache"),
	}}, nil
}

// firstPlace is the first file that holds the key of a record.
func firstPlace(record map[string]any) string {
	at := sliceFromEvidence(record, "key_locations")
	if len(at) == 0 {
		return ""
	}
	file, _, _ := strings.Cut(at[0], " @")
	return sanitizeParam(file)
}

func replaceWebKey(record map[string]any) core.PlanNote {
	if k, _ := webKeyOf(stringFromEvidence(record, "key_kind")); k.place != "" {
		return note("web_key_new", "place", k.place)
	}
	return note("web_key_new_any")
}

func renderPublicKeys(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	plan := core.RemediationPlan{TemplateID: TemplateReconRestrictPublicKey}
	for _, record := range mapsFromEvidence(f.Evidence, "client_keys") {
		k, _ := webKeyOf(stringFromEvidence(record, "key_kind"))
		switch k.kind {
		case "supabase_anon_key", "supabase_publishable_key":
			plan.Before = appendNote(plan.Before, note("web_key_supabase"))
		case "firebase_web_api_key":
			plan.Before = appendNote(plan.Before, note("web_key_firebase"))
			plan.Before = appendNote(plan.Before, note("web_key_limit", "place", k.place))
		case "jwt":
			plan.Before = appendNote(plan.Before, note("web_key_login", "file", firstPlace(record)))
		case "unclassified_client_key":
			plan.Before = appendNote(plan.Before, note("web_key_ask", "name", sanitizeParam(stringFromEvidence(record, "key_name"))))
		default:
			plan.Before = appendNote(plan.Before, note("web_key_limit", "place", k.place))
		}
	}
	return plan, nil
}

func renderRuntimeConfig(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	ev := f.Evidence
	file := sanitizeParam(stringFromEvidence(ev, "config_path"))
	plan := core.RemediationPlan{TemplateID: TemplateReconCleanRuntimeConfig}
	if keys := mapsFromEvidence(ev, "keys_found"); len(keys) > 0 {
		plan.Before = append(plan.Before, note("web_key_out", "file", file))
		for _, record := range keys {
			plan.Before = appendNote(plan.Before, replaceWebKey(record))
		}
	}
	if at := sliceFromEvidence(ev, "internal_addresses"); len(at) > 0 {
		plan.Before = append(plan.Before, note("config_addresses", "file", file, "addresses", sanitizeParam(strings.Join(at, ", "))))
	}
	plan.Before = append(plan.Before, note("clear_cache"))
	return plan, nil
}

// appendNote leaves out what the plan says already.
func appendNote(notes []core.PlanNote, n core.PlanNote) []core.PlanNote {
	if slices.ContainsFunc(notes, func(o core.PlanNote) bool { return o.Text == n.Text }) {
		return notes
	}
	return append(notes, n)
}

// sourceMapSettings keep source maps out of a website, by the program that builds it. The names were checked against
// the documentation of the vendors in 2026-12.
var sourceMapSettings = []struct{ bundler, setting string }{
	{"vite", "vite.config.js: build: { sourcemap: false }"},
	{"next", "next.config.js: productionBrowserSourceMaps: false"},
	{"nuxt", "nuxt.config.ts: sourcemap: { client: false }"},
	{"angular", `angular.json (production): "sourceMap": false`},
	{"create-react-app", "GENERATE_SOURCEMAP=false npm run build"},
	{"webpack", "webpack.config.js: devtool: false"},
	{"rollup", "rollup.config.js: output: { sourcemap: false }"},
	{"parcel", "parcel build --no-source-maps"},
}

func renderSourceMaps(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	bundler, all := stringFromEvidence(f.Evidence, "bundler"), ""
	setting := ""
	for _, s := range sourceMapSettings {
		all += "\n" + s.setting
		if s.bundler == bundler {
			setting = s.setting
		}
	}
	return core.RemediationPlan{TemplateID: TemplateReconRemoveSourceMaps, Before: []core.PlanNote{
		note("maps_off", "setting", cmp.Or(setting, all)), note("maps_upload"), refuseAtServer(`\.map$`, "*.map"), note("clear_cache"),
	}}, nil
}

// refuseAtServer is for the time until the program is changed.
func refuseAtServer(expression, paths string) core.PlanNote {
	return note("refuse_at_server",
		"nginx", "\nlocation ~ "+expression+" { return 404; }\n",
		"caddy", "\n@kyuu path "+paths+"\nhandle @kyuu {\n    respond 404\n}")
}

func renderPublicDocs(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	ev := f.Evidence
	plan := core.RemediationPlan{TemplateID: TemplateReconHideMetadata}
	if docs := sliceFromEvidence(ev, "exposed_openapi_paths"); len(docs) > 0 {
		quoted := make([]string, len(docs))
		for i, p := range docs {
			quoted[i] = regexp.QuoteMeta(p)
		}
		plan.Before = append(plan.Before,
			note("docs_off", "paths", sanitizeParam(strings.Join(docs, ", ")), "setting", "FastAPI(docs_url=None, redoc_url=None, openapi_url=None)"),
			refuseAtServer("^("+strings.Join(quoted, "|")+")$", strings.Join(docs, " ")))
	}
	if fields := sliceFromEvidence(ev, "health_leaked_fields"); len(fields) > 0 {
		plan.Before = append(plan.Before, note("health_short", "url", sanitizeParam(stringFromEvidence(ev, "origin")+"/health"), "fields", sanitizeParam(strings.Join(fields, ", "))))
	}
	return plan, nil
}

// webFramework is a program that answers with an error page of its own. quiet are the settings that keep the details
// out of it.
type webFramework struct{ name, quiet string }

var webFrameworks = map[string]webFramework{
	"aspnet":      {"ASP.NET", "web.config: <customErrors mode=\"On\" />, <compilation debug=\"false\" />"},
	"aspnet_core": {"ASP.NET Core", "ASPNETCORE_ENVIRONMENT=Production"},
	"django":      {"Django", "settings.py: DEBUG = False, ALLOWED_HOSTS = [...]"},
	"dotnet":      {".NET", "ASPNETCORE_ENVIRONMENT=Production"},
	"express":     {"Express", "NODE_ENV=production"},
	"flask":       {"Flask", "FLASK_DEBUG=0, app.run(debug=False)"},
	"go":          {name: "Go"},
	"java":        {"Java", "Tomcat, server.xml: <Valve className=\"org.apache.catalina.valves.ErrorReportValve\" showReport=\"false\" showServerInfo=\"false\" />"},
	"laravel":     {"Laravel", ".env: APP_ENV=production, APP_DEBUG=false\nphp artisan config:cache"},
	"node":        {"Node.js", "NODE_ENV=production"},
	"php":         {"PHP", "php.ini: display_errors = Off, log_errors = On"},
	"python":      {name: "Python"},
	"rails":       {"Rails", "RAILS_ENV=production, config.consider_all_requests_local = false"},
	"ruby":        {name: "Ruby"},
	"spring":      {"Spring", "application.properties: server.error.include-stacktrace=never, server.error.include-message=never\nSpring Boot 4: spring.web.error.include-stacktrace=never, spring.web.error.include-message=never"},
	"starlette":   {"Starlette", "Starlette(debug=False), FastAPI(debug=False)"},
	"symfony":     {"Symfony", ".env: APP_ENV=prod, APP_DEBUG=0\nphp bin/console cache:clear"},
	"werkzeug":    {"Werkzeug", "FLASK_DEBUG=0, app.run(debug=False)"},
}

// WebFrameworkName is the program that an error page gives away.
func WebFrameworkName(id string) string { return cmp.Or(webFrameworks[id].name, "Application") }

func renderErrorPage(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	off := note("errors_off_any")
	if w := webFrameworks[stringFromEvidence(f.Evidence, "framework")]; w.quiet != "" {
		off = note("errors_off", "name", w.name, "setting", w.quiet)
	}
	plan := core.RemediationPlan{TemplateID: TemplateReconDisableDebugErrors, Before: []core.PlanNote{off}}
	if stringFromEvidence(f.Evidence, "disclosure") == "debug_page" {
		plan.Before = append(plan.Before, note("errors_seen"))
	}
	return plan, nil
}

func renderAPIPaths(f core.Finding, _ map[string]string) (core.RemediationPlan, error) {
	ev := f.Evidence
	plan := core.RemediationPlan{TemplateID: TemplateReconReviewAPIDisclosure}
	paths := slices.Concat(sliceFromEvidence(ev, "admin_path_examples"), sliceFromEvidence(ev, "api_path_examples"))
	if len(paths) > 0 {
		plan.Before = append(plan.Before, note("paths_login", "paths", sanitizeParam(strings.Join(paths[:min(len(paths), 5)], ", "))))
	}
	if names := sliceFromEvidence(ev, "internal_hostnames"); len(names) > 0 {
		plan.Before = append(plan.Before, note("names_out", "names", sanitizeParam(strings.Join(names, ", "))))
	}
	return plan, nil
}
