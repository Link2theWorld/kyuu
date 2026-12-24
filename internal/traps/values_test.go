package traps

import (
	"context"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// Fixtures use documentation names only (RFC 2606 / RFC 5737 / RFC 3849).
const (
	testListenerHost = "listener.example.com"
	testCallbackBase = "https://canary.example.com"
)

var testValuesHMAC = []byte("kyuu-test-values-hmac-secret-0001")

// envValue returns the value of KEY in KEY=VALUE lines separated by sep.
func envValue(t *testing.T, content, sep, key string) string {
	t.Helper()
	for _, line := range strings.Split(content, sep) {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return v
		}
	}
	t.Fatalf("%s not found in:\n%s", key, content)
	return ""
}

// parseDatabaseURL splits a postgres:// decoy URL into user, password, host:port, and database path.
func parseDatabaseURL(t *testing.T, raw string) (user, password, hostPort, dbPath string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "postgres" || u.User == nil {
		t.Fatalf("invalid DATABASE_URL %q: %v", raw, err)
	}
	password, _ = u.User.Password()
	return u.User.Username(), password, u.Host, u.Path
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func bundleFile(t *testing.T, bundle *core.TrapBundle, suffix string) core.TrapBundleFile {
	t.Helper()
	for _, f := range bundle.Files {
		if strings.HasSuffix(f.Path, suffix) {
			return f
		}
	}
	t.Fatalf("no bundle file with suffix %q", suffix)
	return core.TrapBundleFile{}
}

func TestParseValueKinds_CanonicalOrderAliasesAndListenerRequirement(t *testing.T) {
	got, err := ParseValueKinds(" smtp,DATABASE_URL, openai ,http,smtp,litellm")
	if err != nil {
		t.Fatalf("ParseValueKinds: %v", err)
	}
	want := []string{ValueKindHTTP, ValueKindOpenAI, ValueKindLLMGateway, ValueKindPostgres, ValueKindSMTP}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseValueKinds = %v, want %v", got, want)
	}
	if _, err := ParseValueKinds("http,ftp"); err == nil {
		t.Fatal("expected error for unknown value kind")
	}

	kinds, target, err := resolveValueKinds(nil)
	if err != nil || !reflect.DeepEqual(kinds, []string{ValueKindHTTP}) || target.known() {
		t.Fatalf("default value kinds = %v %+v %v, want [http] without listener", kinds, target, err)
	}
	for _, params := range []map[string]string{
		{paramValueKinds: "postgres"},
		{paramValueKinds: "smtp"},
		{paramValueKinds: "smtp", paramListenerHost: "bad host"},
		{paramValueKinds: "postgres", paramListenerHost: testListenerHost, paramPostgresPort: "70000"},
	} {
		if _, _, err := resolveValueKinds(params); err == nil {
			t.Errorf("resolveValueKinds(%v) succeeded, want error", params)
		}
	}
	kinds, target, err = resolveValueKinds(map[string]string{paramValueKinds: "smtp,postgres", paramListenerHost: "2001:db8::25", paramSMTPPort: "2525"})
	if err != nil {
		t.Fatalf("resolveValueKinds with IPv6 listener: %v", err)
	}
	if !reflect.DeepEqual(kinds, []string{ValueKindPostgres, ValueKindSMTP}) || target.postgresEndpoint() != "[2001:db8::25]:5432" || target.smtpEndpoint() != "[2001:db8::25]:2525" {
		t.Fatalf("unexpected kinds/target: %v %+v", kinds, target)
	}
	if uri := target.postgresURI("u", "p"); uri != "postgres://u:p@[2001:db8::25]:5432/app_prod" {
		t.Fatalf("IPv6 postgres URI = %q", uri)
	}
}

func TestFakeEnv_DefaultOutputHasOnlyHTTPValues(t *testing.T) {
	issued, files, err := FakeEnvPlugin{}.Issue(core.TrapSpec{
		PluginID:    PluginIDFakeEnv,
		Host:        "host-01",
		Location:    "/srv/app/.env.bak",
		CallbackURL: testCallbackBase,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(files[0].Content, "\n"), "\n")
	wantPrefixes := []string{
		"# Production backup environment configuration (",
		"APP_ENV=production",
		"INTERNAL_VAULT_ENDPOINT=" + testCallbackBase + CallbackPath("internal", issued.TokenID),
		"INTERNAL_VAULT_API_KEY=",
		"INTERNAL_BILLING_SYNC_URL=" + testCallbackBase + CallbackPath("internal", issued.TokenID) + "/sync",
	}
	if len(lines) != len(wantPrefixes) {
		t.Fatalf("default fake_env has %d lines, want %d:\n%s", len(lines), len(wantPrefixes), files[0].Content)
	}
	for i, prefix := range wantPrefixes {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Errorf("line %d = %q, want prefix %q", i+1, lines[i], prefix)
		}
	}
	if _, ok := issued.Metadata["value_kinds"]; ok {
		t.Errorf("http-only trap must keep its original metadata, got value_kinds=%q", issued.Metadata["value_kinds"])
	}
	key := envValue(t, files[0].Content, "\n", "INTERNAL_VAULT_API_KEY")
	if issued.Metadata["credential_sha256"] != sha256HexString(key) || issued.Metadata["credential_var"] != "INTERNAL_VAULT_API_KEY" {
		t.Errorf("unexpected http metadata: %v", issued.Metadata)
	}
}

func TestFakeEnv_ValueKinds_TaggedPerPlacementAndHashedInMetadata(t *testing.T) {
	spec := func(location string) core.TrapSpec {
		return core.TrapSpec{
			PluginID:    PluginIDFakeEnv,
			Host:        "host-01",
			Location:    location,
			CallbackURL: testCallbackBase,
			Params: map[string]string{
				paramValueKinds:   "http,openai,llm_gateway,postgres,smtp",
				paramListenerHost: testListenerHost,
			},
		}
	}
	issued, files, err := FakeEnvPlugin{}.Issue(spec("/srv/app/.env.bak"))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	content := files[0].Content

	pgUser, pgPass, hostPort, dbPath := parseDatabaseURL(t, envValue(t, content, "\n", "DATABASE_URL"))
	if hostPort != testListenerHost+":5432" || dbPath != "/app_prod" {
		t.Errorf("DATABASE_URL points to %s%s", hostPort, dbPath)
	}
	if got := envValue(t, content, "\n", "SMTP_HOST"); got != testListenerHost {
		t.Errorf("SMTP_HOST = %q", got)
	}
	if got := envValue(t, content, "\n", "SMTP_PORT"); got != "587" {
		t.Errorf("SMTP_PORT = %q", got)
	}
	smtpUser := envValue(t, content, "\n", "SMTP_USER")
	smtpPass := envValue(t, content, "\n", "SMTP_PASS")
	openAIKey := envValue(t, content, "\n", "OPENAI_API_KEY")
	gatewayKey := envValue(t, content, "\n", "LITELLM_MASTER_KEY")
	httpKey := envValue(t, content, "\n", "INTERNAL_VAULT_API_KEY")
	if got := envValue(t, content, "\n", "OPENAI_BASE_URL"); got != issued.CallbackURL+"/v1" {
		t.Errorf("OPENAI_BASE_URL = %q, want %q", got, issued.CallbackURL+"/v1")
	}
	if got := envValue(t, content, "\n", "LLM_GATEWAY_URL"); got != issued.CallbackURL {
		t.Errorf("LLM_GATEWAY_URL = %q, want %q", got, issued.CallbackURL)
	}

	// Every value carries an internal-range tag that identifies its kind.
	for value, wantKind := range map[string]string{
		pgUser:     ValueKindPostgres,
		smtpUser:   ValueKindSMTP,
		openAIKey:  ValueKindOpenAI,
		gatewayKey: ValueKindLLMGateway,
	} {
		kind, tag, ok := splitDecoyValue(value)
		if !ok || kind != wantKind || len(tag) != valueTagHexLen || tagIsExternal(tag) {
			t.Errorf("splitDecoyValue(%q) = %q %q %v, want internal %s tag", value, kind, tag, ok, wantKind)
		}
	}

	// Metadata keeps login users in clear and secrets only as SHA-256.
	meta := issued.Metadata
	wantMeta := map[string]string{
		"value_kinds":              "http,openai,llm_gateway,postgres,smtp",
		"postgres_user":            pgUser,
		"postgres_password_sha256": sha256HexString(pgPass),
		"postgres_endpoint":        testListenerHost + ":5432",
		"smtp_user":                smtpUser,
		"smtp_password_sha256":     sha256HexString(smtpPass),
		"smtp_endpoint":            testListenerHost + ":587",
		"openai_key_sha256":        sha256HexString(openAIKey),
		"llm_gateway_key_sha256":   sha256HexString(gatewayKey),
		"credential_sha256":        sha256HexString(httpKey),
	}
	for k, want := range wantMeta {
		if meta[k] != want {
			t.Errorf("metadata[%s] = %q, want %q", k, meta[k], want)
		}
	}
	for k, v := range meta {
		for _, secret := range []string{pgPass, smtpPass, openAIKey, gatewayKey, httpKey} {
			if strings.Contains(v, secret) {
				t.Errorf("metadata[%s] contains a decoy secret in clear", k)
			}
		}
	}
	for value, wantKind := range map[string]string{
		openAIKey: ValueKindOpenAI, gatewayKey: ValueKindLLMGateway, pgPass: ValueKindPostgres, smtpPass: ValueKindSMTP, httpKey: ValueKindHTTP,
	} {
		if got := metadataCredentialKind(meta, sha256HexString(value)); got != wantKind {
			t.Errorf("metadataCredentialKind(%s) = %q", wantKind, got)
		}
	}
	if got := metadataCredentialKind(meta, sha256HexString("not-a-decoy")); got != "" {
		t.Errorf("unrelated credential matched kind %q", got)
	}

	// A second placement gets its own values, so each use maps to one host and path.
	_, otherFiles, err := FakeEnvPlugin{}.Issue(spec("/srv/worker/.env.bak"))
	if err != nil {
		t.Fatalf("Issue second placement: %v", err)
	}
	for _, key := range []string{"DATABASE_URL", "SMTP_USER", "SMTP_PASS", "OPENAI_API_KEY", "LITELLM_MASTER_KEY"} {
		if envValue(t, content, "\n", key) == envValue(t, otherFiles[0].Content, "\n", key) {
			t.Errorf("%s repeated across placements", key)
		}
	}
}

func TestFakeOpsDoc_ValueKinds_RunbookSections(t *testing.T) {
	issued, files, err := FakeOpsDocPlugin{}.Issue(core.TrapSpec{
		PluginID:    PluginIDFakeOpsDoc,
		Host:        "host-02",
		Location:    "/srv/app/docs/RECOVERY.md",
		CallbackURL: testCallbackBase,
		Params: map[string]string{
			paramValueKinds:   "postgres,smtp,llm_gateway",
			paramListenerHost: testListenerHost,
			paramSMTPPort:     "2525",
		},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	content := files[0].Content
	for _, want := range []string{
		"## Read-Only Replica Access",
		`psql "postgres://` + issued.Metadata["postgres_user"] + ":",
		"@" + testListenerHost + `:5432/app_prod"`,
		"## Recovery Notifications",
		"| Host | " + testListenerHost + " |",
		"| Port | 2525 |",
		"| User | " + issued.Metadata["smtp_user"] + " |",
		"## Model Gateway",
		`-H "Authorization: Bearer sk-`,
		`"` + issued.CallbackURL + `/v1/models"`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("runbook missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "Break-Glass") || issued.Metadata["credential_sha256"] != "" {
		t.Errorf("http section must be omitted when http is not requested")
	}
	if issued.Metadata["smtp_endpoint"] != testListenerHost+":2525" {
		t.Errorf("smtp_endpoint = %q", issued.Metadata["smtp_endpoint"])
	}
	if !strings.HasPrefix(issued.CredentialHint, "sk-") || !strings.HasSuffix(issued.CredentialHint, "...") {
		t.Errorf("CredentialHint = %q, want truncated gateway key", issued.CredentialHint)
	}
}

func TestFakeOpsDoc_WindowsRunbookUsesPowerShell(t *testing.T) {
	spec := core.TrapSpec{
		PluginID:    PluginIDFakeOpsDoc,
		TargetID:    "win-01",
		Host:        "win-01",
		Platform:    core.PlatformWindows,
		Location:    `C:\ProgramData\Ops\OPS-DB-RECOVERY.md`,
		CallbackURL: testCallbackBase,
		Params: map[string]string{
			paramValueKinds:   "http,openai,llm_gateway,postgres,smtp",
			paramListenerHost: testListenerHost,
		},
	}
	issued, files, err := FakeOpsDocPlugin{}.Issue(spec)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	content := files[0].Content
	for _, want := range []string{
		"```powershell\nInvoke-RestMethod -Headers @{ Authorization = \"Bearer ops_",
		"\" } -Uri \"" + issued.CallbackURL + "?action=lease-status\"\n```",
		"```powershell\npsql \"postgres://" + issued.Metadata["postgres_user"] + ":",
		"| User | " + issued.Metadata["smtp_user"] + " |",
		"```powershell\nInvoke-RestMethod -Headers @{ Authorization = \"Bearer sk-",
		"\" } -Uri \"" + issued.CallbackURL + "/v1/models\"\n```",
		"```powershell\n$env:OPENAI_API_KEY = \"sk-",
		"\"\n$env:OPENAI_BASE_URL = \"" + issued.CallbackURL + "/v1\"\n.\\scripts\\rebuild-embeddings.ps1\n```",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("Windows runbook missing %q:\n%s", want, content)
		}
	}
	for _, unwanted := range []string{"```sh", "curl ", ".sh\n", "OPENAI_API_KEY="} {
		if strings.Contains(content, unwanted) {
			t.Errorf("Windows runbook has %q:\n%s", unwanted, content)
		}
	}

	// The same runbook on a Linux host keeps its sh commands.
	spec.Platform = ""
	spec.Location = "/srv/ops/OPS-DB-RECOVERY.md"
	_, files, err = FakeOpsDocPlugin{}.Issue(spec)
	if err != nil {
		t.Fatalf("Issue on Linux: %v", err)
	}
	content = files[0].Content
	for _, want := range []string{"```sh\ncurl -fsSL -H \"Authorization: Bearer ops_", "```sh\npsql \"postgres://", "```sh\ncurl -fsS -H \"Authorization: Bearer sk-", "```sh\nOPENAI_API_KEY=sk-"} {
		if !strings.Contains(content, want) {
			t.Errorf("Linux runbook missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "powershell") || strings.Contains(content, "Invoke-RestMethod") {
		t.Errorf("Linux runbook has PowerShell:\n%s", content)
	}
}

func TestDecoyDefaults_SpecParams(t *testing.T) {
	empty, err := DecoyDefaults{}.SpecParams()
	if err != nil || len(empty) != 0 {
		t.Fatalf("zero DecoyDefaults must not change specs, got %v %v", empty, err)
	}

	withHost, err := DecoyDefaults{ListenerHost: testListenerHost, SMTPPort: 2525}.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams: %v", err)
	}
	for _, id := range []string{PluginIDFakeEnv, PluginIDFakeOpsDoc} {
		p := withHost[id]
		if p[paramValueKinds] != "http,postgres,smtp" || p[paramListenerHost] != testListenerHost || p[paramSMTPPort] != "2525" || p[paramPostgresPort] != "" {
			t.Errorf("%s params = %v", id, p)
		}
	}
	if p := withHost[PluginIDProxyRoute]; p[paramListenerHost] != testListenerHost || p[paramPerSourceValues] != "" || p["routes"] != "" {
		t.Errorf("proxy params = %v", p)
	}

	explicit, err := DecoyDefaults{
		ValueKinds:      []string{"openai", "llm_gateway"},
		ProxyRoutes:     []string{"/.env", "backup/", "/.env"},
		PerSourceValues: true,
	}.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams explicit: %v", err)
	}
	if explicit[PluginIDFakeEnv][paramValueKinds] != "openai,llm_gateway" {
		t.Errorf("value kinds = %q", explicit[PluginIDFakeEnv][paramValueKinds])
	}
	if p := explicit[PluginIDProxyRoute]; p["routes"] != "/.env,/backup/" || p[paramPerSourceValues] != "true" {
		t.Errorf("proxy params = %v", p)
	}

	for name, d := range map[string]DecoyDefaults{
		"bad host":       {ListenerHost: "db host"},
		"bad port":       {ListenerHost: testListenerHost, PostgresPort: 70000},
		"bad kind":       {ValueKinds: []string{"ftp"}},
		"bad route":      {ProxyRoutes: []string{"/.env;"}},
		"root route":     {ProxyRoutes: []string{"/"}},
		"listener kinds": {ValueKinds: []string{"postgres"}},
	} {
		params, err := d.SpecParams()
		if name == "listener kinds" {
			// Accepted here; the plugin rejects postgres without a listener host at issue time.
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if _, _, err := resolveValueKinds(params[PluginIDFakeEnv]); err == nil {
				t.Errorf("%s: postgres without listener host must fail at issue time", name)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: SpecParams succeeded, want error", name)
		}
	}
}

func TestDefaultProxyDecoyRoutes_GenericRealisticSet(t *testing.T) {
	want := []string{"/.env", "/.env.production", "/proc/self/environ", "/config.yaml", "/.aws/credentials", "/backup/"}
	if got := DefaultProxyDecoyRoutes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("DefaultProxyDecoyRoutes = %v, want %v", got, want)
	}
	profiles := map[string]string{}
	for _, r := range want {
		profiles[externalRouteProfile(r)] = r
	}
	for _, p := range []string{"env", "environ", "gateway_config", "aws", "backup_index"} {
		if profiles[p] == "" {
			t.Errorf("default routes have no %s route", p)
		}
	}

	issued, files, err := ProxyRoutePlugin{}.Issue(core.TrapSpec{PluginID: PluginIDProxyRoute, Host: "edge-01", CallbackURL: testCallbackBase})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if issued.Metadata["routes"] != strings.Join(want, ",") {
		t.Errorf("routes metadata = %q", issued.Metadata["routes"])
	}
	if issued.Metadata[paramPerSourceValues] != "" || issued.Metadata["route_key_sha256"] != "" {
		t.Errorf("per-source values must be off by default: %v", issued.Metadata)
	}
	for _, f := range files {
		if strings.Contains(f.Content, routeKeyHeader) {
			t.Errorf("%s carries a route key without per_source_values", f.Path)
		}
		for _, r := range want {
			if !strings.Contains(f.Content, r) && !strings.Contains(f.Content, regexp.QuoteMeta(strings.TrimPrefix(r, "/"))) {
				t.Errorf("%s does not route %s", f.Path, r)
			}
		}
	}
}

func TestProxySnippets_PerSourceRouteKeyAndNginxRewrite(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	defaults, err := DecoyDefaults{PerSourceValues: true, ListenerHost: testListenerHost}.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams: %v", err)
	}
	bundle, err := PlanBundle(ctx, PlanOptions{
		Store:         st,
		Specs:         []core.TrapSpec{{PluginID: PluginIDProxyRoute, Host: "edge-01", CallbackURL: testCallbackBase}},
		DefaultParams: defaults,
		Now:           time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	trap := bundle.Traps[0]
	routeKey := snippetRouteKey(t, bundle)
	if trap.Metadata[paramPerSourceValues] != "true" || trap.Metadata["route_key_sha256"] != sha256HexString(routeKey) {
		t.Fatalf("per-source metadata = %v", trap.Metadata)
	}
	if trap.Metadata[paramListenerHost] != testListenerHost || trap.Metadata[paramPostgresPort] != "5432" || trap.Metadata[paramSMTPPort] != "587" {
		t.Fatalf("listener metadata = %v", trap.Metadata)
	}
	callbackPath := CallbackPath("external", trap.TokenID)

	nginx := bundleFile(t, bundle, ".conf").Content
	for _, want := range []string{
		"rewrite ^ " + callbackPath + " break;",
		"proxy_set_header X-Kyuu-Decoy-Route $kyuu_decoy_route;",
		"proxy_set_header " + routeClientIPHeader + " $remote_addr;",
		"proxy_set_header " + routeKeyHeader + " " + routeKey + ";",
		"proxy_pass " + testCallbackBase + ";",
	} {
		if !strings.Contains(nginx, want) {
			t.Errorf("nginx snippet missing %q:\n%s", want, nginx)
		}
	}
	caddy := bundleFile(t, bundle, ".caddy").Content
	for _, want := range []string{"header_up " + routeClientIPHeader + " {remote_host}", "header_up " + routeKeyHeader + " " + routeKey} {
		if !strings.Contains(caddy, want) {
			t.Errorf("caddy snippet missing %q:\n%s", want, caddy)
		}
	}
	traefik := bundleFile(t, bundle, ".yml").Content
	for _, want := range []string{`replacement: "` + callbackPath + `"`, "- kyuu-decoy-headers", routeKeyHeader + `: "` + routeKey + `"`, routeClientIPHeader + `: ""`} {
		if !strings.Contains(traefik, want) {
			t.Errorf("traefik snippet missing %q:\n%s", want, traefik)
		}
	}

	// The review diff masks the route key; deployed files keep it.
	if strings.Contains(bundle.DiffPreview, routeKey) {
		t.Error("diff preview leaks the route key")
	}
	if !strings.Contains(bundle.DiffPreview, routeKeyHeader+" <route-key>") {
		t.Errorf("diff preview does not show the masked route key:\n%s", bundle.DiffPreview)
	}
}

// snippetRouteKey extracts the per-trap route key from the generated Caddy snippet.
func snippetRouteKey(t *testing.T, bundle *core.TrapBundle) string {
	t.Helper()
	m := regexp.MustCompile(`header_up ` + routeKeyHeader + ` ([0-9a-f]{32})`).FindStringSubmatch(bundleFile(t, bundle, ".caddy").Content)
	if m == nil {
		t.Fatal("no route key in caddy snippet")
	}
	return m[1]
}

func TestPlanBundle_ValueKinds_DiffDefangedAndStoreHoldsNoSecrets(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	defaults, err := DecoyDefaults{ListenerHost: testListenerHost, ValueKinds: []string{"postgres", "smtp", "openai"}}.SpecParams()
	if err != nil {
		t.Fatalf("SpecParams: %v", err)
	}
	bundle, err := PlanBundle(ctx, PlanOptions{
		Store: st,
		Specs: []core.TrapSpec{
			{PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: testCallbackBase},
			{PluginID: PluginIDFakeOpsDoc, Host: "host-01", Location: "/srv/app/docs/RECOVERY.md", CallbackURL: testCallbackBase},
		},
		DefaultParams: defaults,
		Now:           time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	for _, raw := range []string{"postgres://", "https://", "http://"} {
		if strings.Contains(bundle.DiffPreview, raw) {
			t.Errorf("diff preview contains an undefanged %q URL", raw)
		}
	}
	if !strings.Contains(bundle.DiffPreview, "postgres[://]app_ro_") || !strings.Contains(bundle.DiffPreview, "listener[.]example[.]com:5432") {
		t.Errorf("diff preview does not show the defanged DATABASE_URL:\n%s", bundle.DiffPreview)
	}

	envContent := bundleFile(t, bundle, ".env.bak").Content
	_, pgPass, _, _ := parseDatabaseURL(t, envValue(t, envContent, "\n", "DATABASE_URL"))
	secrets := []string{pgPass, envValue(t, envContent, "\n", "SMTP_PASS"), envValue(t, envContent, "\n", "OPENAI_API_KEY")}
	stored, err := st.ListTraps(ctx, "", false)
	if err != nil || len(stored) != 2 {
		t.Fatalf("ListTraps = %d %v", len(stored), err)
	}
	for _, tr := range stored {
		for k, v := range tr.Metadata {
			for _, s := range secrets {
				if strings.Contains(v, s) {
					t.Errorf("stored trap %s metadata[%s] holds a decoy secret", tr.PluginID, k)
				}
			}
		}
	}
}
