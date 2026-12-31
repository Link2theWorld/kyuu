package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/cloud"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

func writeBody(w http.ResponseWriter, body string) { _, _ = w.Write([]byte(body)) }

// fakeIdP serves the parts of Microsoft Graph and Okta that KYUU reads.
type fakeIdP struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	logs     func(w http.ResponseWriter, r *http.Request)
}

func newFakeIdP(t *testing.T, logs func(w http.ResponseWriter, r *http.Request)) *fakeIdP {
	t.Helper()
	f := &fakeIdP{logs: logs}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
		f.mu.Unlock()
		switch p := strings.ToLower(r.URL.Path); {
		case strings.HasPrefix(p, "/v1.0/auditlogs"), strings.HasPrefix(p, "/beta/auditlogs"), strings.HasPrefix(p, "/v1.0/serviceprincipals"), p == "/v1.0/applications", p == "/api/v1/logs":
			f.logs(w, r)
		case p == "/v1.0/users":
			writeBody(w, `{"value":[{"id":"u1","displayName":"Admin","mail":"admin@example.com","userPrincipalName":"admin@example.com","accountEnabled":true}]}`)
		case p == "/v1.0/directoryroles":
			writeBody(w, `{"value":[{"id":"r1","displayName":"Global Administrator"}]}`)
		case p == "/v1.0/directoryroles/r1/members":
			writeBody(w, `{"value":[{"id":"u1","userPrincipalName":"admin@example.com"}]}`)
		case p == "/v1.0/reports/authenticationmethods/userregistrationdetails":
			writeBody(w, `{"value":[{"id":"u1","userPrincipalName":"admin@example.com","isMfaRegistered":false}]}`)
		case strings.HasPrefix(p, "/v1.0/"):
			writeBody(w, `{"value":[]}`)
		case p == "/api/v1/iam/assignees/users":
			writeBody(w, `{"value":[],"_links":{}}`)
		default:
			writeBody(w, `[]`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeIdP) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.requests
	f.requests = nil
	return out
}

func signInAuditConfig(t *testing.T, srv *fakeIdP, logs core.IdPSignInLogsConfig) (string, core.Config) {
	t.Helper()
	cfgPath, cfg := newPartialAuditConfig(t)
	cfg.Cloud.IdPs = []core.IdPConfig{
		{Provider: "entra_id", TenantID: "tenant-1", BaseURL: srv.URL + "/v1.0", TokenVaultRef: "entra_ro", SignInLogs: logs},
		{Provider: "okta", OrgName: "example", BaseURL: srv.URL, TokenVaultRef: "okta_ro", SignInLogs: logs},
	}
	vault, err := security.OpenVault(cfg.Storage.VaultPath, "partial-audit-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"entra_ro", "okta_ro"} {
		if err := vault.Set(ref, "test-token-value-0001"); err != nil {
			t.Fatal(err)
		}
	}
	savePartialAuditConfig(t, cfgPath, &cfg)
	return cfgPath, cfg
}

func emptyLogs(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeBody(w, `[]`)
		return
	}
	writeBody(w, `{"value":[]}`)
}

// The disabled option leaves the collected requests as they were before it existed.
func TestDisabledSignInLogsSendNoExtraRequests(t *testing.T) {
	inventory := []string{
		"GET /v1.0/users?$top=999&$select=id,userPrincipalName,mail,mailNickname,accountEnabled",
		"GET /v1.0/directory/deletedItems/microsoft.graph.user?$top=999&$select=id,userPrincipalName,mail,mailNickname",
		"GET /v1.0/directoryRoles",
		"GET /v1.0/directoryRoles/r1/members",
		"GET /v1.0/reports/authenticationMethods/userRegistrationDetails",
		"GET /api/v1/users?limit=200",
		"GET /api/v1/users?limit=200&filter=status+eq+%22DEPROVISIONED%22",
		"GET /api/v1/iam/assignees/users",
	}
	for name, tc := range map[string]struct {
		logs  core.IdPSignInLogsConfig
		extra int
	}{
		"not configured": {core.IdPSignInLogsConfig{}, 0},
		"disabled":       {core.IdPSignInLogsConfig{Enabled: false, Lookback: "48h", MaxEvents: 5000}, 0},
		"enabled":        {core.IdPSignInLogsConfig{Enabled: true}, 5},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newFakeIdP(t, emptyLogs)
			cfgPath, _ := signInAuditConfig(t, srv, tc.logs)
			var out bytes.Buffer
			if _, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, &out), AuditOptions{}); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			var logs, rest []string
			for _, r := range srv.take() {
				if strings.Contains(r, "auditLogs") || strings.Contains(r, "/api/v1/logs") {
					logs = append(logs, r)
				} else {
					rest = append(rest, r)
				}
			}
			slices.Sort(rest) // the two providers are read side by side
			if !slices.Equal(rest, slices.Sorted(slices.Values(inventory))) || len(logs) != tc.extra {
				t.Fatalf("inventory requests:\n%s\nlog requests:\n%s", strings.Join(rest, "\n"), strings.Join(logs, "\n"))
			}
		})
	}
}

func TestSignInDetectionsAcrossAudits(t *testing.T) {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	event := func(i int, at time.Time, user string, code int) map[string]any {
		return map[string]any{"id": fmt.Sprint(i), "createdDateTime": at.Format(time.RFC3339), "userPrincipalName": user, "ipAddress": "203.0.113.9",
			"clientAppUsed": "Browser", "status": map[string]any{"errorCode": code}}
	}
	var events []map[string]any
	for i := range 150 {
		events = append(events, event(i, start.Add(-2*time.Hour+time.Duration(i)*time.Second), fmt.Sprintf("target%02d@example.com", i%30), 50126))
	}
	events = append(events, event(999, start.Add(-time.Hour), "target07@example.com", 0))
	var now time.Time
	srv := newFakeIdP(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/signIns") {
			emptyLogs(w, r)
			return
		}
		// Like Graph, return only what is inside the requested window.
		var since time.Time
		if _, raw, ok := strings.Cut(r.URL.Query().Get("$filter"), "createdDateTime ge "); ok {
			since, _ = time.Parse(time.RFC3339, strings.Fields(raw)[0])
		}
		value := []any{}
		for _, e := range events {
			if at, _ := time.Parse(time.RFC3339, e["createdDateTime"].(string)); !at.Before(since) {
				value = append(value, e)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": value})
	})
	cfgPath, cfg := signInAuditConfig(t, srv, core.IdPSignInLogsConfig{Enabled: true})
	var out bytes.Buffer
	audit := func(at time.Time) {
		t.Helper()
		now = at
		g := partialAuditGlobals(cfgPath, &out)
		g.Now = func() time.Time { return now }
		if _, err := RunAudit(context.Background(), g, AuditOptions{}); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
	}
	state := func() string {
		var lines []string
		for _, f := range storedFindings(t, cfg.Storage.DBPath) {
			if strings.HasPrefix(f.RuleID, "idp.") && f.RuleID != cloud.RuleIdPPrivilegedMFADisabled {
				lines = append(lines, fmt.Sprintf("%s %s active=%v attempts=%v", f.RuleID, f.Asset.Name, f.Status.IsActive(), f.Evidence["attempts"]))
			}
		}
		slices.Sort(lines)
		return strings.Join(lines, "\n")
	}
	const active = "idp.password_spray 203.0.113.9 active=true attempts=150\nidp.sign_in_after_spray target07@example.com active=true attempts=150"

	audit(start)
	if got := state(); got != active {
		t.Fatalf("first audit:\n%s", got)
	}
	// Half of the attack has left the 24h lookback, then all of it.
	for _, later := range []time.Duration{22*time.Hour + 75*time.Second, 30 * time.Hour, 6 * 24 * time.Hour} {
		audit(start.Add(later))
		if got := state(); got != active {
			t.Fatalf("after %s:\n%s", later, got)
		}
	}
	audit(start.Add(8 * 24 * time.Hour))
	if got := state(); got != strings.ReplaceAll(active, "active=true", "active=false") {
		t.Fatalf("after the retention:\n%s", got)
	}

	// No stored file names a user who was only targeted.
	files, seen := 0, false
	if err := filepath.WalkDir(filepath.Dir(cfgPath), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		files++
		seen = seen || bytes.Contains(raw, []byte("target07@example.com"))
		if bytes.Contains(raw, []byte("target08@example.com")) {
			t.Errorf("%s names a targeted user", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !seen || strings.Contains(out.String(), "target08@example.com") {
		t.Errorf("affected account stored: %v (%d files)", seen, files)
	}
}

// A vendor's key that somebody else uses is one finding, and the list of applications has no value of any key.
func TestAppInventoryAcrossAudits(t *testing.T) {
	const (
		home, vendorTenant, microsoft = "0a0a0a0a-0000-4000-8000-000000000001", "0b0b0b0b-0000-4000-8000-000000000002", "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
		vendorApp, ownApp, keyID      = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002", "44444444-0000-4000-8000-000000000004"
		graph, vendorSP, mailRole     = "22222222-0000-4000-8000-000000000001", "22222222-0000-4000-8000-000000000002", "33333333-0000-4000-8000-000000000001"
		value, hint, blob             = "TestOnlyKeyValue0001", "Zq9", "TestOnlyCertificateBlob0001"
	)
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	principal := func(id, app, name, owner, kind string, more map[string]any) map[string]any {
		sp := map[string]any{"id": id, "appId": app, "displayName": name, "accountEnabled": true, "appOwnerOrganizationId": owner, "servicePrincipalType": kind,
			"passwordCredentials": []any{}, "keyCredentials": []any{}, "verifiedPublisher": map[string]any{"displayName": nil}}
		maps.Copy(sp, more)
		return sp
	}
	key := func(id, usage string) map[string]any {
		return map[string]any{"keyId": id, "customKeyIdentifier": "saml", "usage": usage, "hint": hint, "secretText": value, "key": blob, "displayName": value,
			"startDateTime": "2026-01-01T00:00:00Z", "endDateTime": "2026-05-01T00:00:00Z"}
	}
	principals := []any{
		principal(graph, "00000003-0000-0000-c000-000000000000", "Microsoft Graph", microsoft, "Application", nil),
		principal(vendorSP, vendorApp, "Mail archive", vendorTenant, "Application", map[string]any{"verifiedPublisher": map[string]any{"displayName": "Example Vendor"}}),
		principal("22222222-0000-4000-8000-000000000003", ownApp, "billing", home, "Application", nil),
		principal("22222222-0000-4000-8000-000000000004", "11111111-0000-4000-8000-000000000004", "single sign-on", home, "Application",
			map[string]any{"passwordCredentials": []any{key("55555555-0000-4000-8000-000000000001", "")},
				"keyCredentials": []any{key("55555555-0000-4000-8000-000000000001", "Sign"), key("55555555-0000-4000-8000-000000000002", "Verify")}}),
		principal("22222222-0000-4000-8000-000000000005", "11111111-0000-4000-8000-000000000005", "server identity", "", "ManagedIdentity",
			map[string]any{"keyCredentials": []any{key("55555555-0000-4000-8000-000000000003", "Verify")}}),
	}
	signIn := func(at time.Time, addr string) map[string]any {
		return map[string]any{"id": at.String() + addr, "createdDateTime": at.Format(time.RFC3339), "appId": vendorApp, "servicePrincipalId": vendorSP, "servicePrincipalName": "Mail archive",
			"appOwnerTenantId": vendorTenant, "clientCredentialType": "clientSecret", "servicePrincipalCredentialKeyId": keyID, "ipAddress": addr, "status": map[string]any{"errorCode": 0}}
	}
	events := []any{signIn(start.Add(time.Hour), "203.0.113.9")}
	for h := range 7 * 24 {
		events = append(events, signIn(start.Add(-time.Duration(h+1)*time.Hour), "198.51.100.20"))
	}
	now := start
	srv := newFakeIdP(t, func(w http.ResponseWriter, r *http.Request) {
		list := []any{}
		switch r.URL.Path {
		case "/v1.0/servicePrincipals":
			list = principals
		case "/v1.0/servicePrincipals/" + graph:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": graph, "appRoles": []any{map[string]any{"id": mailRole, "value": "Mail.ReadWrite"}}})
			return
		case "/v1.0/servicePrincipals/" + graph + "/appRoleAssignedTo":
			list = []any{map[string]any{"appRoleId": mailRole, "principalId": vendorSP, "principalType": "ServicePrincipal"}}
		case "/v1.0/applications":
			list = []any{map[string]any{"appId": ownApp, "passwordCredentials": []any{key(keyID, "")}, "keyCredentials": []any{}}}
		case "/beta/auditLogs/signIns":
			for _, e := range events {
				if at, _ := time.Parse(time.RFC3339, e.(map[string]any)["createdDateTime"].(string)); !at.After(now) {
					list = append(list, e)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": list})
	})
	cfgPath, cfg := signInAuditConfig(t, srv, core.IdPSignInLogsConfig{})
	cfg.Cloud.IdPs = cfg.Cloud.IdPs[:1]
	cfg.Cloud.IdPs[0].TenantID = home
	cfg.Cloud.IdPs[0].SignInLogs = core.IdPSignInLogsConfig{Enabled: true, Lookback: "168h", ServicePrincipalsBeta: true}
	cfg.Cloud.IdPs[0].AppInventory.Enabled = true
	savePartialAuditConfig(t, cfgPath, &cfg)

	var out bytes.Buffer
	g := partialAuditGlobals(cfgPath, &out)
	g.Now = func() time.Time { return now }
	for i, want := range []string{"", "HIGH Mail archive"} {
		now = start.Add(time.Duration(i) * 2 * time.Hour)
		if _, err := RunAudit(context.Background(), g, AuditOptions{}); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		got := ""
		for _, f := range storedFindings(t, cfg.Storage.DBPath) {
			if f.RuleID == cloud.RuleIdPSPNewNetwork {
				got += string(f.Severity) + " " + f.Asset.Name
			}
		}
		if got != want {
			t.Fatalf("audit %d: %q, want %q", i+1, got, want)
		}
	}

	g.JSON = true
	list, err := RunShowApps(context.Background(), g)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range list.Applications {
		last := "never"
		if a.LastSignInAt != nil {
			last = a.LastSignInAt.Format(time.RFC3339)
		}
		got = append(got, fmt.Sprintf("%s by %q external=%v %v keys=%d last=%s %v", a.Name, a.Vendor, a.External, a.HighImpact, len(a.Keys), last, a.Networks))
	}
	want := []string{
		`Mail archive by "Example Vendor" external=true [Mail.ReadWrite] keys=0 last=2026-06-01T13:00:00Z [203.0.113.0/24 198.51.100.0/24]`,
		`billing by "" external=false [] keys=1 last=never []`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("applications:\n%s", strings.Join(got, "\n"))
	}
	if err := filepath.WalkDir(filepath.Dir(cfgPath), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		for _, text := range []string{value, blob, `"` + hint + `"`} {
			if bytes.Contains(raw, []byte(text)) || strings.Contains(out.String(), text) {
				t.Errorf("%s or the output holds a part of a key", path)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSignInLogFailureIsReported(t *testing.T) {
	srv := newFakeIdP(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	cfgPath, cfg := signInAuditConfig(t, srv, core.IdPSignInLogsConfig{Enabled: true})
	var out bytes.Buffer
	rep, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, &out), AuditOptions{})
	partial := requirePartial(t, rep, err)
	if len(partial.Failed) != 2 || partial.Failed[0].Kind != cloud.SourceKindIdPSignIns ||
		partial.Failed[0].Error != "user sign-ins, directory audit log Not assessed · permission AuditLog.Read.All missing (HTTP 403)" ||
		partial.Failed[1].Error != "user sign-ins, credential events Not assessed · permission okta.logs.read missing (HTTP 403)" {
		t.Fatalf("failures %+v", partial.Failed)
	}
	if !strings.Contains(out.String(), "Not assessed · permission AuditLog.Read.All missing") {
		t.Errorf("report:\n%s", out.String())
	}
	// Findings from the user inventory do not depend on the logs.
	found := false
	for _, f := range storedFindings(t, cfg.Storage.DBPath) {
		found = found || f.RuleID == cloud.RuleIdPPrivilegedMFADisabled
	}
	if !found {
		t.Error("privileged MFA finding is missing")
	}
	// Outbound planning reads no sign-in logs, so their failure does not stop it.
	srv.take()
	if _, err := RunEgress(context.Background(), partialAuditGlobals(cfgPath, &out), EgressOptions{OutputDir: t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	for _, r := range srv.take() {
		if strings.Contains(r, "auditLogs") || strings.Contains(r, "/api/v1/logs") {
			t.Errorf("egress plan requested %s", r)
		}
	}
}

func TestRetainSignInDetectionsKeepsLink(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx, now := context.Background(), time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	fact := func(target, follows string) core.Fact {
		return core.NewFact(cloud.CollectorIDEntraSignIns, target, cloud.FactKindAppCredentialAdded, "k",
			map[string]any{"last_seen_at": now.Add(-20 * time.Hour).Format(time.RFC3339), "added": 1, "follows_rule": follows})
	}
	if _, err := st.UpsertFacts(ctx, []core.Fact{fact("a", cloud.RuleIdPSignInAfterSpray), fact("b", ""), fact("c", "")}); err != nil {
		t.Fatal(err)
	}
	src := &v3Sources{global: []scopedCollector{
		{target: core.TargetConfig{ID: "a"}, kind: cloud.SourceKindIdPSignIns}, {target: core.TargetConfig{ID: "b"}, kind: cloud.SourceKindIdPSignIns},
		{target: core.TargetConfig{ID: "c"}, kind: core.SourceKindIdP},
	}}
	got, err := retainSignInDetections(ctx, st, src, []core.Fact{fact("a", ""), fact("b", cloud.RuleIdPSignInAfterSpray)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Data["follows_rule"] != cloud.RuleIdPSignInAfterSpray || got[1].Data["follows_rule"] != cloud.RuleIdPSignInAfterSpray {
		t.Fatalf("facts %+v", got)
	}
}
