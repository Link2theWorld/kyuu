package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const signInToken = "test-token-value-0001"

var signInNow = at(24 * time.Hour)

// logServer records requests and answers from a handler that returns status, headers, and body.
type logServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func newLogServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, n int)) *logServer {
	t.Helper()
	s := &logServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r)
		n := len(s.reqs)
		s.mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("%s %s: only GET is allowed", r.Method, r.URL)
		}
		handler(w, r, n)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *logServer) requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request{}, s.reqs...)
}

type sleepLog struct{ waits []time.Duration }

func (l *sleepLog) sleep(_ context.Context, d time.Duration) error {
	l.waits = append(l.waits, d)
	return nil
}

func signInCollector(t *testing.T, provider, base string, cfg core.IdPSignInLogsConfig) (*SignInLogCollector, *sleepLog) {
	t.Helper()
	vault, err := security.OpenVault(filepath.Join(t.TempDir(), "vault.enc"), "test-master-passphrase",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}))
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Set("idp_ro", signInToken); err != nil {
		t.Fatal(err)
	}
	settings, err := cfg.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	log := &sleepLog{}
	col, err := NewSignInLogCollector(SignInLogCollectorConfig{Provider: provider, TenantID: "tenant-1", OrgName: "example", BaseURL: base,
		Vault: vault, TokenVaultRef: "idp_ro", Settings: settings, Now: func() time.Time { return signInNow }, Sleep: log.sleep})
	if err != nil {
		t.Fatal(err)
	}
	return col, log
}

func collectSignIns(t *testing.T, col *SignInLogCollector) ([]core.Fact, []core.Finding, string) {
	t.Helper()
	facts, err := col.Collect(t.Context(), core.TargetConfig{ID: "idp:tenant-1:sign_in_logs"})
	var findings []core.Finding
	eval := core.NewEvalContext(facts, nil, signInNow)
	for _, r := range SignInRules() {
		fs, rerr := r.Evaluate(t.Context(), eval)
		if rerr != nil {
			t.Fatal(rerr)
		}
		findings = append(findings, fs...)
	}
	reg := core.NewRegistry()
	if err := RegisterAll(reg); err != nil {
		t.Fatal(err)
	}
	findings = remediation.AttachRemediations(reg, findings, facts)
	text := ""
	if err != nil {
		text = err.Error()
		if strings.Contains(text, signInToken) {
			t.Errorf("error holds the token: %s", text)
		}
		if shown := core.NewSourceFailure(SourceKindIdPSignIns, "tenant-1", col.ID(), err).Error; strings.HasSuffix(shown, "...") {
			t.Errorf("error is cut in reports: %s", shown)
		}
		if err := ui.ValidateCopy(text); err != nil {
			t.Errorf("error text: %v: %s", err, text)
		}
	}
	return facts, findings, text
}

func graphUser(i int, when time.Time, addr, user string, code int) map[string]any {
	return map[string]any{
		"id": fmt.Sprintf("e%d", i), "createdDateTime": when.Format(time.RFC3339), "userPrincipalName": user, "userId": "0b6f6a3e-0000-4000-8000-" + fmt.Sprintf("%012d", i%1000),
		"appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46", "appDisplayName": "Azure CLI", "ipAddress": addr, "clientAppUsed": "Mobile Apps and Desktop clients",
		"isInteractive": true, "conditionalAccessStatus": "notApplied", "riskEventTypes": []any{},
		"status":       map[string]any{"errorCode": code, "failureReason": nil, "additionalDetails": nil},
		"deviceDetail": map[string]any{"deviceId": "", "displayName": nil, "operatingSystem": "Linux", "browser": "Python Requests 2.32", "isCompliant": nil},
	}
}

// graphSpray is a spray over 40 users followed by one sign-in, newest first as Graph returns it.
func graphSpray() []map[string]any {
	var out []map[string]any
	out = append(out, graphUser(500, at(20*time.Hour+10*time.Minute), "203.0.113.9", "User0007@example.com", 0))
	for i := 119; i >= 0; i-- {
		out = append(out, graphUser(i, at(20*time.Hour+time.Duration(i)*time.Second), "203.0.113.9", user(i%40), 50126))
	}
	return out
}

func writeText(w http.ResponseWriter, body string) { _, _ = w.Write([]byte(body)) }

func writeJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func isUserSignIns(r *http.Request) bool {
	return strings.EqualFold(r.URL.Path, "/v1.0/auditLogs/signIns")
}

func TestEntraSignInsPaging(t *testing.T) {
	events := graphSpray()
	var srv *logServer
	srv = newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.Header.Get("Authorization") != "Bearer "+signInToken {
			t.Errorf("authorization header is wrong")
		}
		page := map[string]any{"value": []any{}}
		if isUserSignIns(r) {
			start, _ := strconv.Atoi(r.URL.Query().Get("$skiptoken"))
			end := min(start+50, len(events))
			page["value"] = events[start:end]
			if end < len(events) {
				// Graph changes the case of the path in next links.
				page["@odata.nextLink"] = fmt.Sprintf("%s/v1.0/auditLogs/signins?$top=1000&$skiptoken=%d", srv.URL, end)
			}
		}
		writeJSON(w, page)
	})
	col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
	facts, findings, errText := collectSignIns(t, col)
	if errText != "" {
		t.Fatal(errText)
	}
	wantFindings(t, findings, "idp.password_spray HIGH 203.0.113.9", "idp.sign_in_after_spray CRITICAL User0007@example.com")
	if n := intOf(facts[0].Data["attempts"]); n != 120 {
		t.Fatalf("attempts = %d", n)
	}
	if text := fmt.Sprint(facts); strings.Contains(text, user(8)) {
		t.Fatalf("facts name a targeted user: %s", text)
	}

	var got []string
	for _, r := range srv.requests() {
		if strings.Contains(r.URL.Path, "beta") {
			t.Errorf("beta endpoint requested without service_principals_beta: %s", r.URL)
		}
		q := r.URL.Query()
		got = append(got, r.URL.Path+" "+q.Get("$filter")+" "+q.Get("$top"))
	}
	want := []string{
		"/v1.0/auditLogs/signIns createdDateTime ge 2026-06-01T00:00:00Z and createdDateTime le 2026-06-02T00:05:00Z 1000",
		"/v1.0/auditLogs/signins  1000", "/v1.0/auditLogs/signins  1000",
		"/v1.0/auditLogs/directoryAudits activityDateTime ge 2026-06-01T00:00:00Z and activityDateTime le 2026-06-02T00:05:00Z and activityDisplayName eq 'Add service principal credentials' 1000",
		"/v1.0/auditLogs/directoryAudits activityDateTime ge 2026-06-01T00:00:00Z and activityDateTime le 2026-06-02T00:05:00Z and startswith(activityDisplayName,'Update application') 1000",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	assertSignInCopy(t, findings)
}

func intOf(v any) int { n, _ := v.(int); return n }

func assertSignInCopy(t *testing.T, findings []core.Finding) {
	t.Helper()
	for _, f := range findings {
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Errorf("%s: %v", f.RuleID, err)
		}
		// Containment reads these keys as an address to block or an account, process, or container of a host.
		for _, key := range []string{"source_ip", "attacker_ip", "remote_ip", "remote_addr", "peer_ip", "c2_ip", "username", "user", "account", "container_id", "pid"} {
			if _, ok := f.Evidence[key]; ok {
				t.Errorf("%s: evidence key %s", f.RuleID, key)
			}
		}
		raw, _ := json.Marshal(f)
		if strings.Contains(string(raw), "[REDACTED") || strings.Contains(string(raw), signInToken) {
			t.Errorf("%s: %s", f.RuleID, raw)
		}
		if n := len([]rune(f.Title)); n > 72 || strings.Contains(f.Title+f.Explanation, "!") {
			t.Errorf("%s: title %q", f.RuleID, f.Title)
		}
		if len(f.Remediation.Before) == 0 || f.Evidence["mitre_techniques"] == nil {
			t.Errorf("%s: remediation or MITRE technique is missing", f.RuleID)
		}
		// Everything about an account at an identity provider is decided on its website.
		if len(f.Remediation.Commands) > 0 {
			t.Errorf("%s: commands %q", f.RuleID, f.Remediation.Commands)
		}
		for _, text := range append(noteTexts(f), f.Title, f.Explanation) {
			if err := ui.ValidateCopy(text); err != nil {
				t.Errorf("%s: %v: %s", f.RuleID, err, text)
			}
		}
	}
}

func noteTexts(f core.Finding) (texts []string) {
	for _, n := range f.Remediation.Before {
		texts = append(texts, n.Text)
	}
	return texts
}

func TestEntraSignInsNotAssessed(t *testing.T) {
	fail := func(status int, code, message string) func(http.ResponseWriter, *http.Request, int) {
		return func(w http.ResponseWriter, _ *http.Request, _ int) {
			w.WriteHeader(status)
			writeJSON(w, map[string]any{"error": map[string]any{"code": code, "message": message}})
		}
	}
	const all = "user sign-ins, directory audit log Not assessed · "
	for name, tc := range map[string]struct {
		handler func(http.ResponseWriter, *http.Request, int)
		want    string
	}{
		"permission": {fail(403, "Authentication_MSGraphPermissionMissing", "The principal does not have required permission"),
			all + "permission AuditLog.Read.All missing (HTTP 403 Authentication_MSGraphPermissionMissing)"},
		"license 403": {fail(403, "Authentication_RequestFromNonPremiumTenantOrB2CTenant", "Neither tenant is B2C or tenant doesn't have premium license"),
			all + "Microsoft Entra ID P1 license missing (HTTP 403 Authentication_RequestFromNonPremiumTenantOrB2CTenant)"},
		"license 400": {fail(400, "BadRequest", "tenant doesn't have premium license"),
			all + "Microsoft Entra ID P1 license missing (HTTP 400 BadRequest)"},
		"token":              {fail(401, "InvalidAuthenticationToken", "expired"), all + "access token rejected (HTTP 401 InvalidAuthenticationToken)"},
		"hostile error code": {fail(403, "x\x1b[2J<script>", "x"), all + "permission AuditLog.Read.All missing (HTTP 403)"},
		"HTML":               {func(w http.ResponseWriter, _ *http.Request, _ int) { writeText(w, "<html>proxy</html>") }, all + "malformed JSON in response"},
		"no value list":      {func(w http.ResponseWriter, _ *http.Request, _ int) { writeText(w, `{}`) }, all + "malformed JSON in response"},
		"cut JSON":           {func(w http.ResponseWriter, _ *http.Request, _ int) { writeText(w, `{"value":[{"id":"1"`) }, all + "malformed JSON in response"},
		"malformed time": {func(w http.ResponseWriter, _ *http.Request, _ int) {
			writeText(w, `{"value":[{"createdDateTime":"yesterday","activityDateTime":"yesterday"}]}`)
		}, all + "malformed event time in response"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newLogServer(t, tc.handler)
			col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
			_, findings, errText := collectSignIns(t, col)
			if errText != tc.want || len(findings) != 0 {
				t.Fatalf("error %q, want %q (findings %v)", errText, tc.want, summary(findings))
			}
		})
	}
}

// Detections from the part that was read are returned with the error.
func TestEntraSignInsPartial(t *testing.T) {
	events := graphSpray()
	t.Run("audit log permission differs", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			if isUserSignIns(r) {
				writeJSON(w, map[string]any{"value": events})
				return
			}
			w.WriteHeader(http.StatusForbidden)
		})
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		_, findings, errText := collectSignIns(t, col)
		wantFindings(t, findings, "idp.password_spray HIGH 203.0.113.9", "idp.sign_in_after_spray CRITICAL User0007@example.com")
		if errText != "directory audit log Not assessed · permission AuditLog.Read.All missing (HTTP 403)" {
			t.Fatal(errText)
		}
	})
	t.Run("max_events", func(t *testing.T) {
		var srv *logServer
		srv = newLogServer(t, func(w http.ResponseWriter, r *http.Request, n int) {
			page := map[string]any{"value": []any{}}
			if isUserSignIns(r) {
				big := make([]map[string]any, 1000)
				for i := range big {
					big[i] = graphUser(n*1000+i, at(23*time.Hour-time.Duration(n*1000+i)*time.Second), "198.51.100.7", user(i), 0)
				}
				page["value"], page["@odata.nextLink"] = big, fmt.Sprintf("%s/v1.0/auditLogs/signIns?$skiptoken=%d", srv.URL, n)
			}
			writeJSON(w, page)
		})
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{MaxEvents: 3000})
		_, _, errText := collectSignIns(t, col)
		if errText != "user sign-ins before 2026-06-01T21:53:21Z Not assessed · max_events 3000 reached" {
			t.Fatal(errText)
		}
		if n := len(srv.requests()); n != 5 {
			t.Fatalf("%d requests", n)
		}
	})
	t.Run("next link repeats", func(t *testing.T) {
		var srv *logServer
		srv = newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			writeJSON(w, map[string]any{"value": []any{}, "@odata.nextLink": srv.URL + r.URL.Path + "?$skiptoken=same"})
		})
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		_, _, errText := collectSignIns(t, col)
		if errText != "user sign-ins, directory audit log Not assessed · next-page link repeats" || len(srv.requests()) != 6 {
			t.Fatalf("%s after %d requests", errText, len(srv.requests()))
		}
	})
}

// The token is sent to the configured host only.
func TestSignInTokenStaysOnConfiguredHost(t *testing.T) {
	other := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) { writeText(w, `{"value":[]}`) })
	// .invalid never resolves, so a regression cannot reach a real host.
	for name, target := range map[string]string{
		"other port":      other.URL + "/v1.0/auditLogs/signIns?$skiptoken=1",
		"other host":      "https://graph.example.invalid/v1.0/auditLogs/signIns?$skiptoken=1",
		"user info":       "http://127.0.0.1@example.invalid/v1.0/auditLogs/signIns",
		"scheme-relative": "//graph.example.invalid/v1.0/auditLogs/signIns",
		"other path":      "/v1.0/users",
	} {
		t.Run(name, func(t *testing.T) {
			var srv *logServer
			srv = newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
				link := target
				if strings.HasPrefix(link, "/v1.0") {
					link = srv.URL + link
				}
				writeJSON(w, map[string]any{"value": []any{}, "@odata.nextLink": link})
			})
			col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
			_, _, errText := collectSignIns(t, col)
			if !strings.HasPrefix(errText, "user sign-ins, directory audit log Not assessed") || !strings.Contains(errText, "was not followed") || len(srv.requests()) != 3 {
				t.Fatalf("%q after %d requests", errText, len(srv.requests()))
			}
		})
	}
	t.Run("redirect", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
		})
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); !strings.Contains(errText, "redirect was not followed (HTTP 302)") {
			t.Fatal(errText)
		}
	})
	t.Run("okta link header", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			w.Header().Add("Link", "<"+other.URL+`/api/v1/logs?after=1>; rel="next"`)
			writeText(w, `[]`)
		})
		col, _ := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); !strings.Contains(errText, "another host and was not followed") {
			t.Fatal(errText)
		}
	})
	if n := len(other.requests()); n != 0 {
		t.Fatalf("other host received %d requests", n)
	}

	for _, base := range []string{"http://graph.example.com/v1.0", "http://192.0.2.1/v1.0", "ftp://example.com", "https://user:pw@example.com", "graph.example.com"} {
		if _, err := NewSignInLogCollector(SignInLogCollectorConfig{Provider: "entra_id", BaseURL: base}); err == nil {
			t.Errorf("base_url %s accepted", base)
		}
	}
}

func TestSignInThrottling(t *testing.T) {
	t.Run("Graph Retry-After", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, n int) {
			if n <= 2 {
				w.Header().Set("Retry-After", "17")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			writeJSON(w, map[string]any{"value": []any{}})
		})
		col, log := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "" {
			t.Fatal(errText)
		}
		if len(log.waits) != 2 || log.waits[0] != 17*time.Second || log.waits[1] != 17*time.Second {
			t.Fatalf("waits %v", log.waits)
		}
	})
	t.Run("throttled for good", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(http.StatusServiceUnavailable) })
		col, log := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		_, _, errText := collectSignIns(t, col)
		if errText != "user sign-ins, directory audit log Not assessed · throttled (HTTP 503, retry after 1m4s)" {
			t.Fatal(errText)
		}
		if n := len(srv.requests()); n != 3*(maxSignInRetries+1) || log.waits[0] != 2*time.Second || log.waits[1] != 4*time.Second {
			t.Fatalf("%d requests, waits %v", n, log.waits)
		}
	})
	t.Run("wait longer than the limit", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusTooManyRequests)
		})
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); !strings.Contains(errText, "throttled (HTTP 429, retry after 2h0m0s)") || len(srv.requests()) != 3 {
			t.Fatalf("%s after %d requests", errText, len(srv.requests()))
		}
	})
	t.Run("Okta X-Rate-Limit-Reset", func(t *testing.T) {
		served := signInBase.Add(48 * time.Hour)
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, n int) {
			w.Header().Set("Date", served.Format(http.TimeFormat))
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(served.Add(30*time.Second).Unix(), 10))
			if n == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.Header().Set("X-Rate-Limit-Limit", "60")
			w.Header().Set("X-Rate-Limit-Remaining", "3")
			writeText(w, `[]`)
		})
		col, log := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "" {
			t.Fatal(errText)
		}
		// The second wait keeps the last tenth of the allowance for other log consumers.
		if len(log.waits) != 2 || log.waits[0] != 31*time.Second || log.waits[1] < 30*time.Second || log.waits[1] > 31*time.Second {
			t.Fatalf("waits %v", log.waits)
		}
	})
	t.Run("Okta out of time", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, n int) {
			if n > 1 {
				writeText(w, `[]`)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			writeText(w, `{"errorCode":"E0000009","errorSummary":"The request took too long","errorId":"oae1"}`)
		})
		col, log := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "" || len(log.waits) != 1 || log.waits[0] != oktaSlowWait {
			t.Fatalf("%s waits %v", errText, log.waits)
		}
	})
	t.Run("Graph pacing", func(t *testing.T) {
		var srv *logServer
		srv = newLogServer(t, func(w http.ResponseWriter, r *http.Request, n int) {
			page := map[string]any{"value": []any{}}
			if n < 8 {
				page["@odata.nextLink"] = fmt.Sprintf("%s%s?$skiptoken=%d", srv.URL, r.URL.Path, n)
			}
			writeJSON(w, page)
		})
		col, log := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "" {
			t.Fatal(errText)
		}
		if n := len(srv.requests()); n != 10 || len(log.waits) != n-graphReportRequests {
			t.Fatalf("%d requests, waits %v", n, log.waits)
		}
	})
	t.Run("canceled audit", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(http.StatusTooManyRequests) })
		col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
		ctx, cancel := context.WithCancel(t.Context())
		col.cfg.Sleep = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
		if _, err := col.Collect(ctx, core.TargetConfig{}); err != context.Canceled {
			t.Fatal(err)
		}
	})
}

func TestEntraServicePrincipalsAndAudits(t *testing.T) {
	const appID, spID, objectID = "11111111-0000-4000-8000-000000000001", "22222222-0000-4000-8000-000000000002", "33333333-0000-4000-8000-000000000003"
	const oldKey, newKey = "44444444-0000-4000-8000-000000000004", "55555555-0000-4000-8000-000000000005"
	sp := func(i int, when time.Time, code int) map[string]any {
		return map[string]any{"id": fmt.Sprintf("sp%d", i), "createdDateTime": when.Format(time.RFC3339), "appId": appID, "servicePrincipalId": spID,
			"servicePrincipalName": "billing", "ipAddress": "203.0.113.9", "status": map[string]any{"errorCode": code}, "userId": "", "userPrincipalName": "",
			"signInEventTypes": []any{"servicePrincipal"}, "autonomousSystemNumber": 64500, "userAgent": ""}
	}
	desc := func(ids ...string) string {
		var parts []string
		for _, id := range ids {
			parts = append(parts, `"[KeyIdentifier=`+id+`,KeyType=Password,KeyUsage=Verify,DisplayName=ci]"`)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	audit := func(activity, before, after, result string, initiator map[string]any) map[string]any {
		return map[string]any{"id": "a", "activityDateTime": at(21 * time.Hour).Format(time.RFC3339), "activityDisplayName": activity, "result": result, "initiatedBy": initiator,
			"category": "ApplicationManagement", "loggedByService": "Core Directory", "resultReason": "", "additionalDetails": []any{},
			"targetResources": []any{map[string]any{"id": objectID, "displayName": "payroll", "type": "Application", "userPrincipalName": nil, "groupType": nil,
				"modifiedProperties": []any{map[string]any{"displayName": "KeyDescription", "oldValue": before, "newValue": after}}}}}
	}
	admin := map[string]any{"user": map[string]any{"id": "u1", "displayName": nil, "userPrincipalName": "admin@example.com", "ipAddress": "198.51.100.7"}, "app": nil}
	byApp := map[string]any{"app": map[string]any{"appId": appID, "displayName": "billing", "servicePrincipalId": spID, "servicePrincipalName": nil}, "user": nil}
	onService := func(a map[string]any) map[string]any {
		a["targetResources"].([]any)[0].(map[string]any)["type"] = "ServicePrincipal"
		return a
	}
	const page = "Entra ID → App registrations → payroll → Certificates & secrets"
	const manage = "Update application \u2013 Certificates and secrets management "

	for name, tc := range map[string]struct {
		audits []any
		want   []string
		says   string // the last notes of the last finding
	}{
		"secret added by the service principal": {[]any{audit(manage, desc(oldKey), desc(oldKey, newKey), "success", byApp)},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing", "idp.app_credential_added HIGH payroll"},
			"Otherwise delete the key on the page " + page + ". This cannot be undone. These were added: " + newKey},
		"secret added to the service principal": {[]any{onService(audit(manage, desc(oldKey), desc(oldKey, newKey), "success", admin))},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing", "idp.app_credential_added LOW payroll"},
			"delete the key there. This cannot be undone: az ad sp credential delete --id " + objectID + " --key-id " + newKey},
		"secret added by an administrator": {[]any{audit(manage, desc(), desc(newKey), "success", admin)},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing", "idp.app_credential_added LOW payroll"}, "Ask admin@example.com about it."},
		"certificate added": {[]any{onService(audit(manage, desc(), strings.ReplaceAll(desc(newKey), "Password", "AsymmetricX509Cert"), "success", admin))},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing", "idp.app_credential_added LOW payroll"},
			"az ad sp credential delete --id " + objectID + " --key-id " + newKey + " --cert"},
		"secret removed": {[]any{audit(manage, desc(oldKey, newKey), desc(oldKey), "success", admin)},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing"}, "If one of you replaced an expired key of the program shortly before"},
		"failed change": {[]any{audit(manage, desc(), desc(newKey), "failure", admin)},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing"}, "If one of you replaced an expired key of the program shortly before"},
		"other application update": {[]any{audit("Update application", desc(), desc(newKey), "success", admin)},
			[]string{"idp.service_principal_sign_in_after_failures MEDIUM billing"}, "If one of you replaced an expired key of the program shortly before"},
	} {
		t.Run(name, func(t *testing.T) {
			var betaFilter string
			srv := newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
				var value = []any{}
				switch {
				case r.URL.Path == "/beta/auditLogs/signIns":
					betaFilter = r.URL.Query().Get("$filter")
					value = []any{sp(2, at(20*time.Hour+time.Minute), 0), sp(1, at(20*time.Hour), 7000215)}
				case strings.Contains(r.URL.Query().Get("$filter"), "startswith"):
					value = tc.audits
				}
				writeJSON(w, map[string]any{"value": value})
			})
			col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{ServicePrincipalsBeta: true})
			_, findings, errText := collectSignIns(t, col)
			if errText != "" {
				t.Fatal(errText)
			}
			wantFindings(t, findings, tc.want...)
			assertSignInCopy(t, findings)
			if !strings.HasSuffix(betaFilter, ") and signInEventTypes/any(t: t eq 'servicePrincipal')") {
				t.Errorf("beta filter %q", betaFilter)
			}
			if said := strings.Join(noteTexts(findings[len(findings)-1]), " "); !strings.Contains(said, tc.says) {
				t.Errorf("notes %q, want %q", said, tc.says)
			}
		})
	}
}

func TestSignInUntrustedFields(t *testing.T) {
	hostile := "evil\x1b[31m\u202e\u2066user\r\n# rm -rf /\x00" + strings.Repeat("A", 5000)
	events := graphSpray()
	events[0]["userPrincipalName"] = hostile
	events[0]["userId"] = "x; rm -rf /"
	for _, e := range events {
		e["appDisplayName"] = "\u202eapp\nname" + strings.Repeat("B", 100_000)
		e["deviceDetail"] = map[string]any{"browser": "<script>\x07" + strings.Repeat("C", 5000), "operatingSystem": "\u2028Linux"}
	}
	for i := 1; i < 20; i++ {
		events[i]["ipAddress"] = "not an address\n; id"
	}
	srv := newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if isUserSignIns(r) {
			writeJSON(w, map[string]any{"value": events})
			return
		}
		writeJSON(w, map[string]any{"value": []any{}})
	})
	col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
	_, findings, errText := collectSignIns(t, col)
	if errText != "" || len(findings) != 2 {
		t.Fatalf("%s %v", errText, summary(findings))
	}
	assertSignInCopy(t, findings)
	for _, f := range findings {
		for _, text := range append(noteTexts(f), f.Title, f.Explanation, f.Asset.Name, fmt.Sprint(f.Evidence)) {
			if strings.ContainsAny(text, "\x00\x07\x1b\r\n\u202e\u2066\u2028") {
				t.Errorf("control or format character in %q", text)
			}
			if len(text) > 4000 {
				t.Errorf("text of %d bytes", len(text))
			}
		}
	}
}

func TestSignInTimeBounds(t *testing.T) {
	events := graphSpray()
	for i, e := range events {
		when := at(-2*time.Hour + time.Duration(i)*time.Second) // before the lookback
		if i%2 == 0 {
			when = at(26*time.Hour + time.Duration(i)*time.Second) // after the clock skew allowance
		}
		e["createdDateTime"] = when.Format(time.RFC3339)
	}
	srv := newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if isUserSignIns(r) {
			writeJSON(w, map[string]any{"value": events})
			return
		}
		writeJSON(w, map[string]any{"value": []any{}})
	})
	col, _ := signInCollector(t, "entra_id", srv.URL+"/v1.0", core.IdPSignInLogsConfig{})
	if _, findings, errText := collectSignIns(t, col); errText != "" || len(findings) != 0 {
		t.Fatalf("%s %v", errText, summary(findings))
	}
}

func TestSignInResponseSizeLimit(t *testing.T) {
	srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		chunk := []byte(strings.Repeat(" ", 1<<20))
		for range maxSignInPageBytes>>20 + 1 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	col, _ := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
	if _, _, errText := collectSignIns(t, col); errText != "user sign-ins, credential events Not assessed · response is larger than 32 MiB" {
		t.Fatal(errText)
	}
}

func oktaEvent(i int, when time.Time, eventType, user, result, reason string) map[string]any {
	return map[string]any{
		"uuid": fmt.Sprintf("o%d", i), "published": when.Format("2006-01-02T15:04:05.000Z"), "eventType": eventType,
		"version": "0", "severity": "INFO", "displayMessage": "", "legacyEventType": nil, "target": nil,
		"actor":   map[string]any{"id": "00u" + strconv.Itoa(i%1000), "type": "User", "alternateId": user, "displayName": "Person", "detailEntry": nil},
		"client":  map[string]any{"ipAddress": "203.0.113.9", "device": "Unknown", "zone": "null", "id": nil, "userAgent": map[string]any{"rawUserAgent": "python-requests/2.32", "os": "Unknown", "browser": "UNKNOWN"}},
		"outcome": map[string]any{"result": result, "reason": reason}, "securityContext": map[string]any{"asNumber": 64500, "asOrg": nil, "isProxy": false},
		"authenticationContext": map[string]any{"authenticationStep": 0, "credentialType": nil, "credentialProvider": nil, "externalSessionId": "unknown"},
		"debugContext":          map[string]any{"debugData": map[string]any{"requestUri": "/idp/idx/identify"}},
		"transaction":           map[string]any{"id": fmt.Sprintf("t%d", i), "type": "WEB", "detail": map[string]any{}},
	}
}

func TestOktaSignIns(t *testing.T) {
	var events []map[string]any
	add := func(e map[string]any) { events = append(events, e) }
	for i := range 120 {
		when := at(20*time.Hour + time.Duration(i)*time.Second)
		add(oktaEvent(i, when, "user.authentication.auth_via_mfa", user(i%40), "FAILURE", "INVALID_CREDENTIALS"))
		// The same request also logs the session failure.
		dup := oktaEvent(i, when, "user.session.start", user(i%40), "FAILURE", "INVALID_CREDENTIALS")
		dup["uuid"] = fmt.Sprintf("dup%d", i)
		add(dup)
	}
	add(oktaEvent(200, at(20*time.Hour+10*time.Minute), "user.session.start", user(7), "SUCCESS", ""))
	// A second-factor failure says nothing about the password.
	push := oktaEvent(201, at(20*time.Hour+11*time.Minute), "user.authentication.auth_via_mfa", user(9), "SUCCESS", "")
	push["debugContext"] = map[string]any{"debugData": map[string]any{"factor": "OKTA_VERIFY_PUSH"}}
	add(push)
	// The same in Classic Engine, which names the credential in another field.
	code := oktaEvent(202, at(20*time.Hour+12*time.Minute), "user.authentication.auth_via_mfa", user(9), "FAILURE", "INVALID_CREDENTIALS")
	code["authenticationContext"] = map[string]any{"authenticationStep": 0, "credentialType": "OTP", "credentialProvider": "GOOGLE"}
	add(code)
	token := oktaEvent(300, at(20*time.Hour+20*time.Minute), "system.api_token.create", user(7), "SUCCESS", "")
	token["target"] = []any{map[string]any{"id": "00u7", "type": "User", "displayName": "Person"}, map[string]any{"id": "00T1", "type": "Token", "displayName": "backup"}}

	var srv *logServer
	srv = newLogServer(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		q := r.URL.Query()
		if r.Header.Get("Authorization") != "SSWS "+signInToken || r.URL.Path != "/api/v1/logs" {
			t.Errorf("request %s", r.URL)
		}
		if strings.Contains(q.Get("filter"), "api_token") {
			// Whatever else a page has, such as after a link without the filter, is no new key.
			writeJSON(w, []any{oktaEvent(301, at(20*time.Hour+21*time.Minute), "policy.lifecycle.update", user(7), "SUCCESS", ""), token})
			return
		}
		if q.Get("after") == "" && (q.Get("since") != "2026-06-01T00:00:00.000Z" || q.Get("until") != "2026-06-02T00:05:00.000Z" || q.Get("sortOrder") != "DESCENDING" || q.Get("limit") != "1000") {
			t.Errorf("query %s", r.URL.RawQuery)
		}
		start, _ := strconv.Atoi(q.Get("after"))
		end := min(start+100, len(events))
		w.Header().Add("Link", "<"+srv.URL+`/api/v1/logs>; rel="self"`)
		if end < len(events) {
			w.Header().Add("Link", fmt.Sprintf(`<%s/api/v1/logs?after=%d>; rel="next"`, srv.URL, end))
		}
		writeJSON(w, events[start:end])
	})
	col, _ := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
	facts, findings, errText := collectSignIns(t, col)
	if errText != "" {
		t.Fatal(errText)
	}
	wantFindings(t, findings, "idp.password_spray HIGH 203.0.113.9", "idp.sign_in_after_spray CRITICAL "+user(7), "idp.app_credential_added CRITICAL backup")
	if n := intOf(facts[0].Data["attempts"]); n != 120 {
		t.Fatalf("attempts = %d, want one per request", n)
	}
	assertSignInCopy(t, findings)

	t.Run("scope missing", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
			w.WriteHeader(http.StatusForbidden)
			writeText(w, `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action"}`)
		})
		col, _ := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "user sign-ins, credential events Not assessed · permission okta.logs.read missing (HTTP 403 E0000006)" {
			t.Fatal(errText)
		}
	})
	t.Run("malformed JSON", func(t *testing.T) {
		srv := newLogServer(t, func(w http.ResponseWriter, _ *http.Request, _ int) { writeText(w, `null`) })
		col, _ := signInCollector(t, "okta", srv.URL, core.IdPSignInLogsConfig{})
		if _, _, errText := collectSignIns(t, col); errText != "user sign-ins, credential events Not assessed · malformed JSON in response" {
			t.Fatal(errText)
		}
	})
}

// Entra ID has one user ID for all names that it does not know. Without a name, that is not one person.
func TestUnknownUsersAreNotOnePerson(t *testing.T) {
	var got []signInEvent
	s := &signInSession{since: signInBase, until: signInBase.Add(time.Hour), texts: map[string]string{}}
	body := fmt.Sprintf(`{"value":[
		{"id":"1","createdDateTime":%[1]q,"userId":%[2]q,"userPrincipalName":"","ipAddress":"203.0.113.9","status":{"errorCode":50034}},
		{"id":"2","createdDateTime":%[1]q,"userId":%[2]q,"userPrincipalName":"kim@example.com","ipAddress":"203.0.113.9","status":{"errorCode":50034}}
	]}`, signInBase.Format(time.RFC3339), zeroGUID)
	if _, err := s.graphSignIns(&got, false)([]byte(body), nil); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].user != "kim@example.com" || got[0].userID != "" {
		t.Fatalf("%+v", got)
	}
}
