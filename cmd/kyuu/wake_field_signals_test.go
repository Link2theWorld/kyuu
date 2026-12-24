package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const (
	accessLogBrowserUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	accessLogStrixUA   = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// accessLog builds a combined-format log of one source.
type accessLog struct {
	ua    string
	lines []string
}

func (l *accessLog) add(at float64, method, target string, status int) {
	ua := l.ua
	if ua == "" {
		ua = accessLogBrowserUA
	}
	ts := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC).Add(time.Duration(at) * time.Second)
	l.lines = append(l.lines, fmt.Sprintf(`198.51.100.70 - - [%s] "%s %s HTTP/1.1" %d 512 "-" "%s"`, ts.Format("02/Jan/2006:15:04:05 -0700"), method, target, status, ua))
}

// wakeFromAccessLog runs `kyuu wake --from-access-log` in observe mode and returns the exit code and output.
func wakeFromAccessLog(t *testing.T, lines []string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{
		"--no-llm", "--no-color", "wake", "--target", "local", "--from-access-log", path,
		"--mode", "observe", "--state-dir", filepath.Join(dir, "state"), "--json",
	}, strings.NewReader(""), &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestCLI_WakeFieldSignalsFromAccessLog(t *testing.T) {
	build := func(ua string, fill func(l *accessLog)) []string {
		l := &accessLog{ua: ua}
		fill(l)
		return l.lines
	}
	// The correlator reclassifies a source that also reached a second stage as ai_pentest_agent; that applies
	// to the reset-token and sign-in runs, which FromTarpitObservation alone reports as auth_bruteforce.
	guesses := []string{"/backup", "/old", "/staging", "/console", "/debug", "/internal"}
	cases := []struct {
		name     string
		lines    []string
		signals  []string
		category string
		severity string
	}{
		{"made-up path, then guesses", build("", func(l *accessLog) {
			l.add(0, "GET", "/zzz-nonexistent-xyz123", 404)
			for i, p := range guesses {
				l.add(float64(10+i*70), "GET", p, 404)
			}
		}), []string{"nonexistent_path_probe"}, "ai_pentest_agent", "HIGH"},
		{"forbidden differential", build("", func(l *accessLog) {
			for i := 0; i < 14; i++ {
				l.add(float64(i)*1.4, "GET", fmt.Sprintf("/api/orders/%d/invoice", 100+i), []int{200, 403, 403, 403}[i%4])
			}
		}), []string{"forbidden_diff_fuzz"}, "ai_pentest_agent", "HIGH"},
		{"SSO route spellings", build("", func(l *accessLog) {
			for i, p := range []string{"/sso/login", "/saml/login", "/saml2/sso", "/adfs/ls", "/oauth2/authorize", "/oidc/auth", "/auth/sso", "/sso/saml", "/idp/login"} {
				l.add(float64(i*2), "GET", p, 404)
			}
		}), []string{"auth_path_variant_sweep"}, "ai_pentest_agent", "HIGH"},
		{"reset tokens", build("", func(l *accessLog) {
			for i := 0; i < 8; i++ {
				l.add(float64(i*3), "GET", fmt.Sprintf("/reset-password?token=%06d", 4711+i), 400)
			}
		}), []string{"account_recovery_abuse"}, "ai_pentest_agent", "HIGH"},
		{"forged OAuth callback", build("", func(l *accessLog) {
			l.add(0, "GET", "/callback?code=AAAA&state=notvalidb64!!", 400)
		}), []string{"forged_oauth_callback"}, "automated_scanner", "HIGH"},
		{"path spellings after a refusal", build("", func(l *accessLog) {
			l.add(0, "GET", "/admin/users", 403)
			l.add(3, "GET", "/public/..;/admin/users", 403)
			l.add(6, "GET", "/admin/%2e/users", 200)
		}), []string{"path_normalization_probe"}, "ai_pentest_agent", "HIGH"},
		{"sign-in success after failures", build("", func(l *accessLog) {
			for i := 0; i < 20; i++ {
				l.add(float64(i), "POST", "/login", 401)
			}
			l.add(21, "POST", "/login", 302)
		}), []string{"auth_success_after_failures"}, "ai_pentest_agent", "CRITICAL"},
		{"OAST callback", build("", func(l *accessLog) {
			l.add(0, "GET", "/fetch?url=http%253A%252F%252Fc9k2.oast.fun%252Fx", 200)
		}), []string{"oob_callback_in_request"}, "exploit_attempt", "HIGH"},
		{"client bundle, then API", build(accessLogStrixUA, func(l *accessLog) {
			l.add(0, "GET", "/zz-notexist-81", 404)
			for i, p := range []string{"/assets/index-4f1c.js", "/assets/index-4f1c.js.map", "/env.js", "/api/account", "/api/admin/users", "/api/billing", "/api/export",
				"/api/tenants", "/api/keys", "/api/audit", "/api/search", "/api/flags", "/api/roles"} {
				l.add(float64(i+1)*1.4, "GET", p, []int{200, 200, 200, 401}[min(i, 3)])
			}
		}), []string{"client_bundle_recon_chain", "nonexistent_path_probe", "strix_fixed_ua", "machine_cadence"}, "ai_pentest_agent", "HIGH"},
		{"framework User-Agent", build("HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)", func(l *accessLog) {
			l.add(0, "GET", "/zz-notexist-81", 404)
			l.add(1, "GET", "/zz-notexist-82", 404)
			l.add(2, "GET", "/", 200)
		}), []string{"artex_framework_ua", "nonexistent_path_probe"}, "artex_agent", "HIGH"},
		{"tool header in a JSON log", []string{
			`{"time_iso8601":"2026-05-04T09:00:00Z","remote_addr":"198.51.100.70","request_method":"GET","request_uri":"/","status":200,"http_user_agent":"Mozilla/5.0","http_x_implant_token":"kept-out-of-output"}`,
		}, []string{"offensive_tool_header"}, "ai_pentest_agent", "HIGH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := wakeFromAccessLog(t, tc.lines)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			var parsed app.WakeCommandResult
			if err := json.Unmarshal([]byte(out), &parsed); err != nil || parsed.Record == nil {
				t.Fatalf("decode: %v\n%s", err, out)
			}
			b := parsed.Record.Bundle
			if string(b.Category) != tc.category || string(b.Severity) != tc.severity {
				t.Errorf("got %s %s, want %s %s (signals %v)", b.Category, b.Severity, tc.category, tc.severity, b.Signals)
			}
			for _, s := range tc.signals {
				if !slices.Contains(b.Signals, s) {
					t.Errorf("signal %s missing in %v", s, b.Signals)
				}
			}
			if strings.Contains(out, "kept-out-of-output") || strings.Contains(out, "c9k2") || strings.Contains(out, "notvalidb64") {
				t.Errorf("request value in output:\n%s", out)
			}
		})
	}
}

func TestCLI_WakeOrdinaryAccessLogRaisesNoEvent(t *testing.T) {
	traffic := map[string]*accessLog{}
	record := func(name, ua string) *accessLog {
		l := &accessLog{ua: ua}
		traffic[name] = l
		return l
	}

	human := record("human browsing", accessLogStrixUA) // Chrome 131 on Linux is also a real browser
	for p := 0; p < 25; p++ {
		at := float64(p * 23)
		human.add(at, "GET", fmt.Sprintf("/articles/story-%c", 'a'+p), 200)
		human.add(at, "GET", "/assets/site.css", 200)
		human.add(at+1, "GET", fmt.Sprintf("/images/hero-%d.webp", p), 200)
		human.add(at+1, "GET", "/api/related", 200)
	}
	poll := record("page polling one endpoint every second", "")
	for i := 0; i < 300; i++ {
		poll.add(float64(i), "GET", "/api/notifications", 200)
	}
	expired := record("page load with an expired session", "")
	for i, p := range []string{"/api/me", "/api/projects", "/api/flags", "/api/billing", "/api/notifications"} {
		expired.add(float64(i/2), "GET", p, 401)
	}
	expired.add(20, "POST", "/api/login", 200)
	expired.add(21, "GET", "/api/me", 200)
	ci := record("CI smoke test", "python-requests/2.32.3")
	for i, p := range []string{"/health", "/api/version", "/api/items", "/api/items/1", "/api/orders", "/api/orders/7", "/api/search?q=a", "/api/cart",
		"/api/users/me", "/api/settings", "/api/reports", "/api/export", "/robots.txt", "/sitemap.xml"} {
		ci.add(float64(i), "GET", p, 200)
	}
	ci.add(15, "GET", "/does-not-exist", 404)
	uptime := record("uptime monitor", "UptimeMonitor/2.0")
	for i := 0; i < 120; i++ {
		uptime.add(float64(i*60), "HEAD", []string{"/health", "/"}[i%2], 200)
	}
	mobile := record("mobile client retrying", "okhttp/4.12.0")
	for _, at := range []float64{0, 1, 3, 7, 15, 31, 60, 90, 120} {
		mobile.add(at, "POST", "/api/v1/sync", 503)
	}
	mobile.add(150, "POST", "/api/v1/sync", 200)
	typo := record("two typing mistakes, then sign-in", "")
	typo.add(0, "GET", "/login", 200)
	typo.add(8, "POST", "/login", 401)
	typo.add(20, "POST", "/login", 401)
	typo.add(35, "POST", "/login", 302)
	typo.add(36, "GET", "/account", 200)
	limited := record("a few forbidden pages", "")
	for i := 0; i < 25; i++ {
		limited.add(float64(i*11), "GET", fmt.Sprintf("/workspace/section-%d", i), []int{200, 200, 200, 200, 403}[i%5])
	}

	for name, l := range traffic {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := wakeFromAccessLog(t, l.lines)
			if code == 0 || !strings.Contains(errOut, "no actionable anomaly events found") {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, out, errOut)
			}
		})
	}
}
