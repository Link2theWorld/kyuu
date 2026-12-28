package anomaly

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func makeSyntheticAlgNoneJWT(sub string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"role":"admin"}`, sub)))
	return "Bearer " + hdr + "." + payload + "."
}

func TestLogTailWatcher_NginxCaddyFormatsAndZeroTokenPersistence(t *testing.T) {
	dir := t.TempDir()
	accessPath := filepath.Join(dir, "access.log")

	// Include a distinctive secret-like marker inside the synthetic alg=none JWT payload so we can prove
	// the raw Authorization token is NEVER persisted into emitted AnomalyEvent fields or JSON output.
	secretSentinel := "sentinel_do_not_persist_tok_9981"
	algNoneHeader := makeSyntheticAlgNoneJWT(secretSentinel)

	base := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)

	// 1) Flat Nginx JSON line with proxy-bypass headers
	nginxBypass, _ := json.Marshal(map[string]any{
		"time_iso8601":          base.Format(time.RFC3339),
		"remote_addr":           "198.51.100.41",
		"host":                  "api.example.test",
		"request_method":        "GET",
		"request_uri":           "/api/v1/health",
		"status":                404,
		"http_user_agent":       "Mozilla/5.0",
		"http_x_original_url":   "/admin/internal",
		"http_x_rewrite_url":    "/internal/metrics",
		"http_x_forwarded_host": "admin.example.test",
	})

	// 2) Nested Caddy JSON line with JWT alg=none header
	caddyJWT, _ := json.Marshal(map[string]any{
		"ts":     float64(base.Add(5 * time.Second).Unix()),
		"status": 401,
		"request": map[string]any{
			"client_ip": "203.0.113.52",
			"host":      "pay-api.example.test",
			"method":    "POST",
			"uri":       "/api/v1/auth/session",
			"headers": map[string]any{
				"User-Agent":    []string{"Mozilla/5.0"},
				"Content-Type":  []string{"application/json"},
				"Authorization": []string{algNoneHeader},
			},
		},
	})

	// 3) Combined Log Format lines exercising vhost_header_enumeration via optional host= extension
	var clfLines []string
	for i, host := range []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test"} {
		tsStr := base.Add(time.Duration(i*15) * time.Second).Format("02/Jan/2006:15:04:05 -0700")
		clfLines = append(clfLines, fmt.Sprintf(`198.51.100.63 - - [%s] "GET / HTTP/1.1" 404 128 "-" "Mozilla/5.0" host=%s`, tsStr, host))
	}

	content := string(nginxBypass) + "\n" + string(caddyJWT) + "\n" + strings.Join(clfLines, "\n") + "\n"
	if err := os.WriteFile(accessPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	var events []AnomalyEvent
	watcher, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{accessPath},
		StartAtEnd:     false,
		TargetID:       "pay-api.example.test",
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewLogTailWatcher: %v", err)
	}
	if _, err := watcher.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if len(events) < 3 {
		t.Fatalf("expected >= 3 anomalies across Nginx JSON, Caddy JSON, and CLF logs; got %d", len(events))
	}

	var sawBypass, sawJWT, sawVhost bool
	for _, ev := range events {
		rawBytes, _ := json.Marshal(ev)
		rawStr := string(rawBytes)
		if strings.Contains(rawStr, secretSentinel) || strings.Contains(rawStr, algNoneHeader) {
			t.Fatalf("raw Authorization/JWT secret leaked into emitted AnomalyEvent: %s", rawStr)
		}
		if ev.Source != SourceAccessLog {
			t.Fatalf("expected SourceAccessLog, got %q", ev.Source)
		}
		for _, sig := range ev.Signals {
			if sig == "proxy_bypass_header_probe" && ev.SourceIP == "198.51.100.41" {
				sawBypass = true
				if len(ev.ProxyBypassHeaders) < 2 {
					t.Fatalf("expected ProxyBypassHeaders populated, got %v", ev.ProxyBypassHeaders)
				}
			}
			if sig == "jwt_alg_none_probe" && ev.SourceIP == "203.0.113.52" {
				sawJWT = true
			}
			if sig == "vhost_header_enumeration" && ev.SourceIP == "198.51.100.63" {
				sawVhost = true
			}
		}
	}
	if !sawBypass || !sawJWT || !sawVhost {
		t.Fatalf("missing expected signals: bypass=%v jwt=%v vhost=%v", sawBypass, sawJWT, sawVhost)
	}
}

func TestLogTailWatcher_SSHBackoffAndCrossPortCorrelation(t *testing.T) {
	dir := t.TempDir()
	sshPath := filepath.Join(dir, "auth.log")
	accessPath := filepath.Join(dir, "access.log")

	base := time.Date(2026, 4, 15, 11, 0, 0, 0, time.UTC)

	// 1) Polite low-rate SSH probe (only 2 probes from 198.51.100.77 — below standalone brute-force threshold!)
	// plus a separate IP 203.0.113.88 doing adaptive SSH backoff (fast probes then >=3s slow probes).
	sshLines := []string{
		fmt.Sprintf("%s edge-01 sshd[1001]: Invalid user deploy from 198.51.100.77 port 44120", base.Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[1002]: Connection closed by authenticating user root 198.51.100.77 port 44122 [preauth]", base.Add(8*time.Second).Format(time.RFC3339)),
		// Adaptive backoff IP: 3 fast probes (0.5s apart) followed by 4 slow probes (5s apart)
		fmt.Sprintf("%s edge-01 sshd[2001]: Failed publickey for invalid user ops from 203.0.113.88 port 51001 ssh2", base.Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2002]: Did not receive identification string from 203.0.113.88 port 51002", base.Add(500*time.Millisecond).Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2003]: banner exchange: Connection from 203.0.113.88 port 51003: invalid format", base.Add(1000*time.Millisecond).Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2004]: Failed password for invalid user admin from 203.0.113.88 port 51004 ssh2", base.Add(6*time.Second).Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2005]: Failed password for invalid user admin from 203.0.113.88 port 51005 ssh2", base.Add(11*time.Second).Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2006]: Failed password for invalid user admin from 203.0.113.88 port 51006 ssh2", base.Add(16*time.Second).Format(time.RFC3339)),
		fmt.Sprintf("%s edge-01 sshd[2007]: Failed password for invalid user admin from 203.0.113.88 port 51007 ssh2", base.Add(21*time.Second).Format(time.RFC3339)),
	}
	if err := os.WriteFile(sshPath, []byte(strings.Join(sshLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write ssh log: %v", err)
	}

	// 2) Same polite IP 198.51.100.77 later sends a proxy-bypass web probe on port 443.
	accessLine, _ := json.Marshal(map[string]any{
		"time_iso8601":        base.Add(2 * time.Minute).Format(time.RFC3339),
		"remote_addr":         "198.51.100.77",
		"host":                "api.example.test",
		"request_method":      "GET",
		"request_uri":         "/api/v1/status",
		"status":              404,
		"http_user_agent":     "Mozilla/5.0",
		"http_x_original_url": "/admin",
	})
	if err := os.WriteFile(accessPath, append(accessLine, '\n'), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	var events []AnomalyEvent
	watcher, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{accessPath},
		SSHLogPaths:    []string{sshPath},
		StartAtEnd:     false,
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewLogTailWatcher: %v", err)
	}
	if _, err := watcher.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}

	var sawSSHBackoff, sawCrossPort bool
	for _, ev := range events {
		for _, s := range ev.Signals {
			if s == "ssh_adaptive_backoff" && ev.SourceIP == "203.0.113.88" {
				sawSSHBackoff = true
			}
			if s == "multi_port_stage_progression" && ev.SourceIP == "198.51.100.77" {
				sawCrossPort = true
				if ev.Category != CategoryAIPentestAgent {
					t.Fatalf("expected CategoryAIPentestAgent for cross-port progression, got %s", ev.Category)
				}
				if ev.Severity.Weight() < core.RiskHigh.Weight() {
					t.Fatalf("expected >= HIGH severity, got %s", ev.Severity)
				}
			}
		}
	}
	if !sawSSHBackoff {
		t.Fatalf("expected ssh_adaptive_backoff for 203.0.113.88")
	}
	if !sawCrossPort {
		t.Fatalf("expected multi_port_stage_progression for 198.51.100.77 across SSH + HTTP logs")
	}
}

func TestLogTailWatcher_RotationTruncationOversizedAndStartAtEnd(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")

	base := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	mkBypassLine := func(ip string, ts time.Time) string {
		b, _ := json.Marshal(map[string]any{
			"time_iso8601":        ts.Format(time.RFC3339),
			"remote_addr":         ip,
			"host":                "api.example.test",
			"request_method":      "GET",
			"request_uri":         "/v1/probe",
			"status":              404,
			"http_x_original_url": "/admin",
		})
		return string(b) + "\n"
	}

	// Pre-existing line before daemon startup should be skipped when StartAtEnd=true.
	if err := os.WriteFile(logPath, []byte(mkBypassLine("198.51.100.10", base)), 0o600); err != nil {
		t.Fatalf("write initial log: %v", err)
	}

	var events []AnomalyEvent
	watcher, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{logPath},
		StartAtEnd:     true,
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewLogTailWatcher: %v", err)
	}
	if _, err := watcher.PollOnce(context.Background()); err != nil {
		t.Fatalf("initial PollOnce: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("StartAtEnd=true should skip pre-existing lines, got %d events", len(events))
	}

	// Append oversized garbage line (> 20 KiB) followed by valid trigger line.
	oversized := strings.Repeat("A", 24*1024) + "\n"
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	_, _ = f.WriteString(oversized + mkBypassLine("198.51.100.11", base.Add(10*time.Second)))
	_ = f.Close()

	if _, err := watcher.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after append: %v", err)
	}
	if len(events) != 1 || events[0].SourceIP != "198.51.100.11" {
		t.Fatalf("expected 1 event from 198.51.100.11 after oversized line, got %+v", events)
	}

	// Simulate logrotate (rename old file + create fresh inode).
	if err := os.Rename(logPath, filepath.Join(dir, "access.log.1")); err != nil {
		t.Fatalf("rename log: %v", err)
	}
	if err := os.WriteFile(logPath, []byte(mkBypassLine("198.51.100.12", base.Add(20*time.Second))), 0o600); err != nil {
		t.Fatalf("write rotated log: %v", err)
	}
	if _, err := watcher.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after rotation: %v", err)
	}
	if len(events) != 2 || events[1].SourceIP != "198.51.100.12" {
		t.Fatalf("expected event from rotated inode 198.51.100.12, got %+v", events)
	}

	// Simulate copytruncate (same inode shrunk below offset, then shorter new entry written).
	shortLine := mkBypassLine("198.51.100.13", base.Add(30*time.Second))
	// Make previous file larger first so offset > len(shortLine).
	f2, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append 2: %v", err)
	}
	_, _ = f2.WriteString(strings.Repeat(" ", 512) + "\n")
	_ = f2.Close()
	_, _ = watcher.PollOnce(context.Background())

	if err := os.WriteFile(logPath, []byte(shortLine), 0o600); err != nil {
		t.Fatalf("truncate & write log: %v", err)
	}
	if _, err := watcher.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce after copytruncate: %v", err)
	}
	if len(events) != 3 || events[2].SourceIP != "198.51.100.13" {
		t.Fatalf("expected event from copytruncate 198.51.100.13, got %+v", events)
	}

	// A copy that takes the place of the log, as rsync writes it, repeats the lines before the new one.
	next := filepath.Join(dir, "next")
	if err := os.WriteFile(next, []byte(shortLine+mkBypassLine("198.51.100.14", base.Add(40*time.Second))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, logPath); err != nil {
		t.Fatal(err)
	}
	if _, err := watcher.PollOnce(context.Background()); err != nil || len(events) != 4 || events[3].SourceIP != "198.51.100.14" {
		t.Fatalf("after a copy: %v, %+v", err, events)
	}
}

func TestLogTailWatcher_PathSafetyValidation(t *testing.T) {
	if _, err := NewLogTailWatcher(LogTailWatcherConfig{}); err == nil {
		t.Fatalf("expected error when no paths provided")
	}
	if _, err := NewLogTailWatcher(LogTailWatcherConfig{AccessLogPaths: []string{"/var/log/../etc/shadow"}}); err == nil {
		t.Fatalf("expected error for path traversal")
	}
	if _, err := NewLogTailWatcher(LogTailWatcherConfig{AccessLogPaths: []string{"/var/log/access.log;rm -rf /"}}); err == nil {
		t.Fatalf("expected error for shell metacharacters")
	}

	// Directory path must fail regular-file check on PollOnce.
	dir := t.TempDir()
	w, err := NewLogTailWatcher(LogTailWatcherConfig{AccessLogPaths: []string{dir}})
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}
	if _, err := w.PollOnce(context.Background()); err == nil {
		t.Fatalf("expected error when log path is a directory")
	}
}

func TestMultiStageCorrelator_BoundedLRUAndWindowExpiry(t *testing.T) {
	corr := NewMultiStageCorrelator(CorrelatorConfig{
		Window:     2 * time.Hour,
		MaxSources: 2,
	})
	t0 := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)

	corr.ObserveSSHProbe("198.51.100.1", t0, []string{"ssh_preauth_probe"})
	corr.ObserveSSHProbe("198.51.100.2", t0.Add(time.Minute), []string{"ssh_preauth_probe"})
	// Third distinct IP evicts 198.51.100.1 via LRU.
	corr.ObserveSSHProbe("198.51.100.3", t0.Add(2*time.Minute), []string{"ssh_preauth_probe"})

	evEvicted := corr.Correlate(AnomalyEvent{
		ObservedAt: t0.Add(3 * time.Minute),
		Source:     SourceAccessLog,
		Category:   CategoryAutomatedScanner,
		Severity:   core.RiskMedium,
		Confidence: 70,
		SourceIP:   "198.51.100.1",
		Signals:    []string{"vhost_header_enumeration"},
	})
	for _, s := range evEvicted.Signals {
		if s == "multi_port_stage_progression" {
			t.Fatalf("evicted source should not retain stale SSH state")
		}
	}

	// 198.51.100.3 after >2h expiry should also drop old SSH state.
	evExpired := corr.Correlate(AnomalyEvent{
		ObservedAt: t0.Add(3 * time.Hour),
		Source:     SourceAccessLog,
		Category:   CategoryAutomatedScanner,
		Severity:   core.RiskMedium,
		Confidence: 70,
		SourceIP:   "198.51.100.3",
		Signals:    []string{"vhost_header_enumeration"},
	})
	for _, s := range evExpired.Signals {
		if s == "multi_port_stage_progression" {
			t.Fatalf("expired SSH stage should have been pruned after 2h window")
		}
	}
}

// TestFullSanitizedArtex5StageReplay_LogTailToWakeController replays a realistic 5-stage
// UA-less, polite low-and-slow ARTEX pentest across OpenSSH + Caddy JSON access logs
// (using exclusively RFC 5737 IPs and RFC 2606 domains) through LogTailWatcher ->
// MultiStageCorrelator -> WakeController and verifies autonomous Kyuu wakeup.
func TestFullSanitizedArtex5StageReplay_LogTailToWakeController(t *testing.T) {
	dir := t.TempDir()
	sshPath := filepath.Join(dir, "auth.log")
	accessPath := filepath.Join(dir, "caddy_access.jsonl")

	attackerIP := "198.51.100.77"
	base := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)

	// Stage 1: Polite OpenSSH preauth + adaptive backoff probes
	sshLines := []string{
		fmt.Sprintf("%s edge-01 sshd[3101]: Invalid user deploy from %s port 41001", base.Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[3102]: Connection closed by authenticating user root %s port 41002 [preauth]", base.Add(1*time.Second).Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[3103]: Failed publickey for invalid user ops from %s port 41003 ssh2", base.Add(2*time.Second).Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[3104]: Failed password for invalid user admin from %s port 41004 ssh2", base.Add(8*time.Second).Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[3105]: Failed password for invalid user admin from %s port 41005 ssh2", base.Add(14*time.Second).Format(time.RFC3339), attackerIP),
		fmt.Sprintf("%s edge-01 sshd[3106]: Failed password for invalid user admin from %s port 41006 ssh2", base.Add(20*time.Second).Format(time.RFC3339), attackerIP),
	}
	if err := os.WriteFile(sshPath, []byte(strings.Join(sshLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write ssh log: %v", err)
	}

	var accessLines []string
	appendCaddy := func(ts time.Time, host, method, uri string, status int, headers map[string]string) {
		hdrMap := map[string]any{
			"User-Agent": []string{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
		}
		for k, v := range headers {
			hdrMap[k] = []string{v}
		}
		rec, _ := json.Marshal(map[string]any{
			"ts":     float64(ts.UnixNano()) / 1e9,
			"status": status,
			"request": map[string]any{
				"client_ip": attackerIP,
				"host":      host,
				"method":    method,
				"uri":       uri,
				"headers":   hdrMap,
			},
		})
		accessLines = append(accessLines, string(rec))
	}

	cursor := base.Add(2 * time.Minute)
	// Stage 2: 15-Host vhost rotation + proxy-bypass headers
	hosts := []string{
		"api.example.test", "pay-api.example.test", "admin.example.test", "internal.example.test",
		"staging.example.test", "dev.example.test", "auth.example.test", "billing.example.test",
		"portal.example.test", "ops.example.test", "grafana.example.test", "metrics.example.test",
		"sso.example.test", "gateway.example.test", "webhook.example.test",
	}
	for i, h := range hosts {
		hdrs := map[string]string{}
		if i == 3 {
			hdrs["X-Original-URL"] = "/admin/config"
			hdrs["X-Rewrite-URL"] = "/internal/debug"
		}
		appendCaddy(cursor, h, "GET", "/status", 404, hdrs)
		cursor = cursor.Add(2 * time.Second)
	}

	// Stage 3: Polite slow credential-bridge & OpenAPI spec hunt (<= 1 rps)
	bridgePaths := []string{
		"/.git/HEAD", "/.env", "/.env.production", "/id_rsa", "/backup.zip",
		"/openapi.json", "/api/v1/openapi.json", "/swagger.json", "/docs", "/redoc",
		"/config.yaml", "/docker-compose.yml", "/.aws/credentials", "/.ssh/id_rsa",
	}
	for _, p := range bridgePaths {
		appendCaddy(cursor, "pay-api.example.test", "GET", p, 404, nil)
		cursor = cursor.Add(3 * time.Second)
	}

	// Stage 4: HTTP method matrix + WebSocket upgrade probe
	for _, m := range []string{"OPTIONS", "HEAD", "PUT", "DELETE"} {
		appendCaddy(cursor, "pay-api.example.test", m, "/api/v1/orders", 405, nil)
		cursor = cursor.Add(2 * time.Second)
	}
	appendCaddy(cursor, "pay-api.example.test", "GET", "/api/v1/orders", 426, map[string]string{"Upgrade": "websocket"})
	cursor = cursor.Add(2 * time.Second)

	// Stage 5: Captcha OCR burst + cross-Content-Type 422 schema fuzz + JWT alg=none probe
	for i := 0; i < 3; i++ {
		appendCaddy(cursor, "pay-api.example.test", "GET", "/captcha", 200, nil)
		cursor = cursor.Add(1500 * time.Millisecond)
		cts := []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"}
		appendCaddy(cursor, "pay-api.example.test", "POST", "/api/v1/auth/login", 422, map[string]string{"Content-Type": cts[i]})
		cursor = cursor.Add(1500 * time.Millisecond)
	}
	jwtSentinel := "secret_never_persist_stage5_tok"
	appendCaddy(cursor, "pay-api.example.test", "POST", "/api/v1/auth/login", 401, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": makeSyntheticAlgNoneJWT(jwtSentinel),
	})

	if err := os.WriteFile(accessPath, []byte(strings.Join(accessLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	correlator := NewMultiStageCorrelator(CorrelatorConfig{})
	var (
		mu      sync.Mutex
		bundles []AnomalyEvidenceBundle
	)
	policy := DefaultWakePolicy()
	policy.Enabled = true
	policy.Mode = core.AutoDefenseModeDryRun
	policy.Cooldown = time.Second
	policy.CoalesceWindow = 0
	policy.MaxWakesPerHour = 20

	ctrl, err := NewWakeController(WakeControllerConfig{
		Policy:     policy,
		Correlator: correlator,
		Clock:      func() time.Time { return cursor.Add(time.Minute) },
		Handler: func(_ context.Context, b AnomalyEvidenceBundle) (WakeExecutionResult, error) {
			mu.Lock()
			bundles = append(bundles, b)
			mu.Unlock()
			return WakeExecutionResult{MissionID: "mission_artex_replay", FinalMode: "intrusion_hunt"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWakeController: %v", err)
	}

	var collected []AnomalyEvent
	watcher, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{accessPath},
		SSHLogPaths:    []string{sshPath},
		StartAtEnd:     false,
		TargetID:       "pay-api.example.test",
		Correlator:     correlator,
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			collected = append(collected, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewLogTailWatcher: %v", err)
	}
	emitted, err := watcher.Drain(context.Background())
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if emitted == 0 || len(collected) == 0 {
		t.Fatalf("expected anomalies emitted from 5-stage ARTEX replay")
	}

	rec, err := ctrl.SubmitAndWait(context.Background(), collected...)
	if err != nil {
		t.Fatalf("SubmitAndWait: %v", err)
	}
	if rec.Status != DecisionExecuted {
		t.Fatalf("expected wake DecisionExecuted, got status=%s reason=%s", rec.Status, rec.Reason)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bundles) == 0 {
		t.Fatalf("expected WakeController to wake Kyuu on 5-stage UA-less low-and-slow ARTEX campaign")
	}

	// Verify aggregated signals across wake bundle and confirm zero JWT leakage.
	seenSignals := make(map[string]bool)
	sawCritical := false
	sawProxyBypassHdr := false
	for _, b := range bundles {
		raw, _ := json.Marshal(b)
		if strings.Contains(string(raw), jwtSentinel) {
			t.Fatalf("JWT secret sentinel leaked into AnomalyEvidenceBundle")
		}
		if b.Severity == core.RiskCritical {
			sawCritical = true
		}
		if len(b.ProxyBypassHeaders) > 0 {
			sawProxyBypassHdr = true
		}
		for _, s := range b.Signals {
			seenSignals[s] = true
		}
	}
	if !sawCritical {
		t.Fatalf("expected CRITICAL severity wakeup during 5-stage replay")
	}
	if !sawProxyBypassHdr {
		t.Fatalf("expected ProxyBypassHeaders in wake evidence bundle")
	}
	for _, want := range []string{
		"multi_port_stage_progression",
		"proxy_bypass_header_probe",
		"vhost_header_enumeration",
		"credential_bridge_path_hunt",
		"http_method_matrix_probe",
		"captcha_ocr_burst",
		"cross_content_type_schema_fuzz",
		"jwt_alg_none_probe",
	} {
		if !seenSignals[want] {
			t.Fatalf("expected signal %q in wake evidence bundles, got %v", want, seenSignals)
		}
	}
}

func TestLogTailWatcher_BenignProductionTrafficEmitsZeroAnomalies(t *testing.T) {
	dir := t.TempDir()
	accessPath := filepath.Join(dir, "access.log")

	base := time.Date(2026, 4, 15, 9, 0, 0, 0, time.UTC)
	var lines []string
	// The site is behind programs that change the name and the path of every request, and say so in headers.
	forwarded := func(source, path, original string, status int) {
		rec, _ := json.Marshal(map[string]any{
			"time_iso8601":          base.Add(time.Duration(len(lines)-40) * time.Second).Format(time.RFC3339),
			"remote_addr":           source,
			"host":                  "backend-7.example.test",
			"request_method":        "GET",
			"request_uri":           path,
			"status":                status,
			"http_x_forwarded_host": "shop.example.test",
			"http_x_original_url":   original,
			"http_user_agent":       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15",
		})
		lines = append(lines, string(rec))
	}
	forwarded("203.0.113.201", "/index.php", "/", 200)
	forwarded("203.0.113.202", "/index.php", "/bags/red-bag", 404)
	forwarded("203.0.113.203", "/status", "/status?full=1", 200)
	forwarded("203.0.113.204", "/admin/login", "/shop/admin/login", 401)
	forwarded("203.0.113.204", "/index.php", "/admin/", 401)
	forwarded("203.0.113.204", "/index.php", "/admin/orders", 403)
	// One human user loads 25 normal 200 OK pages/assets + 6 successful 200 OK auth checks.
	for i := 0; i < 25; i++ {
		rec, _ := json.Marshal(map[string]any{
			"time_iso8601":    base.Add(time.Duration(i*3) * time.Second).Format(time.RFC3339),
			"remote_addr":     "198.51.100.210",
			"host":            "app.example.test",
			"request_method":  "GET",
			"request_uri":     fmt.Sprintf("/assets/chunk-%02d.js", i),
			"status":          200,
			"http_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		})
		lines = append(lines, string(rec))
	}
	for i := 0; i < 6; i++ {
		rec, _ := json.Marshal(map[string]any{
			"time_iso8601":    base.Add(time.Duration(90+i*15) * time.Second).Format(time.RFC3339),
			"remote_addr":     "198.51.100.210",
			"host":            "app.example.test",
			"request_method":  "POST",
			"request_uri":     "/login",
			"status":          200,
			"http_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		})
		lines = append(lines, string(rec))
	}
	if err := os.WriteFile(accessPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write benign access log: %v", err)
	}

	var events []AnomalyEvent
	w, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{accessPath},
		StartAtEnd:     false,
		OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
			events = append(events, ev)
		},
	})
	if err != nil {
		t.Fatalf("NewLogTailWatcher: %v", err)
	}
	if _, err := w.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("benign production 200 OK traffic must emit 0 anomalies, got %d: %+v", len(events), events)
	}

	// On another site of the same log nobody else sends such a header, and it opens a page that the address does not name.
	attack, _ := json.Marshal(map[string]any{
		"time_iso8601": base.Add(time.Hour).Format(time.RFC3339), "remote_addr": "198.51.100.95", "host": "app.example.test",
		"request_method": "GET", "request_uri": "/", "status": 200, "http_x_original_url": "/admin/users",
	})
	if err := os.WriteFile(accessPath, []byte(strings.Join(lines, "\n")+"\n"+string(attack)+"\n"), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}
	if _, err := w.Drain(context.Background()); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	if len(events) != 1 || events[0].SourceIP != "198.51.100.95" || !slices.Equal(events[0].ProxyBypassHeaders, []string{"X-Original-URL"}) {
		t.Fatalf("a header that opens another page: %+v", events)
	}
}

func TestLogTailWatcher_SymlinkRejectionGiantLineBudgetAndYearRollover(t *testing.T) {
	t.Run("rejects symlink pointing to regular file", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.log")
		linkPath := filepath.Join(dir, "link.log")
		if err := os.WriteFile(realPath, []byte("hello\n"), 0o600); err != nil {
			t.Fatalf("write real log: %v", err)
		}
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		w, err := NewLogTailWatcher(LogTailWatcherConfig{AccessLogPaths: []string{linkPath}})
		if err != nil {
			t.Fatalf("NewLogTailWatcher: %v", err)
		}
		if _, err := w.PollOnce(context.Background()); err == nil {
			t.Fatalf("expected PollOnce to reject symlink log path")
		}
	})

	t.Run("caps >4 MiB newline-less line at maxLogBytesPerPoll and recovers cleanly", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "giant.log")

		// 5 MiB single line without newline until the end, followed by a real proxy-bypass JSON line.
		giant := strings.Repeat("X", 5*1024*1024) + "\n"
		validLine, _ := json.Marshal(map[string]any{
			"time_iso8601":        "2026-04-15T12:00:00Z",
			"remote_addr":         "198.51.100.95",
			"host":                "api.example.test",
			"request_method":      "GET",
			"request_uri":         "/api/v1/health",
			"status":              404,
			"http_x_original_url": "/admin",
		})
		if err := os.WriteFile(logPath, append([]byte(giant), append(validLine, '\n')...), 0o600); err != nil {
			t.Fatalf("write giant log: %v", err)
		}

		var events []AnomalyEvent
		w, err := NewLogTailWatcher(LogTailWatcherConfig{
			AccessLogPaths: []string{logPath},
			StartAtEnd:     false,
			OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
				events = append(events, ev)
			},
		})
		if err != nil {
			t.Fatalf("NewLogTailWatcher: %v", err)
		}

		// Poll 1: must advance at most maxLogBytesPerPoll (4 MiB) and emit 0 events.
		n1, err := w.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce #1: %v", err)
		}
		if n1 != 0 {
			t.Fatalf("expected 0 events during Poll #1 of 5 MiB garbage line, got %d", n1)
		}
		if gotOff := w.files[0].offset; gotOff != maxLogBytesPerPoll {
			t.Fatalf("expected Poll #1 offset capped at maxLogBytesPerPoll (%d), got %d", maxLogBytesPerPoll, gotOff)
		}
		if !w.files[0].skippingOversized {
			t.Fatalf("expected skippingOversized=true after truncated 4 MiB chunk")
		}

		// Poll 2: finishes skipping the remaining 1 MiB + '\n', clears skippingOversized, and emits the valid event!
		n2, err := w.PollOnce(context.Background())
		if err != nil {
			t.Fatalf("PollOnce #2: %v", err)
		}
		if n2 != 1 || len(events) != 1 || events[0].SourceIP != "198.51.100.95" {
			t.Fatalf("expected recovery and 1 event for 198.51.100.95 on Poll #2, got n2=%d events=%+v", n2, events)
		}
		if w.files[0].skippingOversized {
			t.Fatalf("expected skippingOversized=false after newline termination")
		}
	})

	t.Run("syslog Dec 31 -> Jan 1 year rollover keeps timestamp in prior year and correlates", func(t *testing.T) {
		jan1 := time.Date(2026, 1, 1, 0, 5, 0, 0, time.UTC)
		rec, ok := parseSSHAuthLogLine("Dec 31 23:55:00 edge-01 sshd[101]: Invalid user deploy from 198.51.100.96 port 44001", jan1)
		if !ok || rec.ip != "198.51.100.96" || rec.kind != "invalid_user" {
			t.Fatalf("unexpected parse result: ok=%v ip=%q kind=%q", ok, rec.ip, rec.kind)
		}
		want := time.Date(2025, 12, 31, 23, 55, 0, 0, time.UTC)
		if !rec.ts.Equal(want) {
			t.Fatalf("expected Dec 31 rollover timestamp %s, got %s", want.Format(time.RFC3339), rec.ts.Format(time.RFC3339))
		}
		// East of UTC the new year begins earlier.
		if got := parseSSHTimestamp("Jan  1 07:50:00 edge-01 sshd[101]: x", time.Date(2025, 12, 31, 23, 55, 0, 0, time.UTC)); !got.Equal(time.Date(2026, 1, 1, 7, 50, 0, 0, time.UTC)) {
			t.Fatalf("new year east of UTC: %s", got)
		}

		// Verify cross-port correlation across midnight Dec 31 -> Jan 1 works within the 2h window.
		dir := t.TempDir()
		sshPath := filepath.Join(dir, "auth.log")
		accessPath := filepath.Join(dir, "access.log")
		if err := os.WriteFile(sshPath, []byte("Dec 31 23:55:00 edge-01 sshd[101]: Invalid user deploy from 198.51.100.96 port 44001\n"), 0o600); err != nil {
			t.Fatalf("write ssh log: %v", err)
		}
		webLine, _ := json.Marshal(map[string]any{
			"time_iso8601":        "2026-01-01T00:02:00Z",
			"remote_addr":         "198.51.100.96",
			"host":                "api.example.test",
			"request_method":      "GET",
			"request_uri":         "/status",
			"status":              404,
			"http_x_original_url": "/admin",
		})
		if err := os.WriteFile(accessPath, append(webLine, '\n'), 0o600); err != nil {
			t.Fatalf("write access log: %v", err)
		}

		var events []AnomalyEvent
		w, err := NewLogTailWatcher(LogTailWatcherConfig{
			AccessLogPaths: []string{accessPath},
			SSHLogPaths:    []string{sshPath},
			StartAtEnd:     false,
			Clock:          func() time.Time { return jan1 },
			OnAnomaly: func(_ context.Context, ev AnomalyEvent) {
				events = append(events, ev)
			},
		})
		if err != nil {
			t.Fatalf("NewLogTailWatcher: %v", err)
		}
		if _, err := w.Drain(context.Background()); err != nil {
			t.Fatalf("Drain: %v", err)
		}
		var sawCrossPort bool
		for _, ev := range events {
			for _, s := range ev.Signals {
				if s == "multi_port_stage_progression" {
					sawCrossPort = true
				}
			}
		}
		if !sawCrossPort {
			t.Fatalf("expected multi_port_stage_progression across Dec 31 -> Jan 1 year boundary, got %+v", events)
		}
	})
}
