package notifiers

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func newTestVault(t *testing.T, entries map[string]string) *security.Vault {
	t.Helper()
	vaultPath := filepath.Join(t.TempDir(), "vault.enc")
	fastParams := security.Argon2Params{
		Time:      1,
		MemoryKiB: 8 * 1024,
		Threads:   1,
	}
	v, err := security.OpenVault(vaultPath, "test-master-passphrase", security.WithArgon2Params(fastParams))
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, val := range entries {
		if err := v.Set(k, val); err != nil {
			t.Fatalf("Vault.Set(%q): %v", k, err)
		}
	}
	return v
}

func sampleAuditReport() *core.AuditReport {
	hist12 := 12
	ts := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	fCrit := core.Finding{
		Fingerprint: "7f3e2a9100000000000000000000000000000000000000000000000000000001",
		ID:          "7f3e2a9100000000000000000000000000000000000000000000000000000001",
		RuleID:      "zt02.public_database",
		Module:      "module-4-zerotrust",
		Title:       "Redis 6379 open to the internet!",
		Severity:    core.RiskCritical,
		Asset: core.Asset{
			ID:       "host-02:tcp:6379",
			Name:     "redis",
			Host:     "host-02",
			Location: "/etc/redis/redis.conf",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
		},
		Remediation: core.RemediationPlan{
			TemplateID: "ZT-02/close-port",
			Commands: []string{
				"sudo sed -i 's/^bind .*/bind 127.0.0.1 ::1/' /etc/redis/redis.conf",
				"sudo systemctl restart redis-server",
			},
		},
		TicketURL:   "https://github.com/acme-private/infra-sec/issues/42",
		FirstSeenAt: ts,
		LastSeenAt:  ts,
	}

	fHigh := core.Finding{
		Fingerprint: "a1b2c3d400000000000000000000000000000000000000000000000000000002",
		ID:          "a1b2c3d400000000000000000000000000000000000000000000000000000002",
		RuleID:      "identity.orphan_ssh_key_privileged",
		Module:      "module-2-identity",
		Title:       "100% guaranteed Orphan SSH key · deploy_old!",
		Severity:    core.RiskHigh,
		Asset: core.Asset{
			ID:       "host-01:user:deploy_old",
			Name:     "deploy_old",
			Host:     "host-01",
			Location: "/home/deploy_old/.ssh/authorized_keys",
			Scope:    core.AssetScopeHost,
		},
		Reachability: core.Reachability{
			Level:    core.ReachPublicVerified,
			Verified: true,
		},
		HistoryDays: &hist12,
		Remediation: core.RemediationPlan{
			TemplateID: "ID-01/remove-orphan-ssh-key",
		},
		FirstSeenAt: ts,
		LastSeenAt:  ts,
	}

	fMed := core.Finding{
		Fingerprint: "5566778800000000000000000000000000000000000000000000000000000003",
		ID:          "5566778800000000000000000000000000000000000000000000000000000003",
		RuleID:      "nday.vuln_dependency",
		Module:      "module-1-nday",
		Title:       "golang.org/x/net v0.17.0 · CVE-2023-45288",
		Severity:    core.RiskMedium,
		Asset: core.Asset{
			ID:       "host-03:repo:/srv/apps/worker-go/go.mod:golang.org/x/net",
			Name:     "go.mod",
			Host:     "host-03",
			Location: "/srv/apps/worker-go/go.mod",
			Scope:    core.AssetScopeRepo,
		},
		Reachability: core.Reachability{
			Level: core.ReachInternalOnly,
		},
		FirstSeenAt: ts,
		LastSeenAt:  ts,
	}

	s65, s50 := 65, 50
	zt := core.CalculateZeroTrustScore([]core.ZeroTrustLawAssessment{
		{ID: core.LawZT01, Status: core.ZTPartial, Score: &s65},
		{ID: core.LawZT02, Status: core.ZTPartial, Score: &s50},
		{ID: core.LawZT06, Status: core.ZTPartial, Score: &s50},
	})

	return &core.AuditReport{
		ID:             "rep-20261208",
		GeneratedAt:    ts,
		TargetsScanned: 3,
		TargetIDs:      []string{"host-01", "host-02", "host-03"},
		ZeroTrust:      zt,
		Findings:       []core.Finding{fCrit, fHigh, fMed},
		PushFindings:   []core.Finding{fCrit, fHigh, fMed},
		RemainingCount: 9,
	}
}

func sampleIntrusionAlert() *core.IntrusionAlert {
	ts := time.Date(2026, 12, 8, 13, 30, 0, 0, time.UTC)
	return &core.IntrusionAlert{
		ID:       "9a8b7c6d",
		Severity: core.RiskIntrusion,
		Title:    "Hacker caught! 100% guaranteed Decoy used · host-02!",
		Trap: core.IssuedTrap{
			ID:             "trap-01",
			TokenID:        "tok_9911",
			PluginID:       "trap.fake_env",
			Tier:           core.TrapTierInternal,
			Host:           "host-02",
			Location:       "/home/deploy_old/.env.prod.bak",
			CallbackURL:    "https://canary.acme.dev/t/tok_9911?src=env",
			CredentialHint: "KYUU_FAKE_API_KEY_9911",
		},
		Event: core.TrapTriggerEvent{
			ID:             "evt-01",
			TrapID:         "trap-01",
			TokenID:        "tok_9911",
			Tier:           core.TrapTierInternal,
			Kind:           core.TrapEventIntrusion,
			Host:           "host-02",
			SourceIP:       "198.51.100.77",
			ASN:            "AS14061",
			Country:        "US",
			UserAgent:      "curl/8.5.0\n`rm -rf /`",
			CredentialUsed: "KYUU_FAKE_API_KEY_9911",
			RequestSummary: "GET https://canary.acme.dev/t/tok_9911 HTTP/1.1",
			TriggeredAt:    ts,
		},
		IntelBrief:   "Internal .env canary https://canary.acme.dev/t/tok_9911 triggered from 198.51.100.77!",
		AIIntelBrief: "100% guaranteed credential replay observed against http://canary.acme.dev/internal.",
		CreatedAt:    ts,
	}
}

func sampleReconDigest() *core.ReconDigest {
	end := time.Date(2026, 12, 8, 23, 59, 0, 0, time.UTC)
	return &core.ReconDigest{
		ID:          "cd12ef34",
		Severity:    core.RiskRecon,
		WindowStart: end.Add(-24 * time.Hour),
		WindowEnd:   end,
		TotalHits:   42,
		ByASN: []core.ReconASNStat{
			{ASN: "AS14061", Hits: 27, TopPath: "/.env", UniqueIPs: 4, PrevWeekDelta: 7},
			{ASN: "AS16509", Hits: 15, TopPath: "/admin-backup", UniqueIPs: 3, PrevWeekDelta: -2},
		},
	}
}

func TestNotifierPluginsUnder100LoC(t *testing.T) {
	files := []string{
		"telegram.go",
		"ntfy.go",
		"email.go",
		"discord.go",
		"slack.go",
	}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		codeLines := 0
		for _, l := range lines {
			trimmed := strings.TrimSpace(l)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") {
				continue
			}
			codeLines++
		}
		if len(lines) >= 100 {
			t.Errorf("%s has %d total lines; must be < 100 lines", name, len(lines))
		}
		if codeLines >= 100 {
			t.Errorf("%s has %d non-comment code lines; must be < 100 LoC", name, codeLines)
		}
	}
}

func TestTelegramIndicatorsAndPayload(t *testing.T) {
	if got := TelegramLabel(core.RiskIntrusion); got != "🟥 INTRUSION" {
		t.Fatalf("RiskIntrusion label = %q", got)
	}
	if got := TelegramLabel(core.RiskCritical); got != "🟧 CRITICAL" {
		t.Fatalf("RiskCritical label = %q", got)
	}
	if got := TelegramLabel(core.RiskHigh); got != "🟨 HIGH" {
		t.Fatalf("RiskHigh label = %q", got)
	}
	if got := TelegramLabel(core.RiskPass); got != "✅ PASS" {
		t.Fatalf("RiskPass label = %q", got)
	}
	for _, plainOnly := range []core.RiskLevel{core.RiskMedium, core.RiskLow, core.RiskRecon, core.RiskNA} {
		got := TelegramLabel(plainOnly)
		if got != string(plainOnly) {
			t.Fatalf("TelegramLabel(%q) = %q; requires text label only", plainOnly, got)
		}
	}

	var gotPath string
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotPayload); err != nil {
			t.Errorf("decode telegram body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"tg_bot_token": "123456:ABCDEF-secret-bot"})
	tg := NewTelegramNotifier(core.NotifierChannelConfig{
		Type:           "telegram",
		Enabled:        true,
		Endpoint:       srv.URL,
		SecretVaultRef: "tg_bot_token",
		Options:        map[string]string{"chat_id": "-100998877"},
	}, false, vault, srv.Client())

	if tg.ID() != "telegram" {
		t.Fatalf("ID() = %q, want telegram", tg.ID())
	}

	report := sampleAuditReport()
	report.ActiveIntrusions = []core.IntrusionAlert{*sampleIntrusionAlert()}
	if err := tg.Notify(context.Background(), core.NotificationEvent{
		Kind:   core.NotifyAuditSummary,
		Report: report,
	}); err != nil {
		t.Fatalf("Telegram Notify: %v", err)
	}

	if gotPath != "/bot123456:ABCDEF-secret-bot/sendMessage" {
		t.Fatalf("request path = %q", gotPath)
	}
	if gotPayload["chat_id"] != "-100998877" {
		t.Fatalf("chat_id = %v", gotPayload["chat_id"])
	}
	if gotPayload["disable_web_page_preview"] != true {
		t.Fatalf("expected disable_web_page_preview=true, got %v", gotPayload["disable_web_page_preview"])
	}
	text, _ := gotPayload["text"].(string)

	// Active intrusion pinned before report summary and findings.
	idxIntr := strings.Index(text, "🟥 INTRUSION")
	idxCrit := strings.Index(text, "🟧 CRITICAL")
	idxHigh := strings.Index(text, "🟨 HIGH")
	idxMed := strings.Index(text, "MEDIUM  go.mod")
	if idxIntr < 0 || idxCrit < 0 || idxHigh < 0 || idxMed < 0 {
		t.Fatalf("missing expected Telegram indicators in text:\n%s", text)
	}
	if !(idxIntr < idxCrit && idxCrit < idxHigh && idxHigh < idxMed) {
		t.Fatalf("expected active INTRUSION pinned first, followed by CRITICAL, HIGH, MEDIUM:\n%s", text)
	}
	if !strings.Contains(text, "Zero trust 55/100 · 3/6") {
		t.Fatalf("missing Zero Trust score in text:\n%s", text)
	}
	if !strings.Contains(text, "hxxps[://]canary[.]acme[.]dev/t/tok_9911?src=env") {
		t.Fatalf("expected defanged decoy URL in pinned intrusion:\n%s", text)
	}
	if strings.Contains(text, "https://canary.acme.dev") {
		t.Fatalf("raw decoy URL leaked in Telegram text:\n%s", text)
	}
	assertRestrainedCopy(t, text)
}

func TestNtfyPrioritiesAndAuth(t *testing.T) {
	type capturedReq struct {
		path     string
		auth     string
		priority string
		title    string
		body     string
	}
	var got capturedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = capturedReq{
			path:     r.URL.Path,
			auth:     r.Header.Get("Authorization"),
			priority: r.Header.Get("Priority"),
			title:    r.Header.Get("Title"),
			body:     string(b),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"ntfy_tok": "tk_secret_ntfy_99"})
	n := NewNtfyNotifier(core.NotifierChannelConfig{
		Type:           "ntfy",
		Enabled:        true,
		Endpoint:       srv.URL,
		SecretVaultRef: "ntfy_tok",
		Options:        map[string]string{"topic": "kyuu-ops"},
	}, false, vault, srv.Client())

	cases := []struct {
		name         string
		ev           core.NotificationEvent
		wantPriority string
	}{
		{
			name:         "intrusion alert -> 5",
			ev:           core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert()},
			wantPriority: "5",
		},
		{
			name:         "critical audit -> 4",
			ev:           core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: sampleAuditReport()},
			wantPriority: "4",
		},
		{
			name: "high audit -> 3",
			ev: core.NotificationEvent{
				Kind: core.NotifyAuditSummary,
				Report: &core.AuditReport{
					TargetsScanned: 1,
					PushFindings:   []core.Finding{{RuleID: "r1", Title: "Orphan key", Severity: core.RiskHigh}},
				},
			},
			wantPriority: "3",
		},
		{
			name: "medium/clean audit summary -> 3",
			ev: core.NotificationEvent{
				Kind: core.NotifyAuditSummary,
				Report: &core.AuditReport{
					TargetsScanned: 1,
					PushFindings:   []core.Finding{{RuleID: "r2", Title: "Minor config", Severity: core.RiskMedium}},
				},
			},
			wantPriority: "3",
		},
		{
			name:         "recon digest -> 2",
			ev:           core.NotificationEvent{Kind: core.NotifyReconDigest, Recon: sampleReconDigest()},
			wantPriority: "2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := n.Notify(context.Background(), tc.ev); err != nil {
				t.Fatalf("Ntfy Notify: %v", err)
			}
			if got.path != "/kyuu-ops" {
				t.Fatalf("path = %q, want /kyuu-ops", got.path)
			}
			if got.auth != "Bearer tk_secret_ntfy_99" {
				t.Fatalf("auth = %q", got.auth)
			}
			if got.priority != tc.wantPriority {
				t.Fatalf("Priority = %q, want %q", got.priority, tc.wantPriority)
			}
			assertRestrainedCopy(t, got.title)
			assertRestrainedCopy(t, got.body)
		})
	}
}

func TestEmailResendAndRealMockSMTP(t *testing.T) {
	// 1. Resend HTTP API
	var resendAuth string
	var resendBody map[string]any
	resendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resendAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&resendBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_123"}`))
	}))
	defer resendSrv.Close()

	vault := newTestVault(t, map[string]string{
		"resend_key": "re_test_secret_key",
		"smtp_pass":  "smtp_vault_secret",
	})

	resendNotifier := NewEmailNotifier(core.NotifierChannelConfig{
		Type:           "email",
		Enabled:        true,
		Endpoint:       resendSrv.URL + "/emails",
		SecretVaultRef: "resend_key",
		Options: map[string]string{
			"provider": "resend",
			"from":     "kyuu@acme.dev",
			"to":       "sec@acme.dev, oncall@acme.dev",
		},
	}, false, vault, resendSrv.Client())

	if err := resendNotifier.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("Resend Email Notify: %v", err)
	}
	if resendAuth != "Bearer re_test_secret_key" {
		t.Fatalf("Resend Authorization = %q", resendAuth)
	}
	subj, _ := resendBody["subject"].(string)
	if !strings.HasPrefix(subj, "[INTRUSION] ") {
		t.Fatalf("Resend subject = %q, must start with [INTRUSION]", subj)
	}
	textBody, _ := resendBody["text"].(string)
	if strings.Contains(textBody, "https://canary.acme.dev") || strings.Contains(textBody, "http://canary.acme.dev") {
		t.Fatalf("undfanged canary URL leaked in Resend email:\n%s", textBody)
	}
	if !strings.Contains(textBody, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("expected defanged URL in Resend email:\n%s", textBody)
	}

	// 2. Verify all 5 subject prefixes via injectable SendMail
	prefixCases := []struct {
		ev         core.NotificationEvent
		wantPrefix string
	}{
		{core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert()}, "[INTRUSION] "},
		{core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: sampleAuditReport()}, "[CRITICAL] "},
		{core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: &core.AuditReport{
			PushFindings: []core.Finding{{RuleID: "r1", Severity: core.RiskHigh, Title: "High issue"}},
		}}, "[HIGH] "},
		{core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: &core.AuditReport{
			PushFindings: []core.Finding{{RuleID: "r2", Severity: core.RiskMedium, Title: "Medium issue"}},
		}}, "[AUDIT] "},
		{core.NotificationEvent{Kind: core.NotifyReconDigest, Recon: sampleReconDigest()}, "[RECON] "},
	}

	for _, tc := range prefixCases {
		var rawMsg string
		smtpMock := &EmailNotifier{
			Provider:       "smtp",
			Endpoint:       "smtp.acme.dev:587",
			From:           "kyuu@acme.dev",
			To:             []string{"blue@acme.dev"},
			SMTPUser:       "kyuu-mailer",
			SecretVaultRef: "smtp_pass",
			Vault:          vault,
			SendMail: func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
				if addr != "smtp.acme.dev:587" || a == nil {
					t.Errorf("unexpected smtp addr=%q auth=%v", addr, a)
				}
				rawMsg = string(msg)
				return nil
			},
		}
		if err := smtpMock.Notify(context.Background(), tc.ev); err != nil {
			t.Fatalf("SMTP mock (%s): %v", tc.wantPrefix, err)
		}
		if subject, _ := readMail(t, rawMsg); !strings.HasPrefix(subject, tc.wantPrefix) {
			t.Fatalf("expected Subject starting with %q, got:\n%s", tc.wantPrefix, rawMsg)
		}
	}

	// 3. Real TCP mock SMTP server tested with stdlib net/smtp.SendMail
	smtpAddr, getReceived := startLocalMockSMTPServer(t)
	realSMTP := &EmailNotifier{
		Provider: "smtp",
		Endpoint: smtpAddr,
		From:     "kyuu@localhost",
		To:       []string{"defender@localhost"},
	}
	if err := realSMTP.Notify(context.Background(), core.NotificationEvent{
		Kind:  core.NotifyReconDigest,
		Recon: sampleReconDigest(),
	}); err != nil {
		t.Fatalf("real net/smtp Notify: %v", err)
	}
	if subject, body := readMail(t, getReceived()); !strings.HasPrefix(subject, "[RECON] KYUU recon digest") || !strings.Contains(body, "Total hits: 42") {
		t.Fatalf("unexpected real SMTP message:\n%s", getReceived())
	}
}

// A mail server took the letter and says nothing any more. It may have arrived, and KYUU can end. It gets the letter once more
// and not with every check.
func TestMailWithoutAnAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	end := make(chan struct{}, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "220 localhost\r\n")
			for lines := bufio.NewScanner(conn); lines.Scan(); {
				switch line := lines.Text(); {
				case line == "DATA":
					_, _ = io.WriteString(conn, "354 go\r\n")
				case line == ".":
					end <- struct{}{}
				case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "RCPT"):
					_, _ = io.WriteString(conn, "250 ok\r\n")
				}
			}
		}
	}()
	send := func(to, title string) error {
		n := &EmailNotifier{Provider: "smtp", Endpoint: ln.Addr().String(), From: "kyuu@example.com", To: []string{to + "@example.com"}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { <-end; cancel() }()
		return n.Notify(ctx, core.NotificationEvent{Kind: core.NotifyDigest, Digest: &core.DigestNotice{Language: "en", Title: title}})
	}
	for i, try := range []struct {
		to, title string
		unsure    bool
	}{{"owner", "Summary", true}, {"team", "Summary", true}, {"owner", "Another", true},
		{"owner", "Summary", false}, {"team", "Summary", false}, {"owner", "Another", false}} {
		if err := send(try.to, try.title); errors.Is(err, abuse.ErrUnsure) != try.unsure || !try.unsure && err != nil {
			t.Errorf("letter %d, %s to %s: %v", i, try.title, try.to, err)
		}
	}
}

// readMail returns the subject and the text of a mail as a mail program shows them.
func readMail(t *testing.T, raw string) (subject, body string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("%v:\n%s", err, raw)
	}
	if subject, err = new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); err != nil {
		t.Fatal(err)
	}
	in := io.Reader(msg.Body)
	if msg.Header.Get("Content-Transfer-Encoding") == "base64" {
		in = base64.NewDecoder(base64.StdEncoding, in)
	}
	text, err := io.ReadAll(in)
	if err != nil {
		t.Fatal(err)
	}
	return subject, string(text)
}

func startLocalMockSMTPServer(t *testing.T) (string, func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	var dataBuf strings.Builder

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "220 localhost ESMTP mock\r\n")
		scanner := bufio.NewScanner(conn)
		inData := false
		for scanner.Scan() {
			line := scanner.Text()
			if inData {
				if line == "." {
					inData = false
					_, _ = io.WriteString(conn, "250 OK\r\n")
					continue
				}
				mu.Lock()
				dataBuf.WriteString(line + "\n")
				mu.Unlock()
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
				_, _ = io.WriteString(conn, "250-localhost\r\n250 OK\r\n")
			case strings.HasPrefix(upper, "MAIL FROM:") || strings.HasPrefix(upper, "RCPT TO:"):
				_, _ = io.WriteString(conn, "250 OK\r\n")
			case upper == "DATA":
				inData = true
				_, _ = io.WriteString(conn, "354 End data with <CR><LF>.<CR><LF>\r\n")
			case upper == "QUIT":
				_, _ = io.WriteString(conn, "221 Bye\r\n")
				return
			default:
				_, _ = io.WriteString(conn, "250 OK\r\n")
			}
		}
	}()

	return ln.Addr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return dataBuf.String()
	}
}

func TestDiscordSidebarColorsAndEmbeds(t *testing.T) {
	var rawBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&rawBody)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"discord_wh": srv.URL + "/api/webhooks/111/secret"})
	d, err := NewDiscordNotifier(core.NotifierChannelConfig{
		Type:           "discord",
		Enabled:        true,
		SecretVaultRef: "discord_wh",
	}, false, vault, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	// 1. INTRUSION -> 0xBA1A1A
	if err := d.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("Discord intrusion: %v", err)
	}
	embed0 := rawBody["embeds"].([]any)[0].(map[string]any)
	if int(embed0["color"].(float64)) != 0xBA1A1A {
		t.Fatalf("INTRUSION color = %v, want 0xBA1A1A", embed0["color"])
	}

	// 2. CRITICAL -> 0x8B5000
	if err := d.Notify(context.Background(), core.NotificationEvent{
		Kind:   core.NotifyAuditSummary,
		Report: sampleAuditReport(),
	}); err != nil {
		t.Fatalf("Discord critical: %v", err)
	}
	embed0 = rawBody["embeds"].([]any)[0].(map[string]any)
	if int(embed0["color"].(float64)) != 0x8B5000 {
		t.Fatalf("CRITICAL color = %v, want 0x8B5000", embed0["color"])
	}

	// 3. RECON -> no color bar (omitted)
	if err := d.Notify(context.Background(), core.NotificationEvent{
		Kind:  core.NotifyReconDigest,
		Recon: sampleReconDigest(),
	}); err != nil {
		t.Fatalf("Discord recon: %v", err)
	}
	embed0 = rawBody["embeds"].([]any)[0].(map[string]any)
	if _, hasColor := embed0["color"]; hasColor {
		t.Fatalf("RECON embed should omit color bar, got %v", embed0["color"])
	}
}

func TestSlackBlockKitColorBarsAndTicketURL(t *testing.T) {
	var rawBody map[string]any
	var rawJSON string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rawJSON = string(b)
		rawBody = nil
		_ = json.Unmarshal(b, &rawBody)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{"slack_wh": srv.URL + "/services/T00/B00/SECRET"})
	s := NewSlackNotifier(core.NotifierChannelConfig{
		Type:           "slack",
		Enabled:        true,
		SecretVaultRef: "slack_wh",
	}, false, vault, srv.Client())

	// 1. Audit Summary (CRITICAL) -> #8B5000 attachment color + GitHub Issue TicketURL link
	if err := s.Notify(context.Background(), core.NotificationEvent{
		Kind:   core.NotifyAuditSummary,
		Report: sampleAuditReport(),
	}); err != nil {
		t.Fatalf("Slack audit notify: %v", err)
	}
	attachments, ok := rawBody["attachments"].([]any)
	if !ok || len(attachments) != 1 {
		t.Fatalf("expected 1 colored Slack attachment, got %v", rawBody)
	}
	att0 := attachments[0].(map[string]any)
	if att0["color"] != "#8B5000" {
		t.Fatalf("Slack CRITICAL color = %v, want #8B5000", att0["color"])
	}
	if !strings.Contains(rawJSON, "<https://github.com/acme-private/infra-sec/issues/42|GitHub Issue>") {
		t.Fatalf("Slack Block Kit missing Finding.TicketURL link:\n%s", rawJSON)
	}

	// 2. Intrusion Alert -> #BA1A1A + defanged decoy URL
	if err := s.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("Slack intrusion notify: %v", err)
	}
	att0 = rawBody["attachments"].([]any)[0].(map[string]any)
	if att0["color"] != "#BA1A1A" {
		t.Fatalf("Slack INTRUSION color = %v, want #BA1A1A", att0["color"])
	}
	if strings.Contains(rawJSON, "https://canary.acme.dev") || !strings.Contains(rawJSON, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("Slack intrusion payload failed to defang canary URL:\n%s", rawJSON)
	}

	// 3. Recon Digest -> neutral (no colored attachment bar, top-level blocks)
	if err := s.Notify(context.Background(), core.NotificationEvent{
		Kind:  core.NotifyReconDigest,
		Recon: sampleReconDigest(),
	}); err != nil {
		t.Fatalf("Slack recon notify: %v", err)
	}
	if _, hasAtt := rawBody["attachments"]; hasAtt {
		t.Fatalf("Slack RECON should be neutral without colored attachment bar, got %v", rawBody["attachments"])
	}
	if _, hasBlocks := rawBody["blocks"]; !hasBlocks {
		t.Fatalf("Slack RECON missing top-level Block Kit blocks")
	}
}

func TestMinimalDetailZeroLeakageAcrossAllChannels(t *testing.T) {
	var mu sync.Mutex
	var capturedPayloads []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var hdrDump strings.Builder
		hdrDump.WriteString("Title=" + r.Header.Get("Title") + "\n")
		hdrDump.Write(b)
		mu.Lock()
		capturedPayloads = append(capturedPayloads, hdrDump.String())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{
		"tg":      "bot_secret",
		"ntfy":    "ntfy_secret",
		"resend":  "re_secret",
		"discord": srv.URL + "/discord",
		"slack":   srv.URL + "/slack",
	})

	cfg := core.NotifiersConfig{
		MinimalDetail: true,
		Channels: []core.NotifierChannelConfig{
			{ID: "telegram", Type: "telegram", Enabled: true, Endpoint: srv.URL, SecretVaultRef: "tg", Options: map[string]string{"chat_id": "101"}},
			{ID: "ntfy", Type: "ntfy", Enabled: true, Endpoint: srv.URL, SecretVaultRef: "ntfy", Options: map[string]string{"topic": "sec"}},
			{ID: "email", Type: "email", Enabled: true, Endpoint: srv.URL + "/emails", SecretVaultRef: "resend", Options: map[string]string{"provider": "resend", "from": "kyuu@local", "to": "ops@local"}},
			{ID: "discord", Type: "discord", Enabled: true, SecretVaultRef: "discord"},
			{ID: "slack", Type: "slack", Enabled: true, SecretVaultRef: "slack"},
		},
	}

	reg := core.NewRegistry()
	if err := RegisterConfigured(reg, cfg, vault, srv.Client()); err != nil {
		t.Fatalf("RegisterConfigured: %v", err)
	}
	if len(reg.Notifiers()) != 5 {
		t.Fatalf("registered notifiers = %d, want 5", len(reg.Notifiers()))
	}

	disp, err := NewDispatcher(cfg, vault, srv.Client())
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	report := sampleAuditReport()
	// Also test dirty non-hex ID containing a hostname to ensure safeFindingShowID hashes it.
	report.PushFindings = append(report.PushFindings, core.Finding{
		ID:       "host-02:dirty-id",
		RuleID:   "test.dirty",
		Severity: core.RiskLow,
		Asset:    core.Asset{ID: "host-02:dirty", Host: "host-02"},
	})
	events := []core.NotificationEvent{
		{Kind: core.NotifyAuditSummary, Report: report},
		{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert()},
		{Kind: core.NotifyReconDigest, Recon: sampleReconDigest()},
		{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert(), Late: true},
	}

	for _, ev := range events {
		if err := disp.Dispatch(context.Background(), ev); err != nil {
			t.Fatalf("Dispatch(%s): %v", ev.Kind, err)
		}
	}

	if len(capturedPayloads) != 20 {
		t.Fatalf("captured payloads = %d, want 20 (5 channels x 4 events)", len(capturedPayloads))
	}
	used := sampleIntrusionAlert().Event.TriggeredAt.UTC().Format("2006-01-02 15:04 MST")

	forbiddenLeaks := []string{
		"host-01",
		"host-02",
		"host-03",
		"198.51.100.77",
		"0.0.0.0",
		"127.0.0.1",
		"/etc/redis/redis.conf",
		"redis.conf",
		"authorized_keys",
		".env.prod.bak",
		"go.mod",
		"/.env",
		"/admin-backup",
		"deploy_old",
		"systemctl",
		"sed -i",
		"canary.acme.dev",
		"canary[.]acme[.]dev",
		"KYUU_FAKE_API_KEY",
		"acme-private/infra-sec",
	}

	auditPayloadsChecked := 0
	for i, p := range capturedPayloads {
		for _, secret := range forbiddenLeaks {
			if strings.Contains(p, secret) {
				t.Fatalf("MinimalDetail payload #%d leaked sensitive token %q:\n%s", i, secret, p)
			}
		}
		if !strings.Contains(p, "View details locally: kyuu show ") {
			t.Fatalf("MinimalDetail payload #%d missing 'View details locally: kyuu show <id>':\n%s", i, p)
		}
		if late := i >= 15; strings.Contains(p, used) != late {
			t.Errorf("MinimalDetail payload #%d: late %t, the time of use has to be there only then:\n%s", i, late, p)
		}
		if i < 5 {
			auditPayloadsChecked++
			if !strings.Contains(p, "55/100 · 3/6") {
				t.Fatalf("MinimalDetail audit payload #%d missing Zero Trust '55/100 · 3/6':\n%s", i, p)
			}
			if !strings.Contains(p, "View details locally: kyuu show 7f3e2a91") {
				t.Fatalf("MinimalDetail audit payload #%d missing short ID 7f3e2a91:\n%s", i, p)
			}
		}
		assertRestrainedCopy(t, p)
	}
	if auditPayloadsChecked != 5 {
		t.Fatalf("expected 5 audit payloads checked, got %d", auditPayloadsChecked)
	}
}

func TestVaultMissingCredentialFailsCleanly(t *testing.T) {
	vault := newTestVault(t, nil)
	d := &DiscordNotifier{SecretVaultRef: "missing_ref", Vault: vault}
	if err := d.Notify(context.Background(), core.NotificationEvent{Kind: core.NotifyAuditSummary}); err == nil {
		t.Fatal("expected error when vault secret is missing")
	}
	tg := &TelegramNotifier{ChatID: "1", SecretVaultRef: "missing_ref", Vault: nil}
	if err := tg.Notify(context.Background(), core.NotificationEvent{Kind: core.NotifyAuditSummary}); err == nil {
		t.Fatal("expected error when vault is nil")
	}
}

func assertRestrainedCopy(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, "!") {
		t.Fatalf("violation: exclamation mark found in:\n%s", s)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "100%") {
		t.Fatalf("violation: '100%%' found in:\n%s", s)
	}
	if strings.Contains(lower, "guaranteed") {
		t.Fatalf("violation: 'guaranteed' found in:\n%s", s)
	}
}
