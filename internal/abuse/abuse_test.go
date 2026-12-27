package abuse

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCollectFromRecordsMasksDecoyAndFiltersScope(t *testing.T) {
	now := time.Date(2026, 4, 20, 18, 0, 0, 0, time.UTC)
	token := "tok_9f8e7d6c5b4a3210"
	records := []Record{
		{
			At:        now.Add(-2 * time.Hour),
			Address:   "198.51.100.7",
			Attack:    core.AttackSecrets,
			Method:    "POST",
			Target:    "/canary/internal/" + token + "/sync?key=real-secret",
			UserAgent: "curl/8.4.0 " + token,
			Host:      "web-01.example.org",
		},
		{
			At:        now.Add(-90 * time.Minute),
			Address:   "198.51.100.7",
			Attack:    core.AttackSecrets,
			Method:    "GET",
			Target:    "/api/" + token + "/dump",
			UserAgent: "curl/8.4.0",
			Host:      "web-01.example.org",
		},
		{
			At:        now.Add(-2 * time.Hour),
			Address:   "198.51.100.8", // outside Addresses filter
			Attack:    core.AttackScan,
			Method:    "GET",
			Target:    "/.env",
			UserAgent: "scanner/1.0",
		},
		{
			At:        now.Add(-30 * time.Minute), // outside Until filter
			Address:   "198.51.100.7",
			Attack:    core.AttackScan,
			Method:    "GET",
			Target:    "/late",
			UserAgent: "curl/8.4.0",
		},
	}

	var steps []string
	attackers, _, err := Collect(context.Background(), Options{
		Records:   records,
		Tokens:    []string{token},
		Since:     now.Add(-4 * time.Hour),
		Until:     now.Add(-1 * time.Hour),
		Now:       now,
		Addresses: []string{"198.51.100.7"},
		Own:       []netip.Prefix{netip.MustParsePrefix("203.0.113.10/32")},
		Names:     []string{"web-01.example.org"},
		OnStep:    func(s string) { steps = append(steps, s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(attackers) != 1 || attackers[0].Address != "198.51.100.7" || attackers[0].Count != 2 {
		t.Fatalf("attackers = %+v", attackers)
	}
	if strings.Join(steps, ",") != "read,pick" {
		t.Errorf("steps = %v, want [read pick]", steps)
	}
	joined := strings.Join(attackers[0].Lines, "\n")
	for _, secret := range []string{token, "canary", "decoy", "honeypot", "real-secret", "web-01", "/late"} {
		if strings.Contains(strings.ToLower(joined), strings.ToLower(secret)) {
			t.Errorf("masked lines contain %q:\n%s", secret, joined)
		}
	}
	if !strings.Contains(joined, `"POST /<removed>"`) || !strings.Contains(joined, `"GET /api/<removed>/dump"`) {
		t.Errorf("expected masked paths in lines:\n%s", joined)
	}
}

func TestCollectReportsOldestLogLine(t *testing.T) {
	now := time.Date(2026, 4, 20, 18, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	lineAt := now.Add(-2 * time.Hour)
	content := "198.51.100.7 - - [" + lineAt.Format("02/Jan/2006:15:04:05 -0700") + "] \"GET / HTTP/1.1\" 200 10 \"-\" \"Mozilla/5.0\"\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var oldest time.Time
	_, _, err := Collect(context.Background(), Options{
		AccessLogs: []string{logPath},
		Since:      now.Add(-7 * 24 * time.Hour),
		Until:      now,
		Now:        now,
		OnLogStart: func(at time.Time) { oldest = at },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !oldest.Equal(lineAt) {
		t.Errorf("oldest log line = %v, want %v", oldest, lineAt)
	}
}

func TestLookupProvider(t *testing.T) {
	for _, tc := range []struct {
		email string
		smtp  string
		link  bool
	}{
		{"a@gmail.com", "smtp.gmail.com:587", true},
		{"a@qq.com", "smtp.qq.com:465", false},
		{"a@foxmail.com", "smtp.qq.com:465", false},
		{"a@163.com", "smtp.163.com:465", false},
		{"a@126.com", "smtp.126.com:465", false},
		{"a@yeah.net", "smtp.yeah.net:465", false},
		{"a@sina.com", "smtp.sina.com:465", false},
		{"a@icloud.com", "smtp.mail.me.com:587", true},
		{"a@yahoo.com", "smtp.mail.yahoo.com:465", true},
		{"a@fastmail.com", "smtp.fastmail.com:465", true},
		{"a@zoho.com", "smtp.zoho.com:465", true},
		{"a@naver.com", "smtp.naver.com:587", false},
		{"a@daum.net", "smtp.daum.net:465", false},
	} {
		p := LookupProvider(context.Background(), tc.email, func(context.Context, string, string, string) (string, []*net.SRV, error) {
			t.Fatalf("unexpected SRV lookup for known provider %s", tc.email)
			return "", nil, nil
		})
		if p.SMTP != tc.smtp || p.Unsupported || (p.AppPasswordURL != "") != tc.link {
			t.Errorf("%s -> %+v, want smtp=%q link=%t", tc.email, p, tc.smtp, tc.link)
		}
	}

	for _, blocked := range []string{"a@outlook.com", "a@hotmail.com", "a@live.com", "a@msn.com", "a@outlook.co.jp"} {
		p := LookupProvider(context.Background(), blocked, func(context.Context, string, string, string) (string, []*net.SRV, error) {
			t.Fatalf("unexpected SRV lookup for unsupported provider %s", blocked)
			return "", nil, nil
		})
		if !p.Unsupported || p.SMTP != "" {
			t.Errorf("%s -> %+v, want unsupported", blocked, p)
		}
	}

	// Custom domain falls back to _submissions._tcp / _submission._tcp SRV lookup.
	p := LookupProvider(context.Background(), "ada@example.org", func(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
		if proto != "tcp" || name != "example.org" {
			t.Fatalf("unexpected SRV query: %s %s %s", service, proto, name)
		}
		if service == "submissions" {
			return "", nil, &net.DNSError{IsNotFound: true}
		}
		return "", []*net.SRV{{Target: "mail.example.org.", Port: 587}}, nil
	})
	if p.SMTP != "mail.example.org:587" || p.Elsewhere {
		t.Errorf("SRV lookup -> %+v, want mail.example.org:587", p)
	}
	// A password must not go to a server that only the DNS names, unless a person says so.
	p = LookupProvider(context.Background(), "ada@example.org", func(context.Context, string, string, string) (string, []*net.SRV, error) {
		return "", []*net.SRV{{Target: "mail.example.net.", Port: 465}}, nil
	})
	if p.SMTP != "mail.example.net:465" || !p.Elsewhere {
		t.Errorf("SRV lookup -> %+v, want mail.example.net:465 elsewhere", p)
	}
}
