package notifiers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// Every channel says what the logs show and what to do about it. The short form names no server and no address.
func TestLiveFindingMessage(t *testing.T) {
	evidence := map[string]any{"client": "203.0.113.7", "request": "POST /key/generate", "site": "gateway.example.test"}
	f := core.Finding{
		Fingerprint: "9a8b7c6d5e4f", RuleID: core.RuleLiveGatewayChange, Severity: core.RiskHigh,
		Title: "203.0.113.7 changed the AI gateway: POST /key/generate", Asset: core.Asset{Host: "web-01"},
		Evidence: evidence, Remediation: remediation.ForNotice(core.RuleLiveGatewayChange, evidence),
	}
	if len(f.Remediation.Before) != 2 {
		t.Fatalf("steps: %+v", f.Remediation.Before)
	}

	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		channel, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		got[channel] += r.Header.Get("Title") + "\n" + string(body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	vault := newTestVault(t, map[string]string{
		"key": "test-secret", "discord": srv.URL + "/discord", "slack": srv.URL + "/slack", "teams": srv.URL + "/teams",
	})
	channel := func(kind, endpoint, secret string, options map[string]string) core.NotifierChannelConfig {
		return core.NotifierChannelConfig{ID: kind, Type: kind, Enabled: true, Endpoint: endpoint, SecretVaultRef: secret, Options: options}
	}
	channels := []core.NotifierChannelConfig{
		channel("telegram", srv.URL+"/telegram", "key", map[string]string{"chat_id": "101"}),
		channel("ntfy", srv.URL+"/ntfy", "key", map[string]string{"topic": "ops"}),
		channel("email", srv.URL+"/email", "key", map[string]string{"provider": "resend", "from": "kyuu@example.test", "to": "ops@example.test"}),
		channel("discord", "", "discord", nil),
		channel("slack", "", "slack", nil),
		channel("teams", "", "teams", nil),
		channel("webhook", srv.URL+"/webhook", "key", nil),
		channel("pagerduty", srv.URL+"/pagerduty", "key", nil),
	}
	for _, minimal := range []bool{false, true} {
		clear(got)
		disp, err := NewDispatcher(core.NotifiersConfig{MinimalDetail: minimal, Channels: channels}, vault, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		if err := disp.Dispatch(context.Background(), core.NotificationEvent{Kind: core.NotifyLiveFinding, MinimalDetail: minimal, Finding: &f}); err != nil {
			t.Fatal(err)
		}
		if len(got) != len(channels)-1 || got["pagerduty"] != "" { // which wakes people for an intrusion only
			t.Errorf("minimal %v: %d channels heard about it, PagerDuty %q", minimal, len(got), got["pagerduty"])
		}
		got["discord"] = strings.ReplaceAll(got["discord"], `\\_`, "_") // as Discord shows it
		for name, text := range got {
			for _, want := range []string{"changed the AI gateway", "web-01", "gateway.example.test", "add 203.0.113.7 to auto_defense.ignore_cidrs", "replace its master key"} {
				if strings.Contains(text, want) == minimal {
					t.Errorf("%s, minimal %v: %q\n%s", name, minimal, want, text)
				}
			}
			if !strings.Contains(text, "kyuu show 9a8b7c6d") || minimal && (strings.Contains(text, "203.0.113.7") || strings.Contains(text, "example.test/")) {
				t.Errorf("%s, minimal %v:\n%s", name, minimal, text)
			}
			assertRestrainedCopy(t, text)
		}
		if !strings.Contains(got["email"], "[NOTICE] ") {
			t.Errorf("email: %s", got["email"])
		}
		if !strings.Contains(got["webhook"], `"kind":"live_finding"`) {
			t.Errorf("webhook: %s", got["webhook"])
		}
	}
}
