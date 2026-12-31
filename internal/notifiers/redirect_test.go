package notifiers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// Whoever gets the messages, or answers KYUU elsewhere, cannot have it call its own console.
func TestNobodySendsKYUUElsewhere(t *testing.T) {
	calls, status := 0, http.StatusTemporaryRedirect
	console := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer console.Close()
	taken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/here", http.StatusTemporaryRedirect)
		} else if r.URL.Path != "/here" {
			http.Redirect(w, r, console.URL+"/api/v1/enforcement/off", status)
		}
	}))
	defer taken.Close()
	vault := newTestVault(t, map[string]string{"url": taken.URL + "/hook", "key": "a-key"})
	for _, ch := range []core.NotifierChannelConfig{
		{Type: "discord", SecretVaultRef: "url"}, {Type: "slack", SecretVaultRef: "url"}, {Type: "teams", SecretVaultRef: "url"}, {Type: "webhook", Endpoint: taken.URL, SecretVaultRef: "key"},
		{Type: "ntfy", Endpoint: taken.URL, Options: map[string]string{"topic": "kyuu"}},
		{Type: "telegram", Endpoint: taken.URL, SecretVaultRef: "key", Options: map[string]string{"chat_id": "1"}},
		{Type: "email", Endpoint: taken.URL, SecretVaultRef: "key", Options: map[string]string{"provider": "resend", "from": "kyuu@example.com", "to": "ops@example.com"}},
		{Type: "pagerduty", Endpoint: taken.URL, SecretVaultRef: "key"},
	} {
		n, err := BuildChannelNotifier(ch, false, vault, taken.Client())
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Notify(t.Context(), core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert()}); err == nil {
			t.Errorf("%s takes a redirect for a success", ch.Type)
		}
		// Only a script behind the address of a webhook says so once it has the message.
		for _, status = range []int{http.StatusFound, http.StatusSeeOther, http.StatusMovedPermanently} {
			err := n.Notify(t.Context(), core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: sampleIntrusionAlert()})
			if taken := ch.Type == "webhook" && status != http.StatusMovedPermanently; (err == nil) != taken {
				t.Errorf("%s, status %d: %v", ch.Type, status, err)
			}
		}
		status = http.StatusTemporaryRedirect
	}
	client := core.SameServer(taken.Client(), time.Second)
	for path, want := range map[string]int{"/moved": http.StatusOK, "/hook": http.StatusTemporaryRedirect} {
		resp, err := client.Post(taken.URL+path, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.Body.Close(); resp.StatusCode != want {
			t.Errorf("%s = %d, want %d", path, resp.StatusCode, want)
		}
	}
	if calls != 0 {
		t.Errorf("the console got %d calls", calls)
	}
}
