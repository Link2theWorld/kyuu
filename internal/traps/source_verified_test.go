package traps

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestDirectDecoyUseRecordsTheTCPPeerAsVerified(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clock := &testClock{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)}
	notif := &captureNotifier{}
	rec, err := NewReceiver(ReceiverConfig{Store: st, Notifiers: []core.Notifier{notif}, HMACSecret: testValuesHMAC, Now: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	notif.wait = rec.Wait
	srv := httptest.NewServer(rec)
	defer srv.Close()

	bundle, err := PlanBundle(ctx, PlanOptions{
		Store: st,
		Specs: []core.TrapSpec{{
			PluginID: PluginIDFakeEnv, Host: "host-01", Location: "/srv/app/.env.bak", CallbackURL: srv.URL,
			Params: map[string]string{paramValueKinds: "openai"},
		}},
		Now: clock.Now(),
	})
	if err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	content := bundle.Files[0].Content
	key := envValue(t, content, "\n", "OPENAI_API_KEY")
	baseURL := envValue(t, content, "\n", "OPENAI_BASE_URL")

	req, _ := http.NewRequest(http.MethodPost, baseURL+"/chat/completions", strings.NewReader(`{"model":"gpt-4o"}`))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	alerts := notif.list()
	if len(alerts) != 1 {
		t.Fatalf("intrusion notifications = %d, want 1", len(alerts))
	}
	ev := alerts[0].Intrusion.Event
	if !ev.SourceVerified || ev.SourceIP != "127.0.0.1" {
		t.Fatalf("direct use must record the TCP peer as verified, got %q verified=%v", ev.SourceIP, ev.SourceVerified)
	}
}

func TestUnauthenticatedWebhookSourceIsNotVerified(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	rec, err := NewReceiver(ReceiverConfig{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	if _, err := PlanBundle(ctx, PlanOptions{
		Store: st,
		Specs: []core.TrapSpec{{
			PluginID: PluginIDAWSCanary, Host: "host-01", Location: "/home/deploy_old/.aws/credentials.bak", CallbackURL: srv.URL,
			Params: awsTestKey(map[string]string{"mode": "cloudtrail", "token_id": "aws_111122223333444455556666"}),
		}},
	}); err != nil {
		t.Fatalf("PlanBundle: %v", err)
	}
	body := []byte(`{
		"id":"ct-ev-02",
		"detail-type":"AWS API Call via CloudTrail",
		"region":"us-east-1",
		"detail":{
			"eventSource":"sts.amazonaws.com",
			"eventName":"GetCallerIdentity",
			"sourceIPAddress":"198.51.100.200",
			"userIdentity":{"userName":"backup-sync-aws_111122223333444455556666"}
		}
	}`)
	resp, err := srv.Client().Post(srv.URL+"/canary/aws/aws_111122223333444455556666", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	alerts := rec.ActiveIntrusions()
	if resp.StatusCode != http.StatusAccepted || len(alerts) != 1 {
		t.Fatalf("status=%d alerts=%d", resp.StatusCode, len(alerts))
	}
	if alerts[0].Event.SourceVerified {
		t.Fatal("a webhook accepted without a token must not verify the reported address")
	}
}

func TestGenericPayloadCannotClaimVerifiedSource(t *testing.T) {
	ev, err := parseGenericPluginTrigger(core.TrapTierInternal,
		[]byte(`{"token_id":"tok_1","source_ip":"203.0.113.9","source_verified":true}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ev.SourceVerified {
		t.Fatal("a generic payload set source_verified")
	}
}
