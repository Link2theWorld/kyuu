package notifiers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestV2NotifierPluginsStrictlyUnder100Lines(t *testing.T) {
	files := []string{
		"webhook.go",
		"teams.go",
		"pagerduty.go",
	}
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		totalLines := len(strings.Split(strings.TrimRight(string(raw), "\n"), "\n"))
		if totalLines >= 100 {
			t.Fatalf("%s has %d total lines; PRD Section 7 & brief require < 100 lines", name, totalLines)
		}
	}
}

func TestWebhookNotifierHMACDefangAndMinimalDetail(t *testing.T) {
	const hmacSecret = "kyuu-webhook-hmac-secret-9921"
	var gotSig string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Kyuu-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{
		"wh_hmac": hmacSecret,
		"wh_url":  srv.URL + "/events",
	})

	wh := NewWebhookNotifier(core.NotifierChannelConfig{
		ID:             "siem-webhook",
		Type:           "webhook",
		Enabled:        true,
		SecretVaultRef: "wh_url",
		Options:        map[string]string{"hmac_vault_ref": "wh_hmac"},
	}, false, vault, srv.Client())

	if wh.ID() != "siem-webhook" {
		t.Fatalf("ID() = %q, want siem-webhook", wh.ID())
	}

	// 1. Full intrusion event: verify X-Kyuu-Signature HMAC-SHA256, URL defanging, and PRD 11.9 copy.
	if err := wh.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("WebhookNotifier.Notify(intrusion): %v", err)
	}

	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("X-Kyuu-Signature = %q, want %q", gotSig, wantSig)
	}
	bodyStr := string(gotBody)
	if strings.Contains(bodyStr, "https://canary.acme.dev") || strings.Contains(bodyStr, "http://canary.acme.dev") {
		t.Fatalf("raw clickable decoy URL leaked in webhook payload:\n%s", bodyStr)
	}
	if !strings.Contains(bodyStr, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("expected defanged decoy URL in webhook payload:\n%s", bodyStr)
	}
	assertRestrainedCopy(t, bodyStr)

	// 2. MinimalDetail mode: verify zero host/IP/path/token leakage.
	whMin := NewWebhookNotifier(core.NotifierChannelConfig{
		Type:           "webhook",
		Endpoint:       srv.URL,
		SecretVaultRef: "wh_hmac",
	}, true, vault, srv.Client())
	if err := whMin.Notify(context.Background(), core.NotificationEvent{
		Kind:   core.NotifyAuditSummary,
		Report: sampleAuditReport(),
	}); err != nil {
		t.Fatalf("WebhookNotifier.Notify(minimal): %v", err)
	}
	minStr := string(gotBody)
	for _, leak := range []string{"host-01", "host-02", "redis.conf", "deploy_old", "198.51.100.77"} {
		if strings.Contains(minStr, leak) {
			t.Fatalf("MinimalDetail webhook leaked %q:\n%s", leak, minStr)
		}
	}
	if !strings.Contains(minStr, "View details locally: kyuu show 7f3e2a91") {
		t.Fatalf("MinimalDetail webhook missing local show command:\n%s", minStr)
	}
	assertRestrainedCopy(t, minStr)

	// 3. Missing Vault secret fails cleanly.
	whBad := NewWebhookNotifier(core.NotifierChannelConfig{
		Endpoint:       srv.URL,
		SecretVaultRef: "nonexistent",
	}, false, vault, srv.Client())
	if err := whBad.Notify(context.Background(), core.NotificationEvent{Kind: core.NotifyAuditSummary}); err == nil {
		t.Fatal("expected error when webhook vault secret is missing")
	}
}

func TestTeamsWorkflowsAdaptiveCardNotifier(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{
		"teams_workflow_url": srv.URL + "/power-automate/workflows/123",
	})

	tn := NewTeamsNotifier(core.NotifierChannelConfig{
		Type:           "teams",
		Enabled:        true,
		SecretVaultRef: "teams_workflow_url",
	}, false, vault, srv.Client())

	if tn.ID() != "teams" {
		t.Fatalf("ID() = %q, want teams", tn.ID())
	}

	// 1. Intrusion alert -> Workflows Adaptive Card v1.4 (not retired O365 MessageCard), Attention color, defanged URLs.
	if err := tn.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("TeamsNotifier.Notify(intrusion): %v", err)
	}

	rawStr := string(gotBody)
	if strings.Contains(rawStr, "MessageCard") || strings.Contains(rawStr, "schema.org/extensions") {
		t.Fatalf("TeamsNotifier used retired O365 Connector MessageCard instead of Workflows Adaptive Card:\n%s", rawStr)
	}

	var env struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type    string           `json:"type"`
				Version string           `json:"version"`
				Body    []map[string]any `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(gotBody, &env); err != nil {
		t.Fatalf("decode Teams envelope: %v", err)
	}
	if env.Type != "message" || len(env.Attachments) != 1 {
		t.Fatalf("unexpected Teams Workflows envelope: %+v", env)
	}
	att := env.Attachments[0]
	if att.ContentType != "application/vnd.microsoft.card.adaptive" || att.Content.Type != "AdaptiveCard" || att.Content.Version != "1.4" {
		t.Fatalf("expected AdaptiveCard v1.4 attachment, got %+v", att)
	}
	if len(att.Content.Body) == 0 || att.Content.Body[0]["color"] != "Attention" {
		t.Fatalf("expected Attention header on INTRUSION card, got %+v", att.Content.Body)
	}
	if strings.Contains(rawStr, "https://canary.acme.dev") || !strings.Contains(rawStr, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("expected defanged canary URL in Teams Adaptive Card:\n%s", rawStr)
	}
	assertRestrainedCopy(t, rawStr)

	// 2. Audit summary with MinimalDetail -> Warning color (not Attention!), zero sensitive detail leak.
	if err := tn.Notify(context.Background(), core.NotificationEvent{
		Kind:          core.NotifyAuditSummary,
		MinimalDetail: true,
		Report:        sampleAuditReport(),
	}); err != nil {
		t.Fatalf("TeamsNotifier.Notify(audit minimal): %v", err)
	}
	auditStr := string(gotBody)
	for _, leak := range []string{"host-01", "host-02", "redis.conf", "deploy_old"} {
		if strings.Contains(auditStr, leak) {
			t.Fatalf("MinimalDetail Teams card leaked %q:\n%s", leak, auditStr)
		}
	}
	if strings.Contains(auditStr, `"color":"Attention"`) {
		t.Fatalf("Attention (error) color must be reserved strictly for INTRUSION:\n%s", auditStr)
	}
	assertRestrainedCopy(t, auditStr)
}

func TestPagerDutyNotifierIntrusionOnlySilenceOnAuditAndRecon(t *testing.T) {
	var hits atomic.Int32
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"success","message":"Event processed"}`))
	}))
	defer srv.Close()

	vault := newTestVault(t, map[string]string{
		"pd_routing_key": "R0123456789ABCDEF0123456789ABCDEF",
	})

	pd := NewPagerDutyNotifier(core.NotifierChannelConfig{
		Type:           "pagerduty",
		Enabled:        true,
		Endpoint:       srv.URL,
		SecretVaultRef: "pd_routing_key",
	}, false, vault, srv.Client())

	// 1. CRITICAL PRD 3.1 RULE: Audit summary (even with CRITICAL findings & active intrusions attached) MUST send 0 HTTP requests!
	rep := sampleAuditReport()
	rep.ActiveIntrusions = []core.IntrusionAlert{*sampleIntrusionAlert()}
	if err := pd.Notify(context.Background(), core.NotificationEvent{
		Kind:   core.NotifyAuditSummary,
		Report: rep,
	}); err != nil {
		t.Fatalf("PagerDuty Notify(audit) returned unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("PagerDuty fired %d HTTP requests on NotifyAuditSummary; want strictly 0", hits.Load())
	}

	// 2. Daily recon digest MUST send 0 HTTP requests!
	if err := pd.Notify(context.Background(), core.NotificationEvent{
		Kind:  core.NotifyReconDigest,
		Recon: sampleReconDigest(),
	}); err != nil {
		t.Fatalf("PagerDuty Notify(recon) returned unexpected error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("PagerDuty fired %d HTTP requests on NotifyReconDigest; want strictly 0", hits.Load())
	}

	// 3. NotifyIntrusionAlert MUST fire exactly 1 PagerDuty Events v2 trigger!
	if err := pd.Notify(context.Background(), core.NotificationEvent{
		Kind:      core.NotifyIntrusionAlert,
		Intrusion: sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("PagerDuty Notify(intrusion) failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("PagerDuty HTTP hits = %d, want 1", hits.Load())
	}

	var pdReq struct {
		RoutingKey  string `json:"routing_key"`
		EventAction string `json:"event_action"`
		DedupKey    string `json:"dedup_key"`
		Payload     struct {
			Summary       string         `json:"summary"`
			Source        string         `json:"source"`
			Severity      string         `json:"severity"`
			CustomDetails map[string]any `json:"custom_details"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(gotBody, &pdReq); err != nil {
		t.Fatalf("decode PagerDuty v2 payload: %v", err)
	}
	if pdReq.RoutingKey != "R0123456789ABCDEF0123456789ABCDEF" || pdReq.EventAction != "trigger" || pdReq.Payload.Severity != "critical" {
		t.Fatalf("unexpected PagerDuty request fields: %+v", pdReq)
	}
	if pdReq.Payload.Source != "host-02" {
		t.Fatalf("payload.source = %q, want host-02", pdReq.Payload.Source)
	}
	bodyStr := string(gotBody)
	if strings.Contains(bodyStr, "https://canary.acme.dev") || !strings.Contains(bodyStr, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("expected defanged canary URL in PagerDuty custom_details:\n%s", bodyStr)
	}
	assertRestrainedCopy(t, pdReq.Payload.Summary)

	// 4. MinimalDetail on PagerDuty hides hostnames, source IPs, and file paths.
	if err := pd.Notify(context.Background(), core.NotificationEvent{
		Kind:          core.NotifyIntrusionAlert,
		MinimalDetail: true,
		Intrusion:     sampleIntrusionAlert(),
	}); err != nil {
		t.Fatalf("PagerDuty Notify(intrusion minimal): %v", err)
	}
	minPD := string(gotBody)
	for _, leak := range []string{"host-02", "198.51.100.77", ".env.prod.bak", "KYUU_FAKE_API_KEY"} {
		if strings.Contains(minPD, leak) {
			t.Fatalf("MinimalDetail PagerDuty payload leaked %q:\n%s", leak, minPD)
		}
	}
}
