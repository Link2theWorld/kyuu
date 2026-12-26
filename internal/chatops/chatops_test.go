package chatops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func newChatOpsVaultAndLedger(t *testing.T, kv map[string]string) (*security.Vault, *security.Ledger) {
	t.Helper()
	dir := t.TempDir()
	vault, err := security.OpenVault(
		filepath.Join(dir, "vault.enc"),
		"chatops-pass",
		security.WithArgon2Params(security.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}),
	)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	for k, v := range kv {
		if err := vault.Set(k, v); err != nil {
			t.Fatalf("Vault.Set: %v", err)
		}
	}
	ledger, err := security.OpenLedger(filepath.Join(dir, "audit_ledger.jsonl"))
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}
	return vault, ledger
}

func TestSlackHMACSignatureVerificationAndReplayGuard(t *testing.T) {
	secret := "8f742231b10e8888abcd990011223344"
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	tsStr := strconv.FormatInt(now.Unix(), 10)
	body := []byte(`payload=%7B%22type%22%3A%22block_actions%22%7D`)

	sig := ComputeSlackSignature(secret, tsStr, body)

	// 1. Valid signature within 5m passes.
	if err := VerifySlackSignature(secret, sig, tsStr, body, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("valid Slack signature failed: %v", err)
	}

	// 2. Replay attack (> 5 minutes old) is rejected with ErrTimestampExpired.
	if err := VerifySlackSignature(secret, sig, tsStr, body, now.Add(6*time.Minute)); err != ErrTimestampExpired {
		t.Fatalf("stale Slack timestamp err = %v, want ErrTimestampExpired", err)
	}
	if err := VerifySlackSignature(secret, sig, tsStr, body, now.Add(-6*time.Minute)); err != ErrTimestampExpired {
		t.Fatalf("future Slack timestamp err = %v, want ErrTimestampExpired", err)
	}

	// 3. Tampered body or wrong secret is rejected with ErrInvalidSignature.
	if err := VerifySlackSignature(secret, sig, tsStr, []byte("tampered"), now); err != ErrInvalidSignature {
		t.Fatalf("tampered Slack body err = %v, want ErrInvalidSignature", err)
	}
	if err := VerifySlackSignature("wrong-secret", sig, tsStr, body, now); err != ErrInvalidSignature {
		t.Fatalf("wrong Slack secret err = %v, want ErrInvalidSignature", err)
	}
}

func TestDiscordEd25519SignatureVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	body := []byte(`{"type":1}`)
	sig := ed25519.Sign(priv, append([]byte(ts), body...))
	sigHex := hex.EncodeToString(sig)

	if err := VerifyDiscordSignature(pubHex, sigHex, ts, body); err != nil {
		t.Fatalf("valid Discord Ed25519 signature failed: %v", err)
	}
	if err := VerifyDiscordSignature(pubHex, sigHex, ts, []byte(`{"type":2}`)); err != ErrInvalidSignature {
		t.Fatalf("tampered Discord body err = %v, want ErrInvalidSignature", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyDiscordSignature(hex.EncodeToString(otherPub), sigHex, ts, body); err != ErrInvalidSignature {
		t.Fatalf("wrong Discord pubkey err = %v, want ErrInvalidSignature", err)
	}

	staleTS := strconv.FormatInt(time.Now().Add(-6*time.Minute).Unix(), 10)
	staleSig := ed25519.Sign(priv, append([]byte(staleTS), body...))
	if err := VerifyDiscordSignature(pubHex, hex.EncodeToString(staleSig), staleTS, body); err != ErrTimestampExpired {
		t.Fatalf("stale Discord timestamp err = %v, want ErrTimestampExpired", err)
	}
}

func TestSlackHTTPAndSocketModeApproverAllowlistAndLedgerBeforeExecution(t *testing.T) {
	const signingSecret = "slack-signing-secret-v2"
	const appToken = "xapp-1-A0123456-999999-abcdef"
	fixedNow := time.Date(2026, 12, 8, 19, 0, 0, 0, time.UTC)

	vault, ledger := newChatOpsVaultAndLedger(t, map[string]string{
		"slack_sign": signingSecret,
		"slack_xapp": appToken,
	})

	var cfBlockCalls atomic.Int32
	var issueCalls atomic.Int32
	var allowlistCalls atomic.Int32
	var gotCFReq CloudflareBlockRequest
	var gotAllowReq AllowlistActionRequest

	app := &SlackApp{
		AppTokenVaultRef:      "slack_xapp",
		SigningSecretVaultRef: "slack_sign",
		Vault:                 vault,
		Authorizer:            NewAuthorizer([]string{"U_SEC_LEAD"}, ledger),
		NowFunc:               func() time.Time { return fixedNow },
		Callbacks: SlackActionCallbacks{
			CreateIssue: func(_ context.Context, req IssueActionRequest) (IssueActionResult, error) {
				// Verify Ledger ALREADY recorded approval BEFORE callback runs!
				entries, err := ledger.List()
				if err != nil || len(entries) == 0 || entries[len(entries)-1].Action != "chatops.mutation.approved" {
					t.Errorf("expected security.Ledger entry BEFORE CreateIssue execution, got %+v", entries)
				}
				issueCalls.Add(1)
				return IssueActionResult{Identifier: "SEC-201", URL: "https://linear.app/acme/issue/SEC-201"}, nil
			},
			ApproveCloudflareBlock: func(_ context.Context, req CloudflareBlockRequest) (CloudflareBlockResult, error) {
				entries, err := ledger.List()
				if err != nil || len(entries) == 0 || entries[len(entries)-1].Action != "chatops.mutation.approved" {
					t.Errorf("expected security.Ledger entry BEFORE ApproveCloudflareBlock execution, got %+v", entries)
				}
				cfBlockCalls.Add(1)
				gotCFReq = req
				return CloudflareBlockResult{RuleID: "cf-rule-77", Mode: req.Mode, ExpiresAt: req.ExpiresAt}, nil
			},
			AllowlistFinding: func(_ context.Context, req AllowlistActionRequest) (AllowlistActionResult, error) {
				allowlistCalls.Add(1)
				gotAllowReq = req
				return AllowlistActionResult{FindingID: req.FindingID, ExpiresAt: req.ExpiresAt}, nil
			},
		},
	}

	sendSignedSlackAction := func(userID, actionID, val string) (*http.Response, string) {
		payloadMap := map[string]any{
			"type":    "block_actions",
			"user":    map[string]string{"id": userID},
			"channel": map[string]string{"id": "C_SEC"},
			"actions": []map[string]string{{"action_id": actionID, "value": val}},
		}
		pBytes, _ := json.Marshal(payloadMap)
		form := url.Values{"payload": []string{string(pBytes)}}.Encode()
		tsStr := strconv.FormatInt(fixedNow.Unix(), 10)
		sig := ComputeSlackSignature(signingSecret, tsStr, []byte(form))

		req := httptest.NewRequest(http.MethodPost, "/slack/events", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		req.Header.Set("X-Slack-Signature", sig)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec.Result(), rec.Body.String()
	}

	// 1. Unauthorized user U_INTRUDER rejected with 403, zero callbacks executed, logged to security.Ledger!
	resp, bodyStr := sendSignedSlackAction("U_INTRUDER", SlackActionApproveCFBlock, "alert-01|198.51.100.77")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized status = %d, want 403 (%s)", resp.StatusCode, bodyStr)
	}
	if cfBlockCalls.Load() != 0 {
		t.Fatal("ApproveCloudflareBlock callback must NOT execute for unauthorized user")
	}

	// 2. Authorized user U_SEC_LEAD approves 7-day Cloudflare managed_challenge.
	resp, bodyStr = sendSignedSlackAction("U_SEC_LEAD", SlackActionApproveCFBlock, "alert-01|198.51.100.77")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorized CF block status = %d, want 200 (%s)", resp.StatusCode, bodyStr)
	}
	if cfBlockCalls.Load() != 1 || gotCFReq.Mode != "managed_challenge" || gotCFReq.TTL != 7*24*time.Hour {
		t.Fatalf("expected 7-day managed_challenge, got %+v", gotCFReq)
	}

	// 3. Authorized user allowlists finding with 14d expiry.
	resp, bodyStr = sendSignedSlackAction("U_SEC_LEAD", SlackActionAllowlist, "7f3e2a91:14d")
	if resp.StatusCode != http.StatusOK || allowlistCalls.Load() != 1 || gotAllowReq.TTL != 14*24*time.Hour {
		t.Fatalf("allowlist failed: status=%d allowlistCalls=%d req=%+v body=%s", resp.StatusCode, allowlistCalls.Load(), gotAllowReq, bodyStr)
	}

	// 4. Outbound Socket Mode test over real WebSocket (apps.connections.open -> ws:// -> envelope ack + Linear issue create)!
	ackCh := make(chan string, 2)
	var wsBaseURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/apps.connections.open", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+appToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wsURL := "ws" + strings.TrimPrefix(wsBaseURL, "http") + "/link"
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "url": wsURL})
	})
	mux.HandleFunc("/link", func(w http.ResponseWriter, r *http.Request) {
		ws, err := NewServerWSConn(w, r)
		if err != nil {
			return
		}
		defer ws.Close()
		_ = ws.WriteJSON(map[string]any{"type": "hello"})

		interactivePayload, _ := json.Marshal(map[string]any{
			"type":    "block_actions",
			"user":    map[string]string{"id": "U_SEC_LEAD"},
			"channel": map[string]string{"id": "C_SEC"},
			"actions": []map[string]string{{"action_id": SlackActionCreateLinearIssue, "value": "linear:7f3e2a91"}},
		})
		_ = ws.WriteJSON(map[string]any{
			"envelope_id": "env-901",
			"type":        "interactive",
			"payload":     json.RawMessage(interactivePayload),
		})
		msg, err := ws.ReadMessage(r.Context())
		if err == nil {
			ackCh <- string(msg)
		}
	})
	wsSrv := httptest.NewServer(mux)
	defer wsSrv.Close()
	wsBaseURL = wsSrv.URL
	app.APIBaseURL = wsSrv.URL
	app.HTTPClient = wsSrv.Client()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	doneErr := make(chan error, 1)
	go func() {
		doneErr <- app.RunSocketMode(ctx)
	}()

	select {
	case ack := <-ackCh:
		if !strings.Contains(ack, `"envelope_id":"env-901"`) {
			t.Fatalf("unexpected Socket Mode ack: %s", ack)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Slack Socket Mode envelope ack")
	}
	// Give callback completion a brief tick before canceling context.
	deadline := time.Now().Add(time.Second)
	for issueCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-doneErr

	if issueCalls.Load() != 1 {
		t.Fatalf("expected Socket Mode Linear issue callback execution, got %d", issueCalls.Load())
	}

	// Verify Audit Ledger hash chain integrity and entries (1 rejected + 3 approved = 4 entries).
	if err := ledger.Verify(); err != nil {
		t.Fatalf("ledger.Verify: %v", err)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) != 4 {
		t.Fatalf("expected 4 ledger entries (1 rejected, 3 approved), got %d (%v)", len(entries), err)
	}
	if entries[0].Action != "chatops.mutation.rejected" || entries[0].Actor != "slack:U_INTRUDER" {
		t.Fatalf("unexpected ledger entry[0]: %+v", entries[0])
	}
}

func TestSlackInteractiveCardsMinimalDetailRedactsTopLevelFallbackText(t *testing.T) {
	finding := core.Finding{
		Fingerprint: "7f3e2a9100000000000000000000000000000000000000000000000000000001",
		ID:          "7f3e2a9100000000000000000000000000000000000000000000000000000001",
		RuleID:      "identity.orphan_ssh_key_privileged",
		Title:       "Orphan SSH key · deploy_old on host-01 (/home/deploy_old/.ssh/authorized_keys)!",
		Severity:    core.RiskHigh,
		Asset: core.Asset{
			ID:       "host-01:user:deploy_old",
			Name:     "deploy_old",
			Host:     "host-01",
			Location: "/home/deploy_old/.ssh/authorized_keys",
		},
		Remediation: core.RemediationPlan{TemplateID: "ID-01/remove-orphan-ssh-key"},
	}

	card := BuildInteractiveFindingCard(finding, true, "")
	rawCard, err := json.Marshal(card)
	if err != nil {
		t.Fatalf("marshal minimal finding card: %v", err)
	}
	cardStr := string(rawCard)
	for _, sensitive := range []string{
		"Orphan SSH key",
		"deploy_old",
		"host-01",
		"authorized_keys",
		"ID-01/remove-orphan-ssh-key",
	} {
		if strings.Contains(cardStr, sensitive) {
			t.Fatalf("MinimalDetail Slack interactive finding card leaked %q:\n%s", sensitive, cardStr)
		}
	}
	topText, _ := card["text"].(string)
	if !strings.Contains(topText, "View details locally: kyuu show 7f3e2a91") {
		t.Fatalf("MinimalDetail top-level text = %q, want local kyuu show fallback", topText)
	}
	if strings.Contains(cardStr, "!") {
		t.Fatalf("exclamation mark in card:\n%s", cardStr)
	}

	intrAlert := core.IntrusionAlert{
		ID:       "host-02:alert-99",
		Severity: core.RiskIntrusion,
		Title:    "Decoy used · host-02",
		Trap:     core.IssuedTrap{Host: "host-02", Location: "/srv/app/.env.bak", CallbackURL: "https://canary.acme.dev/t/99"},
		Event:    core.TrapTriggerEvent{Host: "host-02", SourceIP: "198.51.100.77"},
	}
	intrCard := BuildInteractiveIntrusionCard(intrAlert, true, "")
	rawIntr, _ := json.Marshal(intrCard)
	intrStr := string(rawIntr)
	for _, sensitive := range []string{"host-02", "198.51.100.77", ".env.bak", "canary.acme.dev"} {
		if strings.Contains(intrStr, sensitive) {
			t.Fatalf("MinimalDetail Slack interactive intrusion card leaked %q:\n%s", sensitive, intrStr)
		}
	}
}

func TestDiscordBotEd25519HTTPAndOutboundGatewayCommands(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubHex := hex.EncodeToString(pub)
	const botToken = "discord-bot-secret-token"

	vault, ledger := newChatOpsVaultAndLedger(t, map[string]string{
		"discord_bot_tok": botToken,
		"discord_pub":     pubHex,
	})

	s55 := 55
	sampleReport := &core.AuditReport{
		ID:             "rep-discord",
		GeneratedAt:    time.Date(2026, 12, 8, 20, 0, 0, 0, time.UTC),
		TargetsScanned: 3,
		ZeroTrust: core.CalculateZeroTrustScore([]core.ZeroTrustLawAssessment{
			{ID: core.LawZT01, Status: core.ZTPartial, Score: &s55},
			{ID: core.LawZT02, Status: core.ZTPartial, Score: &s55},
			{ID: core.LawZT06, Status: core.ZTPartial, Score: &s55},
		}),
		Findings: []core.Finding{
			{
				Fingerprint:  "7f3e2a9100000000000000000000000000000000000000000000000000000001",
				RuleID:       "zt02.public_database",
				Title:        "Redis 6379 open to the internet!",
				Severity:     core.RiskCritical,
				Asset:        core.Asset{ID: "host-02:tcp:6379", Host: "host-02"},
				Reachability: core.Reachability{Level: core.ReachPublicVerified, Verified: true},
			},
		},
	}
	sampleTraps := []core.IssuedTrap{
		{
			ID:          "trap-01",
			TokenID:     "tok_1",
			PluginID:    "trap.fake_env",
			Tier:        core.TrapTierInternal,
			Host:        "host-02",
			Location:    "/srv/app/.env.bak",
			CallbackURL: "https://canary.acme.dev/hit/tok_1",
			Active:      true,
		},
	}

	bot := &DiscordBot{
		BotTokenVaultRef:  "discord_bot_tok",
		PublicKeyVaultRef: "discord_pub",
		Vault:             vault,
		Authorizer:        NewAuthorizer([]string{"D_ADMIN_1"}, ledger),
		Status:            StatusProviderFunc(func(context.Context) (*core.AuditReport, error) { return sampleReport, nil }),
		Traps:             TrapProviderFunc(func(context.Context) ([]core.IssuedTrap, error) { return sampleTraps, nil }),
	}

	postSignedDiscord := func(payload any) (*http.Response, string) {
		raw, _ := json.Marshal(payload)
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		sig := ed25519.Sign(priv, append([]byte(ts), raw...))

		req := httptest.NewRequest(http.MethodPost, "/discord/interactions", bytes.NewReader(raw))
		req.Header.Set("X-Signature-Timestamp", ts)
		req.Header.Set("X-Signature-Ed25519", hex.EncodeToString(sig))
		rec := httptest.NewRecorder()
		bot.ServeHTTP(rec, req)
		return rec.Result(), rec.Body.String()
	}

	// 1. Ping -> Pong.
	res, body := postSignedDiscord(map[string]any{"type": DiscordInteractionPing})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"type":1`) {
		t.Fatalf("Discord Ping failed: status=%d body=%s", res.StatusCode, body)
	}

	// 2. `/kyuu trap` defangs canary URLs and passes copy check.
	res, body = postSignedDiscord(map[string]any{
		"type": DiscordInteractionApplicationCommand,
		"data": map[string]any{
			"name":    "kyuu",
			"options": []map[string]any{{"name": "trap", "type": 1}},
		},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/kyuu trap status=%d body=%s", res.StatusCode, body)
	}
	if strings.Contains(body, "https://canary.acme.dev") || !strings.Contains(body, "hxxps[://]canary[.]acme[.]dev") {
		t.Fatalf("expected defanged URL in /kyuu trap response:\n%s", body)
	}
	if strings.Contains(body, "!") {
		t.Fatalf("violation ('!') in /kyuu trap response:\n%s", body)
	}

	// 3. MinimalDetail mode on `/kyuu status` & `/kyuu trap` hides host-02, .env.bak, and canary domain.
	bot.MinimalDetail = true
	_, minStatus := postSignedDiscord(map[string]any{
		"type": DiscordInteractionApplicationCommand,
		"data": map[string]any{
			"name":    "kyuu",
			"options": []map[string]any{{"name": "status", "type": 1}},
		},
	})
	if strings.Contains(minStatus, "host-02") || !strings.Contains(minStatus, "55/100 · 3/6") {
		t.Fatalf("MinimalDetail /kyuu status failed redaction or Zero Trust score:\n%s", minStatus)
	}
	_, minTrap := postSignedDiscord(map[string]any{
		"type": DiscordInteractionApplicationCommand,
		"data": map[string]any{
			"name":    "kyuu",
			"options": []map[string]any{{"name": "trap", "type": 1}},
		},
	})
	if strings.Contains(minTrap, "host-02") || strings.Contains(minTrap, ".env.bak") || strings.Contains(minTrap, "canary") {
		t.Fatalf("MinimalDetail /kyuu trap leaked trap metadata:\n%s", minTrap)
	}

	// 4. Outbound Discord Gateway session (GET /gateway/bot -> WebSocket Hello -> Identify -> INTERACTION_CREATE -> callback POST).
	bot.MinimalDetail = false
	var mu sync.Mutex
	var callbackPayloads []string
	callbackDone := make(chan struct{}, 1)
	var gwBase string

	mux := http.NewServeMux()
	mux.HandleFunc("/gateway/bot", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bot "+botToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		wsURL := "ws" + strings.TrimPrefix(gwBase, "http") + "/gw"
		_ = json.NewEncoder(w).Encode(map[string]any{"url": wsURL})
	})
	mux.HandleFunc("/interactions/inter-55/tok-55/callback", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		callbackPayloads = append(callbackPayloads, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		select {
		case callbackDone <- struct{}{}:
		default:
		}
	})
	mux.HandleFunc("/gw", func(w http.ResponseWriter, r *http.Request) {
		ws, err := NewServerWSConn(w, r)
		if err != nil {
			return
		}
		defer ws.Close()
		// Send Hello (op 10)
		_ = ws.WriteJSON(map[string]any{
			"op": discordGatewayOpHello,
			"d":  map[string]any{"heartbeat_interval": 60000},
		})
		// Read Identify (op 2)
		identMsg, err := ws.ReadMessage(r.Context())
		if err != nil || !strings.Contains(string(identMsg), `"op":2`) {
			return
		}
		// Dispatch INTERACTION_CREATE for /kyuu status
		_ = ws.WriteJSON(map[string]any{
			"op": discordGatewayOpDispatch,
			"t":  "INTERACTION_CREATE",
			"s":  1,
			"d": map[string]any{
				"id":    "inter-55",
				"type":  DiscordInteractionApplicationCommand,
				"token": "tok-55",
				"data": map[string]any{
					"name":    "kyuu",
					"options": []map[string]any{{"name": "status", "type": 1}},
				},
			},
		})
		// Keep socket open until client closes it on cancel.
		_, _ = ws.ReadMessage(context.Background())
	})
	gwSrv := httptest.NewServer(mux)
	defer gwSrv.Close()
	gwBase = gwSrv.URL
	bot.APIBaseURL = gwSrv.URL
	bot.HTTPClient = gwSrv.Client()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	gwErr := make(chan error, 1)
	go func() {
		gwErr <- bot.RunGateway(ctx)
	}()

	select {
	case <-callbackDone:
	case <-ctx.Done():
		t.Fatal("timed out waiting for Discord Gateway interaction callback")
	}
	cancel()
	<-gwErr

	mu.Lock()
	defer mu.Unlock()
	if len(callbackPayloads) != 1 || !strings.Contains(callbackPayloads[0], "55/100 · 3/6") {
		t.Fatalf("unexpected Discord Gateway callback payloads: %v", callbackPayloads)
	}
}
