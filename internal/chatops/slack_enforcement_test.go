package chatops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestSlackEnforcementButtonsRequireApproverAndRecordFirst(t *testing.T) {
	const signingSecret = "slack-signing-secret-enforce"
	now := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	vault, ledger := newChatOpsVaultAndLedger(t, map[string]string{"slack_sign": signingSecret})

	var approved, rejected []EnforcementDecisionRequest
	checkLedger := func(mutation, id string) {
		entries, err := ledger.List()
		if err != nil || len(entries) == 0 {
			t.Errorf("ledger: %v", err)
			return
		}
		last := entries[len(entries)-1]
		if last.Action != "chatops.mutation.approved" || last.Target != id || last.Details["mutation"] != mutation {
			t.Errorf("decision must be recorded before the callback runs, got %+v", last)
		}
	}
	exp := now.Add(24 * time.Hour)
	app := &SlackApp{
		SigningSecretVaultRef: "slack_sign",
		Vault:                 vault,
		Authorizer:            NewAuthorizer([]string{"U_SEC_LEAD"}, ledger),
		NowFunc:               func() time.Time { return now },
		Callbacks: SlackActionCallbacks{
			ApproveEnforcement: func(_ context.Context, req EnforcementDecisionRequest) (EnforcementDecisionResult, error) {
				checkLedger(MutationApproveEnforcement, req.ActionID)
				approved = append(approved, req)
				return EnforcementDecisionResult{ActionID: req.ActionID, Status: string(core.EnforcementActive), ExpiresAt: &exp}, nil
			},
			RejectEnforcement: func(_ context.Context, req EnforcementDecisionRequest) (EnforcementDecisionResult, error) {
				checkLedger(MutationRejectEnforcement, req.ActionID)
				rejected = append(rejected, req)
				return EnforcementDecisionResult{ActionID: req.ActionID, Status: string(core.EnforcementRejected)}, nil
			},
		},
	}
	send := func(userID, actionID, val string) (int, string) {
		payload, _ := json.Marshal(map[string]any{
			"type":    "block_actions",
			"user":    map[string]string{"id": userID},
			"channel": map[string]string{"id": "C_SEC"},
			"actions": []map[string]string{{"action_id": actionID, "value": val}},
		})
		form := url.Values{"payload": []string{string(payload)}}.Encode()
		ts := strconv.FormatInt(now.Unix(), 10)
		req := httptest.NewRequest(http.MethodPost, "/slack/events", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", ts)
		req.Header.Set("X-Slack-Signature", ComputeSlackSignature(signingSecret, ts, []byte(form)))
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	if code, body := send("U_INTRUDER", SlackActionEnforceApprove, "enf_0123456789ab"); code != http.StatusForbidden {
		t.Fatalf("unauthorized approve: %d %s", code, body)
	}
	if code, _ := send("U_SEC_LEAD", SlackActionEnforceApprove, "enf_0123456789ab; rm"); code == http.StatusOK {
		t.Fatal("malformed action ID accepted")
	}
	if len(approved)+len(rejected) != 0 {
		t.Fatalf("callbacks ran for rejected requests: %v %v", approved, rejected)
	}

	code, body := send("U_SEC_LEAD", SlackActionEnforceApprove, "enf_0123456789ab")
	if code != http.StatusOK || len(approved) != 1 || approved[0].ApproverID != "U_SEC_LEAD" || approved[0].ChannelID != "C_SEC" ||
		!strings.Contains(body, "Approved · enf_0123456789ab · active · expires 2026-12-10 08:00 UTC") {
		t.Fatalf("approve: %d %s %+v", code, body, approved)
	}
	code, body = send("U_SEC_LEAD", SlackActionEnforceDeny, "enf_0123456789ac")
	if code != http.StatusOK || len(rejected) != 1 || rejected[0].ActionID != "enf_0123456789ac" || !strings.Contains(body, "Denied · enf_0123456789ac · rejected") {
		t.Fatalf("deny: %d %s %+v", code, body, rejected)
	}
}

func TestInteractiveEnforcementCardButtons(t *testing.T) {
	exp := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	n := core.EnforcementNotice{
		ActionID: "enf_0123456789ab", Event: "pending", Kind: "restrict_service_port", TargetID: "gpu-01",
		Subject: "open-webui:3000", Summary: "Open WebUI 3000 open to the internet", Reason: "auth_unknown",
		Severity: core.RiskCritical, ExpiresAt: &exp,
	}
	raw, _ := json.Marshal(BuildInteractiveEnforcementCard(n, false))
	card := string(raw)
	for _, want := range []string{`"action_id":"kyuu_enforce_approve"`, `"action_id":"kyuu_enforce_deny"`, `"value":"enf_0123456789ab"`, "open-webui:3000"} {
		if !strings.Contains(card, want) {
			t.Fatalf("pending card misses %s: %s", want, card)
		}
	}
	n.Event = "executed"
	if raw, _ := json.Marshal(BuildInteractiveEnforcementCard(n, false)); strings.Contains(string(raw), "kyuu_enforce_approve") {
		t.Fatalf("executed notice must carry no buttons: %s", raw)
	}
	n.Event, n.ActionID = "pending", "enf_bad"
	if raw, _ := json.Marshal(BuildInteractiveEnforcementCard(n, false)); strings.Contains(string(raw), "kyuu_enforce_approve") {
		t.Fatalf("invalid action ID must carry no buttons: %s", raw)
	}
}
