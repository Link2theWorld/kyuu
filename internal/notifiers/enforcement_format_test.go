package notifiers

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestUndoneActionIsNoRequestForApproval(t *testing.T) {
	n := &core.EnforcementNotice{
		ActionID: "enf_0123456789ab", Event: EnforcementEventUndone, Kind: "block_source", TargetID: "web-1", Subject: "203.0.113.7",
		Reason: "https://shop.example.com/ answered 200 before and nothing afterwards",
	}
	for _, minimal := range []bool{true, false} {
		got := FormatNotification(core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: n}, minimal, PlainRiskLabel)
		if !strings.HasPrefix(got.Title, "KYUU action undone") || strings.Contains(got.PlainText, "approv") || !strings.Contains(got.PlainText, "kyuu enforce list") {
			t.Errorf("minimal=%t: %+v", minimal, got)
		}
		if minimal == strings.Contains(got.PlainText, "answered 200 before") {
			t.Errorf("minimal=%t: %s", minimal, got.PlainText)
		}
	}
}

func TestRequestSaysWhoseAddressItIs(t *testing.T) {
	n := &core.EnforcementNotice{
		ActionID: "enf_0123456789ab", Event: EnforcementEventPending, Kind: "block_source", TargetID: "web-1", Subject: "203.0.113.7", Reason: "owner_address",
		Owner: &core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "deploy", Server: "web-2", LastSeen: time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)},
	}
	const says = "SSH login with a key on web-2 as deploy, last 2026-12-08 09:30 UTC"
	for _, minimal := range []bool{true, false} {
		got := FormatNotification(core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: n}, minimal, PlainRiskLabel)
		if minimal == strings.Contains(got.PlainText, says) || minimal && strings.Contains(got.PlainText, "deploy") {
			t.Errorf("minimal=%t: %s", minimal, got.PlainText)
		}
	}
}
