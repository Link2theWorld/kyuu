package notifiers

import (
	"strings"
	"testing"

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
