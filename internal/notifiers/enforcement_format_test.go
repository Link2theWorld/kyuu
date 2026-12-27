package notifiers

import (
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

func TestEnforcementNotices(t *testing.T) {
	until := time.Date(2026, 12, 9, 9, 30, 0, 0, time.UTC)
	owner := &core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "deploy", Server: "web-02", LastSeen: until.Add(-24 * time.Hour)}
	notice := func(event string, change func(*core.EnforcementNotice)) core.EnforcementNotice {
		n := core.EnforcementNotice{
			ActionID: "enf_0123456789ab", Event: event, Kind: "block_source", TargetID: "web-01", Subject: "203.0.113.7",
			Severity: core.RiskHigh, Deed: core.DeedPasswords, ExpiresAt: &until,
		}
		change(&n)
		return n
	}
	for name, c := range map[string]struct {
		n    core.EnforcementNotice
		want string
	}{
		"one address": {notice(core.NoticePending, func(n *core.EnforcementNotice) { n.Attack = "atk_0123456789ab" }),
			`HIGH  Block 203.0.113.7 on web-01?
It tried many passwords.
Waits until: 2026-12-09 09:30 UTC
Approve: kyuu enforce approve enf_0123456789ab
Deny: kyuu enforce deny enf_0123456789ab
Approve for all that do the same: kyuu enforce approve atk_0123456789ab`},
		"many addresses": {notice(core.NoticePending, func(n *core.EnforcementNotice) {
			n.ActionID, n.Attack, n.Count, n.Subjects = "", "atk_0123456789ab", 12, []string{"203.0.113.7", "203.0.113.8"}
		}), `HIGH  Block 12 addresses on web-01?
They tried many passwords.
The answer also holds for new addresses that do the same.
Addresses: 203.0.113.7, 203.0.113.8 and 10 more
Waits until: 2026-12-09 09:30 UTC
Approve: kyuu enforce approve atk_0123456789ab
Deny: kyuu enforce deny atk_0123456789ab`},
		"the owner": {notice(core.NoticePending, func(n *core.EnforcementNotice) { n.Reason, n.Owner = string(core.AskOwnerAddress), owner }),
			`HIGH  Block 203.0.113.7 on web-01?
It tried many passwords.
Why KYUU asks: your own address: SSH login with a key on web-02 as deploy, last 2026-12-08 09:30 UTC
Waits until: 2026-12-09 09:30 UTC
Approve: kyuu enforce approve enf_0123456789ab
Deny: kyuu enforce deny enf_0123456789ab`},
		"blocked too late": {notice(core.NoticeExecuted, func(n *core.EnforcementNotice) { n.Deed, n.Severity = core.DeedGotIn, core.RiskCritical }),
			`CRITICAL  Blocked 203.0.113.7 on web-01
It attacked, then signed in.
A block does not end the session. Sign the account out everywhere, change its password and keys, and look at what it did since.
Until: 2026-12-09 09:30 UTC
Undo: kyuu enforce rollback enf_0123456789ab`},
		"an answered attack": {notice(core.NoticeExecuted, func(n *core.EnforcementNotice) {
			n.ActionID, n.Attack, n.Count, n.Subjects = "", "atk_0123456789ab", 2, []string{"203.0.113.7", "203.0.113.8"}
		}), `HIGH  Blocked 2 addresses on web-01
They tried many passwords.
Addresses: 203.0.113.7, 203.0.113.8
New ones that do the same are blocked until: 2026-12-09 09:30 UTC
List: kyuu enforce list --active
Stop that: kyuu enforce deny atk_0123456789ab`},
		"undone": {notice(core.NoticeUndone, func(n *core.EnforcementNotice) { n.Reason = "https://shop.example.com/ answered 200 before and nothing afterwards" }),
			`HIGH  Unblocked 203.0.113.7 on web-01
Why: hxxps[://]shop[.]example[.]com/ answered 200 before and nothing afterwards
List: kyuu enforce list`},
	} {
		got := FormatNotification(core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: &c.n}, false, PlainRiskLabel)
		if got.PlainText != c.want {
			t.Errorf("%s:\n%s\n\nwant:\n%s", name, got.PlainText, c.want)
		}
		got = FormatNotification(core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: &c.n}, true, PlainRiskLabel)
		for _, secret := range []string{"203.0.113", "web-0", "deploy", "shop"} {
			if strings.Contains(got.Title+got.PlainText+got.ActionsLine+strings.Join(got.SummaryLines, ""), secret) {
				t.Errorf("%s: the minimal text says %q: %+v", name, secret, got)
			}
		}
		if waits := strings.HasPrefix(got.Title, "KYUU approval needed"); waits != (c.n.Event == core.NoticePending) {
			t.Errorf("%s: %s", name, got.Title)
		}
		if buttons := len(enforcementButtons(wording.English, &c.n)) > 0; buttons != (c.n.Event == core.NoticePending) {
			t.Errorf("%s: buttons %t", name, buttons)
		}
	}
}
