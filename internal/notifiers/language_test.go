package notifiers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func init() { time.Local = time.UTC } // the messages have the time of the computer

// eventsOfAllKinds returns one event for every message that KYUU sends.
func eventsOfAllKinds() map[string]core.NotificationEvent {
	at := time.Date(2026, 12, 9, 9, 30, 0, 0, time.UTC)
	owner := &core.Owner{Address: "203.0.113.7", How: core.OwnerByKey, Account: "deploy", Server: "web-02", LastSeen: at}
	events := map[string]core.NotificationEvent{}

	intrusion := sampleIntrusionAlert()
	intrusion.Title, intrusion.AIIntelBrief = "Decoy used · host-02", ""
	intrusion.IntelBrief = "Time: 2026-12-08T13:30:00Z · Host: host-02\nDecoy: trap.fake_env · /srv/.env · hxxps[://]canary[.]example[.]com\n" +
		"Used by: 198.51.100.77 · 198.51.100.0/24 · ASN: AS64500 · Country: US\nNetworks using token: 1\nCredential: KEY · User-Agent: curl · Request: GET"
	events["intrusion"] = core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: intrusion}

	audit := sampleAuditReport()
	audit.ActiveIntrusions = []core.IntrusionAlert{*intrusion}
	events["audit"] = core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: audit}
	partial := incompleteReport(7, 2)
	partial.FailedSources[0].Kind, partial.FailedSources[0].ID = core.SourceKindCloud, "aws-1"
	events["partial audit"] = core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: partial}
	events["clean audit"] = core.NotificationEvent{Kind: core.NotifyAuditSummary, Report: incompleteReport(0, 0)}

	recon := sampleReconDigest()
	recon.ValueUses = []core.ValueUseStat{{Route: "/.env", ValueKind: "openai", Depth: 1, UseNetwork: "198.51.100.0/24", SameNetwork: true, ReadAt: at, UsedAt: at.Add(time.Hour), UseNetworks: 2}}
	events["recon"] = core.NotificationEvent{Kind: core.NotifyReconDigest, Recon: recon}

	evidence := map[string]any{"client": "203.0.113.7", "request": "POST /key/generate", "site": "gateway.example.test"}
	events["live"] = core.NotificationEvent{Kind: core.NotifyLiveFinding, Finding: &core.Finding{
		Fingerprint: "9a8b7c6d5e4f", RuleID: core.RuleLiveGatewayChange, Severity: core.RiskHigh, Title: "raw", Asset: core.Asset{Host: "web-01"},
		Evidence: evidence, Remediation: remediation.ForNotice(core.RuleLiveGatewayChange, evidence),
	}}

	releaseURL := "https://github.com/Link2theWorld/kyuu/releases/tag/v0.13.0"
	events["upkeep release"] = core.NotificationEvent{Kind: core.NotifyUpkeep, Upkeep: &core.UpkeepNotice{Release: "0.13.0", URL: releaseURL}}
	events["upkeep security"] = core.NotificationEvent{Kind: core.NotifyUpkeep, Upkeep: &core.UpkeepNotice{Release: "0.13.0", Security: true, URL: releaseURL}}
	for _, why := range []string{"crashed", "slept", "stopped"} {
		events["upkeep "+why] = core.NotificationEvent{Kind: core.NotifyUpkeep, Upkeep: &core.UpkeepNotice{
			From: at.Add(-2 * time.Hour), To: at, Why: why,
		}}
	}

	notice := func(name string, n core.EnforcementNotice) {
		n.Severity, n.ExpiresAt = core.RiskHigh, &at
		if n.ActionID == "" && n.Attack == "" {
			n.ActionID = "enf_0123456789ab"
		}
		if n.TargetID == "" {
			n.TargetID = "web-01"
		}
		events[name] = core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: &n}
	}
	for kind, subject := range map[string]string{
		"block_source": "203.0.113.7", "restrict_service_port": "redis:6379", "rate_limit_port": "tcp/22(30/s)", "block_oob_egress": "webhook.site",
		"waf_rule": "203.0.113.7", "disable_chat_ui_item": "tool:x", "block_gateway_key": "token_ab", "a_new_kind": "x",
	} {
		for _, event := range []string{core.NoticePending, core.NoticeExecuted} {
			notice(kind+" "+event, core.EnforcementNotice{Event: event, Kind: kind, Subject: subject, Summary: "A summary in English", Reason: "no_auth"})
		}
		notice(kind+" undone", core.EnforcementNotice{Event: core.NoticeUndone, Kind: kind, Subject: subject, Ended: core.EndedWorse, Reason: "https://shop.example.com/ answered 200 before and nothing afterwards"})
	}
	for _, engine := range []string{"cloudflare", "nginx", "caddy"} {
		notice("page "+engine, core.EnforcementNotice{Event: core.NoticePending, Kind: "waf_rule", Subject: "POST /register", Reason: string(core.AskAllVisitors),
			Page: &core.PageRule{Page: "POST /register", Engine: engine, Minutes: 60, Limit: 6, OneIn: 128, Usual: 3, Seen: 600}})
	}
	many := []string{"203.0.113.7", "203.0.113.8"}
	notice("attack", core.EnforcementNotice{Event: core.NoticePending, Kind: "block_source", Attack: "atk_0123456789ab", Count: 12, Subjects: many, Deed: core.DeedFlood})
	notice("answered attack", core.EnforcementNotice{Event: core.NoticeExecuted, Kind: "block_source", Attack: "atk_0123456789ab", Count: 12, Subjects: many, Deed: core.DeedGotIn})
	notice("owner", core.EnforcementNotice{Event: core.NoticePending, Kind: "block_source", Subject: "203.0.113.7", Deed: core.DeedPasswords, Reason: string(core.AskOwnerAddress), Owner: owner})
	notice("owner blocked", core.EnforcementNotice{Event: core.NoticeExecuted, Kind: "block_source", Subject: "203.0.113.7", Deed: core.DeedPasswords, Owner: owner})
	notice("owner undone", core.EnforcementNotice{Event: core.NoticeUndone, Kind: "block_source", Subject: "203.0.113.7", Ended: core.EndedOwner, Reason: owner.Whose()})
	return events
}

var (
	commandText  = regexp.MustCompile(`kyuu (show|enforce)( (list|approve|deny|rollback))?( --\w+)?`)
	englishWords = regexp.MustCompile(`\b[A-Za-z]{2,}(,? [A-Za-z]{2,})+\b`)
)

// Nobody approves a rule about a page without reading what it does to visitors.
func TestPageRuleTellsItsCostInEveryLanguage(t *testing.T) {
	events := eventsOfAllKinds()
	for _, language := range []string{"en", "zh-CN", "ko", "ja"} {
		for engine, passes := range map[string]string{"cloudflare": "Cloudflare", "nginx": "6", "caddy": "128"} {
			ev := events["page "+engine]
			ev.Language = language
			text := FormatNotification(ev, false, TelegramLabel).PlainText
			for _, want := range []string{passes, "600", "60"} {
				if !regexp.MustCompile(`(^|\D)` + want + `(\D|$)`).MatchString(text) {
					t.Errorf("%s in %s lacks %s:\n%s", engine, language, want, text)
				}
			}
		}
	}
}

// Whoever chose a language reads no English sentence: only names, commands and what the server says.
func TestNoEnglishInOtherLanguages(t *testing.T) {
	for _, language := range []string{"zh-CN", "ko", "ja"} {
		for name, ev := range eventsOfAllKinds() {
			for _, minimal := range []bool{false, true} {
				ev.Language = language
				r := FormatNotification(ev, minimal, TelegramLabel)
				text := []string{r.EmailSubject, r.PlainText, r.Footer, r.ActionsLabel, r.ActionsLine, strings.Join(r.SummaryLines, "\n")}
				for _, f := range r.Fields {
					text = append(text, f.Name, f.Value)
				}
				for _, item := range r.Findings {
					text = append(text, item.Label, item.Title, item.Meta, item.Do, item.History)
				}
				all := commandText.ReplaceAllString(strings.Join(text, "\n"), "")
				all = strings.NewReplacer("GET hxxps", "", "POST /key", "", "AI", "", "KYUU", "").Replace(all)
				if m := englishWords.FindString(all); m != "" || strings.Contains(all, "<nil>") {
					t.Errorf("%s, %s, minimal %v: %q in\n%s", language, name, minimal, m, r.PlainText)
				}
				assertRestrainedCopy(t, all)
			}
		}
	}
}

// Long messages fit the limits of each channel, in characters or in bytes, and still say how to answer.
func TestLongMessagesFitEveryChannel(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	vault := newTestVault(t, map[string]string{"key": "test-secret", "hook": srv.URL + "/hook"})

	events := eventsOfAllKinds()
	long := *events["owner"].Enforcement
	long.Subject, long.Owner.Account = strings.Repeat("漢🟥", 200), strings.Repeat("字_*<", 200)
	events["owner"] = core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: &long}
	recon := *events["recon"].Recon
	for range 200 {
		recon.ByASN = append(recon.ByASN, core.ReconASNStat{ASN: "AS64500", Hits: 3, TopPath: "/" + strings.Repeat("路_", 40)})
	}
	events["recon"] = core.NotificationEvent{Kind: core.NotifyReconDigest, Recon: &recon}

	for _, language := range core.MessageLanguages {
		notify := func(ch core.NotifierChannelConfig, ev core.NotificationEvent, name string) {
			t.Helper()
			ch.Enabled = true
			disp, err := NewDispatcher(core.NotifiersConfig{Language: language, Channels: []core.NotifierChannelConfig{ch}}, vault, srv.Client())
			if err == nil {
				err = disp.Dispatch(context.Background(), ev)
			}
			if err != nil || !utf8.Valid(body) {
				t.Fatalf("%s, %s, %s: %v", language, ch.Type, name, err)
			}
		}
		for name, ev := range events {
			waits := ev.Enforcement != nil && ev.Enforcement.Event == core.NoticePending
			answers := func(channel, text string) {
				t.Helper()
				if waits && (!strings.Contains(text, "kyuu enforce approve") || !strings.Contains(text, "kyuu enforce deny")) {
					t.Errorf("%s, %s, %s: nothing says how to answer:\n%s", language, channel, name, text)
				}
			}

			notify(core.NotifierChannelConfig{Type: "telegram", Endpoint: srv.URL, SecretVaultRef: "key", Options: map[string]string{"chat_id": "1"}}, ev, name)
			var telegram struct{ Text string }
			if err := json.Unmarshal(body, &telegram); err != nil || telegram.Text == "" || utf16Len(telegram.Text) > maxTelegramText {
				t.Errorf("%s, telegram, %s: %v, %d units", language, name, err, utf16Len(telegram.Text))
			}
			answers("telegram", telegram.Text)

			notify(core.NotifierChannelConfig{Type: "ntfy", Endpoint: srv.URL, Options: map[string]string{"topic": "ops"}}, ev, name)
			if len(body) == 0 || len(body) > maxNtfyBody {
				t.Errorf("%s, ntfy, %s: %d bytes", language, name, len(body))
			}
			answers("ntfy", string(body))

			notify(core.NotifierChannelConfig{Type: "discord", SecretVaultRef: "hook"}, ev, name)
			var discord struct{ Embeds []DiscordEmbed }
			if err := json.Unmarshal(body, &discord); err != nil || len(discord.Embeds) != 1 {
				t.Fatalf("%s, discord, %s: %v", language, name, err)
			}
			e := discord.Embeds[0]
			if e.size() > maxDiscordMessage || utf16Len(e.Title) > maxDiscordTitle || utf16Len(e.Description) > maxDiscordAbout || len(e.Fields) > maxDiscordFields {
				t.Errorf("%s, discord, %s: %d in all, %d fields", language, name, e.size(), len(e.Fields))
			}
			for _, f := range e.Fields {
				if f.Name == "" || f.Value == "" || utf16Len(f.Name) > maxDiscordName || utf16Len(f.Value) > maxDiscordValue {
					t.Errorf("%s, discord, %s: field %q: %q", language, name, f.Name, f.Value)
				}
			}
			answers("discord", string(body))

			notify(core.NotifierChannelConfig{Type: "discord", Endpoint: srv.URL, SecretVaultRef: "key", Options: map[string]string{
				"channel_id": "1", "buttons": strings.Join(discordButtonKinds, ","),
			}}, ev, name)
			var bot struct {
				Embeds     []DiscordEmbed
				Components []DiscordRow
			}
			if err := json.Unmarshal(body, &bot); err != nil || len(bot.Embeds) != 1 {
				t.Fatalf("%s, discord bot, %s: %v", language, name, err)
			}
			if e := bot.Embeds[0]; e.size()+DiscordResultRoom > maxDiscordMessage || len(e.Fields) >= maxDiscordFields {
				t.Errorf("%s, discord bot, %s: %d in all and %d fields leave no room for a result", language, name, e.size(), len(e.Fields))
			}
			buttons := map[string]bool{}
			for _, row := range bot.Components {
				for _, b := range row.Components {
					if b.Label == "" || utf16Len(b.Label) > 80 || len(b.CustomID) > maxDiscordCustomID || buttons[b.CustomID] {
						t.Errorf("%s, discord bot, %s: %+v", language, name, b)
					}
					buttons[b.CustomID] = true
				}
			}
			if len(bot.Components) > maxDiscordRows || waits && len(buttons) != 2 {
				t.Errorf("%s, discord bot, %s: %d rows, %d buttons", language, name, len(bot.Components), len(buttons))
			}
			answers("discord bot", string(body))

			notify(core.NotifierChannelConfig{Type: "slack", SecretVaultRef: "hook"}, ev, name)
			type block struct {
				Type string
				Text struct{ Text string }
			}
			var slack struct {
				Text        string
				Blocks      []block
				Attachments []struct{ Blocks []block }
			}
			if err := json.Unmarshal(body, &slack); err != nil {
				t.Fatal(err)
			}
			for _, a := range slack.Attachments {
				slack.Blocks = append(slack.Blocks, a.Blocks...)
			}
			if len(slack.Blocks) == 0 || len(slack.Blocks) > maxSlackBlocks || utf16Len(slack.Text) > maxSlackText {
				t.Errorf("%s, slack, %s: %d blocks", language, name, len(slack.Blocks))
			}
			for _, b := range slack.Blocks {
				if most := map[string]int{"header": maxSlackHeader, "section": maxSlackSection, "context": 0}[b.Type]; utf16Len(b.Text.Text) > most {
					t.Errorf("%s, slack, %s: %s of %d", language, name, b.Type, utf16Len(b.Text.Text))
				}
			}
			answers("slack", string(body))

			var raw string
			email := NewEmailNotifier(core.NotifierChannelConfig{Endpoint: "smtp.example.test:587", Options: map[string]string{"from": "kyuu@example.test", "to": "ops@example.test"}}, false, nil, nil)
			email.SendMail = func(_ string, _ smtp.Auth, _ string, _ []string, msg []byte) error {
				raw = string(msg)
				return nil
			}
			ev.Language = language
			if err := email.Notify(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
			want := FormatNotification(ev, false, PlainRiskLabel)
			subject, text := readMail(t, raw)
			if subject != want.EmailSubject || strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")) != strings.TrimSpace(want.PlainText) {
				t.Errorf("%s, email, %s: %q\n%s", language, name, subject, text)
			}
			for _, line := range strings.Split(raw, "\r\n") {
				if len(line) > 998 || strings.ContainsFunc(line, func(r rune) bool { return r > 126 }) {
					t.Errorf("%s, email, %s: line %q", language, name, line)
				}
			}
		}
	}
}
