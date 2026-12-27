package app

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/chatops/discordtest"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
)

type mapSecrets map[string]string

func (s mapSecrets) Get(name string) (string, error) { return s[name], nil }

// Only an approver decides under a message in Discord, and only once. The message then says what came of it.
func TestDiscordApproval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	secrets := mapSecrets{"discord_bot_token": "bot-token"}
	srv := discordtest.New(t, "bot-token")
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	disp, err := notifiers.NewDispatcher(core.NotifiersConfig{Language: "zh-CN", Channels: []core.NotifierChannelConfig{{
		Type: "discord", Enabled: true, Endpoint: srv.API(), SecretVaultRef: "discord_bot_token", Options: map[string]string{"channel_id": "600000000000000001", "buttons": "true"},
	}}}, secrets, nil)
	if err != nil {
		t.Fatal(err)
	}
	board := newBlockBoard(clock, disp.Notifiers, false, func(err error) { t.Error(err) })
	host := &recordingHostChannel{available: map[string]bool{"web-1": true}}
	rt, console, _ := newConsoleWith(t, []string{"web-1"}, core.EnforcementConfig{Mode: core.EnforcementModeApproveOnly},
		GlobalOptions{Now: clock}, enforcementOptions{Host: host, Notify: board.add})
	board.list, board.answer = rt.enforcer.List, rt.enforcer.Answer
	ledger := console.cfg.Ledger
	bot := &chatops.DiscordBot{
		APIBaseURL: srv.API(), BotTokenVaultRef: "discord_bot_token", PublicKeyHex: hex.EncodeToString(public), Vault: secrets,
		Authorizer: chatops.NewAuthorizer([]string{"discord:100001", "100002"}, ledger), Language: "zh-CN",
	}
	attachEnforcementCallbacks(&chatopsRuntime{discord: bot}, GlobalOptions{}, console.cfg.Config, nil, ledger, rt)
	go func() { _ = bot.RunGateway(ctx) }()
	defer bot.Close()
	srv.WaitForBot()

	last := 0
	ask := func(deed core.Deed) string {
		t.Helper()
		last++
		src := fmt.Sprintf("198.51.100.%d", last)
		out, err := rt.enforcer.ProcessDirect(ctx, containment.Candidate{
			Key: "block_source:web-1:" + src, Kind: containment.ActionBlockSource, TargetID: "web-1", Severity: core.RiskHigh, Source: "auto_defense",
			Summary: "Seen in the log", Confirmed: true, Deed: deed, Block: &containment.SourceBlockSpec{TargetID: "web-1", Source: src},
		}, time.Hour, "kyuu:auto-defense", "", false)
		if err != nil || out.Record.Status != core.EnforcementPending {
			t.Fatalf("%s: %+v, %v", src, out, err)
		}
		return out.Record.ID
	}
	message := func() discordtest.Message {
		t.Helper()
		board.round(ctx, false)
		all := srv.Messages()
		if msg := all[len(all)-1]; slices.Equal(msg.Buttons(), []string{"批准", "拒绝"}) {
			return msg
		}
		t.Fatalf("no buttons: %+v", all[len(all)-1])
		panic("")
	}
	says := func(old discordtest.Message, buttons int, want ...string) {
		t.Helper()
		srv.Wait(strings.Join(want, ", "), func(m discordtest.Message) bool {
			text := m.Text()
			return m.ID == old.ID && len(m.Buttons()) == buttons && !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(text, w) })
		})
	}
	rules := func(want int) {
		t.Helper()
		if got := len(host.rules["web-1"]); got != want {
			t.Fatalf("%d rules on the server, want %d", got, want)
		}
	}
	logged := func(action, actor string) {
		t.Helper()
		entries, err := ledger.List()
		if err != nil || !slices.ContainsFunc(entries, func(e security.LedgerEntry) bool { return e.Action == action && e.Actor == actor }) {
			t.Fatalf("the ledger lacks %s by %s (%v)", action, actor, err)
		}
	}

	for range 3 {
		ask(core.DeedPasswords)
	}
	attack := message()
	stranger := <-srv.Click(attack, "批准", "100009")
	if stranger.Type != chatops.DiscordResponseChannelMessageWithData || stranger.Data.Flags != chatops.DiscordFlagEphemeral || !strings.Contains(stranger.Data.Content, "名单") {
		t.Fatalf("a stranger is told %+v", stranger)
	}
	rules(0)
	says(attack, 2)
	logged("chatops.mutation.rejected", "discord:100009")

	<-srv.Click(attack, "批准", "100001")
	says(attack, 0, "已批准", "封锁了 3 个", "<@100001>")
	rules(3)
	logged(containment.LedgerAttackApproved, "discord:100001")

	// The other approver still sees the buttons, and changes nothing with them. The first click ends a moment after its result
	// is shown, and until then this one is told that somebody is at it.
	for (<-srv.Click(attack, "拒绝", "100002")).Data.Content == "已经在处理了" {
		time.Sleep(10 * time.Millisecond)
	}
	says(attack, 0, "已经处理过了", "已批准")
	rules(3)
	if a, err := rt.enforcer.Answer(ctx, core.AttackID("web-1", core.DeedPasswords)); err != nil || a == nil || !a.Block || a.Actor != "discord:100001" {
		t.Fatalf("the answer became %+v, %v", a, err)
	}

	// The same over the interactions endpoint, for one action.
	endpoint := httptest.NewServer(bot)
	defer endpoint.Close()
	srv.PostTo(endpoint.URL, private)
	id := ask("")
	one := message()
	<-srv.Click(one, "拒绝", "100002")
	says(one, 0, "已拒绝", "<@100002>")
	if rec, err := console.cfg.Store.GetEnforcementRecord(ctx, id); err != nil || rec.Status != core.EnforcementRejected {
		t.Fatalf("%+v, %v", rec, err)
	}
	rules(3)

	// Too late.
	now = now.Add(11 * time.Minute)
	ask("")
	late := message()
	now = now.Add(30 * 24 * time.Hour)
	<-srv.Click(late, "批准", "100001")
	says(late, 0, "等批准的时间已过")
	if got := len(host.rules["web-1"]); got > 3 {
		t.Fatal("an old request was carried out")
	}
}
