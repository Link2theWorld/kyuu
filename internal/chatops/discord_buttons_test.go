package chatops_test

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/chatops/discordtest"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/security"
)

type secrets map[string]string

func (s secrets) Get(name string) (string, error) { return s[name], nil }

// The bot comes back after a lost connection and does what was pressed meanwhile. Nothing happens twice, or behind the back
// of the person who pressed.
func TestDiscordBotComesBack(t *testing.T) {
	srv := discordtest.New(t, "bot-token")
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var made, allowed atomic.Int32
	hold := make(chan struct{})
	bot := &chatops.DiscordBot{
		APIBaseURL: srv.API(), BotTokenVaultRef: "bot", Vault: secrets{"bot": "bot-token"},
		Authorizer: chatops.NewAuthorizer([]string{"discord:100001"}, ledger),
		Callbacks: chatops.ActionCallbacks{
			CreateIssue: func(context.Context, chatops.IssueActionRequest) (chatops.IssueActionResult, error) {
				<-hold
				if made.Add(1) == 1 {
					return chatops.IssueActionResult{}, errors.New("GitHub is away")
				}
				return chatops.IssueActionResult{Identifier: "#7", URL: "https://git.example.test/a_b/issues/7"}, nil
			},
			AllowlistFinding: func(context.Context, chatops.AllowlistActionRequest) (chatops.AllowlistActionResult, error) {
				allowed.Add(1)
				return chatops.AllowlistActionResult{}, nil
			},
		},
	}
	ch, err := notifiers.BuildChannelNotifier(core.NotifierChannelConfig{Type: "discord", Endpoint: srv.API(), SecretVaultRef: "bot",
		Options: map[string]string{"channel_id": "600000000000000001", "buttons": "github,allowlist"}}, false, secrets{"bot": "bot-token"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.Notify(context.Background(), core.NotificationEvent{Kind: core.NotifyLiveFinding, Finding: &core.Finding{
		RuleID: "network.public_db", Title: "Database open to the internet", Severity: core.RiskHigh, Fingerprint: "0123456789abcdef", Asset: core.Asset{ID: "web-1"},
	}}); err != nil {
		t.Fatal(err)
	}
	const issue, allow, me = "Create GitHub issue", "Allowlist", "100001"
	msg := srv.Messages()[0]
	if got := strings.Join(msg.Buttons(), ", "); got != issue+", "+allow {
		t.Fatalf("buttons %s", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- bot.RunGateway(ctx) }()
	srv.WaitForBot()
	reply := func(c <-chan discordtest.Reply) discordtest.Reply {
		t.Helper()
		select {
		case r := <-c:
			return r
		case <-time.After(10 * time.Second):
			t.Fatal("no answer to a click")
			panic("")
		}
	}
	has := func(text string, buttons int) discordtest.Message {
		t.Helper()
		return srv.Wait(text, func(m discordtest.Message) bool {
			return strings.Contains(m.Text(), text) && len(m.Buttons()) == buttons
		})
	}

	// Two clicks at once: the slow one does not undo the other, and pressing it again does nothing.
	first, again := srv.Click(msg, issue, me), srv.Click(msg, issue, me)
	a, b := reply(first), reply(again)
	if a.Type+b.Type != chatops.DiscordResponseUpdateMessage+chatops.DiscordResponseChannelMessageWithData {
		t.Fatalf("answers %+v and %+v", a, b)
	}
	now := has("Working on it · by <@100001>", 1)
	reply(srv.Click(now, allow, me))
	has("Allowlisted", 0)
	if late := reply(srv.Click(now, allow, me)); late.Data.Content != "Already handled" {
		t.Fatalf("a click that came too late: %+v", late)
	}
	close(hold)
	msg = has("Issue creation failed", 1) // and its button is back
	if !strings.Contains(msg.Text(), "Allowlisted") || made.Load() != 1 || allowed.Load() != 1 {
		t.Fatalf("%d issues, %d allowed:\n%s", made.Load(), allowed.Load(), msg.Text())
	}

	// Discord did not take the first answer, so whoever pressed saw an error.
	srv.RefuseAnswers(http.StatusNotFound)
	srv.Click(msg, issue, me)
	time.Sleep(200 * time.Millisecond)
	srv.RefuseAnswers(0)
	if made.Load() != 1 {
		t.Fatal("a click that failed did something")
	}

	srv.Disconnect(0)
	reply(srv.Click(msg, issue, me))
	has("https://git.example.test/a_b/issues/7", 0)
	if identified, resumed := srv.Sessions(); identified != 1 || resumed != 1 || made.Load() != 2 {
		t.Fatalf("%d sessions, %d resumed, %d issues", identified, resumed, made.Load())
	}

	srv.Disconnect(4004)
	select {
	case err := <-ended:
		if !errors.Is(err, chatops.ErrDiscordRefused) {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the bot goes on with a token that Discord refuses")
	}
	bot.Close()
}
