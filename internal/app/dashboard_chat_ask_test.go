package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

func seedAskChat(c *dashboardChat, id string) *dashboard.Chat {
	ch := &dashboard.Chat{
		ChatSummary: dashboard.ChatSummary{ID: id, Title: "ask", Running: true},
		Agents:      map[string]dashboard.ChatAgent{},
	}
	c.mu.Lock()
	c.state.Chats = append([]*dashboard.Chat{ch}, c.state.Chats...)
	c.mu.Unlock()
	return ch
}

func waitingAsk(ch *dashboard.Chat) *dashboard.ChatAsk {
	for _, m := range ch.Messages {
		if m.Kind == dashboard.ChatKindAsk && m.Ask != nil && m.Ask.State == dashboard.ChatAskWaiting {
			return m.Ask
		}
	}
	return nil
}

func awaitWaitingAsk(t *testing.T, c *dashboardChat, chatID string) dashboard.ChatAsk {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ch, err := c.Chat(chatID)
		if err == nil {
			if a := waitingAsk(&ch); a != nil {
				return *a
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no question started waiting")
	return dashboard.ChatAsk{}
}

func permitEntries(t *testing.T, l *security.Ledger) []security.LedgerEntry {
	t.Helper()
	all, err := l.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []security.LedgerEntry
	for _, e := range all {
		if e.Action == "agent.permit" {
			out = append(out, e)
		}
	}
	return out
}

func TestChatPermitInThreeModes(t *testing.T) {
	ctx := context.Background()
	env := newChatTestEnv(t, core.EnforcementModeAuto, nil)
	c := env.chat
	ch := seedAskChat(c, "c-permit")
	run := &chatRun{c: c, id: ch.ID, actor: "tester"}

	// Auto allows changes at once and logs the automatic permission.
	ok, err := run.permit(ctx, core.ActChange, "cloudflare_block", chatTestHost)
	if err != nil || !ok {
		t.Fatalf("auto permit = %v, %v; want true", ok, err)
	}
	entries := permitEntries(t, env.cfg.Ledger)
	if len(entries) != 1 || entries[0].Details["answer"] != "allow" || entries[0].Details["mode"] != core.EnforcementModeAuto ||
		entries[0].Details["act"] != "change" || entries[0].Details["tool"] != "cloudflare_block" || entries[0].Details["server"] != chatTestHost || entries[0].Details["actor"] != "tester" {
		t.Fatalf("auto permit ledger = %+v", entries)
	}

	// Approve only asks and waits for the person.
	if err := c.SetBlockingMode(ctx, core.EnforcementModeApproveOnly, "tester"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		ok  bool
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		ok, err := run.permit(ctx, core.ActChange, "cloudflare_block", chatTestHost)
		resCh <- result{ok, err}
	}()
	ask := awaitWaitingAsk(t, c, ch.ID)
	if ask.Act != string(core.ActChange) || ask.Cost != "costChange" || ask.Tool != "cloudflare_block" || ask.Server != chatTestHost {
		t.Errorf("ask = %+v", ask)
	}
	gotChat, _ := c.Chat(ch.ID)
	if gotChat.Agents[chatRoleLead].State != dashboard.ChatAgentAsk || !gotChat.ChatSummary.Ask {
		t.Errorf("lead agent = %s, summary.Ask = %v, want ask and true", gotChat.Agents[chatRoleLead].State, gotChat.ChatSummary.Ask)
	}
	if err := c.AnswerAsk(ctx, ch.ID, ask.ID, true, "web:session"); err != nil {
		t.Fatal(err)
	}
	if res := <-resCh; res.err != nil || !res.ok {
		t.Fatalf("permit after yes = %+v, want true", res)
	}
	askState := func() string {
		gotChat, _ := c.Chat(ch.ID)
		for _, m := range gotChat.Messages {
			if m.Ask != nil && m.Ask.ID == ask.ID {
				return m.Ask.State
			}
		}
		return ""
	}
	if state := askState(); state != dashboard.ChatAskYes {
		t.Errorf("after yes ask state = %q", state)
	}
	gotChat, _ = c.Chat(ch.ID)
	if gotChat.ChatSummary.Ask || gotChat.Agents[chatRoleLead].State == dashboard.ChatAgentAsk {
		t.Errorf("after yes: summary=%+v agent=%+v", gotChat.ChatSummary, gotChat.Agents[chatRoleLead])
	}
	entries = permitEntries(t, env.cfg.Ledger)
	last := entries[len(entries)-1].Details
	if last["answer"] != "yes" || last["actor"] != "web:session" || last["mode"] != core.EnforcementModeApproveOnly {
		t.Errorf("yes permit ledger = %+v", last)
	}

	// A second question answered with no is refused and marked no.
	resCh = make(chan result, 1)
	go func() {
		ok, err := run.permit(ctx, core.ActChange, "sshd", chatTestHost)
		resCh <- result{ok, err}
	}()
	ask = awaitWaitingAsk(t, c, ch.ID)
	if err := c.AnswerAsk(ctx, ch.ID, ask.ID, false, "web:loopback"); err != nil {
		t.Fatal(err)
	}
	if res := <-resCh; res.err != nil || res.ok {
		t.Fatalf("permit after no = %+v, want false", res)
	}

	// Read only refuses at once and asks nothing.
	if err := c.SetBlockingMode(ctx, core.EnforcementModeObserve, "tester"); err != nil {
		t.Fatal(err)
	}
	gotChat, _ = c.Chat(ch.ID)
	before := len(gotChat.Messages)
	beforeAsks := len(permitEntries(t, env.cfg.Ledger))
	if ok, err := run.permit(ctx, core.ActChange, "cloudflare_block", chatTestHost); err != nil || ok {
		t.Errorf("observe permit = %v, %v; want false", ok, err)
	}
	gotChat, _ = c.Chat(ch.ID)
	if len(gotChat.Messages) != before || len(permitEntries(t, env.cfg.Ledger)) != beforeAsks {
		t.Errorf("observe posted a question or ledger entry: %d messages, %d ledger entries", len(gotChat.Messages), len(permitEntries(t, env.cfg.Ledger)))
	}
}

func TestChatPermitTimeoutSwitchToReadOnlyAndRestart(t *testing.T) {
	ctx := context.Background()
	env := newChatTestEnv(t, core.EnforcementModeApproveOnly, func(cfg *dashboardChatConfig) {
		cfg.AskTimeout = 60 * time.Millisecond
	})
	c := env.chat
	ch := seedAskChat(c, "c-timeout")
	run := &chatRun{c: c, id: ch.ID, actor: "tester"}

	start := time.Now()
	ok, err := run.permit(ctx, core.ActChange, "cloudflare_block", chatTestHost)
	if err != nil || ok {
		t.Fatalf("timeout permit = %v, %v; want false, nil", ok, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout took too long")
	}
	gotChat, _ := c.Chat(ch.ID)
	if a := gotChat.Messages[len(gotChat.Messages)-1].Ask; a == nil || a.State != dashboard.ChatAskOver {
		t.Fatalf("after timeout ask = %+v, want over", a)
	}
	askID := gotChat.Messages[len(gotChat.Messages)-1].Ask.ID
	if err := c.AnswerAsk(ctx, ch.ID, askID, true, "late"); !errors.Is(err, dashboard.ErrChatInvalid) {
		t.Errorf("AnswerAsk after timeout = %v, want ErrChatInvalid", err)
	}
	if err := c.AnswerAsk(ctx, ch.ID, "no-such-ask", true, "late"); !errors.Is(err, dashboard.ErrChatNotFound) {
		t.Errorf("AnswerAsk unknown ask = %v, want ErrChatNotFound", err)
	}
	if err := c.AnswerAsk(ctx, "no-such-chat", askID, true, "late"); !errors.Is(err, dashboard.ErrChatNotFound) {
		t.Errorf("AnswerAsk unknown chat = %v, want ErrChatNotFound", err)
	}

	// Switching to read only while the question waits overrides a yes.
	c.cfg.AskTimeout = 5 * time.Second
	resCh := make(chan bool, 1)
	go func() {
		ok, _ := run.permit(ctx, core.ActChange, "cloudflare_block", chatTestHost)
		resCh <- ok
	}()
	ask := awaitWaitingAsk(t, c, ch.ID)
	if err := c.SetBlockingMode(ctx, core.EnforcementModeObserve, "tester"); err != nil {
		t.Fatal(err)
	}
	if err := c.AnswerAsk(ctx, ch.ID, ask.ID, true, "web:session"); err != nil {
		t.Fatal(err)
	}
	if ok := <-resCh; ok {
		t.Error("permit returned true after switching to read only while waiting")
	}
	entries := permitEntries(t, env.cfg.Ledger)
	if last := entries[len(entries)-1].Details; last["answer"] != "no" {
		t.Errorf("ledger after mode switch = %+v, want no", last)
	}

	// One at a time: a second question waits for the first.
	c.cfg.AskTimeout = 5 * time.Second
	if err := c.SetBlockingMode(ctx, core.EnforcementModeApproveOnly, "tester"); err != nil {
		t.Fatal(err)
	}
	oneCh, twoCh := make(chan bool, 1), make(chan bool, 1)
	go func() { ok, _ := run.permit(ctx, core.ActChange, "a1", chatTestHost); oneCh <- ok }()
	first := awaitWaitingAsk(t, c, ch.ID)
	go func() { ok, _ := run.permit(ctx, core.ActChange, "a2", chatTestHost); twoCh <- ok }()
	time.Sleep(30 * time.Millisecond)
	if _, err := c.Chat(ch.ID); err != nil {
		t.Fatal(err)
	}
	gotChat, _ = c.Chat(ch.ID)
	waiting := 0
	for _, m := range gotChat.Messages {
		if m.Ask != nil && m.Ask.State == dashboard.ChatAskWaiting {
			waiting++
		}
	}
	if waiting != 1 {
		t.Errorf("waiting questions = %d, want 1", waiting)
	}
	if err := c.AnswerAsk(ctx, ch.ID, first.ID, false, "web:session"); err != nil {
		t.Fatal(err)
	}
	<-oneCh
	// The queued question now posts its own; let it time out.
	secondDeadline := time.Now().Add(2 * time.Second)
	var second *dashboard.ChatAsk
	for time.Now().Before(secondDeadline) {
		gotChat, _ = c.Chat(ch.ID)
		second = waitingAsk(&gotChat)
		if second != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if second == nil {
		t.Fatal("second question never asked")
	}
	if err := c.AnswerAsk(ctx, ch.ID, second.ID, false, "web:session"); err != nil {
		t.Fatal(err)
	}
	<-twoCh

	// On restart a waiting question becomes over.
	gotChat.Messages = append(gotChat.Messages, dashboard.ChatMessage{Kind: dashboard.ChatKindAsk, Ask: &dashboard.ChatAsk{ID: "persisted", Tool: "cloudflare_block", State: dashboard.ChatAskWaiting}})
	c.mu.Lock()
	c.findLocked(ch.ID).Messages = gotChat.Messages
	c.mu.Unlock()
	_ = c.save()
	fresh, err := newDashboardChat(c.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	reloaded, _ := fresh.Chat(ch.ID)
	var found *dashboard.ChatAsk
	for i := range reloaded.Messages {
		if reloaded.Messages[i].Ask != nil && reloaded.Messages[i].Ask.ID == "persisted" {
			found = reloaded.Messages[i].Ask
		}
	}
	if found == nil || found.State != dashboard.ChatAskOver {
		t.Errorf("reloaded waiting ask = %+v, want over", found)
	}
	if err := fresh.AnswerAsk(ctx, ch.ID, "persisted", true, "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
		t.Errorf("AnswerAsk after restart = %v, want ErrChatInvalid", err)
	}
}
