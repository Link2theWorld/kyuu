package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
)

const (
	chatTestHost     = "host-01"
	chatTestAttacker = "203.0.113.88"
	chatTestAccount  = "deploy_old"
)

type chatTestEnv struct {
	chat  *dashboardChat
	cfg   dashboardChatConfig
	st    *store.Store
	enf   *enforcementRuntime
	host  *stubDashHostChannel
	srv   *dashboard.Server
	alert core.Finding

	mu     sync.Mutex
	events []dashboard.StreamEvent
}

// newChatTestEnv stores one intrusion and one alert for host-01.
func newChatTestEnv(t *testing.T, mode string, change func(*dashboardChatConfig)) *chatTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	db := filepath.Join(dir, "kyuu.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ledger, err := security.OpenLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	cfg := &core.Config{
		Storage:     core.StorageConfig{DBPath: db, LedgerPath: filepath.Join(dir, "ledger.jsonl")},
		Enforcement: core.EnforcementConfig{Mode: mode},
		// An api target is one KYUU cannot read evidence from.
		Targets: []core.TargetConfig{{ID: chatTestHost, Type: "api", PublicIP: "203.0.113.10"}},
	}
	env := &chatTestEnv{st: st, host: &stubDashHostChannel{}}

	env.alert = core.Finding{
		RuleID:      "identity.dormant_admin",
		Module:      "identity",
		Title:       "Unused admin account " + chatTestAccount,
		Severity:    core.RiskCritical,
		Status:      core.StatusNew,
		Asset:       core.Asset{ID: chatTestHost + ":user:" + chatTestAccount, Host: chatTestHost, Type: "user", Name: chatTestAccount},
		Fingerprint: core.ComputeFingerprint("identity.dormant_admin", chatTestHost, chatTestAccount),
		FirstSeenAt: now, LastSeenAt: now,
		Remediation: core.RemediationPlan{Commands: []string{"sudo usermod -L " + chatTestAccount}},
	}
	env.alert.ID = env.alert.Fingerprint
	if _, err := st.UpsertPartialScanFindings(ctx, []core.Finding{env.alert}, now, func(core.Finding) bool { return true }); err != nil {
		t.Fatal(err)
	}
	trap := core.IssuedTrap{ID: "trap-1", TokenID: "tok-1", PluginID: "fake_env", Tier: core.TrapTierInternal, TargetID: chatTestHost, Host: chatTestHost, Location: "/srv/app/.env.bak", Active: true, CreatedAt: now}
	if err := st.SaveTrap(ctx, trap); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrapEvent(ctx, core.TrapTriggerEvent{ID: "ev-1", TrapID: "trap-1", TokenID: "tok-1", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, Host: chatTestHost, SourceIP: chatTestAttacker, TriggeredAt: now}); err != nil {
		t.Fatal(err)
	}

	g := GlobalOptions{Now: func() time.Time { return now }}
	if env.enf, err = newEnforcementRuntime(g, cfg, enforcementOptions{Ledger: ledger, NoNotify: true, ReadOnly: true, Host: env.host}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.enf.Close() })

	env.cfg = dashboardChatConfig{
		Global: g, Config: cfg, Store: st, Ledger: ledger, EnforceRT: env.enf,
		RunAuditFn: func(context.Context) error { return nil },
		Home:       func(ctx context.Context) (dashboard.HomeResponse, error) { return env.srv.Home(ctx) },
		Publish: func(ev dashboard.StreamEvent) {
			env.mu.Lock()
			env.events = append(env.events, ev)
			env.mu.Unlock()
		},
	}
	if change != nil {
		change(&env.cfg)
	}
	if env.chat, err = newDashboardChat(env.cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { env.chat.Close() })
	console := newDashboardConsoleController(dashboardConsoleConfig{Global: g, Config: cfg, Store: st, Ledger: ledger, EnforceRT: env.enf, Interactive: true})
	t.Cleanup(console.Close)
	if env.srv, err = dashboard.NewServer(dashboard.Config{Store: st, Ledger: ledger, AppConfig: cfg, Now: g.Now, EnableInteractive: true, Console: console, Chat: env.chat}); err != nil {
		t.Fatal(err)
	}
	return env
}

func (e *chatTestEnv) home(t *testing.T) dashboard.HomeResponse {
	t.Helper()
	home, err := e.srv.Home(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// ask sends one message and waits for the answer.
func (e *chatTestEnv) ask(t *testing.T, text, topic string) dashboard.Chat {
	t.Helper()
	ch, err := e.chat.Send(context.Background(), dashboard.ChatRequest{Text: text, Topic: topic, Lang: "zh-CN"}, "tester")
	if err != nil {
		t.Fatalf("Send(%q, %q): %v", text, topic, err)
	}
	return e.wait(t, ch.ID)
}

func (e *chatTestEnv) wait(t *testing.T, id string) dashboard.Chat {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		ch, err := e.chat.Chat(id)
		if err != nil {
			t.Fatal(err)
		}
		if !ch.Running {
			return ch
		}
		if time.Now().After(deadline) {
			t.Fatalf("chat %s is still running: %+v", id, ch)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// said lists the copy keys (or raw text) of every message, in order.
func said(ch dashboard.Chat) []string {
	var out []string
	for _, m := range ch.Messages[1:] {
		if m.Text != nil {
			out = append(out, firstNonEmpty(m.Text.Key, m.Text.Raw))
		}
	}
	return out
}

func wantSaid(t *testing.T, ch dashboard.Chat, keys ...string) {
	t.Helper()
	got := said(ch)
	for _, k := range keys {
		if !slices.Contains(got, k) {
			t.Errorf("chat %q says %v, want %q", ch.Title, got, k)
		}
	}
}

// wantSent checks which agents went, one entry for each time some were sent.
func wantSent(t *testing.T, ch dashboard.Chat, want ...string) {
	t.Helper()
	var got []string
	for _, m := range ch.Messages {
		if m.Kind == dashboard.ChatKindTeam {
			got = append(got, strings.Join(m.Roles, ","))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("chat %q sent %q, want %q", ch.Title, got, want)
	}
	for role := range ch.Agents {
		if role != chatRoleLead && !strings.Contains(strings.Join(want, ","), role) {
			t.Errorf("chat %q shows %s, who was not sent", ch.Title, role)
		}
	}
}

func TestDashboardChatSendsOnlyWhoIsNeeded(t *testing.T) {
	audits := 0
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.RunAuditFn = func(context.Context) error { audits++; return nil }
	})
	ch := e.ask(t, "有没有多余的账号？", "")
	wantSent(t, ch, "identity")
	wantSaid(t, ch, "uAcc", "lFound", "lTop")
	ch = e.ask(t, "有哪些端口对外开着？", "")
	wantSent(t, ch, "surface")
	wantSaid(t, ch, "uNet", "lCleanPart")
	wantSent(t, e.ask(t, "诱饵放好了吗", ""), "deception")
	if audits != 0 {
		t.Errorf("questions about the last result read the servers %d times", audits)
	}
	wantSent(t, e.ask(t, "重新扫描一下端口", ""), "surface")
	if audits != 1 {
		t.Errorf("a new scan was asked for, and the servers were read %d times", audits)
	}
}

func TestDashboardChatCheckRunsTheTeam(t *testing.T) {
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.RunAuditFn = func(ctx context.Context) error {
			failed := core.NewSourceFailure(core.SourceKindTarget, "host-02", "ssh", errors.New("connection refused"))
			return c.Store.ReplaceFailedSources(ctx, []core.SourceFailure{failed}, []string{chatTestHost})
		}
	})
	ch := e.ask(t, "检查所有服务器", dashboard.ChatTopicCheck)
	wantSaid(t, ch, "uNet", "uAcc", "uPlan", "uMissed", "lIntrFound")
	for _, role := range []string{"lead", "surface", "identity"} {
		if a := ch.Agents[role]; a.State != dashboard.ChatAgentDone || len(a.Tools) == 0 {
			t.Errorf("agent %s = %+v, want done with tools", role, a)
		}
	}
	wantSent(t, ch, "surface,identity", "response")
	if len(ch.Actions) != 0 {
		t.Errorf("a check must not propose actions, got %v", ch.Actions)
	}
	e.chat.flush()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) == 0 || e.events[len(e.events)-1].Kind != "chat" || e.events[len(e.events)-1].Data["chat_id"] != ch.ID {
		t.Errorf("no chat event was pushed: %+v", e.events)
	}
}

// The check reads the servers for real here: web-2 has a wrong directory.
func TestDashboardChatCheckNamesTheServersItMissed(t *testing.T) {
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "host_snapshot.json"), []byte(`{"os":{"id":"ubuntu"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	web1 := core.TargetConfig{ID: "web-1", Type: core.TargetTypeFixture, FixturePath: clean}
	web2 := core.TargetConfig{ID: "web-2", Type: core.TargetTypeFixture, FixturePath: filepath.Join(clean, "missing")}
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.RunAuditFn = nil
		c.Config.Targets = []core.TargetConfig{web1, web2}
	})
	if err := e.st.TransitionFindingStatus(context.Background(), e.alert.ID, core.StatusFixed, nil); err != nil {
		t.Fatal(err)
	}
	id := e.home(t).Intrusions[0].ID
	for step := range 4 {
		if err := e.chat.SetIntrusionStep(context.Background(), id, step, true, "tester"); err != nil {
			t.Fatal(err)
		}
	}
	ask := func() dashboard.Chat {
		t.Helper()
		return e.ask(t, "检查所有服务器", dashboard.ChatTopicCheck)
	}

	ch := ask()
	wantSaid(t, ch, "uAcc", "uMissed", "lRest")
	for _, m := range ch.Messages[1:] {
		switch {
		case m.Text == nil:
		case m.Text.Key == "lClean":
			t.Error("the chat says that nothing is wrong, and web-2 was not read")
		case m.Text.Key == "uMissed" && (m.Text.Vars["hosts"] != "web-2" || m.Link != "assets"):
			t.Errorf("missed servers: %v, link %q", m.Text.Vars, m.Link)
		case m.Text.Key == "uAcc" && m.Text.Vars["n"] != "1":
			t.Errorf("checked %s servers, want 1", m.Text.Vars["n"])
		}
	}

	e.cfg.Config.Targets = []core.TargetConfig{web1}
	ch = ask()
	wantSaid(t, ch, "lClean")
	if got := said(ch); slices.Contains(got, "uMissed") || slices.Contains(got, "lRest") {
		t.Errorf("after a check that read every server, the chat says %v", got)
	}
}

// Without results, or with a server that was not read, "no problems" would be a claim.
func TestDashboardChatSaysWhatItCannotKnow(t *testing.T) {
	var home dashboard.HomeResponse
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.Home = func(context.Context) (dashboard.HomeResponse, error) { return home, nil }
	})
	read := dashboard.HomeServer{ID: "web-1"}
	missed := dashboard.HomeServer{ID: "web-2", Why: "unreachable"}
	partly := dashboard.HomeServer{ID: "web-3", Unread: []string{"sudoers"}}
	source := dashboard.HomeMiss{Kind: core.SourceKindAD, ID: "corp", Why: "login"}
	alert := dashboard.HomeAlert{ID: "cdd284b2", Host: "web-1", Urgency: "now"}
	type words []string
	for name, tc := range map[string]struct {
		home                        dashboard.HomeResponse
		top, intrusion, check, plan words // plan is the answer to "fix what you can"
	}{
		"never checked": {
			home: dashboard.HomeResponse{Audit: dashboard.AuditNone, Servers: []dashboard.HomeServer{missed}},
			top:  words{"lNone"}, intrusion: words{"lNone"}, plan: words{"lNone"},
		},
		"first check": {
			home: dashboard.HomeResponse{Audit: dashboard.AuditRunning},
			top:  words{"lFirst"}, intrusion: words{"lFirst"}, plan: words{"lFirst"},
		},
		"check stopped": {
			home: dashboard.HomeResponse{Audit: dashboard.AuditFailed, Servers: []dashboard.HomeServer{missed}},
			top:  words{"lFailed"}, intrusion: words{"lFailed"}, plan: words{"lFailed"},
		},
		"check stopped with an alert": {
			home: dashboard.HomeResponse{Audit: dashboard.AuditFailed, Alerts: []dashboard.HomeAlert{alert}},
			top:  words{"lTop", "lFailed"}, intrusion: words{"lFailed"}, plan: words{"lNothing", "lTop", "lFailed"},
		},
		"nothing read": {
			home: dashboard.HomeResponse{Servers: []dashboard.HomeServer{missed}},
			top:  words{"uMissed"}, intrusion: words{"lNoIntr", "uMissed"}, check: words{"uMissed"}, plan: words{"uMissed"},
		},
		"one server missed": {
			home: dashboard.HomeResponse{Checked: 1, Servers: []dashboard.HomeServer{read, missed}},
			top:  words{"uMissed", "lRest"}, intrusion: words{"lNoIntr", "uMissed"}, check: words{"uMissed", "lRest"}, plan: words{"uMissed", "lRest"},
		},
		"one server missed, one alert": {
			home: dashboard.HomeResponse{Checked: 1, Servers: []dashboard.HomeServer{read, missed}, Alerts: []dashboard.HomeAlert{alert}},
			top:  words{"lTop", "uMissed"}, intrusion: words{"lNoIntr", "uMissed"}, check: words{"lFound", "uMissed"}, plan: words{"lNothing", "lTop", "uMissed"},
		},
		"another source missed": {
			home: dashboard.HomeResponse{Checked: 1, Servers: []dashboard.HomeServer{read}, Missed: []dashboard.HomeMiss{source}},
			top:  words{"uMissed", "lRest"}, intrusion: words{"lNoIntr", "uMissed"}, check: words{"uMissed", "lRest"}, plan: words{"uMissed", "lRest"},
		},
		"parts not read": {
			home: dashboard.HomeResponse{Checked: 2, Servers: []dashboard.HomeServer{read, partly}},
			top:  words{"lClean", "unreadOn"}, intrusion: words{"lNoIntr"}, check: words{"lClean", "unreadOn"}, plan: words{"lClean", "unreadOn"},
		},
		"all read": {
			home: dashboard.HomeResponse{Checked: 1, Servers: []dashboard.HomeServer{read}},
			top:  words{"lClean"}, intrusion: words{"lNoIntr"}, check: words{"lClean"}, plan: words{"lClean"},
		},
	} {
		home = tc.home
		for topic, want := range map[string]words{
			dashboard.ChatTopicTop: tc.top, dashboard.ChatTopicIntrusion: tc.intrusion, dashboard.ChatTopicCheck: tc.check, dashboard.ChatTopicFix: tc.plan,
		} {
			if want == nil {
				continue
			}
			got := said(e.ask(t, "x", topic))
			// The team reports of a check come first.
			if got = got[max(0, len(got)-len(want)):]; !slices.Equal(got, want) {
				t.Errorf("%s, %s: the chat says %v, want %v", name, topic, got, want)
			}
		}
	}
}

// The use is over, so also KYUU that blocks by itself asks, and a known address is not called unverified.
func TestDashboardChatIntrusionWaitsForApproval(t *testing.T) {
	for mode, verified := range map[string]bool{core.EnforcementModeApproveOnly: false, core.EnforcementModeAuto: true} {
		t.Run(mode, func(t *testing.T) { chatIntrusionWaits(t, mode, verified) })
	}
}

func chatIntrusionWaits(t *testing.T, mode string, verified bool) {
	e := newChatTestEnv(t, mode, nil)
	if verified {
		if err := e.st.RecordTrapEvent(context.Background(), core.TrapTriggerEvent{ID: "ev-2", TrapID: "trap-1", TokenID: "tok-1", Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion,
			Host: chatTestHost, SourceIP: chatTestAttacker, SourceVerified: true, TriggeredAt: time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
	}
	id := e.home(t).Intrusions[0].ID
	topic := dashboard.ChatTopicIntrusion + ":" + id

	ch := e.ask(t, "帮我处理", topic)
	wantSaid(t, ch, "uDecoy", "uNoSeal", "uActs", "lAsk")
	if len(ch.Actions) != 1 {
		t.Fatalf("actions = %v, want one block", ch.Actions)
	}
	if len(e.host.reqs) != 0 {
		t.Fatalf("a block ran before approval: %v", e.host.reqs)
	}
	home := e.home(t)
	if len(home.Actions) != 1 || home.Actions[0].ID != ch.Actions[0] || home.Actions[0].Status != string(core.EnforcementPending) {
		t.Fatalf("home actions = %+v", home.Actions)
	}
	if unsure := home.Actions[0].Reason == string(core.AskUnconfirmed); unsure == verified {
		t.Errorf("verified %v and the reason is %q", verified, home.Actions[0].Reason)
	}

	// Asking again shows the same action instead of queueing a second one.
	if again := e.ask(t, "再看一下", topic); !slices.Equal(again.Actions, ch.Actions) {
		t.Errorf("second run actions = %v, want %v", again.Actions, ch.Actions)
	}
	if _, err := e.enf.enforcer.Approve(context.Background(), ch.Actions[0], "tester", "dashboard"); err != nil {
		t.Fatal(err)
	}
	if len(e.host.reqs) != 1 {
		t.Errorf("approval sent %v, want one block", e.host.reqs)
	}
	wantSaid(t, e.ask(t, "现在呢", topic), "lActed")
	if _, err := e.enf.enforcer.Rollback(context.Background(), ch.Actions[0], "tester", "dashboard"); err != nil {
		t.Fatal(err)
	}
	wantSaid(t, e.ask(t, "再处理一下", topic), "lUndone")
}

// The account that only runs the checks gets no agent for evidence. Another login that fails to collect it still says so.
func TestDashboardChatEvidenceByLogin(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SSH_AUTH_SOCK", "")
	for user, want := range map[string]string{"": "uNoSealHere", collectors.DefaultSSHCollectorUser: "uNoSealHere", "admin": "uNoSeal"} {
		e := newChatTestEnv(t, core.EnforcementModeApproveOnly, func(c *dashboardChatConfig) {
			c.Config.Targets = []core.TargetConfig{{ID: chatTestHost, Type: core.TargetTypeSSH, Host: "127.0.0.1", SSHPort: 1, SSHUser: user}}
		})
		ch := e.ask(t, "帮我处理", dashboard.ChatTopicIntrusion+":"+e.home(t).Intrusions[0].ID)
		agent, sent := ch.Agents[string(agents.RoleForensics)]
		if failed := want == "uNoSeal"; sent != failed || failed && agent.State != dashboard.ChatAgentFail {
			t.Errorf("login %q: the agent for evidence is %+v (sent %v)", user, agent, sent)
		}
		if !slices.ContainsFunc(said(ch), func(k string) bool { return k == want || want == "uNoSeal" && k == "uNoSealWhy" }) {
			t.Errorf("login %q: the chat says %v, want %s", user, said(ch), want)
		}
		wantSaid(t, ch, "uActs", "lAsk")
	}
}

func TestDashboardChatReportsUnavailableBlocking(t *testing.T) {
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	topic := dashboard.ChatTopicIntrusion + ":" + e.home(t).Intrusions[0].ID
	wantSaid(t, e.ask(t, "帮我处理", topic), "lNoAct")
	if len(e.host.reqs) != 0 {
		t.Errorf("observe mode sent %v", e.host.reqs)
	}
	wantSaid(t, e.ask(t, "帮我处理", dashboard.ChatTopicIntrusion+":000000000000"), "lNoIntr")
}

func TestDashboardChatFixTopAndAlert(t *testing.T) {
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	short := e.alert.ShortID()

	ch := e.ask(t, "能修的先修", dashboard.ChatTopicFix)
	wantSaid(t, ch, "uPlan", "lNothing", "lTop")
	if last := ch.Messages[len(ch.Messages)-1]; last.Alert != short || last.Link != "alerts" {
		t.Errorf("last message = %+v, want the alert with its commands", last)
	}
	ch = e.ask(t, "这条怎么办", dashboard.ChatTopicAlert+":"+short)
	wantSaid(t, ch, "uPlan", "lFix")
	wantSaid(t, e.ask(t, "这条怎么办", dashboard.ChatTopicAlert+":deadbeef"), "alertGone")
	wantSaid(t, e.ask(t, "哪个最急", ""), "lIntrFound")

	// With the intrusion handled, the alert is the most urgent thing.
	id := e.home(t).Intrusions[0].ID
	for step := range 4 {
		if err := e.chat.SetIntrusionStep(context.Background(), id, step, true, "tester"); err != nil {
			t.Fatal(err)
		}
	}
	wantSaid(t, e.ask(t, "有没有人入侵", ""), "lNoIntr")
	wantSaid(t, e.ask(t, "哪个最急", ""), "lTop")
}

func TestGuessTopicInEveryLanguage(t *testing.T) {
	home := dashboard.HomeResponse{Alerts: []dashboard.HomeAlert{{ID: "cdd284b2"}}}
	for topic, texts := range map[string][]string{
		dashboard.ChatTopicCheck:               {"检查所有服务器", "帮我看看服务器", "Check all servers", "모든 서버 점검", "すべてのサーバーを点検"},
		dashboard.ChatTopicTop:                 {"哪个问题最急？", "What is most urgent?", "가장 급한 문제는?", "一番急ぐ問題は？"},
		dashboard.ChatTopicIntrusion:           {"有没有人入侵？", "Has anyone broken in?", "침입이 있었나요?", "侵入された形跡は？"},
		dashboard.ChatTopicFix:                 {"能修的先修", "Fix what you can", "고칠 수 있는 것부터 수정", "直せるものから直して"},
		dashboard.ChatTopicAlert + ":cdd284b2": {"处理 cdd284b2", "CDD284B2?"},
		dashboard.ChatTopicCheck + " ":         {"有没有后门", "Any unused accounts?", "열린 포트", "おとりはある？"},
		"help":                                 {"今天天气怎么样", "hello", "안녕", "こんにちは"},
	} {
		for _, text := range texts {
			if got := guessTopic(text, home, ""); got != strings.TrimSpace(topic) {
				t.Errorf("guessTopic(%q) = %q, want %q", text, got, topic)
			}
		}
	}
	home.Intrusions = []dashboard.HomeIntrusion{{ID: "use-2", Incident: "inc-2", Steps: make([]bool, 4)}, {ID: "use-1", Incident: "inc-1", Steps: make([]bool, 4)}}
	for _, handled := range []bool{false, true} {
		home.Intrusions[1].Steps = []bool{handled, handled, handled, handled}
		for _, text := range []string{"再处理一下", "把这次入侵处理掉", "handle it"} {
			if got := guessTopic(text, home, "inc-1"); got != dashboard.ChatTopicIncident+":inc-1" { // and not the other one
				t.Errorf("%q in the conversation about an incident, handled %v: %q", text, handled, got)
			}
		}
	}
}

func TestDashboardChatRejectsBadRequests(t *testing.T) {
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	for _, req := range []dashboard.ChatRequest{
		{Text: "   "},
		{Text: "x", Topic: "shell"},
		{Text: "x", Topic: "check:1"},
		{Text: "x", Topic: "alert"},
		{Text: "x", Topic: "alert:../../etc"},
		{Text: "x", Topic: "intrusion:zz"},
	} {
		if _, err := e.chat.Send(context.Background(), req, "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
			t.Errorf("Send(%+v) = %v, want ErrChatInvalid", req, err)
		}
	}
	if _, err := e.chat.Send(context.Background(), dashboard.ChatRequest{Text: "x", ChatID: "nope"}, "tester"); !errors.Is(err, dashboard.ErrChatNotFound) {
		t.Errorf("unknown chat: %v", err)
	}
	if n := len(e.chat.Chats()); n != 0 {
		t.Errorf("rejected requests left %d chats", n)
	}
}

func TestDashboardChatStopBusyAndRestart(t *testing.T) {
	started := make(chan struct{}, 8)
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.RunAuditFn = func(ctx context.Context) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}
	})
	send := func(chatID string) (dashboard.Chat, error) {
		return e.chat.Send(context.Background(), dashboard.ChatRequest{Text: "检查", Topic: dashboard.ChatTopicCheck, ChatID: chatID}, "tester")
	}
	first, err := send("")
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if _, err := send(first.ID); !errors.Is(err, dashboard.ErrChatBusy) {
		t.Errorf("a running chat accepted a message: %v", err)
	}
	stopped, err := e.chat.Stop(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Running || !slices.Contains(said(stopped), "stopped") || stopped.Agents["lead"].State != dashboard.ChatAgentFail {
		t.Errorf("stopped chat = %+v", stopped)
	}

	for range maxRunningChats {
		if _, err := send(""); err != nil {
			t.Fatal(err)
		}
		<-started
	}
	if _, err := send(""); !errors.Is(err, dashboard.ErrChatBusy) {
		t.Errorf("run limit not enforced: %v", err)
	}

	// A state file written mid-run is what a crash leaves behind.
	e.chat.flush()
	path := filepath.Join(filepath.Dir(e.cfg.Config.Storage.DBPath), consoleStateFile)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}
	next, err := newDashboardChat(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	chats := next.Chats()
	if len(chats) != maxRunningChats+1 {
		t.Fatalf("restart kept %d chats", len(chats))
	}
	cut, err := next.Chat(chats[0].ID)
	if err != nil || cut.Running || !slices.Contains(said(cut), "lCut") {
		t.Errorf("interrupted chat after restart = %+v, %v", cut, err)
	}
}

func TestDashboardChatKeepsDamagedStateAside(t *testing.T) {
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	path := filepath.Join(filepath.Dir(e.cfg.Config.Storage.DBPath), consoleStateFile)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := newDashboardChat(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if raw, err := os.ReadFile(path + ".damaged"); err != nil || string(raw) != "{broken" {
		t.Errorf("damaged state was not kept: %q %v", raw, err)
	}
}

func TestDashboardChatBlockingMode(t *testing.T) {
	ctx := context.Background()
	e := newChatTestEnv(t, core.EnforcementModeApproveOnly, nil)
	mode := func() string { return e.home(t).Blocking.Mode }
	if err := e.chat.SetBlockingMode(ctx, core.EnforcementModeAuto, "tester"); err == nil || mode() != core.EnforcementModeApproveOnly {
		t.Errorf("mode rose above kyuu.yaml: %v, now %s", err, mode())
	}
	for _, m := range []string{core.EnforcementModeObserve, core.EnforcementModeApproveOnly} {
		if err := e.chat.SetBlockingMode(ctx, m, "tester"); err != nil || mode() != m {
			t.Errorf("SetBlockingMode(%s) = %v, now %s", m, err, mode())
		}
	}
	if err := e.chat.SetBlockingMode(ctx, "yolo", "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
		t.Errorf("unknown mode: %v", err)
	}
	e.chat.cfg.EnforceRT = nil
	if err := e.chat.SetBlockingMode(ctx, core.EnforcementModeObserve, "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
		t.Errorf("without enforcement: %v", err)
	}
}

// chatTestAI answers Chat requests and leaves every agent to its playbook.
type chatTestAI struct {
	mu      sync.Mutex
	prompts []string
	reply   func(req llm.CompletionRequest) (string, error)
}

func (a *chatTestAI) Provider() string { return "openai" }
func (a *chatTestAI) Model() string    { return "test" }
func (a *chatTestAI) Complete(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	a.mu.Lock()
	a.prompts = append(a.prompts, req.SystemPrompt+"\n"+req.UserPrompt)
	a.mu.Unlock()
	out, err := a.reply(req)
	return llm.CompletionResponse{Content: out}, err
}

func withChatAI(ai *chatTestAI) func(*dashboardChatConfig) {
	return func(c *dashboardChatConfig) {
		c.LLMClient = ai
		c.Config.LLM = core.LLMConfig{Provider: "openai", Model: "test"}
	}
}

func TestDashboardChatAIAnswersWithoutSeeingNames(t *testing.T) {
	ai := &chatTestAI{reply: func(req llm.CompletionRequest) (string, error) {
		host := regexp.MustCompile(`HOST_\d+`).FindString(req.UserPrompt)
		return `{"topic":"answer","id":"","answer":"` + host + ` 上有一个没人用的管理员账号。"}`, nil
	}}
	e := newChatTestEnv(t, core.EnforcementModeObserve, withChatAI(ai))
	ch := e.ask(t, "host-01 怎么了？", "")
	wantSaid(t, ch, chatTestHost+" 上有一个没人用的管理员账号。")
	if len(ai.prompts) != 1 {
		t.Fatalf("AI was called %d times", len(ai.prompts))
	}
	for _, secret := range []string{chatTestHost, chatTestAttacker, chatTestAccount} {
		if strings.Contains(ai.prompts[0], secret) {
			t.Errorf("the prompt contains %q:\n%s", secret, ai.prompts[0])
		}
	}

	// Non-identity alert accounts, decoy-only hosts, and JSON-escaped names are masked too.
	ai2 := &chatTestAI{reply: func(llm.CompletionRequest) (string, error) {
		return `{"topic":"answer","answer":"ok"}`, nil
	}}
	e2 := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		withChatAI(ai2)(c)
		c.Home = func(context.Context) (dashboard.HomeResponse, error) {
			return dashboard.HomeResponse{
				Servers: []dashboard.HomeServer{{ID: "web&edge"}},
				Decoys:  []dashboard.HomeDecoy{{Kind: "dDoc", Host: "payrollbox"}},
				Alerts: []dashboard.HomeAlert{{
					ID: "f1a2b3", Host: "web&edge", Rule: "ad.kerberoastable_user",
					Raw:  `Kerberoastable account CORP\svc_billing on web&edge`,
					Vars: map[string]string{"u": `CORP\svc_billing`},
				}},
			}, nil
		}
	})
	e2.ask(t, `check CORP\svc_billing on web&edge and payrollbox`, "")
	for _, secret := range []string{"web&edge", `web\u0026edge`, "payrollbox", "svc_billing"} {
		if strings.Contains(ai2.prompts[0], secret) {
			t.Errorf("the prompt contains %q:\n%s", secret, ai2.prompts[0])
		}
	}
}

// A small model sorts the messages. What it says about safety never reaches the person.
func TestDashboardChatUsesTheChosenModel(t *testing.T) {
	var asked []string
	ai := &chatTestAI{}
	ai.reply = func(req llm.CompletionRequest) (string, error) {
		asked = append(asked, req.Choice.Model)
		if strings.Contains(req.SystemPrompt, "Choose the topic") {
			return `{"topic":"answer","level":"quick","answer":"` + req.Choice.Model + ` 说没人得手。"}`, nil
		}
		return `{"answer":"` + req.Choice.Model + ` 说没人得手。"}`, nil
	}
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		withChatAI(ai)(c)
		c.Config.LLM.Model = ""
	})
	e.chat.models[chatEngineAPI] = modelList{provider: "openai", models: []llm.Model{{ID: "gpt-9-luna"}, {ID: "gpt-9-sol"}, {ID: "gpt-9-astra"}}}
	for _, q := range []string{"有人打进来了吗", "昨天谁来得最多"} { // the second is plain, but the answer judges
		asked = nil
		wantSaid(t, e.ask(t, q, ""), "gpt-9-astra 说没人得手。")
		if !slices.Equal(asked, []string{"gpt-9-luna", "gpt-9-astra"}) {
			t.Errorf("%s went to %v", q, asked)
		}
	}

	// What somebody chose looks and judges, and does not slow down the first step.
	if err := e.chat.SetModel(context.Background(), "gpt-9-sol", "tester"); err != nil {
		t.Fatal(err)
	}
	asked = nil
	wantSaid(t, e.ask(t, "有人打进来了吗", ""), "gpt-9-sol 说没人得手。")
	if !slices.Equal(asked, []string{"gpt-9-luna", "gpt-9-sol"}) {
		t.Errorf("with a choice it went to %v", asked)
	}
	// The next version of it takes over, and without one the best model does.
	for _, next := range []string{"gpt-10-sol", "gpt-10-astra"} {
		e.chat.models[chatEngineAPI] = modelList{provider: "openai", models: []llm.Model{{ID: "gpt-10-luna"}, {ID: next}}}
		asked = nil
		e.ask(t, "有人打进来了吗", "")
		if !slices.Equal(asked, []string{"gpt-10-luna", next}) {
			t.Errorf("after an update it went to %v, want %s", asked, next)
		}
	}
}

func TestDashboardChatDropsPreRestartHistory(t *testing.T) {
	home := dashboard.HomeResponse{
		Servers: []dashboard.HomeServer{{ID: "payrollbox"}},
		Alerts:  []dashboard.HomeAlert{{ID: "a1b2c3", Host: "payrollbox", Rule: "identity.stale_account", Raw: "account alice_ops", Vars: map[string]string{"u": "alice_ops"}}},
	}
	ai := &chatTestAI{reply: func(req llm.CompletionRequest) (string, error) {
		if strings.Contains(req.UserPrompt, "HOST_01") && strings.Contains(req.UserPrompt, "USER_01") {
			return `{"topic":"answer","answer":"HOST_01 had account USER_01."}`, nil
		}
		return `{"topic":"answer","answer":"follow-up reply"}`, nil
	}}
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		withChatAI(ai)(c)
		c.Home = func(context.Context) (dashboard.HomeResponse, error) { return home, nil }
	})
	ch := e.ask(t, "check payrollbox and alice_ops", "")
	e.chat.flush()

	// Restart with different servers so pre-restart names no longer have placeholders.
	home = dashboard.HomeResponse{Servers: []dashboard.HomeServer{{ID: "web-new"}}}
	ai.prompts = nil
	next, err := newDashboardChat(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	e.chat = next
	for _, msg := range []string{"first after restart", "second after restart"} {
		sent, err := next.Send(context.Background(), dashboard.ChatRequest{ChatID: ch.ID, Text: msg, Lang: "en"}, "tester")
		if err != nil {
			t.Fatal(err)
		}
		e.wait(t, sent.ID)
	}
	for i, p := range ai.prompts {
		for _, secret := range []string{"payrollbox", "alice_ops"} {
			if strings.Contains(p, secret) {
				t.Errorf("post-restart run %d leaked %q:\n%s", i+1, secret, p)
			}
		}
	}
	if !strings.Contains(ai.prompts[1], "first after restart") || !strings.Contains(ai.prompts[1], "follow-up reply") {
		t.Errorf("post-restart run 2 dropped post-restart history:\n%s", ai.prompts[1])
	}
}

func TestDashboardChatAISplitsTheRequest(t *testing.T) {
	ai := &chatTestAI{reply: func(req llm.CompletionRequest) (string, error) {
		switch {
		case strings.Contains(req.SystemPrompt, "Choose the topic"):
			return `{"topic":"check","server":"HOST_01","tasks":[{"agent":"identity","goal":"查 HOST_01 上没人用的账号"},{"agent":"root","goal":"x"}]}`, nil
		case strings.Contains(req.SystemPrompt, "TASK line"):
			return `{"thought":"done","done":true,"summary":"USER_01 很久没登录了。"}`, nil
		case strings.Contains(req.SystemPrompt, "give that specialist a task"):
			return `{"answer":"","tasks":[{"agent":"identity","goal":"再查一次"},{"agent":"surface","goal":"看它能不能从外网登录"}]}`, nil
		default:
			return `{"answer":"先停用这个账号。"}`, nil
		}
	}}
	e := newChatTestEnv(t, core.EnforcementModeObserve, withChatAI(ai))
	ch := e.ask(t, "host-01 有没有多余的账号", "")
	wantSent(t, ch, "identity", "surface")
	wantSaid(t, ch, chatTestAccount+" 很久没登录了。", "lIntrFound", "先停用这个账号。")
	if got := ch.Messages[1].Goals["identity"]; got != "查 host-01 上没人用的账号" {
		t.Errorf("goal = %q", got)
	}
	for _, p := range ai.prompts {
		for _, secret := range []string{chatTestHost, chatTestAttacker, chatTestAccount} {
			if strings.Contains(p, secret) {
				t.Errorf("a prompt contains %q:\n%s", secret, p)
			}
		}
	}
}

func TestDashboardChatAIKnowsWhatWasNotChecked(t *testing.T) {
	ai := &chatTestAI{reply: func(req llm.CompletionRequest) (string, error) {
		_, missed, _ := strings.Cut(req.UserPrompt, `"not_checked":`)
		return `{"topic":"answer","id":"","answer":"` + regexp.MustCompile(`HOST_\d+`).FindString(missed) + ` 没查到。"}`, nil
	}}
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		withChatAI(ai)(c)
		c.Home = func(context.Context) (dashboard.HomeResponse, error) {
			return dashboard.HomeResponse{
				Audit:   dashboard.AuditFailed,
				Servers: []dashboard.HomeServer{{ID: "web-1", Unread: []string{"sudoers"}}, {ID: "web-2", Why: "unreachable"}},
				Missed:  []dashboard.HomeMiss{{Kind: core.SourceKindAD, ID: "corp-lab", Why: "login"}},
			}, nil
		}
	})
	wantSaid(t, e.ask(t, "都没问题吧？", ""), "web-2 没查到。")
	for _, want := range []string{
		`"audit":"failed","not_checked":\[{"kind":"target","id":"HOST_\d+","why":"unreachable"},{"kind":"ad","id":"HOST_\d+","why":"login"}\]`,
		`"servers":\[{"id":"HOST_\d+","not_read":\["sudoers"\]}\]`,
	} {
		if !regexp.MustCompile(want).MatchString(ai.prompts[0]) {
			t.Errorf("the prompt does not match %s:\n%s", want, ai.prompts[0])
		}
	}
	for _, name := range []string{"web-1", "web-2", "corp-lab"} {
		if strings.Contains(ai.prompts[0], name) {
			t.Errorf("the prompt contains %q:\n%s", name, ai.prompts[0])
		}
	}
}

func TestDashboardChatAIIsHeldToTheTopics(t *testing.T) {
	reply := ""
	ai := &chatTestAI{reply: func(llm.CompletionRequest) (string, error) {
		if reply == "" {
			return "", errors.New("offline")
		}
		return reply, nil
	}}
	e := newChatTestEnv(t, core.EnforcementModeApproveOnly, withChatAI(ai))

	wantSaid(t, e.ask(t, "有没有人入侵", ""), "lNoAI", "lIntrFound")
	reply = "sure, running it now"
	wantSaid(t, e.ask(t, "有没有人入侵", ""), "lNoAI", "lIntrFound")
	reply = `{"topic":"run_command","id":"rm -rf /","answer":""}`
	wantSaid(t, e.ask(t, "有没有人入侵", ""), "lHelp")

	// Even when the AI picks the response topic, the block still waits for a person.
	reply = `{"topic":"intrusion","id":"` + e.home(t).Intrusions[0].ID + `","answer":""}`
	ch := e.ask(t, "处理掉", "")
	wantSaid(t, ch, "lAsk")
	if len(ch.Actions) != 1 || len(e.host.reqs) != 0 {
		t.Errorf("actions %v, sent %v", ch.Actions, e.host.reqs)
	}
}

func TestDashboardChatAIBudget(t *testing.T) {
	ai := &chatTestAI{reply: func(llm.CompletionRequest) (string, error) { return `{"topic":"top","id":"","answer":""}`, nil }}
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		withChatAI(ai)(c)
		c.Config.LLM.DailyTokenBudget = 10
	})
	wantSaid(t, e.ask(t, "哪个最急", ""), "lNoBudget", "lIntrFound")
	if len(ai.prompts) != 0 {
		t.Errorf("the AI was called %d times over budget", len(ai.prompts))
	}
}

func TestDashboardChatEngines(t *testing.T) {
	ctx := context.Background()
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, llm.CLIExecutable(llm.ProviderClaudeCode)), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	current, engines := e.chat.Engines()
	states := make(map[string]string)
	for _, x := range engines {
		states[x.ID] = x.State
	}
	want := map[string]string{"claude-code": "ready", "codex": "missing", "antigravity": "missing", "ollama": "missing", "api": "key", "rules": "none"}
	for id, s := range want {
		if states[id] != s {
			t.Errorf("engine %s = %q, want %q", id, states[id], s)
		}
	}
	if current != chatEngineRules {
		t.Errorf("default engine = %q", current)
	}
	for _, id := range []string{"codex", "api", "bash"} {
		if err := e.chat.SetEngine(ctx, id, "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
			t.Errorf("SetEngine(%s) = %v", id, err)
		}
	}
	if err := e.chat.SetEngine(ctx, llm.ProviderClaudeCode, "tester"); err != nil {
		t.Fatal(err)
	}
	next, err := newDashboardChat(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if got, _ := next.Engines(); got != llm.ProviderClaudeCode {
		t.Errorf("engine after restart = %q", got)
	}

	next.cfg.Global.NoLLM = true
	if got, list := next.Engines(); got != chatEngineRules || len(list) != 1 {
		t.Errorf("--no-llm offers %q %+v", got, list)
	}
	if err := next.SetEngine(ctx, llm.ProviderClaudeCode, "tester"); !errors.Is(err, dashboard.ErrChatInvalid) {
		t.Errorf("--no-llm accepted an AI: %v", err)
	}
}

// A key is tried first, kept in the vault only, and used from then on.
func TestDashboardChatTakesAnAPIKey(t *testing.T) {
	const key = "test-key-not-real"
	var seen string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen = r.Header.Get("Authorization"); seen != "Bearer "+key {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"topic\":\"answer\",\"answer\":\"在的。\"}"}}]}`))
	}))
	defer provider.Close()
	e := newChatTestEnv(t, core.EnforcementModeObserve, func(c *dashboardChatConfig) {
		c.Global.Passphrase = "correct horse"
		c.Config.Storage.VaultPath = filepath.Join(filepath.Dir(c.Config.Storage.DBPath), "vault.enc")
	})
	ctx := context.Background()
	set := func(k string) error {
		return e.chat.SetAPI(ctx, dashboard.ChatAPI{Provider: "openai_compatible", Key: k, BaseURL: provider.URL, Model: "m"})
	}
	var coded *dashboard.CodedError
	if err := set("wrong"); !errors.As(err, &coded) || coded.Code != dashboard.CodeKeyRefused {
		t.Errorf("a refused key: %v", err)
	}
	if err := e.chat.SetAPI(ctx, dashboard.ChatAPI{Key: key}); !errors.As(err, &coded) || coded.Code != dashboard.CodeUnknownKey {
		t.Errorf("an unknown key: %v", err)
	}
	if err := set(key); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.chat.Engines(); got != chatEngineAPI {
		t.Errorf("engine = %q", got)
	}
	wantSaid(t, e.ask(t, "在吗", ""), "在的。")
	e.chat.flush()
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(e.cfg.Config.Storage.DBPath), "*"))
	for _, f := range files {
		if raw, err := os.ReadFile(f); err == nil && strings.Contains(string(raw), key) {
			t.Errorf("%s holds the key in plain text", f)
		}
	}
	if err := e.chat.SetAPI(ctx, dashboard.ChatAPI{Remove: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.chat.Engines(); got != chatEngineRules {
		t.Errorf("engine without the key = %q", got)
	}
}

func TestDashboardChatIntrusionSteps(t *testing.T) {
	ctx := context.Background()
	e := newChatTestEnv(t, core.EnforcementModeObserve, nil)
	id := e.home(t).Intrusions[0].ID
	if err := e.chat.SetIntrusionStep(ctx, id, 2, true, "tester"); err != nil {
		t.Fatal(err)
	}
	if steps := e.home(t).Intrusions[0].Steps; !steps[2] {
		t.Errorf("steps = %v", steps)
	}
	for _, bad := range []struct {
		id   string
		step int
	}{{"000000000000", 0}, {id, 9}, {id, -1}} {
		if err := e.chat.SetIntrusionStep(ctx, bad.id, bad.step, true, "tester"); !errors.Is(err, dashboard.ErrChatNotFound) {
			t.Errorf("SetIntrusionStep(%s, %d) = %v", bad.id, bad.step, err)
		}
	}
}

// Every copy key the server sends must exist in the console's copy table.
func TestDashboardChatCopyKeysExist(t *testing.T) {
	copyJS, err := os.ReadFile(filepath.Join("..", "dashboard", "assets", "i18n.js"))
	if err != nil {
		t.Fatal(err)
	}
	keyRe := regexp.MustCompile(`(?:copyText\(|Key: |key(?: :)?= |lure(?: :)?= )"(\w+)"`)
	seen := 0
	for _, name := range []string{"dashboard_chat.go", "dashboard_chat_run.go"} {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range keyRe.FindAllStringSubmatch(string(src), -1) {
			seen++
			if !regexp.MustCompile(`(?m)^  ` + m[1] + `: \[`).Match(copyJS) {
				t.Errorf("%s sends %q, which i18n.js does not have", name, m[1])
			}
		}
	}
	if seen < 25 {
		t.Errorf("found only %d keys; the pattern no longer matches the code", seen)
	}
}

func TestDashboardChatJSONShape(t *testing.T) {
	raw, err := json.Marshal(dashboard.Chat{Agents: map[string]dashboard.ChatAgent{}, Messages: []dashboard.ChatMessage{}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != `{"id":"","title":"","running":false,"updated_at":"","group":"","agents":{},"messages":[]}` {
		t.Errorf("chat JSON = %s", got)
	}
}
