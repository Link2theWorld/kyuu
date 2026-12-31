package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/codecopy"
	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
	"github.com/Link2theWorld/kyuu/internal/traps"
	"github.com/Link2theWorld/kyuu/internal/wording"
)

const (
	chatRoleLead       = "lead"
	maxManualFixes     = 3
	maxChatRounds      = 2 // how often the lead agent may send specialists for one message
	maxChatReportRunes = 600
	maxChatCodeRunes   = 1600
	maxChatFactAlerts  = 30
	maxChatHistory     = 8
	chatFleetTarget    = "fleet"
	chatToolAudit      = "audit"
	chatToolEnforce    = "enforce"
	chatActionsPerPage = 100
)

// chatRun is one message being worked on.
type chatRun struct {
	c      *dashboardChat
	id     string
	text   string
	more   []string // what the person wrote since. dashboardChat.mu guards it
	lang   string
	actor  string
	cancel context.CancelCauseFunc
	done   chan struct{}
	folder string // source code that the agents may read, or empty

	ai       *llm.Chat
	llmCfg   core.LLMConfig
	usedAI   bool // the CLI session saw this turn
	reports  []llm.ChatReport
	code     *codecopy.Copy    // of folder, while the agents read it
	checkers []toolbridge.Tool // for code, where Docker runs
	seen     map[string]any    // decoys and intrusions, for the specialists
	letters  bool              // reports to networks wait for the person
	wrote    time.Time
	by       *dashboard.ChatBy // who wrote the last answer
	level    llm.Level         // of the work
	engine   string            // the key of the picks
	judged   bool              // the question is whether something is safe
	undone   bool              // a person undid or refused what KYUU would do, so it does not ask again
}

/* ---------- Writing to the conversation ---------- */

func (r *chatRun) edit(change func(*dashboard.Chat)) {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if ch := r.c.findLocked(r.id); ch != nil {
		change(ch)
		r.c.touchLocked(r.id)
	}
}

func (r *chatRun) post(m dashboard.ChatMessage) {
	r.edit(func(ch *dashboard.Chat) { r.c.addLocked(ch, m) })
}

func copyText(key string, vars ...string) *dashboard.ChatText {
	t := &dashboard.ChatText{Key: key}
	for i := 0; i+1 < len(vars); i += 2 {
		if t.Vars == nil {
			t.Vars = make(map[string]string, len(vars)/2)
		}
		t.Vars[vars[i]] = vars[i+1]
	}
	return t
}

// write shows an answer on the page while the AI writes it. Each part holds the whole answer so far, and after says
// which message it follows.
func (r *chatRun) write(answer string) {
	now := time.Now()
	if r.c.cfg.Publish == nil || now.Sub(r.wrote) < chatWriteInterval {
		return
	}
	r.wrote = now
	r.c.mu.Lock()
	after := ""
	if ch := r.c.findLocked(r.id); ch != nil && len(ch.Messages) > 0 {
		after = strconv.Itoa(len(ch.Messages)) + " " + ch.Messages[len(ch.Messages)-1].At
	}
	r.c.mu.Unlock()
	r.c.cfg.Publish(dashboard.StreamEvent{Kind: dashboard.StreamChatText, Data: map[string]any{"chat_id": r.id, "after": after, "text": answer}})
}

// tell posts what the AI wrote.
func (r *chatRun) tell(answer, link string) {
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: &dashboard.ChatText{Raw: answer}, Link: link, By: r.by})
}

// stage says what the lead agent does now.
func (r *chatRun) stage(key string) {
	r.edit(func(ch *dashboard.Chat) {
		a := ch.Agents[chatRoleLead]
		a.State, a.Text = dashboard.ChatAgentWork, copyText(key)
		ch.Agents[chatRoleLead] = a
	})
}

// thinks remembers which model a request of the lead agent goes to.
func (r *chatRun) thinks(level llm.Level) *dashboard.ChatBy {
	r.by = r.c.by(r.engine, r.c.choice(r.engine, level), r.ai.Client.Model())
	return r.by
}

// answerer is the level that writes answers: that of the work, or that of a judgement.
func (r *chatRun) answerer() llm.Level {
	if r.judged && r.level != llm.LevelDeep {
		return llm.LevelJudge
	}
	return r.level
}

// takeMore adds what the person wrote meanwhile to the question.
func (r *chatRun) takeMore() bool {
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if len(r.more) == 0 {
		return false
	}
	r.text = strings.Join(append([]string{r.text}, r.more...), "\n")
	r.more = nil
	return true
}

func (r *chatRun) say(text *dashboard.ChatText, link string) {
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: text, Link: link})
}

// report closes an agent's work with its result.
func (r *chatRun) report(role string, text *dashboard.ChatText) {
	r.edit(func(ch *dashboard.Chat) {
		a := ch.Agents[role]
		a.State, a.Text, a.Now = dashboard.ChatAgentDone, text, nil
		ch.Agents[role] = a
		m := dashboard.ChatMessage{Kind: dashboard.ChatKindUpdate, Role: role, Text: text}
		if text != nil && text.Raw != "" {
			m.By = a.By
		}
		r.c.addLocked(ch, m)
	})
}

func (r *chatRun) agent(role, state, tool string) {
	r.edit(func(ch *dashboard.Chat) {
		a := ch.Agents[role]
		a.State, a.Now = state, nil
		if tool != "" && (len(a.Tools) == 0 || a.Tools[len(a.Tools)-1] != tool) {
			a.Tools = append(append([]string(nil), a.Tools...), tool)
		}
		ch.Agents[role] = a
	})
}

func (r *chatRun) team(goals map[string]string, roles ...string) {
	mine := make(map[string]string, len(roles))
	for _, role := range roles {
		if goals[role] != "" {
			mine[role] = goals[role]
		}
	}
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindTeam, Roles: roles, Goals: mine})
}

/* ---------- Choosing what to do ---------- */

func (r *chatRun) start(ctx context.Context, topic string) (err error) {
	defer func() {
		if !r.usedAI || err != nil {
			r.c.dropSession(r.id)
		}
	}()
	r.stage("gThink")
	r.c.mu.Lock()
	r.engine = r.c.engineLocked()
	r.c.mu.Unlock()
	r.c.loadModels(ctx, r.engine)
	ai, cfg, leadErr := r.c.lead(r.id)
	if leadErr != nil {
		r.aiFailed(leadErr)
	}
	r.ai, r.llmCfg = ai, cfg
	if ai != nil {
		ai.OnAnswer = r.write
	}

	home, err := r.c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	work, answer := wholeCheck(), ""
	if topic == "" {
		topic, work, answer = r.route(ctx, home)
	}
	kind, id, _ := strings.Cut(topic, ":")
	if kind == dashboard.ChatTopicIntrusion && id != "" { // whoever is behind it did the rest too
		if x, ok := intrusionByID(home, id); ok && x.Incident != "" {
			kind, id = dashboard.ChatTopicIncident, x.Incident
		}
	}
	if group := chatGroup(kind); group != dashboard.ChatGroupTalk {
		r.edit(func(ch *dashboard.Chat) {
			if ch.Group == dashboard.ChatGroupTalk { // a question became work
				ch.Group = group
			}
		})
	}
	switch kind {
	case dashboard.ChatTopicCheck:
		err = r.check(ctx, home, work)
	case dashboard.ChatTopicTop:
		r.top(home)
		if r.judged {
			r.explain(ctx, home)
		}
	case dashboard.ChatTopicIntrusion:
		if id == "" {
			r.intrusions(home)
			if r.judged {
				r.explain(ctx, home)
			}
			break
		}
		r.say(copyText("lNoIntr"), "")
	case dashboard.ChatTopicIncident:
		open := openAttacks(home, id)
		if len(open) == 0 {
			r.say(copyText("iHandled"), "intrusions")
			break
		}
		err = r.respond(ctx, home, open, work)
	case dashboard.ChatTopicFix:
		err = r.fix(ctx, home)
	case dashboard.ChatTopicAlert:
		err = r.alert(ctx, home, id)
	case "":
	default:
		key := "lHelp"
		if r.ai == nil {
			key = "lHelpNoAI"
		}
		r.say(copyText(key), "")
	}
	if answer != "" {
		r.tell(answer, "")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		r.edit(func(ch *dashboard.Chat) {
			a := ch.Agents[chatRoleLead]
			a.State, a.Text, a.Now = dashboard.ChatAgentDone, nil, nil
			ch.Agents[chatRoleLead] = a
		})
	}
	return err
}

// aiFailed says once that the built-in rules take over.
func (r *chatRun) aiFailed(err error) {
	r.ai, r.llmCfg, r.usedAI = nil, core.LLMConfig{NoLLM: true}, false
	key := "lNoAI"
	if errors.Is(err, llm.ErrChatBudget) {
		key = "lNoBudget"
	}
	r.say(copyText(key), "")
}

// route returns a topic with the work it takes, and what the AI says to it: the answer itself, or the reasons for what
// the page shows.
func (r *chatRun) route(ctx context.Context, home dashboard.HomeResponse) (topic string, work chatWork, answer string) {
	if r.ai == nil {
		return guessTopic(r.text, home, r.about(home)), guessWork(r.text, home), ""
	}
	r.thinks(llm.LevelRoute)
	// The model that sorts the message is a small one, unless the AI has only one.
	small := r.c.choice(r.engine, llm.LevelRoute) != r.c.choice(r.engine, llm.LevelJudge)
	picked := r.c.choice(r.engine, llm.LevelRoute) != r.c.choice(r.engine, llm.LevelQuick)
	r.judged = small && llm.Judges(r.text)
	d, err := r.ai.Route(ctx, r.text, chatLanguage(r.lang), r.facts(home), !r.judged && !picked)
	if err != nil {
		if ctx.Err() != nil {
			return "", work, ""
		}
		r.aiFailed(err)
		return guessTopic(r.text, home, r.about(home)), guessWork(r.text, home), ""
	}
	r.usedAI, r.level = true, d.Level
	if small && (llm.Judges(d.Answer) || d.Topic == dashboard.ChatTopicTop || d.Topic == dashboard.ChatTopicIntrusion) {
		r.judged, d.Answer = true, ""
	}
	if d.Topic == "answer" {
		if d.Answer != "" {
			return "", work, d.Answer
		}
		if d.Say != "" {
			r.tell(d.Say, "")
		}
		if d = r.conclude(ctx, home, false); d.Answer != "" || ctx.Err() != nil {
			return "", work, d.Answer
		}
		return "help", work, ""
	}
	if d.Say != "" {
		r.tell(d.Say, "")
	}
	work = r.planned(d, home, nil)
	if d.Topic == dashboard.ChatTopicCheck && len(work.tasks) == 0 {
		work = guessWork(r.text, home)
	}
	topic = d.Topic
	if _, open := openIntrusion(home, r.about(home)); topic == dashboard.ChatTopicIntrusion && d.ID == "" && !open && r.canLook() {
		// No decoy was used, but that does not say that nobody is in.
		topic = dashboard.ChatTopicCheck
		if len(work.tasks) == 0 {
			work.tasks = []agents.SpecialistTask{{Agent: agents.RoleForensics, Objective: r.text, Level: llm.LevelNormal}}
		}
	}
	if id := strings.TrimSpace(d.ID); id != "" && (topic == dashboard.ChatTopicIntrusion || topic == dashboard.ChatTopicAlert) {
		topic += ":" + id
	}
	if topic == "" || !validChatTopic(topic) {
		return "help", work, ""
	}
	if topic == dashboard.ChatTopicTop || topic == dashboard.ChatTopicIntrusion {
		return topic, work, d.Answer
	}
	return topic, work, ""
}

var (
	topWords       = regexp.MustCompile(`(?i)最急|最严重|优先|先做|先处理哪|urgent|priorit|worst|first|급한|급해|우선|시급|急ぐ|急ぎ|優先`)
	intrusionWords = regexp.MustCompile(`(?i)入侵|被黑|黑客|攻击|intru|hack|breach|br(?:oke|oken|eak)[ -]?in|attack|compromis|침입|해킹|공격|侵入|ハッキング|攻撃`)
	fixWords       = regexp.MustCompile(`(?i)修|处理|解决|搞定|\bfix|repair|resolve|handle|고치|고칠|고쳐|수정|처리|해결|直し|直せ|対応|対処`)
	checkWords     = regexp.MustCompile(`(?i)检查|扫描|体检|巡检|查一下|看一下|看看|check|scan|audit|inspect|점검|검사|스캔|확인|点検|確認|チェック|スキャン|調べ`)
	safeWords      = regexp.MustCompile(`(?i)安全|有问题吗|有没有问题|\bsafe|secur|\bok\b|안전|문제|大丈夫|問題`)
	findingIDText  = regexp.MustCompile(`\b[0-9a-f]{8}\b`)
)

// guessTopic reads a message without AI. about is the incident that the conversation is about, if any.
func guessTopic(text string, home dashboard.HomeResponse, about string) string {
	for _, id := range findingIDText.FindAllString(strings.ToLower(text), -1) {
		for _, a := range home.Alerts {
			if a.ID == id {
				return dashboard.ChatTopicAlert + ":" + id
			}
		}
	}
	switch {
	case intrusionWords.MatchString(text):
		if !fixWords.MatchString(text) {
			return dashboard.ChatTopicIntrusion
		}
		if about != "" {
			return dashboard.ChatTopicIncident + ":" + about
		}
		if x, ok := openIntrusion(home, ""); ok {
			return dashboard.ChatTopicIntrusion + ":" + x.ID
		}
		return dashboard.ChatTopicIntrusion
	case topWords.MatchString(text):
		return dashboard.ChatTopicTop
	case fixWords.MatchString(text):
		if about != "" { // the conversation is about that incident, also when it is dealt with
			return dashboard.ChatTopicIncident + ":" + about
		}
		return dashboard.ChatTopicFix
	case checkWords.MatchString(text), len(guessRoles(text)) > 0:
		return dashboard.ChatTopicCheck
	case safeWords.MatchString(text): // the worst that is known, or that nothing is
		return dashboard.ChatTopicTop
	default:
		return "help"
	}
}

func chatLanguage(lang string) string {
	switch base, _, _ := strings.Cut(strings.ToLower(lang), "-"); base {
	case "zh":
		return "Simplified Chinese"
	case "ko":
		return "Korean"
	case "ja":
		return "Japanese"
	default:
		return "English"
	}
}

// alertHasAccount reports whether Vars["u"] holds an account name rather than a service or file.
func alertHasAccount(rule string) bool {
	module, _, _ := strings.Cut(rule, ".")
	switch module {
	case "identity", "ad", "idp", "org", "zt01", "zt03", "zt05", "forensics":
		return rule != "forensics.old_version_running"
	default:
		return strings.HasPrefix(rule, "cloud.iam_") || rule == "k8s.cluster_admin_binding"
	}
}

var chatDecoys = map[string]string{"dEnv": "settings file with a key", "dDoc": "document", "dWeb": "web address", "dKey": "cloud key", "dLogin": "fake login"}

// chatTime writes a time the way the person reads it.
func chatTime(at string) string {
	if when, err := time.Parse(time.RFC3339, at); err == nil {
		return core.ClockTime(when)
	}
	return at
}

func (r *chatRun) facts(home dashboard.HomeResponse) llm.ChatFacts {
	out := llm.ChatFacts{Audit: home.Audit, Blocking: home.Blocking.Mode, Intrusions: []llm.ChatIntrusion{}, Decoys: []llm.ChatDecoy{}, Alerts: []llm.ChatAlert{}, Servers: []llm.ChatServer{}}
	for _, x := range home.Intrusions {
		handled := true
		for _, done := range x.Steps {
			handled = handled && done
		}
		out.Intrusions = append(out.Intrusions, llm.ChatIntrusion{ID: x.ID, Incident: x.Incident, Host: x.Host, IP: x.IP, At: chatTime(x.At), Handled: handled, TriedOn: x.SeenOn, FromServer: x.FromServer})
	}
	out.About = r.about(home)
	for _, in := range home.Incidents {
		if len(in.Intrusions) > 1 {
			out.Incidents = append(out.Incidents, llm.ChatIncident{ID: in.ID, Linked: in.Why})
		}
	}
	for _, x := range home.Decoys {
		out.Decoys = append(out.Decoys, llm.ChatDecoy{Kind: chatDecoys[x.Kind], Host: x.Host, Used: x.Used})
	}
	for i, a := range home.Alerts {
		if i == maxChatFactAlerts {
			break
		}
		fact := llm.ChatAlert{ID: a.ID, Urgency: a.Urgency, Host: a.Host, Rule: a.Rule, Title: a.Raw}
		if alertHasAccount(a.Rule) {
			fact.User = a.Vars["u"]
		}
		out.Alerts = append(out.Alerts, fact)
	}
	for _, s := range home.Servers {
		if s.Why != "" {
			out.NotChecked = append(out.NotChecked, llm.ChatGap{Kind: core.SourceKindTarget, ID: s.ID, Name: s.Name, Why: s.Why})
			continue
		}
		srv := llm.ChatServer{ID: s.ID, Name: s.Name, OS: s.OS, NotRead: s.Unread, Login: r.loginTo(s.ID)}
		for _, p := range s.Open {
			srv.Open = append(srv.Open, strings.TrimPrefix(p.Name, "p:")+" "+strconv.Itoa(p.Port))
		}
		out.Servers = append(out.Servers, srv)
	}
	if out.Honeypots = home.Honeypots.Summary(); out.Honeypots != nil {
		out.Honeypots.Read = chatTime(out.Honeypots.Read)
		for i := range out.Honeypots.Notable {
			s := &out.Honeypots.Notable[i]
			s.First, s.Last = chatTime(s.First), chatTime(s.Last)
		}
	}
	for _, m := range home.Missed {
		out.NotChecked = append(out.NotChecked, llm.ChatGap{Kind: m.Kind, ID: m.ID, Why: m.Why})
	}
	r.seen = map[string]any{"decoys": out.Decoys, "intrusions": out.Intrusions}
	if out.Honeypots != nil {
		r.seen["honeypots"] = out.Honeypots.Servers
	}
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if ch := r.c.findLocked(r.id); ch != nil {
		// Messages from before a restart carry names that have no placeholder any more.
		for _, m := range ch.Messages[min(r.c.knownFrom[r.id], len(ch.Messages)):] {
			if m.Text == nil || m.Text.Raw == "" {
				continue
			}
			from := "kyuu"
			if m.Kind == dashboard.ChatKindMe {
				from = "person"
			}
			out.History = append(out.History, llm.ChatTurn{From: from, Text: m.Text.Raw})
		}
		if n := len(out.History); n > 0 {
			last := n - 1 // the message being answered. What the specialists report now comes after it.
			for last > 0 && out.History[last].From != "person" {
				last--
			}
			out.History = out.History[max(0, last-maxChatHistory):last]
		}
	}
	out.Reports = r.reports
	out.Code, out.Guard, out.Report = r.takesCode(), r.guards(), r.c.cfg.Abuse != nil
	return out
}

// canLook says whether there is a server that a specialist can look at.
func (r *chatRun) canLook() bool {
	return r.c.cfg.Config != nil && slices.ContainsFunc(r.c.cfg.Config.Targets, func(t core.TargetConfig) bool { return r.loginTo(t.ID) != "" })
}

// loginTo says how KYUU gets into a server, or nothing when it only has files about it.
func (r *chatRun) loginTo(id string) string {
	if r.c.cfg.Config == nil {
		return ""
	}
	for _, t := range r.c.cfg.Config.Targets {
		if t.ID != id && t.Name != id {
			continue
		}
		switch t.Type {
		case core.TargetTypeSSH:
			return "SSH key, read-only account " + firstNonEmpty(t.SSHUser, collectors.DefaultSSHCollectorUser)
		case core.TargetTypeLocal:
			return "KYUU runs on it"
		}
	}
	return ""
}

// explain adds the AI's comment under a result KYUU already stated from its own data.
func (r *chatRun) explain(ctx context.Context, home dashboard.HomeResponse) {
	if d := r.conclude(ctx, home, false); d.Answer != "" {
		r.tell(d.Answer, "")
	}
}

// reload adds what this run did. Without an answer of the store, the AI explains what was known before.
func (r *chatRun) reload(ctx context.Context, home dashboard.HomeResponse) dashboard.HomeResponse {
	if now, err := r.c.cfg.Home(ctx); err == nil {
		return now
	}
	return home
}

// conclude lets the AI answer from the result. With more, it may name further tasks instead.
func (r *chatRun) conclude(ctx context.Context, home dashboard.HomeResponse, more bool) llm.ChatDecision {
	if r.ai == nil || ctx.Err() != nil {
		return llm.ChatDecision{}
	}
	r.takeMore()
	r.stage("gSum")
	level := r.answerer()
	r.thinks(level)
	d, err := r.ai.Explain(ctx, r.text, chatLanguage(r.lang), r.facts(home), level, more)
	if err != nil {
		if ctx.Err() == nil {
			r.aiFailed(err)
		}
		return llm.ChatDecision{}
	}
	r.usedAI = true
	return d
}

/* ---------- Topics ---------- */

func (r *chatRun) top(home dashboard.HomeResponse) {
	x, open := openIntrusion(home, r.about(home))
	switch {
	case open:
		r.sayIntrusion(x, home)
	case len(home.Alerts) > 0:
		r.sayAlert(home.Alerts[0], "alerts")
	default:
		r.sayClean(home, true)
		return
	}
	r.sayMissed(home)
}

func (r *chatRun) intrusions(home dashboard.HomeResponse) {
	if x, ok := openIntrusion(home, r.about(home)); ok {
		r.sayIntrusion(x, home)
		return
	}
	if home.Audit == "" {
		r.say(copyText("lNoIntr"), "")
	}
	r.sayMissed(home)
}

// sayClean says that there is no problem, as far as the last audit could tell. whole is false when the person asked
// about a part.
func (r *chatRun) sayClean(home dashboard.HomeResponse, whole bool) {
	key := "lClean"
	if !whole {
		key = "lCleanPart"
	}
	switch missed := r.sayMissed(home); {
	case !missed:
		r.say(copyText(key), "")
	case home.Checked > 0:
		r.say(copyText("lRest"), "")
	}
	partly := 0
	for _, s := range home.Servers {
		if len(s.Unread) > 0 {
			partly++
		}
	}
	if partly > 0 {
		r.say(copyText("unreadOn", "n", strconv.Itoa(partly)), "assets")
	}
}

// sayMissed says why there are no results, or what the last audit could not read. It returns false after an audit
// that read every source.
func (r *chatRun) sayMissed(home dashboard.HomeResponse) bool {
	switch home.Audit {
	case dashboard.AuditNone:
		r.say(copyText("lNone"), "")
		return true
	case dashboard.AuditRunning:
		r.say(copyText("lFirst"), "")
		return true
	case dashboard.AuditFailed:
		r.say(copyText("lFailed"), "")
		return true
	}
	var ids []string
	for _, s := range home.Servers {
		if s.Why != "" {
			ids = append(ids, s.ID)
		}
	}
	for _, m := range home.Missed {
		ids = append(ids, m.ID)
	}
	if len(ids) == 0 {
		return false
	}
	r.say(copyText("uMissed", "hosts", strings.Join(ids, ", ")), "assets")
	return true
}

func (r *chatRun) sayIntrusion(x dashboard.HomeIntrusion, home dashboard.HomeResponse) {
	r.say(copyText("lIntrFound", "host", x.Host, "n", strconv.Itoa(len(home.Alerts))), "intrusions")
}

func (r *chatRun) sayAlert(a dashboard.HomeAlert, link string) {
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: copyText("lTop"), Alert: a.ID, Link: link})
}

// check sends the specialists that the work names, and once more when the result leaves the request open.
func (r *chatRun) check(ctx context.Context, home dashboard.HomeResponse, work chatWork) error {
	servers := !work.only(agents.RoleCode, agents.RoleGuard, agents.RoleReport) // the others need what an audit read
	if servers && r.c.cfg.RunAuditFn == nil && !hasAuditSources(r.c.cfg.Config) {
		r.say(copyText("noServers"), "assets")
		return nil
	}
	if servers && (work.scan || home.Audit != "") {
		r.agent(chatRoleLead, dashboard.ChatAgentWork, chatToolAudit)
		if err := r.c.audit(ctx); err != nil {
			return err
		}
		var err error
		if home, err = r.c.cfg.Home(ctx); err != nil {
			return err
		}
	}
	all := work
	for round := 1; ; round++ {
		if len(work.tasks) > 0 {
			r.judged = true // what they found is
			if err := r.send(ctx, home, work); err != nil {
				return err
			}
			var err error
			if home, err = r.c.cfg.Home(ctx); err != nil { // evidence adds findings
				return err
			}
		}
		if work.which {
			r.say(copyText("lWhich", "hosts", strings.Join(serverIDs(home), ", ")), "")
			if len(work.tasks) == 0 {
				return nil
			}
		}
		d := r.conclude(ctx, home, round < maxChatRounds)
		if err := ctx.Err(); err != nil {
			return err
		}
		if work = r.planned(d, home, all.tasks); len(work.tasks) > 0 {
			all.tasks = append(all.tasks, work.tasks...)
			if work.server != all.server {
				all.server = ""
			}
			continue
		}
		if d.Answer == "" {
			d = r.conclude(ctx, home, false)
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		r.sayFound(home, all)
		link := ""
		if r.letters {
			link = "protection"
		}
		if d.Answer != "" {
			r.tell(d.Answer, link)
		}
		return nil
	}
}

// send runs the specialists over what the last audit read. Forensics reads its server again.
func (r *chatRun) send(ctx context.Context, home dashboard.HomeResponse, work chatWork) error {
	seen := onServer(home, work.server)
	spec := agents.TargetSpec{
		Raw:          chatFleetTarget,
		TargetID:     chatFleetTarget,
		Kind:         agents.TargetKindDomain,
		Host:         chatFleetTarget,
		Capabilities: []agents.CollectionLevel{agents.LevelL0External},
		Config:       r.c.cfg.Config,
	}
	var evidence *chatForensics
	var provider agents.ForensicsProvider
	var noEvidence *dashboard.ChatText
	from := ""
	if work.server == "" {
		spec.ExpandedHosts = serverIDs(home)
	} else {
		var reachable bool
		spec, reachable = chatTargetSpec(r.c.cfg.Config, work.server, work.server)
		from = spec.TargetID
		switch {
		case !reachable || !work.has(agents.RoleForensics):
		case onlyChecks(spec):
			noEvidence = copyText("uNoSealHere", "host", work.server)
			if r.ai == nil { // the AI has other ways to look at the server
				r.say(noEvidence, "")
				work = work.without(agents.RoleForensics)
			}
		default:
			evidence = &chatForensics{V4ForensicsProvider: r.c.forensics()}
			provider = evidence
		}
	}
	facts, err := r.c.cfg.Store.ListFacts(ctx, from, "")
	if err != nil {
		return err
	}
	// Facts stay after a server got another name or left.
	gone, err := r.c.cfg.Store.Uncovered(ctx)
	if err != nil {
		return err
	}
	facts = slices.DeleteFunc(facts, func(f core.Fact) bool { return slices.Contains(gone, f.TargetID) })
	results := homeResults(seen)
	results["forensics"] = func() *dashboard.ChatText { return cmp.Or(noEvidence, evidence.traces()) }
	if look := work.without(agents.RoleResponse); len(look.tasks) > 0 {
		report, err := r.mission(ctx, agents.MissionRequest{InitialMode: agents.ModePostureDefense, Tasks: look.tasks}, spec, facts, provider, results)
		if err != nil {
			return err
		}
		if _, err = r.keepEvidence(ctx, report); err != nil {
			return err
		}
	}
	fixes := 0
	for _, a := range seen.Alerts {
		if len(a.Commands) > 0 {
			fixes++
		}
	}
	// The commands come with the alerts. Response goes only when there are some.
	if fixes > 0 && work.has(agents.RoleResponse) {
		r.team(nil, "response")
		r.report("response", copyText("uPlan", "n", strconv.Itoa(fixes)))
	}
	return nil
}

// keepEvidence stores what forensics found, so that it shows up as alerts.
func (r *chatRun) keepEvidence(ctx context.Context, report *agents.MissionReport) ([]core.Finding, error) {
	var found []core.Finding
	for _, f := range report.Findings {
		if strings.HasPrefix(f.RuleID, "forensics.") {
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	run := store.Run{Kind: store.RunMission, Version: r.c.cfg.Global.versionString(), Time: r.c.now(), Keep: func(core.Finding, time.Time) bool { return true }}
	if _, err := r.c.cfg.Store.UpsertRunFindings(ctx, found, run); err != nil {
		return nil, fmt.Errorf("app: store evidence findings: %w", err)
	}
	return found, nil
}

// sayFound states the result from KYUU's own data, for the part that the specialists looked at.
func (r *chatRun) sayFound(home dashboard.HomeResponse, work chatWork) {
	seen := onServer(home, work.server)
	whole := work.has(agents.RoleSurface) && work.has(agents.RoleIdentity)
	if x, open := openIntrusion(seen, ""); open && (whole || work.has(agents.RoleForensics)) {
		r.sayIntrusion(x, seen)
		r.sayMissed(seen)
		return
	}
	var alerts []dashboard.HomeAlert
	urgent := 0
	for _, a := range seen.Alerts {
		if whole || work.covers(a.Rule) {
			alerts = append(alerts, a)
			if a.Urgency == "now" {
				urgent++
			}
		}
	}
	if len(alerts) > 0 && (whole || urgent > 0 || r.ai == nil) { // the AI speaks of the others when they matter
		r.say(copyText("lFound", "n", strconv.Itoa(len(alerts)), "m", strconv.Itoa(urgent)), "alerts")
		if !whole && r.ai == nil { // nobody else will name them
			for _, a := range alerts[:min(len(alerts), maxManualFixes)] {
				r.sayAlert(a, "")
			}
		}
		r.sayMissed(seen)
		return
	}
	if len(alerts) > 0 {
		r.sayMissed(seen)
		return
	}
	if work.has(agents.RoleSurface) || work.has(agents.RoleIdentity) {
		r.sayClean(seen, whole && work.server == "")
	}
}

// audit scans every source. The ones that it could not read are in the home data after it.
func (c *dashboardChat) audit(ctx context.Context) error {
	if c.cfg.RunAuditFn != nil {
		return c.cfg.RunAuditFn(ctx)
	}
	if !hasAuditSources(c.cfg.Config) {
		return errors.New("no servers configured in kyuu.yaml")
	}
	g := c.cfg.Global
	g.Stdout, g.Stderr, g.NonInteractive = io.Discard, io.Discard, true
	_, err := RunAuditWithConfig(ctx, g, c.cfg.Config, AuditOptions{NoNotify: true, Quiet: true, Unexplained: true})
	if c.cfg.Explain != nil {
		c.cfg.Explain()
	}
	var partial *PartialAuditError
	if errors.As(err, &partial) {
		return nil
	}
	return err
}

// homeResults says what each agent found, in the numbers the console pages show.
func homeResults(home dashboard.HomeResponse) map[string]func() *dashboard.ChatText {
	open, decoys := 0, 0
	for _, s := range home.Servers {
		open += len(s.Open)
	}
	decoys = len(home.Decoys)
	noAI := func() *dashboard.ChatText { return copyText("lNoAI") }
	return map[string]func() *dashboard.ChatText{
		"code":     noAI,
		"guard":    noAI,
		"report":   noAI,
		"surface":  func() *dashboard.ChatText { return copyText("uNet", "n", strconv.Itoa(open)) },
		"identity": func() *dashboard.ChatText { return copyText("uAcc", "n", strconv.Itoa(home.Checked)) },
		"deception": func() *dashboard.ChatText {
			if decoys == 0 {
				return copyText("uNoTrap")
			}
			return copyText("uTrap", "n", strconv.Itoa(decoys))
		},
	}
}

// respond handles the open attacks of one incident, server by server: evidence first, then the blocks kyuu.yaml allows.
func (r *chatRun) respond(ctx context.Context, home dashboard.HomeResponse, attacks []dashboard.HomeIntrusion, work chatWork) error {
	var hosts []string
	on := make(map[string][]dashboard.HomeIntrusion)
	for _, x := range attacks {
		if on[x.Host] == nil {
			hosts = append(hosts, x.Host)
		}
		on[x.Host] = append(on[x.Host], x)
	}
	var actions []core.EnforcementRecord
	for _, host := range hosts {
		done, err := r.respondOn(ctx, home, host, on[host], work)
		if err != nil {
			return err
		}
		actions = append(actions, done...)
	}
	if len(actions) > 0 {
		r.report("response", copyText("uActs", "n", strconv.Itoa(len(oneForEach(actions)))))
	} else {
		r.agent("response", dashboard.ChatAgentDone, "")
	}
	pending, active := countActions(actions)
	switch {
	case pending > 0:
		r.say(copyText("lAsk"), "")
	case active > 0:
		r.say(copyText("lActed", "host", strings.Join(hosts, ", ")), "intrusions")
	case !home.Blocking.Enabled || home.Blocking.Mode == string(containment.ModeObserve):
		r.say(copyText("lNoAct"), "intrusions")
	case r.undone:
		r.say(copyText("lUndone"), "intrusions")
	default:
		r.say(copyText("lByHand"), "intrusions")
	}
	r.showActions(actions)
	r.explain(ctx, r.reload(ctx, home))
	return nil
}

// respondOn handles the attacks on one server and returns the blocks.
func (r *chatRun) respondOn(ctx context.Context, home dashboard.HomeResponse, host string, attacks []dashboard.HomeIntrusion, work chatWork) ([]core.EnforcementRecord, error) {
	st := r.c.cfg.Store
	alerts, events, err := r.c.decoyUses(ctx, attacks)
	if err != nil || len(alerts) == 0 {
		return nil, err
	}
	targetID := alerts[0].Trap.TargetID
	spec, reachable := chatTargetSpec(r.c.cfg.Config, targetID, host)
	facts, err := st.ListFacts(ctx, spec.TargetID, "")
	if err != nil {
		return nil, err
	}

	for _, x := range attacks[:min(len(attacks), maxToldAttacks)] {
		text := copyText("uLure", "ip", x.IP)
		switch {
		case x.FromServer != "":
			text = attackText("iFirst", x)
		case x.SeenOn != "":
			text = copyText("uLogin", "ip", x.IP, "host", x.Host, "on", x.SeenOn)
		case x.Decoy == "dEnv":
			text = copyText("uDecoy", "ip", x.IP, "file", x.File)
		}
		r.say(text, "")
	}

	// Evidence comes before any block. The accounts of the server matter once somebody was on it.
	need := chatWork{server: spec.TargetID, tasks: []agents.SpecialistTask{{Agent: agents.RoleForensics}}}
	seen := onServer(home, host)
	var noEvidence *dashboard.ChatText
	if reachable && onlyChecks(spec) {
		noEvidence = copyText("uNoSealHere", "host", host)
		r.say(noEvidence, "")
	}
	if len(facts) > 0 && seen.Checked > 0 {
		need.tasks = append(need.tasks, agents.SpecialistTask{Agent: agents.RoleIdentity})
	}
	need.add(work.tasks)
	if noEvidence != nil && (r.ai == nil || !work.has(agents.RoleForensics)) { // the AI has other ways to look at the server
		need = need.without(agents.RoleForensics)
	}
	var evidence *chatForensics
	var provider agents.ForensicsProvider
	if reachable && noEvidence == nil {
		evidence = &chatForensics{V4ForensicsProvider: r.c.forensics()}
		provider = evidence
	}
	results := homeResults(seen)
	results["forensics"] = func() *dashboard.ChatText {
		if evidence != nil && evidence.captured.Load() && evidence.sealed.Load() {
			return copyText("uSealed")
		}
		return cmp.Or(noEvidence, evidence.none())
	}
	var found []core.Finding
	if len(need.tasks) > 0 {
		report, err := r.mission(ctx, agents.MissionRequest{
			InitialMode:   agents.ModeEmergencyIR,
			InitialAlerts: alerts,
			TrapEvents:    events,
			Tasks:         need.tasks,
		}, spec, facts, provider, results)
		if err != nil {
			return nil, err
		}
		if found, err = r.keepEvidence(ctx, report); err != nil {
			return nil, err
		}
	}

	r.team(nil, "response")
	r.agent("response", dashboard.ChatAgentWork, "")
	rt := r.c.cfg.EnforceRT
	if rt == nil {
		return nil, nil
	}
	cands, err := r.c.blocksFor(ctx, alerts)
	if err != nil {
		return nil, err
	}
	cands = append(cands, containment.CandidatesFromFindings(attributeForensicFindings(r.c.cfg.Config.Targets, spec.TargetID, host, found), rt.candidateContext(ctx))...)
	return r.enforce(ctx, cands)
}

// decoyUses returns every use that belongs to the intrusions, newest first.
func (c *dashboardChat) decoyUses(ctx context.Context, attacks []dashboard.HomeIntrusion) ([]core.IntrusionAlert, []core.TrapTriggerEvent, error) {
	st := c.cfg.Store
	decoys, err := st.ListTraps(ctx, "", false)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]core.IssuedTrap, len(decoys)*2)
	for _, t := range decoys {
		byID[t.TokenID] = t
	}
	for _, t := range decoys {
		byID[t.ID] = t
	}
	all, err := st.ListTrapEvents(ctx, store.TrapEventFilter{ExcludeSelfTest: true})
	if err != nil {
		return nil, nil, err
	}
	var alerts []core.IntrusionAlert
	var events []core.TrapTriggerEvent
	for _, ev := range all {
		trap, ok := byID[ev.TrapID]
		if !ok {
			trap = byID[ev.TokenID]
		}
		if _, _, id, ok := dashboard.DecoyUse(ev, trap); !ok || !slices.ContainsFunc(attacks, func(x dashboard.HomeIntrusion) bool { return x.ID == id }) {
			continue
		}
		alerts = append(alerts, traps.BuildIntrusionAlert(trap, ev))
		events = append(events, ev)
	}
	return alerts, events, nil
}

// fix applies what enforcement can do and lists the commands for the rest.
func (r *chatRun) fix(ctx context.Context, home dashboard.HomeResponse) error {
	if len(home.Alerts) == 0 {
		r.sayClean(home, true)
		return nil
	}
	r.team(nil, "response")
	r.agent("response", dashboard.ChatAgentWork, "")
	findings, err := r.c.cfg.Store.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return err
	}
	actions, err := r.enforceFindings(ctx, findings)
	if err != nil {
		return err
	}
	var manual, others []dashboard.HomeAlert // others have no command, and the page says what to do instead
	for _, a := range home.Alerts {
		if len(a.Commands) > 0 {
			manual = append(manual, a)
		} else {
			others = append(others, a)
		}
	}
	switch fixes := len(manual); {
	case len(actions) > 0:
		r.report("response", copyText("uActs", "n", strconv.Itoa(len(actions))))
	case fixes > 0:
		r.report("response", copyText("uPlan", "n", strconv.Itoa(fixes)))
	default:
		r.agent("response", dashboard.ChatAgentDone, "")
	}
	pending, active := countActions(actions)
	rest := "lManual"
	switch {
	case pending > 0:
		r.say(copyText("lAsk"), "")
	case active > 0:
		r.say(copyText("lBlocked"), "protection")
	default:
		rest = "lNothing"
	}
	r.showActions(actions)
	r.say(copyText(rest), "")
	manual = append(manual, others...)
	for i, a := range manual[:min(len(manual), maxManualFixes)] {
		link := ""
		if i == min(len(manual), maxManualFixes)-1 {
			link = "alerts"
		}
		r.sayAlert(a, link)
	}
	r.sayMissed(home)
	r.explain(ctx, r.reload(ctx, home))
	return nil
}

// alert handles one alert.
func (r *chatRun) alert(ctx context.Context, home dashboard.HomeResponse, id string) error {
	var a dashboard.HomeAlert
	for _, x := range home.Alerts {
		if x.ID == id {
			a = x
		}
	}
	if a.ID == "" {
		r.say(copyText("alertGone"), "alerts")
		return nil
	}
	findings, err := r.c.cfg.Store.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return err
	}
	var one []core.Finding
	for _, f := range findings {
		if f.ShortID() == id {
			one = append(one, f)
		}
	}
	r.team(nil, "response")
	r.agent("response", dashboard.ChatAgentWork, "")
	actions, err := r.enforceFindings(ctx, one)
	if err != nil {
		return err
	}
	if len(actions) > 0 {
		r.report("response", copyText("uActs", "n", strconv.Itoa(len(actions))))
		pending, active := countActions(actions)
		switch {
		case pending > 0:
			r.say(copyText("lAsk"), "")
		case active > 0:
			r.say(copyText("lBlocked"), "protection")
		}
		r.showActions(actions)
	} else if len(a.Commands) > 0 {
		r.report("response", copyText("uPlan", "n", "1"))
	} else {
		r.agent("response", dashboard.ChatAgentDone, "")
	}
	if len(a.Commands) > 0 {
		r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: copyText("lFix", "host", a.Host), Alert: a.ID})
	} else {
		r.sayAlert(a, "alerts")
	}
	only := home
	only.Alerts = []dashboard.HomeAlert{a}
	r.explain(ctx, only)
	return nil
}

/* ---------- Enforcement ---------- */

func (r *chatRun) enforceFindings(ctx context.Context, findings []core.Finding) ([]core.EnforcementRecord, error) {
	rt := r.c.cfg.EnforceRT
	if rt == nil {
		return nil, nil
	}
	return r.enforce(ctx, containment.CandidatesFromFindings(findings, rt.candidateContext(ctx)))
}

// enforce runs candidates through the classifier and returns the latest record of each. An action that
// was already queued or applied counts too.
func (r *chatRun) enforce(ctx context.Context, cands []containment.Candidate) ([]core.EnforcementRecord, error) {
	rt := r.c.cfg.EnforceRT
	if len(cands) == 0 {
		return nil, nil
	}
	rep, err := rt.enforcer.Process(ctx, cands)
	if err != nil {
		return nil, err
	}
	fresh := make(map[string]bool, len(rep.Outcomes))
	for _, o := range rep.Outcomes {
		fresh[o.Record.ID] = true
	}
	r.agent("response", dashboard.ChatAgentWork, chatToolEnforce)
	var out []core.EnforcementRecord
	for _, c := range cands {
		recs, err := rt.enforcer.List(ctx, core.EnforcementFilter{Key: c.Key, Limit: 1})
		if err != nil {
			return nil, err
		}
		if len(recs) == 0 || len(out) == chatActionsPerPage {
			continue
		}
		switch rec := recs[0]; {
		case rec.Status == core.EnforcementPending, rec.Open(), fresh[rec.ID]:
			out = append(out, rec)
		case rec.Status == core.EnforcementRolledBack, rec.Status == core.EnforcementRejected:
			r.undone = true
		}
	}
	return out, nil
}

func countActions(recs []core.EnforcementRecord) (pending, active int) {
	for _, rec := range oneForEach(recs) {
		switch rec.Status {
		case core.EnforcementPending:
			pending++
		case core.EnforcementActive, core.EnforcementApplying:
			active++
		}
	}
	return pending, active
}

// oneForEach leaves one action of each question: the one that waits for an answer, or else the one in effect.
func oneForEach(recs []core.EnforcementRecord) []core.EnforcementRecord {
	rank := func(r core.EnforcementRecord) int {
		return slices.Index([]core.EnforcementStatus{core.EnforcementApplying, core.EnforcementActive, core.EnforcementPending}, r.Status)
	}
	var out []core.EnforcementRecord
	for _, rec := range recs {
		i := slices.IndexFunc(out, func(r core.EnforcementRecord) bool { return r.Question() == rec.Question() })
		if i < 0 {
			out = append(out, rec)
		} else if rank(rec) > rank(out[i]) {
			out[i] = rec
		}
	}
	return out
}

func (r *chatRun) showActions(recs []core.EnforcementRecord) {
	recs = oneForEach(recs)
	r.edit(func(ch *dashboard.Chat) {
		known := make(map[string]bool, len(ch.Actions))
		for _, id := range ch.Actions {
			known[id] = true
		}
		for _, rec := range recs {
			if !known[rec.ID] {
				ch.Actions = append(ch.Actions, rec.ID)
			}
			r.c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindAction, Action: rec.ID})
		}
	})
}

/* ---------- The agent team ---------- */

// mission runs the agents over facts KYUU already holds and mirrors their progress into the conversation.
func (r *chatRun) mission(
	ctx context.Context,
	req agents.MissionRequest,
	spec agents.TargetSpec,
	facts []core.Fact,
	evidence agents.ForensicsProvider,
	results map[string]func() *dashboard.ChatText,
) (*agents.MissionReport, error) {
	cfg := r.c.cfg
	clock := cfg.Global.nowUTC
	rules, cleanup, err := newV4RuleAuditProvider(cfg.Config, nil, cfg.Vault, cfg.Global.HTTPClient, cfg.Global.ExtraPlugins, clock)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	var client llm.Client
	if r.ai != nil {
		client = r.ai.Client
	}

	goals, by := make(map[string]string, len(req.Tasks)), make(map[string]*dashboard.ChatBy, len(req.Tasks))
	for i, t := range req.Tasks {
		goals[string(t.Agent)] = t.Objective
		if r.ai != nil {
			by[string(t.Agent)] = r.c.by(r.engine, r.c.choice(r.engine, t.Level), r.ai.Client.Model())
		}
		if t.Objective == "" {
			req.Tasks[i].Objective = r.text
		}
	}
	announced := make(map[string]bool)
	reported := make(map[string]bool)
	onTrace := func(ev agents.TraceEvent) {
		role := string(ev.Agent)
		if ev.Agent == agents.RoleCommander {
			role = chatRoleLead
		}
		switch ev.Kind {
		case agents.TraceDAGPlanned, agents.TraceDAGReplanned:
			var fresh []string
			for _, name := range strings.Split(ev.Details["agents"], ",") {
				if name != "" && !announced[name] {
					announced[name] = true
					fresh = append(fresh, name)
				}
			}
			if len(fresh) > 0 {
				r.team(goals, fresh...)
			}
		case agents.TraceAgentStarted:
			r.agent(role, dashboard.ChatAgentWork, "")
			r.edit(func(ch *dashboard.Chat) {
				a := ch.Agents[role]
				if goals[role] != "" {
					a.Text = &dashboard.ChatText{Raw: goals[role]}
				}
				if role != chatRoleLead {
					a.By = by[role]
				}
				ch.Agents[role] = a
			})
		case agents.TraceToolCalled:
			r.edit(func(ch *dashboard.Chat) {
				a := ch.Agents[role]
				a.Now = &dashboard.ChatStep{Tool: ev.Tool, Look: ev.Details["look"], Server: ev.Details["server"], Arg: ev.Details["arg"]}
				ch.Agents[role] = a
			})
		case agents.TraceToolResult:
			if ev.Details["status"] == "ok" {
				r.agent(role, dashboard.ChatAgentWork, ev.Tool)
			}
		case agents.TraceAgentCompleted:
			switch text := results[role]; {
			case text == nil:
			case reported[role]: // a second pass after a re-plan
				r.agent(role, dashboard.ChatAgentDone, "")
			default:
				reported[role] = true
				result := text()
				// An agent that worked with the AI answered its task in words.
				if ev.Details["mode"] == "llm_react" && ev.Summary != "" {
					limit := maxChatReportRunes
					if ev.Agent == agents.RoleCode {
						limit = maxChatCodeRunes
					}
					result = &dashboard.ChatText{Raw: cutRunes(ev.Summary, limit)}
					r.reports = append(r.reports, llm.ChatReport{Agent: role, Text: result.Raw})
				}
				r.report(role, result)
			}
		}
	}
	if slices.ContainsFunc(req.Tasks, func(t agents.SpecialistTask) bool { return t.Agent == agents.RoleCode }) {
		if err := r.copyCode(ctx); err != nil {
			return nil, err
		}
		defer func() { _ = r.code.Close(); r.code = nil }()
	}
	var lookProv agents.LookProvider
	if lp := newLookProvider(cfg.Config, cfg.Ledger, V4ProviderOptions{Store: cfg.Store, Vault: cfg.Vault, HTTPClient: cfg.Global.HTTPClient}, clock); lp != nil {
		lookProv = lp
	}
	orchestra := agents.OrchestratorConfig{
		LLM:    r.llmCfg,
		Client: client,
		Providers: agents.Providers{
			Target:    storedFacts{spec: spec, facts: facts},
			Rules:     rules,
			Forensics: evidence,
			Deception: decoyAdvice{callbackURL: cfg.Config.Serve.CanaryCallbackURL},
			Look:      lookProv,
			Lent:      r.lent,
			Permit:    r.permit,
		},
		Store:   cfg.Store,
		Vault:   cfg.Vault,
		Ledger:  cfg.Ledger,
		Clock:   clock,
		OnTrace: onTrace,
	}
	if r.ai != nil {
		orchestra.Redactor = r.ai.Redactor
		req.Language = chatLanguage(r.lang)
		if r.seen != nil {
			var err error
			if req.Known, err = r.ai.Redactor.JSON(r.seen); err != nil {
				return nil, err
			}
		}
	}
	orch := agents.NewOrchestrator(orchestra)
	req.Target = spec.Raw
	req.CallbackURL = cfg.Config.Serve.CanaryCallbackURL
	req.ContainmentMode = string(containment.ModeObserve)
	req.Now = clock()
	report, err := orch.RunMission(ctx, req)
	if err != nil {
		return nil, err
	}
	// An agent that gave up leaves no completion event. The one for evidence knows why.
	r.edit(func(ch *dashboard.Chat) {
		for role, a := range ch.Agents {
			if role != chatRoleLead && a.State == dashboard.ChatAgentWork && results[role] != nil {
				a.State = dashboard.ChatAgentFail
				if role == string(agents.RoleForensics) {
					a.Text = results[role]()
					r.c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindUpdate, Role: role, Text: a.Text})
				}
				ch.Agents[role] = a
			}
		}
	})
	return report, nil
}

// storedFacts serves the facts of the latest audit. The agents never open a connection of their own.
type storedFacts struct {
	spec  agents.TargetSpec
	facts []core.Fact
}

func (p storedFacts) ResolveTarget(context.Context, string) (agents.TargetSpec, error) {
	return p.spec, nil
}

func (p storedFacts) CollectL0(context.Context, agents.TargetSpec) ([]core.Fact, error) {
	return p.facts, nil
}

func (p storedFacts) CollectL1(context.Context, agents.TargetSpec) ([]core.Fact, error) {
	return p.facts, nil
}

func (p storedFacts) DiscoverTopology(_ context.Context, _ agents.TargetSpec, facts []core.Fact) (agents.AssetGraph, error) {
	return convertAssetGraphToAgents(target.DiscoverTopology(target.Spec{Raw: p.spec.Raw, TargetID: p.spec.TargetID, Host: p.spec.Host}, facts)), nil
}

// decoyAdvice proposes decoys without issuing any.
type decoyAdvice struct{ callbackURL string }

func (p decoyAdvice) PlanDeception(_ context.Context, req agents.DeceptionPlanRequest) (agents.DeceptionPlanResult, error) {
	candidates := traps.RecommendTraps(req.Findings, req.Facts)
	return agents.DeceptionPlanResult{Candidates: candidates, Proposals: decoyProposalsFromCandidates(candidates, p.callbackURL)}, nil
}

// chatForensics remembers whether real evidence was read and sealed, and what it showed.
type chatForensics struct {
	*V4ForensicsProvider
	captured, sealed, partly atomic.Bool
	found                    atomic.Int32
	why                      atomic.Value // why nothing was read, as a name of wording.MissReason
}

// none says that there is no evidence, and why.
func (p *chatForensics) none() *dashboard.ChatText {
	if p != nil {
		if why, ok := p.why.Load().(string); ok && why != "other" {
			return copyText("uNoSealWhy", "code", why)
		}
	}
	return copyText("uNoSeal")
}

// traces says what the evidence shows when nobody had reported an intrusion.
func (p *chatForensics) traces() *dashboard.ChatText {
	switch {
	case p == nil || !p.captured.Load():
		return p.none()
	case p.found.Load() > 0:
		return copyText("uTraces", "n", strconv.Itoa(int(p.found.Load())))
	case p.partly.Load():
		return copyText("uSomeTraces")
	default:
		return copyText("uNoTraces")
	}
}

func (p *chatForensics) AnalyzeSnapshot(ctx context.Context, snap agents.ForensicSnapshotSummary, findings []core.Finding, events []core.TrapTriggerEvent) (agents.ForensicAnalysis, error) {
	out, err := p.V4ForensicsProvider.AnalyzeSnapshot(ctx, snap, findings, events)
	if err == nil {
		p.found.Store(int32(len(out.Findings)))
	}
	return out, err
}

func (p *chatForensics) CaptureSnapshot(ctx context.Context, spec agents.TargetSpec) (agents.ForensicSnapshotSummary, error) {
	snap, err := p.V4ForensicsProvider.CaptureSnapshot(ctx, spec)
	if err != nil {
		p.why.Store(wording.MissReason(err.Error()))
		return snap, err
	}
	p.captured.Store(true)
	p.partly.Store(len(snap.Unread) > 0)
	return snap, nil
}

func (p *chatForensics) SealEvidenceBundle(ctx context.Context, req agents.SealBundleRequest) (agents.ForensicBundleSummary, error) {
	if !p.captured.Load() {
		return agents.ForensicBundleSummary{}, errors.New("app: no evidence was read from the server")
	}
	out, err := p.V4ForensicsProvider.SealEvidenceBundle(ctx, req)
	if err == nil {
		p.sealed.Store(true)
	}
	return out, err
}

func (c *dashboardChat) forensics() *V4ForensicsProvider {
	return &V4ForensicsProvider{
		OutputDir:    chatForensicsDir(c.cfg.Config),
		Vault:        c.cfg.Vault,
		Ledger:       c.cfg.Ledger,
		HTTPClient:   c.cfg.Global.HTTPClient,
		SSHCollector: buildV4SSHCollector(V4ProviderOptions{Vault: c.cfg.Vault, HTTPClient: c.cfg.Global.HTTPClient}, c.cfg.Global.nowUTC),
		Clock:        c.cfg.Global.nowUTC,
		Config:       c.cfg.Config,
	}
}

func chatForensicsDir(cfg *core.Config) string {
	base := ".kyuu"
	if db := strings.TrimSpace(cfg.Storage.DBPath); db != "" {
		base = filepath.Dir(db)
	}
	return filepath.Join(base, "forensics")
}

// onlyChecks reports whether the login of KYUU on a server runs its checks and nothing else, like the account that kyuu init
// and the page set up. No evidence comes that way.
func onlyChecks(spec agents.TargetSpec) bool {
	return spec.Kind == agents.TargetKindSSH && (spec.SSHUser == "" || spec.SSHUser == collectors.DefaultSSHCollectorUser)
}

// chatTargetSpec finds the configured server behind a decoy. ok is false when KYUU has no way to read it.
func chatTargetSpec(cfg *core.Config, targetID, host string) (agents.TargetSpec, bool) {
	id := configuredTargetFor(cfg.Targets, targetID, host)
	if id == "" {
		id = configuredTargetFor(cfg.Targets, host, host)
	}
	for _, t := range cfg.Targets {
		if t.ID != id {
			continue
		}
		one := *cfg
		one.Targets = []core.TargetConfig{t}
		spec := agents.TargetSpec{
			Raw:          t.ID,
			TargetID:     t.ID,
			Host:         firstNonEmpty(t.Host, t.ID),
			Port:         t.SSHPort,
			SSHUser:      t.SSHUser,
			Capabilities: []agents.CollectionLevel{agents.LevelL1Host},
			Config:       &one,
		}
		switch t.Type {
		case core.TargetTypeSSH:
			spec.Kind = agents.TargetKindSSH
		case core.TargetTypeLocal:
			spec.Kind, spec.LocalPath = agents.TargetKindLocal, t.LocalRoot
		case core.TargetTypeFixture:
			spec.Kind, spec.LocalPath = agents.TargetKindFixture, t.FixturePath
		default:
			return spec, false
		}
		return spec, true
	}
	name := firstNonEmpty(targetID, host)
	return agents.TargetSpec{Raw: name, TargetID: name, Kind: agents.TargetKindDomain, Host: host, Config: cfg}, false
}
