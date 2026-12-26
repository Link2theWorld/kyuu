package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/target"
	"github.com/Link2theWorld/kyuu/internal/traps"
)

const (
	chatRoleLead       = "lead"
	maxManualFixes     = 3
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
	lang   string
	actor  string
	cancel context.CancelCauseFunc
	done   chan struct{}

	ai     *llm.Chat
	llmCfg core.LLMConfig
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

func (r *chatRun) say(text *dashboard.ChatText, link string) {
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindLead, Text: text, Link: link})
}

// report closes an agent's work with its result.
func (r *chatRun) report(role string, text *dashboard.ChatText) {
	r.edit(func(ch *dashboard.Chat) {
		a := ch.Agents[role]
		a.State, a.Text = dashboard.ChatAgentDone, text
		ch.Agents[role] = a
		r.c.addLocked(ch, dashboard.ChatMessage{Kind: dashboard.ChatKindUpdate, Role: role, Text: text})
	})
}

func (r *chatRun) agent(role, state, tool string) {
	r.edit(func(ch *dashboard.Chat) {
		a := ch.Agents[role]
		a.State = state
		if tool != "" && (len(a.Tools) == 0 || a.Tools[len(a.Tools)-1] != tool) {
			a.Tools = append(append([]string(nil), a.Tools...), tool)
		}
		ch.Agents[role] = a
	})
}

func (r *chatRun) team(roles ...string) {
	r.post(dashboard.ChatMessage{Kind: dashboard.ChatKindTeam, Roles: roles})
}

/* ---------- Choosing what to do ---------- */

func (r *chatRun) start(ctx context.Context, topic string) error {
	r.agent(chatRoleLead, dashboard.ChatAgentWork, "")
	ai, cfg, err := r.c.lead()
	if err != nil {
		r.aiFailed(err)
	}
	r.ai, r.llmCfg = ai, cfg

	home, err := r.c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	if topic == "" {
		var answer string
		if topic, answer = r.route(ctx, home); answer != "" {
			r.say(&dashboard.ChatText{Raw: answer}, "")
		}
	}
	kind, id, _ := strings.Cut(topic, ":")
	switch kind {
	case dashboard.ChatTopicCheck:
		err = r.check(ctx)
	case dashboard.ChatTopicTop:
		r.top(home)
	case dashboard.ChatTopicIntrusion:
		if id == "" {
			r.intrusions(home)
			break
		}
		err = r.respond(ctx, home, id)
	case dashboard.ChatTopicFix:
		err = r.fix(ctx, home)
	case dashboard.ChatTopicAlert:
		err = r.alert(ctx, home, id)
	case "":
	default:
		r.say(copyText("lHelp"), "")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		r.agent(chatRoleLead, dashboard.ChatAgentDone, "")
	}
	return err
}

// aiFailed says once that the built-in rules take over.
func (r *chatRun) aiFailed(err error) {
	r.ai, r.llmCfg = nil, core.LLMConfig{NoLLM: true}
	key := "lNoAI"
	if errors.Is(err, llm.ErrChatBudget) {
		key = "lNoBudget"
	}
	r.say(copyText(key), "")
}

// route returns a topic, or an answer the AI wrote itself.
func (r *chatRun) route(ctx context.Context, home dashboard.HomeResponse) (topic, answer string) {
	if r.ai == nil {
		return guessTopic(r.text, home), ""
	}
	d, err := r.ai.Route(ctx, r.text, chatLanguage(r.lang), r.facts(home))
	if err != nil {
		if ctx.Err() != nil {
			return "", ""
		}
		r.aiFailed(err)
		return guessTopic(r.text, home), ""
	}
	if d.Topic == "answer" && d.Answer != "" {
		return "", d.Answer
	}
	topic = d.Topic
	if id := strings.TrimSpace(d.ID); id != "" && (topic == dashboard.ChatTopicIntrusion || topic == dashboard.ChatTopicAlert) {
		topic += ":" + id
	}
	if topic == "" || !validChatTopic(topic) {
		return "help", ""
	}
	return topic, ""
}

var (
	topWords       = regexp.MustCompile(`(?i)最急|最严重|优先|先做|先处理哪|urgent|priorit|worst|first|급한|급해|우선|시급|急ぐ|急ぎ|優先`)
	intrusionWords = regexp.MustCompile(`(?i)入侵|被黑|黑客|攻击|intru|hack|breach|br(?:oke|oken|eak)[ -]?in|attack|compromis|침입|해킹|공격|侵入|ハッキング|攻撃`)
	fixWords       = regexp.MustCompile(`(?i)修|处理|解决|搞定|\bfix|repair|resolve|handle|고치|고칠|고쳐|수정|처리|해결|直し|直せ|対応|対処`)
	checkWords     = regexp.MustCompile(`(?i)检查|扫描|体检|巡检|查一下|看一下|看看|check|scan|audit|inspect|점검|검사|스캔|확인|点検|確認|チェック|スキャン|調べ`)
	findingIDText  = regexp.MustCompile(`\b[0-9a-f]{8}\b`)
)

// guessTopic reads a message without AI.
func guessTopic(text string, home dashboard.HomeResponse) string {
	for _, id := range findingIDText.FindAllString(strings.ToLower(text), -1) {
		for _, a := range home.Alerts {
			if a.ID == id {
				return dashboard.ChatTopicAlert + ":" + id
			}
		}
	}
	switch {
	case intrusionWords.MatchString(text):
		if x, ok := openIntrusion(home); ok && fixWords.MatchString(text) {
			return dashboard.ChatTopicIntrusion + ":" + x.ID
		}
		return dashboard.ChatTopicIntrusion
	case topWords.MatchString(text):
		return dashboard.ChatTopicTop
	case fixWords.MatchString(text):
		return dashboard.ChatTopicFix
	case checkWords.MatchString(text):
		return dashboard.ChatTopicCheck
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

func (r *chatRun) facts(home dashboard.HomeResponse) llm.ChatFacts {
	out := llm.ChatFacts{Audit: home.Audit, Blocking: home.Blocking.Mode, Intrusions: []llm.ChatIntrusion{}, Alerts: []llm.ChatAlert{}, Servers: []llm.ChatServer{}}
	for _, x := range home.Intrusions {
		handled := true
		for _, done := range x.Steps {
			handled = handled && done
		}
		out.Intrusions = append(out.Intrusions, llm.ChatIntrusion{ID: x.ID, Host: x.Host, IP: x.IP, At: x.At, Handled: handled})
	}
	for i, a := range home.Alerts {
		if i == maxChatFactAlerts {
			break
		}
		fact := llm.ChatAlert{ID: a.ID, Urgency: a.Urgency, Host: a.Host, Rule: a.Rule, Title: a.Raw}
		if strings.HasPrefix(a.Rule, "identity.") {
			fact.User = a.Vars["u"]
		}
		out.Alerts = append(out.Alerts, fact)
	}
	for _, s := range home.Servers {
		if s.Why != "" {
			out.NotChecked = append(out.NotChecked, llm.ChatGap{Kind: core.SourceKindTarget, ID: s.ID, Why: s.Why})
			continue
		}
		srv := llm.ChatServer{ID: s.ID, OS: s.OS, NotRead: s.Unread}
		for _, p := range s.Open {
			srv.Open = append(srv.Open, strings.TrimPrefix(p.Name, "p:")+" "+strconv.Itoa(p.Port))
		}
		out.Servers = append(out.Servers, srv)
	}
	for _, m := range home.Missed {
		out.NotChecked = append(out.NotChecked, llm.ChatGap{Kind: m.Kind, ID: m.ID, Why: m.Why})
	}
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	if ch := r.c.findLocked(r.id); ch != nil {
		for _, m := range ch.Messages {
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
			out.History = out.History[max(0, n-1-maxChatHistory) : n-1] // the last one is the message being answered
		}
	}
	return out
}

// explain adds the AI's comment under a result KYUU already stated from its own data.
func (r *chatRun) explain(ctx context.Context, home dashboard.HomeResponse) {
	if r.ai == nil || ctx.Err() != nil {
		return
	}
	answer, err := r.ai.Explain(ctx, r.text, chatLanguage(r.lang), r.facts(home))
	if err != nil {
		if ctx.Err() == nil {
			r.aiFailed(err)
		}
		return
	}
	r.say(&dashboard.ChatText{Raw: answer}, "")
}

/* ---------- Topics ---------- */

func (r *chatRun) top(home dashboard.HomeResponse) {
	x, open := openIntrusion(home)
	switch {
	case open:
		r.sayIntrusion(x, home)
	case len(home.Alerts) > 0:
		r.sayAlert(home.Alerts[0], "alerts")
	default:
		r.sayClean(home)
		return
	}
	r.sayMissed(home)
}

func (r *chatRun) intrusions(home dashboard.HomeResponse) {
	if x, ok := openIntrusion(home); ok {
		r.sayIntrusion(x, home)
		return
	}
	if home.Audit == "" {
		r.say(copyText("lNoIntr"), "")
	}
	r.sayMissed(home)
}

// sayClean says that there is no problem, as far as the last audit could tell.
func (r *chatRun) sayClean(home dashboard.HomeResponse) {
	switch missed := r.sayMissed(home); {
	case !missed:
		r.say(copyText("lClean"), "")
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

// check reads every server again, then lets the team go through the result.
func (r *chatRun) check(ctx context.Context) error {
	if r.c.cfg.RunAuditFn == nil && !hasAuditSources(r.c.cfg.Config) {
		r.say(copyText("noServers"), "assets")
		return nil
	}
	r.agent(chatRoleLead, dashboard.ChatAgentWork, chatToolAudit)
	if err := r.c.audit(ctx); err != nil {
		return err
	}
	home, err := r.c.cfg.Home(ctx)
	if err != nil {
		return err
	}
	facts, err := r.c.cfg.Store.ListFacts(ctx, "", "")
	if err != nil {
		return err
	}
	spec := agents.TargetSpec{
		Raw:          chatFleetTarget,
		TargetID:     chatFleetTarget,
		Kind:         agents.TargetKindDomain,
		Host:         chatFleetTarget,
		Capabilities: []agents.CollectionLevel{agents.LevelL0External},
		Config:       r.c.cfg.Config,
	}
	for _, s := range home.Servers {
		spec.ExpandedHosts = append(spec.ExpandedHosts, s.ID)
	}
	results := homeResults(home)
	fixes := 0
	for _, a := range home.Alerts {
		if len(a.Commands) > 0 {
			fixes++
		}
	}
	results["response"] = func() *dashboard.ChatText { return copyText("uPlan", "n", strconv.Itoa(fixes)) }
	if _, err := r.mission(ctx, agents.MissionRequest{InitialMode: agents.ModePostureDefense}, spec, facts, nil, results); err != nil {
		return err
	}
	switch x, open := openIntrusion(home); {
	case open:
		r.sayIntrusion(x, home)
		r.sayMissed(home)
	case len(home.Alerts) > 0:
		urgent := 0
		for _, a := range home.Alerts {
			if a.Urgency == "now" {
				urgent++
			}
		}
		r.say(copyText("lFound", "n", strconv.Itoa(len(home.Alerts)), "m", strconv.Itoa(urgent)), "alerts")
		r.sayMissed(home)
	default:
		r.sayClean(home)
	}
	r.explain(ctx, home)
	return nil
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
	_, err := RunAuditWithConfig(ctx, g, c.cfg.Config, AuditOptions{NoNotify: true, Quiet: true})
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
	return map[string]func() *dashboard.ChatText{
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

// respond handles one intrusion: evidence first, then the blocks kyuu.yaml allows.
func (r *chatRun) respond(ctx context.Context, home dashboard.HomeResponse, id string) error {
	x, ok := intrusionByID(home, id)
	if !ok {
		r.say(copyText("lNoIntr"), "")
		return nil
	}
	st := r.c.cfg.Store
	alerts, events, err := r.decoyUses(ctx, id)
	if err != nil {
		return err
	}
	if len(alerts) == 0 {
		r.say(copyText("lNoIntr"), "")
		return nil
	}
	targetID := alerts[0].Trap.TargetID
	spec, reachable := chatTargetSpec(r.c.cfg.Config, targetID, x.Host)
	facts, err := st.ListFacts(ctx, spec.TargetID, "")
	if err != nil {
		return err
	}

	results := homeResults(home)
	delete(results, "response")
	lure := "uLure"
	if x.Decoy == "dEnv" {
		lure = "uDecoy"
	}
	results["deception"] = func() *dashboard.ChatText { return copyText(lure, "ip", x.IP, "file", x.File) }

	var evidence *chatForensics
	var provider agents.ForensicsProvider
	if reachable {
		evidence = &chatForensics{V4ForensicsProvider: r.c.forensics()}
		provider = evidence
	}
	sealed := func() bool { return evidence != nil && evidence.captured.Load() && evidence.sealed.Load() }
	results["forensics"] = func() *dashboard.ChatText {
		if sealed() {
			return copyText("uSealed")
		}
		return copyText("uNoSeal")
	}
	report, err := r.mission(ctx, agents.MissionRequest{
		InitialMode:   agents.ModeEmergencyIR,
		InitialAlerts: alerts,
		TrapEvents:    events,
	}, spec, facts, provider, results)
	if err != nil {
		return err
	}

	var found []core.Finding
	for _, f := range report.Findings {
		if strings.HasPrefix(f.RuleID, "forensics.") {
			found = append(found, f)
		}
	}
	if len(found) > 0 {
		run := store.Run{Kind: store.RunMission, Version: r.c.cfg.Global.versionString(), Time: r.c.now(), Keep: func(core.Finding, time.Time) bool { return true }}
		if _, err := st.UpsertRunFindings(ctx, found, run); err != nil {
			return fmt.Errorf("app: store evidence findings: %w", err)
		}
	}

	r.agent("response", dashboard.ChatAgentWork, "")
	var actions []core.EnforcementRecord
	if rt := r.c.cfg.EnforceRT; rt != nil {
		cc := rt.candidateContext(ctx)
		cands := containment.CandidatesFromFindings(attributeForensicFindings(r.c.cfg.Config.Targets, spec.TargetID, x.Host, found), cc)
		if c, ok := containment.CandidateFromIntrusion(alerts[0], cc); ok {
			cands = append([]containment.Candidate{c}, cands...)
		}
		if actions, err = r.enforce(ctx, cands); err != nil {
			return err
		}
	}
	if len(actions) > 0 {
		r.report("response", copyText("uActs", "n", strconv.Itoa(len(actions))))
	} else {
		r.agent("response", dashboard.ChatAgentDone, "")
	}
	pending, active := countActions(actions)
	switch {
	case pending > 0:
		r.say(copyText("lAsk"), "")
	case active > 0:
		r.say(copyText("lActed", "host", x.Host), "intrusions")
	case !home.Blocking.Enabled || home.Blocking.Mode == string(containment.ModeObserve):
		r.say(copyText("lNoAct"), "intrusions")
	default:
		r.say(copyText("lByHand"), "intrusions")
	}
	r.showActions(actions)
	r.explain(ctx, home)
	return nil
}

// decoyUses returns every use that belongs to one intrusion, newest first.
func (r *chatRun) decoyUses(ctx context.Context, id string) ([]core.IntrusionAlert, []core.TrapTriggerEvent, error) {
	st := r.c.cfg.Store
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
		if _, _, got, ok := dashboard.DecoyUse(ev, trap); !ok || got != id {
			continue
		}
		alerts = append(alerts, traps.BuildIntrusionAlert(trap, ev))
		events = append(events, ev)
	}
	for i := range alerts {
		if alerts[i].Event.TriggeredAt.After(alerts[0].Event.TriggeredAt) {
			alerts[0], alerts[i] = alerts[i], alerts[0]
			events[0], events[i] = events[i], events[0]
		}
	}
	return alerts, events, nil
}

// fix applies what enforcement can do and lists the commands for the rest.
func (r *chatRun) fix(ctx context.Context, home dashboard.HomeResponse) error {
	if len(home.Alerts) == 0 {
		r.sayClean(home)
		return nil
	}
	r.team("response")
	r.agent("response", dashboard.ChatAgentWork, "")
	findings, err := r.c.cfg.Store.ListFindings(ctx, store.FindingFilter{ActiveOnly: true})
	if err != nil {
		return err
	}
	actions, err := r.enforceFindings(ctx, findings)
	if err != nil {
		return err
	}
	manual := make([]dashboard.HomeAlert, 0, maxManualFixes)
	fixes := 0
	for _, a := range home.Alerts {
		if len(a.Commands) == 0 {
			continue
		}
		fixes++
		if len(manual) < maxManualFixes {
			manual = append(manual, a)
		}
	}
	if len(actions) > 0 {
		r.report("response", copyText("uActs", "n", strconv.Itoa(len(actions))))
	} else {
		r.report("response", copyText("uPlan", "n", strconv.Itoa(fixes)))
	}
	pending, active := countActions(actions)
	switch {
	case pending > 0:
		r.say(copyText("lAsk"), "")
	case active > 0:
		r.say(copyText("lBlocked"), "protection")
	default:
		r.say(copyText("lNothing"), "")
	}
	r.showActions(actions)
	if len(manual) > 0 {
		r.say(copyText("lManual"), "")
		for i, a := range manual {
			link := ""
			if i == len(manual)-1 {
				link = "alerts"
			}
			r.sayAlert(a, link)
		}
	}
	r.sayMissed(home)
	r.explain(ctx, home)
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
	r.team("response")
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
	} else {
		r.report("response", copyText("uPlan", "n", strconv.Itoa(min(1, len(a.Commands)))))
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
		}
	}
	return out, nil
}

func countActions(recs []core.EnforcementRecord) (pending, active int) {
	for _, rec := range recs {
		switch rec.Status {
		case core.EnforcementPending:
			pending++
		case core.EnforcementActive, core.EnforcementApplying:
			active++
		}
	}
	return pending, active
}

func (r *chatRun) showActions(recs []core.EnforcementRecord) {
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
				r.team(fresh...)
			}
		case agents.TraceAgentStarted:
			r.agent(role, dashboard.ChatAgentWork, "")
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
				r.report(role, text())
			}
		}
	}
	orch := agents.NewOrchestrator(agents.OrchestratorConfig{
		LLM:    r.llmCfg,
		Client: client,
		Providers: agents.Providers{
			Target:    storedFacts{spec: spec, facts: facts},
			Rules:     rules,
			Forensics: evidence,
			Deception: decoyAdvice{callbackURL: cfg.Config.Serve.CanaryCallbackURL},
		},
		Store:   cfg.Store,
		Vault:   cfg.Vault,
		Ledger:  cfg.Ledger,
		Clock:   clock,
		OnTrace: onTrace,
	})
	req.Target = spec.Raw
	req.CallbackURL = cfg.Config.Serve.CanaryCallbackURL
	req.ContainmentMode = string(containment.ModeObserve)
	req.Now = clock()
	report, err := orch.RunMission(ctx, req)
	if err != nil {
		return nil, err
	}
	// An agent that gave up leaves no completion event.
	r.edit(func(ch *dashboard.Chat) {
		for role, a := range ch.Agents {
			if role != chatRoleLead && a.State == dashboard.ChatAgentWork && results[role] != nil {
				a.State = dashboard.ChatAgentFail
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

// chatForensics remembers whether real evidence was read and sealed.
type chatForensics struct {
	*V4ForensicsProvider
	captured, sealed atomic.Bool
}

func (p *chatForensics) CaptureSnapshot(ctx context.Context, spec agents.TargetSpec) (agents.ForensicSnapshotSummary, error) {
	snap, err := p.V4ForensicsProvider.CaptureSnapshot(ctx, spec)
	if err == nil {
		p.captured.Store(true)
	}
	return snap, err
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
