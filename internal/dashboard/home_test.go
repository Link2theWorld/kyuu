package dashboard_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/egress"
	"github.com/Link2theWorld/kyuu/internal/forensics"
	"github.com/Link2theWorld/kyuu/internal/remediation"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/zerotrust"
)

func getHome(t *testing.T, cfg dashboard.Config) dashboard.HomeResponse {
	t.Helper()
	srv, err := dashboard.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/home = %d: %s", rec.Code, rec.Body.String())
	}
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestHomeSummarisesTheStore(t *testing.T) {
	st, crit, orphan := seedTestStore(t)
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})

	if home.Interactive || home.Engine != "rules" || len(home.Engines) != 0 {
		t.Errorf("read-only console reports interactive=%t engine=%q engines=%v", home.Interactive, home.Engine, home.Engines)
	}
	// The self-test and the scanner leak are not intrusions.
	if len(home.Intrusions) != 1 {
		t.Fatalf("intrusions = %+v", home.Intrusions)
	}
	x := home.Intrusions[0]
	if x.ID != dashboard.IntrusionID("host-02", "198.51.100.77") || x.Host != "host-02" || x.IP != "198.51.100.77" || x.Country != "DE" || x.Decoy != "dEnv" || x.File != ".env.backup" || x.Count != 1 || len(x.Steps) != 4 {
		t.Errorf("intrusion = %+v", x)
	}
	if len(home.Alerts) != 7 || home.Alerts[0].ID != crit.ShortID() || home.Alerts[0].Urgency != "now" || home.Alerts[1].ID != orphan.ShortID() || home.Alerts[1].Urgency != "soon" || home.Alerts[6].Urgency != "later" {
		t.Errorf("alerts are not ordered by urgency: %+v", home.Alerts)
	}
	if home.Probes != 2 || len(home.Hours) != 24 || len(home.Days) != 7 {
		t.Errorf("probes=%d hours=%d days=%d", home.Probes, len(home.Hours), len(home.Days))
	}
	sum := 0
	for _, n := range home.Hours {
		sum += n
	}
	if sum != home.Probes {
		t.Errorf("hourly probes add up to %d, want %d", sum, home.Probes)
	}
	if len(home.Decoys) != 2 || len(home.Laws) != 6 {
		t.Errorf("decoys=%d laws=%d", len(home.Decoys), len(home.Laws))
	}
}

// The last level ends with a problem that an audit found and a later one did not. What the logs show and a change
// that nobody confirmed also go away without a fix.
func TestHomeCountsWhatWasFixed(t *testing.T) {
	st, crit, orphan := seedTestStore(t)
	ctx := context.Background()
	gone := []string{crit.ID}
	others := []core.Finding{}
	for _, rule := range []string{zerotrust.RuleUnconfirmedChange, core.RuleLiveSecretServed} {
		f := orphan
		f.RuleID = rule
		f.ID = core.ComputeFingerprint(rule, f.Asset.ID, "")
		f.Fingerprint = f.ID
		others = append(others, f)
		gone = append(gone, f.ID)
	}
	if _, err := st.UpsertRunFindings(ctx, others, store.Run{Kind: store.RunMission, Time: fixedNow}); err != nil {
		t.Fatal(err)
	}
	for _, id := range gone {
		if err := st.TransitionFindingStatus(ctx, id, core.StatusFixed, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AcceptFinding(ctx, orphan.ID, fixedNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }}); home.Fixed != 1 {
		t.Errorf("fixed = %d, want 1", home.Fixed)
	}
}

// Empty lists must be [] rather than null: the page reads them without checks.
func TestHomeOfAnEmptyStoreHasNoNulls(t *testing.T) {
	st := openEmptyStore(t)
	srv, err := dashboard.NewServer(dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for name, v := range raw {
		if string(v) == "null" && name != "score" && name != "audits" && name != "setup" {
			t.Errorf("%s is null", name)
		}
	}
}

// stubAudits are the audits of a kyuu serve. One that was asked for never ends.
type stubAudits struct {
	mu       sync.Mutex
	state    dashboard.AuditState
	requests int
}

func (a *stubAudits) State() dashboard.AuditState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

func (a *stubAudits) Request() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests++
	a.state.Requested = true
}

// Before the first audit ends, the page must say so instead of showing an empty list as good news.
func TestHomeBeforeTheFirstAuditEnds(t *testing.T) {
	full, _, _ := seedTestStore(t)
	clean := openEmptyStore(t)
	if _, err := clean.UpsertFact(context.Background(), core.Fact{
		TargetID: "host-01", Collector: "ssh", Kind: "host.meta", Key: "meta", CollectedAt: fixedNow,
		Data: map[string]any{"hostname": "host-01", "os_id": "ubuntu"},
	}); err != nil {
		t.Fatal(err)
	}
	first := &stubAudits{state: dashboard.AuditState{First: true}}
	for _, tc := range []struct {
		name            string
		store           *store.Store
		audits          dashboard.Audits
		want            string
		servers, alerts int
		scored          bool
	}{
		{name: "nothing audits", store: openEmptyStore(t), want: dashboard.AuditNone},
		{name: "running", store: openEmptyStore(t), audits: first, want: dashboard.AuditRunning},
		{name: "running after one that found nothing", store: clean, audits: first, want: dashboard.AuditRunning},
		{name: "no problems found", store: clean, audits: &stubAudits{}, servers: 1, scored: true},
		{name: "findings from an earlier run", store: full, audits: first, alerts: 7, scored: true},
	} {
		home := getHome(t, dashboard.Config{Store: tc.store, Now: func() time.Time { return fixedNow }, Audits: tc.audits})
		if home.Audit != tc.want || len(home.Servers) != tc.servers || len(home.Alerts) != tc.alerts || (home.Score != nil) != tc.scored {
			t.Errorf("%s: audit %q, %d servers, %d alerts, score %t; want %q, %d, %d, %t",
				tc.name, home.Audit, len(home.Servers), len(home.Alerts), home.Score != nil, tc.want, tc.servers, tc.alerts, tc.scored)
		}
	}
}

// An alert that the last audit found is as new as that audit. An older one belongs to a server that it could not read.
func TestHomeTellsWhatTheLastAuditRead(t *testing.T) {
	st, _, _ := seedTestStore(t)
	audits := &stubAudits{state: dashboard.AuditState{Last: fixedNow.Add(-time.Hour)}}
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, Audits: audits})
	if home.Audits == nil || home.Audits.Running || home.Audits.Last != fixedNow.Add(-time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("audits = %+v", home.Audits)
	}
	// Before the first one ends, the page has what an earlier KYUU read, and no time where nobody knows it.
	audits.state = dashboard.AuditState{First: true}
	if home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, Audits: audits}); home.Audits.Last != "" {
		t.Errorf("last = %q without a reading", home.Audits.Last)
	}
	read := core.NewFact("ssh", "host-01", "host.meta", "meta", map[string]any{"os": "Debian"})
	read.CollectedAt = fixedNow.Add(-3 * time.Hour)
	if _, err := st.UpsertFacts(context.Background(), []core.Fact{read}); err != nil {
		t.Fatal(err)
	}
	if home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, Audits: audits}); home.Audits.Last != fixedNow.Add(-3*time.Hour).UTC().Format(time.RFC3339) {
		t.Errorf("last = %q after an earlier KYUU", home.Audits.Last)
	}
	for _, a := range home.Alerts {
		f, err := st.GetFinding(context.Background(), a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if want := f.LastSeenAt.UTC().Format(time.RFC3339); a.Seen != want {
			t.Errorf("%s was seen %s, want %s", a.ID, a.Seen, want)
		}
	}
}

// The commands on the page have to work in a shell of the person who started KYUU.
func TestHomeShowsTheCommandsOfThisProcess(t *testing.T) {
	cfg := dashboard.Config{Store: openEmptyStore(t)}
	if got, want := getHome(t, cfg).Commands, (dashboard.HomeCommands{
		Init: "kyuu init", Setup: "kyuu init --ssh-key-only", Audit: "kyuu audit", Sync: "kyuu intel sync --inventory",
		TrapPlan: "kyuu trap plan", Serve: "kyuu serve --dashboard --dashboard-interactive",
	}); got != want {
		t.Errorf("commands = %+v, want %+v", got, want)
	}
	cfg.Command = func(args ...string) string { return "./kyuu " + strings.Join(args, " ") + " --config lab.yaml" }
	if got := getHome(t, cfg).Commands.TrapPlan; got != "./kyuu trap plan --config lab.yaml" {
		t.Errorf("trap plan command = %q", got)
	}
}

// Every language of every copy entry must be filled in and use the same variables.
func TestConsoleCopyIsCompleteInFourLanguages(t *testing.T) {
	scripts := dashboard.EmbeddedScripts()
	js := scripts["i18n.js"] + scripts["notes.js"] + scripts["blocking.js"] + scripts["servers.js"] + scripts["ai.js"] + scripts["cloudflare.js"] + scripts["honeypots.js"] + scripts["assets.js"] + scripts["protection.js"] + scripts["settings.js"] + scripts["space.js"] + scripts["digest.js"]
	entry := regexp.MustCompile(`(?m)^  '?([\w:]+)'?: \[(.*)\],$`)
	text := regexp.MustCompile(`'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"`)
	variable := regexp.MustCompile(`\{\w+\}`)
	entries := entry.FindAllStringSubmatch(js, -1)
	if len(entries) < 150 {
		t.Fatalf("found only %d copy entries", len(entries))
	}
	seen := make(map[string]bool)
	for _, e := range entry.FindAllStringSubmatch(scripts["i18n.js"], -1) {
		if seen[e[1]] {
			t.Errorf("%s is there twice, and the page shows only the last one", e[1])
		}
		seen[e[1]] = true
	}
	for _, e := range entries {
		all := text.FindAllStringSubmatch(e[2], -1)
		if len(all) != 4 {
			t.Errorf("%s has %d languages, want 4", e[1], len(all))
			continue
		}
		vars := func(i int) map[string]bool {
			out := make(map[string]bool)
			for _, v := range variable.FindAllString(all[i][1]+all[i][2], -1) {
				out[v] = true
			}
			delete(out, "{s}") // the plural ending of English
			return out
		}
		want := vars(0)
		for i := range all {
			got := vars(i)
			same := len(got) == len(want)
			for v := range want {
				same = same && got[v]
			}
			if all[i][1]+all[i][2] == "" || !same {
				t.Errorf("%s in language %d: %q does not match %q", e[1], i, all[i][0], all[0][0])
			}
			if strings.ContainsAny(all[i][0], "!！") {
				t.Errorf("%s shouts: %s", e[1], all[i][0])
			}
		}
	}
}

// The page translates every sentence of a fix. The English one is the text that the command line shows.
func TestEveryNoteOfAFixHasCopy(t *testing.T) {
	js := dashboard.EmbeddedScripts()["notes.js"]
	notes := remediation.Notes()
	for code, text := range notes {
		_, entry, ok := strings.Cut(js, "\n  "+code+": [")
		if !ok {
			t.Errorf("notes.js has no copy for %q", code)
			continue
		}
		entry, _, _ = strings.Cut(entry, "\n")
		if !strings.Contains(entry, ", '"+strings.ReplaceAll(text, "'", `\'`)+"', ") {
			t.Errorf("the English copy of %q is not %q", code, text)
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^  (\w+): \[`).FindAllStringSubmatch(js, -1) {
		if _, ok := notes[m[1]]; !ok {
			t.Errorf("notes.js explains %q, which no plan uses", m[1])
		}
	}
}

// logFindings stores what the logs show about web-1.
func logFindings(t *testing.T, st *store.Store) {
	t.Helper()
	live := func(rule string, severity core.RiskLevel, evidence map[string]any) core.Finding {
		return core.Finding{
			Fingerprint: core.ComputeFingerprint(rule, "web-1", ""), RuleID: rule, Severity: severity, Title: rule,
			Asset: core.Asset{Type: "host", ID: "web-1", Host: "web-1"}, Evidence: evidence, Remediation: remediation.ForNotice(rule, evidence),
		}
	}
	if _, err := st.UpsertRunFindings(context.Background(), []core.Finding{
		live(core.RuleLiveGatewayChange, core.RiskHigh, map[string]any{"client": "203.0.113.7", "request": "POST /key/generate", "times": 3}),
		live(core.RuleLiveSignUps, core.RiskMedium, map[string]any{"count": 9, "several": true}),
		live(core.RuleLiveCrowdClaims, core.RiskMedium, map[string]any{"clients": 60, "accepted": 58, "request": "POST /api/claim"}),
		live(core.RuleLiveCrowdSignIns, core.RiskMedium, map[string]any{"clients": 80, "request": "POST /login"}),
		live(core.RuleLiveTrafficSurge, core.RiskMedium, map[string]any{"requests_per_minute": 9000, "usual_per_minute": 120, "clients": 40, "missing_percent": 3}),
		live(core.RuleLiveRefused, core.RiskMedium, map[string]any{"client": "203.0.113.8", "request": "POST /api/token", "count": 120}),
	}, store.Run{Kind: store.RunWatch, Time: fixedNow}); err != nil {
		t.Fatal(err)
	}
}

// What the logs show is on the page at once, and does not pass for the result of an audit.
func TestHomeShowsWhatTheLogsShow(t *testing.T) {
	st := openEmptyStore(t)
	logFindings(t, st)
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }, Audits: &stubAudits{state: dashboard.AuditState{First: true}}})
	if home.Audit != dashboard.AuditRunning || len(home.Alerts) != 6 || home.Alerts[0].Rule != core.RuleLiveGatewayChange || home.Alerts[0].Urgency != "soon" {
		t.Fatalf("audit %q, alerts %+v", home.Audit, home.Alerts)
	}
	got := map[string]string{}
	for _, a := range home.Alerts {
		got[a.Rule] = a.Vars["ip"] + "|" + a.Vars["n"]
		if len(a.Before) == 0 || len(a.Commands) > 0 {
			t.Errorf("%s: %+v", a.Rule, a)
		}
	}
	if want := map[string]string{
		core.RuleLiveGatewayChange: "203.0.113.7|", core.RuleLiveSignUps: "|9", core.RuleLiveCrowdClaims: "|60", core.RuleLiveCrowdSignIns: "|80", core.RuleLiveTrafficSurge: "|9000",
		core.RuleLiveRefused: "203.0.113.8|120",
	}; !maps.Equal(got, want) {
		t.Errorf("address and number: %v, want %v", got, want)
	}
}

// Every problem has a sentence with the same variables in four languages, and so has everything to do.
func TestAlertCopyIsCompleteInFourLanguages(t *testing.T) {
	js := dashboard.EmbeddedScripts()["alerts.js"]
	text := regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)
	variables := func(s string) string {
		all := regexp.MustCompile(`\{\w+\}`).FindAllString(s, -1)
		slices.Sort(all)
		return strings.Join(slices.Compact(all), "")
	}
	check := func(name, list string) {
		all := text.FindAllStringSubmatch(list, -1)
		if len(all) != 4 {
			t.Errorf("%s has %d languages, want 4", name, len(all))
			return
		}
		for i, m := range all {
			if m[1] == "" || variables(m[1]) != variables(all[0][1]) || strings.ContainsAny(m[1], "!！") {
				t.Errorf("%s in language %d: %q does not match %q", name, i, m[1], all[0][1])
			}
		}
	}
	_, rules, ok := strings.Cut(js, "const RULES = {")
	todo := regexp.MustCompile(`(?m)^  (\w+): \[(.*)\],$`).FindAllStringSubmatch(js, -1)
	if !ok || len(todo) < 10 {
		t.Fatalf("%d things to do, rules %v", len(todo), ok)
	}
	actions := map[string]bool{}
	for _, m := range todo {
		actions[m[1]] = true
		check(m[1], m[2])
	}
	entries := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^  '([\w.:-]+)': \[\[(.*)\], '(\w+)'\],$`).FindAllStringSubmatch(rules, -1) {
		entries[m[1]] = true
		check(m[1], m[2])
		if !actions[m[3]] {
			t.Errorf("%s: nothing to do is called %q", m[1], m[3])
		}
	}
	if want := strings.Count(rules, ": [["); len(entries) != want {
		t.Errorf("read %d of %d problems", len(entries), want)
	}
	named := []string{core.RuleLiveGatewayChange, core.RuleLiveSignUps, core.RuleLiveCrowdClaims, core.RuleLiveCrowdSignIns, core.RuleLiveTrafficSurge, core.RuleLiveRefused}
	reg := core.NewRegistry()
	if err := errors.Join(forensics.RegisterRules(reg), forensics.RegisterWindowsRules(reg), egress.RegisterRules(reg, egress.RuleOptions{})); err != nil {
		t.Fatal(err)
	}
	for _, r := range reg.Rules() {
		named = append(named, r.ID())
	}
	for _, rule := range named {
		if !entries[rule] {
			t.Errorf("%s has no copy", rule)
		}
	}
}

type stubChat struct {
	mu    sync.Mutex
	calls []string
	steps map[string]dashboard.IntrusionProgress
	chats []dashboard.Chat
}

func (s *stubChat) log(parts ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, strings.Join(parts, " "))
}

func (s *stubChat) Engines() (string, []dashboard.ChatEngine) {
	return "claude-code", []dashboard.ChatEngine{{ID: "claude-code", State: "ready"}, {ID: "codex", State: "missing"}, {ID: "rules", State: "none"}}
}

func (s *stubChat) SetAPI(_ context.Context, api dashboard.ChatAPI) error {
	s.log("api", api.Provider)
	return nil
}

func (s *stubChat) SetModel(_ context.Context, id, actor string) error {
	s.log("model", id, actor)
	return nil
}

func (s *stubChat) SetEngine(_ context.Context, id, actor string) error {
	s.log("engine", id, actor)
	if id == "codex" {
		return dashboard.ErrChatInvalid
	}
	return nil
}
func (s *stubChat) SetBlockingMode(_ context.Context, mode, actor string) error {
	s.log("blocking", mode, actor)
	return nil
}
func (s *stubChat) SetHold(_ context.Context, value, actor string) error {
	s.log("hold", value, actor)
	return nil
}
func (s *stubChat) IntrusionSteps() map[string]dashboard.IntrusionProgress { return s.steps }
func (s *stubChat) SetIntrusionStep(_ context.Context, id string, step int, done bool, _ string) error {
	s.log("step", id)
	p := s.steps[id]
	p.Done[step] = done
	s.steps = map[string]dashboard.IntrusionProgress{id: p}
	return nil
}
func (s *stubChat) BlockIntrusion(_ context.Context, id, actor string) error {
	s.log("block", id, actor)
	return nil
}
func (s *stubChat) SetIntrusionApart(_ context.Context, id string, apart bool) error {
	s.log("apart", id)
	s.steps = map[string]dashboard.IntrusionProgress{id: {Apart: apart}}
	return nil
}
func (s *stubChat) AnswerAsk(_ context.Context, chatID, askID string, yes bool, actor string) error {
	s.log("ask", chatID, askID, fmt.Sprint(yes), actor)
	for i := range s.chats {
		c := &s.chats[i]
		if c.ID != chatID {
			continue
		}
		for j := range c.Messages {
			m := &c.Messages[j]
			if m.Ask != nil && m.Ask.ID == askID {
				if m.Ask.State != dashboard.ChatAskWaiting {
					return dashboard.ErrChatInvalid
				}
				m.Ask.State = dashboard.ChatAskNo
				if yes {
					m.Ask.State = dashboard.ChatAskYes
				}
				return nil
			}
		}
	}
	return dashboard.ErrChatNotFound
}
func (s *stubChat) Archive(id string, _ bool) (dashboard.Chat, error) {
	s.log("archive", id)
	return s.Chat(id)
}
func (s *stubChat) Chats() []dashboard.ChatSummary {
	out := []dashboard.ChatSummary{}
	for _, c := range s.chats {
		out = append(out, c.ChatSummary)
	}
	return out
}
func (s *stubChat) Chat(id string) (dashboard.Chat, error) {
	for _, c := range s.chats {
		if c.ID == id {
			return c, nil
		}
	}
	return dashboard.Chat{}, dashboard.ErrChatNotFound
}
func (s *stubChat) Send(_ context.Context, req dashboard.ChatRequest, actor string) (dashboard.Chat, error) {
	s.log("send", req.Topic, req.Text, actor)
	if req.Text == "busy" {
		return dashboard.Chat{}, dashboard.ErrChatBusy
	}
	done := dashboard.ChatAgent{State: dashboard.ChatAgentDone, Text: &dashboard.ChatText{Key: "uNet", Vars: map[string]string{"n": "6"}}, Tools: []string{"audit_surface_exposure"}}
	c := dashboard.Chat{
		ChatSummary: dashboard.ChatSummary{ID: "c1", Title: req.Text, Topic: req.Topic, UpdatedAt: fixedNow.Format(time.RFC3339)},
		Agents:      map[string]dashboard.ChatAgent{"surface": done},
		Messages: []dashboard.ChatMessage{
			{Kind: dashboard.ChatKindMe, Text: &dashboard.ChatText{Raw: req.Text}},
			{Kind: dashboard.ChatKindTeam, Roles: []string{"surface"}},
			{Kind: dashboard.ChatKindUpdate, Role: "surface", Text: done.Text},
			{Kind: dashboard.ChatKindLead, Text: &dashboard.ChatText{Raw: `<img src=x onerror=alert(1)>`}, Link: "alerts"},
		},
	}
	s.chats = []dashboard.Chat{c}
	return c, nil
}
func (s *stubChat) Stop(id string) (dashboard.Chat, error) {
	s.log("stop", id)
	return s.Chat(id)
}

func newChatServer(t *testing.T, chat dashboard.ChatController) (*dashboard.Server, *security.Ledger) {
	t.Helper()
	return newConsoleServer(t, chat, &stubConsoleController{})
}

// newConsoleServer is an interactive server over the seeded store and the given enforcement actions.
func newConsoleServer(t *testing.T, chat dashboard.ChatController, console dashboard.ConsoleController, actions ...core.EnforcementRecord) (*dashboard.Server, *security.Ledger) {
	t.Helper()
	st, _, _ := seedTestStore(t)
	for i, a := range actions {
		a.ID = fmt.Sprintf("enf_%012d", i+1)
		a.Key, a.CreatedAt, a.UpdatedAt = a.ID, fixedNow.Add(-time.Duration(i)*time.Minute), fixedNow.Add(-time.Duration(i)*time.Minute)
		if err := st.PutEnforcementRecord(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dashboard.NewServer(dashboard.Config{
		Store: st, Ledger: ledger, Now: func() time.Time { return fixedNow },
		EnableInteractive: true, Console: console, Chat: chat, Audits: &stubAudits{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, ledger
}

func postConsole(path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787"+path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:8787")
	return req
}

func TestChatRoutes(t *testing.T) {
	chat := &stubChat{}
	srv, ledger := newChatServer(t, chat)
	id := dashboard.IntrusionID("host-02", "198.51.100.77")

	for _, tc := range []struct {
		path, body string
		want       int
		call       string
	}{
		{"/api/v1/chats", `{"text":"  check\u0007 it ","topic":"check","lang":"en"}`, http.StatusAccepted, "send check check it web:loopback"},
		{"/api/v1/chats", `{"text":"   "}`, http.StatusBadRequest, ""},
		{"/api/v1/chats", `not json`, http.StatusBadRequest, ""},
		{"/api/v1/chats", `{"text":"` + strings.Repeat("a", 20000) + `"}`, http.StatusBadRequest, ""},
		{"/api/v1/chats", `{"text":"busy"}`, http.StatusConflict, "send  busy web:loopback"},
		{"/api/v1/chats/c1/stop", `{}`, http.StatusOK, "stop c1"},
		{"/api/v1/chats/c9/stop", `{}`, http.StatusNotFound, "stop c9"},
		{"/api/v1/chats/c1/delete", `{}`, http.StatusNotFound, ""},
		{"/api/v1/settings/engine", `{"value":"rules"}`, http.StatusOK, "engine rules web:loopback"},
		{"/api/v1/settings/engine", `{"value":"codex"}`, http.StatusBadRequest, "engine codex web:loopback"},
		{"/api/v1/settings/blocking", `{"value":"observe"}`, http.StatusOK, "blocking observe web:loopback"},
		{"/api/v1/settings/token", `{"value":"x"}`, http.StatusNotFound, ""},
		{"/api/v1/intrusions/" + id + "/steps/1", `{"done":true}`, http.StatusOK, "step " + id},
		{"/api/v1/intrusions/" + id + "/steps/4", `{"done":true}`, http.StatusBadRequest, ""},
		{"/api/v1/intrusions/" + id + "/block", `{}`, http.StatusOK, "block " + id + " web:loopback"},
	} {
		chat.calls = nil
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole(tc.path, tc.body))
		if got := strings.Join(chat.calls, ";"); rec.Code != tc.want || got != tc.call {
			t.Errorf("POST %s %.60s = %d, calls %q; want %d, %q (%s)", tc.path, tc.body, rec.Code, got, tc.want, tc.call, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatal(err)
	}
	if !home.Interactive || home.Engine != "claude-code" || !home.Intrusions[0].Steps[1] || home.Intrusions[0].Steps[0] {
		t.Errorf("home = %+v", home)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatal(err)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, action := range []string{"dashboard.chat.send", "dashboard.chat.stop", "dashboard.settings.engine", "dashboard.settings.blocking", "dashboard.intrusion.step", "dashboard.intrusion.block"} {
		if !seen[action] {
			t.Errorf("the ledger has no %s", action)
		}
	}
}

func TestChatRoutesRejectOtherSites(t *testing.T) {
	chat := &stubChat{}
	srv, _ := newChatServer(t, chat)
	for _, path := range []string{"/api/v1/audits", "/api/v1/chats", "/api/v1/chats/c1/stop", "/api/v1/chats/c1/asks/a1", "/api/v1/settings/blocking", "/api/v1/intrusions/0123456789ab/steps/0", "/api/v1/intrusions/0123456789ab/block", "/api/v1/alerts/ignore", "/api/v1/alerts/restore"} {
		for name, change := range map[string]func(*http.Request){
			"other origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
			"form post": func(r *http.Request) {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			},
			"rebound host": func(r *http.Request) {
				r.Host = "evil.example:8787"
				r.Header.Set("Origin", "http://evil.example:8787")
			},
		} {
			req := postConsole(path, `{"text":"x","value":"auto","done":true}`)
			change(req)
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if want := map[bool]int{true: http.StatusUnauthorized, false: http.StatusForbidden}[name == "rebound host"]; rec.Code != want {
				t.Errorf("%s: POST %s = %d, want %d", name, path, rec.Code, want)
			}
		}
	}
	if len(chat.calls) != 0 {
		t.Errorf("rejected requests reached the controller: %v", chat.calls)
	}
}

func TestAuditFromTheConsole(t *testing.T) {
	st, _, _ := seedTestStore(t)
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	audits := &stubAudits{}
	cfg := dashboard.Config{
		Store: st, Ledger: ledger, Now: func() time.Time { return fixedNow },
		EnableInteractive: true, Console: &stubConsoleController{}, Chat: &stubChat{}, Audits: audits,
	}
	serve := func(cfg dashboard.Config, req *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		srv, err := dashboard.NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	if rec := serve(cfg, newLoopbackRequest(http.MethodGet, "/api/v1/audits")); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET = %d, want 405", rec.Code)
	}
	foreign := postConsole("/api/v1/audits", `{}`)
	foreign.Header.Set("Origin", "https://evil.example")
	if rec := serve(cfg, foreign); rec.Code != http.StatusForbidden {
		t.Errorf("POST from another site = %d, want 403", rec.Code)
	}
	without := cfg
	without.Audits = nil
	if rec := serve(without, postConsole("/api/v1/audits", `{}`)); rec.Code != http.StatusConflict {
		t.Errorf("POST to a console that audits nothing = %d, want 409", rec.Code)
	}
	if entries, err := ledger.List(); err != nil || len(entries) != 0 || audits.requests != 0 {
		t.Fatalf("refused requests left %d ledger entries and %d audits (%v)", len(entries), audits.requests, err)
	}

	rec := serve(cfg, postConsole("/api/v1/audits", `{}`))
	var home dashboard.HomeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &home); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusAccepted || audits.requests != 1 || home.Audits == nil || !home.Audits.Running || len(home.Alerts) != 7 {
		t.Errorf("POST = %d, %d audits, home %+v", rec.Code, audits.requests, home.Audits)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) != 1 || entries[0].Action != "dashboard.audit" || entries[0].Actor != "web:loopback" {
		t.Errorf("ledger = %+v (%v)", entries, err)
	}
}

func TestDecoyUseSkipsNoise(t *testing.T) {
	trap := core.IssuedTrap{Host: "host-02"}
	real := core.TrapTriggerEvent{Tier: core.TrapTierInternal, Kind: core.TrapEventIntrusion, SourceIP: "198.51.100.77"}
	if host, ip, id, ok := dashboard.DecoyUse(real, trap); !ok || host != "host-02" || ip != "198.51.100.77" || id != dashboard.IntrusionID(host, ip) {
		t.Errorf("DecoyUse = %q %q %q %t", host, ip, id, ok)
	}
	for name, change := range map[string]func(*core.TrapTriggerEvent){
		"self-test": func(e *core.TrapTriggerEvent) { e.SelfTest = true },
		"scanner":   func(e *core.TrapTriggerEvent) { e.PublicScanner = true },
		"external":  func(e *core.TrapTriggerEvent) { e.Tier = core.TrapTierExternal },
		"probe":     func(e *core.TrapTriggerEvent) { e.Kind = core.TrapEventRecon },
	} {
		ev := real
		change(&ev)
		if _, _, _, ok := dashboard.DecoyUse(ev, trap); ok {
			t.Errorf("%s counts as an intrusion", name)
		}
	}
}

// An open port that is no problem as far as KYUU knows still shows on its server, with what holds it.
func TestServerListsOpenPortsWithoutAlert(t *testing.T) {
	st := openEmptyStore(t)
	facts := hostFacts("web-1", nil)
	for port, process := range map[int]string{3000: "docker-proxy", 5700: "node", 8080: "rootlessport", 8081: "node"} {
		data := map[string]any{"port": port, "proto": "tcp", "bind_address": "0.0.0.0", "process": process, "firewall_allowed": true}
		if port == 5700 {
			data["service"] = "qinglong"
		}
		facts = append(facts, core.NewFact("ssh", "web-1", "host.socket", fmt.Sprintf("tcp:0.0.0.0:%d", port), data))
	}
	if _, err := st.UpsertFacts(context.Background(), facts); err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, p := range getHome(t, consoleConfig(st, "web-1")).Servers[0].Open {
		got[p.Port] = p.Name
	}
	want := map[int]string{443: "p:web", 3000: "Docker", 5700: "p:qinglong", 8080: "Podman", 8081: "node"}
	if !maps.Equal(got, want) {
		t.Errorf("open ports %v, want %v", got, want)
	}
}

// What strangers reach is told in plain words: what they can do there, not only that a port is open.
func TestTitlesOfExposedServices(t *testing.T) {
	st := openEmptyStore(t)
	var findings []core.Finding
	want := map[string][4]string{}
	for _, tc := range []struct {
		data   map[string]any
		titles [4]string
	}{
		{map[string]any{"process": "redis-server", "port": 6379, "auth_enabled": false}, [4]string{
			"谁都能读写 Redis 里的数据", "Anyone can read and change the data in Redis", "누구나 Redis의 데이터를 읽고 바꿀 수 있습니다", "誰でも Redis のデータを読み書きできます",
		}},
		{map[string]any{"process": "postgres", "port": 5432}, [4]string{
			"谁都能连上 PostgreSQL 数据库", "Anyone can reach the PostgreSQL database", "누구나 PostgreSQL 데이터베이스에 접속할 수 있습니다", "誰でも PostgreSQL データベースに接続できます",
		}},
		{map[string]any{"process": "beam.smp", "unit": "rabbitmq-server.service", "port": 5672}, [4]string{
			"谁都能连上 RabbitMQ", "Anyone can reach RabbitMQ", "누구나 RabbitMQ에 접속할 수 있습니다", "誰でも RabbitMQ に接続できます",
		}},
		{map[string]any{"process": "smbd", "port": 445}, [4]string{
			"SMB 文件共享对全网开放", "SMB file sharing is open to the internet", "SMB 파일 공유가 인터넷에 열려 있습니다", "SMB のファイル共有が外部に公開されています",
		}},
		{map[string]any{"process": "dockerd", "port": 2375}, [4]string{
			"谁都能通过 Docker API 控制这台服务器", "Anyone can control this server through Docker API", "누구나 Docker API(으)로 이 서버를 제어할 수 있습니다", "誰でも Docker API からこのサーバーを操作できます",
		}},
		{map[string]any{"process": "BT-Panel", "port": 23456}, [4]string{
			"宝塔 管理后台对全网开放", "The BT (aaPanel) admin panel is open to the internet", "BT (aaPanel) 관리 화면이 인터넷에 열려 있습니다", "BT (aaPanel) の管理画面が外部に公開されています",
		}},
		{map[string]any{"process": "Xtigervnc", "port": 5901}, [4]string{
			"VNC 远程桌面对全网开放", "VNC remote desktop is open to the internet", "VNC 원격 데스크톱이 인터넷에 열려 있습니다", "VNC のリモートデスクトップが外部に公開されています",
		}},
		{map[string]any{"process": "node", "service": "mongo-express", "port": 8081, "auth_enabled": false}, [4]string{
			"Mongo Express 管理后台不用登录就能进", "The Mongo Express admin panel opens without sign-in", "Mongo Express 관리 화면이 로그인 없이 열립니다", "Mongo Express の管理画面がログインなしで開けます",
		}},
		{map[string]any{"process": "zabbix_agentd", "port": 10050}, [4]string{
			"Zabbix agent 监控接口对全网开放", "Zabbix agent monitoring is open to the internet", "Zabbix agent 모니터링이 인터넷에 열려 있습니다", "Zabbix agent の監視情報が外部に公開されています",
		}},
		{map[string]any{"process": "cadvisor", "port": 8082}, [4]string{
			"谁都能看到 cAdvisor 的监控数据", "Anyone can read the monitoring data of cAdvisor", "누구나 cAdvisor의 모니터링 데이터를 볼 수 있습니다", "誰でも cAdvisor の監視データを見られます",
		}},
		{map[string]any{"process": "alist", "port": 5244}, [4]string{
			"AList 对全网开放", "AList is open to the internet", "AList이(가) 인터넷에 열려 있습니다", "AList が外部に公開されています",
		}},
		{map[string]any{"process": "docker-proxy", "port": 9200}, [4]string{
			"9200 端口对全网开放，看起来是 Elasticsearch", "Port 9200 is open to the internet and looks like Elasticsearch", "9200 포트가 인터넷에 열려 있고 Elasticsearch(으)로 보입니다", "ポート 9200 が外部に公開されています（Elasticsearch と思われます）",
		}},
	} {
		tc.data["proto"], tc.data["bind_address"] = "tcp", "0.0.0.0"
		if auth, ok := tc.data["auth_enabled"]; ok {
			tc.data["has_auth_info"], tc.data["auth_enabled"] = true, auth
		}
		eval := core.NewEvalContext([]core.Fact{core.NewFact("ssh", "host-01", "host.socket", "one", tc.data)}, nil, fixedNow)
		for _, r := range zerotrust.DefaultRules() {
			found, err := r.Evaluate(context.Background(), eval)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range found {
				if f.Evidence["service_kind"] == nil {
					continue
				}
				findings = append(findings, f)
				want[f.Asset.ID] = tc.titles
			}
		}
	}
	if _, err := st.UpsertScanFindings(context.Background(), findings, fixedNow); err != nil {
		t.Fatal(err)
	}
	home := getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }})
	alerts, _ := json.Marshal(home.Alerts)
	titles, _ := json.Marshal(slices.Collect(maps.Values(want)))
	if len(want) != 12 {
		t.Fatalf("%d findings", len(want))
	}
	runScript(t, "const alerts = "+string(alerts)+", titles = "+string(titles)+`;
import assert from 'node:assert/strict';
import { alertCopy } from './alerts.js';
import { makeT } from './i18n.js';
const got = alerts.map((a) => ['zh', 'en', 'ko', 'ja'].map((l, i) => alertCopy(a, i, makeT(l)).title));
const sorted = (rows) => rows.map((r) => JSON.stringify(r)).sort();
assert.deepEqual(sorted(got), sorted(titles));
`)
}

// Only a program that strangers reach is called open to the internet, and only a fixed version is an upgrade.
func TestTitlesOfHolesThatAttackersUse(t *testing.T) {
	st := openEmptyStore(t)
	var findings []core.Finding
	for i, tc := range []struct {
		level    core.ReachabilityLevel
		evidence map[string]any
		vuln     core.VulnIntel
	}{
		{core.ReachPublicInferred, nil, core.VulnIntel{Package: "nginx", FixedVersion: "2"}},
		{core.ReachPublicInferred, map[string]any{"loaded_by": "nginx"}, core.VulnIntel{Package: "libssl3", FixedVersion: "2"}},
		{core.ReachPublicInferred, nil, core.VulnIntel{Package: "openssh-server", FixedVersion: "2", Local: true}},
		{core.ReachInstalledNotRunning, nil, core.VulnIntel{Package: "sudo"}},
	} {
		tc.vuln.KEV = true
		f := core.Finding{
			RuleID: "nday.kev_reachable", Module: "module-1-nday", Severity: core.RiskHigh, Reachability: core.Reachability{Level: tc.level}, Vuln: &tc.vuln,
			Asset: core.Asset{Type: "package", ID: fmt.Sprintf("host-01:pkg:%d", i), Name: tc.vuln.Package, Host: "host-01", Scope: core.AssetScopeHost},
		}
		f.SetEvidence(tc.evidence)
		f.EnsureFingerprint("")
		findings = append(findings, f)
	}
	if _, err := st.UpsertScanFindings(context.Background(), findings, fixedNow); err != nil {
		t.Fatal(err)
	}
	alerts, _ := json.Marshal(getHome(t, dashboard.Config{Store: st, Now: func() time.Time { return fixedNow }}).Alerts)
	runScript(t, "const alerts = "+string(alerts)+`;
import assert from 'node:assert/strict';
import { alertCopy } from './alerts.js';
import { makeT } from './i18n.js';
const got = alerts.map((a) => alertCopy(a, 0, makeT('zh'))).map((c) => c.title + '：' + c.action).sort();
assert.deepEqual(got, [
  'Nginx 全网可访问，还有黑客正在用的漏洞：升级到 2',
  'OpenSSH 有黑客正在用的漏洞：升级到 2',
  'libssl3 有黑客正在用的漏洞：升级到 2',
  'sudo 有黑客正在用的漏洞：等修好的版本',
].sort());
`)
}

type stubServers struct {
	calls  int
	setup  dashboard.ServerSetup
	decoys []dashboard.HomeLoginDecoy // its method LoginDecoys is for the config
	placed dashboard.DecoyRequest
	test   dashboard.DecoyTest
	fails  error // of TestDecoy
}

// decoyServers has one decoy that works, one that KYUU cannot see, and a command that is half done.
func decoyServers() *stubServers {
	return &stubServers{
		setup: dashboard.ServerSetup{
			Connected: []dashboard.ConnectedServer{{ID: "tokyo", Address: "203.0.113.10"}, {ID: "paris", Address: "203.0.113.20"}},
			Ways: []dashboard.DecoyWay{
				{ID: "tokyo", DecoyLogin: dashboard.DecoyLogin{Login: "root"}, Sure: true, Read: true},
				{ID: "paris", DecoyLogin: dashboard.DecoyLogin{Login: "debian", KeyFile: "/home/me/.ssh/paris"}},
				{ID: "win1", No: "windows"},
			},
			Decoys: &dashboard.PendingDecoys{Command: "sh '/home/me/.kyuu/decoys.sh'", Script: "#!/bin/sh\n", Servers: []dashboard.DecoyStep{
				{ID: "tokyo", Step: "done", Login: "root"}, {ID: "paris", Step: "failed", Why: "taken", Login: "debian"},
			}},
			Fail2ban: []dashboard.Fail2banServer{{ID: "tokyo", State: "on"}, {ID: "paris", State: "kyuu", Blocks: true}},
			Never:    []dashboard.NeverBlocked{{Address: "203.0.113.99", Servers: []string{"tokyo"}}, {Address: "office.example.com", Servers: []string{"tokyo"}, No: "name"}},
		},
		decoys: []dashboard.HomeLoginDecoy{
			{ID: "decoy-1", Server: "tokyo", PointsTo: "paris", File: "/etc/default/restic-mirror", State: "on", PlacedAt: "2026-04-20T11:00:00Z", ReadAt: "2026-04-20T11:58:00Z"},
			{ID: "decoy-2", Server: "paris", PointsTo: "tokyo", File: "/etc/default/nightly-copy", State: "blind", Why: "no_log", PlacedAt: "2026-04-20T11:00:00Z", ReadAt: ""},
		},
		test: dashboard.DecoyTest{Seen: true, Seconds: 2, From: "203.0.113.9"},
	}
}

func (s *stubServers) ServerSetup() dashboard.ServerSetup { return s.setup }
func (s *stubServers) LoginDecoys(context.Context) ([]dashboard.HomeLoginDecoy, error) {
	return s.decoys, nil
}
func (s *stubServers) PlaceDecoys(_ context.Context, req dashboard.DecoyRequest) error {
	s.calls++
	s.placed = req
	return nil
}
func (s *stubServers) TestDecoy(context.Context, string) (dashboard.DecoyTest, error) {
	s.calls++
	return s.test, s.fails
}
func (s *stubServers) ConnectServer(context.Context, dashboard.ServerRequest) error {
	s.calls++
	return nil
}
func (s *stubServers) AllowBlocking(context.Context, dashboard.ServerRequest) error {
	s.calls++
	return nil
}
func (s *stubServers) MoveServer(context.Context, dashboard.ServerMove) error {
	s.calls++
	return nil
}
func (s *stubServers) FindServers(context.Context) (dashboard.FoundServers, error) {
	s.calls++
	return dashboard.FoundServers{File: "~/.ssh/config", Servers: []dashboard.FoundServer{
		{Name: "lyon", Host: "203.0.113.30", Port: 22, Login: "root"}, {Name: "office", Host: "10.0.0.8", Port: 22, Login: "me", No: "jump"},
	}}, nil
}
func (s *stubServers) BringServers(_ context.Context, req dashboard.BringRequest) error {
	s.calls++
	p := &dashboard.PendingBring{Do: "connect", Command: "sh '/home/me/.kyuu/bring.sh'", Script: "#!/bin/sh\n"}
	for _, name := range req.Names {
		p.Servers = append(p.Servers, dashboard.BringStep{ID: name, Step: "wait", Login: "root"})
	}
	s.setup.Bring = p
	return nil
}
func (s *stubServers) SettleFail2ban(context.Context, dashboard.Fail2banRequest) error {
	s.calls++
	return nil
}
func (s *stubServers) UndoBring(context.Context, dashboard.UndoRequest) error {
	s.calls++
	return nil
}
func (s *stubServers) RemoveServer(context.Context, dashboard.ServerRemoval) (dashboard.ServerCleanup, error) {
	s.calls++
	return dashboard.ServerCleanup{}, nil
}

// Whoever reaches the console over a network cannot change the servers, not even with the token of the console.
func TestServersChangeOnThisComputerOnly(t *testing.T) {
	desk := &stubServers{}
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dashboard.NewServer(dashboard.Config{Store: openEmptyStore(t), Ledger: ledger, EnableInteractive: true, Console: &stubConsoleController{}, Chat: &stubChat{}, Servers: desk})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(method, path string, change func(*http.Request)) *httptest.ResponseRecorder {
		req := newLoopbackRequest(method, path)
		req.Host = "127.0.0.1:8787"
		if method == http.MethodPost {
			req = postConsole(path, `{"host":"203.0.113.10","id":"web-1"}`)
		}
		change(req)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	offers := func(rec *httptest.ResponseRecorder) bool { return strings.Contains(rec.Body.String(), `"setup":{`) }
	if rec := ask(http.MethodGet, "/api/v1/home", func(*http.Request) {}); !offers(rec) {
		t.Fatalf("this computer cannot connect a server: %s", rec.Body)
	}
	for name, change := range map[string]func(*http.Request){
		"another computer": func(r *http.Request) { r.RemoteAddr = "192.0.2.7:4000" },
		"a proxy":          func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.7") },
		"another name":     func(r *http.Request) { r.Host = "kyuu.example.com" },
	} {
		if offers(ask(http.MethodGet, "/api/v1/home", change)) {
			t.Errorf("%s is offered to connect a server", name)
		}
		for _, path := range []string{"/api/v1/servers", "/api/v1/servers/blocking", "/api/v1/servers/move", "/api/v1/servers/remove", "/api/v1/servers/decoys", "/api/v1/servers/decoys/test", "/api/v1/servers/found", "/api/v1/servers/bring", "/api/v1/servers/fail2ban", "/api/v1/servers/undo"} {
			if rec := ask(http.MethodPost, path, change); rec.Code < 400 {
				t.Errorf("POST %s from %s = %d", path, name, rec.Code)
			}
		}
	}
	if rec := ask(http.MethodPost, "/api/v1/servers", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); rec.Code != http.StatusForbidden {
		t.Errorf("POST from another site = %d", rec.Code)
	}
	if desk.calls != 0 {
		t.Errorf("%d changes got through", desk.calls)
	}
	if rec := ask(http.MethodPost, "/api/v1/servers", func(*http.Request) {}); rec.Code != http.StatusOK || desk.calls != 1 {
		t.Errorf("POST from this computer = %d: %s", rec.Code, rec.Body)
	}
}

// The page and the desk agree on this JSON. The history names the servers of a decoy, and never how the person logs in.
func TestDecoysOfThePage(t *testing.T) {
	desk := decoyServers()
	ledger, err := security.OpenLedger(filepath.Join(t.TempDir(), "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := dashboard.Config{Store: openEmptyStore(t), Ledger: ledger, EnableInteractive: true, Console: &stubConsoleController{}, Chat: &stubChat{}, Servers: desk, LoginDecoys: desk.LoginDecoys}
	srv, err := dashboard.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	const decoys = `"login_decoys":[{"id":"decoy-1","server":"tokyo","points_to":"paris","file":"/etc/default/restic-mirror","state":"on","why":"","alone":false,"placed_at":"2026-04-20T11:00:00Z","read_at":"2026-04-20T11:58:00Z","used":false}`
	const place = `{"ids":["tokyo","paris"],"off":false,"ways":{"paris":{"login":"debian","key_file":"/home/me/.ssh/paris"}},"passphrase":"a synthetic passphrase","lang":"zh"}`

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/servers/decoys", place))
	for _, want := range []string{
		`"ways":[{"id":"tokyo","login":"root","key_file":"","sure":true,"read":true,"no":""}`,
		`"decoys":{"off":false,"command":"sh '/home/me/.kyuu/decoys.sh'","script":"#!/bin/sh\n","finished":false,"servers":[{"id":"tokyo","step":"done","why":"","file":"","login":"root"},{"id":"paris","step":"failed","why":"taken","file":"","login":"debian"}]}`,
		decoys,
	} {
		// The page gets the quote of a shell escaped.
		if body := strings.ReplaceAll(rec.Body.String(), `\u0027`, `'`); rec.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("home = %d %s, want %s", rec.Code, body, want)
		}
	}
	if got := desk.placed; !slices.Equal(got.IDs, []string{"tokyo", "paris"}) || got.Off || got.Ways["paris"] != (dashboard.DecoyLogin{Login: "debian", KeyFile: "/home/me/.ssh/paris"}) || got.Passphrase != "a synthetic passphrase" || got.Lang != "zh" {
		t.Errorf("the desk got %+v", got)
	}
	entries, err := ledger.List()
	if err != nil {
		t.Fatal(err)
	}
	history, _ := json.Marshal(entries)
	if !strings.Contains(string(history), "tokyo, paris") {
		t.Errorf("the history does not name the servers: %s", history)
	}
	for _, secret := range []string{"debian", ".ssh", "synthetic"} {
		if strings.Contains(string(history), secret) {
			t.Errorf("the history has %q: %s", secret, history)
		}
	}

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/servers/decoys/test", `{"id":"decoy-1"}`))
	if got := strings.TrimSpace(rec.Body.String()); got != `{"seen":true,"seconds":2,"from":"203.0.113.9","why":""}` {
		t.Errorf("test = %d %s", rec.Code, got)
	}
	desk.fails = &dashboard.CodedError{Code: dashboard.CodeTriedLately, Err: errors.New("app: tried a moment ago")}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, postConsole("/api/v1/servers/decoys/test", `{"id":"decoy-1"}`))
	if rec.Code < 400 || !strings.Contains(rec.Body.String(), `"code":"tried_lately"`) {
		t.Errorf("a second test = %d %s", rec.Code, rec.Body)
	}

	// A read-only page shows the decoys and changes none, though this process could.
	cfg.EnableInteractive = false
	if srv, err = dashboard.NewServer(cfg); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, newLoopbackRequest(http.MethodGet, "/api/v1/home"))
	if body := rec.Body.String(); !strings.Contains(body, decoys) || !strings.Contains(body, `"setup":null`) {
		t.Errorf("read-only home = %s", body)
	}
	calls := desk.calls
	for _, path := range []string{"/api/v1/servers/decoys", "/api/v1/servers/decoys/test"} {
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, postConsole(path, place))
		if rec.Code != http.StatusMethodNotAllowed || desk.calls != calls {
			t.Errorf("POST %s on a read-only page = %d", path, rec.Code)
		}
	}
}
