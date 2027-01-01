package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/store"
)

// Nothing leaves before the owner has set a channel. It works without a restart,
// and nobody gets to read its address.
func TestMessagesGoOnlyWhereTheOwnerWants(t *testing.T) {
	var mu sync.Mutex
	var got []string
	status := http.StatusInternalServerError
	phone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, r.URL.Path+" "+string(body))
		w.WriteHeader(status)
	}))
	defer phone.Close()
	messages := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return got
	}

	server := t.TempDir()
	if err := os.CopyFS(server, os.DirFS(filepath.Join("..", "..", "demo", "fixtures", "host-02"))); err != nil {
		t.Fatal(err)
	}
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: server})
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	s.wait("first audit", func() bool { return s.home().Audit == "" && s.hasAlerts() })
	if up := s.upkeepNow(); !up.Notify.Ask || up.Notify.Kind != "" || len(messages()) != 0 {
		t.Fatalf("before anybody chose: %+v, %q", up.Notify, messages())
	}

	secret := phone.URL + "/a-secret-topic"
	set := map[string]string{"kind": "ntfy", "secret": secret, "lang": "en"}
	if code, _, why := s.upkeep("notify", "application/json", jsonBody(t, set)); code != http.StatusBadRequest || why != dashboard.CodeNotifyFailed {
		t.Fatalf("a channel that does not answer = %d %s", code, why)
	}
	if up := s.upkeepNow(); up.Notify.Kind != "" {
		t.Fatalf("KYUU keeps a channel that does not work: %+v", up.Notify)
	}
	mu.Lock()
	status, got = http.StatusOK, nil
	mu.Unlock()
	if code, up, why := s.upkeep("notify", "application/json", jsonBody(t, set)); code != http.StatusOK || up.Notify.Kind != "ntfy" || !up.Notify.Urgent {
		t.Fatalf("notify = %d %s, %+v", code, why, up.Notify)
	}
	if m := messages(); len(m) != 1 || !strings.HasPrefix(m[0], "/a-secret-topic ") {
		t.Fatalf("the test message: %q", m)
	}
	s.audit()
	s.wait("what to act on at once", func() bool { return len(messages()) == 2 })
	if m := messages()[1]; !strings.Contains(m, "CRITICAL") || strings.Contains(m, "MEDIUM") {
		t.Errorf("the message of the audit: %s", m)
	}

	home, _ := http.Get(s.url + "/api/v1/home")
	page, _ := io.ReadAll(home.Body)
	_ = home.Body.Close()
	files := map[string][]byte{"the page": page, "the output": []byte(s.out.String())}
	for _, file := range []string{cfgPath, cfg.Storage.LedgerPath, filepath.Join(upkeepDir(&cfg), "notes.json")} {
		files[file], _ = os.ReadFile(file)
	}
	for name, raw := range files {
		if bytes.Contains(raw, []byte("a-secret-topic")) {
			t.Errorf("%s shows the address of the channel", name)
		}
	}
	if raw := files[cfgPath]; !bytes.Contains(raw, []byte(ownChannelRef)) {
		t.Error("kyuu.yaml does not name the channel")
	}

	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	used := time.Now().Add(-time.Hour)
	waits := func() int {
		if err := st.HoldAlert(t.Context(), "decoy", "203.0.113.7", core.IntrusionAlert{Event: core.TrapTriggerEvent{TriggeredAt: used}}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if code, _, why := s.upkeep("notify/kinds", "application/json", strings.NewReader(`{"intrusions":true}`)); code != http.StatusOK {
			t.Fatalf("kinds = %d %s", code, why)
		}
		return unsent(t, st, 24*time.Hour)
	}
	if waits() != 1 {
		t.Error("an alert is lost while a channel is on")
	}
	if code, up, why := s.upkeep("notify", "application/json", strings.NewReader(`{}`)); code != http.StatusOK || up.Notify.Kind != "" || up.Notify.Ask {
		t.Fatalf("end = %d %s, %+v", code, why, up.Notify)
	}
	if raw, _ := os.ReadFile(cfgPath); bytes.Contains(raw, []byte(ownChannelRef)) {
		t.Error("kyuu.yaml still has the channel")
	}
	if unsent(t, st, 72*time.Hour) != 0 {
		t.Error("the next channel would get the old alerts")
	}
}

// When the new config or a restored backup does not work, serve begins again with its old config. A channel that the owner
// set or ended meanwhile stays that way.
func TestOldConfigKeepsTheChannelOfThePage(t *testing.T) {
	phone := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer phone.Close()
	_, g, cfg := spaceData(t)
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	if code, _, why := s.upkeep("notify", "application/json", jsonBody(t, map[string]string{"kind": "ntfy", "secret": phone.URL + "/ours", "lang": "zh"})); code != http.StatusOK {
		t.Fatalf("notify = %d %s", code, why)
	}
	if code, _, why := s.upkeep("notify/kinds", "application/json", strings.NewReader(`{"intrusions":true}`)); code != http.StatusOK {
		t.Fatalf("kinds = %d %s", code, why)
	}
	cfg.Targets = []core.TargetConfig{demoFixtureTarget(t, "host-02")}
	cfg.Storage.DBPath = filepath.Join(g.ConfigPath, "kyuu.db")
	if err := core.SaveConfig(g.ConfigPath, &cfg); err != nil {
		t.Fatal(err)
	}
	s.openedAgain(2)
	if n := s.upkeepNow().Notify; n.Kind != "ntfy" || !n.Intrusions || n.Urgent {
		t.Errorf("the channel is lost: %+v", n)
	}
	if code, _, why := s.upkeep("notify", "application/json", strings.NewReader(`{}`)); code != http.StatusOK {
		t.Fatalf("end = %d %s", code, why)
	}
	s.openedAgain(3) // the page changed the config that does not work, so KYUU tried it again
	if n := s.upkeepNow().Notify; n.Kind != "" {
		t.Errorf("the channel is back: %+v", n)
	}
}

func unsent(t *testing.T, st *store.Store, later time.Duration) int {
	alerts, err := st.UnsentAlerts(t.Context(), time.Now().Add(later), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return len(alerts)
}

// An intrusion is dealt with until its decoy is used again.
func TestDealtWithUntilTheNextUse(t *testing.T) {
	at := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	c := &dashboardChat{}
	c.state.Steps = map[string]dashboard.IntrusionProgress{dashboard.IntrusionID("web-1", "203.0.113.7"): {Done: [4]bool{true, true, true, true}, UpdatedAt: at}}
	for _, tc := range []struct {
		ip   string
		used time.Time
		want bool
	}{{"203.0.113.7", at.Add(-time.Hour), true}, {"203.0.113.7", at.Add(time.Hour), false}, {"203.0.113.8", at.Add(-time.Hour), false}} {
		alert := core.IntrusionAlert{Trap: core.IssuedTrap{Host: "web-1"}, Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: tc.ip, TriggeredAt: tc.used}}
		if got := c.handled(alert); got != tc.want {
			t.Errorf("%s at %s: dealt with %t", tc.ip, tc.used.Format(time.TimeOnly), got)
		}
	}
}

// The channel says what its three switches allow, and nothing after the owner ended it.
func TestOwnChannelSaysWhatItMay(t *testing.T) {
	alert := func(ip string) core.NotificationEvent {
		return core.NotificationEvent{Kind: core.NotifyIntrusionAlert, Intrusion: &core.IntrusionAlert{
			Trap: core.IssuedTrap{Host: "web-1"}, Event: core.TrapTriggerEvent{Kind: core.TrapEventIntrusion, Tier: core.TrapTierInternal, SourceIP: ip},
		}}
	}
	finding := func(sev core.RiskLevel) core.NotificationEvent {
		return core.NotificationEvent{Kind: core.NotifyLiveFinding, Finding: &core.Finding{Severity: sev}}
	}
	block := func(event string) core.NotificationEvent {
		return core.NotificationEvent{Kind: core.NotifyEnforcement, Enforcement: &core.EnforcementNotice{Event: event}}
	}
	events := map[string]core.NotificationEvent{
		"intrusion": alert("203.0.113.7"), "critical": finding(core.RiskCritical), "high": finding(core.RiskHigh), "waits": block(core.NoticePending), "done": block(core.NoticeExecuted),
		"digest": {Kind: core.NotifyReconDigest, Recon: &core.ReconDigest{}}, "version": {Kind: core.NotifyUpkeep, Upkeep: &core.UpkeepNotice{Release: "0.15.0"}},
		"old intrusion": {Kind: core.NotifyAuditSummary, Report: &core.AuditReport{ActiveIntrusions: []core.IntrusionAlert{{}}, PushFindings: []core.Finding{{Severity: core.RiskHigh}}}},
		"summary":       {Kind: core.NotifyAuditSummary, Report: &core.AuditReport{PushFindings: []core.Finding{{Severity: core.RiskHigh}, {Severity: core.RiskCritical}}}},
	}
	for want, only := range map[string]core.NotifyOnly{
		"":                 {},
		"intrusion":        {Intrusions: true},
		"critical summary": {Urgent: true},
		"waits":            {Approvals: true},
	} {
		sink := &heard{}
		c := &ownChannel{now: time.Now, only: only, to: sink, told: make(map[string]time.Time)}
		var got []string
		for _, name := range []string{"critical", "digest", "done", "high", "intrusion", "old intrusion", "summary", "version", "waits"} {
			sink.n = 0
			if err := c.Notify(context.Background(), events[name]); err != nil {
				t.Fatal(err)
			}
			if sink.n > 0 {
				got = append(got, name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%+v: %q, want %q", only, got, want)
		}
	}

	var pool []core.Finding
	for i := range 9 { // which the channel leaves out, so they stay new
		pool = append(pool, core.Finding{Fingerprint: fmt.Sprint("high", i), Severity: core.RiskHigh, Status: core.StatusNew, Reachability: core.Reachability{Level: core.ReachPublicVerified}})
	}
	pool = append(pool, core.Finding{Fingerprint: "critical", Severity: core.RiskCritical, Status: core.StatusNew})
	push := withWanted(core.SelectTopPushFindings(pool), pool, []core.Notifier{&ownChannel{only: core.NotifyOnly{Urgent: true}, to: &heard{}}})
	if len(push) != 6 || !slices.ContainsFunc(push, func(f core.Finding) bool { return f.Fingerprint == "critical" }) {
		t.Errorf("a critical finding waits behind what the channel leaves out: %v", push)
	}

	sink := &heard{}
	at := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	c := &ownChannel{now: func() time.Time { return at }, only: core.NotifyOnly{Intrusions: true}, to: sink, told: make(map[string]time.Time)}
	for range 50 {
		_ = c.Notify(context.Background(), alert("203.0.113.7"))
	}
	_ = c.Notify(context.Background(), alert("203.0.113.8"))
	if sink.n != 2 {
		t.Errorf("%d messages about two addresses", sink.n)
	}
	c.clear()
	if _ = c.Notify(context.Background(), alert("203.0.113.9")); sink.n != 2 {
		t.Error("a message after the owner ended them")
	}
}

type heard struct{ n int }

func (h *heard) ID() string { return "test.heard" }
func (h *heard) Notify(context.Context, core.NotificationEvent) error {
	h.n++
	return nil
}
