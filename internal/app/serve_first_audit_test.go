package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// servedConsole is a running kyuu serve --dashboard with a day between audits.
type servedConsole struct {
	t    *testing.T
	url  string
	out  *syncOutput
	stop context.CancelFunc
	done chan error // closed after the result
}

func serveConsole(t *testing.T, g GlobalOptions, opts ServeOptions) *servedConsole {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &servedConsole{t: t, out: &syncOutput{}, stop: cancel, done: make(chan error, 1)}
	g.Stdout = s.out
	ready := make(chan string, 1)
	opts.ListenAddr, opts.Interval, opts.Dashboard, opts.DashboardReadyCh = "127.0.0.1:0", "24h", true, ready
	go func() {
		s.done <- RunServe(ctx, g, opts)
		close(s.done)
	}()
	t.Cleanup(func() {
		cancel()
		<-s.done
	})
	s.wait("console", func() bool {
		select {
		case addr := <-ready:
			s.url = "http://" + addr
		default:
		}
		return s.url != ""
	})
	return s
}

func (s *servedConsole) wait(what string, ok func() bool) {
	s.t.Helper()
	waitFor(s.t, what, s.done, ok, s.out.String)
}

func (s *servedConsole) get(path string, into any) {
	s.t.Helper()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get(s.url + path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("GET %s = %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		s.t.Fatal(err)
	}
}

// home is the part of the home page data these tests look at.
func (s *servedConsole) home() (home struct {
	Audit    string                 `json:"audit"`
	Audits   *dashboard.HomeAudits  `json:"audits"`
	Commands dashboard.HomeCommands `json:"commands"`
	Alerts   []dashboard.HomeAlert  `json:"alerts"`
	Servers  []dashboard.HomeServer `json:"servers"`
	Score    *int                   `json:"score"`
	Locked   bool                   `json:"locked"`
	Missed   []dashboard.HomeMiss   `json:"missed"`
	Setup    *dashboard.ServerSetup `json:"setup"`
	Blocking dashboard.HomeBlocking `json:"blocking"`
}) {
	s.t.Helper()
	s.get("/api/v1/home", &home)
	return home
}

func (s *servedConsole) hasAlerts() bool { return len(s.home().Alerts) > 0 }

// published reports whether the console got an event of this kind, which makes open pages load again.
func (s *servedConsole) published(kind string) bool {
	s.t.Helper()
	var defense dashboard.DefenseResponse
	s.get("/api/v1/defense", &defense)
	for _, ev := range defense.RecentEvents {
		if ev.Kind == kind {
			return true
		}
	}
	return false
}

// heldAudits holds every audit after it has read the servers and before it stores anything, until release is
// closed, whatever the context says. started gets a value when the first one is held.
func heldAudits(g *GlobalOptions) (started <-chan struct{}, release chan struct{}) {
	held := make(chan struct{}, 1)
	release = make(chan struct{})
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "test.held", ModuleName: "test", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) {
			select {
			case held <- struct{}{}:
			default:
			}
			<-release
			return nil, nil
		}})
	}
	return held, release
}

func TestServeAuditsAtStart(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	s.wait("alerts on the home page", s.hasAlerts)
	s.wait("audit event", func() bool { return s.published("audit_complete") })
	if home := s.home(); home.Audit != "" || len(home.Servers) != 1 || home.Score == nil {
		t.Errorf("home after the first audit: %+v", home)
	}
}

func TestServeOpensTheConsoleBeforeTheFirstAuditEnds(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	started, release := heldAudits(&g)
	defer func() { close(release) }()
	s := serveConsole(t, g, ServeOptions{})
	s.wait("first audit", func() bool { return len(started) > 0 })
	if home := s.home(); home.Audit != "running" || len(home.Alerts) != 0 || len(home.Servers) != 0 || home.Score != nil {
		t.Errorf("the home page shows half an audit: %+v", home)
	}
	close(release)
	release = make(chan struct{})
	s.wait("alerts on the home page", s.hasAlerts)
	s.wait("end of the first audit", func() bool { return s.home().Audit == "" })
}

func TestServeStopsDuringAnAudit(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	started, release := heldAudits(&g)
	defer close(release)
	s := serveConsole(t, g, ServeOptions{})
	s.wait("first audit", func() bool { return len(started) > 0 })
	s.stop()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve waits for the audit")
	}
}

func TestServeReportsAFailedFirstAudit(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: filepath.Join(t.TempDir(), "missing")})
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	s.wait("failed source in the log", func() bool {
		return strings.Contains(s.out.String(), " KYUU serve · source failed · target host-02 · collectors: stat fixture_path ")
	})
	s.wait("reason on the home page", func() bool {
		home := s.home()
		return home.Audit == "" && len(home.Servers) == 1 && home.Servers[0].Why == "not_found"
	})
	s.wait("event for the open pages", func() bool { return s.published("info") })
	if s.published("audit_complete") {
		t.Error("a failed audit counts as complete")
	}
}

// An audit that stops stores nothing. What the store still has must not pass for its results, until an audit
// from anywhere stores new ones.
func TestServeSaysThatItsAuditStopped(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	audit := func() {
		t.Helper()
		if _, err := RunAudit(context.Background(), partialAuditGlobals(cfgPath, io.Discard), AuditOptions{NoNotify: true}); err != nil {
			t.Fatal(err)
		}
	}
	audit()
	g := partialAuditGlobals(cfgPath, nil)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "test.broken", ModuleName: "test", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) {
			return nil, errors.New("broken rule")
		}})
	}
	s := serveConsole(t, g, ServeOptions{})
	s.wait("stopped audit on the home page", func() bool { return s.home().Audit == dashboard.AuditFailed })
	if home := s.home(); home.Score != nil || len(home.Alerts) == 0 || len(home.Servers) != 1 || home.Servers[0].Why != "no_results" {
		t.Errorf("home after an audit that stopped: %+v", home)
	}
	var list bytes.Buffer
	var partial *PartialAuditError
	if _, err := RunShowList(context.Background(), partialAuditGlobals(cfgPath, &list)); !errors.As(err, &partial) || !strings.Contains(list.String(), " Source failed · audit · ") {
		t.Errorf("kyuu show: %v\n%s", err, list.String())
	}
	audit()
	if home := s.home(); home.Audit != "" || home.Score == nil || len(home.Servers) != 1 || home.Servers[0].Why != "" {
		t.Errorf("home after an audit from the command line: %+v", home)
	}
}

// Whoever waits for messages would take silence for a good audit. One message per outage is enough.
func TestServeSendsAMessageWhenItsAuditStops(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	var mu sync.Mutex
	var sent []core.SourceFailure
	g := partialAuditGlobals(cfgPath, nil)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return errors.Join(
			reg.RegisterRule(core.RuleFunc{RuleID: "test.broken", ModuleName: "test", Fn: func(context.Context, core.EvalContext) ([]core.Finding, error) {
				return nil, errors.New("broken rule")
			}}),
			reg.RegisterNotifier(core.NotifierFunc{PluginID: "test.sent", Fn: func(_ context.Context, ev core.NotificationEvent) error {
				mu.Lock()
				defer mu.Unlock()
				sent = append(sent, ev.Report.FailedSources...)
				return nil
			}}))
	}
	for range 2 {
		s := serveConsole(t, g, ServeOptions{})
		s.wait("reason in the log", func() bool { return strings.Contains(s.out.String(), "broken rule") })
		s.stop()
		<-s.done
	}
	if len(sent) != 1 || sent[0].Kind != core.SourceKindAudit || !strings.Contains(sent[0].Error, "broken rule") {
		t.Errorf("sent %+v", sent)
	}
}

// The results of an audit count, also when nobody could be told about them.
func TestServeKeepsAnAuditWhoseMessageWasNotSent(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterNotifier(core.NotifierFunc{PluginID: "test.down", Fn: func(context.Context, core.NotificationEvent) error {
			return errors.New("channel is down")
		}})
	}
	s := serveConsole(t, g, ServeOptions{})
	s.wait("reason in the log", func() bool { return strings.Contains(s.out.String(), "channel is down") })
	if home := s.home(); home.Audit != "" || len(home.Alerts) == 0 || home.Score == nil {
		t.Errorf("home: %+v", home)
	}
}

func TestServeUsesTheFirstAuditLikeEveryAudit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kyuu.yaml")
	fixture, err := filepath.Abs(filepath.Join("..", "zerotrust", "testdata", "ai-host"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := enforceTestConfig(t, dir, core.TargetConfig{ID: "gpu-01", Name: "gpu-01", Type: core.TargetTypeFixture, FixturePath: fixture})
	cfg.AutoDefense.CoalesceWindow = "0s"
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	g.ExtraPlugins = func(reg *core.Registry) error {
		return reg.RegisterRule(core.RuleFunc{RuleID: "forensics.test", ModuleName: "forensics", Fn: func(_ context.Context, eval core.EvalContext) ([]core.Finding, error) {
			return []core.Finding{{
				RuleID: "forensics.test", Module: "forensics", Title: "Test finding", Severity: core.RiskCritical,
				Asset: core.Asset{ID: "gpu-01", Host: "gpu-01", Scope: core.AssetScopeHost}, LastSeenAt: eval.Now,
			}}, nil
		}})
	}
	wakes := make(chan anomaly.WakeRecord, 8)
	s := serveConsole(t, g, ServeOptions{
		AutoDefend:         true,
		OnWakeCompleted:    func(rec anomaly.WakeRecord) { wakes <- rec },
		EnforcementChannel: &recordingHostChannel{available: map[string]bool{"gpu-01": true}},
	})
	s.wait("enforcement of the findings", func() bool {
		return strings.Contains(s.out.String(), " KYUU enforce · executed · restrict_service_port ollama:11434 · gpu-01 · enf_")
	})
	s.wait("auto-defense of the findings", func() bool { return len(wakes) > 0 })
}

// typedPassphrase is a terminal on which the operator types the passphrase once.
type typedPassphrase struct{ io.Reader }

func (typedPassphrase) IsTTY() bool { return true }

func TestServeAsksForThePassphraseOnce(t *testing.T) {
	t.Setenv("KYUU_PASSPHRASE", "")
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	if _, err := OpenVaultIfNeeded(g, &cfg, true); err != nil {
		t.Fatal(err)
	}
	prompts := &syncOutput{}
	g.Stdin, g.Stderr, g.Passphrase = typedPassphrase{strings.NewReader(g.Passphrase + "\n")}, prompts, ""
	s := serveConsole(t, g, ServeOptions{})
	s.wait("alerts on the home page", s.hasAlerts)
	if got := prompts.String(); strings.Count(got, "Vault passphrase: ") != 1 {
		t.Errorf("prompts %q, want one", got)
	}
}
