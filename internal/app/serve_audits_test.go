package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

// tickingClock is one second later at every look, so no two audits begin at the same time.
func tickingClock() func() time.Time {
	var looks atomic.Int64
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return start.Add(time.Duration(looks.Add(1)) * time.Second) }
}

func TestServeAuditsRunOneAtATime(t *testing.T) {
	began, end := make(chan struct{}, 8), make(chan error)
	a := &serveAudits{ctx: t.Context(), now: tickingClock(), done: make(chan error, 1), run: func(context.Context) error {
		began <- struct{}{}
		return <-end
	}}
	a.state.First = true
	a.start()
	<-began
	a.start()
	if a.State().Requested {
		t.Error("the regular audit counts as asked for")
	}
	a.Request()
	a.Request()
	if got := a.State(); !got.Requested || !got.First || !got.Last.IsZero() {
		t.Errorf("during the first audit: %+v", got)
	}

	// The one that was asked for meanwhile begins, and only that one.
	end <- errors.New("a server did not answer")
	a.finish(<-a.done)
	<-began
	first := a.State()
	if !first.Requested || first.First || first.Last.IsZero() {
		t.Errorf("after the first audit: %+v", first)
	}
	end <- nil
	a.finish(<-a.done)
	if got := a.State(); got.Requested || got.First || !got.Last.After(first.Last) {
		t.Errorf("after the second audit: %+v", got)
	}
	// Results that could not be stored are none: the page keeps the time of those it shows.
	last := a.State().Last
	a.start()
	<-began
	end <- stoppedAudit{error: errors.New("write facts: database or disk is full (13)")}
	a.finish(<-a.done)
	if got := a.State(); !got.Last.Equal(last) || got.Failed != "disk" {
		t.Errorf("after an audit that a full disk stopped: %+v", got)
	}
	// The computer slept during an audit: another one follows, which nobody asked for.
	a.start()
	<-began
	a.refresh()
	end <- errors.New("a server did not answer")
	a.finish(<-a.done)
	<-began
	if a.State().Requested {
		t.Error("the audit after a sleep counts as asked for")
	}
	end <- nil
	a.finish(<-a.done)
	select {
	case <-began:
		t.Error("two requests during one audit started two more")
	case <-time.After(50 * time.Millisecond):
	}
}

func editJSON(t *testing.T, path string, change func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	change(d)
	if raw, err = json.Marshal(d); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func editServer(t *testing.T, servers, host string, change func(map[string]any)) {
	t.Helper()
	editJSON(t, filepath.Join(servers, host, "host_snapshot.json"), change)
}

// entries returns a list of objects in a host snapshot. Changes to them are changes to the snapshot.
func entries(d map[string]any, name string) []map[string]any {
	list, _ := d[name].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (s *servedConsole) audit() int {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.url+"/api/v1/audits", strings.NewReader("{}"))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

// After a fix, an audit from the console takes the alert away. When it cannot read the server, the alert stays
// and is older than that audit.
func TestServeAuditsAgainFromTheConsole(t *testing.T) {
	servers := t.TempDir()
	if err := os.CopyFS(servers, os.DirFS(filepath.Join("..", "..", "demo", "fixtures"))); err != nil {
		t.Fatal(err)
	}
	server := filepath.Join(servers, "host-02")
	cfgPath, cfg := newPartialAuditConfig(t, core.TargetConfig{ID: "host-02", Type: core.TargetTypeFixture, FixturePath: server})
	savePartialAuditConfig(t, cfgPath, &cfg)
	g := partialAuditGlobals(cfgPath, nil)
	g.Now = tickingClock()
	s := serveConsole(t, g, ServeOptions{DashboardInteractive: true})
	redis := func() (dashboard.HomeAlert, bool) {
		for _, a := range s.home().Alerts {
			if strings.Contains(a.Raw, "Redis") {
				return a, true
			}
		}
		return dashboard.HomeAlert{}, false
	}
	again := func(what string) {
		t.Helper()
		before := s.home().Audits.Last
		if code := s.audit(); code != http.StatusAccepted {
			t.Fatalf("POST /api/v1/audits = %d", code)
		}
		s.wait(what, func() bool { a := s.home().Audits; return !a.Running && a.Last > before })
	}
	s.wait("alerts on the home page", s.hasAlerts)
	found, ok := redis()
	if !ok || found.Seen < s.home().Audits.Last {
		t.Fatalf("the first audit left %+v", found)
	}

	editServer(t, servers, "host-02", func(d map[string]any) {
		for _, x := range entries(d, "listening_sockets") {
			if x["service"] == "redis" {
				x["bind_address"], x["firewall_allowed"], x["external_verified"] = "127.0.0.1", false, false
			}
		}
	})
	if err := os.Rename(server, server+"-off"); err != nil {
		t.Fatal(err)
	}
	again("the audit of a server that is off")
	if a, ok := redis(); !ok || a.Seen != found.Seen || a.Seen >= s.home().Audits.Last {
		t.Errorf("an audit that did not read the server left %+v", a)
	}

	if err := os.Rename(server+"-off", server); err != nil {
		t.Fatal(err)
	}
	again("the audit after the fix")
	if a, ok := redis(); ok {
		t.Errorf("the audit after the fix left %+v", a)
	}
}

func TestServeOnlyAuditsForAConsoleWithControls(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	if code := s.audit(); code != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/v1/audits = %d, want 405", code)
	}
}

// The console is where a beginner learns how to connect the first server, so it opens without a config file.
func TestServeOpensTheConsoleWithoutAServer(t *testing.T) {
	t.Chdir(t.TempDir())
	g := GlobalOptions{NoLLM: true, NoColor: true, Stderr: io.Discard, Program: "./kyuu"}
	s := serveConsole(t, g, ServeOptions{})
	home := s.home()
	if home.Audit != dashboard.AuditNone || home.Audits != nil || home.Commands.Init != "./kyuu init" {
		t.Errorf("home without a server: %+v", home)
	}
	s.wait("the way to a server in the log", func() bool {
		return strings.Contains(s.out.String(), " KYUU serve · no servers yet · ./kyuu init connects one")
	})
	s.stop()
	if err := <-s.done; err != nil {
		t.Errorf("serve: %v", err)
	}

	g.Stdout = io.Discard
	for name, tc := range map[string]struct {
		config string
		opts   ServeOptions
	}{
		"a config file that the person named": {config: "servers.yaml", opts: ServeOptions{Dashboard: true}},
		"no console":                          {opts: ServeOptions{}},
		"one audit":                           {opts: ServeOptions{Dashboard: true, Once: true}},
	} {
		g.ConfigPath = tc.config
		tc.opts.ListenAddr = "127.0.0.1:0"
		if err := RunServe(t.Context(), g, tc.opts); err == nil {
			t.Errorf("%s: serve started without a config file", name)
		}
	}
}
