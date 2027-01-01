package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// boardOfTest is a board whose rounds the test calls.
type boardOfTest struct {
	*liveBoard
	t     *testing.T
	clock time.Time
	told  []string // titles
}

func newBoardOfTest(t *testing.T, st *store.Store, at time.Time) *boardOfTest {
	b := &boardOfTest{t: t, clock: at}
	b.liveBoard = &liveBoard{
		st: st, now: func() time.Time { return b.clock }, began: at, problems: make(liveProblems),
		server: func(_ context.Context, n anomaly.Notice) string { return "web-01" },
		tell: func(_ context.Context, f core.Finding) error {
			b.told = append(b.told, f.Title)
			return nil
		},
		failed: func(err error) { t.Error(err) },
	}
	return b
}

// after lets some time pass, takes notices and does a round.
func (b *boardOfTest) after(d time.Duration, notices ...anomaly.Notice) {
	b.clock = b.clock.Add(d)
	for _, n := range notices {
		n.At, n.Hostname = b.clock, "app.example.test"
		b.add(n)
	}
	b.round(context.Background(), false)
}

// open returns "status title" of the live findings that are not fixed.
func (b *boardOfTest) open() []string {
	b.t.Helper()
	all, err := b.st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, f := range all {
		if f.Live() && f.Status != core.StatusFixed {
			out = append(out, string(f.Status)+" "+f.Title)
		}
	}
	slices.Sort(out)
	return out
}

func (b *boardOfTest) want(what string, got []string, want ...string) {
	b.t.Helper()
	if !slices.Equal(got, want) {
		b.t.Errorf("%s:\n %s\nwant\n %s", what, strings.Join(got, "\n "), strings.Join(want, "\n "))
	}
}

func openStoreOfTest(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "kyuu.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newKey(client string) anomaly.Notice {
	return anomaly.Notice{Rule: core.RuleLiveGatewayChange, Client: client, Evidence: map[string]any{"change": "key", "request": "POST /key/generate"}}
}

func signUps(client string, n int) anomaly.Notice {
	return anomaly.Notice{Rule: core.RuleLiveSignUps, Client: client, Evidence: map[string]any{"count": n, "request": "POST /register"}}
}

func surge(n int) anomaly.Notice {
	return anomaly.Notice{Rule: core.RuleLiveTrafficSurge, Evidence: map[string]any{"requests_per_minute": n, "usual_per_minute": 90, "missing_percent": 4, "clients": 700, "more_clients": false}}
}

var boardStart = time.Date(2026, 4, 15, 9, 0, 0, 0, time.UTC)

func TestLiveFindings(t *testing.T) {
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.after(0, newKey("203.0.113.7"), signUps("198.51.100.4", 5), surge(3100))
	b.want("first round", b.open(),
		"notified 198.51.100.4 registered 5 accounts within two hours",
		"notified 203.0.113.7 changed the AI gateway: POST /key/generate",
		"notified 3100 requests or more in a minute, at most 90 before")
	b.told = nil

	// What goes on is the same finding, saved once a minute.
	b.after(time.Second, signUps("198.51.100.9", 6))
	b.after(time.Second, signUps("198.51.100.9", 7), surge(8000))
	b.want("within the minute", b.open(),
		"notified 198.51.100.4 registered 5 accounts within two hours",
		"notified 203.0.113.7 changed the AI gateway: POST /key/generate",
		"notified 3100 requests or more in a minute, at most 90 before")
	b.after(time.Minute)
	b.want("a minute later", b.open(),
		"notified 198.51.100.9 registered 7 accounts within two hours",
		"notified 203.0.113.7 changed the AI gateway: POST /key/generate",
		"notified 8000 requests or more in a minute, at most 90 before")
	b.want("told about the same", b.told)

	all, err := b.st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		if f.Asset.Host != "web-01" || len(f.Remediation.Before) == 0 || len(f.Remediation.Commands) > 0 || f.Evidence["site"] != "app.example.test" {
			t.Errorf("%+v", f)
		}
		want := map[string]core.RiskLevel{core.RuleLiveGatewayChange: core.RiskHigh}[f.RuleID]
		if want == "" {
			want = core.RiskMedium
		}
		if f.Severity != want {
			t.Errorf("%s is %s", f.RuleID, f.Severity)
		}
		if n := f.Evidence["times"]; f.RuleID == core.RuleLiveSignUps && n != 3.0 {
			t.Errorf("times = %v", n)
		}
	}
}

// Many networks share a finding, so that a list of them does not hide the rest of the page.
func TestLiveFindingsOfManyNetworks(t *testing.T) {
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	for i := range 40 {
		b.after(time.Minute, newKey(fmt.Sprintf("2001:db8:%x::/64", 1+i)))
	}
	several := "Several networks changed the AI gateway: POST /key/generate"
	own := func(status string, i int) string {
		return fmt.Sprintf("%s 2001:db8:%d::/64 changed the AI gateway: POST /key/generate", status, i)
	}
	b.want("forty networks", b.open(), own("notified", 1), own("notified", 2), own("notified", 3), "notified "+several)
	if len(b.told) != 4 {
		t.Errorf("told %d times: %q", len(b.told), b.told)
	}

	// One that somebody accepted makes room for another.
	all, err := b.st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		if f.Evidence["client"] == "2001:db8:2::/64" {
			if err := b.st.AcceptFinding(context.Background(), f.Fingerprint, b.clock.Add(30*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
	b.told = nil
	b.after(time.Minute, newKey("2001:db8:2:9::/64"), newKey("203.0.113.7"), newKey("198.51.100.7"))
	b.want("after one was accepted", b.open(), "accepted 2001:db8:2:9::/64 changed the AI gateway: POST /key/generate",
		"notified 198.51.100.7 changed the AI gateway: POST /key/generate", own("notified", 1), own("notified", 3), "notified "+several)
	b.want("told", b.told, "198.51.100.7 changed the AI gateway: POST /key/generate")
}

func served(client, file string) anomaly.Notice {
	return anomaly.Notice{Rule: core.RuleLiveSecretServed, Client: client, Evidence: map[string]any{"file": file}}
}

// The owner has to look at every file that strangers got. Who else got it changes nothing about that.
func TestLiveFindingsAboutFiles(t *testing.T) {
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.after(0, served("203.0.113.7", "/.env"), served("203.0.113.7", "/.git/config"))
	b.after(time.Minute, served("198.51.100.4", "/.ENV"), served("", "/.git/config"))
	b.want("two files", b.open(), "notified 198.51.100.4 downloaded /.ENV", "notified Somebody downloaded /.git/config")
	slices.Sort(b.told)
	b.want("told", b.told, "203.0.113.7 downloaded /.env", "203.0.113.7 downloaded /.git/config")

	all, err := b.st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		var steps []string
		for _, n := range f.Remediation.Before {
			steps = append(steps, n.Code)
		}
		if f.Severity != core.RiskHigh || f.Evidence["times"] != 2.0 || len(f.Remediation.Commands) > 0 ||
			!slices.Equal(steps, []string{"live_look_at_file", "live_hide_file", "live_replace_all"}) {
			t.Errorf("%+v", f)
		}
	}

	for i := range 2 * maxLiveFiles {
		b.after(time.Minute, served("203.0.113.7", fmt.Sprintf("/backup-%02d.sql", i)))
	}
	open := b.open()
	if want := fmt.Sprintf("notified 203.0.113.7 downloaded /backup-%02d.sql", 2*maxLiveFiles-1); len(open) != maxLiveFiles+1 || !slices.Contains(open, want) {
		t.Errorf("%d findings: %q", len(open), open)
	}
}

// Passwords that somebody took are good until they are replaced.
func TestLiveFindingsAboutFilesStay(t *testing.T) {
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.after(0, served("203.0.113.7", "/.env"), newKey("203.0.113.7"))
	b.after(24 * time.Hour)
	b.want("after a day", b.open(), "notified 203.0.113.7 downloaded /.env")
	b.after(5 * 24 * time.Hour)
	b.want("after six days", b.open(), "notified 203.0.113.7 downloaded /.env")
	b.after(24 * time.Hour)
	b.want("after a week", b.open())
	old := served("203.0.113.7", "/backup.sql")
	old.At = b.clock.Add(-6 * 24 * time.Hour)
	b.add(old)
	b.after(time.Minute)
	b.want("one of last week", b.open(), "notified 203.0.113.7 downloaded /backup.sql")
}

func TestLiveFindingsEnd(t *testing.T) {
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.after(0, newKey("203.0.113.7"), surge(4000))
	key, flood := "notified 203.0.113.7 changed the AI gateway: POST /key/generate", "notified 4000 requests or more in a minute, at most 90 before"

	// An audit does not see what the logs show, and does not call it fixed.
	audit := func() {
		t.Helper()
		if _, err := b.st.UpsertRunFindings(context.Background(), nil, store.Run{Kind: store.RunAudit, Time: b.clock}); err != nil {
			t.Fatal(err)
		}
		if err := expireLive(context.Background(), b.st, b.clock); err != nil {
			t.Fatal(err)
		}
	}
	b.after(12*time.Hour, surge(4000))
	audit()
	b.want("after half a day", b.open(), key, flood)
	b.after(12 * time.Hour)
	b.want("after a day", b.open(), flood)
	b.clock = b.clock.Add(12 * time.Hour)
	audit()
	b.want("after a day and a half", b.open())
	b.after(time.Hour, newKey("203.0.113.7"))
	b.want("when it is back", b.open(), key)
	if len(b.told) != 3+1 {
		t.Errorf("told %d times: %q", len(b.told), b.told)
	}
}

func TestLiveFindingsAreToldNowAndThen(t *testing.T) {
	st := openStoreOfTest(t)
	b := newBoardOfTest(t, st, boardStart)
	for range 5 * 60 {
		b.after(time.Minute, surge(4000))
	}
	b.want("in five hours", b.told, "4000 requests or more in a minute, at most 90 before")
	// The next process does not know when the owner heard about it.
	b = newBoardOfTest(t, st, b.clock)
	for range 5 * 60 {
		b.after(time.Minute, surge(4000))
	}
	b.want("in five hours after a restart", b.told)
	for range 2 * 60 {
		b.after(time.Minute, surge(4000))
	}
	b.want("in seven hours after a restart", b.told, "4000 requests or more in a minute, at most 90 before")

	all, err := st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	if err := st.AllowlistFinding(context.Background(), all[0].Fingerprint, nil); err != nil {
		t.Fatal(err)
	}
	b.told = nil
	for range 13 {
		b.after(time.Hour, surge(4000))
	}
	b.want("after the owner accepted it", b.told)

	// Without a channel it stays new, and the console shows it.
	b = newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.tell = func(context.Context, core.Finding) error { return errNobodyToTell }
	b.after(0, surge(4000))
	b.want("without a channel", b.open(), "new 4000 requests or more in a minute, at most 90 before")

	// A channel that is down has the news later, once.
	b = newBoardOfTest(t, openStoreOfTest(t), boardStart)
	works, failed := b.tell, b.failed
	b.failed = func(error) {}
	b.tell = func(context.Context, core.Finding) error { return errors.New("down") }
	b.after(0, surge(4000))
	b.want("while the channel is down", b.told)
	b.tell, b.failed = works, failed
	for range 5 {
		b.after(time.Hour)
	}
	if len(b.told) != 1 {
		t.Errorf("after the channel came back: %q, want it once", b.told)
	}
}

func TestLiveFindingsLeaveTheOwnerOut(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Enforcement.AllowCIDRs = []string{"203.0.113.0/28", "2001:db8:7:7::9/128"}
	policy := anomaly.DefaultWakePolicy()
	policy.IgnoreCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.8/32")}
	own, err := ownAddressesOf(&cfg, policy)
	if err != nil {
		t.Fatal(err)
	}
	for client, want := range map[string]bool{
		"203.0.113.7": true, "203.0.113.77": false, "198.51.100.8": true, "198.51.100.9": false,
		"2001:db8:7:7::/64": true, "2001:db8:7:8::/64": false, "100.101.102.103": true, "": false,
	} {
		if got := own.cause(anomaly.Notice{Client: client}); got != want {
			t.Errorf("%q: %v, want %v", client, got, want)
		}
	}
	b := newBoardOfTest(t, openStoreOfTest(t), boardStart)
	b.own = own
	b.after(0, newKey("203.0.113.7"))
	b.want("findings", b.open())
}

// People decide what happens next, not KYUU.
func TestLiveFindingsCauseNoAction(t *testing.T) {
	var all []core.Finding
	for _, rule := range []string{core.RuleLiveGatewayChange, core.RuleLiveSignUps, core.RuleLiveCrowdClaims, core.RuleLiveCrowdSignIns, core.RuleLiveTrafficSurge, core.RuleLiveSecretServed, core.RuleLiveRefused, core.RuleLiveSignedIn, core.RuleLiveOwnServer} {
		p := liveProblem{liveKey: liveKey{rule, "web-01", ""}}
		p.add(anomaly.Notice{Rule: rule, At: boardStart, Client: "203.0.113.7", Hostname: "app.example.test", Evidence: map[string]any{"client_percent": 90}}, 1)
		f := p.finding()
		if !f.Live() || len(f.Remediation.Before) == 0 {
			t.Errorf("%s: %+v", rule, f)
		}
		f.Severity = core.RiskCritical // more than any has
		all = append(all, f)
	}
	if got := containment.CandidatesFromFindings(all, containment.CandidateContext{}); len(got) > 0 {
		t.Errorf("candidates %+v", got)
	}
	policy := containment.DefaultPolicy()
	policy.AllowCriticalCompromise, policy.RequireForensicFreeze = true, false
	engine, err := containment.NewEngine(containment.EngineConfig{Policy: policy, BundleDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := engine.RespondToCriticalFindings(context.Background(), containment.Target{ID: "web-01", Here: true}, all)
	if err != nil || len(outcome.Actions) > 0 {
		t.Errorf("actions %+v, %v", outcome, err)
	}
}

const (
	strangerLines = `203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "POST /key/generate HTTP/1.1" 200 310 "-" "python-requests/2.32" host=www.example.test
203.0.113.9 - - [20/Apr/2026:15:09:00 +0000] "POST /model/new HTTP/1.1" 200 310 "-" "python-requests/2.32" host=www.example.test
`
	strangerTitle = "203.0.113.9 changed the AI gateway: POST /model/new"
)

// kyuu wake says what the owner should look at, also when there is nothing to block.
func TestWakePrintsNotices(t *testing.T) {
	cfgPath, cfg := twoServers(t)
	access := filepath.Join(t.TempDir(), "access.log")
	wake := func(lines string, opts WakeOptions) (*WakeCommandResult, string, error) {
		t.Helper()
		if err := os.WriteFile(access, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		opts.FromAccessLogs, opts.ExplicitConfig = append(opts.FromAccessLogs, access), true
		if opts.HotDeployOptions.Host == nil {
			opts.HotDeployOptions.Host = &recordingHostChannel{}
		}
		res, err := RunWake(context.Background(), partialAuditGlobals(cfgPath, &out), opts)
		return res, out.String(), err
	}
	const attack = `198.51.100.66 - - [20/Apr/2026:15:01:%02d +0000] "GET %s HTTP/1.1" 404 10 "-" "nuclei" host=www.example.test` + "\n"
	attacks := fmt.Sprintf(attack, 1, "/.git/config") + fmt.Sprintf(attack, 2, "/.env")

	for _, tc := range []struct {
		name, lines string
		woke        bool
	}{{"nothing to block", strangerLines, false}, {"beside an attack", attacks + strangerLines, true}} {
		res, text, err := wake(tc.lines, WakeOptions{})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (res.Record != nil) != tc.woke || len(res.Notices) != 1 || res.Notices[0].Title != strangerTitle || res.Notices[0].Asset.Host != "web-01" {
			t.Errorf("%s: woke %v, notices %+v", tc.name, res.Record != nil, res.Notices)
		}
		if !strings.Contains(text, " HIGH      web-01 · "+strangerTitle+"\n           If it was your team, add 203.0.113.9 to auto_defense.ignore_cidrs") || strings.Contains(text, "nothing to block") == tc.woke {
			t.Errorf("%s:\n%s", tc.name, text)
		}
		if err := ui.ValidateCopy(text); err != nil {
			t.Errorf("%s: %v\n%s", tc.name, err, text)
		}
		_, raw, err := wake(tc.lines, WakeOptions{JSON: true})
		var got WakeCommandResult
		if jErr := json.Unmarshal([]byte(raw), &got); jErr != nil || err != nil || len(got.Notices) != 1 || (got.Record != nil) != tc.woke {
			t.Errorf("%s: --json %v, %v: %s", tc.name, err, jErr, raw)
		}
		_, raw, err = wake(tc.lines, WakeOptions{StreamJSONL: true})
		if err != nil || strings.Count(raw, `"event":"notice"`) != 1 || !strings.Contains(raw, strangerTitle) {
			t.Errorf("%s: --stream-jsonl %v: %s", tc.name, err, raw)
		}
	}

	missing := filepath.Join(t.TempDir(), "gone.log")
	res, text, err := wake(strangerLines, WakeOptions{FromAccessLogs: []string{missing}})
	var partial *PartialAuditError
	if !errors.As(err, &partial) || len(res.Notices) != 1 || !strings.Contains(text, " Source failed · log "+missing) {
		t.Errorf("with a log that is gone: %v\n%s", err, text)
	}
	// The scan passes through mail-01, which KYUU looks after.
	host := &recordingHostChannel{available: map[string]bool{"web-01": true}}
	res, text, err = wake(strings.ReplaceAll(attacks, "198.51.100.66", "203.0.113.200"), WakeOptions{Mode: "auto", HotDeployOptions: HotDeployOptions{Host: host}})
	if err != nil || len(res.Notices) != 1 || res.Notices[0].Title != "Your server mail-01 attacks this website" || len(host.rules["web-01"]) > 0 {
		t.Errorf("from an own server: %v, rules %v\n%s", err, host.rules, text)
	}
	// The same server with an old password.
	guess := anomaly.AnomalyEvent{Source: anomaly.SourceSSHLog, SourceIP: "203.0.113.200", Severity: core.RiskHigh, Signals: []string{"ssh_auth_bruteforce"}}
	n, ok := fromOwnServer(cfg.Targets, guess)
	p := liveProblem{rule: n.Rule, last: n}
	if title := p.title(); !ok || title != "Your server mail-01 keeps failing to sign in to this one" || ui.ValidateCopy(title) != nil {
		t.Errorf("over SSH: %v, %q", ok, title)
	}
	guess.Signals = []string{"ssh_login_after_web_probe"}
	if n, ok := fromOwnServer(cfg.Targets, guess); ok {
		t.Errorf("a sign-in that worked: %+v", n)
	}
	if res, _, err := wake(`203.0.113.7 - - [20/Apr/2026:15:01:00 +0000] "GET / HTTP/1.1" 200 310 "-" "Mozilla/5.0"`+"\n", WakeOptions{}); res != nil || err == nil {
		t.Errorf("a visitor: %+v, %v", res, err)
	}
}

// kyuu serve stores what the logs show, says it once and leaves the servers alone.
func TestServeTellsWhatTheLogsShow(t *testing.T) {
	_, cfg := twoServers(t)
	access := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(access, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(cfg.Storage.DBPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		policy := anomaly.DefaultWakePolicy()
		policy.Enabled = true
		var told []core.Finding
		svc, err := NewAutoDefenseService(AutoDefenseServiceConfig{
			Global: GlobalOptions{NoLLM: true, Stdout: io.Discard}, Config: cfg, Store: st, Ledger: ledger, Policy: policy,
			AccessLogPaths: []string{access}, LogStartAtEnd: true,
			TellLive: func(_ context.Context, f core.Finding) error { told = append(told, f); return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		write := func(lines ...string) {
			t.Helper()
			f, err := os.OpenFile(access, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := io.WriteString(f, strings.Join(lines, "")); err != nil {
				t.Fatal(err)
			}
		}
		line := func(client, request string, status int) string {
			return fmt.Sprintf("%s - - [%s] \"%s HTTP/1.1\" %d 310 \"-\" \"python-requests/2.32\" host=www.example.test\n", client, time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700"), request, status)
		}
		svc.Start(context.Background())
		time.Sleep(6 * time.Second)
		write(line("203.0.113.7", "POST /key/generate", 200), line("203.0.113.8", "POST /key/generate", 401))
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if len(told) != 1 || told[0].Title != "203.0.113.7 changed the AI gateway: POST /key/generate" || told[0].Asset.Host != "web-01" {
			t.Errorf("told %+v", told)
		}
		write(line("203.0.113.7", "POST /key/generate", 200))
		time.Sleep(8 * time.Second)
		write(line("203.0.113.7", "POST /model/new", 200)) // too late for a round of its own
		time.Sleep(6 * time.Second)
		if err := svc.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
		all, err := st.ListFindings(context.Background(), store.FindingFilter{})
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 1 || all[0].Status != core.StatusNotified || all[0].Title != "203.0.113.7 changed the AI gateway: POST /model/new" || all[0].Evidence["times"] != 3.0 {
			t.Errorf("stored %+v", all)
		}
		if n := svc.Stats().EventsReceived; n != 0 || len(told) != 1 {
			t.Errorf("%d events, told %d times", n, len(told))
		}
	})
}

// The files that KYUU puts on a site to see who opens them are not the owner's passwords.
func TestWakeLeavesOwnDecoysOut(t *testing.T) {
	cfgPath, cfg := twoServers(t)
	access := filepath.Join(t.TempDir(), "access.log")
	const lines = `203.0.113.9 - - [20/Apr/2026:15:01:00 +0000] "GET /old-page HTTP/1.1" 404 146 "-" "Mozilla/5.0" host=www.example.test
203.0.113.9 - - [20/Apr/2026:15:01:10 +0000] "GET /jobs HTTP/1.1" 404 146 "-" "Mozilla/5.0" host=www.example.test
203.0.113.9 - - [20/Apr/2026:15:01:20 +0000] "GET /team HTTP/1.1" 404 146 "-" "Mozilla/5.0" host=www.example.test
203.0.113.9 - - [20/Apr/2026:15:01:30 +0000] "GET /press HTTP/1.1" 404 146 "-" "Mozilla/5.0" host=www.example.test
203.0.113.9 - - [20/Apr/2026:15:01:40 +0000] "GET /imprint HTTP/1.1" 404 146 "-" "Mozilla/5.0" host=www.example.test
198.51.100.7 - - [20/Apr/2026:15:03:00 +0000] "GET /.env HTTP/1.1" 200 733 "-" "Mozilla/5.0" host=www.example.test
`
	if err := os.WriteFile(access, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	notices := func() []string {
		t.Helper()
		opts := WakeOptions{FromAccessLogs: []string{access}, ExplicitConfig: true}
		if opts.HotDeployOptions.Host == nil {
			opts.HotDeployOptions.Host = &recordingHostChannel{}
		}
		res, err := RunWake(context.Background(), partialAuditGlobals(cfgPath, &bytes.Buffer{}), opts)
		if res == nil {
			if !strings.Contains(err.Error(), "no actionable anomaly events") {
				t.Fatal(err)
			}
			return nil
		}
		var titles []string
		for _, f := range res.Notices {
			titles = append(titles, f.Title)
		}
		return titles
	}
	if got := notices(); !slices.Equal(got, []string{"198.51.100.7 downloaded /.env"}) {
		t.Errorf("without decoys: %q", got)
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	err = st.SaveTrap(context.Background(), core.IssuedTrap{ID: "bait", TokenID: "bait", Tier: core.TrapTierExternal, Active: true, Metadata: map[string]string{"routes": "/backup.sql,/.env"}})
	if err := errors.Join(err, st.Close()); err != nil {
		t.Fatal(err)
	}
	if got := notices(); len(got) > 0 {
		t.Errorf("with a decoy: %q", got)
	}
}

func TestNoticeAbout(t *testing.T) {
	got := map[string]string{}
	for _, client := range []string{"203.0.113.7", "2001:db8:1:2::/64", "2001:db8:1:2::3", "", "unix:"} {
		got[client] = noticeAbout(anomaly.Notice{Rule: core.RuleLiveSignUps, Client: client})
	}
	if want := map[string]string{"203.0.113.7": "203.0.113.0/24", "2001:db8:1:2::/64": "2001:db8:1::/48", "2001:db8:1:2::3": "2001:db8:1::/48", "": "", "unix:": "unix:"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if got := noticeAbout(anomaly.Notice{Rule: core.RuleLiveTrafficSurge, Client: "203.0.113.7"}); got != "" {
		t.Errorf("a surge is about %q", got)
	}
}

// kyuu serve reads the logs that the command line names. It only looks at them unless auto_defense is on, whatever mode the
// config has for then.
func TestServeReadsTheLogsItIsGiven(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.AutoDefense.Mode = core.AutoDefenseModeAuto
	savePartialAuditConfig(t, cfgPath, &cfg)
	access := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(access, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g := partialAuditGlobals(cfgPath, nil)
	s := serveConsole(t, g, ServeOptions{AccessLogPaths: []string{access}, LogPollInterval: 20 * time.Millisecond})
	s.wait("first audit", s.hasAlerts)
	s.wait("the state of the defense", func() bool {
		return strings.Contains(s.out.String(), " KYUU auto-defense · enabled=true · mode=observe · ")
	})
	line := `203.0.113.9 - - [` + g.Now().Format("02/Jan/2006:15:04:05 -0700") + `] "POST /model/new HTTP/1.1" 200 310 "-" "python-requests/2.32"` + "\n"
	if err := os.WriteFile(access, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	shown := func() bool {
		return slices.ContainsFunc(s.home().Alerts, func(a dashboard.HomeAlert) bool {
			return a.Rule == core.RuleLiveGatewayChange && a.Vars["ip"] == "203.0.113.9" && a.Host == "host-01"
		})
	}
	s.wait("the change on the home page", shown)
	if err := os.Remove(access); err != nil {
		t.Fatal(err)
	}
	s.wait("the log that is gone on the home page", func() bool {
		return slices.Contains(s.home().Missed, dashboard.HomeMiss{Kind: core.SourceKindLog, ID: access, Why: "not_found"})
	})
	if out := s.out.String(); !strings.Contains(out, " KYUU serve · HIGH · host-01 · "+strangerTitle+" · kyuu show ") || !s.published("info") {
		t.Errorf("output:\n%s", out)
	}
}

func TestServeSaysThatLogsAreNotRead(t *testing.T) {
	cfgPath, cfg := newPartialAuditConfig(t, demoFixtureTarget(t, "host-01"))
	cfg.AutoDefense.AccessLogPaths = []string{filepath.Join(t.TempDir(), "access.log")}
	savePartialAuditConfig(t, cfgPath, &cfg)
	s := serveConsole(t, partialAuditGlobals(cfgPath, nil), ServeOptions{})
	s.wait("the line about the logs", func() bool { return strings.Contains(s.out.String(), " KYUU auto-defense · off, logs not read · ") })
}
