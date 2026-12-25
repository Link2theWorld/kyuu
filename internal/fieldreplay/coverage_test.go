package fieldreplay

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/forensics"
)

// replay feeds the scenario's logs to a fresh watcher, the same path `kyuu wake --from-access-log` uses.
func replay(t *testing.T, s scenario) ([]anomaly.AnomalyEvent, []anomaly.Notice) {
	t.Helper()
	return replayLogs(t, render(t, s))
}

func replayLogs(t *testing.T, logs rendered) ([]anomaly.AnomalyEvent, []anomaly.Notice) {
	t.Helper()
	dir := t.TempDir()
	cfg := anomaly.LogTailWatcherConfig{}
	if logs.access != "" {
		p := filepath.Join(dir, "access.log")
		if err := os.WriteFile(p, []byte(logs.access), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.AccessLogPaths = []string{p}
	}
	if logs.ssh != "" {
		p := filepath.Join(dir, "auth.log")
		if err := os.WriteFile(p, []byte(logs.ssh), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg.SSHLogPaths = []string{p}
	}
	var events []anomaly.AnomalyEvent
	cfg.OnAnomaly = func(_ context.Context, ev anomaly.AnomalyEvent) { events = append(events, ev) }
	var notices []anomaly.Notice
	cfg.OnNotice = func(_ context.Context, n anomaly.Notice) { notices = append(notices, n) }
	w, err := anomaly.NewLogTailWatcher(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	return events, notices
}

// inspect runs the DFIR rules on the scenario's host snapshot, as `kyuu forensics capture` does.
func inspect(t *testing.T, s scenario) outcome {
	t.Helper()
	var b strings.Builder
	section := func(name string, lines ...string) {
		b.WriteString("===KYUU_FORENSIC:" + name + "===\n")
		for _, l := range lines {
			b.WriteString(strings.ReplaceAll(l, " | ", "\t") + "\n")
		}
	}
	section("meta", "hostname=web-01", "started_at=2026-04-15T09:00:00Z", "completed_at=2026-04-15T09:01:00Z")
	section("processes", s.Snapshot.Processes...)
	section("network_sockets", append([]string{"[connections]"}, s.Snapshot.Sockets...)...)
	section("persistence", s.Snapshot.Persistence...)
	files := append([]string{"HA_SCAN | version=1 | stat=gnu | configs_denied=0 | containers_denied=0"}, s.Snapshot.Files...)
	section("host_artifacts", append(files, "HA_NAMED_STATE | status=ok", "HA_NAME_STATE | resolver_cache=read", "HA_END | limits=none")...)
	section("end")
	snap, _, err := forensics.ParseForensicStream("web-01", b.String())
	if err != nil {
		t.Fatalf("%s: %v", s.ID, err)
	}
	out := outcome{signals: make(map[string]bool)}
	for _, f := range forensics.AnalyzeSnapshot(snap).Findings {
		if f.Severity.Weight() > out.severity.Weight() {
			out.severity = f.Severity
		}
		out.signals[f.RuleID] = true
	}
	return out
}

func observe(t *testing.T, s scenario) outcome {
	t.Helper()
	if s.Snapshot != nil {
		return inspect(t, s)
	}
	return summarize(replay(t, s))
}

type outcome struct {
	severity core.RiskLevel
	signals  map[string]bool
	notices  []string // the rules
}

func summarize(events []anomaly.AnomalyEvent, notices []anomaly.Notice) outcome {
	out := outcome{signals: make(map[string]bool)}
	for _, ev := range events {
		if ev.Severity.Weight() > out.severity.Weight() {
			out.severity = ev.Severity
		}
		for _, sig := range ev.Signals {
			out.signals[sig] = true
		}
	}
	for _, n := range notices {
		out.notices = append(out.notices, n.Rule)
	}
	slices.Sort(out.notices)
	out.notices = slices.Compact(out.notices)
	return out
}

func (o outcome) meets(e expect) bool {
	for _, sig := range e.Signals {
		if !o.signals[sig] {
			return false
		}
	}
	if len(e.Notices) > 0 && !slices.Equal(o.notices, e.Notices) {
		return false
	}
	return o.severity.Weight() >= core.RiskLevel(e.MinSeverity).Weight()
}

func (o outcome) names() string {
	names := make([]string, 0, len(o.signals))
	for sig := range o.signals {
		names = append(names, sig)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func TestFieldReportCoverage(t *testing.T) {
	type tally struct{ hit, total int }
	byBehaviour := make(map[int]*tally)
	hit, total := 0, 0
	for _, s := range loadScenarios(t) {
		if !s.reported() {
			continue
		}
		got := observe(t, s)
		ok := got.meets(s.Expect)
		row := byBehaviour[s.Behaviour]
		if row == nil {
			row = &tally{}
			byBehaviour[s.Behaviour] = row
		}
		row.total++
		total++
		if ok {
			row.hit++
			hit++
		} else {
			t.Errorf("%s: want %v at %s or above, got severity %q signals [%s]",
				s.ID, s.Expect.Signals, s.Expect.MinSeverity, got.severity, got.names())
		}
		t.Logf("behaviour %2d  %-28s recognised=%-5v severity=%-9s %s", s.Behaviour, s.ID, ok, got.severity, s.Title)
	}
	rows := make([]int, 0, len(byBehaviour))
	for b := range byBehaviour {
		rows = append(rows, b)
	}
	sort.Ints(rows)
	full := 0
	var table strings.Builder
	for _, b := range rows {
		if byBehaviour[b].hit == byBehaviour[b].total {
			full++
		}
		fmt.Fprintf(&table, "\n  behaviour %2d: %d/%d", b, byBehaviour[b].hit, byBehaviour[b].total)
	}
	t.Logf("scenarios recognised %d/%d, behaviours fully recognised %d/%d%s", hit, total, full, len(rows), table.String())
}

// TestVariantsAreRecognised replays attacks that hide behind the rules for ordinary visitors.
func TestVariantsAreRecognised(t *testing.T) {
	for _, s := range loadScenarios(t) {
		if s.Set != setVariants {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			if got := observe(t, s); !got.meets(s.Expect) {
				t.Errorf("want %v at %s or above, got severity %q signals [%s]", s.Expect.Signals, s.Expect.MinSeverity, got.severity, got.names())
			}
		})
	}
}

// TestNoticesReachTheOwner replays what the owner should hear about. Nobody gets blocked for it.
func TestNoticesReachTheOwner(t *testing.T) {
	for _, s := range loadScenarios(t) {
		if s.Set != setNotices {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			got := observe(t, s)
			if !slices.Equal(got.notices, s.Expect.Notices) || got.severity.Weight() >= core.RiskHigh.Weight() {
				t.Errorf("want notices %v and nothing at HIGH, got %v, severity %q signals [%s]", s.Expect.Notices, got.notices, got.severity, got.names())
			}
		})
	}
}

func TestBenignTrafficStaysBelowWakeLevel(t *testing.T) {
	for _, s := range loadScenarios(t) {
		if !s.Benign {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			got := observe(t, s)
			if len(got.notices) > 0 {
				t.Errorf("the owner hears about %v", got.notices)
			}
			if got.severity.Weight() >= core.RiskHigh.Weight() {
				t.Errorf("raised %s with signals [%s]", got.severity, got.names())
			} else if got.severity != "" {
				t.Logf("raised %s with signals [%s]", got.severity, got.names())
			}
		})
	}
}
