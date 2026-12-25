package anomaly

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/tarpit"
)

func TestFromTarpitObservationMapsFieldSignals(t *testing.T) {
	const (
		background = tarpit.LabelBackgroundProbe
		scanner    = tarpit.LabelAutomatedScanner
		agent      = tarpit.LabelExperimentalAgentSuspected
	)
	cases := []struct {
		name          string
		label         tarpit.CadenceLabel
		agent, scan   int
		signals       []string
		ua            string
		category      ThreatCategory // empty: no event
		severity      core.RiskLevel
		minConfidence int
		mitre         string
	}{
		{name: "sign-in success after failures", label: agent, agent: 45, scan: 95, signals: []string{"auth_success_after_failures", "auth_bruteforce_burst"},
			category: CategoryAuthBruteForce, severity: core.RiskCritical, minConfidence: 94, mitre: "T1078"},
		{name: "sign-in success with a framework User-Agent", label: agent, agent: 80, scan: 95, signals: []string{"auth_success_after_failures"}, ua: "HexStrike/7.0",
			category: CategoryArtexAgent, severity: core.RiskCritical, minConfidence: 92, mitre: "T1078"},
		{name: "decoy console login", label: background, signals: []string{"decoy_console_login"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 86, mitre: "T1078"},
		{name: "decoy console read", label: background, signals: []string{"decoy_console_data_read"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 86, mitre: "T1213"},
		{name: "decoy console login and read", label: background, signals: []string{"decoy_console_login", "decoy_console_data_read"},
			category: CategoryAIPentestAgent, severity: core.RiskCritical, minConfidence: 94, mitre: "T1213"},
		{name: "decoy console with a framework User-Agent", label: background, signals: []string{"decoy_console_login"}, ua: "artex-pentest/1.0",
			category: CategoryArtexAgent, severity: core.RiskHigh, minConfidence: 80, mitre: "T1078"},
		{name: "tool header", label: scanner, agent: 35, scan: 40, signals: []string{"offensive_tool_header"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 80, mitre: "T1595.002"},
		{name: "forbidden differential", label: scanner, agent: 40, scan: 35, signals: []string{"forbidden_diff_fuzz"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 80, mitre: "T1595.003"},
		{name: "auth path variants", label: agent, agent: 45, scan: 35, signals: []string{"auth_path_variant_sweep"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 78, mitre: "T1595.003"},
		{name: "path normalization", label: scanner, agent: 30, scan: 35, signals: []string{"path_normalization_probe"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 80, mitre: "T1190"},
		{name: "account recovery", label: scanner, agent: 25, scan: 40, signals: []string{"account_recovery_abuse"},
			category: CategoryAuthBruteForce, severity: core.RiskHigh, minConfidence: 80, mitre: "T1110"},
		{name: "OAST callback", label: scanner, agent: 30, scan: 40, signals: []string{"oob_callback_in_request"},
			category: CategoryExploitAttempt, severity: core.RiskHigh, minConfidence: 82, mitre: "T1190"},
		{name: "forged OAuth callback", label: scanner, agent: 30, scan: 40, signals: []string{"forged_oauth_callback"},
			category: CategoryAutomatedScanner, severity: core.RiskHigh, minConfidence: 74, mitre: "T1595.002"},
		{name: "three field signals", label: agent, agent: 90, scan: 100, signals: []string{"forbidden_diff_fuzz", "auth_path_variant_sweep", "path_normalization_probe"},
			category: CategoryAIPentestAgent, severity: core.RiskCritical, minConfidence: 92, mitre: "T1595.003"},
		{name: "baseline followed by guesses", label: agent, agent: 45, scan: 35, signals: []string{"nonexistent_path_probe"},
			category: CategoryAIPentestAgent, severity: core.RiskHigh, minConfidence: 78, mitre: "T1595.003"},

		// Signals that add score only.
		{name: "cadence alone", label: background, agent: 10, scan: 5, signals: []string{"machine_cadence"}},
		{name: "Strix User-Agent alone", label: background, signals: []string{"strix_fixed_ua"}},
		{name: "cadence and Strix User-Agent", label: background, agent: 10, scan: 5, signals: []string{"machine_cadence", "strix_fixed_ua"}},
		{name: "one made-up path", label: background, agent: 10, scan: 10, signals: []string{"nonexistent_path_probe"}},
		{name: "request bin as webhook target", label: background, agent: 10, scan: 15, signals: []string{"oob_callback_in_request"}},
		{name: "one placeholder code", label: background, agent: 15, scan: 20, signals: []string{"forged_oauth_callback"}},
		{name: "source map and API calls", label: background, agent: 35, scan: 30, signals: []string{"client_bundle_recon_chain"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ua := tc.ua
			if ua == "" {
				ua = "Mozilla/5.0"
			}
			ev, ok := FromTarpitObservation(tarpit.TelemetryRecord{
				ID: "rec", RecordedAt: time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC), SourceIP: "198.51.100.60", Method: "GET", Path: "/x",
				Classification: tc.label, AgentScore: tc.agent, ScannerScore: tc.scan, Signals: tc.signals, Headers: map[string]string{"User-Agent": ua},
			}, nil)
			if tc.category == "" {
				if ok {
					t.Fatalf("unexpected event %s %s", ev.Category, ev.Severity)
				}
				return
			}
			if !ok || ev.Category != tc.category || ev.Severity != tc.severity || ev.Confidence < tc.minConfidence || !slices.Contains(ev.MITRE, tc.mitre) {
				t.Fatalf("got ok=%v %s %s confidence=%d mitre=%v", ok, ev.Category, ev.Severity, ev.Confidence, ev.MITRE)
			}
			for _, s := range tc.signals {
				if !slices.Contains(ev.Signals, s) {
					t.Errorf("signal %s missing in %v", s, ev.Signals)
				}
			}
		})
	}
}

func TestBoundSignalsKeepsImportantOnes(t *testing.T) {
	important := []string{"auth_success_after_failures", "decoy_console_login", "decoy_console_data_read", "offensive_tool_header", "path_normalization_probe"}
	in := slices.Clone(important)
	for i := 0; i < 60; i++ {
		in = append(in, fmt.Sprintf("a_filler_%02d", i))
	}
	got := boundSignals(in, maxEventSignals)
	if len(got) != maxEventSignals || !slices.IsSorted(got) {
		t.Fatalf("got %d signals: %v", len(got), got)
	}
	for _, s := range important {
		if !slices.Contains(got, s) {
			t.Errorf("%s was cut: %v", s, got)
		}
	}

	ev, ok := FromTarpitObservation(tarpit.TelemetryRecord{SourceIP: "198.51.100.61", Path: "/x", Signals: in}, nil)
	if !ok || ev.Severity != core.RiskCritical || !slices.Contains(ev.Signals, "auth_success_after_failures") {
		t.Fatalf("event lost the deciding signal: %+v", ev)
	}
	ev.TargetID = "local"
	bundle := BuildEvidenceBundle([]AnomalyEvent{ev}, ev.ObservedAt)
	if len(bundle.Signals) > maxEventSignals || !slices.Contains(bundle.Signals, "auth_success_after_failures") {
		t.Fatalf("bundle signals: %v", bundle.Signals)
	}
}

// replayAccessLog feeds lines through the access-log watcher and returns the events.
func replayAccessLog(t *testing.T, lines []string) []AnomalyEvent {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var events []AnomalyEvent
	w, err := NewLogTailWatcher(LogTailWatcherConfig{
		AccessLogPaths: []string{path},
		TargetID:       "local",
		OnAnomaly:      func(_ context.Context, ev AnomalyEvent) { events = append(events, ev) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestAccessLogParsersKeepRawTarget(t *testing.T) {
	now := time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)
	for name, line := range map[string]string{
		"combined":      `198.51.100.62 - - [04/May/2026:09:00:00 +0000] "GET /public/..;/admin?u=http%3A%2F%2Fq1.oast.fun HTTP/1.1" 403 10 "-" "curl/8.7.1"`,
		"nginx JSON":    `{"remote_addr":"198.51.100.62","request_method":"GET","uri":"/admin","request_uri":"/public/..;/admin?u=http%3A%2F%2Fq1.oast.fun","status":403}`,
		"nginx request": `{"remote_addr":"198.51.100.62","request":"GET /public/..;/admin?u=http%3A%2F%2Fq1.oast.fun HTTP/1.1","status":"403"}`,
		"caddy":         `{"ts":1777885200.1,"request":{"remote_ip":"198.51.100.62","method":"GET","host":"app.example.com","uri":"/public/..;/admin?u=http%3A%2F%2Fq1.oast.fun"},"status":403}`,
	} {
		got, ok := new(logFormat).parse(line, now)
		if !ok || got.StatusCode != 403 {
			t.Errorf("%s: ok=%v %+v", name, ok, got)
			continue
		}
		if got.Markers.CanonicalPath != "/admin" || !strings.Contains(got.Markers.RawPath, "..;") || got.Markers.OOBService != "Interactsh" {
			t.Errorf("%s: markers %+v", name, got.Markers)
		}
	}

	line := `{"remote_addr":"198.51.100.62","request_method":"GET","request_uri":"/","status":200,"http_x_implant_token":"kept-out","http_referer":"http://q1.oast.live/"}`
	got, ok := new(logFormat).parse(line, now)
	if !ok || got.Markers.OffensiveHeader != "X-Implant-Token" || got.Markers.OOBService != "Interactsh" {
		t.Errorf("flat header fields: ok=%v %+v", ok, got.Markers)
	}
	got, _ = new(logFormat).parse(`198.51.100.62 - - [04/May/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 10 "http://q1.oast.live/" "Mozilla/5.0"`, now)
	if got.Markers.OOBService != "Interactsh" || got.UserAgent != "Mozilla/5.0" {
		t.Errorf("combined referer: %+v", got)
	}
	got, ok = new(logFormat).parse(`198.51.100.62 - - [04/May/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 10`, now)
	if !ok || got.UserAgent != "" {
		t.Errorf("common log format: ok=%v %+v", ok, got)
	}
}

func TestAccessLogEventsHoldNoRequestValues(t *testing.T) {
	const token, header, oob = "Zk81pQ7rT2vX", "header-value-kept-out", "c9k2v7"
	var lines []string
	for i := 0; i < 8; i++ {
		lines = append(lines, fmt.Sprintf(`{"time":"2026-05-04T09:00:%02dZ","remote_addr":"198.51.100.63","request_method":"GET","request_uri":"/reset-password/%s%d?next=http://%s.oast.fun/","status":404,"http_x_artx_key":"%s","http_user_agent":"Mozilla/5.0"}`, i, token, i, oob, header))
	}
	events := replayAccessLog(t, lines)
	if len(events) == 0 {
		t.Fatal("no event")
	}
	raw, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{token, header, oob} {
		if strings.Contains(string(raw), v) {
			t.Errorf("event holds the request value %q", v)
		}
	}
	last := events[len(events)-1]
	if last.Category != CategoryArtexAgent || last.Metadata["oob_service"] != "Interactsh" || last.Metadata["offensive_header"] != "X-ARTX-KEY" {
		t.Errorf("got %s %v", last.Category, last.Metadata)
	}
	for _, s := range []string{"account_recovery_abuse", "offensive_tool_header", "oob_callback_in_request"} {
		if !slices.Contains(last.Signals, s) {
			t.Errorf("signal %s missing in %v", s, last.Signals)
		}
	}
}
