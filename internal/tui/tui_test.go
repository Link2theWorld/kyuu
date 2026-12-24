package tui_test

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/topology"
	"github.com/Link2theWorld/kyuu/internal/tui"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

var testANSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func sampleSnapshot(t *testing.T) tui.Snapshot {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	facts := []core.Fact{
		core.NewFact("ssh", "edge-01", "host.meta", "edge-01", map[string]any{
			"host_id": "edge-01", "os_id": "debian", "public_ip": "203.0.113.10",
		}),
		core.NewFact("external", "edge-01", "external.cdn_exposure", "api.example.test", map[string]any{
			"host": "api.example.test", "cdn_fronted": true, "provider": "cloudflare",
		}),
		core.NewFact("ssh", "edge-01", "host.socket", "tcp:0.0.0.0:11434:ollama", map[string]any{
			"proto": "tcp", "bind_address": "0.0.0.0", "port": 11434, "process": "ollama", "service": "ollama", "firewall_allowed": true,
		}),
	}
	findings := []core.Finding{
		{
			ID:           "f-001-ollama",
			RuleID:       "zt02.public_ai_service",
			Severity:     core.RiskCritical,
			Status:       core.StatusNew,
			Title:        "Ollama API exposed publicly on edge-01",
			Asset:        core.Asset{Type: "socket", ID: "edge-01:tcp:11434", Name: "ollama", Host: "edge-01", Location: "0.0.0.0:11434/tcp"},
			Reachability: core.Reachability{Level: core.ReachPublicInferred},
			AttackPath:   []string{"connect to 203.0.113.10:11434", "invoke model endpoints without auth"},
			Remediation: core.RemediationPlan{
				TemplateID: "ZT-02/restrict-ai-port",
				Commands:   []string{"sudo ufw deny in proto tcp to any port 11434"},
				Notes:      "Bind Ollama to loopback or restrict access to VPN.",
			},
			Explanation: "Ollama listens on all interfaces without firewall restriction.",
			Evidence:    map[string]any{"zt_law": "ZT-02", "port": 11434},
		},
		{
			ID:           "f-002-fixed",
			RuleID:       "zt05.missing_error_interception",
			Severity:     core.RiskMedium,
			Status:       core.StatusFixed,
			Title:        "Nginx proxy error interception fixed",
			Asset:        core.Asset{Type: "proxy", ID: "edge-01:nginx", Name: "nginx", Host: "edge-01"},
			Reachability: core.Reachability{Level: core.ReachPublicInferred},
			Evidence:     map[string]any{"zt_law": "ZT-05"},
		},
	}
	traps := []core.IssuedTrap{
		{
			ID:          "trap-01",
			TokenID:     "tok-secret",
			PluginID:    "env_canary",
			Tier:        core.TrapTierInternal,
			TargetID:    "edge-01",
			Host:        "edge-01",
			Location:    "/etc/pay-api/.env.decoy",
			CallbackURL: "https://canary.example.test/c/secret-tok",
			Active:      true,
		},
	}
	trapEvents := []core.TrapTriggerEvent{
		{
			ID:          "tev-1",
			TrapID:      "trap-01",
			Tier:        core.TrapTierInternal,
			Kind:        core.TrapEventIntrusion,
			Host:        "edge-01",
			SourceIP:    "198.51.100.77",
			RoutePath:   "/c/env_canary",
			TriggeredAt: now.Add(-3 * time.Minute),
		},
	}
	anomalies := []anomaly.AnomalyEvent{
		{
			ID:         "an-1",
			ObservedAt: now.Add(-1 * time.Minute),
			Source:     anomaly.SourceAccessLog,
			Category:   anomaly.CategoryAIPentestAgent,
			Severity:   core.RiskCritical,
			Confidence: 95,
			SourceIP:   "198.51.100.77",
			TargetID:   "edge-01",
			Hostname:   "api.example.test",
			Signals:    []string{"proxy_bypass_header_probe"},
		},
	}
	exp := now.Add(24 * time.Hour)
	enforcements := []core.EnforcementRecord{
		{
			ID:        "enf-pending-0001",
			Key:       "waf_rule:198.51.100.77",
			Kind:      "waf_rule",
			TargetID:  "edge-01",
			Subject:   "198.51.100.77",
			Summary:   "Block proxy-bypass header from 198.51.100.77",
			Status:    core.EnforcementPending,
			Severity:  core.RiskCritical,
			Channels:  []string{"local_nginx"},
			ExpiresAt: &exp,
		},
		{
			ID:        "enf-active-0002",
			Key:       "block_source:198.51.100.77",
			Kind:      "block_source",
			TargetID:  "edge-01",
			Subject:   "198.51.100.77",
			Summary:   "Active nftables drop for 198.51.100.77",
			Status:    core.EnforcementActive,
			Severity:  core.RiskCritical,
			Channels:  []string{"host_nftables"},
			ExpiresAt: &exp,
		},
	}

	score60 := 60
	score100 := 100
	zt := core.ZeroTrustScore{
		Score:         80,
		AssessedCount: 2,
		TotalLaws:     6,
		Laws: []core.ZeroTrustLawAssessment{
			{ID: core.LawZT01, Name: "Identity & MFA", Status: core.ZTNotAssessed},
			{ID: core.LawZT02, Name: "Minimum Exposure", Status: core.ZTPartial, Score: &score60, Summary: "1 critical AI exposure"},
			{ID: core.LawZT03, Name: "Host Hardening", Status: core.ZTNotAssessed},
			{ID: core.LawZT04, Name: "East-West Isolation", Status: core.ZTNotAssessed},
			{ID: core.LawZT05, Name: "API & Proxy Auth", Status: core.ZTPass, Score: &score100, Summary: "Proxy hardening verified"},
			{ID: core.LawZT06, Name: "Workload Isolation", Status: core.ZTNotAssessed},
		},
	}

	graph := topology.BuildAssetGraphFromInput(topology.GraphInput{
		Facts:       facts,
		Findings:    findings,
		Traps:       traps,
		TrapEvents:  trapEvents,
		Enforcement: enforcements,
		Anomalies:   anomalies,
		Now:         now,
	})

	return tui.Snapshot{
		GeneratedAt:  now,
		Header:       "prod-cluster",
		ConfigPath:   "kyuu.yaml",
		HostsScanned: 1,
		ZeroTrust:    zt,
		Findings:     findings,
		Graph:        graph,
		Traps:        traps,
		TrapEvents:   trapEvents,
		Anomalies:    anomalies,
		EnforcementStatus: tui.EnforcementSummary{
			ConfiguredMode: "auto",
			EffectiveMode:  "auto",
			Stopped:        false,
			ActiveCount:    1,
			PendingCount:   1,
			Channels:       []string{"host_nftables", "local_nginx"},
		},
		EnforcementRecords: enforcements,
		AutoDefense: tui.AutoDefenseSummary{
			Enabled:                true,
			Mode:                   "approve_only",
			AllowWAFModify:         true,
			AllowFirewallHotDeploy: true,
		},
	}
}

func TestDecodeKeysEscapeSequences(t *testing.T) {
	raw := []byte("1\x1b[A\x1b[B\x1b[C\x1b[D\x1b[Z\x1b[5~\x1b[6~\r\t\x7f\x03")
	evs := tui.DecodeKeys(raw)
	want := []tui.KeyKind{
		tui.KeyRune, tui.KeyUp, tui.KeyDown, tui.KeyRight, tui.KeyLeft,
		tui.KeyShiftTab, tui.KeyPgUp, tui.KeyPgDn, tui.KeyEnter, tui.KeyTab, tui.KeyBackspace, tui.KeyCtrlC,
	}
	if len(evs) != len(want) {
		t.Fatalf("DecodeKeys len = %d, want %d (%+v)", len(evs), len(want), evs)
	}
	for i, k := range want {
		if evs[i].Kind != k {
			t.Errorf("evs[%d].Kind = %v, want %v", i, evs[i].Kind, k)
		}
	}
}

func TestAllTabsRenderModesCopyRestraintAndZeroANSIInPlain(t *testing.T) {
	snap := sampleSnapshot(t)
	modes := []struct {
		name      string
		themeMode ui.ThemeMode
		colorMode ui.ColorMode
	}{
		{"dark-truecolor", ui.ThemeDark, ui.ColorModeTrueColor},
		{"light-truecolor", ui.ThemeLight, ui.ColorModeTrueColor},
		{"dark-ansi16", ui.ThemeDark, ui.ColorMode16},
		{"plain-nocolor", ui.ThemeDark, ui.ColorModePlain},
	}
	sizes := [][2]int{{80, 24}, {120, 36}, {160, 44}}
	tabs := []tui.Tab{tui.TabOverview, tui.TabGraph, tui.TabFindings, tui.TabDefense, tui.TabEnforcement}

	for _, md := range modes {
		for _, sz := range sizes {
			for _, tb := range tabs {
				m := tui.NewModel(snap, tui.ModelOptions{
					InitialTab: tb,
					Theme:      tui.NewTheme(md.themeMode, ui.AccentRose, true, md.colorMode),
				})
				frame := m.Render(sz[0], sz[1])
				if frame.Height != sz[1] {
					t.Fatalf("%s %dx%d tab=%s height=%d, want %d", md.name, sz[0], sz[1], tb, frame.Height, sz[1])
				}
				for rowIdx, pl := range frame.PlainLines {
					if err := ui.ValidateCopy(pl); err != nil {
						t.Fatalf("%s tab=%s row %d failed ValidateCopy: %v", md.name, tb, rowIdx, err)
					}
					if strings.Contains(pl, "https://canary.example.test") || strings.Contains(pl, "tok-secret") {
						t.Fatalf("TUI leaked raw trap callback URL/token on tab %s: %q", tb, pl)
					}
				}
				styledAll := frame.StyledString()
				if strings.Contains(styledAll, "\x1b[5m") {
					t.Fatalf("%s tab=%s emitted prohibited blink ANSI sequence", md.name, tb)
				}
				if md.colorMode == ui.ColorModePlain && strings.Contains(styledAll, "\x1b[") {
					t.Fatalf("plain mode emitted ANSI escape codes on tab %s: %q", tb, styledAll)
				}
			}
		}
	}
}

// A command that is cut off cannot be typed or copied, so the whole of it is on the page or the page says where it is.
func TestLongFixesAreShownInFull(t *testing.T) {
	snap := sampleSnapshot(t)
	cmd := "sudo systemd-run --quiet --collect --on-active=10min --unit=kyuu-undo-ssh sh -c 'ufw allow OpenSSH; [ ! -e /run/x ]' &&\n  sudo ufw delete allow OpenSSH"
	snap.Findings[0].Remediation = core.RemediationPlan{
		TemplateID: "ZT-02/ssh-restrict-tailscale",
		Before:     []core.PlanNote{{Code: "login_over_tunnel", Text: "Log in over the tunnel first: ssh <user>@100.101.102.103"}},
		Commands:   []string{cmd},
		Confirm:    []string{"sudo systemctl stop kyuu-undo-ssh.timer"},
	}
	page := func(height int) (inspector []string) {
		m := tui.NewModel(snap, tui.ModelOptions{InitialTab: tui.TabFindings, Theme: tui.NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModePlain)})
		for _, l := range m.Render(120, height).PlainLines {
			if _, right, ok := strings.Cut(l, " | "); ok {
				inspector = append(inspector, right)
			}
		}
		return inspector
	}
	noSpace := func(s string) string { return strings.Join(strings.Fields(s), "") }
	if got := noSpace(strings.Join(page(44), "")); !strings.Contains(got, "$"+noSpace(cmd)) || !strings.Contains(got, "$sudosystemctlstopkyuu-undo-ssh.timer") {
		t.Errorf("the page lacks a part of the fix:\n%s", strings.Join(page(44), "\n"))
	}
	short := strings.Join(page(24), "\n")
	if strings.Contains(short, "stop kyuu-undo-ssh.timer") || !strings.Contains(short, "kyuu show "+snap.Findings[0].ShortID()) {
		t.Errorf("a short page does not say where the rest is:\n%s", short)
	}
}

func TestInteractiveNavigationFiltersModalsAndFailClosedReadOnly(t *testing.T) {
	snap := sampleSnapshot(t)
	m := tui.NewModel(snap, tui.ModelOptions{
		InitialTab: tui.TabOverview,
		Theme:      tui.NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModeTrueColor),
	})

	// 1. Theme toggle 't' flips dark -> light -> dark.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 't'})
	if m.Theme.Mode != ui.ThemeLight {
		t.Fatalf("expected ThemeLight after 't', got %s", m.Theme.Mode)
	}

	// 2. Overview: move to ZT-02 and press Enter -> jumps to Findings filtered to ZT-02.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'j'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyEnter})
	if m.Tab != tui.TabFindings || m.FindingLawFilter != "ZT-02" {
		t.Fatalf("expected TabFindings + law=ZT-02, got tab=%s law=%q", m.Tab, m.FindingLawFilter)
	}
	fFrame := m.Render(120, 36).PlainString()
	if !strings.Contains(fFrame, "Ollama API exposed publicly") || !strings.Contains(fFrame, "ufw deny") {
		t.Fatalf("expected ZT-02 finding and remediation command in findings frame:\n%s", fFrame)
	}

	// 3. Graph tab: zoom ('z'), filter ('f'), search ('/'), jump to findings ('g').
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '2'})
	if m.Tab != tui.TabGraph {
		t.Fatalf("expected TabGraph, got %s", m.Tab)
	}
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'z'})
	if m.GraphZoomID == "" {
		t.Fatalf("expected 'z' to zoom into selected node")
	}
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyEsc})
	if m.GraphZoomID != "" {
		t.Fatalf("expected Esc to exit subgraph zoom")
	}
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '/'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'o'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'l'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyEnter})
	if m.GraphSearch != "ol" {
		t.Fatalf("expected GraphSearch='ol', got %q", m.GraphSearch)
	}

	// 4. Help overlay '?' opens and closes cleanly.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '?'})
	if m.Modal != tui.ModalHelp {
		t.Fatalf("expected ModalHelp")
	}
	if !strings.Contains(m.Render(120, 36).PlainString(), "KYUU TUI Keybindings") {
		t.Fatalf("expected help overlay text in frame")
	}
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyEsc})
	if m.Modal != tui.ModalNone {
		t.Fatalf("expected ModalNone after Esc")
	}

	// 5. Enforcement tab: Approve requires explicit 'y' confirmation (n/Esc cancels fail-closed).
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '5'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'a'})
	if m.Modal != tui.ModalConfirm {
		t.Fatalf("expected ModalConfirm for pending approval")
	}
	if cmd := m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'n'}); cmd.Kind != tui.CmdNone {
		t.Fatalf("'n' must cancel confirmation fail-closed, got %+v", cmd)
	}
	// Confirm with 'y'.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'a'})
	cmd := m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'y'})
	if cmd.Kind != tui.CmdExecuteAction || cmd.Action.Kind != tui.ActionApprove || cmd.Action.RecordID != "enf-pending-0001" {
		t.Fatalf("expected ActionApprove for enf-pending-0001, got %+v", cmd)
	}

	// Rollback on active record (row 1).
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'j'})
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'x'})
	cmd = m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'y'})
	if cmd.Kind != tui.CmdExecuteAction || cmd.Action.Kind != tui.ActionRollback || cmd.Action.RecordID != "enf-active-0002" {
		t.Fatalf("expected ActionRollback for enf-active-0002, got %+v", cmd)
	}

	// Kill-switch 'o' -> 'y' emits ActionEnforceOff.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'o'})
	cmd = m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'y'})
	if cmd.Kind != tui.CmdExecuteAction || cmd.Action.Kind != tui.ActionEnforceOff {
		t.Fatalf("expected ActionEnforceOff, got %+v", cmd)
	}

	// Mission modal 'm' -> '2' emits safe dry-run wake triage.
	m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: 'm'})
	if m.Modal != tui.ModalMission {
		t.Fatalf("expected ModalMission")
	}
	cmd = m.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '2'})
	if cmd.Kind != tui.CmdExecuteAction || cmd.Action.Kind != tui.ActionMissionWakeDryRun {
		t.Fatalf("expected ActionMissionWakeDryRun, got %+v", cmd)
	}

	// 6. Read-only mode blocks every mutation and mission cleanly.
	ro := tui.NewModel(snap, tui.ModelOptions{InitialTab: tui.TabEnforcement, ReadOnly: true})
	for _, r := range []rune{'a', 'd', 'x', 'o', 'm'} {
		if c := ro.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: r}); c.Kind != tui.CmdNone || ro.Modal != tui.ModalNone {
			t.Fatalf("read-only mode allowed key %q: cmd=%+v modal=%v", r, c, ro.Modal)
		}
	}
}

type staticProvider struct{ snap tui.Snapshot }

func (s staticProvider) LoadSnapshot(_ context.Context) (tui.Snapshot, error) { return s.snap, nil }

func TestDiffRendererAndHeadlessSnapshotRun(t *testing.T) {
	snap := sampleSnapshot(t)
	m := tui.NewModel(snap, tui.ModelOptions{
		InitialTab: tui.TabGraph,
		Theme:      tui.NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModeTrueColor),
	})

	dr := tui.NewDiffRenderer(false)
	var buf bytes.Buffer
	f1 := m.Render(110, 30)
	if err := dr.Render(&buf, f1, true); err != nil {
		t.Fatalf("Render full: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatalf("expected non-empty initial render")
	}
	// Identical frame must emit 0 bytes.
	buf.Reset()
	if err := dr.Render(&buf, f1, false); err != nil {
		t.Fatalf("Render identical: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected 0 bytes for unchanged frame, got %d", buf.Len())
	}

	// Run with SnapshotOnly works cleanly without a TTY.
	var snapOut bytes.Buffer
	err := tui.Run(context.Background(), tui.RunConfig{
		Stdin:        bytes.NewReader(nil),
		Stdout:       &snapOut,
		Provider:     staticProvider{snap: snap},
		InitialTab:   tui.TabOverview,
		ColorMode:    ui.ColorModePlain,
		SnapshotOnly: true,
		Width:        100,
		Height:       28,
	})
	if err != nil {
		t.Fatalf("SnapshotOnly Run failed: %v", err)
	}
	if !strings.Contains(snapOut.String(), "KYUU") || strings.Contains(snapOut.String(), "\x1b[") {
		t.Fatalf("unexpected plain snapshot output:\n%s", snapOut.String())
	}

	// Interactive Run on non-TTY returns ErrNotInteractiveTTY cleanly.
	err = tui.Run(context.Background(), tui.RunConfig{
		Stdin:    bytes.NewReader(nil),
		Stdout:   &bytes.Buffer{},
		Provider: staticProvider{snap: snap},
	})
	if !errors.Is(err, tui.ErrNotInteractiveTTY) {
		t.Fatalf("expected ErrNotInteractiveTTY on non-TTY, got %v", err)
	}
}

func TestUntrustedInputSanitizationNarrowWidthBoundsAndPlainModalASCII(t *testing.T) {
	snap := sampleSnapshot(t)
	snap.Findings[0].Asset.Host = "edge\x1b[31m-01\r\ninj"
	snap.TrapEvents[0].SourceIP = "198.51.100.77\x1b[2J\r\n"
	snap.Anomalies[0].SourceIP = "198.51.100.77\x1b[31m\n"
	snap.Graph.Nodes = append(snap.Graph.Nodes, topology.Node{
		ID:    "host:raw-dirty",
		Kind:  topology.NodeHost,
		Layer: 3,
		Label: "dirty\x1b[31m-node\r\nline",
		Risk:  core.RiskHigh,
	})

	tabs := []tui.Tab{tui.TabOverview, tui.TabGraph, tui.TabFindings, tui.TabDefense, tui.TabEnforcement}
	for _, width := range []int{60, 72} {
		for _, tb := range tabs {
			m := tui.NewModel(snap, tui.ModelOptions{
				InitialTab: tb,
				Theme:      tui.NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModeTrueColor),
			})
			m.SetStatus("Very long operational status message that would previously overflow narrow 60-col and 72-col terminal footers when rendered in styled TrueColor mode", false)
			frame := m.Render(width, 22)
			for rowIdx, pl := range frame.PlainLines {
				if strings.ContainsAny(pl, "\x1b\r\n") {
					t.Fatalf("tab=%s width=%d row=%d leaked raw ANSI/newline in plain line: %q", tb, width, rowIdx, pl)
				}
			}
			for rowIdx, sl := range frame.Lines {
				stripped := testANSIRe.ReplaceAllString(sl, "")
				if strings.ContainsAny(stripped, "\x1b\r\n") {
					t.Fatalf("tab=%s width=%d row=%d leaked unescaped control sequence: %q", tb, width, rowIdx, sl)
				}
				if gotW := utf8.RuneCountInString(stripped); gotW > width {
					t.Fatalf("tab=%s width=%d row=%d styled visible width=%d exceeds %d: %q", tb, width, rowIdx, gotW, width, stripped)
				}
			}
		}
	}

	// Plain mode modals must use strictly ASCII dividers/borders (no Unicode box-drawing chars).
	pm := tui.NewModel(snap, tui.ModelOptions{
		InitialTab: tui.TabEnforcement,
		Theme:      tui.NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModePlain),
	})
	pm.HandleKey(tui.KeyEvent{Kind: tui.KeyRune, Rune: '?'})
	plainModal := pm.Render(80, 24).StyledString()
	if strings.ContainsAny(plainModal, "─│┌└┐┘") {
		t.Fatalf("ColorModePlain modal emitted Unicode box-drawing chars:\n%s", plainModal)
	}
}
