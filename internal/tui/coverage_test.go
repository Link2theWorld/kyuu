package tui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func plainModel(snap Snapshot) *Model {
	return NewModel(snap, ModelOptions{InitialTab: TabOverview, Theme: NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModePlain)})
}

func frameText(m *Model) string {
	var out bytes.Buffer
	if err := NewDiffRenderer(true).Render(&out, m.Render(100, 40), true); err != nil {
		panic(err)
	}
	return out.String()
}

func TestOverviewListsWhatWasNotChecked(t *testing.T) {
	snap := Snapshot{HostsScanned: 1, Audited: true}
	if text := frameText(plainModel(snap)); !strings.Contains(text, "No active findings recorded.") {
		t.Errorf("full audit without findings:\n%s", text)
	}

	reason := "stat fixture_path " + strings.Repeat("/long/path", 15) + ": no such file or directory"
	for i := range 5 {
		id := fmt.Sprintf("web-%d", i+1)
		snap.FailedSources = append(snap.FailedSources, core.SourceFailure{Kind: core.SourceKindTarget, ID: id, Error: reason})
		snap.Unread = append(snap.Unread, core.UnreadPart{TargetID: id, Part: "firewall: needs root"})
	}
	text := frameText(plainModel(snap))
	for _, want := range []string{
		"Source failed · target web-3 · ", "no such file or directory", "Source failed · +2",
		"Not read · web-3 · firewall: needs root", "Not read · +2", "No findings in what was checked.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "web-4") || strings.Contains(text, "No active findings") {
		t.Errorf("unexpected text in\n%s", text)
	}

	if text := frameText(plainModel(Snapshot{})); !strings.Contains(text, "No audit results.") {
		t.Errorf("before the first audit:\n%s", text)
	}
}

type partialAudit struct{ ran atomic.Bool }

func (p *partialAudit) ExecuteAction(context.Context, ActionRequest) (ActionResult, error) {
	p.ran.Store(true)
	return ActionResult{}, errors.New("audit incomplete")
}

func (p *partialAudit) LoadSnapshot(context.Context) (Snapshot, error) {
	snap := Snapshot{Audited: true}
	if p.ran.Load() {
		snap.FailedSources = []core.SourceFailure{{Kind: core.SourceKindTarget, ID: "web-1", Error: "connection refused"}}
	}
	return snap, nil
}

// An audit that misses a host fails after it stored the rest, so the view reloads anyway.
func TestFailedMissionReloadsTheSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	keys := make(chan KeyEvent, 2)
	keys <- KeyEvent{Kind: KeyRune, Rune: 'm'}
	keys <- KeyEvent{Kind: KeyRune, Rune: '1'}
	audit := &partialAudit{}
	out := &quitWhenShown{want: "Source failed · target web-1", keys: keys}
	if err := runEventLoop(ctx, cancel, plainModel(Snapshot{Audited: true}), RunConfig{
		Stdout: out, Provider: audit, Executor: audit, ColorMode: ui.ColorModePlain,
	}, 100, 24, keys, make(chan os.Signal), make(chan os.Signal), nil); err != nil {
		t.Fatal(err)
	}
	if !out.shown {
		t.Fatalf("the failed source is not on screen:\n%s", out.all.String())
	}
}

// quitWhenShown collects the frames and quits once an action finished.
type quitWhenShown struct {
	want  string
	keys  chan KeyEvent
	all   bytes.Buffer
	shown bool
}

func (w *quitWhenShown) Write(p []byte) (int, error) {
	n, err := w.all.Write(p)
	text := w.all.String()
	if strings.Contains(text, "mission_audit failed") && !w.shown {
		w.shown = strings.Contains(text, w.want)
		w.keys <- KeyEvent{Kind: KeyRune, Rune: 'q'}
	}
	return n, err
}
