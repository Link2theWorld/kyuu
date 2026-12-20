package tui

import (
	"bytes"
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/ui"
)

type slowConcurrentProvider struct {
	mu      sync.Mutex
	active  int
	maxSeen int
	calls   atomic.Int32
	snap    Snapshot
}

func (p *slowConcurrentProvider) LoadSnapshot(ctx context.Context) (Snapshot, error) {
	p.calls.Add(1)
	p.mu.Lock()
	p.active++
	if p.active > p.maxSeen {
		p.maxSeen = p.active
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	select {
	case <-time.After(15 * time.Millisecond):
	case <-ctx.Done():
		return Snapshot{}, ctx.Err()
	}
	return p.snap, nil
}

type slowConcurrentExecutor struct {
	calls atomic.Int32
}

func (e *slowConcurrentExecutor) ExecuteAction(ctx context.Context, req ActionRequest) (ActionResult, error) {
	e.calls.Add(1)
	select {
	case <-time.After(15 * time.Millisecond):
	case <-ctx.Done():
		return ActionResult{}, ctx.Err()
	}
	return ActionResult{Message: "Done " + string(req.Kind)}, nil
}

func TestRunEventLoopPreventsOverlappingAsyncAndDrainsOnQuit(t *testing.T) {
	prov := &slowConcurrentProvider{
		snap: Snapshot{Header: "race-test", GeneratedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)},
	}
	exec := &slowConcurrentExecutor{}
	model := NewModel(prov.snap, ModelOptions{
		InitialTab: TabOverview,
		Theme:      NewTheme(ui.ThemeDark, ui.AccentRose, true, ui.ColorModePlain),
	})

	ctx, cancel := context.WithCancel(context.Background())
	keyCh := make(chan KeyEvent, 16)
	sigCh := make(chan os.Signal, 1)
	resizeCh := make(chan os.Signal, 1)

	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- runEventLoop(ctx, cancel, model, RunConfig{
			Stdout:          &out,
			Provider:        prov,
			Executor:        exec,
			ColorMode:       ui.ColorModePlain,
			RefreshInterval: 5 * time.Millisecond,
		}, 100, 24, keyCh, sigCh, resizeCh, nil)
	}()

	// Spam overlapping refresh ('r') + mission ('m','1') + refresh ('r') while async op is in flight.
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'r'}
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'r'}
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'r'}
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'm'}
	keyCh <- KeyEvent{Kind: KeyRune, Rune: '1'}
	time.Sleep(30 * time.Millisecond)
	// Quit while another refresh may be in-flight; runEventLoop must cancel and wait cleanly.
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'r'}
	keyCh <- KeyEvent{Kind: KeyRune, Rune: 'q'}

	if err := <-done; err != nil {
		t.Fatalf("runEventLoop error: %v", err)
	}
	prov.mu.Lock()
	maxConc := prov.maxSeen
	activeAfter := prov.active
	prov.mu.Unlock()
	if maxConc > 1 {
		t.Fatalf("overlapping LoadSnapshot goroutines ran concurrently: maxSeen=%d, want <= 1", maxConc)
	}
	if activeAfter != 0 {
		t.Fatalf("runEventLoop returned with %d in-flight LoadSnapshot goroutines still running", activeAfter)
	}
}
