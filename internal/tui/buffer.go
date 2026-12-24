package tui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/Link2theWorld/kyuu/internal/ui"
)

// Frame holds one complete rendered TUI screen in both styled ANSI and plain-text forms.
type Frame struct {
	Width      int
	Height     int
	Lines      []string
	PlainLines []string
}

// PlainString returns the newline-joined plain text frame (zero ANSI escape codes).
func (f Frame) PlainString() string {
	return strings.Join(f.PlainLines, "\n") + "\n"
}

// StyledString returns the newline-joined ANSI frame suitable for snapshot rendering.
func (f Frame) StyledString() string {
	return strings.Join(f.Lines, "\n") + "\n"
}

// DiffRenderer writes minimal ANSI line updates between consecutive frames.
type DiffRenderer struct {
	prev       []string
	prevWidth  int
	prevHeight int
	plainOnly  bool
}

// NewDiffRenderer constructs a DiffRenderer (plainOnly suppresses cursor/color control sequences).
func NewDiffRenderer(plainOnly bool) *DiffRenderer {
	return &DiffRenderer{plainOnly: plainOnly}
}

// Render writes either a full repaint (on first frame or resize) or only modified rows to w.
func (d *DiffRenderer) Render(w io.Writer, f Frame, forceFull bool) error {
	if w == nil {
		return nil
	}
	if d.plainOnly {
		_, err := io.WriteString(w, f.PlainString())
		d.prev = append([]string(nil), f.PlainLines...)
		d.prevWidth, d.prevHeight = f.Width, f.Height
		return err
	}

	full := forceFull || d.prevWidth != f.Width || d.prevHeight != f.Height || len(d.prev) != len(f.Lines)
	var b strings.Builder
	if full {
		b.WriteString("\x1b[H\x1b[2J")
	}
	for i, line := range f.Lines {
		if !full && i < len(d.prev) && d.prev[i] == line {
			continue
		}
		fmt.Fprintf(&b, "\x1b[%d;1H%s\x1b[K", i+1, line)
	}
	if b.Len() == 0 {
		return nil
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	d.prev = append([]string(nil), f.Lines...)
	d.prevWidth, d.prevHeight = f.Width, f.Height
	return nil
}

// RunConfig configures an interactive full-screen TUI session.
type RunConfig struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Provider        DataProvider
	Executor        ActionExecutor
	InitialTab      Tab
	ThemeMode       ui.ThemeMode
	Accent          ui.AccentName
	ColorMode       ui.ColorMode
	ReadOnly        bool
	RefreshInterval time.Duration
	Width           int
	Height          int
	// SnapshotOnly renders one deterministic frame to Stdout and exits without entering raw mode.
	SnapshotOnly bool
}

// ErrNotInteractiveTTY is returned when Run starts in interactive mode without a TTY.
var ErrNotInteractiveTTY = errors.New("tui: interactive terminal required (pass --snapshot for a single-frame render or --json for machine output)")

// Run starts KYUU's full-screen alternate-screen TUI (or emits one frame when SnapshotOnly is set).
func Run(ctx context.Context, cfg RunConfig) error {
	if cfg.Provider == nil {
		return errors.New("tui: DataProvider is required")
	}
	if cfg.Stdout == nil {
		cfg.Stdout = os.Stdout
	}
	if cfg.Stdin == nil {
		cfg.Stdin = os.Stdin
	}

	snap, err := cfg.Provider.LoadSnapshot(ctx)
	if err != nil {
		return err
	}

	colorMode := cfg.ColorMode
	if colorMode == ui.ColorModeAuto {
		colorMode = ui.DetectColorMode(cfg.Stdout)
	}
	theme := NewTheme(cfg.ThemeMode, cfg.Accent, true, colorMode)
	model := NewModel(snap, ModelOptions{
		InitialTab: cfg.InitialTab,
		Theme:      theme,
		ReadOnly:   cfg.ReadOnly,
	})

	width, height := cfg.Width, cfg.Height
	if width <= 0 {
		width = 120
	}
	if height <= 0 {
		height = 36
	}

	if cfg.SnapshotOnly {
		frame := model.Render(width, height)
		if colorMode == ui.ColorModePlain {
			_, err = io.WriteString(cfg.Stdout, frame.PlainString())
			return err
		}
		_, err = io.WriteString(cfg.Stdout, frame.StyledString())
		return err
	}

	// Verify interactive terminal when not running snapshot mode.
	inFile, inIsFile := cfg.Stdin.(*os.File)
	outFile, outIsFile := cfg.Stdout.(*os.File)
	isTTY := inIsFile && term.IsTerminal(int(inFile.Fd())) && outIsFile && term.IsTerminal(int(outFile.Fd()))
	if !isTTY {
		return ErrNotInteractiveTTY
	}

	if w, h, err := term.GetSize(int(outFile.Fd())); err == nil && w > 0 && h > 0 {
		width, height = w, h
	}

	oldState, err := term.MakeRaw(int(inFile.Fd()))
	if err != nil {
		return fmt.Errorf("tui: enable raw terminal: %w", err)
	}
	// Enter alternate screen and hide cursor; guarantee restoration on every exit path.
	_, _ = io.WriteString(cfg.Stdout, "\x1b[?1049h\x1b[?25l")
	defer func() {
		_, _ = io.WriteString(cfg.Stdout, "\x1b[0m\x1b[?25h\x1b[?1049l")
		_ = term.Restore(int(inFile.Fd()), oldState)
	}()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sigTermCh := make(chan os.Signal, 2)
	signal.Notify(sigTermCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigTermCh)

	resizeCh := make(chan os.Signal, 2)
	stopResize := watchResizeSignal(resizeCh)
	defer stopResize()

	keyCh := make(chan KeyEvent, 32)
	go func() {
		br := bufio.NewReaderSize(cfg.Stdin, 256)
		for {
			ev, rErr := ReadKey(br)
			if rErr != nil {
				close(keyCh)
				return
			}
			select {
			case keyCh <- ev:
			case <-runCtx.Done():
				return
			}
		}
	}()

	getSize := func() (int, int) {
		if w, h, sErr := term.GetSize(int(outFile.Fd())); sErr == nil && w > 0 && h > 0 {
			return w, h
		}
		return width, height
	}
	return runEventLoop(runCtx, cancel, model, cfg, width, height, keyCh, sigTermCh, resizeCh, getSize)
}

func runEventLoop(
	runCtx context.Context,
	cancel context.CancelFunc,
	model *Model,
	cfg RunConfig,
	width, height int,
	keyCh <-chan KeyEvent,
	sigTermCh <-chan os.Signal,
	resizeCh <-chan os.Signal,
	getSize func() (int, int),
) error {
	type asyncOutcome struct {
		snapshot *Snapshot
		action   *ActionResult
		err      error
		label    string
	}
	asyncCh := make(chan asyncOutcome, 8)
	var wg sync.WaitGroup
	inFlight := 0

	// Always cancel background work and wait for all spawned refresh/action goroutines before returning.
	defer func() {
		cancel()
		wg.Wait()
	}()

	launchRefresh := func() {
		if inFlight > 0 {
			model.SetStatus("Operation already in progress", false)
			return
		}
		inFlight++
		model.SetBusy("Refreshing...")
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := asyncOutcome{label: "refresh"}
			if s, lErr := cfg.Provider.LoadSnapshot(runCtx); lErr != nil {
				out.err = lErr
			} else {
				out.snapshot = &s
			}
			select {
			case asyncCh <- out:
			case <-runCtx.Done():
			}
		}()
	}
	launchAction := func(req ActionRequest) {
		if cfg.Executor == nil {
			model.SetStatus("Action executor unavailable in read-only mode", true)
			return
		}
		if inFlight > 0 {
			model.SetStatus("Operation already in progress", false)
			return
		}
		inFlight++
		model.SetBusy(fmt.Sprintf("Running %s...", req.Kind))
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, aErr := cfg.Executor.ExecuteAction(runCtx, req)
			// An audit that missed a source fails after it stored the rest.
			var fresh *Snapshot
			if s, lErr := cfg.Provider.LoadSnapshot(runCtx); lErr == nil {
				fresh = &s
			}
			select {
			case asyncCh <- asyncOutcome{snapshot: fresh, action: &res, err: aErr, label: string(req.Kind)}:
			case <-runCtx.Done():
			}
		}()
	}

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if cfg.RefreshInterval > 0 {
		ticker = time.NewTicker(cfg.RefreshInterval)
		tickCh = ticker.C
		defer ticker.Stop()
	}

	renderer := NewDiffRenderer(cfg.ColorMode == ui.ColorModePlain)
	if err := renderer.Render(cfg.Stdout, model.Render(width, height), true); err != nil {
		return err
	}

	for {
		select {
		case <-runCtx.Done():
			return nil
		case <-sigTermCh:
			return nil
		case <-resizeCh:
			if getSize != nil {
				if w, h := getSize(); w > 0 && h > 0 {
					width, height = w, h
				}
			}
			if err := renderer.Render(cfg.Stdout, model.Render(width, height), true); err != nil {
				return err
			}
		case <-tickCh:
			if inFlight == 0 {
				launchRefresh()
			}
		case out := <-asyncCh:
			if inFlight > 0 {
				inFlight--
			}
			if inFlight == 0 {
				model.ClearBusy()
			}
			if out.snapshot != nil {
				model.UpdateSnapshot(*out.snapshot)
			}
			if out.err != nil {
				model.SetStatus(fmt.Sprintf("%s failed: %s", out.label, ui.SanitizeCopy(out.err.Error())), true)
			} else {
				if out.action != nil && out.action.Message != "" {
					model.SetStatus(out.action.Message, false)
				} else if out.label == "refresh" {
					model.SetStatus("Snapshot refreshed", false)
				}
			}
			if err := renderer.Render(cfg.Stdout, model.Render(width, height), false); err != nil {
				return err
			}
		case ev, ok := <-keyCh:
			if !ok {
				return nil
			}
			cmd := model.HandleKey(ev)
			switch cmd.Kind {
			case CmdQuit:
				return nil
			case CmdRefresh:
				launchRefresh()
			case CmdExecuteAction:
				launchAction(cmd.Action)
			}
			if err := renderer.Render(cfg.Stdout, model.Render(width, height), cmd.ForceFullRepaint); err != nil {
				return err
			}
		}
	}
}
