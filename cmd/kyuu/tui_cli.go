package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/tui"
)

const tuiHelpText = `Usage:
  kyuu tui [--tab overview|graph|findings|defense|enforcement]
           [--theme dark|light] [--accent rose|blue|purple|green|yellow|monochrome]
           [--refresh 5s] [--read-only] [--snapshot] [--width 120] [--height 36]
           [--tarpit-db <path>] [--json]

Interactive full-screen defensive console with Zero Trust posture, Asset Topology Graph,
Findings inspector, Live Defense telemetry, and WAF/Firewall Enforcement controls.

Flags:
  --tab <name>       Initial tab: overview, graph, findings, defense, enforcement (default: overview)
  --theme <mode>     Myntra theme mode: dark or light (default: dark; press 't' inside TUI to toggle)
  --accent <name>    Accent: rose, blue, purple, green, yellow, monochrome (default: rose)
  --refresh <dur>    Auto-refresh interval, e.g. 5s (0 disables; default: 5s)
  --read-only        Disable interactive enforcement mutations and mission triggers
  --snapshot         Render one deterministic frame to stdout without entering raw mode
  --width <cols>     Snapshot terminal width in columns (default: 120)
  --height <rows>    Snapshot terminal height in rows (default: 36)
  --tarpit-db <path> Optional read-only tarpit telemetry SQLite path for Live Defense tab
  --json             Emit structured TUI Snapshot JSON (Zero Trust, Topology, Findings, Defense, Enforcement)

Keybindings:
  1-5 / Tab          Switch workspace tabs (Overview, Topology, Findings, Defense, Enforcement)
  j/k / Up/Down      Navigate rows or topology nodes
  Enter / Space      Inspect law, or expand/collapse folded topology groups
  z / Esc            Zoom 2-hop topology subgraph / clear zoom and filters
  f / /              Cycle filter / live search
  a / d / x / o      Enforcement: Approve, Deny, Rollback, Kill-Switch Off/On (requires 'y' confirmation)
  r / m / t / ? / q  Refresh, Safe Mission (dry-run), Dark/Light theme, Help, Quit
`

func printTUITopicHelp(w io.Writer) {
	_, _ = io.WriteString(w, tuiHelpText)
}

func runTUICmd(ctx context.Context, g *app.GlobalOptions, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "help" {
		printTUITopicHelp(stdout)
		return app.ExitOK
	}

	fs := flag.NewFlagSet("tui", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.TUIOptions
	var refreshStr string
	fs.StringVar(&opts.Tab, "tab", "overview", "Initial workspace tab")
	fs.StringVar(&opts.Theme, "theme", "dark", "Myntra theme mode (dark|light)")
	fs.StringVar(&opts.Accent, "accent", "rose", "Myntra accent (rose|blue|purple|green|yellow|monochrome)")
	fs.StringVar(&refreshStr, "refresh", "5s", "Auto-refresh interval (0 disables)")
	fs.BoolVar(&opts.ReadOnly, "read-only", false, "Disable mutating enforcement and mission controls")
	fs.BoolVar(&opts.Snapshot, "snapshot", false, "Render one deterministic frame without entering raw mode")
	fs.IntVar(&opts.Width, "width", 120, "Snapshot width in columns")
	fs.IntVar(&opts.Height, "height", 36, "Snapshot height in rows")
	fs.StringVar(&opts.TarpitDBPath, "tarpit-db", "", "Optional read-only tarpit telemetry SQLite path")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTUITopicHelp(stdout)
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu tui", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}

	if refreshStr != "" && refreshStr != "0" {
		dur, perr := time.ParseDuration(refreshStr)
		if perr != nil || dur < 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("invalid --refresh %q: want non-negative duration like 5s or 0", refreshStr), app.ExitUsageError)
			return app.ExitUsageError
		}
		opts.RefreshInterval = dur
	}

	opts.JSON = g.JSON
	if g.Stdin == nil {
		g.Stdin = stdin
	}
	if g.Stdout == nil {
		g.Stdout = stdout
	}
	if g.Stderr == nil {
		g.Stderr = stderr
	}

	if _, err := app.RunTUI(ctx, *g, opts); err != nil {
		if errors.Is(err, tui.ErrNotInteractiveTTY) || errors.Is(err, app.ErrInvalidTUIArgs) {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		printOperationalErrorCode(*g, stderr, err, app.ExitRuntimeError)
		return app.ExitRuntimeError
	}
	return app.ExitOK
}
