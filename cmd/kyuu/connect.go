package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

const connectHelp = `Usage:
  kyuu connect [claude-code|codex|antigravity|all] [--config kyuu.yaml] [--dry-run]

Detect installed clients or select one by name. If several clients are installed,
choose a name or use all. Each client's native MCP manager registers the kyuu
stdio server with --no-llm. Run from the same directory as kyuu audit.
--dry-run prints the argument vectors without changing client settings.
`

func installedClients() []string {
	var found []string
	for _, name := range []string{llm.ProviderClaudeCode, llm.ProviderCodex, llm.ProviderAntigravity} {
		if path, err := exec.LookPath(llm.CLIExecutable(name)); err == nil && filepath.IsAbs(path) {
			found = append(found, name)
		}
	}
	return found
}

func registrationArgs(client, exe, config, root string) []string {
	args := []string{"mcp", "add"}
	if client == llm.ProviderClaudeCode {
		args = append(args, "--transport", "stdio", "--scope", "local")
	}
	return append(args, "kyuu", "--", exe, "mcp", "--stdio", "--config", config, "--storage-root", root, "--no-llm")
}

func runConnectCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	dryRun := fs.Bool("dry-run", false, "Show registration commands without running them")
	pos, help, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if help {
		printTopicHelp(stdout, "connect")
		return 0
	}
	if len(pos) > 1 {
		fmt.Fprint(stderr, connectHelp)
		return 2
	}
	targets := installedClients()
	if len(pos) == 1 && pos[0] != "all" {
		client := llm.NormalizeProvider(pos[0])
		if pos[0] == "claude" {
			client = llm.ProviderClaudeCode
		}
		if llm.CLIExecutable(client) == "" {
			fmt.Fprint(stderr, connectHelp)
			return 2
		}
		targets = []string{client}
	}
	if len(targets) == 0 {
		printOperationalError(*g, stderr, errors.New("no supported CLI found on PATH (claude, codex, agy)"))
		return 1
	}
	if len(pos) == 0 && len(targets) > 1 {
		fmt.Fprintf(stdout, "Detected %s. Run kyuu connect <client> or kyuu connect all.\n", strings.Join(targets, ", "))
		return 0
	}

	config, err := filepath.Abs(g.ConfigPath)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	root, err := os.Getwd()
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	if !*dryRun {
		if _, err := app.LoadEffectiveConfig(*g); err != nil {
			printOperationalError(*g, stderr, fmt.Errorf("read config before registration (run kyuu init first): %w", err))
			return 1
		}
	}
	code := 0
	for _, target := range targets {
		binary := llm.CLIExecutable(target)
		argv := registrationArgs(target, exe, config, root)
		if *dryRun {
			fmt.Fprintf(stdout, "%s %q\n", binary, argv)
			continue
		}
		if err := registerClient(ctx, binary, argv); err != nil {
			printOperationalError(*g, stderr, err)
			code = 1
			continue
		}
		fmt.Fprintf(stdout, "%s · registered kyuu (stdio, read-only). Restart the client.\n", target)
	}
	return code
}

func registerClient(ctx context.Context, name string, args []string) error {
	path, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not installed on an absolute PATH entry", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{}
	for _, pair := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(pair), "KYUU_") {
			cmd.Env = append(cmd.Env, pair)
		}
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s mcp add failed (%w), check existing kyuu registration and client version", name, err)
	}
	return nil
}
