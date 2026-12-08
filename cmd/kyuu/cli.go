package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"kyuu/internal/app"
	"kyuu/internal/ui"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

type boolFlag interface {
	flag.Value
	IsBoolFlag() bool
}

// Execute runs the KYUU CLI command specified by args and returns an OS exit code (0 on success).
func Execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if stdin == nil {
		stdin = os.Stdin
	}

	g := app.GlobalOptions{
		ConfigPath: app.DefaultConfigPath,
		Version:    version,
		Stdin:      stdin,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	rest, showHelp, showVersion, err := consumeLeadingGlobals(args, &g)
	if err != nil {
		printOperationalError(g, stderr, err)
		return 2
	}
	if showVersion {
		_, _ = fmt.Fprintf(stdout, "kyuu %s\n", g.Version)
		return 0
	}
	if showHelp || len(rest) == 0 {
		printRootHelp(stdout)
		return 0
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "version":
		_, _ = fmt.Fprintf(stdout, "kyuu %s\n", g.Version)
		return 0

	case "help":
		topic := ""
		for _, a := range cmdArgs {
			if !strings.HasPrefix(a, "-") {
				topic = a
				break
			}
		}
		printTopicHelp(stdout, topic)
		return 0

	case "init":
		return runInitCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "audit":
		return runAuditCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "show":
		return runShowCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "trap":
		return runTrapCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "serve":
		return runServeCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "demo":
		return runDemoCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "ask":
		return runAskCmd(ctx, &g, cmdArgs, stdout, stderr)

	default:
		printOperationalError(g, stderr, fmt.Errorf("unknown command %q (run 'kyuu help' for usage)", cmd))
		return 2
	}
}

func bindGlobalFlags(fs *flag.FlagSet, g *app.GlobalOptions) {
	fs.StringVar(&g.ConfigPath, "config", g.ConfigPath, "Path to kyuu.yaml configuration file")
	fs.BoolVar(&g.NoLLM, "no-llm", g.NoLLM, "Disable all LLM calls and use deterministic template prose")
	fs.BoolVar(&g.NoColor, "no-color", g.NoColor, "Emit plain text without ANSI color sequences")
	fs.StringVar(&g.Passphrase, "passphrase", g.Passphrase, "Master passphrase unlocking .kyuu/vault.enc (or set KYUU_PASSPHRASE)")
}

func consumeLeadingGlobals(args []string, g *app.GlobalOptions) (remaining []string, help bool, ver bool, err error) {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return args[i+1:], false, false, nil
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return args[i:], false, false, nil
		}
		name, val, hasEq := splitFlagToken(a)
		switch name {
		case "h", "help":
			return args[i+1:], true, false, nil
		case "v", "version":
			return args[i+1:], false, true, nil
		case "no-llm":
			if hasEq {
				g.NoLLM = val != "false" && val != "0"
			} else {
				g.NoLLM = true
			}
			i++
		case "no-color":
			if hasEq {
				g.NoColor = val != "false" && val != "0"
			} else {
				g.NoColor = true
			}
			i++
		case "config":
			if hasEq {
				g.ConfigPath = val
				i++
			} else {
				if i+1 >= len(args) {
					return nil, false, false, errors.New("--config requires a file path")
				}
				g.ConfigPath = args[i+1]
				i += 2
			}
		case "passphrase":
			if hasEq {
				g.Passphrase = val
				i++
			} else {
				if i+1 >= len(args) {
					return nil, false, false, errors.New("--passphrase requires a value")
				}
				g.Passphrase = args[i+1]
				i += 2
			}
		default:
			return nil, false, false, fmt.Errorf("unknown global flag %q before subcommand", a)
		}
	}
	return nil, false, false, nil
}

// parseInterspersedFlags allows flags (including global flags) to appear before OR after positional arguments.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) (positional []string, helpRequested bool, err error) {
	fs.SetOutput(io.Discard)

	var flagTokens []string
	var posTokens []string

	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			posTokens = append(posTokens, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			posTokens = append(posTokens, tok)
			continue
		}

		name, _, hasEq := splitFlagToken(tok)
		if name == "h" || name == "help" {
			return nil, true, nil
		}

		f := fs.Lookup(name)
		if f == nil {
			return nil, false, fmt.Errorf("unknown flag --%s", name)
		}

		if hasEq {
			flagTokens = append(flagTokens, tok)
			continue
		}

		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			flagTokens = append(flagTokens, tok)
			continue
		}

		if i+1 >= len(args) {
			return nil, false, fmt.Errorf("flag --%s requires a value", name)
		}
		flagTokens = append(flagTokens, tok, args[i+1])
		i++
	}

	if err := fs.Parse(flagTokens); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, true, nil
		}
		return nil, false, err
	}
	posTokens = append(posTokens, fs.Args()...)
	return posTokens, false, nil
}

func splitFlagToken(tok string) (name string, val string, hasEq bool) {
	trimmed := strings.TrimLeft(tok, "-")
	if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
		return trimmed[:eq], trimmed[eq+1:], true
	}
	return trimmed, "", false
}

func runInitCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var (
		opts        app.InitOptions
		hosts       multiStringFlag
		fixtureDirs multiStringFlag
		localRoots  multiStringFlag
		ghUsers     multiStringFlag
		trustedKeys multiStringFlag
	)
	fs.BoolVar(&opts.NonInteractive, "non-interactive", false, "Run without interactive TTY prompts")
	fs.Var(&hosts, "host", "Target SSH host specification (id=user@host:port)")
	fs.StringVar(&opts.SSHKeyPath, "ssh-key", "", "Path to SSH private key to encrypt into vault")
	fs.Var(&fixtureDirs, "fixture-dir", "Path to deterministic fixture host or bundle directory")
	fs.Var(&localRoots, "local-root", "Path to local filesystem root to inspect in read-only mode")
	fs.Var(&ghUsers, "github-user", "Registered GitHub username for SSH public key verification")
	fs.Var(&trustedKeys, "trusted-key", "Trusted OpenSSH public key or SHA256 fingerprint")
	fs.StringVar(&opts.NtfyURL, "ntfy-url", "", "ntfy topic URL (e.g. https://ntfy.sh/topic)")
	fs.StringVar(&opts.NtfyToken, "ntfy-token", "", "Optional ntfy bearer token (stored in encrypted vault)")
	fs.StringVar(&opts.DiscordWebhook, "discord-webhook", "", "Discord Incoming Webhook URL (stored in encrypted vault)")
	fs.StringVar(&opts.SlackWebhook, "slack-webhook", "", "Slack Incoming Webhook URL (stored in encrypted vault)")
	fs.StringVar(&opts.TelegramToken, "telegram-token", "", "Telegram Bot API token (stored in encrypted vault)")
	fs.StringVar(&opts.TelegramChat, "telegram-chat", "", "Telegram destination chat ID")
	fs.StringVar(&opts.TelegramAPIURL, "telegram-api-url", "", "Optional Telegram Bot API base URL override")
	fs.StringVar(&opts.GitHubToken, "github-token", "", "Optional GitHub token for issue creation (stored in encrypted vault)")
	fs.StringVar(&opts.LLMProvider, "llm-provider", "", "Optional LLM provider: none, ollama, or openai")
	fs.StringVar(&opts.LLMURL, "llm-url", "", "LLM API base URL")
	fs.StringVar(&opts.LLMModel, "llm-model", "", "LLM model identifier")
	fs.StringVar(&opts.LLMAPIKey, "llm-api-key", "", "LLM API key (stored in encrypted vault)")
	fs.StringVar(&opts.ExternalView, "external-view", "", "External reachability mode: none, shodan_internetdb, external_probe, or both")
	fs.StringVar(&opts.ProbeEndpoint, "probe-endpoint", "", "External TCP probe endpoint URL")
	fs.StringVar(&opts.WriteTargetScriptDir, "write-target-script", "", "Directory to write kyuu-target-init.sh and kyuu-readonly-collect.sh")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "init")
		return 0
	}
	if len(pos) > 0 {
		printOperationalError(*g, stderr, fmt.Errorf("unexpected positional argument %q for kyuu init", pos[0]))
		return 2
	}

	opts.Hosts = hosts
	opts.FixtureDirs = fixtureDirs
	opts.LocalRoots = localRoots
	opts.GitHubUsers = ghUsers
	opts.TrustedKeys = trustedKeys

	if _, err := app.RunInit(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func runAuditCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.AuditOptions
	fs.BoolVar(&opts.OnlyNew, "only-new", false, "Push only new or regressed findings")
	fs.BoolVar(&opts.Notify, "notify", false, "Force notification dispatch when channels are configured")
	fs.BoolVar(&opts.NoNotify, "no-notify", false, "Suppress outbound notifications during this audit")
	fs.StringVar(&opts.ExportJSONLPath, "export-jsonl", "", "Export all sanitized findings to JSONL path")
	fs.StringVar(&opts.ExportSARIFPath, "export-sarif", "", "Export repository-scoped findings to SARIF v2.1.0 path")
	fs.StringVar(&opts.CreateGitHubIssueID, "create-github-issue", "", "Create a GitHub Issue for finding short ID or fingerprint")
	fs.StringVar(&opts.GitHubRepo, "github-repo", "", "Target GitHub repository slug (owner/repo) for --create-github-issue")
	fs.StringVar(&g.GitHubAPIBaseURL, "github-api-url", "", "Optional GitHub REST API base URL override")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "audit")
		return 0
	}
	if len(pos) > 0 {
		printOperationalError(*g, stderr, fmt.Errorf("unexpected positional argument %q for kyuu audit", pos[0]))
		return 2
	}

	if _, err := app.RunAudit(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func runShowCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.ShowOptions
	fs.BoolVar(&opts.ExpandAI, "ai", false, "Expand optional AI explanation block")
	fs.BoolVar(&opts.JSON, "json", false, "Emit sanitized finding as JSON")
	fs.BoolVar(&opts.Accept, "accept", false, "Mark finding as accepted (requires --expires)")
	fs.BoolVar(&opts.Allowlist, "allowlist", false, "Mark finding as allowlisted")
	fs.StringVar(&opts.Expires, "expires", "", "Expiration duration (e.g. 24h, 30d) or RFC3339 timestamp")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "show")
		return 0
	}
	if len(pos) != 1 {
		printOperationalError(*g, stderr, errors.New("usage: kyuu show <id> [--ai] [--json] [--accept --expires <dur>] [--allowlist [--expires <dur>]]"))
		return 2
	}
	opts.FindingID = pos[0]

	if _, err := app.RunShow(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func runTrapCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if showHelp || len(subArgs) == 0 {
		printTopicHelp(stdout, "trap")
		return 0
	}

	sub := subArgs[0]
	rest := subArgs[1:]

	switch sub {
	case "plan":
		fs := flag.NewFlagSet("trap plan", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.TrapPlanOptions
		fs.StringVar(&opts.OutputDir, "output-dir", "", "Output directory for deployment bundle (default ./trap-bundles/<bundle-id>)")
		fs.StringVar(&opts.CallbackMode, "callback-mode", "cloudflare_worker", "Callback mode: cloudflare_worker, thinkst_canarytokens, or direct_serve")
		fs.StringVar(&opts.CallbackURL, "callback-url", "", "Public HTTP/HTTPS canary callback endpoint URL")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalError(*g, stderr, err)
			return 2
		}
		if helpReq {
			printTopicHelp(stdout, "trap")
			return 0
		}
		if len(pos) > 0 {
			printOperationalError(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu trap plan", pos[0]))
			return 2
		}
		if _, err := app.RunTrapPlan(ctx, *g, opts); err != nil {
			printOperationalError(*g, stderr, err)
			return 1
		}
		return 0

	case "test":
		fs := flag.NewFlagSet("trap test", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.TrapTestOptions
		fs.StringVar(&opts.TrapID, "trap-id", "", "Specific trap ID or token ID to self-test (defaults to active traps)")
		fs.StringVar(&opts.CallbackURL, "callback-url", "", "Override callback endpoint URL for self-test")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalError(*g, stderr, err)
			return 2
		}
		if helpReq {
			printTopicHelp(stdout, "trap")
			return 0
		}
		if len(pos) > 0 && opts.TrapID == "" {
			opts.TrapID = pos[0]
		}
		if _, err := app.RunTrapTest(ctx, *g, opts); err != nil {
			printOperationalError(*g, stderr, err)
			return 1
		}
		return 0

	case "help":
		printTopicHelp(stdout, "trap")
		return 0

	default:
		printOperationalError(*g, stderr, fmt.Errorf("unknown trap subcommand %q (want 'plan' or 'test')", sub))
		return 2
	}
}

func runServeCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.ServeOptions
	fs.StringVar(&opts.ListenAddr, "listen", "", "HTTP listen address for canary callbacks (default 127.0.0.1:8787)")
	fs.StringVar(&opts.Interval, "interval", "", "Periodic delta audit interval (default 168h)")
	fs.BoolVar(&opts.Once, "once", false, "Run one maintenance and delta audit cycle then exit")
	fs.BoolVar(&opts.FlushRecon, "flush-recon", false, "Build and dispatch the daily external recon digest immediately")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "serve")
		return 0
	}
	if len(pos) > 0 {
		printOperationalError(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu serve", pos[0]))
		return 2
	}

	if err := app.RunServe(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func runDemoCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.DemoOptions
	fs.StringVar(&opts.WorkDir, "work-dir", "", "Optional directory to retain demo SQLite, vault, ledger, and trap bundles")
	fs.BoolVar(&opts.SimulateIntrusion, "simulate-intrusion", false, "Run trap plan, self-test exclusion, external recon digest, and internal intrusion simulation")
	fs.BoolVar(&opts.Docker, "docker", false, "Print or launch the live Docker Compose target lab (demo/docker-compose.yml)")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "demo")
		return 0
	}
	if len(pos) > 0 {
		printOperationalError(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu demo", pos[0]))
		return 2
	}

	if _, err := app.RunDemo(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func runAskCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.AskOptions
	fs.IntVar(&opts.Limit, "limit", 0, "Maximum number of matching findings to return (0 = all)")
	fs.BoolVar(&opts.JSON, "json", false, "Emit query result as JSON")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "ask")
		return 0
	}
	query := strings.TrimSpace(strings.Join(pos, " "))
	if query == "" {
		printOperationalError(*g, stderr, errors.New("usage: kyuu ask \"<query>\" [--limit <n>] [--json]"))
		return 2
	}
	opts.Query = query

	if _, err := app.RunAsk(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

// printOperationalError formats operational errors using warning color (never red error, which is
// strictly reserved for INTRUSION per PRD 11.3) and sanitizes copy per PRD 11.9.
func printOperationalError(g app.GlobalOptions, stderr io.Writer, err error) {
	mode := ui.ColorModeAuto
	if g.NoColor {
		mode = ui.ColorModePlain
	} else if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		mode = ui.ColorModePlain
	} else {
		mode = ui.DetectColorMode(stderr)
	}
	styler := ui.NewStyler(mode, ui.LightPalette())
	msg := ui.SanitizeCopy(err.Error())
	_, _ = fmt.Fprintf(stderr, "%s %s\n", styler.Warning("kyuu:"), msg)
}

func printRootHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `KYUU — Asymmetric-cost blue-team framework for solo operators

Usage:
  kyuu [global flags] <command> [command flags]

Global flags (accepted before or after subcommands):
  --config <path>       Path to YAML configuration file (default kyuu.yaml)
  --no-llm              Disable all LLM calls and use deterministic template explanations
  --no-color            Emit plain text without ANSI color sequences (honors NO_COLOR)
  --passphrase <str>    Master passphrase unlocking .kyuu/vault.enc (or set KYUU_PASSPHRASE)

Commands:
  demo                  Run 3-host golden target lab walkthrough (or Docker Compose lab)
  init                  Initialize configuration, encrypted vault, and read-only target scripts
  audit                 Collect facts, evaluate deterministic rules, push Top 5, and export reports
  show <id>             Inspect finding card, expand AI explanation, accept, or allowlist
  trap plan             Recommend two-tier canary placements and write deployment bundle
  trap test             Run authenticated end-to-end canary callback self-test
  serve                 Run scheduled delta audits, canary callback HTTP receiver, and retention pruning
  ask "<query>"         Execute strictly read-only natural-language search over findings
  version               Print KYUU version
  help [command]        Show command usage reference
`)
}

func printTopicHelp(w io.Writer, topic string) {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "demo":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--docker]

Flags:
  --work-dir <dir>        Directory to retain demo SQLite database, vault, ledger, and trap bundles
  --simulate-intrusion    Plan traps, verify self-test exclusion, build recon digest, and simulate internal decoy intrusion
  --docker                Print or launch demo/docker-compose.yml target lab
`)
	case "init":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu init [--non-interactive]
            [--host <id=user@host:port>] [--ssh-key <path>] [--fixture-dir <dir>] [--local-root <dir>]
            [--github-user <user>] [--trusted-key <pubkey-or-fp>]
            [--ntfy-url <url>] [--ntfy-token <tok>] [--discord-webhook <url>] [--slack-webhook <url>]
            [--telegram-token <tok>] [--telegram-chat <id>] [--github-token <tok>]
            [--llm-provider <none|ollama|openai>] [--llm-url <url>]
            [--llm-model <model>] [--llm-api-key <key>]
            [--external-view <none|shodan_internetdb|external_probe|both>]
            [--probe-endpoint <url>] [--write-target-script <dir>]
`)
	case "audit":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu audit [--only-new] [--notify] [--no-notify]
             [--export-jsonl <path>] [--export-sarif <path>]
             [--create-github-issue <id> --github-repo <owner/repo>]

Flags:
  --only-new                     Push only new or regressed findings
  --notify                       Force notification dispatch when channels are configured
  --no-notify                    Suppress outbound notifications during this audit
  --export-jsonl <path>          Export all sanitized findings as JSONL
  --export-sarif <path>          Export repository-scoped findings as SARIF v2.1.0
  --create-github-issue <id>     Create a GitHub Issue for finding short ID or fingerprint
  --github-repo <owner/repo>     Target GitHub repository slug for --create-github-issue
`)
	case "show":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu show <id> [--ai] [--json]
                 [--accept --expires <dur>] [--allowlist [--expires <dur>]]

Flags:
  --ai                  Expand optional AI explanation block (folded by default)
  --json                Emit sanitized finding as JSON
  --accept              Mark finding as accepted (requires --expires)
  --allowlist           Mark finding as allowlisted
  --expires <dur>       Expiration duration (e.g. 24h, 30d) or RFC3339 timestamp
`)
	case "trap":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu trap plan [--output-dir <dir>]
                 [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve>]
                 [--callback-url <url>]
  kyuu trap test [--trap-id <id>] [--callback-url <url>]
`)
	case "serve":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon]

Flags:
  --listen <addr>       HTTP listen address for canary callbacks (default 127.0.0.1:8787)
  --interval <dur>      Periodic delta audit interval (default 168h)
  --once                Run one maintenance and delta audit cycle then exit
  --flush-recon         Build and dispatch the daily external recon digest immediately
`)
	case "ask":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu ask "<query>" [--limit <n>] [--json]

Flags:
  --limit <n>           Maximum number of matching findings to return (0 = all)
  --json                Emit query result as JSON
`)
	default:
		printRootHelp(w)
	}
}
