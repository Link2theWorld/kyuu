package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/ui"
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

// nonTTYReader wraps an io.Reader so ui.TTYChecker and *os.File checks treat it as non-interactive,
// preventing interactive prompts inside PTY-backed AI agent runners under --non-interactive or --json.
type nonTTYReader struct {
	io.Reader
}

func (nonTTYReader) IsTTY() bool { return false }

func applyHeadlessStdin(g *app.GlobalOptions) {
	if g == nil || (!g.NonInteractive && !g.JSON) {
		return
	}
	if _, already := g.Stdin.(nonTTYReader); !already && g.Stdin != nil {
		g.Stdin = nonTTYReader{Reader: g.Stdin}
	}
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
		Program:    program,
		ConfigPath: app.DefaultConfigPath,
		Version:    version,
		Stdin:      stdin,
		Stdout:     stdout,
		Stderr:     stderr,
	}

	rest, showHelp, showVersion, err := consumeLeadingGlobals(args, &g)
	if err != nil {
		printOperationalErrorCode(g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(&g)
	if showVersion {
		if g.JSON {
			_ = app.WriteJSON(stdout, map[string]string{"version": g.Version})
		} else {
			_, _ = fmt.Fprintf(stdout, "kyuu %s\n", g.Version)
		}
		return app.ExitOK
	}
	if showHelp || len(rest) == 0 {
		printRootHelp(stdout)
		return app.ExitOK
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "version":
		fs := flag.NewFlagSet("version", flag.ContinueOnError)
		bindGlobalFlags(fs, &g)
		pos, helpReq, verr := parseInterspersedFlags(fs, cmdArgs)
		if verr != nil {
			printOperationalErrorCode(g, stderr, verr, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printRootHelp(stdout)
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(g, stderr, fmt.Errorf("unexpected argument %q for kyuu version", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		if g.JSON {
			_ = app.WriteJSON(stdout, map[string]string{"version": g.Version})
		} else {
			_, _ = fmt.Fprintf(stdout, "kyuu %s\n", g.Version)
		}
		return app.ExitOK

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

	case "egress":
		return runEgressCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "approve":
		return runApproveCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "chatops":
		return runChatOpsCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "ci":
		return runCICmd(ctx, &g, cmdArgs, stdout, stderr)

	case "connect":
		return runConnectCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "mcp":
		return runMCPCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "tarpit":
		return runTarpitCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "ask":
		return runAskCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "defend":
		return runDefendCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "wake":
		return runWakeCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "forensics":
		return runForensicsCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "abuse":
		return runAbuseCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "intel":
		return runIntelCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "ad":
		return runADCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "move":
		return runMoveCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "backup":
		return runBackupCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "site":
		return runSiteCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "vault":
		return runVaultCmd(ctx, &g, cmdArgs, stdin, stdout, stderr)

	case "enforce":
		return runEnforceCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "waf":
		return runWAFCmd(ctx, &g, cmdArgs, stdout, stderr)

	case "capabilities":
		return runCapabilitiesCmd(&g, cmdArgs, stdout, stderr)

	case "tui":
		applyHeadlessStdin(&g)
		return runTUICmd(ctx, &g, cmdArgs, g.Stdin, stdout, stderr)

	default:
		printOperationalErrorCode(g, stderr, fmt.Errorf("unknown command %q (run 'kyuu help' for usage)", cmd), app.ExitUsageError)
		return app.ExitUsageError
	}
}

func bindGlobalFlags(fs *flag.FlagSet, g *app.GlobalOptions) {
	fs.StringVar(&g.ConfigPath, "config", g.ConfigPath, "Path to kyuu.yaml configuration file")
	fs.BoolVar(&g.NoLLM, "no-llm", g.NoLLM, "Disable all LLM calls and use deterministic template prose")
	fs.BoolVar(&g.NoColor, "no-color", g.NoColor, "Emit plain text without ANSI color sequences")
	fs.StringVar(&g.Passphrase, "passphrase", g.Passphrase, "Master passphrase unlocking .kyuu/vault.enc (or set KYUU_PASSPHRASE)")
	fs.BoolVar(&g.JSON, "json", g.JSON, "Emit structured JSON on stdout and JSON error envelopes on stderr")
	fs.BoolVar(&g.NonInteractive, "non-interactive", g.NonInteractive, "Run without interactive TTY prompts")
	fs.BoolVar(&g.Yes, "yes", g.Yes, "Confirm non-interactive prompts where permitted by policy")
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
		case "no-llm", "no-color", "json", "non-interactive", "yes":
			enabled := true
			if hasEq {
				enabled, err = strconv.ParseBool(val)
				if err != nil {
					return nil, false, false, fmt.Errorf("invalid boolean value %q for --%s: %w", val, name, err)
				}
			}
			switch name {
			case "no-llm":
				g.NoLLM = enabled
			case "no-color":
				g.NoColor = enabled
			case "json":
				g.JSON = enabled
			case "non-interactive":
				g.NonInteractive = enabled
			case "yes":
				g.Yes = enabled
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
	fs.Var(&hosts, "host", "Target SSH host specification (id=user@host:port)")
	fs.StringVar(&opts.SSHKeyPath, "ssh-key", "", "Path to SSH private key to encrypt into vault (default ~/.ssh/kyuu_ro_ed25519 when it exists, otherwise a new key is generated)")
	fs.BoolVar(&opts.SSHKeyOnly, "ssh-key-only", false, "Add the SSH key for the targets in kyuu.yaml and leave kyuu.yaml unchanged")
	fs.StringVar(&opts.KnownHostsPath, "known-hosts", "", "Path to OpenSSH known_hosts file for host-key verification (default ~/.ssh/known_hosts)")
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
	fs.StringVar(&opts.MessageLanguage, "message-language", "", "Language of messages: en, zh-CN, ko, or ja (default en)")
	fs.StringVar(&opts.GitHubToken, "github-token", "", "Optional GitHub token for issue creation (stored in encrypted vault)")
	fs.StringVar(&opts.LLMProvider, "llm-provider", "", "Optional LLM provider: auto (detect from --llm-api-key), anthropic, openai, gemini, deepseek, openai_compatible, vllm, ollama, claude-code, codex, antigravity, or none")
	fs.StringVar(&opts.LLMURL, "llm-url", "", "LLM API base URL")
	fs.StringVar(&opts.LLMModel, "llm-model", "", "LLM model identifier")
	fs.StringVar(&opts.LLMAPIKey, "llm-api-key", "", "LLM API key for Claude, OpenAI, Gemini, or DeepSeek; the provider is detected from the key (stored in encrypted vault)")
	fs.StringVar(&opts.ExternalView, "external-view", "", "External reachability mode: none, shodan_internetdb, external_probe, or both")
	fs.StringVar(&opts.ProbeEndpoint, "probe-endpoint", "", "External TCP probe endpoint URL")
	fs.StringVar(&opts.WriteTargetScriptDir, "write-target-script", "", "Directory to write the Linux and Windows target onboarding scripts")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "init")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected positional argument %q for kyuu init", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	if opts.SSHKeyOnly && len(hosts)+len(fixtureDirs)+len(localRoots) > 0 {
		printOperationalErrorCode(*g, stderr, errors.New("--ssh-key-only works on the targets in kyuu.yaml, omit --host, --fixture-dir and --local-root"), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)

	opts.NonInteractive = opts.NonInteractive || g.NonInteractive || g.JSON
	opts.Hosts = hosts
	opts.FixtureDirs = fixtureDirs
	opts.LocalRoots = localRoots
	opts.GitHubUsers = ghUsers
	opts.TrustedKeys = trustedKeys

	runG := *g
	if g.JSON {
		runG.Stdout = io.Discard
	}
	res, err := app.RunInit(ctx, runG, opts)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if g.JSON {
		if err := app.WriteJSON(stdout, res); err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitRuntimeError)
			return app.ExitRuntimeError
		}
	}
	return app.ExitOK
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
	fs.StringVar(&opts.ExportHTMLPath, "export-html", "", "Export sanitized audit report to self-contained HTML path")
	fs.StringVar(&opts.CreateGitHubIssueID, "create-github-issue", "", "Create a GitHub Issue for finding short ID or fingerprint")
	fs.StringVar(&opts.GitHubRepo, "github-repo", "", "Target GitHub repository slug (owner/repo) for --create-github-issue")
	fs.StringVar(&g.GitHubAPIBaseURL, "github-api-url", "", "Optional GitHub REST API base URL override")
	fs.BoolVar(&opts.SyncLinear, "sync-linear", false, "Create Linear Urgent or High issues for active push findings and close fixed issues")
	fs.StringVar(&opts.CreateGitLabIssueID, "create-gitlab-issue", "", "Create a GitLab Issue for finding short ID or fingerprint")
	fs.StringVar(&opts.GitLabProject, "gitlab-project", "", "Target GitLab project ID or URL-encoded path for --create-gitlab-issue")
	fs.StringVar(&opts.CreateJiraIssueID, "create-jira-issue", "", "Create a Jira Cloud issue for finding short ID or fingerprint")
	fs.StringVar(&opts.JiraProject, "jira-project", "", "Target Jira Cloud project key for --create-jira-issue")
	fs.StringVar(&opts.MitigationDraftID, "mitigation-draft", "", "Render temporary Caddy, Nginx, and Cloudflare WAF virtual-patch drafts for finding ID")
	fs.BoolVar(&opts.StreamJSONL, "stream-jsonl", false, "Emit NDJSON progress, finding, and result frames to stdout")
	fs.StringVar(&opts.FailOn, "fail-on", "", "Exit with code 4 if active findings meet severity: INTRUSION, CRITICAL, HIGH, MEDIUM, or LOW")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "audit")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected positional argument %q for kyuu audit", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	if g.JSON && opts.StreamJSONL {
		printOperationalErrorCode(*g, stderr, errors.New("cannot combine --json and --stream-jsonl"), app.ExitUsageError)
		return app.ExitUsageError
	}
	failThresh, err := app.ParseFailOnLevel(opts.FailOn)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)
	opts.JSON = g.JSON

	report, err := app.RunAudit(ctx, *g, opts)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if failThresh != "" && report != nil && len(app.FilterFindingsAtOrAbove(report.Findings, failThresh)) > 0 {
		return app.ExitFindingsDetected
	}
	return app.ExitOK
}

func runShowCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.ShowOptions
	fs.BoolVar(&opts.ExpandAI, "ai", false, "Expand optional AI explanation block")
	fs.BoolVar(&opts.Accept, "accept", false, "Mark finding as accepted (requires --expires)")
	fs.BoolVar(&opts.Allowlist, "allowlist", false, "Mark finding as allowlisted")
	fs.StringVar(&opts.Expires, "expires", "", "Expiration duration (e.g. 24h, 30d) or RFC3339 timestamp")
	apps := fs.Bool("apps", false, "List the applications of the identity service with their permissions and keys")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "show")
		return app.ExitOK
	}
	if len(pos) > 1 || len(pos) == 0 && (opts.Accept || opts.Allowlist || opts.Expires != "") || *apps && len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu show [--apps | <id> [--ai] [--accept --expires <dur>] [--allowlist [--expires <dur>]]] [--json]"), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)
	if len(pos) == 0 {
		var err error
		if *apps {
			_, err = app.RunShowApps(ctx, *g)
		} else {
			_, err = app.RunShowList(ctx, *g)
		}
		if err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK
	}
	opts.FindingID = pos[0]
	opts.JSON = g.JSON

	if _, err := app.RunShow(ctx, *g, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func runTrapCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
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
		fs.StringVar(&opts.CallbackMode, "callback-mode", "", "Callback mode: cloudflare_worker, thinkst_canarytokens, direct_serve, or protocol_listener")
		fs.StringVar(&opts.CallbackURL, "callback-url", "", "Public HTTP/HTTPS canary callback endpoint URL")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printTopicHelp(stdout, "trap")
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu trap plan", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		runG := *g
		if g.JSON {
			runG.Stdout = io.Discard
		}
		res, err := app.RunTrapPlan(ctx, runG, opts)
		return finishCmd(*g, stdout, stderr, res, err)

	case "test":
		fs := flag.NewFlagSet("trap test", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.TrapTestOptions
		fs.StringVar(&opts.TrapID, "trap-id", "", "Specific trap ID or token ID to self-test (defaults to active traps)")
		fs.StringVar(&opts.CallbackURL, "callback-url", "", "Override callback endpoint URL for self-test")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printTopicHelp(stdout, "trap")
			return app.ExitOK
		}
		applyHeadlessStdin(g)
		if len(pos) > 0 && opts.TrapID == "" {
			opts.TrapID = pos[0]
		}
		runG := *g
		if g.JSON {
			runG.Stdout = io.Discard
		}
		res, err := app.RunTrapTest(ctx, runG, opts)
		if len(res) == 0 {
			return finishCmd[any](*g, stdout, stderr, nil, err)
		}
		return finishCmd(*g, stdout, stderr, &res, err)

	case "listen":
		fs := flag.NewFlagSet("trap listen", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.TrapListenOptions
		fs.StringVar(&opts.PostgresAddr, "postgres", "", "Postgres decoy listen address, or off (default "+app.DefaultTrapListenPostgres+")")
		fs.StringVar(&opts.SMTPAddr, "smtp", "", "SMTP decoy listen address, or off (default "+app.DefaultTrapListenSMTP+")")
		fs.IntVar(&opts.MaxConns, "max-conns", 0, "Concurrent connection cap (default 32)")
		fs.Int64Var(&opts.DailyBytes, "daily-bytes", 0, "Bytes read per UTC day across all connections (default 8388608)")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printTopicHelp(stdout, "trap")
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu trap listen", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		if err := app.RunTrapListen(ctx, *g, opts); err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK

	case "inference":
		return runTrapInferenceCmd(ctx, g, rest, stdout, stderr)

	case "help":
		printTopicHelp(stdout, "trap")
		return app.ExitOK

	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown trap subcommand %q (want 'plan', 'test', 'listen', or 'inference')", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
}

func runServeCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var (
		opts       app.ServeOptions
		accessLogs multiStringFlag
		sshLogs    multiStringFlag
	)
	fs.StringVar(&opts.ListenAddr, "listen", "", "HTTP listen address for canary callbacks (default 127.0.0.1:8787)")
	fs.StringVar(&opts.Interval, "interval", "", "Time between delta audits, the first one runs at start (default 15m)")
	fs.BoolVar(&opts.Once, "once", false, "Run one maintenance and delta audit cycle then exit")
	fs.BoolVar(&opts.FlushRecon, "flush-recon", false, "Build and dispatch the daily external recon digest immediately")
	fs.BoolVar(&opts.Dashboard, "dashboard", false, "Mount Web Console dashboard")
	fs.BoolVar(&opts.DashboardInteractive, "dashboard-interactive", false, "Enable authenticated interactive Web Console controls (opt-in; read-only by default)")
	fs.StringVar(&opts.DashboardAddr, "dashboard-addr", "", "Dedicated listen address for Web Dashboard (defaults to --listen)")
	fs.BoolVar(&opts.ChatOps, "chatops", false, "Start configured Slack Socket Mode and Discord Gateway bots")
	fs.StringVar(&opts.PostgresAddr, "postgres", "", "Answer Postgres decoy logins on this address, or off (default traps.protocol_listener.postgres_addr)")
	fs.StringVar(&opts.SMTPAddr, "smtp", "", "Answer SMTP decoy logins on this address, or off (default traps.protocol_listener.smtp_addr)")
	fs.Var(&accessLogs, "access-log", "Read-only Nginx/Caddy access log file to tail for low-and-slow anomalies (repeatable)")
	fs.Var(&sshLogs, "ssh-log", "Read-only OpenSSH auth log file to tail for cross-port anomaly correlation (repeatable)")
	bindV4ServeFlags(fs, &opts)

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "serve")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu serve", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	opts.AccessLogPaths = append([]string(nil), accessLogs...)
	opts.SSHLogPaths = append([]string(nil), sshLogs...)
	applyHeadlessStdin(g)

	runG := *g
	if g.JSON && opts.Once {
		runG.Stdout = io.Discard
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50) // a quarter less memory while much is read from the logs, in the same processor time
	}
	if err := app.RunServe(ctx, runG, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if g.JSON && opts.Once {
		_ = app.WriteJSON(stdout, map[string]any{"status": "completed", "once": true})
	}
	return app.ExitOK
}

func runDemoCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.DemoOptions
	fs.StringVar(&opts.WorkDir, "work-dir", "", "Optional directory to retain demo SQLite, vault, ledger, and trap bundles")
	fs.BoolVar(&opts.SimulateIntrusion, "simulate-intrusion", false, "Run trap plan, self-test exclusion, external recon digest, and internal intrusion simulation")
	fs.BoolVar(&opts.Team, "team", false, "Run 15-person SaaS team multi-cloud, K3s, egress, and 6/6 Zero Trust showcase")
	fs.BoolVar(&opts.Docker, "docker", false, "Print or launch the live Docker Compose target lab (demo/docker-compose.yml)")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "demo")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu demo", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)

	runG := *g
	if g.JSON {
		runG.Stdout = io.Discard
	}
	res, err := app.RunDemo(ctx, runG, opts)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if g.JSON {
		if err := app.WriteJSON(stdout, res); err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitRuntimeError)
			return app.ExitRuntimeError
		}
	}
	return app.ExitOK
}

func runAskCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.AskOptions
	fs.StringVar(&opts.Provider, "provider", "", "Use a local CLI for this query")
	fs.StringVar(&opts.Model, "llm-model", "", "Optional model override")
	fs.IntVar(&opts.Limit, "limit", 0, "Maximum number of matching findings to return (0 = all)")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "ask")
		return app.ExitOK
	}
	query := strings.TrimSpace(strings.Join(pos, " "))
	if query == "" {
		printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu ask \"<query>\" [--limit <n>] [--json]"), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)
	opts.Query = query
	opts.JSON = g.JSON

	if _, err := app.RunAsk(ctx, *g, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func runEgressCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.EgressOptions
	fs.StringVar(&opts.OutputDir, "output-dir", "", "Directory to write reviewable ufw, nftables, and rollback scripts")
	fs.StringVar(&opts.Window, "window", "24h", "Outbound connection and DNS analysis window (24h to 168h)")
	fs.BoolVar(&opts.EnableRDAP, "enable-rdap", false, "Query external RDAP registries for newly registered domains")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "egress")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu egress", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)
	if g.JSON {
		opts.Quiet = true
	}

	res, err := app.RunEgress(ctx, *g, opts)
	return finishCmd(*g, stdout, stderr, res, err)
}

func runApproveCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.ApproveOptions
	fs.StringVar(&opts.IP, "ip", "", "Public attacker IP address to mitigate in Cloudflare WAF")
	fs.StringVar(&opts.Approver, "approver", "", "Approver identifier matching cloudflare.waf.allowed_approvers")
	fs.StringVar(&opts.Action, "action", "", "Cloudflare action: managed_challenge (default), block or under_attack")
	fs.StringVar(&opts.TTL, "ttl", "", "Automatic expiration TTL (maximum 168h; required for under_attack)")
	fs.StringVar(&opts.Rollback, "rollback", "", "Roll back an IP List or Under Attack mitigation by request ID")
	fs.StringVar(&opts.Reason, "reason", "", "Optional factual audit note recorded in Audit Ledger")
	fs.BoolVar(&opts.SubmitCrowdSec, "submit-crowdsec", false, "Submit passive CrowdSec signal when IP triggered an internal canary")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "approve")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu approve", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)

	runG := *g
	if g.JSON {
		runG.Stdout = io.Discard
	}
	res, err := app.RunApprove(ctx, runG, opts)
	return finishCmd(*g, stdout, stderr, res, err)
}

func runChatOpsCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chatops", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.ChatOpsOptions
	fs.StringVar(&opts.ListenAddr, "listen", "", "Optional HTTP listen address for signed Slack and Discord interaction webhooks")
	fs.BoolVar(&opts.SlackSocket, "slack-socket", false, "Connect outbound to Slack Socket Mode without public callback URLs")
	fs.BoolVar(&opts.DiscordGateway, "discord-gateway", false, "Connect outbound to Discord Gateway without public callback URLs")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "chatops")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu chatops", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}

	if err := app.RunChatOps(ctx, *g, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func runCICmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ci", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.CIOptions
	fs.StringVar(&opts.RepoRoot, "repo", ".", "Repository root directory to inspect")
	fs.StringVar(&opts.ExcludeCSV, "exclude", "demo,testdata", "Comma-separated repo-relative prefixes to exclude")
	fs.StringVar(&opts.FailOn, "fail-on", "HIGH", "Minimum blocking severity: CRITICAL, HIGH, or MEDIUM")
	fs.StringVar(&opts.ExportSARIFPath, "export-sarif", "", "Write SARIF v2.1.0 report to path")
	fs.StringVar(&opts.SBOMPath, "sbom", "", "Write CycloneDX 1.5 JSON SBOM to path instead of running gate")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "ci")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu ci", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}

	applyHeadlessStdin(g)
	runG := *g
	jsonMode := g.JSON && strings.TrimSpace(opts.SBOMPath) != "-"
	if jsonMode {
		runG.Stdout = io.Discard
	}
	res, err := app.RunCI(ctx, runG, opts)
	jsonRes := res
	if !jsonMode {
		jsonRes = nil
	}
	code := finishCmd(*g, stdout, stderr, jsonRes, err)
	if code == app.ExitOK && res != nil && res.Gate != nil {
		return res.Gate.ExitCode
	}
	return code
}

func runMCPCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.MCPOptions
	fs.BoolVar(&opts.Stdio, "stdio", false, "Force stdio even if a listener is configured")
	fs.StringVar(&opts.StorageRoot, "storage-root", "", "Resolve relative database and vault paths from this directory")
	fs.StringVar(&opts.ListenAddr, "listen", "", "Optional loopback HTTP address for POST /mcp (defaults to stdio JSON-RPC 2.0)")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "mcp")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu mcp", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}

	if err := app.RunMCP(ctx, *g, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func runTarpitCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "trace":
			return runTarpitTraceCmd(ctx, g, args[1:], stdout, stderr)
		case "learn":
			return runTarpitLearnCmd(ctx, g, args[1:], stdout, stderr)
		case "entries":
			return runTarpitEntriesCmd(g, args[1:], stdout, stderr)
		case "decoy-hashes":
			return runTarpitDecoyHashesCmd(ctx, g, args[1:], stdout, stderr)
		}
	}
	fs := flag.NewFlagSet("tarpit", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.TarpitOptions
	fs.StringVar(&opts.ListenAddr, "listen", "0.0.0.0:8090", "HTTP listen address inside isolated honeypot container")
	fs.StringVar(&opts.DBPath, "db", "", "Optional isolated SQLite path for 90-day sanitized telemetry")
	fs.IntVar(&opts.DailyTokenBudget, "daily-token-budget", 20000, "Hard daily LLM token ceiling before static template fallback")
	fs.IntVar(&opts.PerIPRPM, "per-ip-rpm", 30, "Per-source-IP dynamic synthesis calls per minute")
	fs.BoolVar(&opts.AllowUnisolatedDevTest, "allow-unisolated-dev-test", false, "Test-only bypass for container isolation preflight")
	bindTarpitFakeConsoleFlags(fs, &opts.FakeConsole)
	fs.StringVar(&opts.Like, "like", "", "File of kyuu tarpit learn: answer like that website")
	fs.StringVar(&opts.ClientIPHeader, "client-ip-header", "", "Header in which the reverse proxy in front names the client")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "tarpit")
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu tarpit", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}

	if err := app.RunTarpit(ctx, *g, opts); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func printOperationalErrorExplicit(g app.GlobalOptions, stderr io.Writer, codeStr string, exitCode int, err error) {
	if g.JSON {
		app.WriteJSONError(stderr, codeStr, exitCode, err)
		return
	}
	printOperationalErrorCode(g, stderr, err, exitCode)
}

func printOperationalErrorCode(g app.GlobalOptions, stderr io.Writer, err error, exitCode int) {
	if g.JSON {
		codeStr, normExit := app.ClassifyCLIError(err, exitCode)
		app.WriteJSONError(stderr, codeStr, normExit, err)
		return
	}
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

// finishCmd ends a command: under --json it writes the result, a partial one included, and then
// reports err.
func finishCmd[T any](g app.GlobalOptions, stdout, stderr io.Writer, res *T, err error) int {
	if g.JSON && res != nil {
		if writeErr := app.WriteJSON(stdout, res); writeErr != nil {
			printOperationalErrorCode(g, stderr, writeErr, app.ExitRuntimeError)
			return app.ExitRuntimeError
		}
	}
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func exitCodeForErr(err error) int {
	_, code := app.ClassifyCLIError(err, app.ExitRuntimeError)
	return code
}

func printRootHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `KYUU — Self-hosted continuous threat exposure management (CTEM) for solo operators and small teams

Usage:
  kyuu [global flags] <command> [command flags]

Global flags (accepted before or after subcommands):
  --config <path>       Path to YAML configuration file (default kyuu.yaml)
  --no-llm              Disable all LLM calls and use deterministic template explanations
  --no-color            Emit plain text without ANSI color sequences (honors NO_COLOR)
  --passphrase <str>    Master passphrase unlocking .kyuu/vault.enc (or set KYUU_PASSPHRASE)
  --json                Emit structured JSON on stdout and JSON error envelopes on stderr
  --non-interactive     Suppress all interactive TTY prompts for headless agent runs
  --yes                 Confirm non-interactive prompts where permitted by policy

Commands:
  capabilities          Emit machine-readable CLI, MCP, exit-code, and runtime posture manifest
  demo                  Run 3-host golden walkthrough, 15-person SaaS team showcase, or Docker lab
  init                  Initialize configuration, encrypted vault, and read-only target scripts
  move [<server>...]    Connect the servers in ~/.ssh/config, and take over what fail2ban does there
  audit                 Collect facts, evaluate deterministic rules, push Top 5, and sync tickets
  show [<id>]           List active findings, or inspect one, accept, or allowlist it
  trap plan             Recommend two-tier canary placements and write deployment bundle
  trap test             Run authenticated end-to-end canary callback self-test
  trap listen           Answer Postgres and SMTP decoy logins, alerts only
  trap inference        Answer stolen decoy AI keys like OpenAI and Ollama servers, inspect captures
  egress                Audit outbound firewall policy, active connections, and allowlist drafts
  approve               Execute human-approved time-bounded Cloudflare WAF mitigation
  waf                   Inspect, preview, author/modify, or roll back Cloudflare and local WAF rules
  enforce               Inspect, hot-deploy, review, approve, roll back, or stop direct blocking
  tui                   Launch full-screen interactive TUI with Myntra theme and asset topology graph
  chatops               Run interactive Slack App and Discord Bot with approver allowlists
  ci                    Run pre-merge repository security gate or generate CycloneDX 1.5 SBOM
  serve                 Run scheduled delta audits, canary receiver, Web Console, and log tailers
  connect [client]      Register KYUU with Claude Code, Codex or Antigravity CLI
  mcp                   Run strictly read-only, placeholder-redacted MCP JSON-RPC 2.0 server
  tarpit                Run isolated passive deception honeypot with daily LLM token cap
  defend <target>       Run zero-config single-target multi-agent blue-team defense and DFIR
  wake [target]         Wake Kyuu on ARTEX/AI-agent or hack anomalies for WAF and firewall hot-deploy
  forensics             Capture Ed25519-signed DFIR evidence bundles or verify chain of custody
  abuse                 Report attackers to the networks that they come from, after a person agrees
  ask "<query>"         Execute strictly read-only natural-language search over findings
  intel sync|status     Refresh OSV, CISA KEV, and FIRST EPSS intelligence or show its age
  ad check              Test connection and bind to configured Active Directory domains
  backup                Write everything KYUU knows into one encrypted file, or restore it
  site check <domain>   See what keeps a website out of search results and AI answers
  vault set|list|delete Store, list, or remove secrets referenced by *_vault_ref
  version               Print KYUU version
  help [command]        Show command usage reference
`)
}

func printTopicHelp(w io.Writer, topic string) {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "intel":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu intel sync [--inventory] [--osv-api <url>] [--kev-url <url>] [--epss-api <url>] [--fedora-api <url>]
  kyuu intel status

Flags:
  --inventory         Also query OSV for package names and versions from local scan results.
                      Sends that package inventory to the OSV API.
  --osv-api <url>     OSV API base (default https://api.osv.dev)
  --kev-url <url>     CISA KEV catalog JSON (default CISA feed)
  --epss-api <url>    FIRST EPSS API (default https://api.first.org/data/v1/epss)
  --fedora-api <url>  Updates of Fedora, for servers that run it (default https://bodhi.fedoraproject.org)

Without --inventory, sync queries only a fixed list of AI infrastructure packages
and EPSS scores for CVE IDs already in local intelligence.
`)
	case "demo":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu demo [--work-dir <dir>] [--simulate-intrusion] [--team] [--docker]

Flags:
  --work-dir <dir>        Directory to retain demo SQLite database, vault, ledger, and bundles
  --simulate-intrusion    Plan traps, verify self-test exclusion, build recon digest, and simulate internal decoy intrusion
  --team                  Run 15-person SaaS team multi-cloud, K3s, egress allowlist, and 6/6 Zero Trust showcase
  --docker                Print or launch demo/docker-compose.yml target lab
`)
	case "init":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu init [--non-interactive]
            [--host <id=user@host:port>] [--ssh-key <path>] [--known-hosts <path>]
            [--fixture-dir <dir>] [--local-root <dir>]
            [--github-user <user>] [--trusted-key <pubkey-or-fp>]
            [--ntfy-url <url>] [--ntfy-token <tok>] [--discord-webhook <url>] [--slack-webhook <url>]
            [--telegram-token <tok>] [--telegram-chat <id>] [--message-language <en|zh-CN|ko|ja>]
            [--github-token <tok>]
            [--llm-api-key <key>] [--llm-provider <auto|anthropic|openai|gemini|deepseek|openai_compatible|vllm|ollama|claude-code|codex|antigravity|none>]
            [--llm-url <url>] [--llm-model <model>]
            [--external-view <none|shodan_internetdb|external_probe|both>]
            [--probe-endpoint <url>] [--write-target-script <dir>]
  kyuu init --ssh-key-only [--ssh-key <path>] [--write-target-script <dir>]

Flags:
  --ssh-key <path>    SSH private key for the read-only account, stored in the encrypted vault.
                      Default: ~/.ssh/kyuu_ro_ed25519 when it exists, otherwise a new key pair
  --ssh-key-only      Add the SSH key for the targets in kyuu.yaml and leave kyuu.yaml unchanged
`)
	case "audit":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu audit [--only-new] [--notify] [--no-notify]
             [--export-jsonl <path>] [--export-sarif <path>] [--export-html <path>]
             [--create-github-issue <id> --github-repo <owner/repo>]
             [--sync-linear]
             [--create-gitlab-issue <id> --gitlab-project <id>]
             [--create-jira-issue <id> --jira-project <key>]
             [--mitigation-draft <id>]

Flags:
  --only-new                     Push only new or regressed findings
  --notify                       Force notification dispatch when channels are configured
  --no-notify                    Suppress outbound notifications during this audit
  --export-jsonl <path>          Export all sanitized findings as JSONL
  --export-sarif <path>          Export repository-scoped findings as SARIF v2.1.0
  --export-html <path>           Export a self-contained, sanitized HTML audit report
  --create-github-issue <id>     Create a GitHub Issue for finding short ID or fingerprint
  --github-repo <owner/repo>     Target GitHub repository slug for --create-github-issue
  --sync-linear                  Create Urgent or High Linear issues for push findings and close fixed issues
  --create-gitlab-issue <id>     Create a GitLab Issue for finding short ID or fingerprint
  --gitlab-project <id>          Target GitLab project ID or path for --create-gitlab-issue
  --create-jira-issue <id>       Create a Jira Cloud issue for finding short ID or fingerprint
  --jira-project <key>           Target Jira Cloud project key for --create-jira-issue
  --mitigation-draft <id>        Render review-only Caddy, Nginx, and Cloudflare WAF drafts for finding ID
  --stream-jsonl                 Emit NDJSON progress, finding, and result frames to stdout
  --fail-on <level>              Exit 4 if active findings meet severity (INTRUSION, CRITICAL, HIGH, MEDIUM)
  --json                         Emit full AuditReport as JSON
`)
	case "show":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu show [--json]
  kyuu show --apps [--json]
  kyuu show <id> [--ai] [--json]
                 [--accept --expires <dur|RFC3339>] [--allowlist [--expires <dur|RFC3339>]]

Without an ID, lists the active findings of the last audit.

Flags:
  --apps                    List the applications of Entra ID that can sign in by themselves: who runs each one,
                            its permissions, keys and last sign-in. The key to replace first comes first.
  --ai                      Expand optional AI explanation block (folded by default)
  --json                    Emit sanitized finding as JSON
  --accept                  Mark finding as accepted (requires --expires)
  --allowlist               Mark finding as allowlisted
  --expires <dur|RFC3339>   Expiration duration (e.g. 24h, 30d) or RFC3339 timestamp
`)
	case "trap":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu trap plan [--output-dir <dir>]
                 [--callback-mode <cloudflare_worker|thinkst_canarytokens|direct_serve|protocol_listener>]
                 [--callback-url <url>]
  kyuu trap test [--trap-id <id>] [--callback-url <url>]
  kyuu trap listen [--postgres <addr|off>] [--smtp <addr|off>]
                   [--max-conns <n>] [--daily-bytes <n>]
  kyuu trap inference <listen|list|show|summary|delete|purge|export-keys>
`)
	case "egress":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu egress [--output-dir <dir>] [--window <dur>] [--enable-rdap]

Flags:
  --output-dir <dir>    Directory to write reviewable ufw, nftables, and rollback scripts
  --window <dur>        Outbound connection and DNS analysis window (default 24h, max 168h)
  --enable-rdap         Query external RDAP registries for newly registered domains (default false)
`)
	case "approve":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu approve --ip <ip> --approver <id> [--action <managed_challenge|block>] [--ttl <dur>] [--submit-crowdsec]
  kyuu approve --action under_attack --ttl <dur> --approver <id>
  kyuu approve --rollback <request-id> --approver <id>

Flags:
  --ip <ip>                              Public attacker IP address to challenge or block
  --approver <id>                        Approver identifier listed in cloudflare.waf.allowed_approvers
  --action <managed_challenge|block|under_attack>  Cloudflare action (default managed_challenge)
  --rollback <request-id>                Roll back an IP List or Under Attack mitigation
  --ttl <dur>                            Automatic rule expiration duration (default 168h, max 168h)
  --submit-crowdsec                      Submit passive CrowdSec signal when IP triggered an internal canary
`)
	case "chatops":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu chatops [--listen <addr>] [--slack-socket] [--discord-gateway]

Flags:
  --listen <addr>      HTTP listen address for signed Slack and Discord interaction webhooks
  --slack-socket       Run outbound Slack Socket Mode connection without public callback URLs
  --discord-gateway    Run outbound Discord Gateway connection without public callback URLs
`)
	case "ci":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu ci [--repo <dir>] [--exclude <csv>] [--fail-on <CRITICAL|HIGH|MEDIUM>] [--export-sarif <path>] [--sbom <path>]

Flags:
  --repo <dir>                       Repository root directory to inspect (default .)
  --exclude <csv>                    Comma-separated repo-relative prefixes to exclude (default demo,testdata)
  --fail-on <CRITICAL|HIGH|MEDIUM>   Minimum blocking severity threshold (default HIGH)
  --export-sarif <path>              Write SARIF v2.1.0 report to path
  --sbom <path>                      Write CycloneDX 1.5 JSON SBOM to path instead of running gate
`)
	case "serve":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu serve [--listen <addr>] [--interval <dur>] [--once] [--flush-recon] [--dashboard] [--dashboard-addr <addr>] [--chatops]
             [--postgres <addr|off>] [--smtp <addr|off>]
             [--auto-contain <observe|dry-run|auto>] [--forensics-dir <dir>]
             [--auto-defend] [--auto-defense-mode <observe|dry_run|approve_only|auto>]
             [--allow-waf-modify] [--allow-firewall-hot-deploy] [--tarpit-db <path>]
             [--access-log <path>] [--ssh-log <path>]

Flags:
  --listen <addr>                        HTTP listen address for canary callbacks (default 127.0.0.1:8787)
  --interval <dur>                       Time between delta audits, the first one runs at start (default 15m)
  --once                                 Run one maintenance, WAF expiry revocation, and delta audit cycle then exit
  --flush-recon                          Build and dispatch the daily external recon digest immediately
  --dashboard                            Mount Web Console dashboard
  --dashboard-interactive                Enable authenticated interactive Web Console controls (opt-in)
  --dashboard-addr <addr>                Dedicated listen address for Web Dashboard (defaults to --listen)
  --chatops                              Start configured Slack Socket Mode and Discord Gateway bots
  --postgres <addr|off>                  Answer Postgres decoy logins on this address
  --smtp <addr|off>                      Answer SMTP decoy logins on this address
  --auto-contain <observe|dry-run|auto>  Seal evidence and write contain.sh on canary INTRUSION; auto also blocks the address, on this machine only
  --forensics-dir <dir>                  Directory to store pre-containment DFIR evidence bundles
  --auto-defend                          Enable autonomous anomaly detection and Kyuu wakeup loop
  --auto-defense-mode <mode>             Auto-defense mode: observe, dry_run, approve_only, or auto
  --allow-waf-modify                     Allow auto-awakened Kyuu to create or modify WAF rules
  --allow-firewall-hot-deploy            Allow auto-awakened Kyuu to atomically hot-deploy firewall rules
  --tarpit-db <path>                     Poll isolated tarpit SQLite snapshot for ARTEX/AI-agent anomalies
  --access-log <path>                    Tail Nginx/Caddy access log read-only for low-and-slow anomalies (repeatable)
  --ssh-log <path>                       Tail OpenSSH auth log read-only for cross-port anomaly correlation (repeatable)
`)
	case "connect":
		_, _ = fmt.Fprint(w, connectHelp)
	case "mcp":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu mcp [--stdio | --listen <loopback-addr>] [--storage-root <dir>]

Flags:
  --listen <loopback-addr>   Optional loopback HTTP address for POST /mcp (defaults to stdio JSON-RPC 2.0)
`)
	case "tarpit":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu tarpit [--listen <addr>] [--db <path>] [--daily-token-budget <int>] [--per-ip-rpm <int>]

Flags:
  --listen <addr>              HTTP listen address inside isolated container (default 0.0.0.0:8090)
  --db <path>                  Isolated SQLite database path for 90-day sanitized telemetry
  --daily-token-budget <int>   Hard daily LLM token ceiling before static fallback (default 20000)
  --per-ip-rpm <int>           Per-source-IP dynamic synthesis calls per minute (default 30)
`+tarpitConsoleHelp)
	case "ask":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu ask "<query>" [--limit <n>] [--json] [--provider claude-code|codex|antigravity] [--llm-model <model>]

Flags:
  --limit <n>           Maximum number of matching findings to return (0 = all)
  --json                Emit query result as JSON
`)
	case "defend", "forensics":
		printV4TopicHelp(w, topic)
	case "wake":
		printWakeTopicHelp(w)
	case "ad":
		printADTopicHelp(w)
	case "vault":
		printVaultTopicHelp(w)
	case "enforce":
		_, _ = fmt.Fprint(w, enforceHelp)
	case "abuse":
		_, _ = fmt.Fprint(w, abuseHelp)
	case "move":
		_, _ = fmt.Fprint(w, moveHelp)
	case "backup":
		_, _ = fmt.Fprint(w, backupHelp)
	case "site":
		_, _ = fmt.Fprint(w, siteHelp)
	case "waf":
		printWAFTopicHelp(w)
	case "capabilities":
		printCapabilitiesTopicHelp(w)
	case "tui":
		printTUITopicHelp(w)
	default:
		printRootHelp(w)
	}
}

func runIntelCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 {
		printTopicHelp(stdout, "intel")
		return app.ExitOK
	}
	sub, rest := subArgs[0], subArgs[1:]
	switch sub {
	case "sync":
		fs := flag.NewFlagSet("intel sync", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.IntelSyncOptions
		fs.BoolVar(&opts.Inventory, "inventory", false, "Also query OSV for packages from local scan results (sends that inventory to the OSV API)")
		fs.StringVar(&opts.OSVAPI, "osv-api", "", "OSV API base URL")
		fs.StringVar(&opts.KEVURL, "kev-url", "", "CISA KEV catalog JSON URL")
		fs.StringVar(&opts.EPSSAPI, "epss-api", "", "FIRST EPSS API URL")
		fs.StringVar(&opts.FedoraAPI, "fedora-api", "", "URL of the updates of Fedora")
		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printTopicHelp(stdout, "intel")
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu intel sync", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		runG := *g
		if g.JSON {
			runG.Stdout = io.Discard
		}
		rep, err := app.RunIntelSync(ctx, runG, opts)
		return finishCmd(*g, stdout, stderr, rep, err)
	case "status":
		fs := flag.NewFlagSet("intel status", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printTopicHelp(stdout, "intel")
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu intel status", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		runG := *g
		if g.JSON {
			runG.Stdout = io.Discard
		}
		fresh, err := app.RunIntelStatus(ctx, runG)
		return finishCmd(*g, stdout, stderr, fresh, err)
	case "help":
		printTopicHelp(stdout, "intel")
		return app.ExitOK
	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown intel subcommand %q (want 'sync' or 'status')", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
}
