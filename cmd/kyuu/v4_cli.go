package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func bindV4ServeFlags(fs *flag.FlagSet, opts *app.ServeOptions) {
	fs.StringVar(&opts.AutoContain, "auto-contain", "", "Canary INTRUSION auto-containment policy: observe, dry-run, or auto")
	fs.StringVar(&opts.ForensicsDir, "forensics-dir", "", "Directory to seal pre-containment DFIR evidence bundles on canary INTRUSION")
	fs.BoolVar(&opts.AutoDefend, "auto-defend", false, "Enable autonomous anomaly detection and Kyuu wakeup loop")
	fs.StringVar(&opts.AutoDefenseMode, "auto-defense-mode", "", "Auto-defense mode: observe, dry_run, approve_only, or auto")
	fs.BoolVar(&opts.AllowWAFModify, "allow-waf-modify", false, "Allow auto-awakened Kyuu to create or modify WAF rules")
	fs.BoolVar(&opts.AllowFirewallHotDeploy, "allow-firewall-hot-deploy", false, "Allow auto-awakened Kyuu to hot-deploy firewall rules")
	fs.StringVar(&opts.TarpitDBPath, "tarpit-db", "", "Path to read-only isolated tarpit SQLite snapshot for real-time ARTEX/AI-agent monitoring")
}

func hasExplicitConfigFlag(args []string, g app.GlobalOptions) bool {
	if strings.TrimSpace(g.ConfigPath) != "" && strings.TrimSpace(g.ConfigPath) != app.DefaultConfigPath {
		return true
	}
	for _, tok := range args {
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			name, _, _ := splitFlagToken(tok)
			if name == "config" {
				return true
			}
		}
	}
	return false
}

func runDefendCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	explicitCfg := hasExplicitConfigFlag(args, *g)

	fs := flag.NewFlagSet("defend", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var opts app.DefendOptions
	fs.StringVar(&opts.Mode, "mode", "posture", "Initial mission mode: posture, hunt, or ir (auto-escalates on active compromise)")
	fs.StringVar(&opts.AutoContain, "auto-contain", "observe", "Emergency containment mode: observe, dry-run, or auto")
	fs.StringVar(&opts.AutoDefenseMode, "auto-defense-mode", "", "Autonomous WAF/firewall defense mode: observe, dry_run, approve_only, or auto")
	fs.BoolVar(&opts.AllowWAFModify, "allow-waf-modify", false, "Allow Kyuu ResponseAgent to create or modify WAF rules")
	fs.BoolVar(&opts.AllowFirewallHotDeploy, "allow-firewall-hot-deploy", false, "Allow Kyuu ResponseAgent to atomically hot-deploy firewall rules")
	fs.StringVar(&opts.StateDir, "state-dir", "", "State directory for SQLite, Vault, and Audit Ledger (default .kyuu/defend/<slug>)")
	fs.StringVar(&opts.ForensicsDir, "forensics-dir", "", "Output directory for sealed cryptographic DFIR evidence bundles")
	fs.StringVar(&opts.SSHKeyPath, "ssh-key", "", "Path to SSH private key for agentless L1 SSH collection")
	fs.StringVar(&opts.HostKeyFingerprint, "host-key-fp", "", "Trusted SHA256 SSH host-key fingerprint")
	fs.StringVar(&opts.KnownHostsPath, "known-hosts", "", "Path to OpenSSH known_hosts file for host-key verification")
	fs.StringVar(&opts.DockerProxyURL, "docker-proxy", "", "Read-only HTTP docker-socket-proxy URL for container inspection")
	fs.StringVar(&opts.LLMAPIKey, "llm-api-key", "", "Optional ephemeral LLM API key (encrypted in Vault; use --llm-provider to override default)")
	fs.StringVar(&opts.LLMProvider, "llm-provider", "", "Optional LLM provider override")
	fs.StringVar(&opts.LLMProvider, "provider", "", "Alias for --llm-provider (including claude-code, codex or antigravity)")
	fs.StringVar(&opts.LLMURL, "llm-url", "", "Optional LLM API base URL override")
	fs.StringVar(&opts.LLMModel, "llm-model", "", "Optional LLM model override")
	fs.BoolVar(&opts.EnableCT, "enable-ct", false, "Enable opt-in Certificate Transparency subdomain discovery")
	fs.BoolVar(&opts.EnableVersionProbe, "enable-version-probe", false, "Enable opt-in version requests to recognized self-hosted AI services")
	fs.BoolVar(&opts.EncryptForensicBundle, "encrypt-forensics", false, "Encrypt sealed DFIR evidence bundle at rest with Vault AES-256-GCM")
	fs.BoolVar(&opts.Trace, "trace", false, "Render chronological multi-agent blackboard trace events")
	fs.BoolVar(&opts.StreamJSONL, "stream-jsonl", false, "Emit NDJSON progress, trace, finding, and result frames to stdout")
	fs.StringVar(&opts.FailOn, "fail-on", "", "Exit with code 4 if active findings meet or exceed severity: INTRUSION, CRITICAL, HIGH, MEDIUM, or LOW")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printV4TopicHelp(stdout, "defend")
		return app.ExitOK
	}
	if len(pos) != 1 {
		printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu defend <target> [--mode posture|hunt|ir] [--auto-contain observe|dry-run|auto] [--json]"), app.ExitUsageError)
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

	opts.Target = pos[0]
	opts.JSON = g.JSON
	opts.ExplicitConfig = explicitCfg || hasExplicitConfigFlag(nil, *g)

	res, err := app.RunDefend(ctx, *g, opts)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if failThresh != "" && res != nil && res.Report != nil && len(app.FilterFindingsAtOrAbove(res.Report.Findings, failThresh)) > 0 {
		return app.ExitFindingsDetected
	}
	return app.ExitOK
}

func runForensicsCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	leadingExplicit := hasExplicitConfigFlag(nil, *g)
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 {
		printV4TopicHelp(stdout, "forensics")
		return 0
	}

	sub := subArgs[0]
	rest := subArgs[1:]
	explicitCfg := leadingExplicit || hasExplicitConfigFlag(rest, *g)

	switch sub {
	case "capture":
		fs := flag.NewFlagSet("forensics capture", flag.ContinueOnError)
		bindGlobalFlags(fs, g)

		var opts app.ForensicsCaptureOptions
		fs.StringVar(&opts.OutputDir, "output-dir", "", "Directory to write sealed .kyuu-evidence.tar.gz (.enc) bundle")
		fs.BoolVar(&opts.Encrypt, "encrypt", false, "Encrypt sealed evidence bundle at rest via Vault AES-256-GCM")
		fs.StringVar(&opts.STIXOutPath, "stix-out", "", "Optional file path to export OASIS STIX 2.1 incident bundle JSON")
		fs.StringVar(&opts.SSHKeyPath, "ssh-key", "", "Path to SSH private key for agentless forensic streaming")
		fs.StringVar(&opts.HostKeyFingerprint, "host-key-fp", "", "Trusted SHA256 SSH host-key fingerprint")
		fs.StringVar(&opts.KnownHostsPath, "known-hosts", "", "Path to OpenSSH known_hosts file")
		fs.StringVar(&opts.DockerProxyURL, "docker-proxy", "", "Read-only HTTP docker-socket-proxy URL for container upperdir diffs")
		fs.StringVar(&opts.StateDir, "state-dir", "", "State directory for Vault signing key and Audit Ledger anchor")
		fs.StringVar(&opts.AIExportPath, "ai-export", "", "Read-only export file or directory of LLM gateway database tables")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printV4TopicHelp(stdout, "forensics")
			return app.ExitOK
		}
		if len(pos) != 1 {
			printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu forensics capture <target> [--output-dir <dir>] [--encrypt] [--stix-out <path>] [--json]"), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		opts.Target = pos[0]
		opts.JSON = g.JSON
		opts.ExplicitConfig = explicitCfg || hasExplicitConfigFlag(nil, *g)

		if _, err := app.RunForensicsCapture(ctx, *g, opts); err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK

	case "verify":
		fs := flag.NewFlagSet("forensics verify", flag.ContinueOnError)
		bindGlobalFlags(fs, g)

		var opts app.ForensicsVerifyOptions
		fs.StringVar(&opts.PubKey, "pubkey", "", "Ed25519 public key (hex, base64, or file path; defaults to Vault signing key)")
		fs.StringVar(&opts.StateDir, "state-dir", "", "State directory holding vault.enc and audit_ledger.jsonl")
		fs.BoolVar(&opts.CheckLedger, "check-ledger", false, "Verify hash-chained forensics.bundle_sealed anchor in Audit Ledger")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printV4TopicHelp(stdout, "forensics")
			return app.ExitOK
		}
		if len(pos) != 1 {
			printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu forensics verify <bundle-path> [--pubkey <key>] [--state-dir <dir>] [--check-ledger] [--json]"), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		opts.BundlePath = pos[0]
		opts.JSON = g.JSON
		opts.ExplicitConfig = explicitCfg || hasExplicitConfigFlag(nil, *g)

		if _, err := app.RunForensicsVerify(ctx, *g, opts); err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK

	case "help":
		printV4TopicHelp(stdout, "forensics")
		return 0

	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown forensics subcommand %q (want 'capture' or 'verify')", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
}

func printV4TopicHelp(w io.Writer, topic string) {
	switch strings.ToLower(strings.TrimSpace(topic)) {
	case "defend":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu defend <target> [--mode <posture|hunt|ir>] [--auto-contain <observe|dry-run|auto>]
                       [--state-dir <dir>] [--forensics-dir <dir>]
                       [--ssh-key <path>] [--host-key-fp <fp>] [--known-hosts <path>]
                       [--docker-proxy <url>] [--llm-api-key <key>] [--enable-ct]
                       [--enable-version-probe] [--encrypt-forensics] [--trace] [--json]

Flags:
  --mode <posture|hunt|ir>                 Initial mission mode (default posture; auto-escalates on compromise)
  --auto-contain <observe|dry-run|auto>    Seal evidence and write contain.sh; auto also blocks addresses, on this machine only (default observe)
  --auto-defense-mode <mode>               Autonomous WAF/firewall mode: observe, dry_run, approve_only, or auto
  --allow-waf-modify                       Allow Kyuu to create or modify WAF rules
  --allow-firewall-hot-deploy              Allow Kyuu to atomically hot-deploy firewall rules
  --state-dir <dir>                        Ephemeral state directory for SQLite, Vault, and Audit Ledger
  --forensics-dir <dir>                    Output directory for sealed .kyuu-evidence.tar.gz bundles
  --ssh-key <path>                         SSH private key path for agentless L1 collection
  --host-key-fp <fp>                       Trusted SHA256 SSH host-key fingerprint
  --known-hosts <path>                     OpenSSH known_hosts file path
  --docker-proxy <url>                     Read-only HTTP docker-socket-proxy URL
  --provider <name>                       CLI or API provider (alias for --llm-provider)
  --llm-model <model>                     Optional model override
  --llm-api-key <key>                      Optional single-key LLM reasoning setup (redacted via two-layer guard)
  --enable-ct                              Enable opt-in Certificate Transparency subdomain discovery
  --enable-version-probe                   Enable opt-in version requests to recognized self-hosted AI services
  --encrypt-forensics                      Encrypt sealed DFIR evidence bag via Vault AES-256-GCM
  --trace                                  Print chronological multi-agent blackboard trace events
  --json                                   Emit sanitized multi-agent MissionReport as JSON
  --stream-jsonl                           Emit NDJSON progress, trace, finding, and result frames
  --fail-on <level>                        Exit 4 if active findings meet severity (INTRUSION, CRITICAL, HIGH, MEDIUM)
`)
	case "forensics":
		_, _ = fmt.Fprint(w, `Usage:
  kyuu forensics capture <target> [--output-dir <dir>] [--encrypt] [--stix-out <path>]
                                  [--ssh-key <path>] [--host-key-fp <fp>] [--known-hosts <path>]
                                  [--docker-proxy <url>] [--state-dir <dir>] [--ai-export <path>] [--json]
  kyuu forensics verify <bundle-path> [--pubkey <hex|base64|path>] [--state-dir <dir>]
                                      [--check-ledger] [--json]

Capture flags:
  --output-dir <dir>        Directory to write Ed25519-signed .kyuu-evidence.tar.gz (.enc)
  --encrypt                 Encrypt evidence bundle at rest via Vault AES-256-GCM
  --stix-out <path>         Export OASIS STIX 2.1 incident bundle JSON to path
  --ssh-key <path>          SSH private key path for agentless stdin script streaming
  --host-key-fp <fp>        Trusted SHA256 SSH host-key fingerprint
  --known-hosts <path>      OpenSSH known_hosts file path
  --docker-proxy <url>      Read-only HTTP docker-socket-proxy URL for container upperdir diffs
  --state-dir <dir>         State directory for Vault signing key and Audit Ledger
  --ai-export <path>        Read-only export of LLM gateway tables (JSON, JSONL, CSV, YAML, SQLite)
  --json                    Emit capture result as JSON

Verify flags:
  --pubkey <key>            Ed25519 public key (hex, base64, or file path; defaults to Vault key)
  --state-dir <dir>         State directory containing vault.enc and audit_ledger.jsonl
  --check-ledger            Verify hash-chained forensics.bundle_sealed anchor in Audit Ledger
  --json                    Emit cryptographic verification report as JSON
`)
	}
}
