package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func runWakeCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	explicitCfg := hasExplicitConfigFlag(args, *g)

	fs := flag.NewFlagSet("wake", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var (
		opts       app.WakeOptions
		signals    multiStringFlag
		accessLogs multiStringFlag
		sshLogs    multiStringFlag
	)
	fs.StringVar(&opts.Target, "target", "", "Target ID, host, or domain to defend (defaults to anomaly target or local)")
	fs.StringVar(&opts.Mode, "mode", "observe", "Auto-defense mode: observe, dry_run, approve_only, or auto")
	fs.BoolVar(&opts.AllowWAFModify, "allow-waf-modify", false, "Allow Kyuu to create or modify WAF rules (Cloudflare or local Nginx/Caddy)")
	fs.BoolVar(&opts.AllowFirewallHotDeploy, "allow-firewall-hot-deploy", false, "Allow Kyuu to atomically hot-deploy firewall rules")
	fs.StringVar(&opts.WAFBackend, "waf-backend", "", "WAF backend: auto, cloudflare, local_nginx, or local_caddy")
	fs.StringVar(&opts.DefaultWAFAction, "waf-action", "", "Default WAF action: managed_challenge, js_challenge, block, rate_limit, or log")
	fs.StringVar(&opts.TTL, "ttl", "", "Rule expiration TTL (e.g. 1h, 24h; maximum 168h)")
	fs.StringVar(&opts.FromTarpitDB, "from-tarpit", "", "Read recent anomalous observations from an isolated tarpit SQLite snapshot")
	fs.Var(&accessLogs, "from-access-log", "Ingest Nginx/Caddy access log read-only for low-and-slow anomaly replay (repeatable)")
	fs.Var(&sshLogs, "from-ssh-log", "Ingest OpenSSH auth log read-only for cross-port anomaly correlation (repeatable)")
	fs.StringVar(&opts.AnomalyJSONPath, "anomaly-json", "", "Path to JSON anomaly payload (or - for stdin)")
	fs.StringVar(&opts.SourceIP, "source-ip", "", "Observed attacker source IP")
	fs.StringVar(&opts.SourceCIDR, "source-cidr", "", "Observed attacker source CIDR")
	fs.StringVar(&opts.UserAgent, "user-agent", "", "Observed attacker User-Agent string (e.g. Artex-Agent/1.0)")
	fs.StringVar(&opts.Path, "path", "", "Observed target request path")
	fs.StringVar(&opts.Method, "method", "", "Observed HTTP request method")
	fs.StringVar(&opts.Category, "category", "", "Optional explicit threat category (e.g. artex_agent, exploit_attempt)")
	fs.StringVar(&opts.Severity, "severity", "", "Optional explicit severity: MEDIUM, HIGH, CRITICAL, or INTRUSION")
	fs.IntVar(&opts.Confidence, "confidence", 0, "Optional confidence score 1..100")
	fs.StringVar(&opts.ZoneID, "zone-id", "", "Optional Cloudflare zone ID")
	fs.Var(&signals, "signal", "Observed detection signal (repeatable)")
	fs.StringVar(&opts.PayloadSample, "payload", "", "Optional suspicious query or body sample")
	fs.StringVar(&opts.Summary, "summary", "", "Optional factual anomaly summary")
	fs.StringVar(&opts.StateDir, "state-dir", "", "State directory for SQLite, Vault, and Audit Ledger")
	fs.StringVar(&opts.LLMProvider, "llm-provider", "", "Optional LLM provider override")
	fs.StringVar(&opts.LLMProvider, "provider", "", "Alias for --llm-provider")
	fs.StringVar(&opts.LLMAPIKey, "llm-api-key", "", "Optional ephemeral LLM API key")
	fs.StringVar(&opts.LLMURL, "llm-url", "", "Optional LLM API base URL override")
	fs.StringVar(&opts.LLMModel, "llm-model", "", "Optional LLM model override")
	fs.BoolVar(&opts.Trace, "trace", false, "Render chronological multi-agent blackboard trace events")
	fs.BoolVar(&opts.JSON, "json", false, "Emit wake record and MissionReport as JSON")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printWakeTopicHelp(stdout)
		return 0
	}
	if len(pos) > 1 {
		printOperationalError(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu wake", pos[1]))
		return 2
	}
	if len(pos) == 1 && strings.TrimSpace(opts.Target) == "" {
		opts.Target = pos[0]
	}
	opts.Signals = append([]string(nil), signals...)
	opts.FromAccessLogs = append([]string(nil), accessLogs...)
	opts.FromSSHLogs = append([]string(nil), sshLogs...)
	opts.ExplicitConfig = explicitCfg || hasExplicitConfigFlag(nil, *g)

	if _, err := app.RunWake(ctx, *g, opts); err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func printWakeTopicHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  kyuu wake [target] [--from-tarpit <db>] [--from-access-log <path>] [--from-ssh-log <path>] [--anomaly-json <file|->]
                     [--source-ip <ip>] [--source-cidr <cidr>] [--user-agent <ua>] [--path <path>]
                     [--signal <sig>] [--category <cat>] [--severity <sev>] [--zone-id <id>]
                     [--mode <observe|dry_run|approve_only|auto>]
                     [--allow-waf-modify] [--allow-firewall-hot-deploy]
                     [--waf-backend <auto|cloudflare|local_nginx|local_caddy>]
                     [--ttl <dur>] [--state-dir <dir>] [--trace] [--json]

Flags:
  --target <target>                  Target ID, host, or domain to defend
  --mode <mode>                      Auto-defense mode: observe (default), dry_run, approve_only, or auto
  --allow-waf-modify                 Permit Kyuu to author or patch WAF rules (TTL-bounded, anti-lockout verified)
  --allow-firewall-hot-deploy        Permit Kyuu to atomically hot-deploy firewall rules
  --waf-backend <backend>            WAF backend: auto, cloudflare, local_nginx, or local_caddy
  --waf-action <action>              Default WAF action: managed_challenge, js_challenge, block, rate_limit, or log
  --ttl <dur>                        Rule expiration duration (maximum 168h)
  --from-tarpit <path>               Ingest anomalous observations from an isolated tarpit SQLite snapshot
  --from-access-log <path>           Ingest Nginx/Caddy access log read-only for low-and-slow replay (repeatable)
  --from-ssh-log <path>              Ingest OpenSSH auth log read-only for cross-port correlation (repeatable)
  --anomaly-json <path|->            Ingest structured anomaly payload JSON from file or stdin
  --source-ip <ip>                   Attacker source IP address
  --source-cidr <cidr>               Attacker source CIDR prefix
  --user-agent <ua>                  Observed User-Agent string (e.g. Artex-Agent/1.0)
  --path <path>                      Observed request path
  --method <method>                  Observed HTTP method
  --signal <name>                    Detection signal tag (repeatable)
  --category <name>                  Explicit threat category (artex_agent, ai_pentest_agent, exploit_attempt, etc.)
  --severity <level>                 Explicit severity: MEDIUM, HIGH, CRITICAL, or INTRUSION
  --zone-id <id>                     Cloudflare zone ID override
  --state-dir <dir>                  State directory for SQLite, Vault, and Audit Ledger
  --trace                            Print chronological multi-agent blackboard trace events
  --json                             Emit wake record and MissionReport as JSON
`)
}
