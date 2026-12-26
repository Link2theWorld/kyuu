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

const wafHelp = `Usage:
  kyuu waf inspect [--target <id>] [--zone-id <id>] [--json]
  kyuu waf preview [predicate flags] [--preset <name>] [--json]
  kyuu waf upsert  [predicate flags] [--preset <name>] [--rule-id <id>]
                   [--mode <observe|dry_run|approve_only|auto>] [--allow-waf-modify] [--dry-run] [--json]
  kyuu waf rollback <action-id-or-token> [--reason <text>] [--json]

Commands:
  inspect     Inspect active Cloudflare and local Nginx/Caddy WAF rules and guard posture
  preview     Compile and anti-lockout validate a structured WAF rule without applying it
  upsert      Create or modify a policy-gated, TTL-bounded WAF rule (exit 3 if approval required)
  rollback    Revert a previously deployed Kyuu-managed WAF rule

Predicate flags (preview / upsert):
  --backend <name>            auto (default), cloudflare, local_nginx, or local_caddy
  --zone-id <id>              Cloudflare zone ID override
  --target <id>               Target ID for local Nginx/Caddy WAF
  --rule-id <id>              Existing rule ID to modify in place
  --name <desc>               Rule description label
  --action <action>           managed_challenge (default), js_challenge, block, rate_limit, or log
  --preset <name>             anti-artex-recon, anti-artex-proxy-bypass, or anti-ocr-auth
  --source-ip <ip>            Match attacker source IP (repeatable)
  --source-cidr <cidr>        Match attacker source CIDR (repeatable)
  --host <hostname>           Match request hostname (repeatable)
  --path-prefix <path>        Match non-root path prefix (repeatable)
  --path-contains <substr>    Match path substring (repeatable)
  --method <verb>             Match HTTP method (repeatable)
  --ua-contains <substr>      Match User-Agent substring (repeatable)
  --header-exists <name>      Match presence of non-essential HTTP header (repeatable)
  --header-match <K=V>        Match header substring Name=Value (repeatable)
  --exclude-cidr <cidr>       Exclude source CIDR (repeatable)
  --exclude-path <path>       Exclude path prefix (repeatable)
  --rate-limit <spec>         Rate limit as <req>/<period_s>[:<mitigation_s>] (e.g. 15/60:600)
  --ttl <dur>                 Automatic rule expiration TTL (maximum 168h)
  --reason <text>             Factual audit reason recorded in the Audit Ledger
  --anomaly-id <id>           Optional correlated anomaly bundle ID

Execution flags (upsert):
  --mode <mode>               observe, dry_run, approve_only, or auto
  --allow-waf-modify          Permit live WAF rule creation or modification
  --dry-run                   Compile and validate without applying live changes
  --json                      Emit structured JSON
`

type wafPredicateFlagHolders struct {
	sourceIPs         multiStringFlag
	sourceCIDRs       multiStringFlag
	hosts             multiStringFlag
	pathPrefixes      multiStringFlag
	pathContains      multiStringFlag
	methods           multiStringFlag
	uaContains        multiStringFlag
	headerExists      multiStringFlag
	headerMatches     multiStringFlag
	excludeCIDRs      multiStringFlag
	excludePaths      multiStringFlag
}

func bindWAFPredicateFlags(fs *flag.FlagSet, opts *app.WAFUpsertOptions, h *wafPredicateFlagHolders) {
	fs.StringVar(&opts.Backend, "backend", "", "WAF backend: auto, cloudflare, local_nginx, or local_caddy")
	fs.StringVar(&opts.ZoneID, "zone-id", "", "Cloudflare zone ID")
	fs.StringVar(&opts.TargetID, "target", "", "Target ID")
	fs.StringVar(&opts.RuleID, "rule-id", "", "ID of a rule that KYUU created, to change it")
	fs.StringVar(&opts.Name, "name", "", "Rule description")
	fs.StringVar(&opts.Action, "action", "", "WAF action: managed_challenge, js_challenge, block, rate_limit, or log")
	fs.StringVar(&opts.Preset, "preset", "", "Preset rule: anti-artex-recon, anti-artex-proxy-bypass, or anti-ocr-auth")
	fs.Var(&h.sourceIPs, "source-ip", "Source IP to match (repeatable)")
	fs.Var(&h.sourceCIDRs, "source-cidr", "Source CIDR to match (repeatable)")
	fs.Var(&h.hosts, "host", "Hostname to match (repeatable)")
	fs.Var(&h.pathPrefixes, "path-prefix", "Path prefix to match (repeatable)")
	fs.Var(&h.pathContains, "path-contains", "Path substring to match (repeatable)")
	fs.Var(&h.methods, "method", "HTTP method to match (repeatable)")
	fs.Var(&h.uaContains, "ua-contains", "User-Agent substring to match (repeatable)")
	fs.Var(&h.headerExists, "header-exists", "Header presence to match (repeatable)")
	fs.Var(&h.headerMatches, "header-match", "Header substring match Name=Value (repeatable)")
	fs.Var(&h.excludeCIDRs, "exclude-cidr", "Source CIDR to exclude (repeatable)")
	fs.Var(&h.excludePaths, "exclude-path", "Path prefix to exclude (repeatable)")
	fs.StringVar(&opts.RateLimit, "rate-limit", "", "Rate limit as <req>/<period_s>[:<mitigation_s>]")
	fs.StringVar(&opts.TTL, "ttl", "", "Automatic expiration TTL (maximum 168h)")
	fs.StringVar(&opts.Reason, "reason", "", "Factual audit reason")
	fs.StringVar(&opts.AnomalyID, "anomaly-id", "", "Optional anomaly bundle ID")
}

func (h *wafPredicateFlagHolders) applyTo(opts *app.WAFUpsertOptions) {
	opts.SourceIPs = append([]string(nil), h.sourceIPs...)
	opts.SourceCIDRs = append([]string(nil), h.sourceCIDRs...)
	opts.Hostnames = append([]string(nil), h.hosts...)
	opts.PathPrefixes = append([]string(nil), h.pathPrefixes...)
	opts.PathContains = append([]string(nil), h.pathContains...)
	opts.Methods = append([]string(nil), h.methods...)
	opts.UserAgentContains = append([]string(nil), h.uaContains...)
	opts.HeaderExists = append([]string(nil), h.headerExists...)
	opts.HeaderMatches = append([]string(nil), h.headerMatches...)
	opts.ExcludeCIDRs = append([]string(nil), h.excludeCIDRs...)
	opts.ExcludePaths = append([]string(nil), h.excludePaths...)
}

func runWAFCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 {
		printWAFTopicHelp(stdout)
		return app.ExitOK
	}

	sub, rest := subArgs[0], subArgs[1:]
	switch sub {
	case "help":
		printWAFTopicHelp(stdout)
		return app.ExitOK

	case "inspect":
		fs := flag.NewFlagSet("waf inspect", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.WAFInspectOptions
		fs.StringVar(&opts.TargetID, "target", "", "Optional target ID")
		fs.StringVar(&opts.ZoneID, "zone-id", "", "Optional Cloudflare zone ID")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printWAFTopicHelp(stdout)
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu waf inspect", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		opts.JSON = g.JSON
		if _, err := app.RunWAFInspect(ctx, *g, opts); err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK

	case "preview":
		fs := flag.NewFlagSet("waf preview", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var (
			opts app.WAFUpsertOptions
			h    wafPredicateFlagHolders
		)
		bindWAFPredicateFlags(fs, &opts, &h)

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printWAFTopicHelp(stdout)
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu waf preview", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		h.applyTo(&opts)
		opts.DryRun = true
		opts.JSON = g.JSON
		if _, err := app.RunWAFPreview(ctx, *g, opts); err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		return app.ExitOK

	case "upsert":
		fs := flag.NewFlagSet("waf upsert", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var (
			opts app.WAFUpsertOptions
			h    wafPredicateFlagHolders
		)
		bindWAFPredicateFlags(fs, &opts, &h)
		fs.StringVar(&opts.Mode, "mode", "", "Execution mode: observe, dry_run, approve_only, or auto")
		fs.BoolVar(&opts.AllowWAFModify, "allow-waf-modify", false, "Allow live WAF rule creation or modification")
		fs.BoolVar(&opts.DryRun, "dry-run", false, "Compile and validate without applying live changes")
		fs.StringVar(&opts.Actor, "actor", "", "Optional actor identifier recorded in the Audit Ledger")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printWAFTopicHelp(stdout)
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu waf upsert", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		h.applyTo(&opts)
		opts.JSON = g.JSON

		res, err := app.RunWAFUpsert(ctx, *g, opts)
		if err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		if res != nil {
			switch strings.ToLower(strings.TrimSpace(res.Status)) {
			case "queued_approval", "pending_approval":
				return app.ExitApprovalRequired
			case "refused":
				msg := res.RefusalReason
				if msg == "" {
					msg = res.Error
				}
				if msg == "" {
					msg = "WAF upsert refused by policy"
				}
				printOperationalErrorExplicit(*g, stderr, "policy_refused", app.ExitRuntimeError, errors.New(msg))
				return app.ExitRuntimeError
			case "failed":
				msg := res.Error
				if msg == "" {
					msg = res.RefusalReason
				}
				if msg == "" {
					msg = "WAF upsert failed"
				}
				printOperationalErrorCode(*g, stderr, errors.New(msg), app.ExitRuntimeError)
				return app.ExitRuntimeError
			}
		}
		return app.ExitOK

	case "rollback":
		fs := flag.NewFlagSet("waf rollback", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.WAFRollbackOptions
		fs.StringVar(&opts.Reason, "reason", "", "Audit reason for rollback")
		fs.StringVar(&opts.Actor, "actor", "", "Optional actor identifier recorded in the Audit Ledger")

		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printWAFTopicHelp(stdout)
			return app.ExitOK
		}
		if len(pos) != 1 {
			printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu waf rollback <action-id-or-token> [--reason <text>] [--json]"), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		opts.JSON = g.JSON
		res, err := app.RunWAFRollback(ctx, *g, pos[0], opts)
		if err != nil {
			code := exitCodeForErr(err)
			printOperationalErrorCode(*g, stderr, err, code)
			return code
		}
		if res != nil {
			switch strings.ToLower(strings.TrimSpace(res.Status)) {
			case "refused":
				msg := res.Error
				if msg == "" {
					msg = res.Summary
				}
				if msg == "" {
					msg = "WAF rollback refused by policy"
				}
				printOperationalErrorExplicit(*g, stderr, "policy_refused", app.ExitRuntimeError, errors.New(msg))
				return app.ExitRuntimeError
			case "failed":
				msg := res.Error
				if msg == "" {
					msg = res.Summary
				}
				if msg == "" {
					msg = "WAF rollback failed"
				}
				printOperationalErrorCode(*g, stderr, errors.New(msg), app.ExitRuntimeError)
				return app.ExitRuntimeError
			}
		}
		return app.ExitOK

	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown waf subcommand %q (want inspect, preview, upsert, or rollback)", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
}

func printWAFTopicHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, wafHelp)
}
