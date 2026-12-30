package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const enforceHelp = `Usage:
  kyuu enforce status [--json]
  kyuu enforce list [--pending|--active] [--limit <n>] [--json]
  kyuu enforce inspect [--target <id>] [--zone-id <id>] [--json]
  kyuu enforce apply --kind <block_source|restrict_service_port|rate_limit_port|block_oob_egress> [flags] [--json]
  kyuu enforce approve <id> [--json]
  kyuu enforce deny <id> [--json]
  kyuu enforce rollback <id|ip> [--mistake] [--json]
  kyuu enforce owners [--json]
  kyuu enforce owners add|remove <ip-or-cidr> [--json]
  kyuu enforce hold on|off [--json]
  kyuu enforce off [--json]
  kyuu enforce on [--json]

Commands:
  status      Mode, write channels, pending and active actions
  list        Actions, newest first
  inspect     Inspect active host firewall rules, WAF rules, and protected CIDRs
  apply       Atomically hot-deploy a policy-gated, TTL-bounded host firewall rule (exit 3 if approval required)
  approve     Execute a pending action. With the ID of an attack (atk_…), block all its sources and, for a day,
              new ones that do the same
  deny        Close a pending action. With the ID of an attack, close all its requests or stop blocking new sources
  rollback    Revert an active action now. With an address, unblock it on every server
  owners      Your addresses, and those of many visitors. KYUU asks before it blocks one
  hold        In the mode approve_only, block an attacker at once for 15 minutes while KYUU asks. A visitor taken for an
              attacker stays outside until then
  off         Stop: observe mode, roll back every active action, remove the rules of KYUU
  on          Return to the configured mode

Flags:
  --pending                   Only actions waiting for approval (list)
  --active                    Only actions in effect (list)
  --mistake                   The action was wrong; kyuu enforce status counts it (rollback)
  --limit <n>                 Maximum number of actions to list (list)
  --target <id>               Target host ID (inspect, apply)
  --kind <kind>               block_source, restrict_service_port, rate_limit_port, or block_oob_egress (apply)
  --source <ip-or-cidr>       Source IP or CIDR to block (apply block_source)
  --port <n>                  Service port to restrict or rate-limit (apply)
  --proto <tcp|udp>           Protocol for port rule (default tcp)
  --service <name>            Optional service name label (apply)
  --rate <n>                  New connections per second from one address, default 20 (apply rate_limit_port)
  --burst <n>                 New connections from one address at once, default twice the rate (apply rate_limit_port)
  --domain <host>             OOB domain to block (repeatable, apply block_oob_egress)
  --allow-cidr <cidr>         CIDR allowed to reach restricted service port (repeatable)
  --backend <name>            Local firewall backend override: nftables, iptables, or pf
  --ttl <dur>                 Rule expiration TTL (maximum 168h)
  --mode <mode>               observe, dry_run, approve_only, or auto (apply)
  --allow-firewall-hot-deploy Permit live firewall hot-deployment (apply)
  --dry-run                   Simulate rule generation without applying live changes
  --confirmed                 Mark evidence as confirmed (subject to anti-lockout and policy rules)
  --severity <level>          Severity context: MEDIUM, HIGH, CRITICAL, or INTRUSION
  --reason <text>             Factual audit reason recorded in the Audit Ledger
  --json                      Emit JSON
`

func runEnforceCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 {
		printTopicHelp(stdout, "enforce")
		return 0
	}
	sub, rest := subArgs[0], subArgs[1:]
	if sub == "help" {
		printTopicHelp(stdout, "enforce")
		return 0
	}

	fs := flag.NewFlagSet("enforce "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var (
		opts        app.EnforceOptions
		inspectOpts app.EnforceInspectOptions
		applyOpts   app.EnforceApplyOptions
		domains     multiStringFlag
		suffixes    multiStringFlag
		except      multiStringFlag
		allowCIDRs  multiStringFlag
	)
	switch sub {
	case "list":
		fs.BoolVar(&opts.Pending, "pending", false, "Only actions waiting for approval")
		fs.BoolVar(&opts.Active, "active", false, "Only actions in effect")
		fs.IntVar(&opts.Limit, "limit", 0, "Maximum number of actions to list")
	case "inspect":
		fs.StringVar(&inspectOpts.TargetID, "target", "", "Optional target host ID")
		fs.StringVar(&inspectOpts.ZoneID, "zone-id", "", "Optional Cloudflare zone ID")
	case "apply":
		fs.StringVar(&applyOpts.TargetID, "target", "", "Target host ID (defaults to local)")
		fs.StringVar(&applyOpts.Kind, "kind", "", "Rule kind: block_source, restrict_service_port, rate_limit_port, or block_oob_egress")
		fs.StringVar(&applyOpts.Source, "source", "", "Source IP or CIDR for block_source")
		fs.IntVar(&applyOpts.Port, "port", 0, "Port number for restrict_service_port or rate_limit_port")
		fs.StringVar(&applyOpts.Proto, "proto", "tcp", "Protocol: tcp or udp")
		fs.StringVar(&applyOpts.Service, "service", "", "Optional service name")
		fs.IntVar(&applyOpts.RatePerSec, "rate", 0, "New connections per second from one address (rate_limit_port)")
		fs.IntVar(&applyOpts.Burst, "burst", 0, "New connections from one address at once (rate_limit_port)")
		fs.Var(&domains, "domain", "OOB domain to block (repeatable)")
		fs.Var(&suffixes, "suffix", "OOB domain suffix to block (repeatable)")
		fs.Var(&except, "except", "Exception domain (repeatable)")
		fs.Var(&allowCIDRs, "allow-cidr", "CIDR permitted to reach restricted port (repeatable)")
		fs.BoolVar(&applyOpts.Edge, "edge", false, "Also include Cloudflare edge block where applicable")
		fs.StringVar(&applyOpts.Backend, "backend", "", "Local firewall backend override: nftables, iptables, or pf")
		fs.StringVar(&applyOpts.TTL, "ttl", "", "Rule expiration TTL (maximum 168h)")
		fs.BoolVar(&applyOpts.DryRun, "dry-run", false, "Simulate rule without live deployment")
		fs.BoolVar(&applyOpts.Confirmed, "confirmed", false, "Mark evidence as confirmed")
		fs.StringVar(&applyOpts.Severity, "severity", "", "Severity level: MEDIUM, HIGH, CRITICAL, or INTRUSION")
		fs.StringVar(&applyOpts.Reason, "reason", "", "Factual audit reason")
		fs.StringVar(&applyOpts.AnomalyID, "anomaly-id", "", "Optional anomaly bundle ID")
		fs.StringVar(&applyOpts.Mode, "mode", "", "Execution mode: observe, dry_run, approve_only, or auto")
		fs.BoolVar(&applyOpts.AllowFirewallHotDeploy, "allow-firewall-hot-deploy", false, "Permit live firewall hot-deployment")
		fs.StringVar(&applyOpts.Actor, "actor", "", "Optional actor identifier recorded in the Audit Ledger")
	case "rollback":
		fs.BoolVar(&opts.Mistake, "mistake", false, "The action was wrong")
	case "status", "approve", "deny", "owners", "hold", "off", "on":
	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown enforce subcommand %q (want status, list, inspect, apply, approve, deny, rollback, owners, hold, off, or on)", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
	pos, helpReq, err := parseInterspersedFlags(fs, rest)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "enforce")
		return app.ExitOK
	}
	applyHeadlessStdin(g)
	opts.JSON = g.JSON
	inspectOpts.JSON = g.JSON
	applyOpts.JSON = g.JSON

	if opts.Pending && opts.Active {
		printOperationalErrorCode(*g, stderr, errors.New("use --pending or --active, not both"), app.ExitUsageError)
		return app.ExitUsageError
	}

	needsID := sub == "approve" || sub == "deny" || sub == "rollback"
	switch {
	case needsID && len(pos) != 1:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("usage: kyuu enforce %s <id>", sub), app.ExitUsageError)
		return app.ExitUsageError
	case sub == "owners" && len(pos) > 0:
		if len(pos) != 2 || pos[0] != "add" && pos[0] != "remove" {
			printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu enforce owners [add|remove <ip-or-cidr>]"), app.ExitUsageError)
			return app.ExitUsageError
		}
	case sub == "hold":
		if len(pos) != 1 || pos[0] != "on" && pos[0] != "off" {
			printOperationalErrorCode(*g, stderr, errors.New("usage: kyuu enforce hold on|off"), app.ExitUsageError)
			return app.ExitUsageError
		}
	case !needsID && len(pos) > 0:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu enforce %s", pos[0], sub), app.ExitUsageError)
		return app.ExitUsageError
	}

	switch sub {
	case "status":
		_, err = app.RunEnforceStatus(ctx, *g, opts)
	case "list":
		_, err = app.RunEnforceList(ctx, *g, opts)
	case "inspect":
		_, err = app.RunEnforceInspect(ctx, *g, inspectOpts)
	case "apply":
		applyOpts.Domains = append([]string(nil), domains...)
		applyOpts.Suffixes = append([]string(nil), suffixes...)
		applyOpts.Except = append([]string(nil), except...)
		applyOpts.AllowCIDRs = append([]string(nil), allowCIDRs...)
		fwRes, fwErr := app.RunEnforceApply(ctx, *g, applyOpts)
		if fwErr != nil {
			code := exitCodeForErr(fwErr)
			printOperationalErrorCode(*g, stderr, fwErr, code)
			return code
		}
		if fwRes != nil {
			switch strings.ToLower(strings.TrimSpace(fwRes.Status)) {
			case "queued_approval", "pending_approval":
				return app.ExitApprovalRequired
			case "refused":
				msg := fwRes.RefusalReason
				if msg == "" {
					msg = fwRes.Error
				}
				if msg == "" {
					msg = "firewall apply refused by policy"
				}
				printOperationalErrorExplicit(*g, stderr, "policy_refused", app.ExitRuntimeError, errors.New(msg))
				return app.ExitRuntimeError
			case "failed":
				msg := fwRes.Error
				if msg == "" {
					msg = fwRes.RefusalReason
				}
				if msg == "" {
					msg = "firewall apply failed"
				}
				printOperationalErrorCode(*g, stderr, errors.New(msg), app.ExitRuntimeError)
				return app.ExitRuntimeError
			}
		}
		return app.ExitOK
	case "approve":
		if core.IsAttackID(pos[0]) {
			_, err = app.RunEnforceAnswer(ctx, *g, pos[0], true, opts)
			break
		}
		_, err = app.RunEnforceApprove(ctx, *g, pos[0], opts)
	case "deny":
		if core.IsAttackID(pos[0]) {
			_, err = app.RunEnforceAnswer(ctx, *g, pos[0], false, opts)
			break
		}
		_, err = app.RunEnforceDeny(ctx, *g, pos[0], opts)
	case "rollback":
		_, err = app.RunEnforceRollback(ctx, *g, pos[0], opts)
	case "owners":
		if len(pos) == 0 {
			_, err = app.RunEnforceOwners(ctx, *g, opts)
		} else {
			_, err = app.RunEnforceOwnerChange(ctx, *g, pos[1], pos[0] == "add", opts)
		}
	case "hold":
		_, err = app.RunEnforceHold(ctx, *g, pos[0] == "on", opts)
	case "off":
		var rep *app.EnforceOffReport
		rep, err = app.RunEnforceOff(ctx, *g, opts)
		if err == nil && rep != nil && len(rep.Errors) > 0 {
			return app.ExitRuntimeError
		}
	case "on":
		_, err = app.RunEnforceOn(ctx, *g, opts)
	}
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}
