package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const enforceHelp = `Usage:
  kyuu enforce status [--json]
  kyuu enforce list [--pending|--active] [--limit <n>] [--json]
  kyuu enforce approve <id> [--json]
  kyuu enforce deny <id> [--json]
  kyuu enforce rollback <id> [--json]
  kyuu enforce off [--json]
  kyuu enforce on [--json]

Commands:
  status      Mode, write channels, pending and active actions
  list        Actions, newest first
  approve     Execute a pending action
  deny        Close a pending action
  rollback    Revert an active action now
  off         Stop: observe mode, roll back every active action, remove KYUU chains
  on          Return to the configured mode

Flags:
  --pending     Only actions waiting for approval
  --active      Only actions in effect
  --limit <n>   Maximum number of actions to list
  --json        Emit JSON
`

func runEnforceCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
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
	var opts app.EnforceOptions
	fs.BoolVar(&opts.JSON, "json", false, "Emit JSON")
	switch sub {
	case "list":
		fs.BoolVar(&opts.Pending, "pending", false, "Only actions waiting for approval")
		fs.BoolVar(&opts.Active, "active", false, "Only actions in effect")
		fs.IntVar(&opts.Limit, "limit", 0, "Maximum number of actions to list")
	case "status", "approve", "deny", "rollback", "off", "on":
	default:
		printOperationalError(*g, stderr, fmt.Errorf("unknown enforce subcommand %q (want status, list, approve, deny, rollback, off, or on)", sub))
		return 2
	}
	pos, helpReq, err := parseInterspersedFlags(fs, rest)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printTopicHelp(stdout, "enforce")
		return 0
	}
	if opts.Pending && opts.Active {
		printOperationalError(*g, stderr, errors.New("use --pending or --active, not both"))
		return 2
	}

	needsID := sub == "approve" || sub == "deny" || sub == "rollback"
	switch {
	case needsID && len(pos) != 1:
		printOperationalError(*g, stderr, fmt.Errorf("usage: kyuu enforce %s <id>", sub))
		return 2
	case !needsID && len(pos) > 0:
		printOperationalError(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu enforce %s", pos[0], sub))
		return 2
	}

	switch sub {
	case "status":
		_, err = app.RunEnforceStatus(ctx, *g, opts)
	case "list":
		_, err = app.RunEnforceList(ctx, *g, opts)
	case "approve":
		_, err = app.RunEnforceApprove(ctx, *g, pos[0], opts)
	case "deny":
		_, err = app.RunEnforceDeny(ctx, *g, pos[0], opts)
	case "rollback":
		_, err = app.RunEnforceRollback(ctx, *g, pos[0], opts)
	case "off":
		var rep *app.EnforceOffReport
		rep, err = app.RunEnforceOff(ctx, *g, opts)
		if err == nil && rep != nil && len(rep.Errors) > 0 {
			return 1
		}
	case "on":
		_, err = app.RunEnforceOn(ctx, *g, opts)
	}
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}
