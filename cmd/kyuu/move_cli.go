package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

const moveHelp = `Usage:
  kyuu move [--json]
  kyuu move <server>... | --all
  kyuu move --fail2ban replace|both|return [<server>...]
  kyuu move --never-block all|<address>[,<address>...]
  kyuu move --undo <server>...

Without arguments it lists the servers in ~/.ssh/config, and what fail2ban does on those that KYUU has audited.

A server is a name from ~/.ssh/config, or an address like root@203.0.113.10:22. Connecting logs in to each with your
own account, adds the read-only account kyuu-ro, and writes the server into kyuu.yaml.

Flags:
  --all                    Connect every server in ~/.ssh/config that KYUU can reach directly
  --fail2ban replace       KYUU blocks in place of fail2ban. fail2ban is off from the moment that KYUU can block, and
                           while KYUU does not run nobody blocks. The mode of KYUU decides whether it asks first
  --fail2ban both          KYUU blocks too. An address can then be blocked twice, and has to be unblocked twice
  --fail2ban return        Start the fail2ban that KYUU stopped
  --never-block <list>     Addresses that KYUU never blocks by itself, from those that fail2ban never blocks
  --undo                   Take KYUU off the servers and out of kyuu.yaml. The fail2ban that it stopped starts again
`

func runMoveCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	usage := func(err error) int {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	var opts app.MoveOptions
	var never string
	fs := flag.NewFlagSet("move", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	fs.BoolVar(&opts.All, "all", false, "Connect every server in ~/.ssh/config")
	fs.StringVar(&opts.Fail2ban, "fail2ban", "", "replace, both or return")
	fs.StringVar(&never, "never-block", "", "Addresses that KYUU never blocks")
	fs.BoolVar(&opts.Undo, "undo", false, "Take KYUU off the servers")
	servers, help, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return usage(err)
	}
	if help || len(servers) > 0 && servers[0] == "help" {
		printTopicHelp(stdout, "move")
		return app.ExitOK
	}
	opts.Servers, opts.Never = servers, strings.FieldsFunc(never, func(r rune) bool { return r == ',' || r == ' ' })
	known := []string{"", dashboard.Fail2banReplace, dashboard.Fail2banBoth, dashboard.Fail2banReturn}
	settle := opts.Fail2ban != "" || len(opts.Never) > 0
	switch {
	case !slices.Contains(known, opts.Fail2ban):
		return usage(fmt.Errorf("unknown --fail2ban %q (want replace, both or return)", opts.Fail2ban))
	case opts.Undo && (opts.All || settle), opts.All && (settle || len(servers) > 0):
		return usage(fmt.Errorf("kyuu move does one thing at a time, see kyuu move --help"))
	case opts.Undo && len(servers) == 0:
		return usage(fmt.Errorf("kyuu move --undo needs the names of servers"))
	case opts.Fail2ban == "" && len(opts.Never) > 0 && len(servers) > 0:
		return usage(fmt.Errorf("--never-block counts for every server"))
	}
	applyHeadlessStdin(g)
	runG := *g
	if g.JSON {
		runG.Stdout = io.Discard
	}
	rep, err := app.RunMove(ctx, runG, opts)
	return finishCmd(*g, stdout, stderr, rep, err)
}
