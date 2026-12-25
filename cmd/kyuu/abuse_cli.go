package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const abuseHelp = `Usage:
  kyuu abuse prepare [--from-access-log <path>] [--from-ssh-log <path>] [--since <dur>] [--json]
  kyuu abuse list [--json]
  kyuu abuse show <id> [--json]
  kyuu abuse send <id>... | --all [--yes] [--json]
  kyuu abuse done <id>...
  kyuu abuse drop <id>...
  kyuu abuse check [--new-key] [--json]

Reports attackers to the networks that they come from. Nothing leaves before a person agrees.

Commands:
  prepare     Find attackers in the logs, ask the address registries where their networks take reports, and
              write a letter to each network, with the log lines
  list        Reports, newest first
  show        Print one letter
  send        Send letters by mail, after a question
  done        Remember that you reported it yourself, for example with a form
  drop        Remove reports that nobody got
  check       Look whether letters can leave: sign-in, port 25, and DNS records

Flags:
  --from-access-log <path>    Access log to read instead of those in auto_defense (repeatable)
  --from-ssh-log <path>       SSH log to read instead of those in auto_defense (repeatable)
  --since <dur>               How old an attack may be (default 168h)
  --all                       Every letter that is ready (send)
  --new-key                   Make a DKIM key in the vault first (check)
  --json                      Emit JSON
`

func runAbuseCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	args, help, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if help || len(args) == 0 || args[0] == "help" {
		printTopicHelp(stdout, "abuse")
		return app.ExitOK
	}
	sub := args[0]
	fs := flag.NewFlagSet("abuse "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var opts app.AbuseOptions
	switch sub {
	case "prepare":
		fs.Func("from-access-log", "", func(p string) error { opts.AccessLogs = append(opts.AccessLogs, p); return nil })
		fs.Func("from-ssh-log", "", func(p string) error { opts.SSHLogs = append(opts.SSHLogs, p); return nil })
		fs.DurationVar(&opts.Since, "since", 7*24*time.Hour, "")
	case "send":
		fs.BoolVar(&opts.All, "all", false, "")
	case "check":
		fs.BoolVar(&opts.NewKey, "new-key", false, "")
	case "list", "show", "done", "drop":
	default:
		err = fmt.Errorf("unknown subcommand %q for kyuu abuse", sub)
	}
	var pos []string
	if err == nil {
		pos, help, err = parseInterspersedFlags(fs, args[1:])
	}
	if help {
		printTopicHelp(stdout, "abuse")
		return app.ExitOK
	}
	if err == nil {
		opts.IDs, err = abuseIDs(sub, pos, opts.All)
	}
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)

	switch sub {
	case "prepare":
		_, err = app.RunAbusePrepare(ctx, *g, opts)
	case "list":
		_, err = app.RunAbuseList(ctx, *g)
	case "show":
		_, err = app.RunAbuseShow(ctx, *g, opts.IDs[0])
	case "send":
		_, err = app.RunAbuseSend(ctx, *g, opts)
	case "done", "drop":
		err = app.RunAbuseMark(ctx, *g, opts.IDs, sub == "drop")
	case "check":
		_, err = app.RunAbuseCheck(ctx, *g, opts)
	}
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

// abuseIDs reads the numbers of reports, and makes sure that there are as many as sub needs.
func abuseIDs(sub string, args []string, all bool) ([]int64, error) {
	var ids []int64
	for _, a := range args {
		id, err := strconv.ParseInt(strings.TrimSuffix(a, ","), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not the number of a report", a)
		}
		ids = append(ids, id)
	}
	switch sub {
	case "send", "done", "drop":
		if len(ids) == 0 && !all {
			return nil, errors.New("which report? kyuu abuse list shows their numbers")
		}
		if len(ids) > 0 && all {
			return nil, errors.New("--all goes without numbers")
		}
	case "show":
		if len(ids) != 1 {
			return nil, errors.New("kyuu abuse show takes the number of one report")
		}
	default:
		if len(ids) > 0 {
			return nil, fmt.Errorf("unexpected argument %q for kyuu abuse %s", args[0], sub)
		}
	}
	return ids, nil
}
