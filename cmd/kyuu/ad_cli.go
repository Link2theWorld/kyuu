package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func runADCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 {
		printADTopicHelp(stdout)
		return 0
	}
	sub, rest := subArgs[0], subArgs[1:]
	switch sub {
	case "check":
		fs := flag.NewFlagSet("ad check", flag.ContinueOnError)
		bindGlobalFlags(fs, g)
		var opts app.ADCheckOptions
		fs.StringVar(&opts.DomainID, "domain", "", "Check only this ad.domains id")
		pos, helpReq, err := parseInterspersedFlags(fs, rest)
		if err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
			return app.ExitUsageError
		}
		if helpReq {
			printADTopicHelp(stdout)
			return app.ExitOK
		}
		if len(pos) > 0 {
			printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu ad check", pos[0]), app.ExitUsageError)
			return app.ExitUsageError
		}
		applyHeadlessStdin(g)
		runG := *g
		if g.JSON {
			runG.Stdout = io.Discard
		}
		res, err := app.RunADCheck(ctx, runG, opts)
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
	case "help":
		printADTopicHelp(stdout)
		return 0
	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown ad subcommand %q (want 'check')", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
}

func printADTopicHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  kyuu ad check [--domain <id>]

Connects to each configured ad.domains entry and binds. Reads no directory objects.

Flags:
  --domain <id>    Check only this domain

The AD audit itself runs with kyuu audit and kyuu serve when ad.domains is configured.
`)
}
