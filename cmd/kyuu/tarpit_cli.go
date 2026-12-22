package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const tarpitConsoleHelp = `
  --fake-console                      Accept chosen credentials at the sign-in lure and show an admin console (default off)
                                      Cost: an intruder may claim a break-in; the records shown are synthetic
  --fake-console-accept <list>        Required with --fake-console: decoy_credentials, weak_passwords, or both
  --decoy-credentials-file <path>     SHA-256 digests for decoy_credentials, one per line (kyuu tarpit decoy-hashes)

Commands:
  kyuu tarpit trace [--db <path>] [--seed-file <path>] [--file <path>|-] [--json] [<text>]
      Report whether a text or file holds a tracking value of this deployment's console, and which session received it
  kyuu tarpit decoy-hashes [--out <path>]
      Write the SHA-256 digests of the credentials in active decoys

The deployment seed is kept in <db>.seed (mode 0600). Without --db it is random for each process.
`

func bindTarpitFakeConsoleFlags(fs *flag.FlagSet, opts *app.TarpitFakeConsoleOptions) {
	fs.BoolFunc("fake-console", "Accept chosen credentials and show an admin console with synthetic records", func(v string) error {
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("must be true or false")
		}
		opts.Enabled = &enabled
		return nil
	})
	fs.StringVar(&opts.Accept, "fake-console-accept", "", "decoy_credentials, weak_passwords, or both")
	fs.StringVar(&opts.DecoyCredentialsFile, "decoy-credentials-file", "", "SHA-256 digests of decoy credentials, one per line")
}

func runTarpitTraceCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tarpit trace", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var opts app.TarpitTraceOptions
	fs.StringVar(&opts.DBPath, "db", "", "Tarpit telemetry database")
	fs.StringVar(&opts.SeedFile, "seed-file", "", "Deployment seed file (default <db>.seed)")
	fs.StringVar(&opts.File, "file", "", "File to search, or - for standard input")

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err == nil && len(pos) > 1 {
		err = fmt.Errorf("unexpected argument %q for kyuu tarpit trace", pos[1])
	}
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "tarpit")
		return app.ExitOK
	}
	if len(pos) == 1 {
		opts.Text = pos[0]
	}
	if (opts.Text == "") == (opts.File == "") {
		printOperationalErrorCode(*g, stderr, errors.New("give one text argument or --file <path>"), app.ExitUsageError)
		return app.ExitUsageError
	}
	res, err := app.RunTarpitTrace(ctx, *g, opts)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if g.JSON {
		if err := app.WriteJSON(stdout, res); err != nil {
			return app.ExitRuntimeError
		}
		return app.ExitOK
	}
	app.PrintTarpitTrace(stdout, res)
	return app.ExitOK
}

func runTarpitDecoyHashesCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tarpit decoy-hashes", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var out string
	fs.StringVar(&out, "out", "", "Output file, mode 0600 (default standard output)")
	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err == nil && len(pos) > 0 {
		err = fmt.Errorf("unexpected argument %q for kyuu tarpit decoy-hashes", pos[0])
	}
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "tarpit")
		return app.ExitOK
	}
	n, err := app.RunTarpitDecoyHashes(ctx, *g, out)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if out == "" {
		return app.ExitOK
	}
	if g.JSON {
		_ = app.WriteJSON(stdout, map[string]any{"path": out, "digests": n})
		return app.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "%d digests written to %s\n", n, out)
	return app.ExitOK
}
