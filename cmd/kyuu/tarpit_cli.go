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

  --like <file>                       Answer with the headers, cookies, start page and error page of a website (kyuu tarpit learn)
  --client-ip-header <name>           Header in which your reverse proxy names the client. The proxy has to set it on every
                                      request, or a client can claim any address

Commands:
  kyuu tarpit learn <url> [--out <file>]
      Read how your website answers: its start page, up to 8 linked pages and 2 wrong addresses
  kyuu tarpit entries [--db <path>] [--seed-file <path>] [--json]
      Print lines for a script or an API description of your website that lead into the tarpit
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

func runTarpitLearnCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tarpit learn", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var out string
	fs.StringVar(&out, "out", "", "Output file (default standard output)")
	return runTarpitTool(g, fs, args, 1, "usage: kyuu tarpit learn <url> [--out <file>]", stdout, stderr, func(pos []string) error {
		return app.RunTarpitLearn(ctx, *g, pos[0], out)
	})
}

func runTarpitEntriesCmd(g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tarpit entries", flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	var db, seed string
	fs.StringVar(&db, "db", "", "Tarpit telemetry database")
	fs.StringVar(&seed, "seed-file", "", "Deployment seed file (default <db>.seed)")
	return runTarpitTool(g, fs, args, 0, "usage: kyuu tarpit entries [--db <path>] [--seed-file <path>]", stdout, stderr, func([]string) error {
		return app.RunTarpitEntries(*g, db, seed)
	})
}

func runTarpitTool(g *app.GlobalOptions, fs *flag.FlagSet, args []string, n int, usage string, stdout, stderr io.Writer, run func(pos []string) error) int {
	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err == nil && !helpReq && len(pos) != n {
		err = errors.New(usage)
	}
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printTopicHelp(stdout, "tarpit")
		return app.ExitOK
	}
	if err := run(pos); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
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
