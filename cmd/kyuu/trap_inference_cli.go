package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const trapInferenceHelp = `Usage:
  kyuu trap inference listen [--listen <addr>] [--keys <file>]
  kyuu trap inference list [--limit <n>]
  kyuu trap inference show <capture-id>
  kyuu trap inference summary
  kyuu trap inference delete <capture-id>
  kyuu trap inference delete --all
  kyuu trap inference purge
  kyuu trap inference export-keys --output <file>

Commands:
  listen       Answer OpenAI and Ollama requests and record the use of decoy keys, alerts only
  list         List captures, metadata only
  show         Decrypt and print one capture, sanitized
  summary      Count captures and list the hosts named in them
  delete       Delete one capture or all captures
  purge        Delete captures past traps.inference_decoy.retention_days
  export-keys  Write the SHA-256 of active decoy keys for a host without the KYUU database

Flags:
  --listen <addr>   Listen address (default traps.inference_decoy.listen_addr, then 127.0.0.1:8088)
  --keys <file>     Decoy key hashes from export-keys
  --limit <n>       Newest captures to list, 0 for all (default 50)
  --all             Delete every capture
  --output <file>   Key file to write (mode 0600)

Configuration: traps.inference_decoy in kyuu.yaml. capture is required.
  capture: metadata   Models, sizes, tool names, headers, and host names. No request text.
  capture: full       Also request bodies. They may contain data stolen from third parties; stored encrypted
                      and deleted after retention_days.
  responder: llm      Spends tokens, and sends the intruder's prompts, which can include third-party data,
                      to the configured model provider.
`

// runTrapInferenceCmd runs `kyuu trap inference <subcommand>`.
func runTrapInferenceCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if showHelp || len(subArgs) == 0 || subArgs[0] == "help" {
		_, _ = fmt.Fprint(stdout, trapInferenceHelp)
		return app.ExitOK
	}
	sub := subArgs[0]
	fs := flag.NewFlagSet("trap inference "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	var (
		listen app.TrapInferenceListenOptions
		limit  int
		all    bool
		output string
		wantID bool
		run    func(id string) (any, error)
	)
	switch sub {
	case "listen":
		fs.StringVar(&listen.Addr, "listen", "", "Listen address (default traps.inference_decoy.listen_addr, then "+app.DefaultInferenceListen+")")
		fs.StringVar(&listen.KeysPath, "keys", "", "Decoy key hashes from kyuu trap inference export-keys")
		run = func(string) (any, error) { return nil, app.RunTrapInferenceListen(ctx, *g, listen) }
	case "list":
		fs.IntVar(&limit, "limit", 50, "Newest captures to list, 0 for all")
		run = func(string) (any, error) { return app.RunTrapInferenceList(ctx, *g, limit) }
	case "show":
		wantID = true
		run = func(id string) (any, error) { return app.RunTrapInferenceShow(ctx, *g, id) }
	case "summary":
		run = func(string) (any, error) { return app.RunTrapInferenceSummary(ctx, *g) }
	case "delete":
		fs.BoolVar(&all, "all", false, "Delete every capture")
		run = func(id string) (any, error) { return app.RunTrapInferenceDelete(ctx, *g, id, all) }
	case "purge":
		run = func(string) (any, error) { return app.RunTrapInferencePurge(ctx, *g) }
	case "export-keys":
		fs.StringVar(&output, "output", "", "Key file to write (mode 0600)")
		run = func(string) (any, error) { return app.RunTrapInferenceExportKeys(ctx, *g, output) }
	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown trap inference subcommand %q (want 'listen', 'list', 'show', 'summary', 'delete', 'purge', or 'export-keys')", sub), app.ExitUsageError)
		return app.ExitUsageError
	}

	pos, helpReq, err := parseInterspersedFlags(fs, subArgs[1:])
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		_, _ = fmt.Fprint(stdout, trapInferenceHelp)
		return app.ExitOK
	}
	id := ""
	maxArgs := 0
	if wantID || sub == "delete" {
		maxArgs = 1
	}
	if len(pos) > maxArgs {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu trap inference %s", pos[maxArgs], sub), app.ExitUsageError)
		return app.ExitUsageError
	}
	if len(pos) == 1 {
		id = pos[0]
	}
	switch {
	case wantID && id == "":
		err = errors.New("usage: kyuu trap inference show <capture-id>")
	case sub == "delete" && (id == "") == !all:
		err = errors.New("usage: kyuu trap inference delete <capture-id> or kyuu trap inference delete --all")
	case sub == "export-keys" && output == "":
		err = errors.New("usage: kyuu trap inference export-keys --output <file>")
	case sub == "list" && limit < 0:
		err = errors.New("--limit must be 0 or more")
	}
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)
	res, err := run(id)
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	if g.JSON && res != nil {
		if err := app.WriteJSON(stdout, res); err != nil {
			printOperationalErrorCode(*g, stderr, err, app.ExitRuntimeError)
			return app.ExitRuntimeError
		}
	}
	return app.ExitOK
}
