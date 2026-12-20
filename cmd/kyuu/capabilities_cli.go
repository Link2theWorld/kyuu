package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const capabilitiesHelp = `Usage:
  kyuu capabilities [--json] [--config <path>]

Prints KYUU's machine-readable CLI command catalog, global flags, exit code contract,
read-only MCP tools, and redacted local runtime posture without opening the encrypted vault.
`

func runCapabilitiesCmd(g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	bindGlobalFlags(fs, g)

	pos, helpReq, err := parseInterspersedFlags(fs, args)
	if err != nil {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printCapabilitiesTopicHelp(stdout)
		return app.ExitOK
	}
	if len(pos) > 0 {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unexpected argument %q for kyuu capabilities", pos[0]), app.ExitUsageError)
		return app.ExitUsageError
	}
	applyHeadlessStdin(g)

	if _, err := app.RunCapabilities(*g); err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
}

func printCapabilitiesTopicHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, capabilitiesHelp)
}
