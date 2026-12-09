package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

func runVaultCmd(_ context.Context, g *app.GlobalOptions, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if showHelp || len(subArgs) == 0 {
		printVaultTopicHelp(stdout)
		return 0
	}
	sub, rest := subArgs[0], subArgs[1:]
	if sub == "help" {
		printVaultTopicHelp(stdout)
		return 0
	}
	fs := flag.NewFlagSet("vault "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	pos, helpReq, err := parseInterspersedFlags(fs, rest)
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 2
	}
	if helpReq {
		printVaultTopicHelp(stdout)
		return 0
	}
	wantArgs := 1
	if sub == "list" {
		wantArgs = 0
	}
	switch sub {
	case "set", "list", "delete":
	default:
		printOperationalError(*g, stderr, fmt.Errorf("unknown vault subcommand %q (want set, list, or delete)", sub))
		return 2
	}
	if len(pos) != wantArgs {
		printOperationalError(*g, stderr, fmt.Errorf("kyuu vault %s takes %d argument(s)", sub, wantArgs))
		return 2
	}

	switch sub {
	case "set":
		key := pos[0]
		err = app.RunVaultSet(*g, key, func() (string, error) {
			return app.ReadVaultSecret(stdin, stderr, key)
		})
		if err == nil {
			_, _ = fmt.Fprintf(stdout, "Stored %s\n", key)
		}
	case "list":
		var keys []string
		if keys, err = app.RunVaultList(*g); err == nil {
			for _, k := range keys {
				_, _ = fmt.Fprintln(stdout, k)
			}
		}
	case "delete":
		if err = app.RunVaultDelete(*g, pos[0]); err == nil {
			_, _ = fmt.Fprintf(stdout, "Deleted %s\n", pos[0])
		}
	}
	if err != nil {
		printOperationalError(*g, stderr, err)
		return 1
	}
	return 0
}

func printVaultTopicHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  kyuu vault set <key>       Store a secret read from stdin (hidden prompt on a terminal)
  kyuu vault list            List stored key names
  kyuu vault delete <key>    Remove a stored key

Keys are the *_vault_ref names used in kyuu.yaml. Values are never printed.

Example:
  kyuu vault set ad_corp_bind < bind-password.txt
`)
}
