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
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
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
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	if helpReq {
		printVaultTopicHelp(stdout)
		return app.ExitOK
	}
	applyHeadlessStdin(g)
	wantArgs := 1
	if sub == "list" {
		wantArgs = 0
	}
	switch sub {
	case "set", "list", "delete":
	default:
		printOperationalErrorCode(*g, stderr, fmt.Errorf("unknown vault subcommand %q (want set, list, or delete)", sub), app.ExitUsageError)
		return app.ExitUsageError
	}
	if len(pos) != wantArgs {
		printOperationalErrorCode(*g, stderr, fmt.Errorf("kyuu vault %s takes %d argument(s)", sub, wantArgs), app.ExitUsageError)
		return app.ExitUsageError
	}

	switch sub {
	case "set":
		key := pos[0]
		secretIn := stdin
		if g.NonInteractive || g.JSON {
			secretIn = g.Stdin
		}
		err = app.RunVaultSet(*g, key, func() (string, error) {
			return app.ReadVaultSecret(secretIn, stderr, key)
		})
		if err == nil {
			if g.JSON {
				_ = app.WriteJSON(stdout, map[string]any{"action": "set", "key": key, "stored": true})
			} else {
				_, _ = fmt.Fprintf(stdout, "Stored %s\n", key)
			}
		}
	case "list":
		var keys []string
		if keys, err = app.RunVaultList(*g); err == nil {
			if keys == nil {
				keys = []string{}
			}
			if g.JSON {
				_ = app.WriteJSON(stdout, map[string]any{"keys": keys})
			} else {
				for _, k := range keys {
					_, _ = fmt.Fprintln(stdout, k)
				}
			}
		}
	case "delete":
		if err = app.RunVaultDelete(*g, pos[0]); err == nil {
			if g.JSON {
				_ = app.WriteJSON(stdout, map[string]any{"action": "delete", "key": pos[0], "deleted": true})
			} else {
				_, _ = fmt.Fprintf(stdout, "Deleted %s\n", pos[0])
			}
		}
	}
	if err != nil {
		code := exitCodeForErr(err)
		printOperationalErrorCode(*g, stderr, err, code)
		return code
	}
	return app.ExitOK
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
