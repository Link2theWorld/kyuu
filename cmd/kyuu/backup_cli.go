package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/Link2theWorld/kyuu/internal/app"
)

const backupHelp = `Usage:
  kyuu backup create <file> [--json]
  kyuu backup restore <file> [--json]

Commands:
  create      Write kyuu.yaml, the results, the audit ledger and the secrets of the vault into one encrypted
              file. Synced advisories are not in it.
  restore     Replace the data of this KYUU with that of the file. The data from before stays in a folder.
              kyuu serve must not run.

The terminal asks for the password of the backup, or it comes from KYUU_BACKUP_PASSWORD. Without it nobody can
open the file. Whoever has both can log in to the servers as KYUU does.
`

func runBackupCmd(ctx context.Context, g *app.GlobalOptions, args []string, stdout, stderr io.Writer) int {
	usage := func(err error) int {
		printOperationalErrorCode(*g, stderr, err, app.ExitUsageError)
		return app.ExitUsageError
	}
	subArgs, showHelp, _, err := consumeLeadingGlobals(args, g)
	if err != nil {
		return usage(err)
	}
	if showHelp || len(subArgs) == 0 || subArgs[0] == "help" {
		printTopicHelp(stdout, "backup")
		return app.ExitOK
	}
	sub := subArgs[0]
	run, ok := map[string]func(context.Context, app.GlobalOptions, app.BackupOptions) (*app.BackupReport, error){
		"create": app.RunBackupCreate, "restore": app.RunBackupRestore,
	}[sub]
	if !ok {
		return usage(fmt.Errorf("unknown backup subcommand %q (want 'create' or 'restore')", sub))
	}
	fs := flag.NewFlagSet("backup "+sub, flag.ContinueOnError)
	bindGlobalFlags(fs, g)
	pos, helpReq, err := parseInterspersedFlags(fs, subArgs[1:])
	if err != nil {
		return usage(err)
	}
	if helpReq {
		printTopicHelp(stdout, "backup")
		return app.ExitOK
	}
	if len(pos) != 1 {
		return usage(fmt.Errorf("kyuu backup %s takes one file", sub))
	}
	applyHeadlessStdin(g)
	runG := *g
	if g.JSON {
		runG.Stdout = io.Discard
	}
	rep, err := run(ctx, runG, app.BackupOptions{File: pos[0]})
	return finishCmd(*g, stdout, stderr, rep, err)
}
