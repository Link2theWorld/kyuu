// Command kyuu-board puts the entry of a GitHub issue into board.json. The workflow board.yml runs it.
//
// It ends with 0 when the entry is in the file, and with 2 when the issue holds no entry.
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/Link2theWorld/kyuu/internal/board"
)

func main() {
	err := run(os.Args[1:])
	if errors.Is(err, board.ErrBadIssue) {
		fmt.Fprintln(os.Stderr, "not an entry") // the text of the issue stays out of the log
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: kyuu-board board.json")
	}
	account, err := strconv.ParseInt(os.Getenv("BOARD_ACCOUNT_ID"), 10, 64)
	if err != nil {
		return err
	}
	entry, err := board.ParseIssue(os.Getenv("BOARD_ISSUE_BODY"))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(args[0])
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if raw, err = board.Merge(raw, account, entry, time.Now().UTC().Format(time.DateOnly)); err != nil {
		return err
	}
	return os.WriteFile(args[0], raw, 0o644)
}
