//go:build unix

package tui

import (
	"os"
	"os/signal"
	"syscall"
)

func watchResizeSignal(ch chan<- os.Signal) func() {
	signal.Notify(ch, syscall.SIGWINCH)
	return func() { signal.Stop(ch) }
}
