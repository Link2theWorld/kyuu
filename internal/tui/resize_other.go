//go:build !unix

package tui

import "os"

func watchResizeSignal(_ chan<- os.Signal) func() {
	return func() {}
}
