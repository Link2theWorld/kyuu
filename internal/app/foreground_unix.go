//go:build unix

package app

import (
	"os"

	"golang.org/x/sys/unix"
)

// inForeground reports whether this process belongs to the foreground of the terminal f.
func inForeground(f *os.File) bool {
	group, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
	return err == nil && group == unix.Getpgrp()
}
