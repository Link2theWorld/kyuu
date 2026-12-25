//go:build !(darwin || linux || freebsd || netbsd || openbsd || dragonfly)

package security

import (
	"os"
	"time"
)

func lockFile(*os.File, bool, time.Duration) error { return nil }
