//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package security

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// lockFile waits up to wait for the lock of f, which ends when f is closed or its process ends.
func lockFile(f *os.File, exclusive bool, wait time.Duration) error {
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	for start, pause := time.Now(), time.Millisecond; ; pause = min(2*pause, 50*time.Millisecond) {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB)
		switch {
		case errors.Is(err, syscall.ENOTSUP), errors.Is(err, syscall.ENOLCK):
			// The file system has no locks.
			return nil
		case !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR):
			return err
		case time.Since(start) > wait:
			return errors.New("another process holds the lock")
		}
		time.Sleep(pause)
	}
}
