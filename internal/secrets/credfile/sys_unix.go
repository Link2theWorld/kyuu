//go:build unix

package credfile

import (
	"errors"
	"os"
	"syscall"
)

var errNotRegular = errors.New("credfile: not a regular file")

// OwnerOf returns the user and the group a file belongs to, or -1 where the system has none.
func OwnerOf(info os.FileInfo) (int, int) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

// openRegular opens p for reading without following a final symlink and without blocking
// on FIFOs or devices swapped in after the Lstat check, then verifies it is a regular file.
func openRegular(p string) (*os.File, error) {
	fh, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := fh.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = fh.Close()
		return nil, errNotRegular
	}
	return fh, nil
}
