//go:build !unix

package credfile

import (
	"errors"
	"os"
)

var errNotRegular = errors.New("credfile: not a regular file")

func ownerOf(os.FileInfo) (int, int) { return -1, -1 }

func openRegular(p string) (*os.File, error) {
	fh, err := os.Open(p)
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
