package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const sqliteFull = 13

// Disk is what a disk has left for this user, and its size, in bytes.
type Disk struct{ Free, Total int64 }

// Passing reports whether err may go away by itself: another process writes to the store, or the disk is full.
func Passing(err error) bool {
	return isBusy(err) || isCode(err, sqliteFull)
}

func isCode(err error, code int) bool {
	var coded interface{ Code() int }
	return errors.As(err, &coded) && coded.Code()&0xff == code
}

// OnFullDisk says so when err is about a file at path and its disk is full: SQLite only says that it cannot open the file.
func OnFullDisk(path string, err error) error {
	if err != nil && (outOfSpace(err) || outOfSpace(tryWrite(filepath.Dir(path)))) {
		return fmt.Errorf("the disk is full. Free some space and try again: %w", err)
	}
	return err
}

func outOfSpace(err error) bool {
	return isCode(err, sqliteFull) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

// tryWrite writes as much as SQLite needs to begin. What a disk says is free is not always there for a file.
func tryWrite(dir string) error {
	f, err := os.CreateTemp(dir, ".kyuu-space-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(make([]byte, 64<<10))
	return errors.Join(err, f.Sync(), f.Close())
}
