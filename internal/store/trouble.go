package store

import "errors"

// Passing reports whether err may go away by itself: another process writes to the store, or the disk is full.
func Passing(err error) bool {
	const sqliteFull = 13
	var coded interface{ Code() int }
	return isBusy(err) || errors.As(err, &coded) && coded.Code()&0xff == sqliteFull
}
