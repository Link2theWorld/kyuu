package upkeep

import "io/fs"

// The folder for temporary files of Windows belongs to one user.
func ownedByMe(fs.FileInfo) bool { return true }
