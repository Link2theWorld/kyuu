//go:build !unix

package app

import "os"

func inForeground(*os.File) bool { return true }
