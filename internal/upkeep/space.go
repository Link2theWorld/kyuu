package upkeep

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// SizeOf adds up the files at paths, without following links. What cannot be read counts as nothing.
func SizeOf(ctx context.Context, paths ...string) (n int64) {
	for _, path := range paths {
		_ = filepath.WalkDir(path, func(_ string, e fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil || !e.Type().IsRegular() {
				return nil
			}
			if info, err := e.Info(); err == nil {
				n += info.Size()
			}
			return nil
		})
	}
	return n
}

// Forgotten lists the folders in dir that one of the prefixes begins, that belong to this user, and in which nothing has
// changed since before. A link is none.
func Forgotten(dir string, before time.Time, prefixes ...string) (out []string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() || !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(e.Name(), p) }) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if info, err := os.Lstat(path); err != nil || !info.IsDir() || !ownedByMe(info) || !untouched(path, before) {
			continue
		}
		out = append(out, path)
	}
	return out
}

func untouched(dir string, before time.Time) bool {
	return filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if !info.ModTime().Before(before) {
			return fs.ErrExist
		}
		return nil
	}) == nil
}
