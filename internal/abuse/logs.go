package abuse

import (
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/anomaly"
)

// maxUnpacked is for how much space one compressed log may need while it is read.
const maxUnpacked = 1 << 30

// reRotated matches what log rotation puts behind the name of a log, and reRolled what Caddy puts in front of its extension.
var (
	reRotated = regexp.MustCompile(`^(?:\.\d{1,4}|[-.]\d{4}-?\d{2}-?\d{2}(?:-\d{1,10})?)(?:\.gz)?$`)
	reRolled  = regexp.MustCompile(`^-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}$`)
)

// parts returns the files of a log that have lines from after since, the newest first: the log itself and what log rotation
// put aside. hasOlder reports whether log rotation kept a file from before since.
func parts(path string, since time.Time) ([]string, bool) {
	dir, base := filepath.Split(path)
	entries, err := os.ReadDir(cmp.Or(dir, "."))
	if err != nil {
		return []string{path}, false
	}
	type part struct {
		path string
		last time.Time
	}
	var older []part
	hasOlder := false
	ext := filepath.Ext(base)
	for _, e := range entries {
		name := e.Name()
		after, rotated := strings.CutPrefix(name, base)
		if !rotated || !reRotated.MatchString(after) {
			middle, rolled := strings.CutPrefix(name, strings.TrimSuffix(base, ext))
			if !rolled || !reRolled.MatchString(strings.TrimSuffix(strings.TrimSuffix(middle, ".gz"), ext)) {
				continue
			}
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			if info.ModTime().After(since) {
				older = append(older, part{filepath.Join(dir, name), info.ModTime()})
			} else {
				hasOlder = true
			}
		}
	}
	slices.SortFunc(older, func(a, b part) int { return b.last.Compare(a.last) })
	out := []string{path}
	for _, p := range older {
		out = append(out, p.path)
	}
	return out, hasOlder
}

// eachDay calls fn with the logs of about a day, the oldest first. What it could not read comes back in the first result,
// and hasOlder reports whether rotation kept any file older than Since.
func (o Options) eachDay(ctx context.Context, fn func(access, ssh []string) error) (anomaly.LogErrors, bool, error) {
	hasOlder := false
	split := func(paths []string) (days [][]string) {
		for _, path := range paths {
			list, older := parts(path, o.Since)
			hasOlder = hasOlder || older
			for i, p := range list {
				if i == len(days) {
					days = append(days, nil)
				}
				days[i] = append(days[i], p)
			}
		}
		return days
	}
	access, ssh := split(o.AccessLogs), split(o.SSHLogs)
	var unread anomaly.LogErrors
	for i := max(len(access), len(ssh)) - 1; i >= 0; i-- {
		failed, err := readDay(ctx, day(access, i), day(ssh, i), fn)
		unread = append(unread, failed...)
		if err != nil {
			return unread, hasOlder, err
		}
	}
	return unread, hasOlder, nil
}

func day(days [][]string, i int) []string {
	if i < len(days) {
		return days[i]
	}
	return nil
}

func readDay(ctx context.Context, access, ssh []string, fn func(access, ssh []string) error) (unread anomaly.LogErrors, err error) {
	folder := ""
	defer func() {
		if folder != "" {
			_ = os.RemoveAll(folder)
		}
	}()
	names := make(map[string]string)
	open := func(paths []string) (out []string, err error) {
		for _, p := range paths {
			if strings.HasSuffix(p, ".gz") {
				if folder == "" {
					if folder, err = os.MkdirTemp("", "kyuu-abuse-"); err != nil {
						return nil, err
					}
				}
				plain, err := unpack(ctx, p, folder)
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if err != nil {
					unread = append(unread, anomaly.LogError{Path: p, Err: err})
					continue
				}
				names[plain], p = p, plain
			}
			out = append(out, p)
		}
		return out, nil
	}
	if access, err = open(access); err != nil {
		return unread, err
	}
	if ssh, err = open(ssh); err != nil || len(access)+len(ssh) == 0 {
		return unread, err
	}
	err = fn(access, ssh)
	var failed anomaly.LogErrors
	if !errors.As(err, &failed) {
		return unread, err
	}
	for _, e := range failed {
		unread = append(unread, anomaly.LogError{Path: cmp.Or(names[e.Path], e.Path), Err: e.Err})
	}
	return unread, nil
}

// unpack writes a compressed log into folder and returns its path there.
func unpack(ctx context.Context, path, folder string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	out, err := os.CreateTemp(folder, "log-")
	if err != nil {
		return "", err
	}
	n, err := io.Copy(out, io.LimitReader(readerOf{ctx, z}, maxUnpacked+1))
	if n > maxUnpacked {
		err = fmt.Errorf("%w: more than %d MB unpacked", anomaly.ErrLogTooLong, maxUnpacked>>20)
	}
	return out.Name(), errors.Join(err, out.Close())
}

// readerOf stops when its context ends.
type readerOf struct {
	ctx context.Context
	io.Reader
}

func (r readerOf) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
