package codecopy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

const (
	maxListed  = 300
	maxMatches = 80
	maxLines   = 400
	maxLine    = 240
	maxAnswer  = 20_000
)

// Tools let an agent read the copy. They work until Close.
func (c *Copy) Tools() []toolbridge.Tool {
	text := map[string]any{"type": "string"}
	number := map[string]any{"type": "integer"}
	schema := func(required []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required}
	}
	return []toolbridge.Tool{{
		Name: "list_code", Act: core.ActLook,
		Description: "Lists files of the source code that the person chose, with their sizes. dir is a folder in it, empty for all.",
		Schema:      schema([]string{}, map[string]any{"dir": text}),
		Run:         c.with(func(in *os.Root, args map[string]any) (string, error) { return list(in, word(args, "dir")) }),
	}, {
		Name: "search_code", Act: core.ActLook,
		Description: "Finds the lines of the source code that match a regular expression (RE2). dir narrows it to a folder or a file.",
		Schema:      schema([]string{"pattern"}, map[string]any{"pattern": text, "dir": text}),
		Run: c.with(func(in *os.Root, args map[string]any) (string, error) {
			return search(in, word(args, "pattern"), word(args, "dir"))
		}),
	}, {
		Name: "read_code", Act: core.ActLook,
		Description: fmt.Sprintf("Reads a file of the source code, at most %d lines, starting at line from.", maxLines),
		Schema:      schema([]string{"file"}, map[string]any{"file": text, "from": number}),
		Run: c.with(func(in *os.Root, args map[string]any) (string, error) {
			from, _ := args["from"].(float64)
			return read(in, word(args, "file"), int(from))
		}),
	}}
}

func word(args map[string]any, name string) string { s, _ := args[name].(string); return s }

// with opens the copy for one call. Nothing outside of it can be reached through an os.Root.
func (c *Copy) with(fn func(*os.Root, map[string]any) (string, error)) func(context.Context, map[string]any) (any, error) {
	return func(ctx context.Context, args map[string]any) (any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		in, err := os.OpenRoot(c.Dir)
		if err != nil {
			return nil, errors.New("the code is no longer there")
		}
		defer in.Close()
		out, err := fn(in, args)
		if len(out) > maxAnswer {
			out = strings.ToValidUTF8(out[:maxAnswer], "") + "\n(cut)"
		}
		return toolbridge.Text(out), err
	}
}

// inside returns name as a path in the copy.
func inside(name string) string {
	return path.Join(".", path.Clean("/"+strings.TrimSpace(name)))
}

func files(in *os.Root, dir string, fn func(name string, e fs.DirEntry) error) error {
	err := fs.WalkDir(in.FS(), strings.TrimPrefix(inside(dir), "/"), func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		return fn(name, e)
	})
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
		return errors.New("no such file or folder in the code")
	}
	return err
}

func list(in *os.Root, dir string) (string, error) {
	var out strings.Builder
	n := 0
	err := files(in, dir, func(name string, e fs.DirEntry) error {
		if n++; n <= maxListed {
			size := int64(0)
			if info, err := e.Info(); err == nil {
				size = info.Size()
			}
			fmt.Fprintf(&out, "%s %d\n", name, size)
		}
		return nil
	})
	if n > maxListed {
		fmt.Fprintf(&out, "and %d more. Name a folder.\n", n-maxListed)
	}
	return out.String(), err
}

func search(in *os.Root, pattern, dir string) (string, error) {
	if pattern == "" || len(pattern) > 500 {
		return "", errors.New("pattern has to be a short regular expression")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", errors.New("pattern is not a regular expression that RE2 knows")
	}
	var out strings.Builder
	n := 0
	err = files(in, dir, func(name string, _ fs.DirEntry) error {
		raw, err := in.ReadFile(name)
		if err != nil {
			return nil
		}
		lines := bufio.NewScanner(bytes.NewReader(raw))
		lines.Buffer(nil, maxFile+1)
		for i := 1; lines.Scan(); i++ {
			if re.Match(lines.Bytes()) {
				if n++; n > maxMatches {
					return fs.SkipAll
				}
				fmt.Fprintf(&out, "%s:%d: %s\n", name, i, short(lines.Text()))
			}
		}
		return nil
	})
	switch {
	case n > maxMatches:
		out.WriteString("There are more. Narrow it down.\n")
	case n == 0 && err == nil:
		return "No line matches.", nil
	}
	return out.String(), err
}

func read(in *os.Root, file string, from int) (string, error) {
	raw, err := in.ReadFile(strings.TrimPrefix(inside(file), "/"))
	if err != nil {
		return "", errors.New("no such file in the code")
	}
	lines := strings.Split(string(raw), "\n")
	from = max(1, from)
	if from > len(lines) {
		return "", fmt.Errorf("the file has %d lines", len(lines))
	}
	last := min(len(lines), from-1+maxLines)
	var out strings.Builder
	for i := from; i <= last; i++ {
		fmt.Fprintf(&out, "%d %s\n", i, short(lines[i-1]))
	}
	if last < len(lines) {
		fmt.Fprintf(&out, "The file has %d lines.\n", len(lines))
	}
	return out.String(), nil
}

// short cuts a line and takes out what would change a terminal or hide text.
func short(line string) string {
	line = strings.Map(func(r rune) rune {
		if r < ' ' && r != '\t' || r == 0x7f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r >= 0x200b && r <= 0x200f || r >= 0xe0000 {
			return -1
		}
		return r
	}, line)
	if r := []rune(line); len(r) > maxLine {
		return string(r[:maxLine]) + "…"
	}
	return line
}
