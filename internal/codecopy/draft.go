package codecopy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

const maxChanged = 60 // files in one draft

var (
	// ErrNoLongerSame says that a file is not the one that the draft began with.
	ErrNoLongerSame = errors.New("the files changed meanwhile")

	// Files of a website that a draft may write. What runs on the computer of the person or on a build server is not
	// among them, nor what decides which programs are installed.
	pageFile = regexp.MustCompile(`(?i)\.(html?|xhtml|php|phtml|twig|blade\.php|erb|haml|slim|ejs|hbs|handlebars|mustache|njk|liquid|pug|jade|astro|vue|svelte|jsx?|tsx?|mjs|cjs|mdx?|markdown|rst|txt|xml|json|webmanifest|svg|css|scss|sass|less|styl|ya?ml|toml|py|rb|go|java|kt|cs|cshtml|razor|jsp|ex|exs|heex)$`)
	runsFile = regexp.MustCompile(`(?i)(^|/)(\.[^/]+|package(-lock)?\.json|npm-shrinkwrap\.json|composer\.json|deno\.jsonc?|(gulp|grunt|rake|make|docker|jenkins|vagrant|proc|gem|pod)file[^/]*|(docker-)?compose[^/]*\.ya?ml|[^/]*\.lock|[^/]*lock\.(json|ya?ml)|pyproject\.toml|setup\.py|conftest\.py|cargo\.toml|[^/]*\.gemspec|cloudbuild\.ya?ml|azure-pipelines[^/]*|bitbucket-pipelines\.ya?ml)$|(^|/)(\.[^/]+|node_modules|scripts?|bin|tests?|__tests__|migrations)/`)
)

// Draft is a copy that an AI may also change. The folder of the person stays as it is until Apply.
type Draft struct {
	*Copy
	Root string // the folder of the person
	from map[string]original
}

type original struct {
	raw    []byte // what the copy began with
	sum    [32]byte
	crlf   bool
	masked bool
}

// Line is one line of a change. Kind is "+", "-" or " ". Lines that are left out are one line of kind "…".
type Line struct {
	Kind string `json:"kind"`
	Text string `json:"text,omitempty"`
}

// Change is one file of a draft that differs from the folder of the person.
type Change struct {
	File    string `json:"file"`
	New     bool   `json:"new,omitempty"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Lines   []Line `json:"lines"`
	Cut     bool   `json:"cut,omitempty"` // Lines is not all of it
}

// NewDraft copies the source code in folder.
func NewDraft(ctx context.Context, folder string) (*Draft, error) {
	c, err := Make(ctx, folder)
	if err != nil {
		return nil, err
	}
	d := &Draft{Copy: c, from: make(map[string]original)}
	if d.Root, err = Check(folder); err == nil {
		err = d.remember()
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return d, nil
}

func (d *Draft) remember() error {
	root, err := os.OpenRoot(d.Root)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	return files(in, ".", func(name string, _ fs.DirEntry) error {
		copied, err := in.ReadFile(name)
		if err != nil {
			return err
		}
		raw, err := root.ReadFile(name)
		if err != nil {
			return ErrNoLongerSame
		}
		crlf := bytes.Contains(raw, []byte("\r\n"))
		d.from[name] = original{raw: copied, sum: sha256.Sum256(raw), crlf: crlf,
			masked: !bytes.Equal(copied, bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))}
		return nil
	})
}

// Tools lets an agent read the copy and change it.
func (d *Draft) Tools() []toolbridge.Tool {
	text := map[string]any{"type": "string"}
	schema := func(names ...string) map[string]any {
		props := make(map[string]any)
		for _, n := range names {
			props[n] = text
		}
		return map[string]any{"type": "object", "properties": props, "required": names}
	}
	return append(d.Copy.Tools(), toolbridge.Tool{
		Name: "replace_code", Act: core.ActLook,
		Description: "Replaces a piece of a file. old has to be in the file exactly once, with its line breaks and spaces, and without the line numbers of read_code.",
		Schema:      schema("file", "old", "new"),
		Run: d.with(func(in *os.Root, args map[string]any) (string, error) {
			return d.replace(in, word(args, "file"), word(args, "old"), word(args, "new"))
		}),
	}, toolbridge.Tool{
		Name: "new_file", Act: core.ActLook,
		Description: "Makes a new file. It refuses one that exists, for which there is replace_code.",
		Schema:      schema("file", "content"),
		Run: d.with(func(in *os.Root, args map[string]any) (string, error) {
			return d.create(in, word(args, "file"), word(args, "content"))
		}),
	})
}

// may returns the name of a file that the draft may write.
func (d *Draft) may(name string) (string, error) {
	name = strings.TrimPrefix(inside(name), "/")
	switch {
	case name == "." || !pageFile.MatchString(name):
		return "", errors.New("this kind of file cannot be changed here")
	case runsFile.MatchString(name) || secretName.MatchString(path.Base(name)):
		return "", errors.New("this file cannot be changed here: it runs programs, chooses them or holds secrets")
	case d.from[name].masked:
		return "", errors.New("this file cannot be changed here: a secret was left out of it")
	}
	return name, nil
}

func (d *Draft) replace(in *os.Root, name, old, to string) (string, error) {
	name, err := d.may(name)
	if err != nil {
		return "", err
	}
	raw, err := in.ReadFile(name)
	if err != nil {
		return "", errors.New("no such file in the code")
	}
	switch n := bytes.Count(raw, []byte(old)); {
	case old == "" || n == 0:
		return "", errors.New("old is not in the file")
	case n > 1:
		return "", fmt.Errorf("old is in the file %d times. Take more of the lines around it", n)
	}
	return d.write(in, name, strings.Replace(string(raw), old, to, 1))
}

func (d *Draft) create(in *os.Root, name, content string) (string, error) {
	name, err := d.may(name)
	if err != nil {
		return "", err
	}
	if _, err := in.Lstat(name); err == nil {
		return "", errors.New("the file exists already")
	}
	// A file that was left out of the copy is there as well.
	if root, err := os.OpenRoot(d.Root); err == nil {
		_, err = root.Lstat(name)
		_ = root.Close()
		if err == nil {
			return "", errors.New("the file exists already, and this tool cannot read it")
		}
	}
	if dir := path.Dir(name); dir != "." {
		if err := in.MkdirAll(dir, 0o700); err != nil {
			return "", errors.New("the folder cannot be made")
		}
	}
	return d.write(in, name, content)
}

func (d *Draft) write(in *os.Root, name, content string) (string, error) {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if len(content) > maxFile || !utf8.ValidString(content) || strings.ContainsRune(content, 0) {
		return "", errors.New("the content is too long or no text")
	}
	if bytes.Contains([]byte(content), privateKey) || strings.Contains(content, masked) {
		return "", errors.New("the content holds a secret")
	}
	if changed, err := d.changed(in); err != nil {
		return "", errors.New("the code is no longer there")
	} else if len(changed) >= maxChanged && !slices.Contains(changed, name) {
		return "", fmt.Errorf("%d files are changed already, and no more can be", maxChanged)
	}
	if err := in.WriteFile(name, []byte(content), 0o600); err != nil {
		return "", errors.New("the file cannot be written")
	}
	return "Done.", nil
}

// changed returns the names of the files that differ from the beginning.
func (d *Draft) changed(in *os.Root) ([]string, error) {
	var out []string
	err := files(in, ".", func(name string, _ fs.DirEntry) error {
		raw, err := in.ReadFile(name)
		if was, ok := d.from[name]; err == nil && (!ok || !bytes.Equal(raw, was.raw)) {
			out = append(out, name)
		}
		return err
	})
	return out, err
}

// Mentions reports whether one of the words is somewhere in the code. The case does not count.
func (d *Draft) Mentions(words ...string) bool {
	for _, was := range d.from {
		text := bytes.ToLower(was.raw)
		if slices.ContainsFunc(words, func(w string) bool { return w != "" && bytes.Contains(text, bytes.ToLower([]byte(w))) }) {
			return true
		}
	}
	return false
}

// Changes returns what the draft would change in the folder of the person.
func (d *Draft) Changes() ([]Change, error) {
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.Close() }()
	names, err := d.changed(in)
	if err != nil {
		return nil, err
	}
	out := make([]Change, 0, len(names))
	for _, name := range names {
		raw, err := in.ReadFile(name)
		if err != nil {
			return nil, err
		}
		was, ok := d.from[name]
		c := Change{File: name, New: !ok}
		c.Lines, c.Added, c.Removed, c.Cut = compare(string(was.raw), string(raw))
		out = append(out, c)
	}
	return out, nil
}

// Applied is one file that Apply wrote, for Undo.
type Applied struct {
	File string   `json:"file"`
	New  bool     `json:"new,omitempty"`
	Sum  [32]byte `json:"sum"` // of what was written
}

// Apply writes the files of the draft that want accepts into the folder of the person. keep gets every file as it was.
// Nothing is written when one of them changed since the draft began.
func (d *Draft) Apply(keep string, want func(file string) bool) ([]Applied, error) {
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = in.Close() }()
	root, err := os.OpenRoot(d.Root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	names, err := d.changed(in)
	if err != nil {
		return nil, err
	}
	type file struct {
		Applied
		raw  []byte
		mode fs.FileMode
	}
	all := make([]file, 0, len(names))
	for _, name := range names {
		if !want(name) {
			continue
		}
		// The names come from the copy, which only the tools above write. This is the last look before the real folder.
		if _, err := d.may(name); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		f := file{Applied: Applied{File: name}, mode: 0o644}
		if f.raw, err = in.ReadFile(name); err != nil {
			return nil, err
		}
		info, err := root.Lstat(name)
		was, known := d.from[name]
		switch {
		case !known && errors.Is(err, fs.ErrNotExist):
			f.New = true
		case !known || err != nil || !info.Mode().IsRegular():
			return nil, ErrNoLongerSame
		default:
			raw, err := root.ReadFile(name)
			if err != nil || sha256.Sum256(raw) != was.sum {
				return nil, ErrNoLongerSame
			}
			if f.mode = info.Mode().Perm(); was.crlf {
				f.raw = bytes.ReplaceAll(f.raw, []byte("\n"), []byte("\r\n"))
			}
			to := filepath.Join(keep, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				return nil, err
			}
			if err := os.WriteFile(to, raw, 0o600); err != nil {
				return nil, err
			}
		}
		f.Sum = sha256.Sum256(f.raw)
		all = append(all, f)
	}
	done := make([]Applied, 0, len(all))
	for _, f := range all {
		if err := put(root, f.File, f.raw, f.mode); err != nil {
			_, back := Undo(d.Root, keep, done)
			return nil, errors.Join(err, back)
		}
		done = append(done, f.Applied)
	}
	return done, nil
}

// Undo puts back what Apply changed. A file that changed since then stays as it is, and its name is returned.
func Undo(folder, keep string, done []Applied) (left []string, err error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	kept, err := os.OpenRoot(keep)
	if err != nil {
		return nil, err
	}
	defer func() { _ = kept.Close() }()
	for _, f := range done {
		info, statErr := root.Lstat(f.File)
		raw, readErr := root.ReadFile(f.File)
		if statErr != nil || readErr != nil || !info.Mode().IsRegular() || sha256.Sum256(raw) != f.Sum {
			left = append(left, f.File)
			continue
		}
		if f.New {
			err = errors.Join(err, root.Remove(f.File))
			continue
		}
		old, readErr := kept.ReadFile(f.File)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		err = errors.Join(err, put(root, f.File, old, info.Mode().Perm()))
	}
	return left, err
}

// put writes a file whole or not at all.
func put(root *os.Root, name string, raw []byte, mode fs.FileMode) error {
	if dir := path.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	part := name + ".kyuu-part"
	if err := root.WriteFile(part, raw, mode); err != nil {
		_ = root.Remove(part)
		return err
	}
	if err := errors.Join(root.Chmod(part, mode), root.Rename(part, name)); err != nil {
		_ = root.Remove(part)
		return err
	}
	return nil
}
