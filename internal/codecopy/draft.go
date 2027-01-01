package codecopy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	// Files of a website that a draft may write: its pages, its code and its texts.
	pageFile = regexp.MustCompile(`(?i)\.(html?|xhtml|php|phtml|twig|blade\.php|erb|haml|slim|ejs|hbs|handlebars|mustache|njk|liquid|pug|jade|astro|vue|svelte|jsx?|tsx?|mjs|cjs|mdx?|markdown|rst|webmanifest|svg|css|scss|sass|less|styl|py|rb|go|java|kt|cs|cshtml|razor|jsp|ex|heex)$`)
	// Of the kinds that most settings have, only what is for search engines or holds texts, and the settings of the
	// usual site generators, where the name of the site stands.
	textFile = regexp.MustCompile(`(?i)(^|/)((robots|llms(-full)?|humans|security|ads)\.txt|(sitemap[^/]*|rss|atom|feed|browserconfig)\.xml|manifest\.json|(hugo|config|site)\.(toml|ya?ml|json)|_config\.ya?ml|mkdocs\.ya?ml|(locales?|i18n|l10n|langs?|languages?|translations?|messages|contents?|_?data|posts|articles)/.*\.(json|ya?ml|toml))$`)
	// What decides which programs are installed or run on the computer of the person or on a build server, and what tells
	// an AI there what to do.
	runsFile = regexp.MustCompile(`(?i)(^|/)(\.[^/]+|package(-lock)?\.json|npm-shrinkwrap\.json|composer\.json|deno\.jsonc?|(gulp|grunt|rake|make|docker|jenkins|vagrant|proc|gem|pod|guard|brew|fast)file[^/]*|(docker-)?compose[^/]*\.ya?ml|[^/]*\.lock|[^/]*lock\.(json|ya?ml)|(setup|conftest|tasks|fabfile|noxfile|dodo|sitecustomize|usercustomize)\.py|[^/]*_test\.go|(claude|agents?|gemini|qwen|skill|copilot-instructions|conventions)(\.local)?\.md)$|(^|/)(\.[^/]+|node_modules|scripts?|bin|tools|hooks|tests?|__tests__|migrations)/`)
	// Files that a draft may write and that run when the person builds the site.
	buildFile = regexp.MustCompile(`(?i)(^|/)([^/]*\.config\.[cm]?[jt]s|gatsby-[^/]*|(manage|wsgi|asgi)\.py|(build|server|webpack)[^/]*\.\w+|(hugo|config|site)\.(toml|ya?ml|json)|_config\.ya?ml|mkdocs\.ya?ml|[^/]+\.[cm]js)$`)
)

// Draft is a copy that an AI may also change. The folder of the person stays as it is until Apply.
type Draft struct {
	*Copy
	Root string // the folder of the person
	from map[string]original
	kept string // the folder of Keep, which Close deletes
}

type original struct {
	raw []byte   // what the copy began with
	sum [32]byte // of the file of the person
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
	Cut     bool   `json:"cut,omitempty"`    // Lines is not all of it
	Secret  bool   `json:"secret,omitempty"` // a line of the file was left out
	Builds  bool   `json:"builds,omitempty"` // it runs when the person builds the site
	Hidden  bool   `json:"hidden,omitempty"` // a new line has letters that cannot be seen
}

// NewDraft copies the source code in folder.
func NewDraft(ctx context.Context, folder string) (*Draft, error) {
	c, err := Make(ctx, folder, "wp-admin", "wp-includes") // an update of WordPress would undo a change there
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
		d.from[name] = original{raw: copied, sum: sha256.Sum256(raw)}
		return nil
	})
}

// Close deletes the copy.
func (d *Draft) Close() error { return os.RemoveAll(cmp.Or(d.kept, d.Dir)) }

// What Keep notes about a draft.
type keptDraft struct {
	Root  string    `json:"root"`
	Cut   bool      `json:"cut,omitempty"`
	Files []Applied `json:"files"` // Sum is that of the file of the person
}

// Keep moves the changed files of the draft into dir, from where OpenDraft reads them after a restart. The rest of the
// copy goes.
func (d *Draft) Keep(dir string) error {
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	names, err := d.changed(in)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	write := func(part, name string, raw []byte) error {
		to := filepath.Join(dir, part, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		return os.WriteFile(to, raw, 0o600)
	}
	note, from := keptDraft{Root: d.Root, Cut: d.Cut}, make(map[string]original, len(names))
	for _, name := range names {
		raw, err := in.ReadFile(name)
		if err != nil {
			return err
		}
		if err := write("now", name, raw); err != nil {
			return err
		}
		was, known := d.from[name]
		if known {
			from[name] = was
			if err := write("was", name, was.raw); err != nil {
				return err
			}
		}
		note.Files = append(note.Files, Applied{File: name, New: !known, Sum: was.sum})
	}
	raw, err := json.Marshal(note)
	if err != nil {
		return err
	}
	if err := write("", "draft.json", raw); err != nil {
		return err
	}
	old := d.Dir
	d.Copy, d.from, d.kept = &Copy{Dir: filepath.Join(dir, "now"), Files: d.Files, Cut: d.Cut}, from, dir
	return os.RemoveAll(old)
}

// OpenDraft returns the draft that Keep left in dir.
func OpenDraft(dir string) (*Draft, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "draft.json"))
	if err != nil {
		return nil, err
	}
	var note keptDraft
	if err := json.Unmarshal(raw, &note); err != nil {
		return nil, err
	}
	was, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = was.Close() }()
	d := &Draft{Copy: &Copy{Dir: filepath.Join(dir, "now"), Cut: note.Cut}, Root: note.Root, kept: dir, from: make(map[string]original)}
	for _, f := range note.Files {
		if f.New {
			continue
		}
		raw, err := was.ReadFile(path.Join("was", f.File))
		if err != nil {
			return nil, err
		}
		d.from[f.File] = original{raw: raw, sum: f.Sum}
	}
	return d, nil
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
	case name == "." || !pageFile.MatchString(name) && !textFile.MatchString(name):
		return "", errors.New("this kind of file cannot be changed here")
	case runsFile.MatchString(name) || secretName.MatchString(path.Base(name)):
		return "", errors.New("this file cannot be changed here: it runs programs, chooses them or holds secrets")
	case !utf8.Valid(d.from[name].raw):
		return "", errors.New("this file cannot be changed here: its text is not in UTF-8")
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
		linked := ownFolders(root, name)
		_ = root.Close()
		if err == nil {
			return "", errors.New("the file exists already, and this tool cannot read it")
		}
		if linked != nil {
			return "", linked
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
	if bytes.Contains([]byte(content), privateKey) {
		return "", errors.New("the content holds a secret")
	}
	if !slices.Equal(leftOut(content), leftOut(string(d.from[name].raw))) {
		return "", errors.New("the lines where KYUU left out a secret have to stay, each as it is and in their order")
	}
	if addsHidden(string(d.from[name].raw), content) {
		return "", errors.New("the content has characters that cannot be seen. Write them as an escape of the language, or leave them out")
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
		c.Secret, c.Builds = len(leftOut(string(raw))) > 0, buildFile.MatchString(name)
		for i, l := range c.Lines {
			c.Hidden = c.Hidden || l.Kind == "+" && strings.ContainsFunc(l.Text, hidden)
			c.Lines[i].Text = seen(l.Text)
		}
		out = append(out, c)
	}
	return out, nil
}

// Seal stands for exactly these changes. What a person agreed to is what has the same one.
func (d *Draft) Seal() (string, error) {
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	names, err := d.changed(in)
	if err != nil {
		return "", err
	}
	all := sha256.New()
	for _, name := range names {
		raw, err := in.ReadFile(name)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(all, "%q %x %x\n", name, d.from[name].sum, sha256.Sum256(raw))
	}
	return hex.EncodeToString(all.Sum(nil)[:16]), nil
}

// leftOut returns the lines that stand for a secret. One that is only a part of its line is another.
func leftOut(text string) []string {
	out := maskedLine.FindAllString(text, -1)
	if len(out) == 0 {
		return nil
	}
	whole := map[string]bool{}
	for line := range strings.SplitSeq(text, "\n") {
		whole[line] = true
	}
	for i, x := range out {
		if !whole[x] {
			out[i] = "part of a line: " + x
		}
	}
	return out
}

// hidden reports a character that changes how a text looks without being seen itself. The joiners of emoji and of some
// languages are none.
func hidden(r rune) bool {
	switch {
	case r == '\t', r == '\n':
		return false
	case r < ' ', r >= 0x7f && r <= 0x9f, r == 0x115f, r == 0x1160, r == 0x180e, r == 0x200b, r == 0x200e, r == 0x200f, r == 0x3164, r == 0xfeff, r == 0xffa0,
		r >= 0x2028 && r <= 0x202e, r >= 0x2060 && r <= 0x206f, r >= 0xe0000 && r <= 0xe007f:
		return true
	}
	return false
}

func addsHidden(old, now string) bool {
	n := map[rune]int{}
	for _, r := range now {
		if hidden(r) {
			n[r]++
		}
	}
	if len(n) == 0 {
		return false
	}
	for _, r := range old {
		if n[r]--; n[r] <= 0 {
			delete(n, r)
		}
	}
	return len(n) > 0
}

// seen writes hidden characters as their number.
func seen(text string) string {
	if !strings.ContainsFunc(text, func(r rune) bool { return hidden(r) || r == 0x200c || r == 0x200d }) {
		return text
	}
	var out strings.Builder
	for _, r := range text {
		if hidden(r) || r == 0x200c || r == 0x200d {
			fmt.Fprintf(&out, "⟨U+%04X⟩", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// back returns now with the secrets and the line ends of the file of the person. copied is that file as the copy had it.
func back(file, copied, now string) (string, error) {
	was, a, b := strings.Split(file, "\n"), strings.Split(copied, "\n"), strings.Split(now, "\n")
	if len(was) != len(a) {
		return "", ErrNoLongerSame
	}
	usual := "\n"
	if strings.Count(file, "\r\n")*2 > strings.Count(file, "\n") {
		usual = "\r\n"
	}
	left := map[string]int{}
	for i, line := range a {
		if maskedLine.MatchString(line) {
			left[line] = i
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for _, l := range aligned(a, b) {
		at := -1
		switch l.Kind {
		case "-":
			i++
			continue
		case " ":
			at = i
			i++
		default:
			if n, ok := left[l.Text]; ok {
				at = n
			}
		}
		text, end := l.Text, usual
		if at >= 0 {
			text = was[at]
		}
		// A new line ends like the one before it.
		if of := max(at, i-1); of >= 0 && of < len(was)-1 {
			if end = "\n"; strings.HasSuffix(was[of], "\r") {
				end = "\r\n"
			}
			if at >= 0 {
				text = strings.TrimSuffix(text, "\r")
			}
		}
		out.WriteString(text)
		if j++; j < len(b) {
			out.WriteString(end)
		}
	}
	return out.String(), nil
}

// ownFolders refuses a name that leads through a link to another folder of the project.
func ownFolders(root *os.Root, name string) error {
	for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) || err == nil && !info.IsDir() {
			return fmt.Errorf("%s is not a folder of its own", dir)
		}
	}
	return nil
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
		if err := ownFolders(root, name); err != nil {
			return nil, errors.Join(ErrNoLongerSame, err)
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
			now, err := back(string(raw), string(was.raw), string(f.raw))
			if err != nil {
				return nil, err
			}
			f.raw, f.mode = []byte(now), info.Mode().Perm()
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
		if statErr != nil || readErr != nil || !info.Mode().IsRegular() || sha256.Sum256(raw) != f.Sum || ownFolders(root, f.File) != nil {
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
	_ = root.Remove(part) // of a run that was killed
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
