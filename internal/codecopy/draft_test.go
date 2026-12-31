package codecopy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestADraftReachesTheFolderOnlyWhenApplied(t *testing.T) {
	src, keep := t.TempDir(), t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return "gone"
		}
		return string(raw)
	}
	write("index.html", "<title>Old</title>\r\n<p>Hi</p>\r\n")
	write("about.html", "<title>Old</title>\n")
	write("package.json", `{"scripts":{"build":"vite"}}`)
	write("secret.html", "<script>const apiKey = 'Tr0ub4dor-horse-battery-9f3'</script>\n")
	write(".env", "TOKEN=Tr0ub4dor-horse-battery-9f3\n")
	d, err := NewDraft(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	use := func(tool string, args map[string]any) error {
		for _, x := range d.Tools() {
			if x.Name == tool {
				_, err := x.Run(context.Background(), args)
				return err
			}
		}
		t.Fatalf("no tool %s", tool)
		return nil
	}

	// What runs on a computer, what holds secrets and what is outside the folder stay out of reach.
	for _, name := range []string{"package.json", ".env", ".github/workflows/a.yml", "vite.config.sh", "../outside.html", "/etc/hosts", "scripts/x.js", ".git/hooks/pre-commit", "Makefile", "secret.html"} {
		if err := use("new_file", map[string]any{"file": name, "content": "x"}); err == nil {
			if _, err := os.Stat(filepath.Join(filepath.Dir(src), "outside.html")); err == nil || name != "../outside.html" {
				t.Errorf("made %s", name)
			}
		}
		if err := use("replace_code", map[string]any{"file": name, "old": "a", "new": "b"}); err == nil {
			t.Errorf("changed %s", name)
		}
	}
	if err := errors.Join(
		use("replace_code", map[string]any{"file": "index.html", "old": "Old", "new": "New"}),
		use("replace_code", map[string]any{"file": "about.html", "old": "Old", "new": "About"}),
		use("new_file", map[string]any{"file": "robots.txt", "content": "User-agent: *\n"}),
	); err != nil {
		t.Fatal(err)
	}
	if read("index.html") != "<title>Old</title>\r\n<p>Hi</p>\r\n" || read("robots.txt") != "gone" {
		t.Error("the folder changed before Apply")
	}

	done, err := d.Apply(keep, func(file string) bool { return file != "about.html" && file != "outside.html" })
	if err != nil || len(done) != 2 {
		t.Fatalf("applied %+v, %v", done, err)
	}
	if read("index.html") != "<title>New</title>\r\n<p>Hi</p>\r\n" || read("robots.txt") != "User-agent: *\n" || read("about.html") != "<title>Old</title>\n" {
		t.Errorf("index %q, robots %q, about %q", read("index.html"), read("robots.txt"), read("about.html"))
	}

	// What the person changed since stays, and the rest goes back.
	write("robots.txt", "User-agent: *\nDisallow: /me\n")
	left, err := Undo(src, keep, done)
	if err != nil || len(left) != 1 || left[0] != "robots.txt" || read("index.html") != "<title>Old</title>\r\n<p>Hi</p>\r\n" {
		t.Errorf("left %v, %v, index %q", left, err, read("index.html"))
	}

	// Nothing is written over what the person changed after the draft began.
	write("about.html", "<title>Mine</title>\n")
	if _, err := d.Apply(keep, func(file string) bool { return file == "about.html" }); !errors.Is(err, ErrNoLongerSame) || read("about.html") != "<title>Mine</title>\n" {
		t.Errorf("err = %v, about %q", err, read("about.html"))
	}
}
