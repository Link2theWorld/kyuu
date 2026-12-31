package codecopy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
	for _, name := range []string{"netlify.toml", "vercel.json", "requirements.txt", "pom.xml", "mix.exs", "CLAUDE.md", "docs/agents.md", "locales/package.json", "package.json", ".env", ".github/workflows/a.yml", "vite.config.sh", "../outside.html", "/etc/hosts", "scripts/x.js", ".git/hooks/pre-commit", "Makefile"} {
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

func TestADraftKeepsWhatItCannotSee(t *testing.T) {
	src, keep := t.TempDir(), t.TempDir()
	const before = "<title>Old</title>\r\n<p>One</p>\n<?php $db_pass = 'Horse-9f3-x'; ?>\r\n<p>Two</p>\n"
	if err := errors.Join(os.WriteFile(filepath.Join(src, "index.php"), []byte(before), 0o644), os.Mkdir(filepath.Join(src, ".github"), 0o755),
		os.Symlink(".github", filepath.Join(src, "blog"))); err != nil {
		t.Fatal(err)
	}
	d, err := NewDraft(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	in, err := os.OpenRoot(d.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	// A link is not a way into another folder, a secret stays where it is, and nothing is hidden from the person.
	if _, err := d.create(in, "blog/a.html", "x"); err == nil {
		t.Error("wrote through a link")
	}
	if _, err := d.replace(in, "index.php", "<?php "+masked(1)+" ?>", "x"); err == nil {
		t.Error("the copy holds the line of the secret")
	}
	for _, to := range []string{"", "<p>" + masked(1) + "</p>", masked(2)} {
		if _, err := d.replace(in, "index.php", masked(1), to); err == nil {
			t.Errorf("a secret became %q", to)
		}
	}
	for _, r := range []string{"\u202e", "\u200b", "\r", "\U000e0041"} {
		if _, err := d.replace(in, "index.php", "Old", "New"+r); err == nil {
			t.Errorf("wrote %q", r)
		}
	}
	if _, err := d.replace(in, "index.php", "Old", "New"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.create(in, "llms.txt", "# Shop\n"); err != nil {
		t.Fatal(err)
	}

	// The draft is the same after a restart.
	seal, err := d.Seal()
	if err == nil {
		err = d.Keep(filepath.Join(keep, "draft"))
	}
	if err != nil {
		t.Fatal(err)
	}
	if d, err = OpenDraft(filepath.Join(keep, "draft")); err != nil {
		t.Fatal(err)
	}
	if now, err := d.Seal(); err != nil || now != seal {
		t.Errorf("seal %s, was %s, %v", now, seal, err)
	}
	if all, err := d.Changes(); err != nil || len(all) != 2 || !all[0].Secret || all[0].Added != 1 || !all[1].New {
		t.Errorf("changes = %+v, %v", all, err)
	}
	if _, err := d.Apply(filepath.Join(keep, "old"), func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(src, "index.php")); string(raw) != strings.Replace(before, "Old", "New", 1) {
		t.Errorf("index.php = %q", raw)
	}
}
