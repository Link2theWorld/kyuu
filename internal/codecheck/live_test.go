package codecheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLive downloads the tools and looks through a small project. KYUU_LIVE_CACHE keeps the downloads.
func TestLive(t *testing.T) {
	if os.Getenv("KYUU_LIVE") != "1" {
		t.Skip("KYUU_LIVE=1 starts real containers")
	}
	dir := os.Getenv("KYUU_LIVE_CACHE")
	if dir == "" {
		dir = t.TempDir()
	}
	r := New(dir)
	start := time.Now()
	if err := r.Prepare(t.Context(), func(s string) { t.Log(time.Since(start).Round(time.Second), s) }); err != nil {
		t.Fatal(err)
	}
	t.Logf("prepared in %s", time.Since(start))
	if !r.Ready(t.Context()) {
		t.Fatal("not ready after Prepare")
	}

	key := "ghp_" + "x7Kq2LmZ9rTb4VnW8sYc3HdJ6fGpA1eRuQ5o"
	folder := filepath.Join(t.TempDir(), "a, b")
	for name, text := range map[string]string{
		"settings.py":      "GITHUB = \"" + key + "\"\n",
		"requirements.txt": "Django==3.2.0\n",
		"index.php":        "<?php\n$id = $_GET['id'];\nmysqli_query($c, \"SELECT * FROM t WHERE id = $id\");\n",
		"app.js":           "function f(db, id) {\n  db.query(`SELECT * FROM t WHERE id = ${id}`);\n}\n",
		"main.go":          "package a\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{InsecureSkipVerify: true}\n",

		"fine.go": "package a\n\nimport \"crypto/tls\"\n\nvar d = &tls.Config{InsecureSkipVerify: true, VerifyConnection: check}\n",
		"fine.py": "from ruamel.yaml import YAML\nyaml = YAML()\nsettings = yaml.load(open('a.yml'))\n",
		"fine.js": "app.post('/posts/:id', (req, res) => {\n  res.redirect('/posts/' + req.params.id);\n});\n",
	} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start = time.Now()
	rep, err := r.Run(t.Context(), folder)
	t.Logf("%s ran=%v failed=%v more=%d list of %s", time.Since(start), rep.Ran, rep.Failed, rep.More, rep.KnownUntil)
	if err != nil || len(rep.Failed) > 0 {
		t.Fatal(err, rep.Failed)
	}
	all := ""
	for _, f := range rep.Findings {
		all += fmt.Sprintf("%+v\n", f)
	}
	if strings.Contains(all, key) {
		t.Error("the key is in the result")
	}
	for _, want := range []string{"github-pat", "File:settings.py Line:1", "php-sql", "File:index.php Line:3", "js-sql", "go-tls-off", "Package:Django"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}

	if strings.Contains(all, "File:fine.") {
		t.Errorf("a file without a mistake is reported:\n%s", all)
	}

	// A container that takes too long is gone afterwards.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	name, image := containerName("test"), tools[index(Semgrep)].image
	if _, err := container(ctx, name, append(limits(name, 1), "--network", "none", "--entrypoint", "sleep", image, "60")); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no timeout: %v", err)
	}
	if out, err := docker(t.Context(), "ps", "--all", "--quiet", "--filter", "name="+name); err != nil || len(out) > 0 {
		t.Errorf("the container is left: %s, %v", out, err)
	}
}
