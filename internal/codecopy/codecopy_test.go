package codecopy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

func TestNoSecretIsCopied(t *testing.T) {
	const secret = "Tr0ub4dor-horse-battery-9f3"
	src := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	write := func(name, text string) {
		t.Helper()
		file := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".env", ".env.local", "prod.env", "deploy/id_ed25519", "tls.key", "credentials.json", ".git/config", "node_modules/a/index.js", "terraform.tfstate", "wp-config.php"} {
		write(name, secret)
	}
	write("key.txt", "-----BEGIN OPENSSH PRIVATE KEY-----\n"+secret)
	write("app/settings.py", "import os\nDB_PASSWORD = \""+secret+"\"\nDEBUG = True\n")
	write("app/old.js", "// const apiToken = \""+secret+"\";\napp.listen(3000);\n")
	write("app/more.go", "req.Header.Set(\"Authorization\", \"Bearer-"+secret+"\")\n")
	write("app/client.ts", "process.env.API_KEY || '"+secret+"'\nconst k = { apiKey: '"+secret+"' }\n")
	write("config/db.yml", "url: postgres://app:"+secret+"@db.internal/app\n")
	if err := os.WriteFile(outside, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}

	c, err := Make(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	_ = filepath.WalkDir(c.Dir, func(p string, e fs.DirEntry, _ error) error {
		if e.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(c.Dir, p)
		names = append(names, rel)
		if raw, _ := os.ReadFile(p); strings.Contains(string(raw), secret) {
			t.Errorf("%s holds the secret:\n%s", rel, raw)
		}
		return nil
	})
	if got := strings.Join(names, " "); got != "app/client.ts app/more.go app/old.js app/settings.py config/db.yml" || c.Masked != 6 {
		t.Errorf("copied %q, %d lines masked", got, c.Masked)
	}
	if raw, _ := os.ReadFile(filepath.Join(c.Dir, "app/settings.py")); !strings.Contains(string(raw), "DEBUG = True") {
		t.Errorf("the code around a secret is gone: %s", raw)
	}
	for _, tool := range c.Tools() {
		for _, args := range []map[string]any{
			{"dir": "app", "file": "app/settings.py", "pattern": "DEBUG", "from": float64(2)},
			{"dir": "../../..", "file": "../" + filepath.Base(outside), "pattern": "horse"},
			{"dir": "/etc", "file": outside, "pattern": "(("},
		} {
			out, err := tool.Run(t.Context(), args)
			text, _ := out.(toolbridge.Text)
			if strings.Contains(string(text), secret) || strings.Contains(string(text), c.Dir) {
				t.Errorf("%s %v: %s", tool.Name, args, text)
			}
			if args["dir"] == "app" && (err != nil || !strings.Contains(string(text), "settings.py") && !strings.Contains(string(text), "DEBUG = True")) {
				t.Errorf("%s: %q, %v", tool.Name, text, err)
			}
			if args["dir"] == "/etc" && err == nil && text != "" && tool.Name != "search_code" {
				t.Errorf("%s left the copy: %s", tool.Name, text)
			}
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the copy is still there")
	}
}

func TestNotEveryFolderIsAProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, dir := range []string{"/", home, filepath.Dir(home), filepath.Join(home, ".ssh"), filepath.Join(home, "Documents"), "relative"} {
		if filepath.IsAbs(dir) {
			_ = os.MkdirAll(dir, 0o755)
		}
		if _, err := Make(t.Context(), dir); !errors.Is(err, ErrNotProject) {
			t.Errorf("%s: %v", dir, err)
		}
	}
}
