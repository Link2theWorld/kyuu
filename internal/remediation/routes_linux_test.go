package remediation_test

import (
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/website"
)

// Two panels have their settings in one file, with a comment in an old Chinese encoding and no end of the last line. The
// undo of one rule leaves the other, and changes nothing else.
func TestRulesOfTwoPanelsInOneFile(t *testing.T) {
	const settings = "server {\n    # \xd6\xd0\xce\xc4\n    location / {\n        proxy_pass http://127.0.0.1:9000;\n    }\n}\nserver {\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}"
	p := newPlace(t, map[string]string{"shop/sites": settings})
	plan := func(name string, line int) core.RemediationPlan {
		t.Helper()
		sum, err := p.sh("grep -a '' sites | cksum | cut -d' ' -f1")
		if err != nil {
			t.Fatal(sum, err)
		}
		return behindNginx(t, func(ev, site map[string]any, w *website.WebServer) {
			ev["service"] = "grafana" // no way into a shell, so nothing waits for a confirmation
			w.Exe, w.Conf = p.dir+"/bin/nginx", p.dir+"/nginx.conf"
			site["name"], site["url"], site["config_path"], site["line"], site["sum"] = name, "https://"+name+"/", p.dir+"/shop/sites", line, strings.TrimSpace(sum)
		})
	}
	sh := func(command string) (string, error) { // only root writes to /run
		return p.sh(strings.ReplaceAll(command, "/run/kyuu-", p.dir+"/kyuu-"))
	}
	do := func(command string) string {
		t.Helper()
		if out, err := sh(command); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return p.read("shop/sites")
	}
	first := plan("a.example.com", 3)
	one := do(first.Commands[0])
	again := do(first.Commands[0])
	second := plan("b.example.com", 9) // of another audit
	both := do(second.Commands[0])
	if strings.Count(one, "deny all;") != 1 || again != one || strings.Count(both, "deny all;") != 2 {
		t.Fatalf("one rule:\n%s\ntwo rules:\n%s", one, both)
	}
	left := do(first.Undo[0])
	if strings.Contains(left, "a.example.com") || !strings.Contains(left, "b.example.com") || do(first.Undo[0]) != left {
		t.Errorf("after the first undo:\n%s", left)
	}
	if got := do(second.Undo[0]); got != "-rw-r--r-- "+settings {
		t.Errorf("after both:\n%q", got)
	}

	// Somebody changed the file since the audit, or put a link to another file there.
	p.write("shop/sites", "# new\n"+settings)
	if out, err := sh(first.Commands[0]); err == nil || !strings.Contains(out, "has changed since the audit") {
		t.Errorf("%v: %s", err, out)
	}
	p.write("other/file", "mine "+first.Commands[0])
	before := p.read("other/file")
	if out, err := sh("mv sites ../sites; ln -s ../other/file sites; " + first.Undo[0]); err == nil || p.read("other/file") != before {
		t.Errorf("a link: %v: %s", err, out)
	}
}
