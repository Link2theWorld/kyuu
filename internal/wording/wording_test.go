package wording

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard/assets"
)

func TestMessagesAreCompleteInFourLanguages(t *testing.T) {
	names := func(s string) string {
		all := varPattern.FindAllString(strings.ReplaceAll(s, "{where}", "{host}"), -1)
		all = slices.DeleteFunc(all, func(v string) bool { return v == "{s}" })
		slices.Sort(all)
		return strings.Join(all, "")
	}
	check := func(key string, row [4]string) {
		for i, text := range row {
			if strings.TrimSpace(text) == "" || names(text) != names(row[English]) || strings.ContainsAny(text, "!！") {
				t.Errorf("%s in language %d: %q does not match %q", key, i, text, row[English])
			}
		}
	}
	for key, row := range messages() {
		check(key, row)
	}
	for key, row := range briefWords {
		check(key, row)
	}
}

// Every key that the code asks for exists.
func TestMessagesThatTheCodeAsksForExist(t *testing.T) {
	said := regexp.MustCompile(`\b(Say|field|command|Console|say)\("([^"]+)"[,)]`)
	for _, dir := range []string{".", "../notifiers", "../chatops", "../app"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, name := range files {
			src, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(name, "_test.go") || !strings.Contains(string(src), "wording") {
				continue
			}
			for _, m := range said.FindAllStringSubmatch(string(src), -1) {
				if _, ok := messages()[m[2]]; m[1] != "Console" && !ok || m[1] == "Console" && !strings.HasSuffix(m[2], ":") && Chinese.Console(m[2], nil) == "" {
					t.Errorf("%s: no text for %q", name, m[2])
				}
			}
		}
	}
}

// The tables that Go reads are those that the browser gets, and the titles come out alike.
func TestTitlesAreThoseOfTheConsole(t *testing.T) {
	tables, err := consoleTables()
	want := map[string][]string{"i18n.js": {"T"}, "alerts.js": {"FALLBACK", "DO", "RULES", "KINDS"}, "notes.js": {"NOTES"}, "blocking.js": {"T"}}
	for file, names := range want {
		for _, name := range names {
			if len(table(file, name)) == 0 {
				t.Fatalf("%s: %s was not read: %v", file, name, err)
			}
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}

	type shown struct {
		Rule  string            `json:"rule"`
		Vars  map[string]string `json:"vars"`
		Raw   string            `json:"raw"`
		Title [4]string         `json:"title"`
		Do    [4]string         `json:"do"`
	}
	var alerts []shown
	add := func(f core.Finding) {
		a := shown{Rule: f.RuleID, Vars: AlertVars(f), Raw: f.Title}
		for _, l := range Langs {
			a.Title[l], a.Do[l] = l.Alert(f)
		}
		alerts = append(alerts, a)
	}
	for rule := range table("alerts.js", "RULES") {
		add(core.Finding{RuleID: rule, Title: "raw"})
		add(core.Finding{RuleID: rule, Title: "raw", Asset: core.Asset{Name: "deploy", Location: "/srv/app/.env"}, Vuln: &core.VulnIntel{Package: "nginx", FixedVersion: "1.2.3"},
			Evidence: map[string]any{"client": "203.0.113.7", "count": 9, "service": "ssh", "port": 22, "file": "/srv/$&/{p}.sql"}})
	}
	for _, kind := range []string{"database", "store", "control", "guess", "used"} {
		add(core.Finding{RuleID: "nday.vuln_package", Evidence: map[string]any{"service_kind": kind, "auth_enabled": false, "port": 3389, "service_guess": kind == "guess"}})
	}

	dir := t.TempDir()
	write := func(name string, body []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scripts, _ := fs.Glob(assets.FS, "*.js")
	for _, name := range scripts {
		body, _ := assets.FS.ReadFile(name)
		if names := want[name]; names != nil {
			body = append(body, "\nexport const tables = { "+strings.Join(names, ", ")+" };\n"...)
		}
		write(name, body)
	}
	data, err := json.Marshal(map[string]any{"tables": tables, "alerts": alerts})
	if err != nil {
		t.Fatal(err)
	}
	write("data.json", data)
	write("package.json", []byte(`{"type":"module"}`))
	write("check.js", []byte(`
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { LANGS, makeT } from './i18n.js';
import { alertCopy } from './alerts.js';

const data = JSON.parse(readFileSync('data.json', 'utf8'));
for (const [file, names] of Object.entries({ 'i18n.js': 1, 'alerts.js': 4, 'notes.js': 1, 'blocking.js': 1 })) {
  const { tables } = await import('./' + file);
  assert.equal(Object.keys(tables).length, names);
  for (const [name, table] of Object.entries(tables)) assert.deepEqual(data.tables[file][name], table, file + ' ' + name);
}
for (const a of data.alerts) {
  LANGS.forEach((l, i) => {
    const { title, action } = alertCopy(a, i, makeT(l.id));
    assert.deepEqual([a.title[i], a.do[i]], [title, action], a.rule);
  });
}
`))
	cmd := exec.Command(node, "check.js")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
