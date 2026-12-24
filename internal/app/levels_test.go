package app

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
)

const levelsPath = "internal/dashboard/assets/levels/levels.js"

type levelLine struct {
	no  int
	val []string // the groups of the pattern
}

// levelLines returns the lines of levels.js that match pattern.
func levelLines(t *testing.T, atLeast int, pattern string) []levelLine {
	t.Helper()
	var out []levelLine
	re := regexp.MustCompile(pattern)
	for i, line := range strings.Split(dashboard.EmbeddedScripts()["levels/levels.js"], "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			out = append(out, levelLine{i + 1, m[1:]})
		}
	}
	if len(out) < atLeast {
		t.Fatalf("%s: %d lines look like %s, want %d. Write them the way this test reads them", levelsPath, len(out), pattern, atLeast)
	}
	return out
}

// The levels take place on the servers of kyuu demo. This test makes the changes of levels 1 to 3 on copies of
// them, audits after every level, and names each line of levels.js that says something else than the audit.
func TestLevelsMatchTheProduct(t *testing.T) {
	company := levelLines(t, 6, `^  \{ score: (\d+), problems: (\d+), decoys: (\d+), news: `)
	levels := levelLines(t, 5, `^    n: \d, icon: '\w+',(?: stat: '(\w+)',)?(?: fixes: \[(.*)\],)?$`)
	problems := levelLines(t, 1, `^  \{ id: '([0-9a-f]{8})', host: '([\w-]+)', icon: '\w+', ((?:\w+: true, )*)`)
	doors := levelLines(t, 1, `^  \{ id: '\w+', port: (\d+), `)
	keys := levelLines(t, 1, `^    id: '([\w-]+)', host: '([\w-]+)', ((?:\w+: true, )*)who: `)

	servers := t.TempDir()
	if err := os.CopyFS(servers, os.DirFS(filepath.Join("..", "..", "demo", "fixtures"))); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KYUU_DEMO_FIXTURES_DIR", servers)

	var before []string
	for level, change := range []func(){
		func() {},
		func() { // level 1 upgrades Jenkins
			editServer(t, servers, "host-02", func(d map[string]any) {
				for _, part := range []string{"packages", "listening_sockets"} {
					for _, x := range entries(d, part) {
						if x["name"] == "jenkins" || x["service"] == "jenkins" {
							x["version"] = "2.442"
						}
					}
				}
			})
		},
		func() { // level 2 closes every door but the website
			editServer(t, servers, "host-02", func(d map[string]any) {
				for _, x := range entries(d, "listening_sockets") {
					if x["external_verified"] == true && x["service"] != "nginx" {
						x["bind_address"], x["firewall_allowed"], x["external_verified"] = "127.0.0.1", false, false
					}
				}
			})
			editJSON(t, filepath.Join(servers, "host-02", "external_view.json"), func(d map[string]any) {
				d["open_tcp_ports"] = []int{80}
			})
		},
		func() { // level 3 takes away the keys that nobody keeps
			for _, k := range keys {
				login := k.val[0]
				if strings.Contains(k.val[2], "keep: true") {
					continue
				}
				editServer(t, servers, k.val[1], func(d map[string]any) {
					for part, name := range map[string]string{"users": "username", "authorized_keys": "username", "sudoers": "principal"} {
						d[part] = slices.DeleteFunc(entries(d, part), func(x map[string]any) bool { return x[name] == login })
					}
				})
			}
		},
	} {
		change()
		res, err := RunDemo(context.Background(), GlobalOptions{NoLLM: true, Stdout: io.Discard, Stderr: io.Discard}, DemoOptions{})
		if err != nil {
			t.Fatal(err)
		}
		found := make([]string, 0, len(res.Report.Findings))
		for _, f := range res.Report.Findings {
			found = append(found, f.ShortID())
		}

		rows := company[level : level+1]
		if level == 3 { // levels 4 and 5 fix nothing
			rows = company[level:]
		}
		for _, row := range rows {
			score, n := strconv.Itoa(res.Report.ZeroTrust.Score), strconv.Itoa(len(found))
			if row.val[0] != score || row.val[1] != n {
				t.Errorf("%s:%d: the audit after level %d says score: %s, problems: %s", levelsPath, row.no, level, score, n)
			}
		}
		if level == 0 {
			compareLevelProblems(t, problems, res.Report.Findings)
			if n := strconv.Itoa(len(res.Report.TrapCandidates)); company[4].val[2] != n {
				t.Errorf("%s:%d: kyuu demo recommends decoys: %s", levelsPath, company[4].no, n)
			}
		} else {
			row := levels[level-1]
			gone := slices.DeleteFunc(before, func(id string) bool { return slices.Contains(found, id) })
			want := strings.FieldsFunc(row.val[1], func(r rune) bool { return strings.ContainsRune("', ", r) })
			slices.Sort(gone)
			slices.Sort(want)
			if !slices.Equal(gone, want) {
				t.Errorf("%s:%d: level %d ends these problems: fixes: ['%s']", levelsPath, row.no, level, strings.Join(gone, "', '"))
			}
		}
		before = found
	}

	number := map[string]int{"score": 0, "problems": 1, "decoys": 2}
	for i, row := range levels {
		if col, ok := number[row.val[0]]; ok && company[i].val[col] == company[i+1].val[col] {
			t.Errorf("%s:%d: level %d leaves %s as it was. Name a number in stat that changes", levelsPath, row.no, i+1, row.val[0])
		}
	}

	var view struct {
		Open []int `json:"open_tcp_ports"`
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "demo", "fixtures", "host-02", "external_view.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	var ports []int
	for _, d := range doors {
		n, _ := strconv.Atoi(d.val[0])
		ports = append(ports, n)
	}
	if !slices.Equal(ports, view.Open) {
		t.Errorf("%s:%d: the doors have the ports %v, the internet reaches %v on host-02", levelsPath, doors[0].no, ports, view.Open)
	}
}

func compareLevelProblems(t *testing.T, lines []levelLine, findings []core.Finding) {
	t.Helper()
	used := 0
	for _, f := range findings {
		id, host := f.ShortID(), f.Asset.Host
		flags := ""
		if f.Reachability.IsPublic() {
			flags += "out: true, "
		}
		if f.Vuln != nil && f.Vuln.KEV {
			flags += "used: true, "
			used++
		}
		i := slices.IndexFunc(lines, func(l levelLine) bool { return l.val[0] == id })
		if i < 0 {
			t.Errorf("%s: PROBLEMS needs a line for a new problem: { id: '%s', host: '%s', %s... } (%s)", levelsPath, id, host, flags, f.Title)
			continue
		}
		if got := lines[i].val; got[1] != host || got[2] != flags {
			t.Errorf("%s:%d: the audit says host: '%s', %s(%s)", levelsPath, lines[i].no, host, flags, f.Title)
		}
	}
	for _, l := range lines {
		if !slices.ContainsFunc(findings, func(f core.Finding) bool { return f.ShortID() == l.val[0] }) {
			t.Errorf("%s:%d: the audit does not report %s any more: delete the line, also from fixes", levelsPath, l.no, l.val[0])
		}
	}
	if used != 1 {
		t.Errorf("%d problems are exploited in the wild. Level 1 has one right answer: a problem with used: true", used)
	}
}
