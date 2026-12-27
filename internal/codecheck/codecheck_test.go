package codecheck

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// after returns the values that follow flag.
func after(args []string, flag string) []string {
	var out []string
	for i, a := range args[:len(args)-1] {
		if a == flag {
			out = append(out, args[i+1])
		}
	}
	return out
}

func TestNoCodeCanLeave(t *testing.T) {
	const folder = `/home/me/a,readonly=false "b"`
	for _, tool := range tools {
		args := scanArgs(tool, "n", folder, bind("/c", cache, false), 8)
		if got := after(args, "--network"); !slices.Equal(got, []string{"none"}) {
			t.Errorf("%s: network %q", tool.name, got)
		}
		mounts := after(args, "--mount")
		if len(mounts) != 2 || mounts[0] != `type=bind,"source=/home/me/a,readonly=false ""b""",target=/src,readonly` {
			t.Errorf("%s: mounts %q", tool.name, mounts)
		}
		for _, m := range mounts {
			if !strings.HasSuffix(m, ",readonly") {
				t.Errorf("%s: %s can be written", tool.name, m)
			}
		}
		for _, want := range []string{"--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--user ", "--memory 2g", "--pids-limit 256", "--cpus 2", "--pull never", "--rm"} {
			if !strings.Contains(strings.Join(args, " "), want) {
				t.Errorf("%s: no %s", tool.name, want)
			}
		}
		if _, digest, _ := strings.Cut(tool.image, "@sha256:"); len(digest) != 64 {
			t.Errorf("%s: %s has no digest", tool.name, tool.image)
		}
	}
	// The only container with a network sees the directory of KYUU and nothing else.
	if got := after(fetchArgs("n", "/c", 1), "--mount"); !slices.Equal(got, []string{"type=bind,source=/c,target=/cache"}) {
		t.Errorf("fetch mounts %q", got)
	}
}

func TestParse(t *testing.T) {
	for name, c := range map[string]struct {
		parse func([]byte) ([]Finding, error)
		raw   string
		want  []Finding
	}{
		"gitleaks": {parseGitleaks, `[{"RuleID":"github-pat","Description":"Uncovered a GitHub Personal Access Token.","StartLine":2,"Match":"REDACTED","Secret":"REDACTED","File":"/src/api/settings.py"}]`,
			[]Finding{{Tool: Gitleaks, Rule: "github-pat", Title: "Uncovered a GitHub Personal Access Token.", File: "api/settings.py", Line: 2, Severity: "HIGH"}}},
		"gitleaks finds nothing": {parseGitleaks, `[]`, []Finding{}},
		"semgrep": {parseSemgrep, `{"errors":[],"results":[{"check_id":"php-sql","path":"/src/a\u202e\u001b[31m.php","start":{"line":18,"col":6},"extra":{"message":"A value","severity":"WARNING","lines":"requires login"}}]}`,
			[]Finding{{Tool: Semgrep, Rule: "php-sql", Title: "A value", File: "a[31m.php", Line: 18, Severity: "MEDIUM"}}},
		"trivy": {parseTrivy, `{"SchemaVersion":2,"Results":[{"Target":"web/package-lock.json","Packages":[{"Name":"lodash","Identifier":{"UID":"a1"},"Locations":[{"StartLine":7,"EndLine":10}]}],
			"Vulnerabilities":[{"VulnerabilityID":"CVE-2019-10744","PkgName":"lodash","PkgIdentifier":{"UID":"a1"},"InstalledVersion":"4.17.4","FixedVersion":"4.17.12","Title":"prototype pollution in ` + "`zipObjectDeep`" + `","Severity":"CRITICAL"}]}]}`,
			[]Finding{{Trivy, "CVE-2019-10744", "prototype pollution in 'zipObjectDeep'", "web/package-lock.json", 7, "CRITICAL", "lodash", "4.17.4", "4.17.12"}}},
	} {
		if got, err := c.parse([]byte(c.raw)); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := parseTrivy([]byte(`{"SchemaVersion":2}`)); !errors.Is(err, errNoList) {
		t.Errorf("a folder without dependencies: %v", err)
	}
	for _, tool := range tools {
		if _, err := tool.parse([]byte(`{"error":"x"}`)); err == nil {
			t.Errorf("%s: no error for another answer", tool.name)
		}
	}
}

// A result never holds the key, also when a tool stops hiding it.
func TestNoSecretInResult(t *testing.T) {
	key := "ghp_" + strings.Repeat("aB3dE6", 6)
	raw := fmt.Sprintf(`[{"RuleID":"github-pat","Description":"found %[1]s","StartLine":1,"Match":"t = %[1]s","Secret":"%[1]s","Line":"t = %[1]s","File":"/src/%[1]s.txt"}]`, key)
	got, err := parseGitleaks([]byte(raw))
	if err != nil || len(got) != 1 || strings.Contains(fmt.Sprintf("%+v", got), key) {
		t.Fatalf("%+v, %v", got, err)
	}
	// A message with a metavariable would copy a piece of the code into the result.
	var set struct {
		Rules []struct{ ID, Message string }
	}
	if err := yaml.Unmarshal(rules, &set); err != nil || len(set.Rules) == 0 {
		t.Fatal(err)
	}
	for _, r := range set.Rules {
		if r.Message == "" || strings.Contains(r.Message, "$") {
			t.Errorf("rule %s: message %q", r.ID, r.Message)
		}
	}
}

func TestReportKeepsTheMostSerious(t *testing.T) {
	var rep Report
	for i := range maxFindings {
		rep.Findings = append(rep.Findings, Finding{Tool: Trivy, Line: i, Severity: "HIGH"})
	}
	key, worst := Finding{Tool: Gitleaks, Severity: "HIGH"}, Finding{Tool: Semgrep, Severity: "CRITICAL"}
	rep.Findings = append(rep.Findings, key, worst, worst)
	rep.sort()
	if len(rep.Findings) != maxFindings || rep.More != 2 || rep.Findings[0] != worst || rep.Findings[1] != key {
		t.Fatalf("%d and %d more, first %+v", len(rep.Findings), rep.More, rep.Findings[:2])
	}
}
