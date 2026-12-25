// Package fixlab tries the fixes of KYUU on real systems. For every fix and every way to set up the problem it starts
// a server, lets kyuu audit find the problem, types the commands of the plan as an administrator, and checks that the
// problem is gone, that the service still works, that the administrator can still log in, and that the fix survives a
// restart and can be undone. The servers have no way out of the computer that runs the lab.
//
//	go test -tags fixlab -timeout 0 ./internal/fixlab
//
// needs Docker. -run picks fixes, setups and systems: -run 'TestFixes/ZT-02/close-port/.*/debian-12'.
// docs/FIXLAB.md has the rest.
package fixlab

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

// System is an operating system that the fixes support.
type System struct {
	ID   string // as in the results: ubuntu-24.04
	Name string // as in the table: Ubuntu 24.04

	base string // image it starts from
	file string // recipe in testdata/images
}

// Systems lists the systems on which every fix is tried.
var Systems = []System{
	{"ubuntu-22.04", "Ubuntu 22.04", "ubuntu:22.04", "apt.Dockerfile"},
	{"ubuntu-24.04", "Ubuntu 24.04", "ubuntu:24.04", "apt.Dockerfile"},
	{"ubuntu-26.04", "Ubuntu 26.04", "ubuntu:26.04", "apt.Dockerfile"},
	{"debian-12", "Debian 12", "debian:12", "apt.Dockerfile"},
	{"debian-13", "Debian 13", "debian:13", "apt.Dockerfile"},
	{"rocky-8", "Rocky Linux 8", "rockylinux/rockylinux:8", "dnf.Dockerfile"},
	{"rocky-9", "Rocky Linux 9", "rockylinux/rockylinux:9", "dnf.Dockerfile"},
	{"rocky-10", "Rocky Linux 10", "rockylinux/rockylinux:10", "dnf.Dockerfile"},
}

// Status is the outcome of a run.
type Status string

const (
	Pass          Status = "pass"
	Fail          Status = "fail"
	NotApplicable Status = "n/a"
)

// Result is the outcome of one fix for one setup on one system.
type Result struct {
	Template string `json:"template"`
	Setup    string `json:"setup"`
	System   string `json:"system"`
	About    string `json:"about"`
	Status   Status `json:"status"`
	// Program is the real program that ran in place of its stand-in, with its version.
	Program string `json:"program,omitempty"`
	// Withheld is the code of the note that the plan gave in place of commands.
	Withheld string `json:"withheld,omitempty"`
	// Step is where a failed run stopped. Detail is the note, or why a setup does not exist on the system.
	Step   string `json:"step,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Commands were typed as they are here. Variant is the way they fix the host, such as "ufw".
	Variant  string   `json:"variant,omitempty"`
	Commands []string `json:"commands,omitempty"`
	Confirm  []string `json:"confirm,omitempty"`
	Undo     []string `json:"undo,omitempty"`
	// Finding and Host are what the plan was written for, so that a test can write it again.
	Finding *core.Finding     `json:"finding,omitempty"`
	Host    *remediation.Host `json:"host,omitempty"`
}

// writtenFor stores what the plan of f was written for.
func (r *Result) writtenFor(f core.Finding, facts []core.Fact) {
	r.Finding = &core.Finding{
		RuleID: f.RuleID, Asset: f.Asset, Vuln: f.Vuln, Evidence: f.Evidence,
		Reachability: core.Reachability{Level: f.Reachability.Level},
		Remediation:  core.RemediationPlan{TemplateID: f.Remediation.TemplateID, Params: f.Remediation.Params},
	}
	if r.Host = remediation.Hosts(facts)[f.Asset.Host]; r.Host != nil {
		// Only one of the running programs is the one that the finding is about.
		pid := cmp.Or(f.Evidence["child_pid"], f.Evidence["pid"])
		maps.DeleteFunc(r.Host.Started, func(p, _ int) bool { return fmt.Sprint(p) != fmt.Sprint(pid) })
		// Most accounts are those of the distribution, which nobody can use.
		owner := fmt.Sprint(f.Evidence["owner_uid"]) // of the program that the finding is about
		r.Host.Accounts = slices.DeleteFunc(r.Host.Accounts, func(a remediation.HostAccount) bool {
			return !a.Interactive && !a.Admin && len(a.Keys) == 0 && fmt.Sprint(a.UID) != owner
		})
	}
}

// plan writes the plan of the result again.
func (r Result) plan() core.RemediationPlan {
	if tpl, ok := elsewhere.RemediationTemplate(r.Template); ok {
		plan, _ := tpl.Render(*r.Finding, nil)
		return plan
	}
	return remediation.Plan(r.Host, *r.Finding)
}

// calls is the name that kyuu has for the system.
func (r Result) calls() string {
	if tpl, ok := elsewhere.RemediationTemplate(r.Template); ok {
		return tpl.(remediation.Elsewhere).On(*r.Finding)
	}
	return r.Host.System()
}

func (r Result) compare(o Result) int {
	return cmp.Or(strings.Compare(r.Template, o.Template), strings.Compare(r.Setup, o.Setup), strings.Compare(r.System, o.System))
}

// save puts the result into the file of its template below dir.
func (r Result) save(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, r.file()))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	all, err := parse(raw)
	if err != nil {
		return err
	}
	return write(dir, append(slices.DeleteFunc(all, func(o Result) bool { return o.compare(r) == 0 }), r))
}

func (r Result) file() string { return strings.ReplaceAll(r.Template, "/", "_") + ".jsonl" }

// write replaces the files of the templates in results, one line for each result.
func write(dir string, results []Result) error {
	files := map[string]*bytes.Buffer{}
	slices.SortFunc(results, Result.compare)
	for _, r := range results {
		line, err := r.line()
		if err != nil {
			return err
		}
		if files[r.file()] == nil {
			files[r.file()] = &bytes.Buffer{}
		}
		files[r.file()].Write(line)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// line encodes the result without the zero values of its host and its finding.
func (r Result) line() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err = enc.Encode(withoutZeros(fields))
	return b.Bytes(), err
}

// withoutZeros drops what decodes to the same value when it is missing. An empty list differs from a missing one, and so
// does every value in the evidence and behind a pointer.
func withoutZeros(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if value != nil && (key == "evidence" || key == "HasPassword") {
				continue
			}
			value = withoutZeros(value)
			if m, ok := value.(map[string]any); ok && len(m) == 0 || value == nil || value == false || value == "" || value == 0.0 {
				delete(v, key)
				continue
			}
			v[key] = value
		}
	case []any:
		for i := range v {
			v[i] = withoutZeros(v[i])
		}
	}
	return v
}

func parse(raw []byte) ([]Result, error) {
	var out []Result
	for dec := json.NewDecoder(bytes.NewReader(raw)); dec.More(); {
		var r Result
		if err := dec.Decode(&r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Load reads the results in dir and in the directories below it, ordered by template, setup and system.
func Load(dir fs.FS) ([]Result, error) {
	var out []Result
	err := fs.WalkDir(dir, ".", func(file string, _ fs.DirEntry, err error) error {
		if err != nil || path.Ext(file) != ".jsonl" {
			return err
		}
		raw, err := fs.ReadFile(dir, file)
		if err != nil {
			return err
		}
		results, err := parse(raw)
		out = append(out, results...)
		return err
	})
	slices.SortFunc(out, Result.compare)
	return out, err
}

// resultsDir is where the lab writes its results and where the table comes from.
func resultsDir() string { return cmp.Or(os.Getenv("FIXLAB_RESULTS"), "results") }
