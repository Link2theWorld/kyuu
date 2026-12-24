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
	"io/fs"
	"os"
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
	{"ubuntu-24.04", "Ubuntu 24.04", "ubuntu:24.04", "apt.Dockerfile"},
	{"debian-12", "Debian 12", "debian:12", "apt.Dockerfile"},
	{"rocky-9", "Rocky Linux 9", "rockylinux/rockylinux:9", "dnf.Dockerfile"},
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
	// Withheld is the code of the note that the plan gave in place of commands.
	Withheld string `json:"withheld,omitempty"`
	// Step and Detail say where a failed run stopped, or why a setup does not exist on the system.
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
		// Most accounts are those of the distribution, which nobody can use.
		r.Host.Accounts = slices.DeleteFunc(r.Host.Accounts, func(a remediation.HostAccount) bool {
			return !a.Interactive && !a.Admin && len(a.Keys) == 0
		})
	}
}

// plan writes the plan of the result again.
func (r Result) plan() core.RemediationPlan { return remediation.Plan(r.Host, *r.Finding) }

func (r Result) compare(o Result) int {
	return cmp.Or(strings.Compare(r.Template, o.Template), strings.Compare(r.Setup, o.Setup), strings.Compare(r.System, o.System))
}

// save puts the result into the file of its template below dir, one line for each result.
func (r Result) save(dir string) error {
	file := filepath.Join(dir, strings.ReplaceAll(r.Template, "/", "_")+".jsonl")
	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	all, err := parse(raw)
	if err != nil {
		return err
	}
	all = append(slices.DeleteFunc(all, func(o Result) bool { return o.compare(r) == 0 }), r)
	slices.SortFunc(all, Result.compare)
	var b bytes.Buffer
	for _, r := range all {
		line, err := r.line()
		if err != nil {
			return err
		}
		b.Write(line)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(file, b.Bytes(), 0o644)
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

// withoutZeros drops what decodes to the same value when it is missing. An empty list differs from a missing one.
func withoutZeros(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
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

// Load reads the results in dir, ordered by template, setup and system.
func Load(dir fs.FS) ([]Result, error) {
	files, err := fs.Glob(dir, "*.jsonl")
	if err != nil {
		return nil, err
	}
	var out []Result
	for _, file := range files {
		raw, err := fs.ReadFile(dir, file)
		if err != nil {
			return nil, err
		}
		results, err := parse(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, results...)
	}
	slices.SortFunc(out, Result.compare)
	return out, nil
}
