package fixlab

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/remediation"
)

func published(t *testing.T) []Result {
	t.Helper()
	results, err := Load(os.DirFS(resultsDir()))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("no results")
	}
	return results
}

// What kyuu tells people to run is what the lab ran. After a change to a fix the lab has to try it again.
func TestPlansAreThoseTheLabTried(t *testing.T) {
	for _, r := range published(t) {
		if len(r.Commands) == 0 {
			continue
		}
		test, name := "TestFixes", ""
		for of, systems := range map[string][]System{"TestFixes": Systems, "TestClusterFixes": Clusters, "TestCloudFixes": StandIns} {
			if i := slices.IndexFunc(systems, func(s System) bool { return s.ID == r.System }); i >= 0 {
				test, name = of, systems[i].Name
			}
		}
		plan := r.plan()
		if plan.Variant != r.Variant || !slices.Equal(plan.Commands, r.Commands) || !slices.Equal(plan.Confirm, r.Confirm) || !slices.Equal(plan.Undo, r.Undo) {
			t.Errorf("%s changed since the lab tried it for %s on %s. Try it again:\n  go test -tags fixlab -timeout 0 ./internal/fixlab -run '%s/%s/%s/%s'\nThe commands are now\n%s\nand were\n%s",
				r.Template, r.Setup, r.System, test, r.Template, r.Setup, r.System, strings.Join(plan.Commands, "\n"), strings.Join(r.Commands, "\n"))
		}
		if got := r.calls(); got != name && remediation.StandIn(got) != name {
			t.Errorf("%s on %s: kyuu calls the system %s", r.Setup, r.System, got)
		}
	}
}

// Every fix has a result on every system, and none of them failed.
func TestEveryFixWasTried(t *testing.T) {
	results := published(t)
	fixes := slices.Concat(fixes, offHost)
	for _, u := range untried {
		for _, id := range u.templates {
			fixes = append(fixes, fix{template: id, untried: u.why})
		}
	}
	for _, id := range names(slices.Concat(remediation.BuiltinTemplates(), elsewhere.RemediationTemplates())) {
		i := slices.IndexFunc(fixes, func(f fix) bool { return f.template == id })
		if i < 0 {
			t.Errorf("%s is missing in the table", id)
			continue
		}
		for _, sys := range fixes[i].systems() {
			if tried := slices.ContainsFunc(results, func(r Result) bool { return r.Template == id && r.System == sys.ID }); tried == (fixes[i].untried != "") {
				t.Errorf("%s on %s: tried %v, and the table says %q", id, sys.Name, tried, fixes[i].untried)
			}
		}
	}
	for _, r := range results {
		if r.Status != Pass && (r.Status != NotApplicable || r.Detail == "") {
			t.Errorf("%s for %s on %s: %s %s %s", r.Template, r.Setup, r.System, r.Status, r.Step, r.Detail)
		}
	}
}

func TestPublished(t *testing.T) {
	results := published(t)
	publish := os.Getenv("FIXLAB_PUBLISH") != ""
	if publish && resultsDir() != "results" {
		if err := write("results", results); err != nil {
			t.Fatal(err)
		}
	}
	for file, want := range map[string]string{"../../docs/FIXES.md": Table(results), "../remediation/tested.json": Tested(results)} {
		if publish {
			if err := os.WriteFile(file, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if got, err := os.ReadFile(file); err != nil || string(got) != want {
			t.Errorf("%s differs from the results. Run go generate ./internal/fixlab", file)
		}
	}
}

// The plan written from a result is the one that the lab typed only if the result says what the audit read. An owner
// with the number 0 is root, and a missing one is an owner that nobody knows.
func TestResultKeepsWhatWasRead(t *testing.T) {
	locked := false
	r := Result{
		Template: "T-01/x", Setup: "s", System: "debian-12",
		Finding: &core.Finding{Evidence: map[string]any{"owner_uid": 0, "own_home": false}},
		Host:    &remediation.Host{Accounts: []remediation.HostAccount{{Name: "root", HasPassword: &locked}, {Name: "app", UID: 1000}}},
	}
	dir := t.TempDir()
	if err := r.save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := Load(os.DirFS(dir))
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	if ev := got[0].Finding.Evidence; ev["owner_uid"] != 0.0 || ev["own_home"] != false {
		t.Errorf("evidence %v", ev)
	}
	if a := got[0].Host.Accounts; a[0].HasPassword == nil || *a[0].HasPassword || a[1].HasPassword != nil {
		t.Errorf("accounts %+v", a)
	}
}
