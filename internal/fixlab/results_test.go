package fixlab

import (
	"os"
	"slices"
	"strings"
	"testing"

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
		plan := r.plan()
		if plan.Variant != r.Variant || !slices.Equal(plan.Commands, r.Commands) || !slices.Equal(plan.Confirm, r.Confirm) || !slices.Equal(plan.Undo, r.Undo) {
			t.Errorf("%s changed since the lab tried it for %s on %s. Try it again:\n  go test -tags fixlab -timeout 0 ./internal/fixlab -run 'TestFixes/%s/%s/%s'\nThe commands are now\n%s\nand were\n%s",
				r.Template, r.Setup, r.System, r.Template, r.Setup, r.System, strings.Join(plan.Commands, "\n"), strings.Join(r.Commands, "\n"))
		}
		if got := r.Host.System(); got != Systems[slices.IndexFunc(Systems, func(s System) bool { return s.ID == r.System })].Name {
			t.Errorf("%s on %s: kyuu calls the system %s", r.Setup, r.System, got)
		}
	}
}

// Every fix has a result on every system, and none of them failed.
func TestEveryFixWasTried(t *testing.T) {
	results := published(t)
	for _, tpl := range remediation.BuiltinTemplates() {
		i := slices.IndexFunc(fixes, func(f fix) bool { return f.template == tpl.ID() })
		if i < 0 {
			t.Errorf("%s is missing in the table", tpl.ID())
			continue
		}
		for _, sys := range Systems {
			if tried := slices.ContainsFunc(results, func(r Result) bool { return r.Template == tpl.ID() && r.System == sys.ID }); tried == (fixes[i].untried != "") {
				t.Errorf("%s on %s: tried %v, and the table says %q", tpl.ID(), sys.Name, tried, fixes[i].untried)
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
