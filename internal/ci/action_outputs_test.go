package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestActionGateOutputs(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Runs struct {
			Steps []struct{ ID, Run string }
		}
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	var script string
	for _, step := range action.Runs.Steps {
		if step.ID == "run-gate" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing run-gate step")
	}
	for _, tc := range []struct {
		name, user, passed string
		exit               int
	}{
		{"clean", "65532", "true", 0},
		{"blocked", "0", "false", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			target := filepath.Join(work, "src")
			writeRepoFile(t, target, "Dockerfile", "FROM alpine\nUSER "+tc.user+"\n")
			out := filepath.Join(work, "outputs")
			// Match the runner's explicit shell: bash invocation, including errexit.
			cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script)
			cmd.Dir = work
			cmd.Env = append(os.Environ(), "KYUU_ACTION_DIR="+root, "GITHUB_WORKSPACE="+work,
				"GITHUB_OUTPUT="+out, "INPUT_TARGET="+target, "INPUT_SARIF=report.sarif",
				"INPUT_INTEL=", "INPUT_EXCLUDE=demo,testdata", "INPUT_FILES=", "INPUT_FAIL_ROOT=true")
			log, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit {
				t.Fatalf("want exit %d, got %v\n%s", tc.exit, err, log)
			}
			outputs, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			sarif := filepath.Join(work, "report.sarif")
			for _, want := range []string{"sarif_path=" + sarif, "passed=" + tc.passed} {
				if !strings.Contains("\n"+string(outputs), "\n"+want+"\n") {
					t.Errorf("missing %q in %q", want, outputs)
				}
			}
			if info, err := os.Stat(sarif); err != nil || info.Size() == 0 {
				t.Errorf("expected SARIF on disk: %v", err)
			}
		})
	}
}
