package ci

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func TestPrivilegedContainerLocation(t *testing.T) {
	for _, tc := range []struct {
		file, manifest string
		line           int
	}{
		{"compose.yaml", `services:
  frontend:
    image: alpine
    user: "1000"
    privileged: false
  background:
    image: alpine
    container_name: worker
    privileged: true
`, 9},
		{"pods.yaml", `apiVersion: v1
kind: Pod
metadata: {name: web}
spec:
  containers:
    - name: frontend
      image: alpine
      securityContext: {runAsNonRoot: true, privileged: false}
---
apiVersion: v1
kind: Pod
metadata: {name: job}
spec:
  initContainers:
    - name: setup
      image: alpine
      securityContext: {runAsNonRoot: true, privileged: false}
  containers:
    - name: worker
      image: alpine
      securityContext: {privileged: true}
`, 21},
	} {
		t.Run(tc.file, func(t *testing.T) {
			dir := t.TempDir()
			writeRepoFile(t, dir, tc.file, tc.manifest)
			res, err := EvaluateGate(context.Background(), DefaultGateOptions(dir))
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != 1 || len(res.Findings) != 1 {
				t.Fatalf("exit %d, findings %d", res.ExitCode, len(res.Findings))
			}
			f := res.Findings[0]
			if f.RuleID != RuleCIContainerPrivileged || f.Severity != core.RiskCritical || !strings.Contains(f.Title, "worker") {
				t.Fatalf("unexpected finding: %s %s %s", f.RuleID, f.Severity, f.Title)
			}
			want := fmt.Sprintf("%s:%d", tc.file, tc.line)
			if out := RenderTerminalReport(io.Discard, res, ui.ColorModePlain); !strings.Contains(out, want) {
				t.Errorf("expected %s in %s", want, out)
			}
			loc := res.SARIF.Runs[0].Results[0].Locations[0].PhysicalLocation
			if loc.Region == nil || loc.Region.StartLine != tc.line {
				t.Errorf("SARIF region %+v, want line %d", loc.Region, tc.line)
			}
		})
	}
}
