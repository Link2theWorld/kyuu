package ci

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

const tokenLine = "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx\n"

// lock takes every permission from the file or directory until the test ends.
func lock(t *testing.T, root, rel string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads files without permission")
	}
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) })
}

func evaluate(t *testing.T, opts GateOptions) (*GateResult, string) {
	t.Helper()
	res, err := EvaluateGate(context.Background(), opts)
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	report := RenderTerminalReport(nil, res, ui.ColorModePlain)
	if err := ui.ValidateCopy(report); err != nil {
		t.Errorf("report violated copy rules: %v\n%s", err, report)
	}
	return res, report
}

func failedPaths(res *GateResult) []string {
	var out []string
	for _, f := range res.FailedSources {
		out = append(out, f.Label()+": "+f.Error)
	}
	return out
}

func unreadParts(res *GateResult) []string {
	var out []string
	for _, u := range res.Unread {
		out = append(out, u.TargetID+": "+u.Part)
	}
	return out
}

func requireReport(t *testing.T, report string, want, dont []string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(report, s) {
			t.Errorf("report lacks %q:\n%s", s, report)
		}
	}
	for _, s := range dont {
		if strings.Contains(report, s) {
			t.Errorf("report has %q:\n%s", s, report)
		}
	}
}

func TestGateFailsOnPathsItCannotRead(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "main.go", "package main\n")
	writeRepoFile(t, root, "deploy/prod.env", tokenLine)
	writeRepoFile(t, root, "keys/app.env", tokenLine)
	writeRepoFile(t, root, "demo/private/app.env", tokenLine)
	lock(t, root, "deploy/prod.env")
	lock(t, root, "keys")
	lock(t, root, "demo/private")

	opts := DefaultGateOptions(root)
	opts.ExcludePrefixes = []string{"demo"}
	res, report := evaluate(t, opts)
	if res.Passed || res.ExitCode != 1 || res.FilesScanned != 1 {
		t.Errorf("passed %v, exit %d, %d files; want a failed gate over 1 file", res.Passed, res.ExitCode, res.FilesScanned)
	}
	want := []string{"path deploy/prod.env: permission denied", "path keys: permission denied"}
	if got := failedPaths(res); !slices.Equal(got, want) {
		t.Errorf("failed sources %q, want %q", got, want)
	}
	requireReport(t, report, []string{
		"Gate incomplete · sources failed 2",
		"Source failed · path deploy/prod.env · permission denied",
		"Source failed · path keys · permission denied",
	}, []string{"PASS"})

	runs := res.SARIF.Runs[0].Invocations
	if len(runs) != 1 || runs[0].ExecutionSuccessful || len(runs[0].ToolExecutionNotifications) != 2 {
		t.Fatalf("SARIF invocations %+v, want one unsuccessful run with 2 notifications", runs)
	}
	if n := runs[0].ToolExecutionNotifications[0]; n.Level != "error" || n.Message.Text != want[0] {
		t.Errorf("SARIF notification %+v, want error %q", n, want[0])
	}

	// Only the changed files count when a list is given.
	opts.IncludePaths = []string{"main.go"}
	if res, report := evaluate(t, opts); !res.Passed || len(res.FailedSources) != 0 {
		t.Errorf("unchanged paths failed the gate:\n%s", report)
	}
	opts.IncludePaths = []string{"keys/app.env"}
	if res, _ := evaluate(t, opts); res.Passed || !slices.Equal(failedPaths(res), want[1:]) {
		t.Errorf("failed sources %q, want %q", failedPaths(res), want[1:])
	}
}

func TestGateListsWhatItSkipsInsideARepository(t *testing.T) {
	root := t.TempDir()
	big := strings.Repeat("a line of text\n", maxCIScanFileBytes/15+1)
	writeRepoFile(t, root, "main.go", "package main\n")
	writeRepoFile(t, root, "dump.sql", big)
	writeRepoFile(t, root, "logo.bin", "\x00"+big)
	writeRepoFile(t, root, "web/package.json", `{"dependencies": {"semver": "7.3.5",}}`)
	writeRepoFile(t, root, "docker-compose.yml", "services:\n  web:\n  image: [\n")
	writeRepoFile(t, root, "chart/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\n{{- if .Values.on }}\n")
	writeRepoFile(t, root, "template.yml", "{% if on %}\nname: x\n")

	res, report := evaluate(t, DefaultGateOptions(root))
	if !res.Passed || res.ExitCode != 0 || len(res.FailedSources) != 0 {
		t.Errorf("passed %v, exit %d, failed %q; want a passed gate", res.Passed, res.ExitCode, failedPaths(res))
	}
	var ids []string
	for _, u := range res.Unread {
		ids = append(ids, u.TargetID)
	}
	if want := []string{"chart/deploy.yaml", "docker-compose.yml", "dump.sql", "web/package.json"}; !slices.Equal(ids, want) {
		t.Fatalf("unread %q, want %q", unreadParts(res), want)
	}
	requireReport(t, report, []string{
		"No blocking findings in what was checked",
		"Not read · chart/deploy.yaml · container rules: ",
		"Not read · docker-compose.yml · container rules: ",
		"Not read · dump.sql · over the 2 MB limit",
		"Not read · web/package.json · dependencies: not valid JSON",
	}, []string{"Source failed"})
	if runs := res.SARIF.Runs[0].Invocations; len(runs) != 1 || !runs[0].ExecutionSuccessful || len(runs[0].ToolExecutionNotifications) != 4 {
		t.Errorf("SARIF invocations %+v, want one successful run with 4 notifications", runs)
	}
}

func TestGateReportCapsLongLists(t *testing.T) {
	res := &GateResult{FilesScanned: 1}
	for range 25 {
		res.FailedSources = append(res.FailedSources, core.SourceFailure{Kind: core.SourceKindPath, ID: "a.env", Error: "permission denied"})
		res.Unread = append(res.Unread, core.UnreadPart{TargetID: "b.yaml", Part: "container rules: line 1"})
	}
	report := RenderTerminalReport(nil, res, ui.ColorModePlain)
	if n := strings.Count(report, "Source failed"); n != 10 {
		t.Errorf("%d failed lines, want 10:\n%s", n, report)
	}
	if n := strings.Count(report, "Not read"); n != 10 {
		t.Errorf("%d unread lines, want 10:\n%s", n, report)
	}
	if n := strings.Count(report, "15 more"); n != 2 {
		t.Errorf("the rest is not counted:\n%s", report)
	}
}

// A document whose fields have other types than a workload does not hide the documents after it.
func TestGateReadsPastAMismatchedDocument(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "pods.yaml", `apiVersion: example.com/v1
kind: Widget
spec: {template: plain}
---
apiVersion: v1
kind: Pod
metadata: {name: job}
spec:
  containers:
    - name: worker
      image: alpine
      securityContext: {privileged: true}
---
apiVersion: v1
kind: Pod
metadata: {name: web}
spec:
  hostNetwork: "on the host"
  containers:
    - name: front
      image: alpine
      securityContext: {privileged: true}
`)
	writeRepoFile(t, root, "compose.yaml", `services:
  worker:
    image: alpine
    privileged: true
  web:
    image: alpine
    user: "1000"
    cap_add: SYS_ADMIN
`)
	res, _ := evaluate(t, DefaultGateOptions(root))
	var privileged []string
	for _, f := range res.Findings {
		if f.RuleID == RuleCIContainerPrivileged {
			privileged = append(privileged, f.Asset.Location+" "+f.Asset.Name)
		}
	}
	slices.Sort(privileged)
	if want := []string{"compose.yaml worker", "pods.yaml job:worker", "pods.yaml web:front"}; !slices.Equal(privileged, want) {
		t.Errorf("privileged containers %q, want %q", privileged, want)
	}
	if got := unreadParts(res); len(got) != 2 || !strings.HasPrefix(got[0], "compose.yaml: container rules: ") || !strings.HasPrefix(got[1], "pods.yaml: container rules: ") {
		t.Errorf("unread %q, want the mismatched service and pod", got)
	}
}

func TestGateFailsWithoutVulnerabilityIntelligence(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "main.go", "package main\n")
	opts := DefaultGateOptions(root)
	opts.IntelDir = filepath.Join(t.TempDir(), "missing")
	if res, report := evaluate(t, opts); !res.Passed {
		t.Errorf("a repository without dependencies needs no intelligence:\n%s", report)
	}

	writeRepoFile(t, root, "package.json", `{"dependencies": {"semver": "7.3.5"}}`)
	res, report := evaluate(t, opts)
	if res.Passed || res.ExitCode != 1 {
		t.Errorf("passed %v, exit %d; want a failed gate", res.Passed, res.ExitCode)
	}
	requireReport(t, report, []string{"Source failed · vulnerability intelligence · ", "no such file or directory"}, []string{"PASS"})
}

func TestGateNeedsSomethingToCheck(t *testing.T) {
	root := t.TempDir()
	res, report := evaluate(t, DefaultGateOptions(root))
	if res.Passed || res.ExitCode != 1 {
		t.Errorf("passed %v, exit %d for an empty directory", res.Passed, res.ExitCode)
	}
	requireReport(t, report, []string{"Source failed · path " + root, "no files to check"}, []string{"PASS"})

	writeRepoFile(t, root, "main.go", "package main\n")
	opts := DefaultGateOptions(root)
	opts.IncludePaths = []string{"removed.go"}
	res, report = evaluate(t, opts)
	if res.ExitCode != 0 {
		t.Errorf("exit %d for a change that only removes files", res.ExitCode)
	}
	requireReport(t, report, []string{"No changed files to check", "Not read · removed.go · no such file"}, []string{"PASS"})
}

func TestGateChecksChangedDotFiles(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{".env", ".github/deploy.env", "main.go"} {
		writeRepoFile(t, root, rel, tokenLine)
	}
	opts := DefaultGateOptions(root)
	opts.IncludePaths = []string{".env", "./.github/deploy.env"}
	res, _ := evaluate(t, opts)
	var files []string
	for _, f := range res.BlockingFindings {
		files = append(files, f.Asset.Location)
	}
	slices.Sort(files)
	if want := []string{".env", ".github/deploy.env"}; !slices.Equal(files, want) {
		t.Errorf("findings in %q, want %q", files, want)
	}
}
