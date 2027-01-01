package ci

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

// The manifest names a range. Which version is in use stands in the lock file, and the fix changes both.
func TestVulnerableDependencyOfALockFile(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "web/package.json", `{"dependencies": {"semver": "^7.0.0", "axios": "^1.6.0"}}`)
	writeRepoFile(t, root, "web/package-lock.json",
		`{"packages": {"node_modules/semver": {"version": "7.3.8"}, "node_modules/axios": {"version": "1.7.9"}}}`)
	writeRepoFile(t, root, "worker/go.mod", "module example.com/w\nrequire golang.org/x/net v0.23.0\nreplace golang.org/x/net => golang.org/x/net v0.18.0\n")
	res, report := evaluate(t, DefaultGateOptions(root))
	if len(res.Findings) != 2 {
		t.Fatalf("findings %+v, want semver and golang.org/x/net", res.Findings)
	}
	requireReport(t, report, []string{
		"semver 7.3.8 · CVE-2022-25883", "Fix · NDAY-02/upgrade-dependency",
		"cd web && npm install --no-audit --no-fund --save-prefix=^ semver@7.5.2", "Set golang.org/x/net to 0.23.0 or later in worker/go.mod.",
	}, []string{"axios", "sudo"})
}

// Nothing but the manifest tells the version. It must not allow one with a hole, and the gate says so when it names none.
func TestVulnerableDependencyWithoutALockFile(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, "web/package.json", `{"dependencies": {"axios": "^1.5.0", "semver": "*", "left-pad": "1.3.0"}}`)
	writeRepoFile(t, root, "fixed/package.json", `{"dependencies": {"axios": "^1.6.0", "semver": "~7.5.2"}}`)
	writeRepoFile(t, root, "locked/package.json", `{"dependencies": {"axios": "^1.5.0"}}`)
	writeRepoFile(t, root, "locked/bun.lockb", "\x00") // in a format that KYUU does not read
	writeRepoFile(t, root, "job/requirements.txt", "flask\njinja2 < 4\nnumpy\npandas\nrequests\nurllib3\nuvicorn\n")
	res, report := evaluate(t, DefaultGateOptions(root))
	if res.Passed || len(res.Findings) != 1 {
		t.Fatalf("passed %v, findings %+v, want axios in web", res.Passed, res.Findings)
	}
	requireReport(t, report, []string{
		"axios ^1.5.0 · CVE-2023-45857", "cd web && npm install --no-audit --no-fund --save-prefix=^ --no-package-lock axios@1.6.0",
		"Not read · job/requirements.txt · dependencies: version unknown (flask, jinja2, numpy, pandas, requests, +2)",
		"Not read · locked/package.json · dependencies: version unknown (axios)",
		"Not read · web/package.json · dependencies: version unknown (semver)",
	}, []string{"fixed/package.json"})
}

func TestCIGateBlocksSecretsKEVDepsAndPrivilegedComposeDockerfileK8s(t *testing.T) {
	repoDir := t.TempDir()

	// 1. Newly introduced hardcoded AWS secret, GitHub token, and quoted static DB password in Go code
	// alongside benign code expressions that must NOT false-positive.
	appSrc := `package app
import "strings"
const KindDatabasePassword = "database_password"
const awsAccessKey = "AKIAIOSFODNN7EXAMPLE"
const ghPAT = "ghp_1234567890abcdefghijklmnopqrstuvwx"
const dbPassword = "SuperSecretHardcodedGoDBPassword99"
func clean(signingSecret string) string {
	nopasswd := true
	_ = nopasswd
	secret := strings.TrimSpace(signingSecret)
	return secret
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "config.go"), []byte(appSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Vulnerable npm dependency (semver 7.3.5 -> CVE-2022-25883 CVSS 7.5 HIGH).
	pkgJSON := `{
  "name": "web-app",
  "dependencies": {
    "semver": "7.3.5"
  }
}`
	if err := os.WriteFile(filepath.Join(repoDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Dockerfile using KEV base image (jenkins/jenkins:2.440 -> CVE-2024-23897 KEV) AND running as USER root.
	dockerfile := `FROM jenkins/jenkins:2.440
USER root
ENTRYPOINT ["/usr/bin/tini", "--"]
`
	if err := os.WriteFile(filepath.Join(repoDir, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Docker Compose with privileged: true and /var/run/docker.sock mount.
	compose := `services:
  runner:
    image: alpine:3.20
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`
	if err := os.WriteFile(filepath.Join(repoDir, "docker-compose.yml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Kubernetes Deployment with privileged container and docker.sock hostPath.
	k8sDir := filepath.Join(repoDir, "k8s")
	if err := os.MkdirAll(k8sDir, 0o755); err != nil {
		t.Fatal(err)
	}
	k8sYAML := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: agent
spec:
  template:
    spec:
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: agent
          image: alpine:3.20
          volumeMounts: [{name: dockersock, mountPath: /var/run/docker.sock}]
          securityContext:
            privileged: true
`
	if err := os.WriteFile(filepath.Join(k8sDir, "deployment.yaml"), []byte(k8sYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	sarifPath := filepath.Join(t.TempDir(), "kyuu-ci.sarif")
	opts := DefaultGateOptions(repoDir)
	opts.SARIFOutputPath = sarifPath
	opts.Now = time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)

	res, err := EvaluateGate(context.Background(), opts)
	if err != nil {
		t.Fatalf("EvaluateGate: %v", err)
	}
	if res.Passed || res.ExitCode != 1 {
		t.Fatalf("expected gate to block PR (Passed=%v ExitCode=%d)", res.Passed, res.ExitCode)
	}

	seenRules := make(map[string]bool)
	sawKEV := false
	for _, f := range res.BlockingFindings {
		seenRules[f.RuleID] = true
		if f.IsKEV() {
			sawKEV = true
		}
		if f.Asset.Type == "container_config" && (len(f.Remediation.Commands) > 0 || len(f.Remediation.Before) == 0) {
			t.Errorf("%s: a sentence for the author of the file is not a command: %+v", f.RuleID, f.Remediation)
		}
		// Verify zero raw secrets ever reside in Finding.Evidence.
		if err := core.ValidateEvidence(f.Evidence); err != nil {
			t.Fatalf("ValidateEvidence failed on %s: %v", f.RuleID, err)
		}
	}

	for _, wantRule := range []string{
		RuleCIPlaintextSecret,
		RuleCIVulnerableDependency,
		RuleCIContainerPrivileged,
		RuleCIContainerDockerSock,
		RuleCIContainerRunsAsRoot,
	} {
		if !seenRules[wantRule] {
			t.Fatalf("missing expected blocking CI rule %q (got rules: %v)", wantRule, seenRules)
		}
	}
	if !sawKEV {
		t.Fatal("expected KEV vulnerability CVE-2024-23897 to be detected and block gate")
	}

	// Verify SARIF v2.1.0 file validity and zero raw secrets leaked in SARIF JSON.
	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read SARIF output: %v", err)
	}
	sarifStr := string(sarifRaw)
	for _, secret := range []string{"AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghijklmnopqrstuvwx", "SuperSecretHardcodedGoDBPassword99"} {
		if strings.Contains(sarifStr, secret) {
			t.Fatalf("raw secret %q leaked into SARIF output", secret)
		}
	}
	secretFindingKeys := make(map[string]bool)
	for _, f := range res.BlockingFindings {
		if f.RuleID == RuleCIPlaintextSecret {
			if k, ok := f.Evidence["secret_key_name"].(string); ok {
				secretFindingKeys[k] = true
			}
		}
	}
	if !secretFindingKeys["dbPassword"] {
		t.Fatalf("expected quoted hardcoded dbPassword literal in Go source to be blocked, got keys: %v", secretFindingKeys)
	}
	for _, benignKey := range []string{"secret", "nopasswd", "KindDatabasePassword"} {
		if secretFindingKeys[benignKey] {
			t.Fatalf("benign Go expression/constant %q must not trigger false positive", benignKey)
		}
	}
	var parsedSARIF exporters.SARIFLog
	if err := json.Unmarshal(sarifRaw, &parsedSARIF); err != nil {
		t.Fatalf("decode SARIF v2.1.0: %v", err)
	}
	if parsedSARIF.Version != "2.1.0" || len(parsedSARIF.Runs) != 1 || len(parsedSARIF.Runs[0].Results) != len(res.Findings) {
		t.Fatalf("unexpected SARIF log structure: version=%s results=%d want=%d",
			parsedSARIF.Version, len(parsedSARIF.Runs[0].Results), len(res.Findings))
	}

	// Verify restrained terminal report obeys copy rules and zero raw secrets.
	var termBuf bytes.Buffer
	termOut := RenderTerminalReport(&termBuf, res, ui.ColorModePlain)
	if err := ui.ValidateCopy(termOut); err != nil {
		t.Fatalf("terminal report violated copy rules: %v\n%s", err, termOut)
	}
	for _, secret := range []string{"AKIAIOSFODNN7EXAMPLE", "ghp_1234567890abcdefghijklmnopqrstuvwx"} {
		if strings.Contains(termOut, secret) {
			t.Fatalf("raw secret %q leaked into terminal report", secret)
		}
	}

	// Verify BaselineFingerprints suppresses pre-existing findings so only newly introduced issues block.
	baseline := make(map[string]bool, len(res.Findings))
	for _, f := range res.Findings {
		baseline[f.Fingerprint] = true
	}
	opts.BaselineFingerprints = baseline
	resWithBaseline, err := EvaluateGate(context.Background(), opts)
	if err != nil {
		t.Fatalf("EvaluateGate with baseline: %v", err)
	}
	if !resWithBaseline.Passed || resWithBaseline.ExitCode != 0 || resWithBaseline.BaselineSuppressed != len(res.Findings) {
		t.Fatalf("expected all baseline findings suppressed and gate passed, got %+v", resWithBaseline)
	}
}

func TestCIGatePassesAcrossFullKyuuRepository(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	opts := DefaultGateOptions(repoRoot)
	opts.ExcludePrefixes = []string{"demo", "testdata", "internal/fixlab/testdata"}
	res, err := EvaluateGate(context.Background(), opts)
	if err != nil {
		t.Fatalf("EvaluateGate across full KYUU repo: %v", err)
	}
	if !res.Passed || res.ExitCode != 0 {
		report := RenderTerminalReport(nil, res, ui.ColorModePlain)
		t.Fatalf("full KYUU repo failed pre-merge CI gate (%d blocking findings):\n%s", len(res.BlockingFindings), report)
	}
	report := RenderTerminalReport(nil, res, ui.ColorModePlain)
	if !strings.Contains(report, "PASS") {
		t.Fatalf("expected PASS terminal summary:\n%s", report)
	}
	if err := ui.ValidateCopy(report); err != nil {
		t.Fatalf("PASS report violated copy rules: %v", err)
	}
}

func TestCIGateSkipsNestedRepositoriesAndWorktrees(t *testing.T) {
	root := t.TempDir()
	// The scan root's own .git does not stop the root from being scanned.
	writeRepoFile(t, root, ".git/HEAD", "ref: refs/heads/main\n")
	// Linked worktree, as under .claude/worktrees/agent-*: .git is a file.
	writeRepoFile(t, root, ".claude/worktrees/agent-x/.git", "gitdir: /x/.git/worktrees/y\n")
	// Nested repository: .git is a directory.
	writeRepoFile(t, root, "third_party/lib/.git/HEAD", "ref: refs/heads/main\n")

	collected := []string{
		".claude/settings.json",
		"main.go",
		"sub/keep.txt",
		"third_party/README.md",
	}
	skipped := []string{
		".claude/worktrees/agent-x/demo/lab/.env",
		".claude/worktrees/agent-x/main.go",
		"third_party/lib/lib.go",
	}
	for _, rel := range append(append([]string{}, collected...), skipped...) {
		writeRepoFile(t, root, rel, "x\n")
	}

	got, err := collectCandidateFiles(context.Background(), root, nil, nil)
	if err != nil {
		t.Fatalf("collectCandidateFiles: %v", err)
	}
	if strings.Join(got.files, "\n") != strings.Join(collected, "\n") {
		t.Fatalf("collected files:\n%s\nwant:\n%s", strings.Join(got.files, "\n"), strings.Join(collected, "\n"))
	}
}

func TestCIGateScansRootWhateverItsName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "build")
	writeRepoFile(t, root, "main.go", "x\n")
	writeRepoFile(t, root, "dist/out.js", "x\n")

	got, err := collectCandidateFiles(context.Background(), root, nil, nil)
	if err != nil {
		t.Fatalf("collectCandidateFiles: %v", err)
	}
	if strings.Join(got.files, ",") != "main.go" {
		t.Fatalf("collected files = %v, want [main.go]", got.files)
	}
}

func TestCIGateExcludesArePathPrefixes(t *testing.T) {
	root := t.TempDir()
	collected := []string{"apps/demo/.env", "main.go", "pkg/testdata/case.env"}
	skipped := []string{"demo/run.sh", "testdata/top.txt"}
	for _, rel := range append(append([]string{}, collected...), skipped...) {
		writeRepoFile(t, root, rel, "x\n")
	}

	got, err := collectCandidateFiles(context.Background(), root, nil, []string{"demo", "testdata/"})
	if err != nil {
		t.Fatalf("collectCandidateFiles: %v", err)
	}
	if strings.Join(got.files, "\n") != strings.Join(collected, "\n") {
		t.Fatalf("collected files:\n%s\nwant:\n%s", strings.Join(got.files, "\n"), strings.Join(collected, "\n"))
	}
}

func writeRepoFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDeterministicCycloneDX15SBOMChecksumsAndCosignBuilders(t *testing.T) {
	goModPath := filepath.Join("..", "..", "go.mod")
	bom1, raw1, err := GenerateCycloneDXSBOM(SBOMOptions{
		GoModPath: goModPath,
		Version:   "v0.2.0",
	})
	if err != nil {
		t.Fatalf("GenerateCycloneDXSBOM #1: %v", err)
	}
	_, raw2, err := GenerateCycloneDXSBOM(SBOMOptions{
		GoModPath: goModPath,
		Version:   "v0.2.0",
	})
	if err != nil {
		t.Fatalf("GenerateCycloneDXSBOM #2: %v", err)
	}
	// Must be byte-for-byte deterministic across invocations!
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("CycloneDX 1.5 SBOM output is not byte-for-byte deterministic")
	}
	if bom1.BOMFormat != "CycloneDX" || bom1.SpecVersion != "1.5" || !strings.HasPrefix(bom1.SerialNumber, "urn:uuid:") {
		t.Fatalf("unexpected CycloneDX header: %+v", bom1)
	}
	if bom1.Metadata.Component.Name != "github.com/Link2theWorld/kyuu" || bom1.Metadata.Component.PURL != "pkg:golang/github.com/Link2theWorld/kyuu@v0.2.0" {
		t.Fatalf("unexpected root metadata component: %+v", bom1.Metadata.Component)
	}
	foundCrypto, foundSQLite := false, false
	for _, c := range bom1.Components {
		if c.Name == "golang.org/x/crypto" {
			foundCrypto = true
		}
		if c.Name == "modernc.org/sqlite" {
			foundSQLite = true
		}
	}
	if !foundCrypto || !foundSQLite {
		t.Fatalf("missing expected go.mod dependencies in CycloneDX components: %+v", bom1.Components)
	}

	// SHA-256 Checksum manifest determinism test.
	distDir := t.TempDir()
	binB := filepath.Join(distDir, "kyuu_v0.2.0_linux_arm64")
	binA := filepath.Join(distDir, "kyuu_v0.2.0_darwin_arm64")
	_ = os.WriteFile(binB, []byte("arm64-linux-binary"), 0o755)
	_ = os.WriteFile(binA, []byte("arm64-darwin-binary"), 0o755)

	manifest, err := GenerateChecksumsManifest([]string{binB, binA})
	if err != nil {
		t.Fatalf("GenerateChecksumsManifest: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(manifest), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "  kyuu_v0.2.0_darwin_arm64") || !strings.HasSuffix(lines[1], "  kyuu_v0.2.0_linux_arm64") {
		t.Fatalf("unexpected sorted checksum manifest:\n%s", manifest)
	}

	// Cosign keyless & key-based sign-blob and verify-blob builders.
	keylessSign, err := BuildCosignSignBlobCommand(CosignSignOptions{BlobPath: "dist/SHA256SUMS"})
	if err != nil {
		t.Fatalf("BuildCosignSignBlobCommand(keyless): %v", err)
	}
	joinedKeyless := strings.Join(keylessSign, " ")
	if !strings.Contains(joinedKeyless, "sign-blob --yes --bundle dist/SHA256SUMS.sigstore.json dist/SHA256SUMS") {
		t.Fatalf("unexpected keyless sign-blob args: %s", joinedKeyless)
	}

	keySign, err := BuildCosignSignBlobCommand(CosignSignOptions{
		BlobPath: "dist/SHA256SUMS",
		KeyRef:   "env://COSIGN_PRIVATE_KEY",
	})
	if err != nil || !strings.Contains(strings.Join(keySign, " "), "--key env://COSIGN_PRIVATE_KEY") {
		t.Fatalf("unexpected key-based sign-blob args: %v (%v)", keySign, err)
	}

	keylessVerify, err := BuildCosignVerifyBlobCommand(CosignVerifyOptions{
		BlobPath:                  "dist/SHA256SUMS",
		CertificateIdentityRegexp: "^https://github.com/.+/.github/workflows/release.yml@refs/tags/v.+$",
	})
	joinedVerify := strings.Join(keylessVerify, " ")
	if err != nil || !strings.Contains(joinedVerify, "verify-blob --bundle dist/SHA256SUMS.sigstore.json") || !strings.Contains(joinedVerify, DefaultGitHubOIDCIssuer) {
		t.Fatalf("unexpected keyless verify-blob args: %v (%v)", keylessVerify, err)
	}

	// Reject control character injection in cosign builder.
	if _, err := BuildCosignSignBlobCommand(CosignSignOptions{BlobPath: "bad\nfile"}); err == nil {
		t.Fatal("expected control character rejection in BuildCosignSignBlobCommand")
	}
}

func TestCIWorkflowsAndReleaseScriptSyntax(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}

	yamlFiles := []string{
		".github/workflows/kyuu-ci.yml",
		".github/workflows/release.yml",
		"action.yml",
		"ci/gitlab-ci.kyuu.yml",
	}
	for _, rel := range yamlFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc) == 0 {
			t.Fatalf("invalid YAML in %s: %v", rel, err)
		}
	}

	// Validate POSIX sh syntax (`sh -n`) AND end-to-end SBOM + SHA256SUMS generation with --skip-sign!
	scriptPath := filepath.Join(repoRoot, "scripts", "release-sign-sbom.sh")
	syntaxCmd := exec.Command("sh", "-n", scriptPath)
	if out, err := syntaxCmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n release-sign-sbom.sh failed: %v\n%s", err, string(out))
	}

	tmpDist := t.TempDir()
	fakeBin := filepath.Join(tmpDist, "kyuu_v0.5.2_linux_amd64")
	if err := os.WriteFile(fakeBin, []byte("static-kyuu-elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	runCmd := exec.Command("sh", scriptPath,
		"--version", "v0.5.2",
		"--dist-dir", tmpDist,
		"--gomod", filepath.Join(repoRoot, "go.mod"),
		"--skip-sign",
	)
	runCmd.Dir = repoRoot
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("release-sign-sbom.sh --skip-sign failed: %v\n%s", err, string(out))
	}

	sbomOut := filepath.Join(tmpDist, "kyuu_v0.5.2_sbom.cdx.json")
	rawBOM, err := os.ReadFile(sbomOut)
	if err != nil {
		t.Fatal(err)
	}
	var release CycloneDXBOM
	if err := json.Unmarshal(rawBOM, &release); err != nil {
		t.Fatal(err)
	}
	root := release.Metadata.Component
	if root.Version != "v0.5.2" || len(root.Licenses) != 1 || root.Licenses[0].License != (CycloneDXLicenseID{Name: "LicenseRef-MINTNC-1.0"}) {
		t.Fatalf("unexpected release metadata: %+v", root)
	}
	if tool := release.Metadata.Tools.Components[0]; tool.Version != "v0.5.2" {
		t.Fatalf("unexpected generator metadata: %+v", tool)
	}
	sumsRaw, err := os.ReadFile(filepath.Join(tmpDist, "SHA256SUMS"))
	if err != nil {
		t.Fatalf("expected generated SHA256SUMS: %v", err)
	}
	sumsStr := string(sumsRaw)
	for _, name := range []string{"kyuu_v0.5.2_linux_amd64", "kyuu_v0.5.2_sbom.cdx.json", "LICENSE", "NOTICE", "Apache-2.0.txt", "THIRD-PARTY-LICENSES.txt"} {
		if !strings.Contains(sumsStr, "  "+name+"\n") {
			t.Errorf("SHA256SUMS missing %s", name)
		}
	}
}
