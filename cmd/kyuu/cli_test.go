package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func assertCleanCopy(t *testing.T, label, out string) {
	t.Helper()
	if err := ui.ValidateCopy(out); err != nil {
		t.Errorf("%s violated copy rules: %v\nOutput:\n%s", label, err, out)
	}
}

func TestCLI_HelpTopics_Version_AndInterspersedGlobalFlags(t *testing.T) {
	// 1. Version flags and subcommand.
	for _, argv := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf)
		if code != 0 || strings.TrimSpace(out.String()) != "kyuu 0.13.1" {
			t.Fatalf("Execute(%v) code=%d out=%q err=%q", argv, code, out.String(), errBuf.String())
		}
		assertCleanCopy(t, "version", out.String())
	}

	// 2. Help topics and 1:1 flag alignment with README.md.
	helpExpectations := map[string][]string{
		"":        {"--config", "--no-llm", "--no-color", "--passphrase", "demo", "init", "audit", "show", "trap plan", "trap test", "trap listen", "trap inference", "egress", "approve", "chatops", "ci", "serve", "mcp", "tarpit", "ask", "version", "help"},
		"demo":    {"--work-dir", "--simulate-intrusion", "--team", "--docker"},
		"init":    {"--non-interactive", "--host", "--ssh-key", "--ssh-key-only", "--known-hosts", "--fixture-dir", "--github-user", "--trusted-key", "--ntfy-url", "--discord-webhook", "--slack-webhook", "--telegram-token", "--telegram-chat", "--message-language", "--llm-provider", "--llm-url", "--llm-model", "--llm-api-key", "--external-view", "--probe-endpoint", "--write-target-script"},
		"audit":   {"--only-new", "--notify", "--no-notify", "--export-jsonl", "--export-sarif", "--export-html", "--create-github-issue", "--github-repo", "--sync-linear", "--create-gitlab-issue", "--gitlab-project", "--create-jira-issue", "--jira-project", "--mitigation-draft"},
		"show":    {"--ai", "--json", "--accept", "--allowlist", "--expires"},
		"trap":    {"trap plan", "trap test", "trap listen", "trap inference", "--output-dir", "--callback-mode", "--callback-url", "--trap-id", "--postgres", "--smtp", "--max-conns", "--daily-bytes"},
		"egress":  {"--output-dir", "--window", "--enable-rdap"},
		"approve": {"--ip", "--approver", "--action", "--ttl", "--submit-crowdsec"},
		"chatops": {"--listen", "--slack-socket", "--discord-gateway"},
		"ci":      {"--repo", "--exclude", "--fail-on", "--export-sarif", "--sbom"},
		"serve":   {"--listen", "--interval", "--once", "--flush-recon", "--dashboard", "--dashboard-addr", "--chatops", "--postgres", "--smtp"},
		"mcp":     {"--listen"},
		"tarpit":  {"--listen", "--db", "--daily-token-budget", "--per-ip-rpm"},
		"ask":     {"--limit", "--json"},
	}

	for topic, expectedFlags := range helpExpectations {
		var out, errBuf bytes.Buffer
		argv := []string{"help"}
		if topic != "" {
			argv = append(argv, topic)
		}
		code := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("kyuu %v exited %d: %s", argv, code, errBuf.String())
		}
		text := out.String()
		assertCleanCopy(t, "help "+topic, text)
		for _, tok := range expectedFlags {
			if !strings.Contains(text, tok) {
				t.Errorf("kyuu help %q missing expected token %q:\n%s", topic, tok, text)
			}
		}
		if topic == "tarpit" && strings.Contains(text, "allow-unisolated-dev-test") {
			t.Errorf("hidden test-only tarpit flag must not appear in public help:\n%s", text)
		}
	}

	// 3. Global flags BEFORE subcommand, AFTER subcommand, and AFTER positional args.
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "custom-kyuu.yaml")
	fixturesDir, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures"))
	if err != nil {
		t.Fatalf("resolve fixtures: %v", err)
	}

	// Global flags before subcommand: `kyuu --config ... --passphrase ... --no-color init ...`
	var out, errBuf bytes.Buffer
	code := Execute(context.Background(), []string{
		"--config", cfgPath,
		"--passphrase", "cli-flag-passphrase",
		"--no-color",
		"init",
		"--non-interactive",
		"--fixture-dir", fixturesDir,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init with leading global flags failed (%d): %s", code, errBuf.String())
	}

	// Global flags after subcommand: `kyuu audit --no-notify --config ... --passphrase ... --no-llm --no-color`
	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"audit",
		"--no-notify",
		"--config", cfgPath,
		"--passphrase", "cli-flag-passphrase",
		"--no-llm",
		"--no-color",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("audit with trailing global flags failed (%d): %s", code, errBuf.String())
	}
	assertCleanCopy(t, "audit stdout", out.String())
	if !strings.Contains(out.String(), "Zero trust 47/100 · 3/6") {
		t.Fatalf("missing Zero trust 47/100 · 3/6 in:\n%s", out.String())
	}

	// Positional argument BEFORE subcommand & global flags: `kyuu ask "Find stale SSH keys and any public databases" --limit 1 --json --config ... --no-llm`
	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"ask",
		"Find stale SSH keys and any public databases",
		"--limit", "1",
		"--json",
		"--config", cfgPath,
		"--no-llm",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("ask with interspersed flags failed (%d): %s", code, errBuf.String())
	}
	var askParsed struct {
		ReadOnly bool             `json:"read_only"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &askParsed); err != nil {
		t.Fatalf("decode ask --json: %v\n%s", err, out.String())
	}
	if !askParsed.ReadOnly || len(askParsed.Findings) != 1 {
		t.Fatalf("expected read_only=true and 1 limited finding, got %+v", askParsed)
	}
	shortID, _ := askParsed.Findings[0]["id"].(string)
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}

	// Positional <id> BEFORE `--json --config ...` on `kyuu show`:
	out.Reset()
	errBuf.Reset()
	code = Execute(context.Background(), []string{
		"show",
		shortID,
		"--json",
		"--config", cfgPath,
		"--no-color",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("show <id> --json failed (%d): %s", code, errBuf.String())
	}
}

func TestCLI_CompiledStaticBinary_StandaloneTempDirAcceptance(t *testing.T) {
	// Build a standalone CGO_ENABLED=0 binary into an isolated directory outside the repo!
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "kyuu")

	buildCmd := exec.Command("go", "build", "-trimpath", "-o", binPath, ".")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("CGO_ENABLED=0 go build failed: %v\n%s", err, string(out))
	}

	// Run all commands from a brand-new working directory outside the repository root!
	workDir := t.TempDir()
	fixturesDir, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures"))
	if err != nil {
		t.Fatalf("resolve fixtures: %v", err)
	}

	runBinCode := func(wantCode int, extraEnv []string, args ...string) string {
		t.Helper()
		cmd := exec.Command(binPath, args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(), "KYUU_PASSPHRASE=binary-acceptance-pass")
		cmd.Env = append(cmd.Env, extraEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); cmd.ProcessState.ExitCode() != wantCode {
			t.Fatalf("kyuu %v failed (%v), want exit %d:\nSTDOUT:\n%s\nSTDERR:\n%s", args, err, wantCode, stdout.String(), stderr.String())
		}
		return stdout.String()
	}
	runBin := func(extraEnv []string, args ...string) string {
		t.Helper()
		return runBinCode(0, extraEnv, args...)
	}

	// 1. Standalone `kyuu demo --simulate-intrusion --no-llm` with NO_COLOR=1 (even with -trimpath outside repo!).
	demoOut := runBin([]string{"NO_COLOR=1"}, "demo", "--simulate-intrusion", "--no-llm")
	if strings.Contains(demoOut, "\x1b[") {
		t.Fatalf("NO_COLOR=1 emitted ANSI escape sequence in:\n%s", demoOut)
	}
	if strings.Contains(demoOut, "[[.]]") {
		t.Fatalf("demo output double-defanged URL with [[.]] in:\n%s", demoOut)
	}
	assertCleanCopy(t, "binary demo --simulate-intrusion", demoOut)
	for _, want := range []string{
		"KYUU · 3 hosts · 2026-12-08",
		"Zero trust 47/100 · 3/6",
		"Findings · 15 detected",
		"Recommended traps · 3 placements",
		"self_test excluded from alerts and recon",
		"RECON  Recon digest",
		"INTRUSION   Decoy used · host-01",
		"Isolate host · Block source · Rotate credentials · Review logins",
	} {
		if !strings.Contains(demoOut, want) {
			t.Errorf("demo output missing %q:\n%s", want, demoOut)
		}
	}

	// 2. `kyuu init --non-interactive` + `kyuu audit` with live webhook + SARIF/JSONL exports.
	var webhookHits int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&webhookHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	initOut := runBin([]string{"NO_COLOR=1"},
		"init", "--non-interactive",
		"--fixture-dir", fixturesDir,
		"--discord-webhook", hookSrv.URL+"/discord",
		"--external-view", "external_probe",
	)
	assertCleanCopy(t, "binary init", initOut)
	if !strings.Contains(initOut, "      "+binPath+" audit\n") {
		t.Errorf("init does not print the next command for this binary %s:\n%s", binPath, initOut)
	}

	sarifPath := filepath.Join(workDir, "out.sarif")
	jsonlPath := filepath.Join(workDir, "out.jsonl")
	auditOut := runBin([]string{"NO_COLOR=1"},
		"audit", "--no-llm",
		"--export-sarif", sarifPath,
		"--export-jsonl", jsonlPath,
	)
	if strings.Contains(auditOut, "\x1b[") {
		t.Fatalf("NO_COLOR=1 emitted ANSI escape sequence in audit output")
	}
	assertCleanCopy(t, "binary audit", auditOut)
	if atomic.LoadInt32(&webhookHits) != 1 {
		t.Fatalf("expected 1 webhook delivery, got %d", atomic.LoadInt32(&webhookHits))
	}

	rawSARIF, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("read SARIF: %v", err)
	}
	var sarifLog exporters.SARIFLog
	if err := json.Unmarshal(rawSARIF, &sarifLog); err != nil || len(sarifLog.Runs[0].Results) != 5 {
		t.Fatalf("expected 5 repo SARIF results, got err=%v", err)
	}

	rawJSONL, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read JSONL: %v", err)
	}
	findings, err := exporters.ReadFindingsJSONL(bytes.NewReader(rawJSONL))
	if err != nil || len(findings) != 15 {
		t.Fatalf("expected 15 JSONL findings, got %d (err=%v)", len(findings), err)
	}

	// 3. `kyuu show <short-id> --accept --expires 24h` + `kyuu trap plan` + `kyuu trap test` + `kyuu serve --once` + `kyuu ask`.
	showOut := runBin([]string{"NO_COLOR=1"}, "show", findings[0].ShortID(), "--accept", "--expires", "24h")
	assertCleanCopy(t, "binary show --accept", showOut)

	planOut := runBin([]string{"NO_COLOR=1"}, "trap", "plan", "--callback-url", "https://sync.example.com")
	assertCleanCopy(t, "binary trap plan", planOut)

	// The address of the plan above is an example, which nothing is sent to.
	testOut := runBinCode(1, []string{"NO_COLOR=1"}, "trap", "test")
	assertCleanCopy(t, "binary trap test", testOut)
	if !strings.Contains(testOut, " Not tested · hxxps[://]sync[.]example[.]com · ") {
		t.Fatalf("trap test output does not name the callback address:\n%s", testOut)
	}

	serveOut := runBin([]string{"NO_COLOR=1"}, "serve", "--once", "--listen", "127.0.0.1:0", "--flush-recon")
	assertCleanCopy(t, "binary serve --once", serveOut)

	askOut := runBin([]string{"NO_COLOR=1"}, "ask", "Find stale SSH keys and any public databases", "--no-llm")
	assertCleanCopy(t, "binary ask", askOut)
	if !strings.Contains(askOut, "Orphan SSH key · deploy_old") || !strings.Contains(askOut, "Redis 6379 open to the internet") {
		t.Fatalf("ask output missing expected findings:\n%s", askOut)
	}

	// Confirm Audit Ledger hash-chain integrity across all CLI writes.
	ledger, err := security.OpenLedger(filepath.Join(workDir, ".kyuu", "audit_ledger.jsonl"))
	if err != nil {
		t.Fatalf("Audit Ledger integrity check failed: %v", err)
	}
	entries, err := ledger.List()
	if err != nil || len(entries) < 3 {
		t.Fatalf("expected >= 3 ledger entries (init, accept, trap plan), got %d (err=%v)", len(entries), err)
	}

	// 4. Standalone `kyuu demo --team --no-llm` outside the repository (exercises embedded team fixtures + 6/6 ZT + egress allowlists).
	teamWorkDir := filepath.Join(workDir, "team-run")
	teamOut := runBin([]string{"NO_COLOR=1"}, "demo", "--team", "--no-llm", "--work-dir", teamWorkDir)
	if strings.Contains(teamOut, "\x1b[") {
		t.Fatalf("NO_COLOR=1 emitted ANSI escape sequence in team demo output")
	}
	assertCleanCopy(t, "binary demo --team", teamOut)
	for _, want := range []string{
		"Zero trust 77/100 · 6/6",
		"Unrotated AWS IAM key (214 d)",
		"Offboarded user SSH key active · dave@acme-saas.example",
		"Privileged pod · prod/metrics-collector",
		"ufw_allowlist.sh · nftables_allowlist.sh · rollback.sh",
	} {
		if !strings.Contains(teamOut, want) {
			t.Errorf("team demo output missing %q:\n%s", want, teamOut)
		}
	}

	// 5. Standalone `kyuu egress --output-dir ...` against the team config + `sh -n` verification.
	egressDir := filepath.Join(workDir, "egress-cli-out")
	egressOut := runBin([]string{"NO_COLOR=1"}, "egress", "--config", filepath.Join(teamWorkDir, "kyuu.yaml"), "--output-dir", egressDir)
	assertCleanCopy(t, "binary egress", egressOut)
	if !strings.Contains(egressOut, "RDAP off") {
		t.Fatalf("expected RDAP off by default in egress output:\n%s", egressOut)
	}
	for _, s := range []string{"ufw_allowlist.sh", "nftables_allowlist.sh", "rollback.sh"} {
		scriptPath := filepath.Join(egressDir, "saas-coolify-01", s)
		if _, err := os.Stat(scriptPath); err != nil {
			t.Fatalf("missing egress script %s: %v", scriptPath, err)
		}
		if shBin, lookErr := exec.LookPath("sh"); lookErr == nil {
			if outBytes, shErr := exec.Command(shBin, "-n", scriptPath).CombinedOutput(); shErr != nil {
				t.Fatalf("sh -n %s failed: %v\n%s", s, shErr, string(outBytes))
			}
		}
	}

	// 6. Standalone `kyuu ci` gate + CycloneDX 1.5 `--sbom`.
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	ciOut := runBin([]string{"NO_COLOR=1"}, "ci", "--repo", repoRoot, "--exclude", "demo,testdata,internal/fixlab/testdata")
	assertCleanCopy(t, "binary ci gate", ciOut)
	if !strings.Contains(ciOut, "PASS") {
		t.Fatalf("expected CI gate PASS, got:\n%s", ciOut)
	}
	sbomPath := filepath.Join(workDir, "kyuu.cdx.json")
	sbomOut := runBin([]string{"NO_COLOR=1"}, "ci", "--repo", repoRoot, "--sbom", sbomPath)
	assertCleanCopy(t, "binary ci --sbom", sbomOut)
	rawSBOM, err := os.ReadFile(sbomPath)
	if err != nil {
		t.Fatalf("read SBOM: %v", err)
	}
	var cdx map[string]any
	if err := json.Unmarshal(rawSBOM, &cdx); err != nil || cdx["bomFormat"] != "CycloneDX" || cdx["specVersion"] != "1.5" {
		t.Fatalf("invalid CycloneDX 1.5 SBOM: err=%v doc=%v", err, cdx)
	}

	// 7. Standalone `kyuu mcp` over stdio subprocess: read-only tools + semantic placeholder redaction.
	mcpCmd := exec.Command(binPath, "mcp", "--config", filepath.Join(teamWorkDir, "kyuu.yaml"), "--no-llm")
	mcpCmd.Dir = workDir
	mcpCmd.Env = append(os.Environ(), "KYUU_PASSPHRASE=binary-acceptance-pass", "NO_COLOR=1")
	mcpCmd.Stdin = strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kyuu_list_findings","arguments":{}}}`,
	}, "\n") + "\n")
	var mcpStdout, mcpStderr bytes.Buffer
	mcpCmd.Stdout = &mcpStdout
	mcpCmd.Stderr = &mcpStderr
	if err := mcpCmd.Run(); err != nil {
		t.Fatalf("kyuu mcp stdio failed (%v): stderr=%s", err, mcpStderr.String())
	}
	if strings.Contains(mcpStdout.String(), "198.51.100.214") || strings.Contains(mcpStdout.String(), "dave@acme-saas.example") {
		t.Fatalf("MCP stdio leaked unredacted IP/email:\n%s", mcpStdout.String())
	}
	if !strings.Contains(mcpStdout.String(), "kyuu_list_findings") || !strings.Contains(mcpStdout.String(), "HOST_") {
		t.Fatalf("unexpected MCP stdio output:\n%s", mcpStdout.String())
	}

	// 8. Standalone `kyuu tarpit` without isolation MUST exit non-zero with restrained operational error.
	tpCmd := exec.Command(binPath, "tarpit", "--listen", "127.0.0.1:0")
	tpCmd.Dir = workDir
	tpCmd.Env = append(os.Environ(), "NO_COLOR=1", "KYUU_TARPIT_ISOLATED=")
	var tpOut, tpErr bytes.Buffer
	tpCmd.Stdout = &tpOut
	tpCmd.Stderr = &tpErr
	if err := tpCmd.Run(); err == nil {
		t.Fatalf("expected unisolated kyuu tarpit to exit non-zero")
	}
	assertCleanCopy(t, "binary tarpit unisolated stderr", tpErr.String())
}
