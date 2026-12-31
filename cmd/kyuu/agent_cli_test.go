package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/app"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/containment"
	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestCLI_GlobalAgentFlagsParityAndJSONErrorEnvelope(t *testing.T) {
	// 1. --json, --non-interactive, --yes accepted identically before and after subcommands.
	for _, name := range []string{"json", "non-interactive", "yes"} {
		for _, tc := range []struct {
			suffix string
			want   bool
			valid  bool
		}{
			{"", true, true},
			{"=TRUE", true, true},
			{"=false", false, true},
			{"=0", false, true},
			{"=nope", false, false},
		} {
			arg := "--" + name + tc.suffix
			t.Run(arg, func(t *testing.T) {
				var before, after app.GlobalOptions
				_, _, _, leadErr := consumeLeadingGlobals([]string{arg, "version"}, &before)
				fs := flag.NewFlagSet("version", flag.ContinueOnError)
				bindGlobalFlags(fs, &after)
				_, _, trailErr := parseInterspersedFlags(fs, []string{arg})
				if !tc.valid {
					if leadErr == nil || trailErr == nil {
						t.Fatalf("expected errors in both positions, got lead=%v trail=%v", leadErr, trailErr)
					}
					return
				}
				if leadErr != nil || trailErr != nil {
					t.Fatalf("unexpected errors: lead=%v trail=%v", leadErr, trailErr)
				}
				var gotB, gotA bool
				switch name {
				case "json":
					gotB, gotA = before.JSON, after.JSON
				case "non-interactive":
					gotB, gotA = before.NonInteractive, after.NonInteractive
				case "yes":
					gotB, gotA = before.Yes, after.Yes
				}
				if gotB != tc.want || gotA != tc.want {
					t.Fatalf("got leading=%t trailing=%t, want %t", gotB, gotA, tc.want)
				}
			})
		}
	}

	// 2. Unified JSON error envelope on stderr (stdout stays empty) for invalid usage under --json,
	// including subcommand flag/usage errors (exit_code must match OS exit 2).
	for _, argv := range [][]string{
		{"--json", "nonexistent-command"},
		{"--json", "serve", "--unknown-flag"},
		{"--json", "trap", "unknown-sub"},
		{"--json", "ad", "unknown-sub"},
		{"--json", "forensics", "unknown-sub"},
	} {
		var out, errBuf bytes.Buffer
		code := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf)
		if code != app.ExitUsageError {
			t.Fatalf("%v: expected exit %d, got %d (stderr=%s)", argv, app.ExitUsageError, code, errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%v: expected empty stdout on error, got %q", argv, out.String())
		}
		var errEnv app.CLIErrorEnvelope
		if err := json.Unmarshal(errBuf.Bytes(), &errEnv); err != nil {
			t.Fatalf("%v: expected JSON error envelope on stderr, got %q (%v)", argv, errBuf.String(), err)
		}
		if errEnv.Error.Code != "invalid_usage" || errEnv.Error.ExitCode != app.ExitUsageError {
			t.Fatalf("%v: unexpected error envelope: %+v", argv, errEnv)
		}
	}
	var out, errBuf bytes.Buffer

	// 3. Global --json works before AND after `version`.
	for _, argv := range [][]string{{"--json", "version"}, {"version", "--json"}} {
		out.Reset()
		errBuf.Reset()
		if got := Execute(context.Background(), argv, strings.NewReader(""), &out, &errBuf); got != 0 {
			t.Fatalf("%v exited %d: %s", argv, got, errBuf.String())
		}
		var v map[string]string
		if err := json.Unmarshal(out.Bytes(), &v); err != nil || v["version"] == "" {
			t.Fatalf("%v invalid JSON: %q (%v)", argv, out.String(), err)
		}
	}
}

func TestCLI_CapabilitiesHelpCopyAndGlobalJSONParity(t *testing.T) {
	ctx := context.Background()

	// 1. Help pages pass restrained copy checks.
	for _, topic := range []string{"", "waf", "capabilities", "enforce", "audit", "defend", "wake", "serve"} {
		var out, errBuf bytes.Buffer
		argv := []string{"help"}
		if topic != "" {
			argv = append(argv, topic)
		}
		if code := Execute(ctx, argv, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("help %q exited %d: %s", topic, code, errBuf.String())
		}
		assertCleanCopy(t, "help "+topic, out.String())
	}

	// 2. `kyuu capabilities --json` works zero-config without touching vault.
	var capOut, capErr bytes.Buffer
	cfgPath := filepath.Join(t.TempDir(), "missing-kyuu.yaml")
	code := Execute(ctx, []string{"--config", cfgPath, "--json", "capabilities"}, strings.NewReader(""), &capOut, &capErr)
	if code != 0 {
		t.Fatalf("kyuu capabilities --json exited %d: %s", code, capErr.String())
	}
	var manifest app.CapabilitiesManifest
	if err := json.Unmarshal(capOut.Bytes(), &manifest); err != nil {
		t.Fatalf("decode capabilities JSON: %v\n%s", err, capOut.String())
	}
	if manifest.SchemaVersion != "1.0" || len(manifest.MCPTools) != 10 || len(manifest.ExitCodes) != 5 {
		t.Fatalf("unexpected manifest metadata: schema=%s mcp=%d exitCodes=%d", manifest.SchemaVersion, len(manifest.MCPTools), len(manifest.ExitCodes))
	}
	foundCmds := make(map[string]bool)
	for _, c := range manifest.Commands {
		foundCmds[c.Name] = true
	}
	for _, want := range []string{"waf", "enforce", "capabilities", "tui", "wake", "defend", "audit", "mcp"} {
		if !foundCmds[want] {
			t.Fatalf("capabilities manifest missing command %q", want)
		}
	}

	// 3. `kyuu --json intel status` and `kyuu --json vault set|list|delete` (zero secret leak).
	tmp := t.TempDir()
	vaultCfg := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	if err := core.SaveConfig(vaultCfg, &cfg); err != nil {
		t.Fatal(err)
	}

	var intelOut, intelErr bytes.Buffer
	if code := Execute(ctx, []string{"--config", vaultCfg, "--json", "intel", "status"}, strings.NewReader(""), &intelOut, &intelErr); code != 0 {
		t.Fatalf("intel status --json exited %d: %s", code, intelErr.String())
	}
	var intelJSON map[string]any
	if err := json.Unmarshal(intelOut.Bytes(), &intelJSON); err != nil {
		t.Fatalf("intel status invalid JSON: %v\n%s", err, intelOut.String())
	}

	secretVal := "vault_secret_never_print_7182"
	var vOut, vErr bytes.Buffer
	if code := Execute(ctx, []string{"--config", vaultCfg, "--passphrase", "test-passphrase", "--json", "vault", "set", "api_key_ref"}, strings.NewReader(secretVal+"\n"), &vOut, &vErr); code != 0 {
		t.Fatalf("vault set --json exited %d: %s", code, vErr.String())
	}
	if strings.Contains(vOut.String(), secretVal) || !strings.Contains(vOut.String(), `"stored": true`) {
		t.Fatalf("unexpected vault set --json output: %s", vOut.String())
	}
	vOut.Reset()
	vErr.Reset()
	if code := Execute(ctx, []string{"--config", vaultCfg, "--passphrase", "test-passphrase", "--json", "vault", "list"}, strings.NewReader(""), &vOut, &vErr); code != 0 {
		t.Fatalf("vault list --json exited %d: %s", code, vErr.String())
	}
	if strings.Contains(vOut.String(), secretVal) || !strings.Contains(vOut.String(), `"api_key_ref"`) {
		t.Fatalf("unexpected vault list --json output: %s", vOut.String())
	}
}

func TestCLI_WAFAndEnforceInspectApplyAndApprovalExitCode3(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	nginxDir := filepath.Join(tmp, "nginx-waf")
	if err := os.MkdirAll(nginxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "kyuu.yaml")
	cfg := core.DefaultConfig()
	cfg.Storage.DBPath = filepath.Join(tmp, "kyuu.db")
	cfg.Storage.VaultPath = filepath.Join(tmp, "vault.enc")
	cfg.Storage.LedgerPath = filepath.Join(tmp, "ledger.jsonl")
	cfg.Targets = []core.TargetConfig{
		{ID: "local", Type: "local", Host: "127.0.0.1"},
	}
	cfg.Enforcement.Mode = "auto"
	cfg.Enforcement.LocalWAF = core.LocalWAFConfig{
		Enabled:    true,
		Engine:     "nginx",
		SnippetDir: nginxDir,
	}
	if err := core.SaveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) (string, string, int) {
		t.Helper()
		var out, errBuf bytes.Buffer
		argv := append([]string{"--config", cfgPath, "--no-llm", "--no-color"}, args...)
		code := Execute(ctx, argv, strings.NewReader(""), &out, &errBuf)
		return out.String(), errBuf.String(), code
	}

	// 1. `kyuu waf preview --preset anti-artex-proxy-bypass --json`
	out, errOut, code := run("waf", "preview", "--preset", "anti-artex-proxy-bypass", "--json")
	if code != 0 {
		t.Fatalf("waf preview exited %d: stderr=%s stdout=%s", code, errOut, out)
	}
	var prev cloudflare.WAFRulePreview
	if err := json.Unmarshal([]byte(out), &prev); err != nil || !prev.Valid || !strings.Contains(prev.Expression, "x-original-url") {
		t.Fatalf("unexpected waf preview JSON: %+v (%v)\n%s", prev, err, out)
	}

	// 2. Anti-lockout guard blocks essential header `Host` in `--header-exists`.
	_, errOut, code = run("waf", "preview", "--header-exists", "Host", "--json")
	if code != app.ExitRuntimeError || !strings.Contains(errOut, `"policy_refused"`) {
		t.Fatalf("expected policy_refused exit 1 for Host HeaderExists, got code=%d stderr=%s", code, errOut)
	}

	// 3. `kyuu waf upsert --mode approve_only --allow-waf-modify` queues for approval -> exit 3!
	out, errOut, code = run("waf", "upsert",
		"--backend", "local_nginx",
		"--action", "block",
		"--source-ip", "198.51.100.77",
		"--header-exists", "X-Original-URL",
		"--mode", "approve_only",
		"--allow-waf-modify",
		"--json")
	if code != app.ExitApprovalRequired {
		t.Fatalf("expected exit %d (approval required), got %d: stderr=%s stdout=%s", app.ExitApprovalRequired, code, errOut, out)
	}
	var wafRes containment.WAFRuleDeployResult
	if err := json.Unmarshal([]byte(out), &wafRes); err != nil || wafRes.Status != "queued_approval" {
		t.Fatalf("expected queued_approval JSON, got %+v (%v)\n%s", wafRes, err, out)
	}

	// 4. `kyuu waf inspect --json` & `kyuu enforce inspect --json`
	out, errOut, code = run("waf", "inspect", "--json")
	if code != 0 || !strings.Contains(out, `"local_waf_backend"`) {
		t.Fatalf("waf inspect --json failed: code=%d stderr=%s stdout=%s", code, errOut, out)
	}
	out, errOut, code = run("enforce", "inspect", "--json")
	if code != 0 || !strings.Contains(out, `"protected_cidrs"`) {
		t.Fatalf("enforce inspect --json failed: code=%d stderr=%s stdout=%s", code, errOut, out)
	}

	// 5. `kyuu enforce apply --mode dry_run --json` -> exit 0 simulated; `--mode approve_only` -> exit 3!
	out, errOut, code = run("enforce", "apply",
		"--target", "local",
		"--kind", "block_source",
		"--source", "198.51.100.77",
		"--mode", "dry_run",
		"--confirmed",
		"--json")
	if code != 0 {
		t.Fatalf("enforce apply dry_run failed (%d): stderr=%s stdout=%s", code, errOut, out)
	}
	var fwDry containment.FirewallHotDeployResult
	if err := json.Unmarshal([]byte(out), &fwDry); err != nil || fwDry.Status != "simulated" {
		t.Fatalf("expected simulated firewall result, got %+v (%v)\n%s", fwDry, err, out)
	}

	out, errOut, code = run("enforce", "apply",
		"--target", "local",
		"--kind", "block_source",
		"--source", "198.51.100.77",
		"--mode", "approve_only",
		"--allow-firewall-hot-deploy",
		"--confirmed",
		"--json")
	if code != app.ExitApprovalRequired {
		t.Fatalf("expected exit %d for approve_only enforce apply, got %d: stderr=%s stdout=%s", app.ExitApprovalRequired, code, errOut, out)
	}

	// 6. Policy refusal (e.g. waf_modify_disabled without --allow-waf-modify) emits "policy_refused" JSON error envelope on both waf upsert and enforce apply.
	_, errOut, code = run("waf", "upsert",
		"--backend", "local_nginx",
		"--action", "block",
		"--source-ip", "198.51.100.77",
		"--header-exists", "X-Original-URL",
		"--mode", "auto",
		"--json")
	if code != app.ExitRuntimeError {
		t.Fatalf("expected exit 1 when waf upsert refused without --allow-waf-modify, got %d stderr=%s", code, errOut)
	}
	var wafRefusedEnv app.CLIErrorEnvelope
	if err := json.Unmarshal([]byte(errOut), &wafRefusedEnv); err != nil || wafRefusedEnv.Error.Code != "policy_refused" {
		t.Fatalf("expected policy_refused JSON envelope on refused waf upsert, got %q (%v)", errOut, err)
	}

	// 7. SSH port 22 protection blocks restrict_service_port --port 22 with "policy_refused".
	_, errOut, code = run("enforce", "apply",
		"--target", "local",
		"--kind", "restrict_service_port",
		"--port", "22",
		"--mode", "dry_run",
		"--confirmed",
		"--json")
	if code != app.ExitRuntimeError {
		t.Fatalf("expected exit 1 refusing SSH port 22 restriction, got %d stderr=%s", code, errOut)
	}
	var fwRefusedEnv app.CLIErrorEnvelope
	if err := json.Unmarshal([]byte(errOut), &fwRefusedEnv); err != nil || fwRefusedEnv.Error.Code != "policy_refused" {
		t.Fatalf("expected policy_refused JSON envelope on refused enforce apply, got %q (%v)", errOut, err)
	}
}

func TestCLI_StreamJSONLAndFailOnExit4AcrossAuditDefendWake(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	fixturesDir, err := filepath.Abs(filepath.Join("..", "..", "demo", "fixtures"))
	if err != nil {
		t.Fatalf("resolve demo fixtures: %v", err)
	}
	cfgPath := filepath.Join(tmp, "kyuu.yaml")

	// 1. `kyuu --json init --fixture-dir <demo/fixtures>` (headless JSON parity, zero interactive prompt).
	var initOut, initErr bytes.Buffer
	if code := Execute(ctx, []string{"--config", cfgPath, "--passphrase", "test-stream-pass", "--no-llm", "--json", "init", "--fixture-dir", fixturesDir}, strings.NewReader(""), &initOut, &initErr); code != 0 {
		t.Fatalf("kyuu --json init failed (%d): stderr=%s stdout=%s", code, initErr.String(), initOut.String())
	}
	var initRes app.InitResult
	if err := json.Unmarshal(initOut.Bytes(), &initRes); err != nil || initRes.ConfigPath == "" {
		t.Fatalf("invalid init JSON: %v\n%s", err, initOut.String())
	}

	// 2. `kyuu --json audit` returns valid AuditReport JSON and exit 0 (without --fail-on).
	var jsonAudOut, jsonAudErr bytes.Buffer
	if code := Execute(ctx, []string{"--config", cfgPath, "--passphrase", "test-stream-pass", "--no-llm", "--json", "audit", "--no-notify"}, strings.NewReader(""), &jsonAudOut, &jsonAudErr); code != 0 {
		t.Fatalf("kyuu --json audit failed (%d): stderr=%s", code, jsonAudErr.String())
	}
	var audReport core.AuditReport
	if err := json.Unmarshal(jsonAudOut.Bytes(), &audReport); err != nil || len(audReport.Findings) == 0 {
		t.Fatalf("invalid audit JSON report: err=%v findings=%d", err, len(audReport.Findings))
	}

	// 3. `kyuu audit --stream-jsonl --fail-on HIGH` -> pure NDJSON + exit 4!
	var audOut, audErr bytes.Buffer
	code := Execute(ctx, []string{"--config", cfgPath, "--passphrase", "test-stream-pass", "--no-llm", "audit", "--no-notify", "--stream-jsonl", "--fail-on", "HIGH"}, strings.NewReader(""), &audOut, &audErr)
	if code != app.ExitFindingsDetected {
		t.Fatalf("expected exit %d on HIGH finding with --fail-on HIGH, got %d (stderr=%s)", app.ExitFindingsDetected, code, audErr.String())
	}
	lines := strings.Split(strings.TrimSpace(audOut.String()), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected >=4 NDJSON lines from audit --stream-jsonl, got %d:\n%s", len(lines), audOut.String())
	}
	var sawStart, sawResult bool
	for _, ln := range lines {
		var ev app.StreamEvent
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", ln, err)
		}
		if ev.Event == "start" {
			sawStart = true
		}
		if ev.Event == "result" {
			sawResult = true
		}
	}
	if !sawStart || !sawResult {
		t.Fatalf("missing start/result NDJSON frames in audit stream:\n%s", audOut.String())
	}

	// 4. `kyuu defend <compromised-fixture> --no-llm --stream-jsonl --fail-on HIGH` -> pure NDJSON + exit 4!
	compFixture, _ := buildCLICompromisedFixture(t)
	var defOut, defErr bytes.Buffer
	dCode := Execute(ctx, []string{
		"--no-llm", "--no-color", "--passphrase", "test-stream-pass",
		"defend", compFixture,
		"--state-dir", filepath.Join(tmp, "defend-stream"),
		"--forensics-dir", filepath.Join(tmp, "defend-forensics"),
		"--stream-jsonl",
		"--fail-on", "HIGH",
	}, strings.NewReader(""), &defOut, &defErr)
	if dCode != app.ExitFindingsDetected {
		t.Fatalf("expected exit %d on defend --fail-on HIGH, got %d (stderr=%s)", app.ExitFindingsDetected, dCode, defErr.String())
	}
	defLines := strings.Split(strings.TrimSpace(defOut.String()), "\n")
	if len(defLines) < 3 {
		t.Fatalf("expected >=3 NDJSON lines from defend --stream-jsonl, got:\n%s", defOut.String())
	}
	for _, ln := range defLines {
		var ev app.StreamEvent
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("invalid defend NDJSON line %q: %v", ln, err)
		}
	}

	// 5. Reject mutually exclusive --json + --stream-jsonl with exit 2.
	var clashOut, clashErr bytes.Buffer
	if got := Execute(ctx, []string{"--config", cfgPath, "--no-llm", "--json", "audit", "--stream-jsonl"}, strings.NewReader(""), &clashOut, &clashErr); got != app.ExitUsageError {
		t.Fatalf("expected exit 2 when combining --json and --stream-jsonl, got %d", got)
	}

	// 6. `kyuu wake --stream-jsonl` and `kyuu wake --mode approve_only` exit 3!
	var wakeOut, wakeErr bytes.Buffer
	wCode := Execute(ctx, []string{
		"--no-llm", "--no-color",
		"wake",
		"--target", "local",
		"--source-ip", "198.51.100.77",
		"--user-agent", "Artex-Agent/2.0",
		"--path", "/graphql",
		"--mode", "dry_run",
		"--allow-waf-modify",
		"--allow-firewall-hot-deploy",
		"--state-dir", filepath.Join(tmp, "wake-stream"),
		"--stream-jsonl",
	}, strings.NewReader(""), &wakeOut, &wakeErr)
	if wCode != 0 {
		t.Fatalf("kyuu wake --stream-jsonl exited %d: %s", wCode, wakeErr.String())
	}
	wakeLines := strings.Split(strings.TrimSpace(wakeOut.String()), "\n")
	if len(wakeLines) < 3 {
		t.Fatalf("expected >=3 NDJSON lines from wake --stream-jsonl, got:\n%s", wakeOut.String())
	}
	for _, ln := range wakeLines {
		var ev app.StreamEvent
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("invalid wake NDJSON line %q: %v", ln, err)
		}
	}

	var appOut, appErr bytes.Buffer
	aCode := Execute(ctx, []string{
		"--no-llm", "--no-color", "--json",
		"wake",
		"--target", "local",
		"--source-ip", "198.51.100.77",
		"--user-agent", "Artex-Agent/2.0",
		"--path", "/graphql",
		"--mode", "approve_only",
		"--allow-waf-modify",
		"--allow-firewall-hot-deploy",
		"--state-dir", filepath.Join(tmp, "wake-approve"),
	}, strings.NewReader(""), &appOut, &appErr)
	if aCode != app.ExitApprovalRequired {
		t.Fatalf("expected exit %d for wake --mode approve_only, got %d (stderr=%s stdout=%s)", app.ExitApprovalRequired, aCode, appErr.String(), appOut.String())
	}
}
